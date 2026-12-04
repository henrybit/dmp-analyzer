use std::path::{Path, PathBuf};

use breakpad_symbols::{SimpleSymbolSupplier, Symbolizer};
use minidump::format::MINIDUMP_STREAM_TYPE;
use minidump::{Minidump, Module};
use minidump_processor::process_minidump;
use serde_json::Value;
use thiserror::Error;

use crate::kernel::{self, DumpKindHint};
use crate::model::{
    file_name_of, DumpKind, ExceptionInfo, Facts, FrameInfo, ModuleInfo, SystemFacts, ThreadInfo,
    UnloadedInfo,
};
use crate::report::{self, Report};
use crate::stack;
use crate::suspect::kernel_image;

#[derive(Debug, Error)]
pub enum AnalyzeError {
    #[error("无法读取转储文件：{0}")]
    Io(#[from] std::io::Error),
    #[error("文件太小，不是有效的转储")]
    TooSmall,
    #[error("无法识别的文件头 {0}。请确认这是 Windows 的 .dmp 转储")]
    UnknownFormat(String),
    #[error("minidump 解析失败：{0}")]
    Minidump(String),
}

pub async fn analyze_path(path: &Path, symbol_dirs: &[PathBuf]) -> Result<Report, AnalyzeError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() < 8 {
        return Err(AnalyzeError::TooSmall);
    }
    let prefix = kernel::read_prefix(path, 0x200)?;
    match kernel::sniff(&prefix) {
        Some(DumpKindHint::Kernel64) => {
            let bytes = kernel::read_prefix(path, 0x200)?;
            let header = kernel::parse_header(&bytes, 64).map_err(AnalyzeError::Minidump)?;
            Ok(report::assemble(kernel::facts_from_header(path, meta.len(), header)))
        }
        Some(DumpKindHint::Kernel32) => {
            let bytes = kernel::read_prefix(path, 0x200)?;
            let header = kernel::parse_header(&bytes, 32).map_err(AnalyzeError::Minidump)?;
            Ok(report::assemble(kernel::facts_from_header(path, meta.len(), header)))
        }
        Some(DumpKindHint::Minidump) => analyze_minidump(path, meta.len(), symbol_dirs).await,
        None => Err(AnalyzeError::UnknownFormat(hex_prefix(&prefix))),
    }
}

async fn analyze_minidump(path: &Path, file_size: u64, symbol_dirs: &[PathBuf]) -> Result<Report, AnalyzeError> {
    let dump = Minidump::read_path(path).map_err(|err| AnalyzeError::Minidump(err.to_string()))?;
    let mut warnings = Vec::new();
    let exception = read_exception(&dump);
    let comment = read_comment(&dump);
    let system = read_system(&dump);
    let modules = read_modules(&dump);
    let unloaded = read_unloaded(&dump);
    let pointer_size = if system.architecture.contains("64") { 8 } else { 4 };

    let existing_symbols: Vec<PathBuf> = symbol_dirs
        .iter()
        .filter(|dir| dir.is_dir())
        .cloned()
        .collect();
    if symbol_dirs.len() != existing_symbols.len() {
        warnings.push("有的符号目录不存在，已跳过。".into());
    }

    let supplier = SimpleSymbolSupplier::new(existing_symbols);
    let symbolizer = Symbolizer::new(supplier);
    let mut instruction = None;
    let mut threads = Vec::new();
    match process_minidump(&dump, &symbolizer).await {
        Ok(state) => {
            let mut buffer = Vec::new();
            if let Err(err) = state.print_json(&mut buffer, false) {
                warnings.push(format!("栈结果序列化失败：{err}"));
            } else {
                match serde_json::from_slice::<Value>(&buffer) {
                    Ok(json) => {
                        instruction = json
                            .pointer("/crash_info/instruction")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        threads = threads_from_json(&json);
                        if threads.iter().all(|thread| thread.frames.is_empty()) {
                            warnings.push("栈展开没有得到帧，已尝试从栈内存扫描返回地址。".into());
                        }
                    }
                    Err(err) => warnings.push(format!("栈结果解析失败：{err}")),
                }
            }
        }
        Err(err) => warnings.push(format!("栈展开失败：{err}")),
    }

    if threads.iter().all(|thread| thread.frames.is_empty()) {
        if let Some(scanned) = scan_crashing_thread(&dump, &modules, exception.as_ref(), pointer_size) {
            if scanned.frames.is_empty() {
                warnings.push("转储里没有可用的栈内存，无法还原调用栈。".into());
            }
            merge_thread(&mut threads, scanned);
        }
    }

    let kind = detect_kind(&modules, exception.as_ref());
    let crash_time = dump_timestamp(&dump);
    let path_text = path.display().to_string();
    if modules.is_empty() && exception.is_none() {
        warnings.push("转储里没有模块列表，也没有异常记录。".into());
    }

    let facts = Facts {
        file_name: file_name_of(&path_text),
        file_path: path_text,
        file_size,
        format: "minidump",
        kind,
        crash_time,
        exception,
        system,
        threads,
        modules,
        unloaded,
        comment,
        instruction,
        warnings,
    };
    Ok(report::assemble(facts))
}

fn detect_kind(modules: &[ModuleInfo], exception: Option<&ExceptionInfo>) -> DumpKind {
    if modules.iter().any(|module| kernel_image(&module.name)) {
        return DumpKind::KernelMinidump;
    }
    if let Some(exception) = exception {
        let driver = modules
            .iter()
            .any(|module| module.name.to_ascii_lowercase().ends_with(".sys"));
        if driver && exception.code < 0x1_0000 {
            return DumpKind::KernelMinidump;
        }
    }
    DumpKind::UserMinidump
}

fn read_exception(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Option<ExceptionInfo> {
    let bytes = raw_stream(dump, MINIDUMP_STREAM_TYPE::ExceptionStream)?;
    parse_exception_stream(&bytes)
}

pub(crate) fn parse_exception_stream(bytes: &[u8]) -> Option<ExceptionInfo> {
    if bytes.len() < 8 + 32 {
        return None;
    }
    let thread_id = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let record = &bytes[8..];
    let code = u32::from_le_bytes(record[0..4].try_into().ok()?);
    let address = u64::from_le_bytes(record[16..24].try_into().ok()?);
    let count = u32::from_le_bytes(record[24..28].try_into().ok()?).min(15) as usize;
    let mut parameters = Vec::with_capacity(count);
    for index in 0..count {
        let start = 32 + index * 8;
        if start + 8 > record.len() {
            break;
        }
        parameters.push(u64::from_le_bytes(record[start..start + 8].try_into().ok()?));
    }
    Some(ExceptionInfo {
        thread_id: Some(thread_id),
        code,
        address,
        parameters,
    })
}

fn read_comment(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Option<String> {
    if let Some(bytes) = raw_stream(dump, MINIDUMP_STREAM_TYPE::CommentStreamW) {
        let mut units = Vec::with_capacity(bytes.len() / 2);
        let mut index = 0;
        while index + 1 < bytes.len() {
            units.push(u16::from_le_bytes([bytes[index], bytes[index + 1]]));
            index += 2;
        }
        let text = String::from_utf16_lossy(&units);
        let trimmed = text.trim_matches(char::from(0)).trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(bytes) = raw_stream(dump, MINIDUMP_STREAM_TYPE::CommentStreamA) {
        let text = String::from_utf8_lossy(&bytes);
        let trimmed = text.trim_matches(char::from(0)).trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn raw_stream(
    dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>,
    stream: MINIDUMP_STREAM_TYPE,
) -> Option<Vec<u8>> {
    dump.get_raw_stream(stream as u32)
        .ok()
        .map(|bytes| bytes.to_vec())
}

fn read_system(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> SystemFacts {
    let Ok(info) = dump.get_stream::<minidump::MinidumpSystemInfo>() else {
        return SystemFacts {
            os: "Windows".into(),
            version: "未知".into(),
            architecture: "未知".into(),
            cpu: "未知".into(),
            cpu_count: None,
            process_id: read_process_id(dump),
            uptime_seconds: None,
        };
    };
    let architecture = match info.cpu {
        minidump::system_info::Cpu::X86_64 => "x64".into(),
        minidump::system_info::Cpu::X86 => "x86".into(),
        minidump::system_info::Cpu::Arm64 => "ARM64".into(),
        minidump::system_info::Cpu::Arm => "ARM".into(),
        other => format!("{other:?}"),
    };
    let (version, _) = info.os_parts();
    let processors = info.raw.number_of_processors;
    SystemFacts {
        os: format!("{:?}", info.os),
        version,
        architecture,
        cpu: info.cpu_info().unwrap_or_else(|| "未知".into()).into_owned(),
        cpu_count: (processors > 0).then_some(u32::from(processors)),
        process_id: read_process_id(dump),
        uptime_seconds: None,
    }
}

fn read_process_id(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Option<u32> {
    let info = dump.get_stream::<minidump::MinidumpMiscInfo>().ok()?;
    info.raw.process_id().copied()
}

fn read_modules(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Vec<ModuleInfo> {
    let Ok(list) = dump.get_stream::<minidump::MinidumpModuleList>() else {
        return Vec::new();
    };
    list.iter()
        .map(|module| {
            let path = module.code_file().to_string();
            let name = file_name_of(&path);
            ModuleInfo {
                name,
                path,
                base: module.base_address(),
                size: module.size(),
                version: module.version().map(|value| value.to_string()),
                timestamp: None,
            }
        })
        .collect()
}

fn read_unloaded(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Vec<UnloadedInfo> {
    let Ok(list) = dump.get_stream::<minidump::MinidumpUnloadedModuleList>() else {
        return Vec::new();
    };
    list.iter()
        .map(|module| UnloadedInfo {
            name: file_name_of(&module.code_file()),
            base: module.base_address(),
            size: module.size(),
        })
        .collect()
}

fn dump_timestamp(dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>) -> Option<String> {
    let stamp = dump.header.time_date_stamp;
    if stamp == 0 {
        return None;
    }
    chrono::DateTime::<chrono::Utc>::from_timestamp(stamp as i64, 0)
        .map(|time| time.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
}

fn threads_from_json(json: &Value) -> Vec<ThreadInfo> {
    let Some(list) = json.get("threads").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .map(|thread| ThreadInfo {
            id: thread.get("thread_id").and_then(Value::as_u64).unwrap_or(0) as u32,
            name: thread
                .get("thread_name")
                .and_then(Value::as_str)
                .map(str::to_string),
            frames: thread
                .get("frames")
                .and_then(Value::as_array)
                .map(|frames| frames.iter().filter_map(frame_from_json).collect())
                .unwrap_or_default(),
        })
        .collect()
}

fn frame_from_json(value: &Value) -> Option<FrameInfo> {
    let address = parse_hex(value.get("instruction").and_then(Value::as_str).unwrap_or("0"))?;
    let module = value
        .get("module")
        .and_then(Value::as_str)
        .map(file_name_of);
    let module_offset = value
        .get("module_offset")
        .and_then(Value::as_str)
        .and_then(|text| parse_hex(text));
    let function = value
        .get("function")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string);
    let function_offset = function.as_ref().and_then(|_| {
        value
            .get("function_offset")
            .or_else(|| value.get("offset"))
            .and_then(Value::as_str)
            .and_then(parse_hex)
    });
    Some(FrameInfo {
        address,
        module,
        module_offset,
        function,
        function_offset,
        trust: value.get("trust").and_then(Value::as_str).map(str::to_string),
    })
}

fn parse_hex(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(trimmed, 16).ok()
}

fn merge_thread(threads: &mut Vec<ThreadInfo>, scanned: ThreadInfo) {
    if let Some(existing) = threads.iter_mut().find(|thread| thread.id == scanned.id) {
        if existing.frames.is_empty() {
            existing.frames = scanned.frames;
        }
    } else {
        threads.push(scanned);
    }
}

fn scan_crashing_thread(
    dump: &Minidump<'_, impl std::ops::Deref<Target = [u8]>>,
    modules: &[ModuleInfo],
    exception: Option<&ExceptionInfo>,
    pointer_size: usize,
) -> Option<ThreadInfo> {
    let threads = dump.get_stream::<minidump::MinidumpThreadList>().ok()?;
    let system = dump.get_stream::<minidump::MinidumpSystemInfo>().ok()?;
    let memory_list = dump
        .get_stream::<minidump::MinidumpMemoryList>()
        .unwrap_or_else(|_| minidump::MinidumpMemoryList::new());
    let unified = minidump::UnifiedMemoryList::Memory(memory_list);
    let wanted = exception.and_then(|item| item.thread_id);
    let thread = threads
        .threads
        .iter()
        .find(|thread| Some(thread.raw.thread_id) == wanted)
        .or_else(|| threads.threads.first())?;
    let mut frames = Vec::new();
    if let Some(context) = thread.context(&system, None) {
        let ip = context.get_instruction_pointer();
        if let Some(module) = crate::model::module_containing(modules, ip) {
            frames.push(FrameInfo {
                address: ip,
                module: Some(module.name.clone()),
                module_offset: Some(ip - module.base),
                function: None,
                function_offset: None,
                trust: Some("context".into()),
            });
        }
    }
    if let Some(memory) = thread.stack_memory(&unified) {
        let scanned = stack::scan_stack(memory.base_address(), memory.bytes(), modules, pointer_size);
        frames.extend(scanned);
    }
    Some(ThreadInfo {
        id: thread.raw.thread_id,
        name: None,
        frames,
    })
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exception_record() {
        let mut bytes = vec![0u8; 8 + 32 + 8 * 4];
        bytes[0..4].copy_from_slice(&0x2Au32.to_le_bytes());
        let record = &mut bytes[8..];
        record[0..4].copy_from_slice(&0xD1u32.to_le_bytes());
        record[16..24].copy_from_slice(&0xFFFF_F800_0000_1000u64.to_le_bytes());
        record[24..28].copy_from_slice(&4u32.to_le_bytes());
        for (index, value) in [1u64, 2, 3, 4].into_iter().enumerate() {
            let start = 32 + index * 8;
            record[start..start + 8].copy_from_slice(&value.to_le_bytes());
        }
        let parsed = parse_exception_stream(&bytes).unwrap();
        assert_eq!(parsed.thread_id, Some(0x2A));
        assert_eq!(parsed.code, 0xD1);
        assert_eq!(parsed.parameters, vec![1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn analyzes_synthetic_kernel_dump() {
        let dir = std::env::temp_dir().join(format!("dmp-analyzer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("MEMORY.DMP");
        let mut data = vec![0u8; 0x100];
        data[0..4].copy_from_slice(b"PAGE");
        data[4..8].copy_from_slice(b"DU64");
        data[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
        data[0x34..0x38].copy_from_slice(&8u32.to_le_bytes());
        data[0x38..0x3C].copy_from_slice(&0xD1u32.to_le_bytes());
        data[0x40..0x48].copy_from_slice(&0x1000u64.to_le_bytes());
        data[0x48..0x50].copy_from_slice(&2u64.to_le_bytes());
        data[0x50..0x58].copy_from_slice(&1u64.to_le_bytes());
        data[0x58..0x60].copy_from_slice(&0xFFFF_F800_1234_5678u64.to_le_bytes());
        data[0x60..0x6B].copy_from_slice(b"10.0.22621\0");
        std::fs::write(&path, &data).unwrap();

        let report = analyze_path(&path, &[]).await.unwrap();
        assert_eq!(report.dump_kind, "kernel-dump");
        assert_eq!(report.crash.as_ref().unwrap().code, 0xD1);
        assert_eq!(report.summary.title, "DRIVER_IRQL_NOT_LESS_OR_EQUAL");
        assert!(report.summary.headline.contains("IRQL"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_unknown_file() {
        let path = std::env::temp_dir().join(format!("dmp-analyzer-bad-{}.bin", std::process::id()));
        std::fs::write(&path, b"this is not a dump file at all").unwrap();
        let error = analyze_path(&path, &[]).await.unwrap_err();
        assert!(error.to_string().contains("无法识别"));
        let _ = std::fs::remove_file(&path);
    }
}
