use chrono::{DateTime, Local, Utc};
use serde::Serialize;

use crate::bugcheck;
use crate::model::{
    file_name_of, format_addr, format_size, format_uptime, DumpKind, Facts, ModuleInfo, ThreadInfo,
};
use crate::suspect::{self, classify_module, Confidence, Role, Suspect};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub file_name: String,
    pub file_path: String,
    pub file_size: u64,
    pub file_size_label: String,
    pub format: String,
    pub dump_kind: String,
    pub dump_kind_label: String,
    pub generated_at: String,
    pub crash_time: Option<String>,
    pub summary: Summary,
    pub crash: Option<Crash>,
    pub suggestions: Vec<String>,
    pub system: SystemReport,
    pub threads: Vec<ThreadReport>,
    pub crashing_thread_id: Option<u32>,
    pub modules: Vec<ModuleReport>,
    pub unloaded_modules: Vec<UnloadedReport>,
    pub comment: Option<String>,
    pub warnings: Vec<String>,
    pub sample: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub title: String,
    pub code: String,
    pub headline: String,
    pub likely_module: Option<String>,
    pub likely_module_path: Option<String>,
    pub likely_reason: String,
    pub confidence: String,
    pub confidence_label: String,
    pub fault_location: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Crash {
    pub code: u32,
    pub code_hex: String,
    pub name: String,
    pub description: String,
    pub parameters: Vec<Parameter>,
    pub exception_address: Option<String>,
    pub instruction: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Parameter {
    pub name: String,
    pub value: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemReport {
    pub os: String,
    pub version: String,
    pub architecture: String,
    pub cpu: String,
    pub cpu_count: Option<u32>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub uptime: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadReport {
    pub id: u32,
    pub name: Option<String>,
    pub crashing: bool,
    pub frames: Vec<FrameReport>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameReport {
    pub index: u32,
    pub address: String,
    pub symbol: String,
    pub module: Option<String>,
    pub trust: String,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleReport {
    pub name: String,
    pub path: String,
    pub base: String,
    pub end: String,
    pub size: String,
    pub version: String,
    pub timestamp: String,
    pub role: String,
    pub role_label: String,
    pub vendor: Option<String>,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnloadedReport {
    pub name: String,
    pub base: String,
    pub size: String,
}

pub fn assemble(facts: Facts) -> Report {
    let wide = facts.system.architecture.contains("64")
        || facts.modules.iter().any(|module| module.base > u32::MAX as u64);
    let kernel = !matches!(facts.kind, DumpKind::UserMinidump);
    let code = facts.exception.as_ref().map(|item| item.code);
    let crashing_thread = facts.exception.as_ref().and_then(|item| item.thread_id);
    let mut suspect = suspect::locate(
        facts.kind,
        code,
        facts.exception.as_ref(),
        &facts.modules,
        &facts.threads,
        crashing_thread,
    );
    if let Some(comment) = &facts.comment {
        apply_comment_hint(comment, &mut suspect);
    }

    let explained = facts.exception.as_ref().map(|exception| {
        let params = exception.parameters.as_slice();
        if kernel {
            bugcheck::explain_kernel(exception.code, params, &facts.modules, wide, &suspect)
        } else {
            bugcheck::explain_user(exception.code, params, &facts.modules, wide, &suspect)
        }
    });

    let warnings = facts.warnings.clone();
    let (title, code_text, headline, description, parameters) = match &explained {
        Some(item) => (
            display_name(&item.name, facts.comment.as_deref()),
            code.map(|value| bugcheck::code_hex(value, kernel))
                .unwrap_or_else(|| "—".into()),
            item.headline.clone(),
            item.description.clone(),
            item.parameters.clone(),
        ),
        None => (
            "没有异常记录".into(),
            "—".into(),
            "转储里没有可读的异常或停止码。".into(),
            "文件可能被截断，或这是一次没有崩溃上下文的手动转储。".into(),
            Vec::new(),
        ),
    };

    if suspect.module_path.as_deref().unwrap_or("").is_empty() {
        if let Some(name) = &suspect.module_name {
            suspect.module_path = facts
                .modules
                .iter()
                .find(|module| module.name.eq_ignore_ascii_case(name))
                .map(|module| module.path.clone());
        }
    }

    let suggestions = explained
        .as_ref()
        .map(|item| item.suggestions.clone())
        .unwrap_or_else(|| vec!["把原始转储交给产生它的程序的开发者，或换一份同一次崩溃的小内存转储。".into()]);

    let suspicious_name = suspect.module_name.clone();
    let threads = facts
        .threads
        .iter()
        .take(64)
        .map(|thread| thread_report(thread, crashing_thread, suspicious_name.as_deref(), wide))
        .collect::<Vec<_>>();
    let modules = facts
        .modules
        .iter()
        .map(|module| module_report(module, suspicious_name.as_deref(), wide))
        .collect::<Vec<_>>();

    Report {
        file_name: if facts.file_name.is_empty() {
            file_name_of(&facts.file_path)
        } else {
            facts.file_name
        },
        file_path: facts.file_path,
        file_size: facts.file_size,
        file_size_label: format_size(facts.file_size),
        format: facts.format.to_string(),
        dump_kind: facts.kind.as_str().to_string(),
        dump_kind_label: facts.kind.label().to_string(),
        generated_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        crash_time: facts.crash_time,
        summary: Summary {
            title,
            code: code_text.clone(),
            headline,
            likely_module: suspect.module_name,
            likely_module_path: suspect.module_path,
            likely_reason: suspect.reason,
            confidence: suspect.confidence.as_str().to_string(),
            confidence_label: suspect.confidence.label().to_string(),
            fault_location: suspect.fault_location,
        },
        crash: facts.exception.as_ref().map(|exception| Crash {
            code: exception.code,
            code_hex: code_text,
            name: explained.as_ref().map(|item| item.name.clone()).unwrap_or_default(),
            description,
            parameters: parameters
                .into_iter()
                .map(|item| Parameter {
                    name: item.name,
                    value: item.value,
                    detail: item.detail,
                })
                .collect(),
            exception_address: (exception.address >= 0x10000).then(|| format_addr(exception.address, wide)),
            instruction: facts.instruction.clone(),
        }),
        suggestions,
        system: SystemReport {
            os: facts.system.os,
            version: facts.system.version,
            architecture: facts.system.architecture,
            cpu: facts.system.cpu,
            cpu_count: facts.system.cpu_count,
            process_id: facts.system.process_id,
            process_name: process_name(&facts.modules, facts.kind),
            uptime: facts.system.uptime_seconds.map(format_uptime),
        },
        threads,
        crashing_thread_id: crashing_thread,
        modules,
        unloaded_modules: facts
            .unloaded
            .into_iter()
            .map(|item| UnloadedReport {
                name: item.name,
                base: format_addr(item.base, wide),
                size: format_size(item.size),
            })
            .collect(),
        comment: facts.comment,
        warnings,
        sample: false,
    }
}

fn display_name(name: &str, comment: Option<&str>) -> String {
    if name.starts_with("BUGCHECK_") {
        if let Some(comment) = comment {
            if let Some(found) = bugcheck_token(comment) {
                return found;
            }
        }
    }
    name.to_string()
}

fn bugcheck_token(comment: &str) -> Option<String> {
    comment
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .find(|token| {
            token.len() >= 8
                && token.contains('_')
                && token
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        })
        .map(|token| token.to_string())
}

fn apply_comment_hint(comment: &str, suspect: &mut Suspect) {
    if !matches!(suspect.confidence, Confidence::Low | Confidence::None) {
        return;
    }
    let marker = "probably caused by";
    let lower = comment.to_ascii_lowercase();
    let Some(index) = lower.find(marker) else {
        return;
    };
    let rest = comment[index + marker.len()..].trim_start_matches(|ch: char| ch == ':' || ch.is_whitespace());
    let Some(token) = rest.split_whitespace().next() else {
        return;
    };
    let name = token.trim_matches(|ch: char| matches!(ch, ':' | '.' | ',' | ';'));
    if name.is_empty() {
        return;
    }
    suspect.module_name = Some(name.to_string());
    suspect.reason = "转储注释里的 Probably caused by。".into();
    suspect.confidence = Confidence::Medium;
}

fn process_name(modules: &[ModuleInfo], kind: DumpKind) -> Option<String> {
    if !matches!(kind, DumpKind::UserMinidump) {
        return None;
    }
    modules
        .iter()
        .find(|module| {
            module.name.to_ascii_lowercase().ends_with(".exe")
                && classify_module(&module.name, &module.path).0 != Role::Microsoft
        })
        .or_else(|| {
            modules
                .iter()
                .find(|module| module.name.to_ascii_lowercase().ends_with(".exe"))
        })
        .map(|module| module.name.clone())
}

fn thread_report(thread: &ThreadInfo, crashing: Option<u32>, suspect: Option<&str>, wide: bool) -> ThreadReport {
    let is_crashing = crashing == Some(thread.id) || (crashing.is_none() && false);
    ThreadReport {
        id: thread.id,
        name: thread.name.clone(),
        crashing: crashing.map(|id| id == thread.id).unwrap_or(false) || is_crashing,
        frames: thread
            .frames
            .iter()
            .take(80)
            .enumerate()
            .map(|(index, frame)| {
                let module = frame.module.clone();
                let suspicious = module
                    .as_deref()
                    .zip(suspect)
                    .is_some_and(|(name, suspect)| name.eq_ignore_ascii_case(suspect));
                FrameReport {
                    index: index as u32,
                    address: format_addr(frame.address, wide),
                    symbol: frame_symbol(frame),
                    module,
                    trust: trust_label(frame.trust.as_deref()),
                    suspicious,
                }
            })
            .collect(),
    }
}

fn frame_symbol(frame: &crate::model::FrameInfo) -> String {
    match (&frame.module, &frame.function, frame.function_offset, frame.module_offset) {
        (Some(module), Some(function), Some(offset), _) => format!("{module}!{function}+0x{offset:X}"),
        (Some(module), Some(function), None, _) => format!("{module}!{function}"),
        (Some(module), None, _, Some(offset)) => format!("{module}+0x{offset:X}"),
        (Some(module), None, _, None) => module.clone(),
        _ => format_addr(frame.address, true),
    }
}

fn trust_label(trust: Option<&str>) -> String {
    match trust.unwrap_or("").to_ascii_lowercase().as_str() {
        "context" => "异常现场".into(),
        "cfi" => "调用帧信息".into(),
        "framepointer" | "frame_pointer" | "fp" => "帧指针".into(),
        "scan" => "栈扫描".into(),
        "prewalked" | "contextframe" => "转储提供".into(),
        "" => "—".into(),
        other => other.to_string(),
    }
}

fn module_report(module: &ModuleInfo, suspect: Option<&str>, wide: bool) -> ModuleReport {
    let (role, vendor) = classify_module(&module.name, &module.path);
    let suspicious = suspect.is_some_and(|name| module.name.eq_ignore_ascii_case(name));
    ModuleReport {
        name: module.name.clone(),
        path: module.path.clone(),
        base: format_addr(module.base, wide),
        end: format_addr(module.base.saturating_add(module.size), wide),
        size: format_size(module.size),
        version: module.version.clone().unwrap_or_else(|| "—".into()),
        timestamp: module
            .timestamp
            .and_then(|stamp| DateTime::<Utc>::from_timestamp(stamp as i64, 0))
            .map(|time| time.with_timezone(&Local).format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "—".into()),
        role: role.as_str().into(),
        role_label: role.label().into(),
        vendor: vendor.map(str::to_string),
        suspicious,
    }
}
