use std::path::Path;

use crate::model::{DumpKind, ExceptionInfo, Facts, SystemFacts};

/// `DUMP_HEADER64` fields we can read without walking kernel memory.
///
/// Layout used by Windows 64-bit full and kernel dumps (`PAGE` + `DU64`):
/// bugcheck code at `0x38`, parameters at `0x40`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelHeader {
    pub bits: u8,
    pub major: u32,
    pub minor: u32,
    pub machine: u32,
    pub processors: u32,
    pub bugcheck: u32,
    pub parameters: [u64; 4],
    pub version_user: String,
}

pub fn sniff(prefix: &[u8]) -> Option<DumpKindHint> {
    if prefix.len() >= 4 && prefix.starts_with(b"MDMP") {
        return Some(DumpKindHint::Minidump);
    }
    if prefix.len() >= 8 && prefix.starts_with(b"PAGE") {
        if &prefix[4..8] == b"DU64" {
            return Some(DumpKindHint::Kernel64);
        }
        if &prefix[4..8] == b"DUMP" {
            return Some(DumpKindHint::Kernel32);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpKindHint {
    Minidump,
    Kernel64,
    Kernel32,
}

pub fn parse_header(bytes: &[u8], bits: u8) -> Result<KernelHeader, String> {
    if bits == 64 {
        if bytes.len() < 0x80 {
            return Err("64 位内核转储头不完整".into());
        }
        Ok(KernelHeader {
            bits: 64,
            major: read_u32(bytes, 0x08),
            minor: read_u32(bytes, 0x0C),
            machine: read_u32(bytes, 0x30),
            processors: read_u32(bytes, 0x34),
            bugcheck: read_u32(bytes, 0x38),
            parameters: [
                read_u64(bytes, 0x40),
                read_u64(bytes, 0x48),
                read_u64(bytes, 0x50),
                read_u64(bytes, 0x58),
            ],
            version_user: read_cstr(&bytes[0x60..0x80]),
        })
    } else {
        if bytes.len() < 0x5C {
            return Err("32 位内核转储头不完整".into());
        }
        Ok(KernelHeader {
            bits: 32,
            major: read_u32(bytes, 0x08),
            minor: read_u32(bytes, 0x0C),
            machine: read_u32(bytes, 0x20),
            processors: read_u32(bytes, 0x24),
            bugcheck: read_u32(bytes, 0x28),
            parameters: [
                read_u32(bytes, 0x2C) as u64,
                read_u32(bytes, 0x30) as u64,
                read_u32(bytes, 0x34) as u64,
                read_u32(bytes, 0x38) as u64,
            ],
            version_user: read_cstr(&bytes[0x3C..(0x3C + 32).min(bytes.len())]),
        })
    }
}

pub fn facts_from_header(path: &Path, file_size: u64, header: KernelHeader) -> Facts {
    let wide = header.bits == 64;
    let architecture = match header.machine {
        0x8664 => "x64".to_string(),
        0x014C => "x86".to_string(),
        0xAA64 => "ARM64".to_string(),
        other if other == 0 => {
            if wide {
                "x64".to_string()
            } else {
                "x86".to_string()
            }
        }
        other => format!("机器类型 0x{other:X}"),
    };
    let version = display_version(&header);
    let path_text = path.display().to_string();
    Facts {
        file_name: crate::model::file_name_of(&path_text),
        file_path: path_text,
        file_size,
        format: "kernel-dump",
        kind: DumpKind::KernelDump,
        crash_time: None,
        exception: Some(ExceptionInfo {
            thread_id: None,
            code: header.bugcheck,
            address: 0,
            parameters: header.parameters.to_vec(),
        }),
        system: SystemFacts {
            os: "Windows".to_string(),
            version,
            architecture,
            cpu: format!("{} 位内核", header.bits),
            cpu_count: (header.processors > 0).then_some(header.processors),
            process_id: None,
            uptime_seconds: None,
        },
        threads: Vec::new(),
        modules: Vec::new(),
        unloaded: Vec::new(),
        comment: None,
        instruction: None,
        warnings: vec![
            "这是完整内存转储或内核内存转储。停止码和 4 个参数来自文件头。驱动列表和调用栈保存在转储内存里，需要内核符号才能继续展开。".into(),
            "若要直接看到可疑驱动，请分析同一次崩溃生成的小内存转储，通常在 C:\\Windows\\Minidump。".into(),
        ],
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap_or([0; 8]))
}

fn display_version(header: &KernelHeader) -> String {
    let text = header.version_user.trim();
    let looks_like_version = !text.is_empty()
        && text
            .chars()
            .all(|ch| ch.is_ascii_digit() || ch == '.' || ch == ' ')
        && text.chars().any(|ch| ch.is_ascii_digit());
    if looks_like_version {
        text.to_string()
    } else if header.major > 0 || header.minor > 0 {
        format!("{}.{}", header.major, header.minor)
    } else {
        "未知".into()
    }
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]);
    text.chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn read_prefix(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; max];
    let read = file.read(&mut buf)?;
    buf.truncate(read);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_signatures() {
        assert_eq!(sniff(b"MDMP...."), Some(DumpKindHint::Minidump));
        let mut header = [0u8; 8];
        header[0..4].copy_from_slice(b"PAGE");
        header[4..8].copy_from_slice(b"DU64");
        assert_eq!(sniff(&header), Some(DumpKindHint::Kernel64));
        header[4..8].copy_from_slice(b"DUMP");
        assert_eq!(sniff(&header), Some(DumpKindHint::Kernel32));
        assert_eq!(sniff(b"not a dump"), None);
    }

    #[test]
    fn reads_bugcheck_from_64_bit_header() {
        let mut bytes = vec![0u8; 0x100];
        bytes[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
        bytes[0x0C..0x10].copy_from_slice(&22621u32.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes());
        bytes[0x34..0x38].copy_from_slice(&16u32.to_le_bytes());
        bytes[0x38..0x3C].copy_from_slice(&0x50u32.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x1111u64.to_le_bytes());
        bytes[0x48..0x50].copy_from_slice(&1u64.to_le_bytes());
        bytes[0x50..0x58].copy_from_slice(&0x2222u64.to_le_bytes());
        bytes[0x58..0x60].copy_from_slice(&0u64.to_le_bytes());
        bytes[0x60..0x6B].copy_from_slice(b"10.0.22621\0");

        let header = parse_header(&bytes, 64).unwrap();
        assert_eq!(header.bugcheck, 0x50);
        assert_eq!(header.parameters, [0x1111, 1, 0x2222, 0]);
        assert_eq!(header.processors, 16);
        assert_eq!(header.machine, 0x8664);
        assert_eq!(header.version_user, "10.0.22621");
        assert_eq!(display_version(&header), "10.0.22621");

        bytes[0x60..0x80].copy_from_slice(b"PAGEPAGEPAGEPAGEPAGEPAGEPAGEPAGE");
        let filled = parse_header(&bytes, 64).unwrap();
        assert_eq!(display_version(&filled), "15.22621");
    }
}
