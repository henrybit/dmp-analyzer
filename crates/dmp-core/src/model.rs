#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpKind {
    KernelMinidump,
    KernelDump,
    UserMinidump,
}

impl DumpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelMinidump => "kernel-minidump",
            Self::KernelDump => "kernel-dump",
            Self::UserMinidump => "user-minidump",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::KernelMinidump => "蓝屏小内存转储",
            Self::KernelDump => "内核内存转储",
            Self::UserMinidump => "应用崩溃转储",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub version: Option<String>,
    pub timestamp: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct FrameInfo {
    pub address: u64,
    pub module: Option<String>,
    pub module_offset: Option<u64>,
    pub function: Option<String>,
    pub function_offset: Option<u64>,
    pub trust: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ThreadInfo {
    pub id: u32,
    pub name: Option<String>,
    pub frames: Vec<FrameInfo>,
}

#[derive(Debug, Clone)]
pub struct ExceptionInfo {
    pub thread_id: Option<u32>,
    pub code: u32,
    pub address: u64,
    pub parameters: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct SystemFacts {
    pub os: String,
    pub version: String,
    pub architecture: String,
    pub cpu: String,
    pub cpu_count: Option<u32>,
    pub process_id: Option<u32>,
    pub uptime_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct UnloadedInfo {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

/// Everything the report builder needs, independent of which parser produced it.
#[derive(Debug, Clone)]
pub struct Facts {
    pub file_name: String,
    pub file_path: String,
    pub file_size: u64,
    pub format: &'static str,
    pub kind: DumpKind,
    pub crash_time: Option<String>,
    pub exception: Option<ExceptionInfo>,
    pub system: SystemFacts,
    pub threads: Vec<ThreadInfo>,
    pub modules: Vec<ModuleInfo>,
    pub unloaded: Vec<UnloadedInfo>,
    pub comment: Option<String>,
    pub instruction: Option<String>,
    pub warnings: Vec<String>,
}

pub fn file_name_of(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|part| !part.is_empty())
        .unwrap_or(path)
        .to_string()
}

pub fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= GB {
        format!("{:.2} GB", bytes / GB)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes / MB)
    } else if bytes >= KB {
        format!("{:.0} KB", bytes / KB)
    } else {
        format!("{bytes:.0} B")
    }
}

pub fn format_addr(value: u64, wide: bool) -> String {
    if wide {
        format!("0x{value:016X}")
    } else {
        format!("0x{value:08X}")
    }
}

pub fn module_containing(modules: &[ModuleInfo], address: u64) -> Option<&ModuleInfo> {
    if address < 0x10000 {
        return None;
    }
    modules.iter().find(|module| {
        module.size > 0 && address >= module.base && address < module.base.saturating_add(module.size)
    })
}

pub fn format_location(modules: &[ModuleInfo], address: u64, wide: bool) -> String {
    match module_containing(modules, address) {
        Some(module) => format!(
            "{}  {}+0x{:X}",
            format_addr(address, wide),
            module.name,
            address - module.base
        ),
        None => format_addr(address, wide),
    }
}

pub fn format_uptime(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours} 小时 {minutes} 分")
    } else if minutes > 0 {
        format!("{minutes} 分 {secs} 秒")
    } else {
        format!("{secs} 秒")
    }
}
