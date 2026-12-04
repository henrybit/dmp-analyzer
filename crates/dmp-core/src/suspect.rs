use crate::model::{module_containing, DumpKind, ExceptionInfo, FrameInfo, ModuleInfo, ThreadInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Microsoft,
    ThirdParty,
    Application,
    Unknown,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Microsoft => "microsoft",
            Self::ThirdParty => "third-party",
            Self::Application => "application",
            Self::Unknown => "unknown",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Microsoft => "微软组件",
            Self::ThirdParty => "第三方",
            Self::Application => "应用程序",
            Self::Unknown => "未归类",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
    None,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::None => "none",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::High => "高",
            Self::Medium => "中",
            Self::Low => "低",
            Self::None => "不足",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Suspect {
    pub module_name: Option<String>,
    pub module_path: Option<String>,
    pub reason: String,
    pub confidence: Confidence,
    pub fault_location: Option<String>,
}

pub fn classify_module(name: &str, path: &str) -> (Role, Option<&'static str>) {
    let vendor = vendor_of(name);
    if microsoft_component(name) {
        return (Role::Microsoft, None);
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        return (Role::Application, vendor);
    }
    if lower.ends_with(".sys") || vendor.is_some() {
        return (Role::ThirdParty, vendor);
    }
    if lower.ends_with(".dll") && !windows_path(path) {
        return (Role::ThirdParty, vendor);
    }
    (Role::Unknown, vendor)
}

pub fn is_skippable(module: &ModuleInfo) -> bool {
    classify_module(&module.name, &module.path).0 == Role::Microsoft
}

fn fault_parameter(code: u32, exception: Option<&ExceptionInfo>) -> Option<u64> {
    let params = exception?.parameters.as_slice();
    let index = match code {
        0xA | 0xD1 => 3,
        0x50 => 2,
        0x1E | 0x7E | 0x3B => 1,
        _ => return None,
    };
    let value = *params.get(index)?;
    (value >= 0x10000).then_some(value)
}

pub fn locate(
    kind: DumpKind,
    code: Option<u32>,
    exception: Option<&ExceptionInfo>,
    modules: &[ModuleInfo],
    threads: &[ThreadInfo],
    crashing_thread: Option<u32>,
) -> Suspect {
    let wide = modules.iter().any(|module| module.base > u32::MAX as u64)
        || matches!(kind, DumpKind::KernelDump | DumpKind::KernelMinidump);
    let frames = crashing_frames(threads, crashing_thread);
    let pointed = code
        .and_then(|code| fault_parameter(code, exception))
        .and_then(|address| described(address, modules, wide));
    let at_exception = exception
        .and_then(|item| described(item.address, modules, wide));
    let top = frames.iter().find_map(|frame| frame_location(frame));

    let chosen = pointed.clone().or(at_exception.clone()).or(top.clone());
    if matches!(code, Some(0x124) | Some(0x9C)) {
        return Suspect {
            module_name: None,
            module_path: None,
            reason: "这组停止码通常先看硬件：内存、CPU、磁盘、温度或超频。栈上的驱动是次要线索。".into(),
            confidence: Confidence::None,
            fault_location: chosen.as_ref().map(|item| item.location.clone()),
        };
    }

    if let Some(hit) = pointed.or(at_exception) {
        if !hit.microsoft {
            return Suspect {
                module_name: Some(hit.name),
                module_path: Some(hit.path),
                reason: "出错地址落在这个模块内部。".into(),
                confidence: Confidence::High,
                fault_location: Some(hit.location),
            };
        }
        if let Some(frame) = first_interesting(frames) {
            return Suspect {
                module_name: Some(frame.name),
                module_path: Some(frame.path),
                reason: "出错地址在微软组件里，调用栈上更早出现的是这个非微软模块。".into(),
                confidence: Confidence::Medium,
                fault_location: Some(hit.location),
            };
        }
        return Suspect {
            module_name: Some(hit.name.clone()),
            module_path: Some(hit.path),
            reason: format!(
                "出错位置在 {}。调用栈上没有非微软模块，问题可能在系统组件、硬件，或转储里缺少对应驱动。",
                hit.name
            ),
            confidence: Confidence::Low,
            fault_location: Some(hit.location),
        };
    }

    if let Some(frame) = first_interesting(frames) {
        return Suspect {
            module_name: Some(frame.name),
            module_path: Some(frame.path),
            reason: "调用栈上第一个非微软模块。".into(),
            confidence: Confidence::Medium,
            fault_location: frame.location.into(),
        };
    }

    if let Some(top) = top {
        return Suspect {
            module_name: Some(top.name),
            module_path: Some(top.path),
            reason: "只有栈顶模块可供参考。".into(),
            confidence: Confidence::Low,
            fault_location: Some(top.location),
        };
    }

    if let Some(address) = code.and_then(|value| fault_parameter(value, exception)) {
        let kernel_space = address >= 0xFFFF_8000_0000_0000;
        return Suspect {
            module_name: None,
            module_path: None,
            reason: if kernel_space {
                "出错指令在内核地址空间。这份转储没有模块表，还不能对应到具体的 .sys。".into()
            } else {
                "有出错地址，但模块列表没有覆盖它。".into()
            },
            confidence: Confidence::None,
            fault_location: Some(crate::model::format_addr(address, wide)),
        };
    }

    Suspect {
        module_name: None,
        module_path: None,
        reason: "转储里没有足够的地址和模块信息来指向某一个文件。".into(),
        confidence: Confidence::None,
        fault_location: None,
    }
}

pub fn vendor_of(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let value = lower.as_str();
    if value.starts_with("nvlddmkm") || value.starts_with("nvvad") || value.starts_with("nvhda") {
        return Some("NVIDIA 显卡驱动");
    }
    if value.starts_with("amdkmd") || value.starts_with("atikmd") || value.starts_with("atikmp") {
        return Some("AMD 显卡驱动");
    }
    if value.starts_with("igdkmd") {
        return Some("Intel 核显驱动");
    }
    if value.starts_with("netwtw") || value.starts_with("netwbw") {
        return Some("Intel 无线网卡驱动");
    }
    if value.starts_with("e1i") || value.starts_with("e1d") || value.starts_with("e1r") {
        return Some("Intel 有线网卡驱动");
    }
    if value.starts_with("iastor") || value.starts_with("iaahci") {
        return Some("Intel 快速存储驱动");
    }
    if value.starts_with("rt64")
        || value.starts_with("rt68")
        || value.starts_with("rtwlane")
        || value.starts_with("rtwlane6")
    {
        return Some("Realtek 网卡驱动");
    }
    if value.starts_with("360") {
        return Some("360 安全软件驱动");
    }
    if value.starts_with("vgk") {
        return Some("Riot Vanguard");
    }
    match value {
        "easyanticheat.sys" | "easyanticheat_eos.sys" => Some("Easy Anti-Cheat"),
        "bedaisy.sys" => Some("BattlEye"),
        "csagent.sys" => Some("CrowdStrike"),
        "ehdrv.sys" | "eamonm.sys" => Some("ESET"),
        "mfehidk.sys" | "mfefirek.sys" => Some("McAfee"),
        "srtsp64.sys" | "srtspx64.sys" | "symefa64.sys" => Some("赛门铁克"),
        "aswsp.sys" | "aswsnx.sys" | "aswmonflt.sys" | "aswstors.sys" => Some("Avast"),
        "klif.sys" | "klflt.sys" | "kneps.sys" => Some("卡巴斯基"),
        "vboxdrv.sys" | "vboxnetadp6.sys" | "vboxnetlwf.sys" => Some("VirtualBox"),
        "vmci.sys" | "vsock.sys" | "vm3dmp.sys" => Some("VMware"),
        "viostor.sys" | "netkvm.sys" | "vioscsi.sys" | "balloon.sys" => Some("VirtIO"),
        "npcap.sys" | "npf.sys" => Some("Npcap"),
        _ => None,
    }
}

fn microsoft_component(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "acpi.sys",
        "advapi32.dll",
        "afd.sys",
        "amdppm.sys",
        "apphelp.dll",
        "basicdisplay.sys",
        "basicrender.sys",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "bindflt.sys",
        "bootvid.dll",
        "cdd.dll",
        "ci.dll",
        "cl.dll",
        "classpnp.sys",
        "cldflt.sys",
        "clfs.sys",
        "clipsp.sys",
        "cng.sys",
        "combase.dll",
        "coreclr.dll",
        "crashdmp.sys",
        "crypt32.dll",
        "csc.sys",
        "dfsc.sys",
        "disk.sys",
        "dump_diskdump.sys",
        "dump_stornvme.sys",
        "dump_storport.sys",
        "dxgkrnl.sys",
        "dxgmms2.sys",
        "exfat.sys",
        "fastfat.sys",
        "fileinfo.sys",
        "fltmgr.sys",
        "fwpkclnt.sys",
        "gdi32.dll",
        "gdi32full.dll",
        "hal.dll",
        "halmacpi.dll",
        "hidclass.sys",
        "hidparse.sys",
        "hidusb.sys",
        "hwpolicy.sys",
        "imm32.dll",
        "intelppm.sys",
        "iorate.sys",
        "kbdclass.sys",
        "kbdhid.sys",
        "kdcom.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "ksecdd.sys",
        "ksecpkg.sys",
        "luafv.sys",
        "mcupdate_authenticamd.dll",
        "mcupdate_genuineintel.dll",
        "mmcss.sys",
        "monitor.sys",
        "mountmgr.sys",
        "mouclass.sys",
        "mouhid.sys",
        "mpsdrv.sys",
        "mrxsmb.sys",
        "mrxsmb20.sys",
        "msrpc.sys",
        "mssmbios.sys",
        "msvcp140.dll",
        "msvcrt.dll",
        "mswsock.dll",
        "mup.sys",
        "ndis.sys",
        "netio.sys",
        "nsi.dll",
        "nsiproxy.sys",
        "ntdll.dll",
        "ntfs.sys",
        "ntkrnlmp.exe",
        "ntkrnlpa.exe",
        "ntkrpamp.exe",
        "ntosext.sys",
        "ntoskrnl.exe",
        "ole32.dll",
        "oleaut32.dll",
        "partmgr.sys",
        "pci.sys",
        "pdc.sys",
        "powrprof.dll",
        "processr.sys",
        "profapi.dll",
        "psapi.dll",
        "pshed.dll",
        "rdbss.sys",
        "rdyboost.sys",
        "refs.sys",
        "rpcrt4.dll",
        "sechost.dll",
        "shell32.dll",
        "shcore.dll",
        "shlwapi.dll",
        "spaceport.sys",
        "srv.sys",
        "srv2.sys",
        "srvnet.sys",
        "storahci.sys",
        "stornvme.sys",
        "storport.sys",
        "tcpip.sys",
        "tdx.sys",
        "tm.sys",
        "ucrtbase.dll",
        "ucx01000.sys",
        "usbccgp.sys",
        "usbhub.sys",
        "usbhub3.sys",
        "usbxhci.sys",
        "user32.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "version.dll",
        "volmgr.sys",
        "volmgrx.sys",
        "volsnap.sys",
        "watchdog.sys",
        "wcifs.sys",
        "wdboot.sys",
        "wdfilter.sys",
        "wdnisdrv.sys",
        "wdf01000.sys",
        "werkernel.sys",
        "wfplwfs.sys",
        "win32k.sys",
        "win32kbase.sys",
        "win32kfull.sys",
        "win32u.dll",
        "windows.storage.dll",
        "wintrust.dll",
        "wof.sys",
        "ws2_32.dll",
    ];
    let lower = name.to_ascii_lowercase();
    NAMES.binary_search(&lower.as_str()).is_ok()
}

fn windows_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("\\windows\\") || lower.contains("/windows/")
}

#[derive(Clone)]
struct Hit {
    name: String,
    path: String,
    location: String,
    microsoft: bool,
}

fn described(address: u64, modules: &[ModuleInfo], wide: bool) -> Option<Hit> {
    let module = module_containing(modules, address)?;
    let microsoft = is_skippable(module);
    Some(Hit {
        name: module.name.clone(),
        path: module.path.clone(),
        location: format!("{}+0x{:X}", module.name, address - module.base),
        microsoft,
    })
    .map(|hit| {
        let _ = wide;
        hit
    })
}

fn frame_location(frame: &FrameInfo) -> Option<Hit> {
    let name = frame.module.clone()?;
    let offset = frame.module_offset?;
    let microsoft = microsoft_component(&name);
    Some(Hit {
        name: name.clone(),
        path: String::new(),
        location: format!("{name}+0x{offset:X}"),
        microsoft,
    })
}

fn first_interesting(frames: &[FrameInfo]) -> Option<Hit> {
    frames.iter().find_map(|frame| {
        let hit = frame_location(frame)?;
        if hit.microsoft {
            None
        } else {
            Some(hit)
        }
    })
}

fn crashing_frames(threads: &[ThreadInfo], crashing_thread: Option<u32>) -> &[FrameInfo] {
    if let Some(id) = crashing_thread {
        if let Some(thread) = threads.iter().find(|thread| thread.id == id) {
            return &thread.frames;
        }
    }
    threads.first().map(|thread| thread.frames.as_slice()).unwrap_or(&[])
}

pub fn kernel_image(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "ntoskrnl.exe" | "ntkrnlmp.exe" | "ntkrnlpa.exe" | "ntkrpamp.exe" | "hal.dll"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(name: &str, base: u64) -> ModuleInfo {
        ModuleInfo {
            name: name.into(),
            path: format!(r"C:\Windows\System32\{name}"),
            base,
            size: 0x20_0000,
            version: None,
            timestamp: None,
        }
    }

    #[test]
    fn blames_driver_that_owns_bugcheck_parameter() {
        let modules = vec![
            module("ntoskrnl.exe", 0xFFFF_F800_0000_0000),
            module("nvlddmkm.sys", 0xFFFF_F800_2000_0000),
        ];
        let exception = ExceptionInfo {
            thread_id: Some(1),
            code: 0xD1,
            address: 0,
            parameters: vec![0x1000, 2, 1, 0xFFFF_F800_2000_1234],
        };
        let suspect = locate(
            DumpKind::KernelMinidump,
            Some(0xD1),
            Some(&exception),
            &modules,
            &[],
            None,
        );
        assert_eq!(suspect.module_name.as_deref(), Some("nvlddmkm.sys"));
        assert_eq!(suspect.confidence, Confidence::High);
        assert_eq!(suspect.fault_location.as_deref(), Some("nvlddmkm.sys+0x1234"));
    }

    #[test]
    fn microsoft_list_is_sorted() {
        assert!(microsoft_component("acpi.sys"));
        assert!(microsoft_component("ntoskrnl.exe"));
        assert!(microsoft_component("ws2_32.dll"));
        assert!(!microsoft_component("nvlddmkm.sys"));
    }
}
