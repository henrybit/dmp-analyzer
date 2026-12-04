use crate::model::{format_addr, format_location, ModuleInfo};
use crate::suspect::{vendor_of, Suspect};

#[derive(Debug, Clone)]
pub struct Explained {
    pub name: String,
    pub headline: String,
    pub description: String,
    pub parameters: Vec<ParamLine>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParamLine {
    pub name: String,
    pub value: String,
    pub detail: String,
}

pub fn explain_kernel(
    code: u32,
    params: &[u64],
    modules: &[ModuleInfo],
    wide: bool,
    suspect: &Suspect,
) -> Explained {
    let mut explained = match code {
        0x0A => irql("IRQL_NOT_LESS_OR_EQUAL", "内核在过高的 IRQL 上访问了不该访问的内存。", params, modules, wide),
        0xD1 => irql(
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            "某个驱动在 DISPATCH_LEVEL 或更高 IRQL 上访问了可分页或无效内存。",
            params,
            modules,
            wide,
        ),
        0x50 => page_fault(params, modules, wide),
        0x1E => exception_bug(
            "KMODE_EXCEPTION_NOT_HANDLED",
            "内核模式出现了没有被接住的异常。",
            params,
            modules,
            wide,
        ),
        0x3B => system_service(params, modules, wide),
        0x7E => thread_exception(params, modules, wide),
        0x7F => trap(params),
        0x8E => generic(
            "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
            "内核模式异常没有被处理。",
            "和 0x1E 同类，常见于驱动缺陷。看出错地址落在哪个模块。",
            params,
            modules,
            wide,
        ),
        0xBE => pte_bug(
            "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
            "有代码试图写入只读内存。",
            "通常是驱动写了不该写的内核页。",
            params,
            modules,
            wide,
        ),
        0xFC => pte_bug(
            "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
            "CPU 试图执行一块不可执行的内存。",
            "常见原因是驱动把数据当成代码执行，或返回地址被写坏。",
            params,
            modules,
            wide,
        ),
        0xC2 => generic(
            "BAD_POOL_CALLER",
            "内核池的分配或释放不合法。",
            "参数 1 是违规子类型。池损坏通常由第三方驱动引起，调用栈上第一个非微软驱动最值得先查。",
            params,
            modules,
            wide,
        ),
        0xC5 => generic(
            "DRIVER_CORRUPTED_EXPOOL",
            "驱动破坏了内核池。",
            "出错现场经常落在系统例程里，真正的写入方是更早的驱动。",
            params,
            modules,
            wide,
        ),
        0xC4 => generic(
            "DRIVER_VERIFIER_DETECTED_VIOLATION",
            "驱动验证器抓住了一次驱动违规。",
            "参数 1 是违规子码。这是主动打开验证器之后的结果，子码直接对应验证器文档。",
            params,
            modules,
            wide,
        ),
        0x19 => generic(
            "BAD_POOL_HEADER",
            "内核池头被写坏。",
            "池头损坏说明更早有驱动越界写入。优先看最近安装或更新的驱动。",
            params,
            modules,
            wide,
        ),
        0x1A => generic(
            "MEMORY_MANAGEMENT",
            "内存管理器发现了无法继续运行的不一致。",
            "可能是内存硬件，也可能是驱动破坏了页表或池。先看栈上的非微软驱动，同时安排内存诊断。",
            params,
            modules,
            wide,
        ),
        0x4E => generic(
            "PFN_LIST_CORRUPT",
            "页帧数据库损坏。",
            "驱动或硬件破坏了物理页管理结构。",
            params,
            modules,
            wide,
        ),
        0x9F => power(params, modules, wide),
        0xEF => generic(
            "CRITICAL_PROCESS_DIED",
            "一个关键系统进程退出了。",
            "常见于系统文件损坏、磁盘错误，或安全软件误伤。参数 1 是进程对象地址，小内存转储里经常看不到进程名。",
            params,
            modules,
            wide,
        ),
        0xF4 => generic(
            "CRITICAL_OBJECT_TERMINATION",
            "关键系统进程或线程被终止。",
            "和 0xEF 同类。先看磁盘健康和安全软件，再看最近的驱动变更。",
            params,
            modules,
            wide,
        ),
        0x109 => generic(
            "CRITICAL_STRUCTURE_CORRUPTION",
            "内核关键数据结构被改坏。",
            "第三方驱动写坏内核结构时会出现。参数 1 表示被破坏的结构类型。",
            params,
            modules,
            wide,
        ),
        0x124 => whea(params),
        0x9C => generic(
            "MACHINE_CHECK_EXCEPTION",
            "CPU 报告了机器检查异常。",
            "这是处理器看到的硬件错误，优先查内存、CPU、主板供电和温度，而不是某一个应用。",
            params,
            modules,
            wide,
        ),
        0x133 => dpc(params),
        0x116 => generic(
            "VIDEO_TDR_FAILURE",
            "显卡驱动在超时检测与恢复过程中失败。",
            "优先更新或回滚显卡驱动。也要看电源、温度，以及是否超频。",
            params,
            modules,
            wide,
        ),
        0x117 => generic(
            "VIDEO_TDR_TIMEOUT_DETECTED",
            "显卡没有在规定时间内响应，系统触发了超时复位。",
            "几乎总是和当前显卡驱动或显卡硬件有关。",
            params,
            modules,
            wide,
        ),
        0x119 => generic(
            "VIDEO_SCHEDULER_INTERNAL_ERROR",
            "显卡调度器内部状态损坏。",
            "先看显卡驱动，其次看超频和过热。",
            params,
            modules,
            wide,
        ),
        0x139 => fast_fail(params, modules, wide),
        0x13A => generic(
            "KERNEL_MODE_HEAP_CORRUPTION",
            "内核堆被写坏。",
            "和池损坏一样，现场不一定是肇事驱动。看调用栈上的非微软模块。",
            params,
            modules,
            wide,
        ),
        0x144 => generic(
            "BUGCODE_USB3_DRIVER",
            "USB 3 驱动栈出现了致命错误。",
            "检查外接 USB 设备、扩展坞，以及对应的芯片组或第三方 USB 驱动。",
            params,
            modules,
            wide,
        ),
        0xEA => generic(
            "THREAD_STUCK_IN_DEVICE_DRIVER",
            "有线程长时间停在设备驱动里。",
            "显卡和存储驱动最常见。看栈顶附近的非微软驱动。",
            params,
            modules,
            wide,
        ),
        0xED => generic(
            "UNMOUNTABLE_BOOT_VOLUME",
            "启动卷无法挂载。",
            "优先检查系统磁盘、数据线、控制器模式，以及最近的存储驱动。",
            params,
            modules,
            wide,
        ),
        0xF7 => generic(
            "DRIVER_OVERRAN_STACK_BUFFER",
            "驱动越过了栈上的 cookie，说明发生了栈缓冲越界。",
            "栈上的非微软驱动就是首要对象。",
            params,
            modules,
            wide,
        ),
        0xCE => generic(
            "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
            "驱动卸载时还留着未完成的操作。",
            "看已卸载模块列表，里面最近卸掉的驱动往往就是原因。",
            params,
            modules,
            wide,
        ),
        _ => generic(
            &format!("BUGCHECK_{code:X}"),
            "内核触发了停止码。",
            "内置说明没有覆盖这个停止码。下面保留原始参数，可以用停止码检索微软的 Bug Check 文档。",
            params,
            modules,
            wide,
        ),
    };

    if let Some(name) = &suspect.module_name {
        if let Some(vendor) = vendor_of(name) {
            explained.suggestions.insert(
                0,
                format!("优先处理 {name}（{vendor}）。安装厂商稳定版，或撤掉最近一次驱动更新后再观察是否还蓝屏。"),
            );
        } else if suspect.confidence != crate::suspect::Confidence::None {
            let lower = name.to_ascii_lowercase();
            if !crate::suspect::is_skippable(&crate::model::ModuleInfo {
                name: name.clone(),
                path: suspect.module_path.clone().unwrap_or_default(),
                base: 0,
                size: 0,
                version: None,
                timestamp: None,
            }) && lower.ends_with(".sys")
            {
                explained.suggestions.insert(
                    0,
                    format!("优先处理驱动 {name}。它出现在出错地址或调用栈上。"),
                );
            }
        }
    }
    explained
}

pub fn explain_user(code: u32, params: &[u64], modules: &[ModuleInfo], wide: bool, suspect: &Suspect) -> Explained {
    let (name, headline, description, suggestions) = match code {
        0xC0000005 => (
            "STATUS_ACCESS_VIOLATION",
            access_headline(params),
            "进程访问了没有权限的地址。空指针、释放后使用、越界读写都会变成这个异常。",
            vec![
                "若出错模块是这个程序自己的 exe 或 dll，把模块名和偏移交给它的开发者。".into(),
                "若栈顶是 ntdll 或 kernelbase，而更下面才是应用模块，多半是应用更早破坏了内存。".into(),
            ],
        ),
        0xC0000374 => (
            "STATUS_HEAP_CORRUPTION",
            "进程的堆被写坏。".into(),
            "堆破坏的崩溃点经常在释放或分配时才暴露，真正的错误写入发生在更早的调用里。",
            vec!["沿着调用栈找到第一个应用自己的模块，而不是停在 ntdll 的堆函数上。".into()],
        ),
        0xC0000409 => (
            "STATUS_STACK_BUFFER_OVERRUN",
            "进程触发了安全检查失败或栈保护。".into(),
            "可能是栈上的 cookie 被破坏，也可能是程序主动中止。把完整调用栈交给应用开发者。",
            vec!["确认崩溃前没有第三方注入、覆盖的输入法或安全软件挂钩。".into()],
        ),
        0xC00000FD => (
            "STATUS_STACK_OVERFLOW",
            "线程栈用尽。".into(),
            "常见于无限递归，或在栈上分配了过大的缓冲区。",
            vec!["看调用栈是否在同一个函数里反复出现。".into()],
        ),
        0xC0000094 => (
            "STATUS_INTEGER_DIVIDE_BY_ZERO",
            "整数除以零。".into(),
            "出错指令附近的除数来自未检查的输入或损坏的状态。",
            vec!["把出错模块和偏移交给对应程序的开发者。".into()],
        ),
        0xC000001D => (
            "STATUS_ILLEGAL_INSTRUCTION",
            "CPU 遇到了非法指令。".into(),
            "可能是程序文件损坏、指令集不被这台 CPU 支持，或跳进了数据区。",
            vec!["先重装或修复这个程序，再确认安装包和系统版本匹配。".into()],
        ),
        0xC0000096 => (
            "STATUS_PRIVILEGED_INSTRUCTION",
            "用户态执行了特权指令。".into(),
            "通常是跳进了错误地址，或依赖了不该在用户态运行的代码。",
            vec!["看出错模块是应用自身还是被注入的第三方模块。".into()],
        ),
        0x80000003 => (
            "STATUS_BREAKPOINT",
            "遇到了断点指令。".into(),
            "调试版程序、断言失败，或残留的 int3 都会留下这个异常。",
            vec!["如果这不是正在调试的进程，检查是否运行了调试构建。".into()],
        ),
        0xE0434352 => (
            "CLR_EXCEPTION",
            ".NET 运行时抛出了未处理异常。".into(),
            "0xE0434352 是 CLR 的标记。具体异常类型需要托管栈；本报告给出的是原生调用栈。",
            vec!["如果这是自己的 .NET 程序，用带符号的转储查看托管异常类型和调用栈。".into()],
        ),
        0xC0000006 => (
            "STATUS_IN_PAGE_ERROR",
            "读取已换出的页面时失败。".into(),
            "程序文件、磁盘或网络重定向器读页失败时会出现。不一定是空指针。",
            vec!["检查程序所在磁盘是否有错误，程序是否从网络盘或同步盘运行。".into()],
        ),
        other => (
            "USER_EXCEPTION",
            format!("进程因异常 0x{other:08X} 退出。"),
            "这是用户态未处理异常。模块和偏移可以交给对应程序的开发者继续定位。",
            vec!["先确认崩溃模块属于哪个软件，再更新或重装该软件。".into()],
        ),
    };

    let mut parameters = Vec::new();
    if code == 0xC0000005 {
        parameters.push(ParamLine {
            name: "访问类型".into(),
            value: access_kind(params.first().copied().unwrap_or(0)).into(),
            detail: "0 读取，1 写入，8 执行".into(),
        });
        if let Some(address) = params.get(1) {
            parameters.push(ParamLine {
                name: "访问地址".into(),
                value: format_location(modules, *address, wide),
                detail: if *address < 0x10000 {
                    "接近 0 的地址通常表示空指针或未初始化指针。".into()
                } else {
                    "被访问的地址。".into()
                },
            });
        }
    } else {
        for (index, value) in params.iter().take(4).enumerate() {
            parameters.push(ParamLine {
                name: format!("参数 {}", index + 1),
                value: format_location(modules, *value, wide),
                detail: "异常记录里的原始参数。".into(),
            });
        }
    }

    let mut suggestions = suggestions;
    if let Some(name) = &suspect.module_name {
        suggestions.insert(0, format!("出错位置指向 {name}。"));
    }

    Explained {
        name: name.into(),
        headline,
        description: description.into(),
        parameters,
        suggestions,
    }
}

fn irql(name: &str, headline: &str, params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    Explained {
        name: name.into(),
        headline: headline.into(),
        description: "参数 4 是发出这次访问的指令地址。它落在哪个驱动里，就优先查哪个驱动。".into(),
        parameters: vec![
            param("被访问的地址", params, 0, modules, wide, "驱动试图访问的内存。"),
            param("当时的 IRQL", params, 1, modules, wide, &irql_detail(params.get(1).copied().unwrap_or(0))),
            param("访问类型", params, 2, modules, wide, access_kind(params.get(2).copied().unwrap_or(0))),
            param("出错指令", params, 3, modules, wide, "这条指令所在的模块就是第一嫌疑。"),
        ],
        suggestions: vec![
            "更新或回滚出错指令所在的驱动。".into(),
            "如果该驱动属于安全软件、输入法、超频或虚拟化工具，先卸载再复现。".into(),
        ],
    }
}

fn page_fault(params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    Explained {
        name: "PAGE_FAULT_IN_NONPAGED_AREA".into(),
        headline: "内核访问了不在非分页区里的地址。".into(),
        description: "参数 3 若指向某个驱动，那个驱动就是优先对象。参数 3 为 0 时，改看调用栈上的非微软模块。".into(),
        parameters: vec![
            param("被访问的地址", params, 0, modules, wide, "引起缺页的地址。"),
            param("访问类型", params, 1, modules, wide, match params.get(1).copied().unwrap_or(99) {
                0 => "读取",
                1 => "写入",
                2 => "执行",
                _ => "未知",
            }),
            param("出错指令", params, 2, modules, wide, "为 0 表示转储没有记录指令地址。"),
            param("参数 4", params, 3, modules, wide, "保留或页表相关的原始值。"),
        ],
        suggestions: vec![
            "先看参数 3 或调用栈里的非微软驱动。".into(),
            "若栈上全是微软模块，同时做内存诊断，排除内存条故障。".into(),
        ],
    }
}

fn exception_bug(name: &str, fallback: &str, params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    let status_raw = params.first().copied().unwrap_or(0);
    let status = canonical_status(status_raw);
    let instruction = params.get(1).copied().unwrap_or(0);
    let info0 = params.get(2).copied().unwrap_or(0);
    let info1 = params.get(3).copied().unwrap_or(0);
    let instruction_text = format_location(modules, instruction, wide);
    let owner = module_containing_name(modules, instruction);

    if status == 0xC0000005 {
        return access_violation_bug(
            name,
            &instruction_text,
            instruction,
            status_raw,
            info0,
            info1,
            owner.as_deref(),
            modules.is_empty(),
            wide,
        );
    }

    let status_name = ntstatus_name(status);
    let headline = match &owner {
        Some(module) => format!("{module} 执行到 {instruction_text} 时触发了{status_name}，内核没有接住。"),
        None => format!("代码执行到 {instruction_text} 时触发了{status_name}，内核没有接住。"),
    };
    let description = if modules.is_empty() {
        format!("{fallback} 内层异常是{status_name}（0x{status:08X}）。出错指令在内核地址空间，但这份转储的文件头没有驱动列表，所以还不能写出是哪一个 .sys。请再分析同一次崩溃的小内存转储，一般在 C:\\Windows\\Minidump。")
    } else if owner.is_some() {
        format!("{fallback} 内层异常是{status_name}。出错指令所在的模块就是当时正在执行的代码。")
    } else {
        format!("{fallback} 内层异常是{status_name}。模块列表没有覆盖这条出错指令。")
    };
    Explained {
        name: name.into(),
        headline,
        description,
        parameters: vec![
            status_param(status, status_raw),
            ParamLine {
                name: "出错指令".into(),
                value: instruction_text,
                detail: "崩溃时 CPU 正在执行的指令。它落在哪个模块，那个模块就是当时的执行者。".into(),
            },
            param("异常参数 0", params, 2, modules, wide, "传给内层异常的第一个参数。"),
            param("异常参数 1", params, 3, modules, wide, "传给内层异常的第二个参数。"),
        ],
        suggestions: owner
            .map(|module| vec![format!("先处理 {module}：更新、回滚，或卸掉最近一次相关更新后再观察。")])
            .unwrap_or_else(|| {
                vec!["要确定是哪一个驱动，请再分析同一次崩溃的小内存转储。".into()]
            }),
    }
}

fn access_violation_bug(
    name: &str,
    instruction_text: &str,
    instruction: u64,
    status_raw: u64,
    access: u64,
    target: u64,
    owner: Option<&str>,
    no_modules: bool,
    wide: bool,
) -> Explained {
    let kind = access_kind(access);
    let target_text = format_addr(target, wide);
    let target_words = target_clause(target, &target_text);
    let headline = match owner {
        Some(module) => format!("{module} 在{kind}{target_words}时崩溃，内核没有接住这次访问违规。"),
        None => format!("内核代码执行到 {instruction_text} 时，{kind}了{target_words}。这次访问违规没有被接住。"),
    };
    let meaning = pointer_meaning(target);
    let description = if let Some(module) = owner {
        format!("停止码 0x1E 只说明内核异常没人处理。真正的动作是：{module} 正在执行的指令试图{kind}{target_words}。{meaning}")
    } else if no_modules {
        format!("停止码 0x1E 只说明内核异常没人处理。真正的动作是：CPU 在内核地址执行指令时，试图{kind}{target_words}。{meaning} 执行者是 Windows 内核或某个 .sys 驱动。这份转储的文件头没有驱动列表，所以还不能写出文件名。同一次崩溃的小内存转储（通常在 C:\\Windows\\Minidump，文件名里的日期和这次接近）会带上模块和调用栈。")
    } else {
        format!("CPU 执行到 {instruction_text} 时试图{kind}{target_words}。{meaning} 现有模块列表没有覆盖这条指令。")
    };
    let mut suggestions = Vec::new();
    if let Some(module) = owner {
        suggestions.push(format!("先处理 {module}。更新到厂商稳定版，或撤掉最近一次驱动更新后再观察是否还蓝屏。"));
    } else {
        suggestions.push("要写出具体驱动名，请再打开同一次崩溃的小内存转储。当前文件只能证明出错指令在内核空间。".into());
    }
    suggestions.push(pointer_action(target));
    if is_kernel_address(instruction) && owner.is_none() {
        suggestions.push("在拿到驱动名之前，优先回忆最近安装或更新的显卡、存储、网卡、安全和虚拟化驱动。".into());
    }
    Explained {
        name: name.into(),
        headline,
        description,
        parameters: vec![
            status_param(0xC0000005, status_raw),
            ParamLine {
                name: "出错指令".into(),
                value: instruction_text.into(),
                detail: if is_kernel_address(instruction) {
                    "这条指令的地址在内核空间，不是普通应用程序。".into()
                } else {
                    "崩溃时 CPU 正在执行的指令。".into()
                },
            },
            ParamLine {
                name: "访问类型".into(),
                value: kind.into(),
                detail: "0 是读取，1 是写入，8 是把这块内存当代码执行。".into(),
            },
            ParamLine {
                name: "被访问的地址".into(),
                value: target_text,
                detail: pointer_meaning(target).into(),
            },
        ],
        suggestions,
    }
}

fn status_param(status: u32, raw: u64) -> ParamLine {
    let shown = format!("0x{status:08X}");
    let detail = if raw > u32::MAX as u64 && canonical_status(raw) == status {
        format!("转储里记成了 0x{raw:X}，这是 32 位状态码做了符号扩展。实际是{shown}，{}。", ntstatus_name(status))
    } else {
        format!("{}。", ntstatus_name(status))
    };
    ParamLine {
        name: "异常代码".into(),
        value: shown,
        detail,
    }
}

fn canonical_status(value: u64) -> u32 {
    value as u32
}

fn module_containing_name(modules: &[ModuleInfo], address: u64) -> Option<String> {
    crate::model::module_containing(modules, address).map(|module| module.name.clone())
}

fn is_kernel_address(value: u64) -> bool {
    value >= 0xFFFF_8000_0000_0000
}

fn target_clause(address: u64, text: &str) -> String {
    if address == u64::MAX || address == u32::MAX as u64 {
        format!("无效地址 {text}（也就是 -1）")
    } else if address < 0x10000 {
        format!("接近空的地址 {text}")
    } else {
        format!("地址 {text}")
    }
}

fn pointer_meaning(address: u64) -> &'static str {
    if address == u64::MAX || address == u32::MAX as u64 {
        "全 1 的地址不是合法内存。调用方把 -1、失败返回值，或一块已经被写成 0xFF 的数据当成了指针。"
    } else if address < 0x10000 {
        "接近 0 的地址通常是空指针，或结构体字段还没有初始化。"
    } else if is_kernel_address(address) {
        "这个地址在内核空间，但当前没有映射，所以访问失败。"
    } else {
        "这个地址当前不能访问，可能是已释放的内存或越界指针。"
    }
}

fn pointer_action(address: u64) -> String {
    if address == u64::MAX || address == u32::MAX as u64 {
        "这种 -1 指针多见于查找失败后没有检查返回值，或指针所在的结构已经被填成 0xFF。".into()
    } else if address < 0x10000 {
        "这种接近 0 的地址多见于空指针：对象还没创建，或用之前已经被释放。".into()
    } else {
        "被访问的地址本身无效，问题出在算出这个指针的驱动，不一定是地址数值看起来靠近的系统组件。".into()
    }
}

fn system_service(params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    let inner = params.first().copied().unwrap_or(0) as u32;
    Explained {
        name: "SYSTEM_SERVICE_EXCEPTION".into(),
        headline: "系统服务执行过程中出现未处理异常。".into(),
        description: format!("内层异常是 {}。图形、文件系统过滤和安全软件驱动很常见。", ntstatus_name(inner)),
        parameters: vec![
            param("异常代码", params, 0, modules, wide, ntstatus_name(inner)),
            param("出错指令", params, 1, modules, wide, "引起异常的指令地址。"),
            param("CONTEXT 地址", params, 2, modules, wide, "异常发生时的上下文。"),
            param("参数 4", params, 3, modules, wide, "通常为 0。"),
        ],
        suggestions: vec![
            "看参数 2 落在哪个驱动。win32k 上的异常要继续看栈里的第三方模块。".into(),
        ],
    }
}

fn thread_exception(params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    let inner = params.first().copied().unwrap_or(0) as u32;
    Explained {
        name: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED".into(),
        headline: "系统线程里的异常没有被处理。".into(),
        description: format!("内层异常是 {}。参数 2 指向出错指令。", ntstatus_name(inner)),
        parameters: vec![
            param("异常代码", params, 0, modules, wide, ntstatus_name(inner)),
            param("出错指令", params, 1, modules, wide, "系统线程执行到这里时崩溃。"),
            param("异常记录", params, 2, modules, wide, "EXCEPTION_RECORD 地址。"),
            param("CONTEXT", params, 3, modules, wide, "CONTEXT 地址。"),
        ],
        suggestions: vec!["优先检查参数 2 所在驱动，其次看调用栈上的非微软驱动。".into()],
    }
}

fn trap(params: &[u64]) -> Explained {
    let trap_no = params.first().copied().unwrap_or(0);
    let detail = match trap_no {
        0 => "除零",
        6 => "无效操作码",
        8 => "双重故障",
        13 => "一般保护故障",
        _ => "其他陷阱",
    };
    Explained {
        name: "UNEXPECTED_KERNEL_MODE_TRAP".into(),
        headline: format!("内核收到了意外陷阱：{detail}。"),
        description: "陷阱号在参数 1。硬件、损坏的驱动或错误的内核指针都会走到这里。".into(),
        parameters: numbered(params, &[detail, "陷阱现场的原始参数", "陷阱现场的原始参数", "陷阱现场的原始参数"]),
        suggestions: vec![
            "陷阱号 8 或 13 时，同时检查新驱动和内存。".into(),
            "若调用栈进入某个第三方驱动，先处理那个驱动。".into(),
        ],
    }
}

fn pte_bug(name: &str, headline: &str, description: &str, params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    Explained {
        name: name.into(),
        headline: headline.into(),
        description: description.into(),
        parameters: vec![
            param("相关虚拟地址", params, 0, modules, wide, "被写入或被执行的地址。"),
            param("PTE", params, 1, modules, wide, "页表项的原始内容。"),
            param("参数 3", params, 2, modules, wide, "保留参数。"),
            param("参数 4", params, 3, modules, wide, "保留参数。"),
        ],
        suggestions: vec!["用调用栈上的非微软驱动定位，出错地址本身可能落在被破坏的页面上。".into()],
    }
}

fn power(params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    let kind = params.first().copied().unwrap_or(0);
    let detail = match kind {
        0x3 => "设备对象长时间卡住了一个 IRP。",
        0x4 => "电源状态切换超时。",
        _ => "电源管理失败的子类型。",
    };
    Explained {
        name: "DRIVER_POWER_STATE_FAILURE".into(),
        headline: "驱动没有完成电源状态切换。".into(),
        description: detail.into(),
        parameters: vec![
            param("子类型", params, 0, modules, wide, detail),
            param("参数 2", params, 1, modules, wide, "设备对象或相关结构的地址。"),
            param("参数 3", params, 2, modules, wide, "驱动或电源 IRP 相关地址。"),
            param("参数 4", params, 3, modules, wide, "现场相关的原始值。"),
        ],
        suggestions: vec![
            "睡眠、休眠或关机时出现，优先看网卡、USB、显卡和存储驱动。".into(),
            "拔掉扩展坞和非必要 USB 设备后再试一次睡眠。".into(),
        ],
    }
}

fn whea(params: &[u64]) -> Explained {
    let source = params.first().copied().unwrap_or(0);
    let detail = match source {
        0x0 => "机器检查异常",
        0x1 => "已纠正的机器检查",
        0x2 => "已纠正的平台错误",
        0x3 => "不可屏蔽中断",
        0x4 => "PCI Express 错误",
        0x6 => "初始化失败",
        0x7 => "启动错误",
        _ => "其他硬件错误源",
    };
    Explained {
        name: "WHEA_UNCORRECTABLE_ERROR".into(),
        headline: "Windows 硬件错误体系报告了不可纠正错误。".into(),
        description: format!("错误源：{detail}。这组蓝屏先查硬件和固件，而不是应用。"),
        parameters: numbered(params, &[detail, "错误记录相关的原始值", "错误记录相关的原始值", "错误记录相关的原始值"]),
        suggestions: vec![
            "运行内存诊断，查看磁盘 SMART，确认没有超频。".into(),
            "更新 BIOS 和芯片组固件。若只在高负载下出现，检查温度和电源。".into(),
        ],
    }
}

fn dpc(params: &[u64]) -> Explained {
    let kind = params.first().copied().unwrap_or(0);
    let detail = if kind == 0 {
        "单个 DPC 或中断服务例程超时。"
    } else if kind == 1 {
        "系统在 DISPATCH_LEVEL 及以上累计停留太久。"
    } else {
        "看门狗子类型。"
    };
    Explained {
        name: "DPC_WATCHDOG_VIOLATION".into(),
        headline: "内核在高 IRQL 停留过久，看门狗触发蓝屏。".into(),
        description: detail.into(),
        parameters: numbered(params, &[detail, "时间计数原始值", "允许的时间上限或周期", "看门狗状态原始值"]),
        suggestions: vec![
            "存储、网卡和显卡驱动最常见。看调用栈上卡住的非微软驱动。".into(),
            "若栈停在 stornvme 或 storahci 一类微软存储驱动，同时检查固态硬盘固件和数据线。".into(),
        ],
    }
}

fn fast_fail(params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    let kind = params.first().copied().unwrap_or(0);
    let detail = match kind {
        2 | 4 => "栈 cookie 检查失败，栈上的返回信息被写坏。",
        3 => "内核链表节点损坏。",
        _ => "FAST_FAIL 子码，具体类型要对照这个数值。",
    };
    Explained {
        name: "KERNEL_SECURITY_CHECK_FAILURE".into(),
        headline: "内核安全检查失败。".into(),
        description: detail.into(),
        parameters: vec![
            param("子码", params, 0, modules, wide, detail),
            param("参数 2", params, 1, modules, wide, "现场原始值。"),
            param("参数 3", params, 2, modules, wide, "现场原始值。"),
            param("参数 4", params, 3, modules, wide, "现场原始值。"),
        ],
        suggestions: vec!["链表或栈被写坏时，肇事者通常是栈上出现的非微软驱动。".into()],
    }
}

fn generic(name: &str, headline: &str, description: &str, params: &[u64], modules: &[ModuleInfo], wide: bool) -> Explained {
    Explained {
        name: name.into(),
        headline: headline.into(),
        description: description.into(),
        parameters: (0..4)
            .map(|index| param(&format!("参数 {}", index + 1), params, index, modules, wide, "原始参数。"))
            .collect(),
        suggestions: vec![
            "用调用栈上第一个非微软驱动作为排查起点。".into(),
            "回忆蓝屏前安装或更新过的驱动、安全软件和内核级工具。".into(),
        ],
    }
}

fn param(name: &str, params: &[u64], index: usize, modules: &[ModuleInfo], wide: bool, detail: &str) -> ParamLine {
    let value = params.get(index).copied().unwrap_or(0);
    ParamLine {
        name: name.into(),
        value: if value < 0x10000 && !looks_like_pointer(value) {
            format!("0x{value:X}")
        } else {
            format_location(modules, value, wide)
        },
        detail: detail.into(),
    }
}

fn looks_like_pointer(value: u64) -> bool {
    value > 0xFFFF_0000
}

fn numbered(params: &[u64], details: &[&str]) -> Vec<ParamLine> {
    (0..4)
        .map(|index| ParamLine {
            name: format!("参数 {}", index + 1),
            value: format!("0x{:X}", params.get(index).copied().unwrap_or(0)),
            detail: details.get(index).copied().unwrap_or("原始参数。").into(),
        })
        .collect()
}

fn access_kind(value: u64) -> &'static str {
    match value {
        0 => "读取",
        1 => "写入",
        8 => "执行",
        _ => "未知",
    }
}

fn access_headline(params: &[u64]) -> String {
    let kind = access_kind(params.first().copied().unwrap_or(0));
    let address = params.get(1).copied().unwrap_or(0);
    if address < 0x10000 {
        format!("进程在{kind}一个接近空的地址时崩溃。")
    } else {
        format!("进程在{kind}地址 0x{address:X} 时崩溃。")
    }
}

fn irql_detail(value: u64) -> String {
    let name = match value {
        0 => "PASSIVE_LEVEL",
        1 => "APC_LEVEL",
        2 => "DISPATCH_LEVEL",
        31 => "HIGH_LEVEL",
        _ => "设备 IRQL",
    };
    format!("{name}（{value}）")
}

pub fn ntstatus_name(code: u32) -> &'static str {
    match code {
        0xC0000005 => "访问违规",
        0xC0000006 => "页内错误",
        0xC000001D => "非法指令",
        0xC0000094 => "整数除零",
        0xC0000096 => "特权指令",
        0xC00000FD => "栈溢出",
        0xC0000374 => "堆损坏",
        0xC0000409 => "栈保护或快速失败",
        0x80000003 => "断点",
        _ => "未命名异常",
    }
}

pub fn code_hex(code: u32, kernel: bool) -> String {
    if kernel {
        format!("0x{code:08X}")
    } else {
        format!("0x{code:08X}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suspect::{Confidence, Suspect};

    fn empty_suspect() -> Suspect {
        Suspect {
            module_name: None,
            module_path: None,
            reason: String::new(),
            confidence: Confidence::None,
            fault_location: None,
        }
    }

    #[test]
    fn explains_kernel_read_of_all_ones() {
        let explained = explain_kernel(
            0x1E,
            &[0xFFFF_FFFF_C000_0005, 0xFFFF_F800_B03D_2753, 0, u64::MAX],
            &[],
            true,
            &empty_suspect(),
        );
        assert!(explained.headline.contains("读取"));
        assert!(explained.headline.contains("FFFFFFFFFFFFFFFF"));
        assert!(explained.headline.contains("-1"));
        assert!(explained.description.contains("小内存转储"));
        assert_eq!(explained.parameters[0].value, "0xC0000005");
        assert_eq!(explained.parameters[2].value, "读取");
        assert!(explained.parameters[0].detail.contains("符号扩展"));
        assert!(explained.suggestions.iter().any(|item| item.contains("小内存转储")));
    }
}
