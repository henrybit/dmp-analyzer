use crate::model::{module_containing, FrameInfo, ModuleInfo};

/// Scan a stack copy for values that point into a loaded module.
/// Used when unwind information is missing. Frames are tagged `scan`.
pub fn scan_stack(base: u64, bytes: &[u8], modules: &[ModuleInfo], pointer_size: usize) -> Vec<FrameInfo> {
    if pointer_size != 4 && pointer_size != 8 {
        return Vec::new();
    }
    let mut frames = Vec::new();
    let mut offset = 0;
    while offset + pointer_size <= bytes.len() && frames.len() < 40 {
        let address = read_pointer(&bytes[offset..offset + pointer_size], pointer_size);
        if let Some(module) = module_containing(modules, address) {
            let module_offset = address - module.base;
            if module_offset >= 0x1000 {
                let duplicate = frames.last().is_some_and(|frame: &FrameInfo| {
                    frame.module.as_deref() == Some(module.name.as_str())
                        && frame.module_offset == Some(module_offset)
                });
                if !duplicate {
                    frames.push(FrameInfo {
                        address,
                        module: Some(module.name.clone()),
                        module_offset: Some(module_offset),
                        function: None,
                        function_offset: None,
                        trust: Some("scan".into()),
                    });
                }
            }
        }
        offset += pointer_size;
        let _ = base;
    }
    frames
}

fn read_pointer(bytes: &[u8], pointer_size: usize) -> u64 {
    if pointer_size == 8 {
        u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]))
    } else {
        u32::from_le_bytes(bytes[..4].try_into().unwrap_or([0; 4])) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_return_address_inside_driver() {
        let modules = vec![ModuleInfo {
            name: "nvlddmkm.sys".into(),
            path: r"C:\Windows\System32\nvlddmkm.sys".into(),
            base: 0xFFFF_F800_1000_0000,
            size: 0x10_0000,
            version: None,
            timestamp: None,
        }];
        let address = 0xFFFF_F800_1000_1234u64;
        let bytes = address.to_le_bytes();
        let frames = scan_stack(0, &bytes, &modules, 8);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].module.as_deref(), Some("nvlddmkm.sys"));
        assert_eq!(frames[0].module_offset, Some(0x1234));
    }
}
