mod commands;
mod dialog;

use std::sync::Mutex;

pub struct LaunchDump(pub Mutex<Option<String>>);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(LaunchDump(Mutex::new(launch_dump_path())))
        .invoke_handler(tauri::generate_handler![
            commands::pick_dump,
            commands::pick_symbol_dir,
            commands::pick_save_path,
            commands::analyze_dump,
            commands::write_text_file,
            commands::take_launch_dump
        ])
        .setup(|_app| Ok(()))
        .run(tauri::generate_context!())
        .expect("DMP Analyzer 启动失败");
}

fn launch_dump_path() -> Option<String> {
    std::env::args().skip(1).find(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.ends_with(".dmp") || lower.ends_with(".mdmp") || lower.ends_with(".hdmp")
    })
}
