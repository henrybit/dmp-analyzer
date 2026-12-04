use std::panic::AssertUnwindSafe;
use std::path::PathBuf;

use futures_util::FutureExt;

use crate::dialog::{self, panic_message};
use crate::LaunchDump;

#[tauri::command]
pub async fn pick_dump(app: tauri::AppHandle) -> Result<Option<String>, String> {
    dialog::pick_file(&app, "选择 .dmp、.mdmp 或 .hdmp 转储", &["dmp", "mdmp", "hdmp"])
}

#[tauri::command]
pub async fn pick_symbol_dir(app: tauri::AppHandle) -> Result<Option<String>, String> {
    dialog::pick_folder(&app, "选择符号目录")
}

#[tauri::command]
pub async fn pick_save_path(app: tauri::AppHandle, default_name: String) -> Result<Option<String>, String> {
    dialog::pick_save(&app, "导出报告", &default_name)
}

#[tauri::command]
pub async fn analyze_dump(path: String, symbol_dirs: Vec<String>) -> Result<dmp_core::Report, String> {
    let dirs = symbol_dirs.into_iter().map(PathBuf::from).collect::<Vec<_>>();
    let dump_path = PathBuf::from(path);
    AssertUnwindSafe(dmp_core::analyze_path(&dump_path, &dirs))
        .catch_unwind()
        .await
        .map_err(panic_message)?
        .map_err(|err| err.to_string())
}

#[tauri::command]
pub fn write_text_file(path: String, contents: String) -> Result<(), String> {
    std::fs::write(path, contents).map_err(|err| err.to_string())
}

#[tauri::command]
pub fn take_launch_dump(state: tauri::State<'_, LaunchDump>) -> Option<String> {
    state.0.lock().ok().and_then(|mut guard| guard.take())
}
