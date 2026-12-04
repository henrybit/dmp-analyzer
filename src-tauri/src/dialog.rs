use std::panic::{catch_unwind, AssertUnwindSafe};

use tauri::AppHandle;

pub fn pick_file(app: &AppHandle, title: &str, extensions: &[&str]) -> Result<Option<String>, String> {
    let title = title.to_string();
    let extensions = extensions.iter().map(|ext| (*ext).to_string()).collect::<Vec<_>>();
    on_main(app, move || native_pick_file(&title, &extensions))
}

pub fn pick_folder(app: &AppHandle, title: &str) -> Result<Option<String>, String> {
    let title = title.to_string();
    on_main(app, move || native_pick_folder(&title))
}

pub fn pick_save(app: &AppHandle, title: &str, default_name: &str) -> Result<Option<String>, String> {
    let title = title.to_string();
    let default_name = default_name.to_string();
    on_main(app, move || native_pick_save(&title, &default_name))
}

fn on_main<T: Send + 'static>(
    app: &AppHandle,
    task: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    app.run_on_main_thread(move || {
        let value = catch_unwind(AssertUnwindSafe(task));
        let _ = tx.send(value);
    })
    .map_err(|err| format!("无法打开系统窗口：{err}"))?;

    match rx.recv().map_err(|_| "系统窗口已关闭".to_string())? {
        Ok(value) => Ok(value),
        Err(payload) => Err(panic_message(payload)),
    }
}

pub fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    let detail = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("未知内部错误");
    format!("操作中断：{detail}")
}

#[cfg(target_os = "macos")]
fn native_pick_file(title: &str, _extensions: &[String]) -> Option<String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
    use objc2_foundation::NSString;

    let mtm = MainThreadMarker::new()?;
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(false);
    panel.setMessage(Some(&NSString::from_str(title)));
    if panel.runModal() == NSModalResponseOK {
        file_url(&panel)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn native_pick_folder(title: &str) -> Option<String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
    use objc2_foundation::NSString;

    let mtm = MainThreadMarker::new()?;
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(false);
    panel.setCanChooseDirectories(true);
    panel.setCanCreateDirectories(true);
    panel.setAllowsMultipleSelection(false);
    panel.setMessage(Some(&NSString::from_str(title)));
    if panel.runModal() == NSModalResponseOK {
        file_url(&panel)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn native_pick_save(title: &str, default_name: &str) -> Option<String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSModalResponseOK, NSSavePanel};
    use objc2_foundation::NSString;

    let mtm = MainThreadMarker::new()?;
    let panel = NSSavePanel::savePanel(mtm);
    panel.setMessage(Some(&NSString::from_str(title)));
    panel.setNameFieldStringValue(&NSString::from_str(default_name));
    panel.setCanCreateDirectories(true);
    if panel.runModal() == NSModalResponseOK {
        file_url(&panel)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn file_url(panel: &objc2_app_kit::NSSavePanel) -> Option<String> {
    let url = panel.URL()?;
    let path = url.path()?;
    Some(path.to_string())
}

#[cfg(not(target_os = "macos"))]
fn native_pick_file(title: &str, extensions: &[String]) -> Option<String> {
    let extensions = extensions.iter().map(String::as_str).collect::<Vec<_>>();
    let mut dialog = rfd::FileDialog::new().set_title(title);
    if !extensions.is_empty() {
        dialog = dialog.add_filter("文件", &extensions);
    }
    dialog.pick_file().map(|path| path.display().to_string())
}

#[cfg(not(target_os = "macos"))]
fn native_pick_folder(title: &str) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .pick_folder()
        .map(|path| path.display().to_string())
}

#[cfg(not(target_os = "macos"))]
fn native_pick_save(title: &str, default_name: &str) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(default_name)
        .save_file()
        .map(|path| path.display().to_string())
}
