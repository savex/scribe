//! `scribe-desktop`: the desktop app (ui-spec 4). A Tauri 2 window over
//! `scribe_ui_desktop::Desktop`, which drives `scribe-ui-core` as `scribe tui` does: the commands
//! return its view models as JSON, the `screen` event pushes new screens (data, status-bar
//! messages, countdowns, the alert stream). The web view never sees scribed's socket.
//!
//! `scribe-desktop [--socket PATH]`; without it `SCRIBE_SOCKET`, else the OS default.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Arc;

use scribe_ui_desktop::scribe_ui_core::access;
use scribe_ui_desktop::scribe_ui_core::driver::Options;
use scribe_ui_desktop::scribe_ui_core::view::Screen;
use scribe_ui_desktop::{prefs, Desktop, Push, ADMIN_GROUP};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
use tauri_plugin_dialog::DialogExt;

/// The window the screens are pushed to.
const WINDOW: &str = "main";

struct App {
    desktop: Desktop,
    prefs: Option<PathBuf>,
}

#[tauri::command]
fn screen(app: State<'_, App>) -> Screen {
    app.desktop.screen()
}

#[tauri::command]
fn key(app: State<'_, App>, name: String) -> Screen {
    app.desktop.key(&name)
}

#[tauri::command]
fn click_row(app: State<'_, App>, index: u64) -> Screen {
    app.desktop.click_row(index)
}

#[tauri::command]
fn set_rows(app: State<'_, App>, rows: u64) -> Screen {
    app.desktop.set_rows(rows)
}

/// Asks for a file in the save dialog (the app opens it, so the web view never names a path),
/// then exports to it as the user, as `scribe export` does.
#[tauri::command]
async fn export(handle: AppHandle, app: State<'_, App>) -> Result<Screen, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle
        .dialog()
        .file()
        .set_title("Export hosts and baseline")
        .add_filter("JSON", &["json"])
        .set_file_name("scribe-export.json")
        .save_file(move |path| {
            let _ = tx.send(path);
        });
    let path = rx.await.ok().flatten().and_then(|p| p.into_path().ok());
    Ok(match path {
        Some(path) => app.desktop.export(path),
        None => app.desktop.screen(),
    })
}

/// `--socket PATH` (or `--socket=PATH`), else `SCRIBE_SOCKET`, else the OS default.
fn socket() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--socket" {
            if let Some(path) = args.next() {
                return PathBuf::from(path);
            }
        } else if let Some(path) = arg.strip_prefix("--socket=") {
            return PathBuf::from(path);
        }
    }
    std::env::var_os(scribe_api::SOCKET_ENV)
        .filter(|v| !v.is_empty())
        .map_or_else(
            || PathBuf::from(scribe_api::default_socket()),
            PathBuf::from,
        )
}

fn main() {
    let socket = socket();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            screen, key, click_row, set_rows, export
        ])
        .setup(move |app| {
            let prefs_path = app
                .path()
                .app_config_dir()
                .ok()
                .map(|d| d.join(prefs::FILE));
            let settings = prefs_path.as_deref().map(prefs::load).unwrap_or_default();
            let handle = app.handle().clone();
            let push: Push = Arc::new(move |s| {
                let _ = handle.emit_to(WINDOW, "screen", s);
            });
            let access = access::detect(ADMIN_GROUP);
            let desktop = tauri::async_runtime::block_on(async move {
                Desktop::start(Options::new(socket), settings, access, push)
            });
            app.manage(App {
                desktop,
                prefs: prefs_path,
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("the window opens");
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            let app = handle.state::<App>();
            if let Some(path) = &app.prefs {
                if let Err(e) = prefs::save(path, &app.desktop.settings()) {
                    eprintln!(
                        "scribe-desktop: the view settings were not saved to {}: {e}",
                        path.display()
                    );
                }
            }
        }
    });
}
