//! `scribe-desktop`: the desktop and tray app (ui-spec 4). A Tauri 2 window over
//! `scribe_ui_desktop::Desktop`, which drives `scribe-ui-core` as `scribe tui` does: the commands
//! return its view models as JSON, the `screen` event pushes new screens (data, status-bar
//! messages, countdowns, the alert stream) to the window and the tray popover. The web views
//! never see scribed's socket.
//!
//! Phase 16 step 5 added the tray icon (its picture shows the state) and popover, `scribe://`
//! links (a notification click opens the alert; one running app, a second start hands its link
//! over), start at login (off by default, into the tray) and a navigation guard.
//!
//! `scribe-desktop [--socket PATH] [--tray]`; without `--socket`, `SCRIBE_SOCKET`, else the OS
//! default. `--tray` starts with the window hidden (start at login passes it).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use scribe_ui_desktop::scribe_ui_core::access;
use scribe_ui_desktop::scribe_ui_core::driver::Options;
use scribe_ui_desktop::scribe_ui_core::view::{RecordFilter, Screen};
use scribe_ui_desktop::{
    desktop_access, navigation_allowed, prefs, Desktop, Push, Shown, ADMIN_GROUP, VERSION,
};
use serde::Serialize;
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, Rect, RunEvent, Runtime, State, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_dialog::DialogExt;

/// The main window and the tray popover.
const MAIN: &str = "main";
const POPOVER: &str = "tray";
const TRAY: &str = "scribe";
/// The popover's size in logical pixels.
const POPOVER_SIZE: (f64, f64) = (300.0, 200.0);
/// Vite's server, allowed only in debug builds (`tauri dev`).
const DEV_ORIGIN: &str = "http://127.0.0.1:5173";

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

/// The host list scrolled so that row `first` is on top.
#[tauri::command]
fn scroll_hosts(app: State<'_, App>, first: u64) -> Screen {
    app.desktop.scroll_hosts(first)
}

/// The circle in front of alert `id`.
#[tauri::command]
fn mark_alert(app: State<'_, App>, id: u64) -> Screen {
    app.desktop.mark_alert(id)
}

/// A click on a sortable column header, with the column's sort value.
#[tauri::command]
fn sort(app: State<'_, App>, value: String) -> Screen {
    app.desktop.sort(&value)
}

/// A Settings or tray button (`pause_hour`, `wakeup`, `reset_counters`, `reset_caches`,
/// `reload_config`); other names do nothing.
#[tauri::command]
fn control(app: State<'_, App>, name: String) -> Screen {
    app.desktop.control(&name)
}

/// A filter button above a list, by its id (`hosts:new`, `alerts:open`, …); others do nothing.
#[tauri::command]
fn filter(app: State<'_, App>, id: String) -> Screen {
    app.desktop.filter(&id)
}

/// The Settings choice of capture adapters by name; empty: every connected one.
#[tauri::command]
fn set_interfaces(app: State<'_, App>, names: Vec<String>) -> Screen {
    app.desktop.set_interfaces(names)
}

/// The cleanup of the history or of alerts: count what is older, delete what was counted, or leave it.
#[tauri::command]
fn preview_cleanup(
    app: State<'_, App>,
    alerts: bool,
    older_than_s: u64,
    include_kept: bool,
) -> Screen {
    app.desktop
        .preview_cleanup(alerts, older_than_s, include_kept)
}

#[tauri::command]
fn clean_up(app: State<'_, App>) -> Screen {
    app.desktop.clean_up()
}

#[tauri::command]
fn cancel_cleanup(app: State<'_, App>) -> Screen {
    app.desktop.cancel_cleanup()
}

/// Settings' keep-rule editor (`for_s` 0: for good).
#[tauri::command]
fn add_keep_rule(app: State<'_, App>, filter: RecordFilter, for_s: u64) -> Screen {
    app.desktop.add_keep_rule(filter, for_s)
}

#[tauri::command]
fn remove_keep_rule(app: State<'_, App>, id: u64) -> Screen {
    app.desktop.remove_keep_rule(id)
}

/// *Keep history* of the open host or the selected program.
#[tauri::command]
fn keep_history(app: State<'_, App>) -> Screen {
    app.desktop.keep_history()
}

/// Settings' config editor: open it on the file scribed gave (secrets as `<set>`).
#[tauri::command]
fn edit_config(app: State<'_, App>) -> Screen {
    app.desktop.edit_config()
}

/// The editor's text, for scribed to check (nothing is written).
#[tauri::command]
fn config_text(app: State<'_, App>, text: String) -> Screen {
    app.desktop.config_text(text)
}

#[tauri::command]
fn cancel_config_edit(app: State<'_, App>) -> Screen {
    app.desktop.cancel_config_edit()
}

/// Saves the checked edit through the elevated scribe (the OS prompt).
#[tauri::command]
fn save_config(app: State<'_, App>) -> Screen {
    app.desktop.save_config()
}

/// A module's on/off switch (the OS prompt; scribed restarts).
#[tauri::command]
fn set_module(app: State<'_, App>, id: String, on: bool) -> Screen {
    app.desktop.set_module(&id, on)
}

/// A click on the `index`th page of the navigation (pages past the tenth have no number key).
#[tauri::command]
fn open_tab(app: State<'_, App>, index: usize) -> Screen {
    app.desktop.open_tab(index)
}

/// The × next to the host list's search.
#[tauri::command]
fn clear_search(app: State<'_, App>) -> Screen {
    app.desktop.clear_search()
}

/// The × next to the host list's program filter.
#[tauri::command]
fn clear_process(app: State<'_, App>) -> Screen {
    app.desktop.clear_process()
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

/// What the Settings page's About shows besides the view models.
#[derive(Serialize)]
struct AppInfo {
    version: &'static str,
    /// Start at login is on; `None` when the OS's setting can't be read.
    autostart: Option<bool>,
}

#[tauri::command]
fn app_info(handle: AppHandle) -> AppInfo {
    AppInfo {
        version: VERSION,
        autostart: handle.autolaunch().is_enabled().ok(),
    }
}

/// Turns start at login on or off (into the tray); answers with the setting as the OS has it.
#[tauri::command]
fn set_autostart(handle: AppHandle, on: bool) -> Result<AppInfo, String> {
    let launch = handle.autolaunch();
    if on {
        launch.enable()
    } else {
        launch.disable()
    }
    .map_err(|e| format!("start at login: {e}"))?;
    Ok(app_info(handle))
}

/// The tray popover's *Open scribe*.
#[tauri::command]
fn show_main(handle: AppHandle) {
    show_main_window(&handle);
}

/// The window `label` is about to show: from now on it gets the pushed screens, first the current
/// one (it got none while hidden).
fn shown<R: Runtime>(handle: &AppHandle<R>, label: &str) {
    if handle.state::<Shown>().show(label) {
        if let Some(app) = handle.try_state::<App>() {
            let _ = handle.emit_to(label, "screen", app.desktop.screen());
        }
    }
}

/// The window `label` hides: nothing is drawn in it until it shows again.
fn hidden<R: Runtime>(handle: &AppHandle<R>, label: &str) {
    handle.state::<Shown>().hide(label);
}

fn show_main_window<R: Runtime>(handle: &AppHandle<R>) {
    if let Some(popover) = handle.get_webview_window(POPOVER) {
        hidden(handle, POPOVER);
        let _ = popover.hide();
    }
    if let Some(main) = handle.get_webview_window(MAIN) {
        shown(handle, MAIN);
        let _ = main.unminimize();
        let _ = main.show();
        let _ = main.set_focus();
    }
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

/// WebView2's browser arguments for both web views (Windows; ignored elsewhere). wry always sets
/// them in code, and WebView2 then ignores `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, which is how
/// `msedgedriver` asks for its DevTools port: debug builds (the smoke test's) add that variable to
/// wry's defaults. Both web views share one WebView2 environment, so they must get the same value.
/// Release builds keep wry's defaults.
fn browser_args() -> Option<String> {
    if !cfg!(all(windows, debug_assertions)) {
        return None;
    }
    let extra = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").ok()?;
    let extra = extra.trim();
    (!extra.is_empty())
        .then(|| format!("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection {extra}"))
}

/// The tray icon for a state of [`scribe_ui_desktop::scribe_ui_core::view::Tray`].
fn tray_icon(state: &str) -> Option<Image<'static>> {
    let bytes: &'static [u8] = match state {
        "recording" => include_bytes!("../icons/tray/recording.png"),
        "hibernating" => include_bytes!("../icons/tray/hibernating.png"),
        "degraded" => include_bytes!("../icons/tray/degraded.png"),
        _ => include_bytes!("../icons/tray/unreachable.png"),
    };
    Image::from_bytes(bytes).ok()
}

/// Shows the popover under the tray icon (over it when the icon is at the bottom of the screen,
/// as on Windows), or hides it when it is showing. tray-icon gives the icon's place in physical
/// pixels of the monitor it is on, so that monitor's scale sizes the popover; macOS places
/// windows in points, so there the position goes in as logical.
fn toggle_popover<R: Runtime>(handle: &AppHandle<R>, icon: Rect) {
    let Some(popover) = handle.get_webview_window(POPOVER) else {
        return;
    };
    if popover.is_visible().unwrap_or(false) {
        hidden(handle, POPOVER);
        let _ = popover.hide();
        return;
    }
    shown(handle, POPOVER);
    let at = icon.position.to_physical::<f64>(1.0);
    let size = icon.size.to_physical::<f64>(1.0);
    let monitor = handle
        .available_monitors()
        .ok()
        .and_then(|all| {
            all.into_iter().find(|m| {
                let (p, s) = (m.position(), m.size());
                at.x >= f64::from(p.x)
                    && at.x < f64::from(p.x) + f64::from(s.width)
                    && at.y >= f64::from(p.y)
                    && at.y < f64::from(p.y) + f64::from(s.height)
            })
        })
        .or_else(|| popover.current_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        let _ = popover.show();
        return;
    };
    let scale = monitor.scale_factor();
    let (left, top) = (
        f64::from(monitor.position().x),
        f64::from(monitor.position().y),
    );
    let (width, height) = (
        f64::from(monitor.size().width),
        f64::from(monitor.size().height),
    );
    let (w, h) = (POPOVER_SIZE.0 * scale, POPOVER_SIZE.1 * scale);
    let x = (at.x + size.width / 2.0 - w / 2.0).clamp(left, (left + width - w).max(left));
    let y = if at.y > top + height / 2.0 {
        at.y - h
    } else {
        at.y + size.height
    };
    #[cfg(target_os = "macos")]
    let _ = popover.set_position(tauri::LogicalPosition::new(x / scale, y / scale));
    #[cfg(not(target_os = "macos"))]
    let _ = popover.set_position(tauri::PhysicalPosition::new(x, y));
    let _ = popover.show();
    let _ = popover.set_focus();
}

/// The web views may only show the app's own pages (ui-spec 4 *Security*).
fn navigation_guard<R: Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("navigation-guard")
        .on_navigation(|_, url| {
            navigation_allowed(url.as_str(), cfg!(debug_assertions).then_some(DEV_ORIGIN))
        })
        .build()
}

/// Opens what a `scribe://` link names, then shows the window on it.
fn open_link<R: Runtime>(handle: &AppHandle<R>, url: &str) {
    let screen = handle.state::<App>().desktop.open_link(url);
    let _ = handle.emit_to(MAIN, "screen", screen);
    show_main_window(handle);
}

fn main() {
    let socket = socket();
    let hidden_start = std::env::args().any(|a| a == "--tray");
    let app = tauri::Builder::default()
        // First, so a second start hands its arguments (a scribe:// link) to the running app.
        .plugin(tauri_plugin_single_instance::init(|handle, _args, _cwd| {
            show_main_window(handle);
        }))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--tray"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(navigation_guard())
        .manage(Shown::new(if hidden_start { &[] } else { &[MAIN] }))
        .invoke_handler(tauri::generate_handler![
            screen,
            key,
            click_row,
            set_rows,
            scroll_hosts,
            mark_alert,
            sort,
            filter,
            control,
            set_interfaces,
            preview_cleanup,
            clean_up,
            cancel_cleanup,
            add_keep_rule,
            remove_keep_rule,
            keep_history,
            edit_config,
            config_text,
            cancel_config_edit,
            save_config,
            set_module,
            open_tab,
            clear_search,
            clear_process,
            export,
            app_info,
            set_autostart,
            show_main
        ])
        .setup(move |app| {
            let prefs_path = app
                .path()
                .app_config_dir()
                .ok()
                .map(|d| d.join(prefs::FILE));
            let settings = prefs_path.as_deref().map(prefs::load).unwrap_or_default();

            // The window, from tauri.conf.json (`create: false` there), made here so it gets the
            // same browser arguments as the popover.
            let args = browser_args();
            let config = app
                .config()
                .app
                .windows
                .iter()
                .find(|w| w.label == MAIN)
                .cloned()
                .ok_or("tauri.conf.json has no main window")?;
            let mut window = WebviewWindowBuilder::from_config(app, &config)?;
            if let Some(args) = &args {
                window = window.additional_browser_args(args);
            }
            window.build()?;

            // The tray icon: a click shows the popover, the menu opens the window or quits.
            let open = MenuItemBuilder::with_id("open", "Open scribe").build(app)?;
            let quit = MenuItemBuilder::with_id("quit", "Quit scribe").build(app)?;
            let menu = MenuBuilder::new(app).items(&[&open, &quit]).build()?;
            let mut tray = TrayIconBuilder::with_id(TRAY)
                .tooltip("scribe")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|handle, event| match event.id().as_ref() {
                    "open" => show_main_window(handle),
                    "quit" => handle.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|icon, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        rect,
                        ..
                    } = event
                    {
                        toggle_popover(icon.app_handle(), rect);
                    }
                });
            if let Some(icon) = tray_icon("unreachable") {
                tray = tray.icon(icon);
            }
            tray.build(app)?;

            // The popover: hidden until the icon is clicked, hidden again when it loses focus.
            let mut popover =
                WebviewWindowBuilder::new(app, POPOVER, WebviewUrl::App("tray.html".into()))
                    .title("scribe")
                    .inner_size(POPOVER_SIZE.0, POPOVER_SIZE.1)
                    .resizable(false)
                    .decorations(false)
                    .always_on_top(true)
                    .skip_taskbar(true)
                    // A tray click doesn't make the app active on macOS: without this the
                    // first click on the popover only focuses it.
                    .accept_first_mouse(true)
                    .visible(false);
            if let Some(args) = &args {
                popover = popover.additional_browser_args(args);
            }
            let popover = popover.build()?;
            let hide = popover.clone();
            popover.on_window_event(move |event| {
                if let WindowEvent::Focused(false) = event {
                    hidden(hide.app_handle(), POPOVER);
                    let _ = hide.hide();
                }
            });

            // Closing the window keeps the app in the tray; Quit is in the tray's menu.
            if let Some(main) = app.get_webview_window(MAIN) {
                let window = main.clone();
                main.on_window_event(move |event| {
                    match event {
                        WindowEvent::CloseRequested { api, .. } => {
                            api.prevent_close();
                            hidden(window.app_handle(), MAIN);
                            let _ = window.hide();
                        }
                        // Whatever showed it (the system can too), a window in use is drawn.
                        WindowEvent::Focused(true) => shown(window.app_handle(), MAIN),
                        _ => {}
                    }
                });
                if hidden_start {
                    let _ = main.hide();
                }
            }

            // Screens go to the windows that are showing: drawing hidden ones cost 4 % of a core.
            // The tray icon always follows the state.
            let handle = app.handle().clone();
            let shown_state = Arc::new(Mutex::new(String::new()));
            let push: Push = Arc::new(move |s: Screen| {
                let mut shown = shown_state.lock().unwrap_or_else(|e| e.into_inner());
                if *shown != s.tray.state {
                    if let Some(tray) = handle.tray_by_id(TRAY) {
                        let _ = tray.set_icon(tray_icon(&s.tray.state));
                        let _ = tray.set_tooltip(Some(format!("scribe: {}", s.tray.label)));
                    }
                    shown.clone_from(&s.tray.state);
                }
                drop(shown);
                for label in handle.state::<Shown>().labels() {
                    let _ = handle.emit_to(label, "screen", &s);
                }
            });
            let access = desktop_access(access::detect(ADMIN_GROUP));
            let desktop = tauri::async_runtime::block_on(async move {
                Desktop::start(Options::new(socket), settings, access, push)
            });
            app.manage(App {
                desktop,
                prefs: prefs_path,
            });

            // scribe:// links: registered at run time where the OS allows it (Linux; Windows in
            // development: the installers register it), and the one the app was started with.
            #[cfg(any(target_os = "linux", all(debug_assertions, windows)))]
            if let Err(e) = app.deep_link().register_all() {
                eprintln!("scribe-desktop: scribe:// links not registered: {e}");
            }
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    open_link(&handle, url.as_str());
                }
            });
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for url in urls {
                    open_link(app.handle(), url.as_str());
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("the window opens");
    app.run(|handle, event| match event {
        // The window was closed (hidden): the app goes on in the tray.
        RunEvent::ExitRequested {
            code: None, api, ..
        } => api.prevent_exit(),
        RunEvent::Exit => {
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
        _ => {}
    });
}
