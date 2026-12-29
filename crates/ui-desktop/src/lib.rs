//! `scribe-ui-desktop`: the desktop app's command layer (ui-spec 4, phase 16 step 4), kept apart
//! from Tauri so it builds and is tested with the rest of the workspace. The Tauri crate in
//! `ui/src-tauri/` only turns its methods into commands and its pushes into events.
//!
//! A [`Desktop`] owns a [`Ui`] of the [`Flavor::Desktop`] kind and the `scribe-ui-core` driver,
//! as `scribe tui` does: keys and clicks go in ([`Desktop::key`], [`Desktop::click_row`]), every
//! call answers with the [`Screen`] to draw, and a pump task pushes a new [`Screen`] whenever
//! `Ui::redraw_due` says so (data at the refresh interval, status-bar messages, countdowns, the
//! alert stream). The web view never sees the socket: it gets view models only.

pub mod prefs;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use scribe_core::Clock;
use scribe_ui_core::access::Access;
use scribe_ui_core::driver::{self, Handle, Options, Request};
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Control, Flavor, Key, Ui};
use scribe_ui_core::view::Screen;

pub use scribe_ui_core;

/// The group control calls need unless the daemon says otherwise (`[api] admin_group`).
pub const ADMIN_GROUP: &str = "scribe-admin";
/// Longest wait between pump turns; countdowns are pushed at this pace.
pub const TICK: Duration = Duration::from_millis(200);
/// Host rows the window shows at most (a front end asking for more gets this many).
pub const MAX_ROWS: u64 = 200;

/// Where pushed screens go (the Tauri crate emits them as the `screen` event).
pub type Push = Arc<dyn Fn(Screen) + Send + Sync>;

/// A key as the web view names it (`KeyboardEvent.key`): one character, or one of `Enter`,
/// `Escape`, `ArrowUp`, `ArrowDown`, `ArrowRight`, `ArrowLeft`, `PageUp`, `PageDown`, `Home`, `End`, `Backspace`, `F1`.
/// Also `Alt+<letter>` (keys.ts names Alt keys by their place). Anything else is not a scribe key.
pub fn key_from_dom(name: &str) -> Option<Key> {
    let key = match name {
        "Enter" => Key::Enter,
        "Escape" | "Esc" => Key::Esc,
        "ArrowUp" | "Up" => Key::Up,
        "ArrowDown" | "Down" => Key::Down,
        "ArrowRight" | "Right" => Key::Right,
        "ArrowLeft" | "Left" => Key::Left,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "Home" => Key::Home,
        "End" => Key::End,
        "Backspace" => Key::Backspace,
        "F1" => Key::F1,
        // Alt (Option) with a letter, as keys.ts names it from `KeyboardEvent.code`.
        alt if alt.starts_with("Alt+") => {
            let mut chars = alt["Alt+".len()..].chars();
            let c = chars.next()?.to_ascii_lowercase();
            if chars.next().is_some() || !c.is_ascii_alphabetic() {
                return None;
            }
            Key::Alt(c)
        }
        other => {
            let mut chars = other.chars();
            let c = chars.next()?;
            if chars.next().is_some() || c.is_control() {
                return None;
            }
            Key::Char(c)
        }
    };
    Some(key)
}

/// The windows that are showing, by label. Pushed screens go only to these: a hidden web view
/// draws what it gets all the same, which costs more than the rest of the app.
#[derive(Debug, Default)]
pub struct Shown(Mutex<Vec<String>>);

impl Shown {
    pub fn new(labels: &[&str]) -> Self {
        Self(Mutex::new(labels.iter().map(|l| (*l).to_owned()).collect()))
    }

    /// `label` shows; true when it didn't before, so it needs the current screen.
    pub fn show(&self, label: &str) -> bool {
        let mut shown = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let new = !shown.iter().any(|l| l == label);
        if new {
            shown.push(label.to_owned());
        }
        new
    }

    pub fn hide(&self, label: &str) {
        let mut shown = self.0.lock().unwrap_or_else(|e| e.into_inner());
        shown.retain(|l| l != label);
    }

    pub fn labels(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// What a `scribe://` link opens (ui-spec 4 *Notifications*: a notification click opens the
/// alert).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// `scribe://alert/<id>`
    Alert(u64),
    /// `scribe://host/<name>`
    Host(String),
}

/// The scheme the app registers.
pub const SCHEME: &str = "scribe";
/// Longest link read; anything longer is not a scribe link.
pub const MAX_LINK: usize = 300;

/// Reads a `scribe://` link strictly: `scribe://alert/<digits>` or `scribe://host/<name>` (letters,
/// digits, `.`, `-`, `_`, `:` for IPv6; at most 253), an optional trailing `/`. Anything else
/// (another scheme, a query, percent escapes, more path) is no link, so a link can only ever
/// select a page and a row.
pub fn parse_link(url: &str) -> Option<Link> {
    if url.len() > MAX_LINK {
        return None;
    }
    let rest = url.strip_prefix("scribe://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (kind, arg) = rest.split_once('/')?;
    match kind {
        "alert" => {
            if arg.is_empty() || arg.len() > 20 || !arg.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            arg.parse().ok().map(Link::Alert)
        }
        "host" => {
            let ok = !arg.is_empty()
                && arg.len() <= 253
                && arg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
            ok.then(|| Link::Host(arg.to_ascii_lowercase()))
        }
        _ => None,
    }
}

/// scribe's version, from the `v*` tag through the workspace (the Tauri shell's own
/// `Cargo.toml` version is not kept up to date).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where the app's own pages are served from: `tauri://localhost` (Linux, macOS) and
/// `http(s)://tauri.localhost` (Windows).
pub const APP_ORIGINS: [&str; 3] = [
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
];

/// Whether a web view may navigate to `url` (ui-spec 4 *Security*): only to the app's own pages,
/// and in development to `dev_origin` (Vite's server); never to a remote page, a `file:` URL or
/// a `scribe://` link (links go to [`parse_link`] through the deep-link handler, not the web view).
pub fn navigation_allowed(url: &str, dev_origin: Option<&str>) -> bool {
    let within = |origin: &str| {
        url.strip_prefix(origin)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
    };
    APP_ORIGINS.iter().any(|o| within(o)) || dev_origin.is_some_and(within)
}

/// The access the desktop app works with: on Windows a user outside the admin group elevates
/// each control call through UAC (the matching `scribe.exe` command, run elevated), so the
/// controls aren't read-only there.
pub fn desktop_access(access: Access) -> Access {
    match access {
        Access::Refused(_) if cfg!(windows) => {
            Access::Elevate(scribe_ui_core::access::Elevation::Uac)
        }
        other => other,
    }
}

struct State {
    ui: Ui,
    handle: Handle,
}

impl State {
    fn send(&self, requests: Vec<Request>) {
        for r in requests {
            self.handle.send(r);
        }
    }

    /// The screen after the user's own input (drawn at once, as the TUI does).
    fn drawn_screen(&mut self) -> Screen {
        let screen = self.ui.screen();
        self.ui.drawn();
        screen
    }
}

/// The desktop app's session with scribed.
pub struct Desktop {
    state: Arc<Mutex<State>>,
    pump: tokio::task::JoinHandle<()>,
}

impl Desktop {
    /// Starts the driver and the pump on the current Tokio runtime. `options.clock` is the
    /// clock of the whole session; `options.elevation` is set from `access`.
    pub fn start(mut options: Options, settings: ViewSettings, access: Access, push: Push) -> Self {
        let clock = options.clock.clone();
        // Outside the admin group: scribed asks polkit (Linux), or this program obtains the
        // Authorization Services right (macOS), for each control call (ui-spec 2.4).
        options.elevation = access.elevation();
        let mut ui = Ui::new(Flavor::Desktop, clock.clone(), settings, access);
        ui.set_local(scribe_ui_core::doctor::LocalFacts::probe());
        let (handle, events) = driver::spawn(options);
        let first = ui.start();
        let state = State { ui, handle };
        state.send(first);
        let state = Arc::new(Mutex::new(state));
        let pump = tokio::spawn(pump(state.clone(), events, clock, push));
        Self { state, pump }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The screen now.
    pub fn screen(&self) -> Screen {
        self.lock().drawn_screen()
    }

    /// A key press (as [`key_from_dom`] reads it); an unknown key changes nothing.
    pub fn key(&self, name: &str) -> Screen {
        let mut state = self.lock();
        if let Some(key) = key_from_dom(name) {
            let requests = state.ui.key(key);
            state.send(requests);
        }
        state.drawn_screen()
    }

    /// A click on row `index` of the page's list (from the top of the whole list).
    pub fn click_row(&self, index: u64) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.click_row(index);
        state.send(requests);
        state.drawn_screen()
    }

    /// How many list rows fit in the window (1 to [`MAX_ROWS`]).
    pub fn set_rows(&self, rows: u64) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.set_rows(rows.clamp(1, MAX_ROWS));
        state.send(requests);
        state.drawn_screen()
    }

    /// The host list scrolled so that row `first` is on top (wheel, gestures, scroll bar).
    pub fn scroll_hosts(&self, first: u64) -> Screen {
        self.with_ui(|ui| ui.scroll_hosts(first))
    }

    /// The circle in front of alert `id`: marks it or takes the mark away.
    pub fn mark_alert(&self, id: u64) -> Screen {
        self.with_ui(|ui| {
            ui.mark_alert(id);
            vec![]
        })
    }

    /// A click on a sortable column header: sorts by the sort switch's `value` (`last seen`,
    /// `connections`, `sent`, `name`, as the column's `sort` names it); the sorted column turns
    /// the order over (ui-spec 2.6 item 4). Anything else changes nothing.
    pub fn sort(&self, value: &str) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.sort_by(value);
        state.send(requests);
        state.drawn_screen()
    }

    /// Export to `path`, written by this program as the user (the path comes from the save
    /// dialog, never from the web view).
    pub fn export(&self, path: PathBuf) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.export(path);
        state.send(requests);
        state.drawn_screen()
    }

    /// A button of the Settings page or the tray popover, by name (`pause_hour`, `wakeup`,
    /// `reset_counters`, `reset_caches`, `reload_config`); an unknown name changes nothing.
    pub fn control(&self, name: &str) -> Screen {
        let mut state = self.lock();
        if let Some(control) = Control::from_name(name) {
            let requests = state.ui.control(control);
            state.send(requests);
        }
        state.drawn_screen()
    }

    /// A filter button above a list (`hosts:new`, `alerts:open`, `programs:active`, …).
    pub fn filter(&self, id: &str) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.filter(id);
        state.send(requests);
        state.drawn_screen()
    }

    /// The Settings choice of capture adapters; empty: every connected one.
    pub fn set_interfaces(&self, names: Vec<String>) -> Screen {
        let mut state = self.lock();
        let requests = state.ui.set_interfaces(names);
        state.send(requests);
        state.drawn_screen()
    }

    /// Settings' config editor: open it, the text typed (scribed checks it), cancel, save
    /// (through the OS prompt).
    pub fn edit_config(&self) -> Screen {
        self.with_ui(|ui| ui.edit_config())
    }

    pub fn config_text(&self, text: String) -> Screen {
        self.with_ui(|ui| ui.config_text(text))
    }

    pub fn cancel_config_edit(&self) -> Screen {
        self.with_ui(|ui| ui.cancel_config_edit())
    }

    pub fn save_config(&self) -> Screen {
        self.with_ui(|ui| ui.save_config())
    }

    /// The cleanup of the history (Settings) or of `alerts` (Alerts): count what is older than
    /// `older_than_s`, delete it, or leave it.
    pub fn preview_cleanup(&self, alerts: bool, older_than_s: u64, include_kept: bool) -> Screen {
        self.with_ui(|ui| ui.preview_cleanup(alerts, older_than_s, include_kept))
    }

    pub fn clean_up(&self) -> Screen {
        self.with_ui(|ui| ui.clean_up())
    }

    pub fn cancel_cleanup(&self) -> Screen {
        self.with_ui(|ui| ui.cancel_cleanup())
    }

    /// Settings' keep-rule editor; `for_s` 0 keeps for good.
    pub fn add_keep_rule(&self, filter: scribe_ui_core::view::RecordFilter, for_s: u64) -> Screen {
        self.with_ui(|ui| ui.add_keep_rule(filter, for_s))
    }

    pub fn remove_keep_rule(&self, id: u64) -> Screen {
        self.with_ui(|ui| ui.remove_keep_rule(id))
    }

    /// *Keep history* of the open host or the selected program.
    pub fn keep_history(&self) -> Screen {
        self.with_ui(|ui| ui.keep_history())
    }

    /// A module's on/off switch (through the OS prompt; scribed restarts).
    pub fn set_module(&self, id: &str, on: bool) -> Screen {
        self.with_ui(|ui| ui.set_module(id, on))
    }

    /// A click on the `index`th page of the navigation.
    pub fn open_tab(&self, index: usize) -> Screen {
        self.with_ui(|ui| ui.open_tab(index))
    }

    /// The × next to the host list's search and program filter.
    pub fn clear_search(&self) -> Screen {
        self.with_ui(|ui| ui.clear_search())
    }

    pub fn clear_process(&self) -> Screen {
        self.with_ui(|ui| ui.clear_process())
    }

    fn with_ui(&self, f: impl FnOnce(&mut Ui) -> Vec<Request>) -> Screen {
        let mut state = self.lock();
        let requests = f(&mut state.ui);
        state.send(requests);
        state.drawn_screen()
    }

    /// Opens what a `scribe://` link names; anything [`parse_link`] doesn't read changes nothing.
    pub fn open_link(&self, url: &str) -> Screen {
        let mut state = self.lock();
        let requests = match parse_link(url) {
            Some(Link::Alert(id)) => state.ui.open_alert(id),
            Some(Link::Host(name)) => state.ui.open_host(&name),
            None => vec![],
        };
        state.send(requests);
        state.drawn_screen()
    }

    /// The view switches now, to remember them.
    pub fn settings(&self) -> ViewSettings {
        self.lock().ui.settings().clone()
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        // The driver ends when its handle and event receiver go: both live in the pump's state.
        self.pump.abort();
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// Feeds driver events to the `Ui`, applies countdowns that ended and pushes a screen whenever a
/// redraw is due, until the driver ends.
async fn pump(
    state: Arc<Mutex<State>>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<scribe_ui_core::data::Event>,
    clock: Arc<dyn Clock>,
    push: Push,
) {
    loop {
        let wait = lock(&state)
            .ui
            .next_wakeup()
            .and_then(|t| t.duration_since(clock.now()).ok())
            .map_or(TICK, |d| d.min(TICK));
        tokio::select! {
            event = events.recv() => match event {
                Some(e) => {
                    let mut s = lock(&state);
                    let requests = s.ui.event(e);
                    s.send(requests);
                }
                None => break,
            },
            _ = tokio::time::sleep(wait) => {}
        }
        let screen = {
            let mut s = lock(&state);
            let requests = s.ui.tick();
            s.send(requests);
            s.ui.redraw_due().then(|| s.ui.screen())
        };
        if let Some(screen) = screen {
            push(screen);
        }
    }
}
