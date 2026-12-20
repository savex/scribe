//! [`Ui`]: one interface's state (page, selection, switches, messages, view settings) over the
//! [`Model`]. Keys and driver events go in; [`Request`]s for the driver and a [`Screen`] come
//! out. Time comes from a [`Clock`], so countdowns and message lifetimes are testable.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_api::pb;
use scribe_core::Clock;
use serde::Serialize;

use crate::access::Access;
use crate::action::{self, Action};
use crate::data::{Event, Model, RedrawGate, PAGE_SIZE};
use crate::driver::Request;
use crate::settings::ViewSettings;
use crate::switch::{duration_of, hibernate_values, Apply, Press, SwitchKey, SwitchKind, Switches};
use crate::view::{
    self, Banner, KeyItem, KeyLine, PageView, Screen, Section, StatusBar, Summary, Tab,
};
use crate::{Message, Messages};

/// Which interface: the desktop app adds the Overview and Settings pages, starts on the
/// Overview and doesn't quit on `q`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Flavor {
    Terminal,
    Desktop,
}

/// A page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "page", content = "id", rename_all = "snake_case")]
pub enum Page {
    Keys,
    /// The desktop's start page.
    Overview,
    Hosts,
    Alerts,
    Programs,
    /// A module's page, by module id.
    Module(String),
    Settings,
}

/// A key as both interfaces deliver it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Backspace,
    F1,
}

/// Rows a list shows until the interface says how many fit.
pub const DEFAULT_ROWS: u64 = 17;

/// The Overview reads its chart and busiest hosts again at most this often (adding every host's
/// hours up costs scribed more than a status).
pub const OVERVIEW_EVERY: Duration = Duration::from_secs(30);

/// What the desktop's buttons do besides keys (Settings, tray popover).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Hibernate for an hour (the tray's *Pause 1 h*).
    PauseHour,
    Wakeup,
    /// Zero the counters `status` shows.
    ResetCounters,
    /// Write pending batches, clear the host and DNS caches.
    ResetCaches,
    /// Re-read the config file.
    ReloadConfig,
}

impl Control {
    /// By the name the front end sends; anything else is no control.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "pause_hour" => Self::PauseHour,
            "wakeup" => Self::Wakeup,
            "reset_counters" => Self::ResetCounters,
            "reset_caches" => Self::ResetCaches,
            "reload_config" => Self::ReloadConfig,
            _ => return None,
        })
    }

    fn action(self) -> Action {
        let reset = |counters, caches, config| Action::Reset {
            counters,
            caches,
            config,
        };
        match self {
            Self::PauseHour => Action::Hibernate { for_s: Some(3600) },
            Self::Wakeup => Action::Wakeup,
            Self::ResetCounters => reset(true, false, false),
            Self::ResetCaches => reset(false, true, false),
            Self::ReloadConfig => reset(false, false, true),
        }
    }
}

/// Tab labels of module pages.
fn module_label(id: &str) -> String {
    match id {
        "url" => "Url".into(),
        "encdns" => "EncDNS".into(),
        "heartbeat" => "Beat".into(),
        "kperf" => "Kperf".into(),
        other => {
            let mut c = other.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        }
    }
}

/// An interface's state.
pub struct Ui {
    flavor: Flavor,
    clock: Arc<dyn Clock>,
    pub model: Model,
    settings: ViewSettings,
    switches: Switches,
    messages: Messages,
    access: Access,
    page: Page,
    rows: u64,
    host_first: u64,
    host_selected: u64,
    /// The host whose details are open.
    detail: Option<String>,
    /// `/` typed: the search being edited.
    editing: Option<String>,
    alert_selected: usize,
    program_selected: usize,
    /// A `scribe://alert/<id>` link whose alert wasn't listed yet: selected when it arrives.
    pending_alert: Option<u64>,
    /// When the Overview's chart and busiest hosts were last asked for.
    overview_read: Option<SystemTime>,
    gate: RedrawGate,
    /// The status-bar message on the last screen drawn (its text and end), so a new message or
    /// one that ended redraws at once instead of waiting for the data interval.
    drawn_message: Option<(String, SystemTime)>,
    quit: bool,
}

impl Ui {
    pub fn new(
        flavor: Flavor,
        clock: Arc<dyn Clock>,
        settings: ViewSettings,
        access: Access,
    ) -> Self {
        let settings = settings.checked();
        let mut model = Model::default();
        model.hosts.set_query(crate::data::HostQuery {
            sort: settings.host_sort().into(),
            filter: settings.host_filter().into(),
            ..Default::default()
        });
        Self {
            flavor,
            clock,
            model,
            settings,
            switches: Switches::default(),
            messages: Messages::default(),
            access,
            page: match flavor {
                Flavor::Desktop => Page::Overview,
                Flavor::Terminal => Page::Hosts,
            },
            rows: DEFAULT_ROWS,
            host_first: 0,
            host_selected: 0,
            detail: None,
            editing: None,
            alert_selected: 0,
            program_selected: 0,
            pending_alert: None,
            overview_read: None,
            gate: RedrawGate::default(),
            drawn_message: None,
            quit: false,
        }
    }

    pub fn settings(&self) -> &ViewSettings {
        &self.settings
    }

    pub fn page(&self) -> &Page {
        &self.page
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    pub fn quit_requested(&self) -> bool {
        self.quit
    }

    fn now(&self) -> SystemTime {
        self.clock.now()
    }

    fn now_ms(&self) -> i64 {
        self.now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64)
    }

    fn say(&mut self, message: Message) {
        let now = self.now();
        self.messages.say(message, now);
        self.model.mark_dirty();
    }

    /// The pages on the tab row, in order.
    pub fn pages(&self) -> Vec<Page> {
        let mut pages = vec![Page::Keys];
        if self.flavor == Flavor::Desktop {
            pages.push(Page::Overview);
        }
        pages.extend([Page::Hosts, Page::Alerts, Page::Programs]);
        let mut modules: Vec<&pb::Module> =
            self.model.modules.iter().filter(|m| m.enabled).collect();
        modules.sort_by_key(|m| match m.id.as_str() {
            "url" => 0,
            "encdns" => 1,
            "heartbeat" => 2,
            "kperf" => 3,
            _ => 4,
        });
        pages.extend(modules.into_iter().map(|m| Page::Module(m.id.clone())));
        if self.flavor == Flavor::Desktop {
            pages.push(Page::Settings);
        }
        pages.truncate(10);
        pages
    }

    fn page_label(page: &Page) -> String {
        match page {
            Page::Keys => "Keys".into(),
            Page::Overview => "Overview".into(),
            Page::Hosts => "Hosts".into(),
            Page::Alerts => "Alerts".into(),
            Page::Programs => "Programs".into(),
            Page::Module(id) => module_label(id),
            Page::Settings => "Settings".into(),
        }
    }

    fn tab_key(i: usize) -> String {
        if i == 9 {
            "0".into()
        } else {
            (i + 1).to_string()
        }
    }

    // --------------------------------------------------------------------------------- input

    /// What to ask the driver for when the interface starts.
    pub fn start(&mut self) -> Vec<Request> {
        vec![
            Request::SetRefresh(self.settings.refresh_interval()),
            Request::Config,
        ]
    }

    /// How many list rows fit; returns the reads that makes necessary.
    pub fn set_rows(&mut self, rows: u64) -> Vec<Request> {
        self.rows = rows.max(1);
        self.scroll_to_selection();
        self.page_reads(false)
    }

    /// Opens a page.
    pub fn go(&mut self, page: Page) -> Vec<Request> {
        self.page = page;
        self.detail = None;
        self.editing = None;
        self.model.mark_dirty();
        self.page_reads(true)
    }

    /// The reads the current page needs: missing pages only, or everything again (`refresh`).
    fn page_reads(&mut self, refresh: bool) -> Vec<Request> {
        if !self.model.conn.is_connected() {
            return vec![];
        }
        match (&self.page, &self.detail) {
            (Page::Hosts, Some(host)) => vec![self.hours_request(host)],
            (Page::Hosts, None) => {
                self.model.hosts.keep_only(self.host_first, self.rows);
                let requests = if refresh {
                    self.model.hosts.refresh(self.host_first, self.rows)
                } else {
                    self.model.hosts.missing(self.host_first, self.rows)
                };
                requests.into_iter().map(Request::Hosts).collect()
            }
            (Page::Programs, _) if refresh || self.model.processes.is_none() => {
                vec![Request::Processes(pb::ListProcessesRequest::default())]
            }
            (Page::Settings, _) if refresh => vec![Request::Config],
            (Page::Overview, _) => {
                let now = self.now();
                let due = self
                    .overview_read
                    .is_none_or(|at| now.duration_since(at).map_or(true, |d| d >= OVERVIEW_EVERY));
                if !(due && (refresh || self.model.busiest.is_none())) {
                    return vec![];
                }
                self.overview_read = Some(now);
                let since = self.now_ms() - 23 * 3_600_000;
                vec![
                    Request::HostHours(pb::ListHostHoursRequest {
                        host: String::new(),
                        since_ms: Some(since),
                    }),
                    Request::Busiest,
                ]
            }
            _ => vec![],
        }
    }

    fn hours_request(&self, host: &str) -> Request {
        let span = self.settings.window_span();
        let since = self.now_ms() - span.as_millis() as i64;
        Request::HostHours(pb::ListHostHoursRequest {
            host: host.to_owned(),
            since_ms: Some(since),
        })
    }

    /// Takes a driver event; returns what to read next.
    pub fn event(&mut self, event: Event) -> Vec<Request> {
        let mut requests = Vec::new();
        match &event {
            Event::Done(outcome) => {
                if let Some(why) = &outcome.effect.refused {
                    self.access = Access::Refused(why.clone());
                }
            }
            Event::Conn(state) if state.is_connected() => {
                // (Re)connected: everything on screen is read again.
                self.model.apply(event);
                self.overview_read = None;
                return self.page_reads(true);
            }
            Event::Alerts(_) | Event::Alert(_) if self.pending_alert.is_some() => {
                self.model.apply(event);
                self.select_pending_alert();
                self.flush_model_messages();
                return requests;
            }
            Event::Status(..) => {
                let frozen = self.settings.frozen();
                self.model.apply(event);
                if !frozen {
                    requests = self.page_reads(true);
                }
                self.flush_model_messages();
                return requests;
            }
            Event::Hosts(..) => {
                self.model.apply(event);
                self.scroll_to_selection();
                return self.page_reads(false);
            }
            _ => {}
        }
        self.model.apply(event);
        self.flush_model_messages();
        requests
    }

    fn flush_model_messages(&mut self) {
        let messages = std::mem::take(&mut self.model.messages);
        if !messages.is_empty() {
            let now = self.now();
            self.messages.say_all(messages, now);
        }
    }

    /// Switches whose countdown ended: applies them. Call it often (every 100 ms or at
    /// [`Self::next_wakeup`]).
    pub fn tick(&mut self) -> Vec<Request> {
        self.flush_model_messages();
        let due = self.switches.tick(self.now());
        if due.is_empty() {
            return vec![];
        }
        self.model.mark_dirty();
        self.apply_switches(due)
    }

    /// When something changes on its own next (a countdown or a message ends).
    pub fn next_wakeup(&self) -> Option<SystemTime> {
        [self.switches.next_deadline(), self.messages.expires()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether to redraw for data now: coalesced to the refresh interval, never while frozen;
    /// countdowns redraw every tick.
    pub fn redraw_due(&mut self) -> bool {
        let now = self.now();
        let dirty = self.model.is_dirty();
        if !self.switches.is_empty() {
            self.drawn_at(now);
            return true;
        }
        // A status-bar message that came or went: at once (an action's result lasts 3–6 s,
        // which a 5 or 10 s refresh would miss), except while frozen.
        if !self.settings.frozen() && self.message_on_screen(now) != self.drawn_message {
            self.drawn_at(now);
            return true;
        }
        let due = self.gate.due(
            dirty,
            self.settings.refresh_interval(),
            self.settings.frozen(),
            now,
        );
        if due {
            self.model.drawn();
            self.drawn_message = self.message_on_screen(now);
        }
        due
    }

    /// A redraw after the user's own input (keys redraw at once).
    pub fn drawn(&mut self) {
        let now = self.now();
        self.drawn_at(now);
    }

    fn drawn_at(&mut self, now: SystemTime) {
        self.gate.drawn(now);
        self.model.drawn();
        self.drawn_message = self.message_on_screen(now);
    }

    /// The status-bar message a screen drawn at `now` shows, with when it ends.
    fn message_on_screen(&self, now: SystemTime) -> Option<(String, SystemTime)> {
        let text = self.messages.current(now)?.text.clone();
        Some((text, self.messages.expires()?))
    }

    /// A key press.
    pub fn key(&mut self, key: Key) -> Vec<Request> {
        self.model.mark_dirty();
        if let Some(text) = self.editing.as_mut() {
            match key {
                Key::Char(c) => text.push(c),
                Key::Backspace => {
                    text.pop();
                }
                Key::Enter => {
                    let search = self.editing.take().unwrap_or_default();
                    return self.set_host_query(|q| q.name_contains = search);
                }
                Key::Esc => self.editing = None,
                _ => {}
            }
            return vec![];
        }
        match key {
            Key::Enter if !self.switches.is_empty() => {
                let due = self.switches.enter();
                return self.apply_switches(due);
            }
            Key::Esc if !self.switches.is_empty() => {
                let n = self.switches.escape();
                self.say(Message::warn(if n == 1 {
                    "switch cancelled".to_owned()
                } else {
                    format!("{n} switches cancelled")
                }));
                return vec![];
            }
            Key::Char('?') | Key::F1 => return self.go(Page::Keys),
            Key::Char('q') if self.flavor == Flavor::Terminal => {
                self.quit = true;
                return vec![];
            }
            Key::Char(c) if c.is_ascii_digit() => {
                let i = if c == '0' {
                    9
                } else {
                    c as usize - '1' as usize
                };
                if let Some(page) = self.pages().get(i).cloned() {
                    return self.go(page);
                }
                return vec![];
            }
            Key::Char(c) => {
                if let Some(switch) = SwitchKey::from_key(c) {
                    return self.press(switch);
                }
            }
            _ => {}
        }
        match self.page.clone() {
            Page::Hosts => self.hosts_key(key),
            Page::Alerts => self.alerts_key(key),
            Page::Programs => self.programs_key(key),
            _ => vec![],
        }
    }

    /// A click on row `index` of the page's list (counted from the top of the whole list):
    /// selects it; a click on the selected row opens it, as Enter does.
    pub fn click_row(&mut self, index: u64) -> Vec<Request> {
        self.model.mark_dirty();
        match self.page {
            Page::Overview => {
                let name = self
                    .model
                    .busiest
                    .as_ref()
                    .and_then(|b| b.get(index as usize))
                    .map(|h| h.name.clone());
                match name {
                    Some(name) => self.open_host(&name),
                    None => vec![],
                }
            }
            // Desktop: the details are a drawer beside the list, so another row opens that host.
            Page::Hosts if self.detail.is_some() && self.flavor == Flavor::Desktop => {
                match self.model.hosts.get(index).map(|h| h.name.clone()) {
                    Some(name) => {
                        self.host_selected = index;
                        self.scroll_to_selection();
                        self.open_host(&name)
                    }
                    None => vec![],
                }
            }
            Page::Hosts if self.detail.is_none() => {
                if index >= self.model.hosts.total().unwrap_or(0) {
                    return vec![];
                }
                if index == self.host_selected {
                    return self.hosts_key(Key::Enter);
                }
                self.host_selected = index;
                self.scroll_to_selection();
                self.page_reads(false)
            }
            Page::Alerts => {
                if (index as usize) < self.model.alerts.len() {
                    self.alert_selected = index as usize;
                }
                vec![]
            }
            Page::Programs => {
                let n = self.model.processes.as_ref().map_or(0, |p| p.items.len());
                if (index as usize) >= n {
                    return vec![];
                }
                if index as usize == self.program_selected {
                    return self.programs_key(Key::Enter);
                }
                self.program_selected = index as usize;
                vec![]
            }
            _ => vec![],
        }
    }

    fn move_by(selected: u64, total: u64, key: Key, page: u64) -> u64 {
        let last = total.saturating_sub(1);
        match key {
            Key::Down | Key::Char('j') => (selected + 1).min(last),
            Key::Up | Key::Char('k') => selected.saturating_sub(1),
            Key::PageDown => (selected + page).min(last),
            Key::PageUp => selected.saturating_sub(page),
            Key::Home => 0,
            Key::End => last,
            _ => selected,
        }
    }

    fn scroll_to_selection(&mut self) {
        let total = self.model.hosts.total().unwrap_or(0);
        self.host_selected = self.host_selected.min(total.saturating_sub(1));
        if self.host_selected < self.host_first {
            self.host_first = self.host_selected;
        } else if self.host_selected >= self.host_first + self.rows {
            self.host_first = self.host_selected + 1 - self.rows;
        }
    }

    fn selected_host(&self) -> Option<&pb::Host> {
        match &self.detail {
            Some(name) => {
                let total = self.model.hosts.total().unwrap_or(0);
                (0..total)
                    .filter_map(|i| self.model.hosts.get(i))
                    .find(|h| h.name == *name)
                    // Opened from the Overview: maybe not in the loaded part of the list.
                    .or_else(|| {
                        self.model
                            .busiest
                            .as_deref()
                            .unwrap_or_default()
                            .iter()
                            .find(|h| h.name == *name)
                    })
            }
            None => self.model.hosts.get(self.host_selected),
        }
    }

    fn hosts_key(&mut self, key: Key) -> Vec<Request> {
        match key {
            Key::Esc if self.detail.is_some() => {
                self.detail = None;
                self.model.host_hours = None;
                self.page_reads(false)
            }
            Key::Esc => {
                let q = self.model.hosts.query().clone();
                if !q.process.is_empty() || !q.name_contains.is_empty() {
                    self.say(Message::info("showing all hosts"));
                    self.set_host_query(|q| {
                        q.process.clear();
                        q.name_contains.clear();
                    })
                } else {
                    vec![]
                }
            }
            Key::Enter if self.detail.is_none() => match self.selected_host() {
                Some(h) => {
                    let name = h.name.clone();
                    self.model.host_hours = None;
                    let request = self.hours_request(&name);
                    self.detail = Some(name);
                    vec![request]
                }
                None => vec![],
            },
            Key::Char('/') if self.detail.is_none() => {
                self.editing = Some(self.model.hosts.query().name_contains.clone());
                vec![]
            }
            Key::Char('b') | Key::Char('B') => {
                let Some(name) = self.selected_host().map(|h| h.name.clone()) else {
                    return vec![];
                };
                let action = if key == Key::Char('b') {
                    Action::BaselineAdd { hosts: vec![name] }
                } else {
                    Action::BaselineRemove { hosts: vec![name] }
                };
                self.act(action)
            }
            _ if self.detail.is_none() => {
                let total = self.model.hosts.total().unwrap_or(0);
                self.host_selected = Self::move_by(self.host_selected, total, key, self.rows);
                self.scroll_to_selection();
                self.page_reads(false)
            }
            _ => vec![],
        }
    }

    fn alerts_key(&mut self, key: Key) -> Vec<Request> {
        let id = self.model.alerts.get(self.alert_selected).map(|a| a.id);
        match key {
            Key::Char('a') => id.map_or_else(Vec::new, |id| self.act(Action::Acknowledge { id })),
            Key::Char('b') => match id {
                Some(id) => {
                    let hosts = action::alert_hosts(&self.model, id);
                    self.act(Action::BaselineAdd { hosts })
                }
                None => vec![],
            },
            _ => {
                let total = self.model.alerts.len() as u64;
                self.alert_selected =
                    Self::move_by(self.alert_selected as u64, total, key, self.rows) as usize;
                vec![]
            }
        }
    }

    fn programs_key(&mut self, key: Key) -> Vec<Request> {
        let items = self
            .model
            .processes
            .as_ref()
            .map_or(&[][..], |p| p.items.as_slice());
        match key {
            Key::Enter => match items.get(self.program_selected) {
                Some(p) => {
                    let path = p.path.clone();
                    self.page = Page::Hosts;
                    self.detail = None;
                    self.say(Message::info(format!("hosts of {path} (Esc: all hosts)")));
                    self.set_host_query(|q| q.process = path)
                }
                None => vec![],
            },
            _ => {
                let total = items.len() as u64;
                self.program_selected =
                    Self::move_by(self.program_selected as u64, total, key, self.rows) as usize;
                vec![]
            }
        }
    }

    fn set_host_query(&mut self, change: impl FnOnce(&mut crate::data::HostQuery)) -> Vec<Request> {
        let mut q = self.model.hosts.query().clone();
        change(&mut q);
        if self.model.hosts.set_query(q) {
            self.host_first = 0;
            self.host_selected = 0;
        }
        self.page_reads(false)
    }

    // ------------------------------------------------------------------------------ switches

    /// A switch's current value.
    pub fn current(&self, switch: SwitchKey) -> String {
        if let Some(v) = self.settings.get(switch) {
            return v.to_owned();
        }
        let status = self.model.status();
        match switch {
            SwitchKey::Mode => status.map(|s| s.mode.clone()).unwrap_or_default(),
            SwitchKey::Hibernate => match status {
                Some(s) if s.run_state == "hibernating" => "hibernating".into(),
                _ => "off".into(),
            },
            // No API call reports these yet (kperf page, step 6).
            SwitchKey::KperfSections | SwitchKey::KperfCapture => "off".into(),
            _ => String::new(),
        }
    }

    fn values(&self, switch: SwitchKey) -> Vec<&'static str> {
        match switch {
            SwitchKey::Hibernate => hibernate_values(self.max_hibernate()),
            other => other.values().to_vec(),
        }
    }

    /// `daemon.max_hibernate` from the config, when it was read.
    fn max_hibernate(&self) -> Option<Duration> {
        let toml = &self.model.config.as_ref()?.toml;
        let line = toml
            .lines()
            .find(|l| l.trim_start().starts_with("max_hibernate"))?;
        let value = line.split_once('=')?.1.trim().trim_matches('"');
        if value.is_empty() {
            return None;
        }
        value
            .parse::<scribe_core::HumanDuration>()
            .ok()
            .map(Duration::from)
    }

    fn press(&mut self, switch: SwitchKey) -> Vec<Request> {
        let on_kperf = self.page == Page::Module("kperf".into());
        if matches!(switch, SwitchKey::KperfSections | SwitchKey::KperfCapture) && !on_kperf {
            self.say(Message::info(format!(
                "{}: works on the kperf page",
                switch.key()
            )));
            return vec![];
        }
        if switch.kind() == SwitchKind::Control {
            if let Some(why) = self.access.refusal() {
                let text = format!("{}: not allowed — {why}", switch.label());
                self.say(Message::warn(text));
                return vec![];
            }
            if !self.model.conn.is_connected() {
                self.say(Message::warn(format!(
                    "{}: not connected to scribed",
                    switch.label()
                )));
                return vec![];
            }
        }
        let current = self.current(switch);
        let values = self.values(switch);
        let now = self.now();
        match self.switches.press(switch, &current, &values, now) {
            Press::Counting { .. } => {}
            Press::Back { to } => self.say(Message::info(format!(
                "{}: back to {to} — nothing to change",
                switch.label()
            ))),
        }
        vec![]
    }

    fn apply_switches(&mut self, due: Vec<Apply>) -> Vec<Request> {
        let mut requests = Vec::new();
        let mut said = Vec::new();
        for apply in due {
            match apply.key.kind() {
                SwitchKind::View => {
                    self.settings.set(apply.key, &apply.to);
                    said.push(Message::ok(format!(
                        "{}: {} → {} ({})",
                        apply.key.label(),
                        apply.from,
                        apply.to,
                        apply.key.call()
                    )));
                    requests.extend(self.view_changed(apply.key));
                }
                SwitchKind::Control => {
                    let Some(action) = self.control_action(&apply) else {
                        continue;
                    };
                    match action::check(&action, &self.model, &self.access) {
                        Ok(()) => {
                            said.extend(self.asking(&action));
                            requests.push(Request::Act(action));
                        }
                        Err(message) => said.push(message),
                    }
                }
            }
        }
        if !said.is_empty() {
            let now = self.now();
            self.messages.say_all(said, now);
        }
        requests
    }

    fn control_action(&self, apply: &Apply) -> Option<Action> {
        Some(match apply.key {
            SwitchKey::Mode => Action::SetMode {
                mode: apply.to.clone(),
            },
            SwitchKey::Hibernate => match duration_of(&apply.to) {
                Some(d) => Action::Hibernate {
                    for_s: Some(d.as_secs()),
                },
                None => Action::Wakeup,
            },
            SwitchKey::KperfSections => Action::SetModuleConfig {
                module: "kperf".into(),
                key: "sections".into(),
                value: apply.to.clone(),
            },
            SwitchKey::KperfCapture => match duration_of(&apply.to) {
                Some(d) => Action::StartCapture {
                    module: "kperf".into(),
                    views: vec![],
                    every_ms: 1000,
                    for_ms: d.as_millis() as u64,
                },
                None => Action::StopCapture,
            },
            _ => return None,
        })
    }

    /// What a changed view switch needs.
    fn view_changed(&mut self, key: SwitchKey) -> Vec<Request> {
        match key {
            SwitchKey::Refresh => vec![Request::SetRefresh(self.settings.refresh_interval())],
            SwitchKey::Sort | SwitchKey::Filter => {
                let (sort, filter) = (
                    self.settings.host_sort().to_owned(),
                    self.settings.host_filter().to_owned(),
                );
                self.set_host_query(|q| {
                    q.sort = sort;
                    q.filter = filter;
                })
            }
            SwitchKey::Window => match &self.detail {
                Some(host) => vec![self.hours_request(&host.clone())],
                None => vec![],
            },
            SwitchKey::Freeze if !self.settings.frozen() => self.page_reads(true),
            _ => vec![],
        }
    }

    /// Runs an action (the desktop app's buttons, or a key): refused up front when it can't
    /// work, else sent to the driver.
    pub fn act(&mut self, action: Action) -> Vec<Request> {
        match action::check(&action, &self.model, &self.access) {
            Ok(()) => {
                if let Some(message) = self.asking(&action) {
                    self.say(message);
                }
                vec![Request::Act(action)]
            }
            Err(message) => {
                self.say(message);
                vec![]
            }
        }
    }

    /// The status-bar line while a control call waits for the OS's yes (ui-spec 2.4), when it
    /// will.
    fn asking(&self, action: &Action) -> Option<Message> {
        let by = self.access.elevation().filter(|_| action.is_control())?;
        Some(Message::info(format!(
            "{}: {}",
            action.name(),
            crate::access::asking(by)
        )))
    }

    /// Export to `path` (written by this program as the user).
    pub fn export(&mut self, path: PathBuf) -> Vec<Request> {
        self.act(Action::Export { path })
    }

    /// A button of the desktop's Settings page or tray popover.
    pub fn control(&mut self, control: Control) -> Vec<Request> {
        self.model.mark_dirty();
        self.act(control.action())
    }

    /// Opens a host's details on the Hosts page (from the Overview or a `scribe://host/` link).
    pub fn open_host(&mut self, name: &str) -> Vec<Request> {
        self.page = Page::Hosts;
        self.editing = None;
        self.model.host_hours = None;
        self.detail = Some(name.to_owned());
        // A link or a busiest host selects its row when the list holds it.
        if let Some(row) = self.model.hosts.position(name) {
            self.host_selected = row;
            self.scroll_to_selection();
        }
        self.model.mark_dirty();
        let mut requests = vec![self.hours_request(name)];
        if self.flavor == Flavor::Desktop {
            // The list beside the drawer.
            requests.extend(self.list_reads());
        }
        requests
    }

    /// The host list's missing pages (the desktop's list beside an open drawer).
    fn list_reads(&mut self) -> Vec<Request> {
        if !self.model.conn.is_connected() {
            return vec![];
        }
        self.model.hosts.keep_only(self.host_first, self.rows);
        self.model
            .hosts
            .missing(self.host_first, self.rows)
            .into_iter()
            .map(Request::Hosts)
            .collect()
    }

    /// Opens the Alerts page on alert `id` (a `scribe://alert/<id>` link from a notification).
    /// An alert not listed yet is selected when it arrives.
    pub fn open_alert(&mut self, id: u64) -> Vec<Request> {
        let requests = self.go(Page::Alerts);
        self.pending_alert = Some(id);
        if !self.select_pending_alert() {
            self.say(Message::info(format!(
                "alert {id} is not among the alerts listed yet"
            )));
        }
        requests
    }

    /// Selects the pending linked alert if it is listed; true when it was.
    fn select_pending_alert(&mut self) -> bool {
        let Some(id) = self.pending_alert else {
            return false;
        };
        match self.model.alerts.iter().position(|a| a.id == id) {
            Some(i) => {
                self.alert_selected = i;
                self.pending_alert = None;
                self.model.mark_dirty();
                true
            }
            None => false,
        }
    }

    // -------------------------------------------------------------------------------- screen

    /// The screen at the clock's time.
    pub fn screen(&self) -> Screen {
        let now = self.now();
        let now_ms = self.now_ms();
        let pages = self.pages();
        let tabs: Vec<Tab> = pages
            .iter()
            .enumerate()
            .map(|(i, p)| Tab {
                key: Self::tab_key(i),
                label: Self::page_label(p),
                active: *p == self.page,
                section: match p {
                    Page::Overview | Page::Hosts | Page::Alerts | Page::Programs => Section::Main,
                    Page::Module(_) => Section::Modules,
                    Page::Keys | Page::Settings => Section::More,
                },
            })
            .collect();
        let status_bar = StatusBar::build(
            &self.model,
            self.switches.view(now),
            self.messages.current(now),
        );
        let mut key_items: Vec<KeyItem> = tabs
            .iter()
            .map(|t| KeyItem {
                key: t.key.clone(),
                label: t.label.clone(),
                active: t.active,
            })
            .collect();
        for (key, label) in [("m", "Mode"), ("i", "Intvl"), ("h", "Hiber")] {
            key_items.push(KeyItem {
                key: key.into(),
                label: label.into(),
                active: false,
            });
        }
        if self.flavor == Flavor::Terminal {
            key_items.push(KeyItem {
                key: "q".into(),
                label: "Quit".into(),
                active: false,
            });
        }
        let page = self.page_view(&tabs, now_ms);
        let banners: Vec<Banner> = view::banners(&self.model);
        Screen {
            summary: Summary::build(&self.model, &self.settings),
            tabs,
            page,
            banners,
            status_bar,
            key_line: KeyLine { items: key_items },
            tray: view::tray(&self.model),
        }
    }

    fn page_view(&self, tabs: &[Tab], now_ms: i64) -> PageView {
        // Ages count from the last status, so a frozen or stale screen stays consistent.
        let data_ms = self.model.status_at().map_or(now_ms, |t| {
            t.duration_since(SystemTime::UNIX_EPOCH)
                .map_or(now_ms, |d| d.as_millis() as i64)
        });
        match &self.page {
            Page::Keys => PageView::Keys(view::keys_page(
                tabs,
                &|k| self.current(k),
                &self.access,
                self.flavor == Flavor::Terminal,
            )),
            Page::Overview => PageView::Overview(view::overview_page(&self.model, data_ms)),
            Page::Hosts => match (&self.detail, self.flavor) {
                (Some(name), Flavor::Desktop) => {
                    let mut page = self.hosts_view(data_ms);
                    page.detail = Some(Box::new(self.detail_view(name, data_ms)));
                    PageView::Hosts(page)
                }
                (Some(name), Flavor::Terminal) => {
                    PageView::HostDetail(self.detail_view(name, data_ms))
                }
                (None, _) => PageView::Hosts(self.hosts_view(data_ms)),
            },
            Page::Alerts => {
                let rows: Vec<_> = self
                    .model
                    .alerts
                    .iter()
                    .enumerate()
                    .map(|(i, a)| view::alert_row(a, data_ms, i == self.alert_selected))
                    .collect();
                let open = self.model.alerts.iter().filter(|a| !a.acknowledged).count() as u64;
                PageView::Alerts(view::AlertsPage {
                    selected: (!rows.is_empty()).then_some(self.alert_selected),
                    empty: rows.is_empty().then(|| "no alerts".to_owned()),
                    rows,
                    open,
                    acknowledged: self.model.alerts.len() as u64 - open,
                    total: self.model.alerts_total,
                    footer: "streamed live (WatchAlerts) · a acknowledge · b add host to baseline"
                        .into(),
                })
            }
            Page::Programs => {
                let page = self.model.processes.as_ref();
                let rows: Vec<_> = page.map_or(vec![], |p| {
                    p.items
                        .iter()
                        .enumerate()
                        .map(|(i, p)| view::program_row(p, data_ms, i == self.program_selected))
                        .collect()
                });
                PageView::Programs(view::ProgramsPage {
                    selected: (!rows.is_empty()).then_some(self.program_selected),
                    total: page.and_then(|p| p.total),
                    loading: page.is_none(),
                    empty: (page.is_some() && rows.is_empty())
                        .then(|| "no programs recorded yet".to_owned()),
                    rows,
                    footer: "from the per-process counters · Enter: hosts of this program".into(),
                })
            }
            Page::Module(id) => PageView::Module(view::module_page(&self.model, id, data_ms)),
            Page::Settings => {
                PageView::Settings(view::settings_page(&self.model, &self.access, now_ms))
            }
        }
    }

    fn hosts_view(&self, now_ms: i64) -> view::HostsPage {
        let q = self.model.hosts.query();
        let rows: Vec<Option<view::HostRow>> = self
            .model
            .hosts
            .rows(self.host_first, self.rows)
            .into_iter()
            .enumerate()
            .map(|(i, h)| {
                let index = self.host_first + i as u64;
                h.map(|h| {
                    view::host_row(&self.model, h, index, index == self.host_selected, now_ms)
                })
            })
            .collect();
        let total = self.model.hosts.total();
        let empty = match total {
            Some(0)
                if q.filter != "all" || !q.process.is_empty() || !q.name_contains.is_empty() =>
            {
                Some(format!(
                    "no hosts match filter \"{}\" (f to change)",
                    self.settings.filter
                ))
            }
            Some(0) => Some("no hosts recorded yet".into()),
            _ => None,
        };
        let mut footer = format!(
            "sorted by {} (s) · filter {} (f) · Enter details · b baseline · / search",
            self.settings.sort, self.settings.filter
        );
        if self.settings.addresses() {
            footer.push_str(" · addresses: the host list has names only");
        }
        view::HostsPage {
            rows,
            first: self.host_first,
            selected: self.host_selected,
            total,
            sort: self.settings.sort.clone(),
            filter: self.settings.filter.clone(),
            process: (!q.process.is_empty()).then(|| q.process.clone()),
            search: (!q.name_contains.is_empty()).then(|| q.name_contains.clone()),
            editing: self.editing.clone(),
            names: self.settings.names.clone(),
            empty,
            footer,
            detail: None,
        }
    }

    fn detail_view(&self, name: &str, now_ms: i64) -> view::HostDetail {
        let host = self.selected_host();
        let window = self.settings.window.clone();
        let hours = (self.settings.window_span().as_secs() / 3600).max(1);
        let chart = self
            .model
            .host_hours
            .as_ref()
            .filter(|h| h.host == name)
            .map(|h| {
                let values = view::squeeze(&view::hourly(h, hours, now_ms));
                let total: u64 = values.iter().sum();
                view::Chart {
                    window: window.clone(),
                    sparkline: crate::format::sparkline(&values),
                    values,
                    total: crate::format::number(total),
                }
            });
        let alerts = self
            .model
            .alerts
            .iter()
            .filter(|a| crate::data::alert_host(a) == name)
            .map(|a| view::alert_row(a, now_ms, false))
            .collect();
        let dash = || view::UNKNOWN.to_owned();
        view::HostDetail {
            name: name.to_owned(),
            found: host.is_some(),
            conns: host.map_or_else(dash, |h| crate::format::number(h.conn_count)),
            requests: host.map_or_else(dash, |h| crate::format::number(h.req_count)),
            sent: host.map_or_else(dash, |h| crate::format::bytes(h.bytes_out)),
            security: host.map_or_else(dash, view::security),
            on_list: host.is_some_and(|h| h.on_list),
            unresolved: host.is_some_and(|h| h.unresolved),
            first_seen: host.map_or_else(dash, |h| crate::format::age_ms(now_ms, h.first_seen_ms)),
            last_seen: host.map_or_else(dash, |h| crate::format::age_ms(now_ms, h.last_seen_ms)),
            programs: host.map(|h| h.processes.clone()).unwrap_or_default(),
            chart,
            alerts,
            hint: format!("Esc back · b baseline · w window ({window})"),
        }
    }
}

/// The rows a page of hosts holds (for interfaces sizing a scroll bar).
pub const HOSTS_PER_PAGE: u64 = PAGE_SIZE;
