//! [`Ui`]: one interface's state (page, selection, switches, messages, view settings) over the
//! [`Model`]. Keys and driver events go in; [`Request`]s for the driver and a [`Screen`] come
//! out. Time comes from a [`Clock`], so countdowns and message lifetimes are testable.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_api::pb;
use scribe_core::Clock;
use serde::Serialize;

use crate::access::Access;
use crate::action::{self, Action, Cleanup};
use crate::data::{
    Event, HostQuery, Model, RedrawGate, ACTIVE_LIMIT, DOMAIN_LIMIT, HOSTS, PAGE_SIZE, PROGRAMS,
};
use crate::driver::Request;
use crate::group::{self, Folded, Row};
use crate::kperf::{self, Kperf};
use crate::live::{self, SortBy, Tracker};
use crate::settings::{ColumnSet, ViewSettings};
use crate::switch::{duration_of, hibernate_values, Apply, Press, SwitchKey, SwitchKind, Switches};
use crate::view::{
    self, Banner, KeyItem, KeyLine, PageView, RowLive, Screen, Section, StatusBar, Summary, Tab,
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
    /// A module's page, by module id (every module built in; an off one can be turned on there).
    Module(String),
    Settings,
    /// Why scribe might not be working, and what to do (ui-spec 2.8).
    Doctor,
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
    /// A letter with Alt (Option on a Mac): Alt+L, Alt+C and Alt+A pick a mode.
    Alt(char),
    /// Opens a program's or a domain's hosts in place (ui-spec 2.6 items 8–9).
    Right,
    /// Closes them.
    Left,
}

/// Rows a list shows until the interface says how many fit.
pub const DEFAULT_ROWS: u64 = 17;

/// The Overview reads its chart and busiest hosts again at most this often (adding every host's
/// hours up costs scribed more than a status).
pub const OVERVIEW_EVERY: Duration = Duration::from_secs(30);

/// Names asked for in one `ListRowHours` call (scribed takes no more).
const ROW_HOURS_ASKED: usize = 2_000;

/// How long an action on marked rows waits for its confirmation (ui-spec 2.6 item 7).
pub const CONFIRM_FOR: Duration = Duration::from_secs(5);

/// Hosts a program's tree on Programs lists (2.6 item 8), in the sort switch's order; Enter
/// opens all of them on Hosts.
pub const TREE_HOSTS: u64 = 50;

/// An action on marked rows waiting for its one confirmation: the key that asked (pressed again,
/// or Enter, confirms), the actions, and the question.
#[derive(Debug, Clone)]
struct Confirm {
    key: char,
    actions: Vec<Action>,
    question: String,
    /// The marks it clears once confirmed.
    page: Page,
    until: SystemTime,
}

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

/// Whether `request` reads what `page` shows first (the "Loading …" notice waits for it).
fn page_data(page: &Page, request: &Request) -> bool {
    match page {
        Page::Hosts => matches!(request, Request::Hosts(_)),
        Page::Programs => matches!(request, Request::Processes(_)),
        Page::Overview => matches!(request, Request::Busiest | Request::HostHours(_)),
        Page::Settings => matches!(
            request,
            Request::Config | Request::ConfigFile | Request::Interfaces
        ),
        Page::Module(_) => matches!(request, Request::Captures(_) | Request::Watch(Some(_))),
        _ => false,
    }
}

/// Whether `event` is the answer `page` waits for (or ends the wait: a failed read).
fn answers(page: &Page, event: &Event) -> bool {
    match page {
        Page::Hosts => matches!(event, Event::Hosts(..)),
        Page::Programs => matches!(event, Event::Processes(_)),
        Page::Overview => matches!(event, Event::Busiest(_) | Event::HostHours(_)),
        Page::Settings => matches!(
            event,
            Event::Config(_) | Event::ConfigFile(_) | Event::Interfaces(_)
        ),
        Page::Module(_) => matches!(
            event,
            Event::Captures(_) | Event::Frame(_) | Event::WatchEnded(_)
        ),
        _ => false,
    }
}

/// What a page's "Loading …" notice names.
fn loading_text(page: &Page) -> String {
    let what = match page {
        Page::Hosts => "hosts".to_owned(),
        Page::Programs => "programs".to_owned(),
        Page::Overview => "the overview".to_owned(),
        Page::Settings => "settings".to_owned(),
        Page::Module(id) => module_label(id),
        _ => "data".to_owned(),
    };
    format!("Loading {what}…")
}

/// The mode a chooser letter or Alt+letter picks.
fn mode_for(c: char) -> Option<&'static str> {
    match c.to_ascii_lowercase() {
        'l' => Some("learn"),
        'c' => Some("caution"),
        'a' => Some("alert"),
        _ => None,
    }
}

/// Tab labels of module pages.
pub(crate) fn module_label(id: &str) -> String {
    match id {
        "url" => "Url".into(),
        "encdns" => "EncDNS".into(),
        "tlsproxy" => "TLS proxy".into(),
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

/// A row of the Programs page: a program, or a host in its open tree.
struct ProgramRow {
    path: String,
    host: Option<String>,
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
    /// The host list was scrolled by hand: it stays there when data comes in, until the
    /// selection moves.
    host_scrolled: bool,
    host_selected: u64,
    /// The host whose details are open.
    detail: Option<String>,
    /// `/` typed: the search being edited.
    editing: Option<String>,
    alert_selected: usize,
    /// Which alerts the Alerts page lists (`f` there, or its buttons).
    alert_show: view::AlertShow,
    program_selected: usize,
    /// A `scribe://alert/<id>` link whose alert wasn't listed yet: selected when it arrives.
    pending_alert: Option<u64>,
    /// When the Overview's chart and busiest hosts were last asked for.
    overview_read: Option<SystemTime>,
    /// When the listed rows' hours were last read whole, and the names asked for since then.
    day_read: Option<SystemTime>,
    day_asked: BTreeSet<(&'static str, String)>,
    /// Readings of host and program rows: rates, activity, trends (ui-spec 2.6).
    live_hosts: Tracker,
    live_programs: Tracker,
    /// Readings of the hosts in programs' trees, by program and host. `ListHosts(process)`
    /// gives each host's totals over every program (the API has no per-program split), read
    /// only on Programs, so they are kept apart from the host list's readings.
    live_tree: Tracker,
    /// Domains whose hosts are listed under them (`g`, 2.6 item 9), the folded rows of the host
    /// list, and the read they were folded from (folded again when a domain opens or closes).
    open_domains: BTreeSet<String>,
    folded: Folded,
    fold_source: Option<(pb::ListHostsRequest, Vec<pb::Host>)>,
    /// The domains read came back full: more hosts than [`DOMAIN_LIMIT`].
    domain_cut: bool,
    /// Programs whose hosts are listed under them on Programs (2.6 item 8), their hosts, and
    /// the cursor's host in the selected program's tree (`None`: on the program).
    open_programs: BTreeSet<String>,
    trees: BTreeMap<String, pb::HostPage>,
    tree_selected: Option<usize>,
    /// Marked hosts (by name) and alerts (by id) (2.6 item 7).
    marked_hosts: BTreeSet<String>,
    marked_alerts: BTreeSet<u64>,
    /// The host and program the cursor follows (`F`, 2.6 item 3).
    follow_host: Option<String>,
    follow_program: Option<String>,
    /// The program whose hosts were shown when Backspace went back to Programs: the cursor
    /// stays on it when the list is read again, until the next key or click.
    returned_to: Option<ProgramRow>,
    /// The program and its host whose details were opened from Programs' tree: Backspace goes
    /// back there for as long as Hosts stays open.
    opened_from: Option<ProgramRow>,
    /// The active-only read came back full: more active hosts than [`ACTIVE_LIMIT`].
    active_cut: bool,
    /// The host list's order or filter changed, or it was scrolled far, and its rows haven't come
    /// back yet: the page is drawn as soon as they do, not at the next refresh.
    list_waiting: bool,
    /// That page came back: redraw now.
    list_arrived: bool,
    /// Programs' trees asked for by the user (opened, sorted anew): drawn when they come.
    trees_waiting: BTreeSet<String>,
    /// The alerts after a cleanup, likewise.
    alerts_waiting: bool,
    /// Programs lists only those whose path contains this (`/`).
    program_search: String,
    confirm: Option<Confirm>,
    /// The page opened whose first answer hasn't come yet: "Loading …" until it does.
    loading: Option<Page>,
    /// `m` opened the mode chooser: `l`, `c` or `a` picks a mode, anything else closes it.
    choosing_mode: bool,
    /// `M` on Alerts asked how long to mute these alerts.
    muting: Vec<u64>,
    /// Alerts shows the selected alert's details (`D`).
    alert_details: bool,
    /// The alerts last acknowledged or muted here, which `u` opens again.
    undo: Vec<u64>,
    /// The page opened from an alert (its host or program): Backspace there goes back to Alerts.
    from_alert: Option<Page>,
    /// The kperf page: its selected row, the live view followed and its frames.
    kperf: Kperf,
    /// When kperf's connection times (the quality columns) and its captures were last asked
    /// for.
    quality_read: Option<SystemTime>,
    captures_read: Option<SystemTime>,
    gate: RedrawGate,
    /// The status-bar message on the last screen drawn (its text and end), so a new message or
    /// one that ended redraws at once instead of waiting for the data interval.
    drawn_message: Option<(String, SystemTime)>,
    /// What the app read on this computer (the Doctor page).
    local: crate::doctor::LocalFacts,
    /// Settings' config editor while it is open (ui-spec 2.7).
    config_edit: Option<ConfigEdit>,
    quit: bool,
}

/// scribe.toml being edited: the text so far and the file it was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEdit {
    text: String,
    fingerprint: String,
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
        model.hosts.set_query(HostQuery {
            sort: settings.host_sort().into(),
            filter: settings.host_filter().into(),
            conn_type: settings.host_type().into(),
            reverse: settings.reverse,
            active: settings.active_only(),
            domains: settings.domains(),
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
            host_scrolled: false,
            host_selected: 0,
            detail: None,
            editing: None,
            alert_selected: 0,
            alert_show: view::AlertShow::All,
            program_selected: 0,
            pending_alert: None,
            overview_read: None,
            day_read: None,
            day_asked: BTreeSet::new(),
            live_hosts: Tracker::default(),
            live_programs: Tracker::default(),
            live_tree: Tracker::default(),
            open_domains: BTreeSet::new(),
            folded: Folded::default(),
            fold_source: None,
            domain_cut: false,
            open_programs: BTreeSet::new(),
            trees: BTreeMap::new(),
            tree_selected: None,
            marked_hosts: BTreeSet::new(),
            marked_alerts: BTreeSet::new(),
            follow_host: None,
            follow_program: None,
            returned_to: None,
            opened_from: None,
            active_cut: false,
            list_waiting: false,
            list_arrived: false,
            trees_waiting: BTreeSet::new(),
            alerts_waiting: false,
            program_search: String::new(),
            confirm: None,
            choosing_mode: false,
            muting: vec![],
            undo: vec![],
            alert_details: false,
            from_alert: None,
            loading: None,
            kperf: Kperf::default(),
            quality_read: None,
            captures_read: None,
            gate: RedrawGate::default(),
            drawn_message: None,
            local: crate::doctor::LocalFacts::default(),
            config_edit: None,
            quit: false,
        }
    }

    /// What the shell read on this computer, for the Doctor page.
    pub fn set_local(&mut self, local: crate::doctor::LocalFacts) {
        self.local = local;
        self.model.mark_dirty();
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
        // Every module built in: one that is off is listed too (dimmed), so it can be found
        // and turned on from its page.
        let mut modules: Vec<&pb::Module> = self.model.modules.iter().collect();
        modules.sort_by_key(|m| {
            let order = match m.id.as_str() {
                "url" => 0,
                "encdns" => 1,
                "tlsproxy" => 2,
                "heartbeat" => 3,
                "kperf" => 4,
                _ => 5,
            };
            (!m.enabled, order)
        });
        pages.extend(modules.into_iter().map(|m| Page::Module(m.id.clone())));
        if self.flavor == Flavor::Desktop {
            pages.push(Page::Settings);
        }
        pages.push(Page::Doctor);
        pages
    }

    /// Whether `page` is a module that is off.
    fn page_off(&self, page: &Page) -> bool {
        matches!(page, Page::Module(id) if self.model.module(id).is_some_and(|m| !m.enabled))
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
            Page::Doctor => "Doctor".into(),
        }
    }

    /// `1` … `9`, `0`; pages past the tenth have no number key (the desktop lists them).
    fn tab_key(i: usize) -> String {
        match i {
            0..=8 => (i + 1).to_string(),
            9 => "0".into(),
            _ => String::new(),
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
        self.keep_in_window();
        self.page_reads(false)
    }

    /// Scrolls the host list so that row `first` is on top (the desktop's wheel, gestures and
    /// scroll bar). The selection stays where it is, on screen or not.
    pub fn scroll_hosts(&mut self, first: u64) -> Vec<Request> {
        // Nothing to scroll while the list's length isn't known (it is read again).
        if self.page != Page::Hosts || self.model.hosts.total().is_none() {
            return vec![];
        }
        self.host_first = first;
        self.host_scrolled = true;
        self.keep_in_window();
        self.model.mark_dirty();
        // A long jump: its rows are drawn when they are read, not at the next refresh.
        self.list_waiting |= !self.rows_on_screen_read();
        if self.detail.is_none() {
            return self.page_reads(false);
        }
        let mut requests = self.list_reads();
        requests.extend(self.day_reads());
        requests
    }

    /// Opens a page.
    pub fn go(&mut self, page: Page) -> Vec<Request> {
        let mut requests = self.leave_kperf(&page);
        self.page = page;
        self.opened_from = None;
        self.from_alert = None;
        self.muting.clear();
        self.detail = None;
        self.editing = None;
        if self.on_kperf() {
            self.captures_read = None;
        }
        self.model.mark_dirty();
        let reads = self.page_reads(true);
        self.loading = reads
            .iter()
            .any(|r| page_data(&self.page, r))
            .then(|| self.page.clone());
        requests.extend(reads);
        requests
    }

    /// Whether the kperf page is open.
    fn on_kperf(&self) -> bool {
        matches!(&self.page, Page::Module(id) if id == kperf::MODULE)
    }

    /// Leaving the kperf page for `to`: its live view is no longer followed, so scribed can
    /// close what it opened for it.
    fn leave_kperf(&mut self, to: &Page) -> Vec<Request> {
        let staying = matches!(to, Page::Module(id) if id == kperf::MODULE);
        if self.on_kperf() && !staying && self.kperf.watching.take().is_some() {
            vec![Request::Watch(None)]
        } else {
            vec![]
        }
    }

    /// The reads the current page needs: missing pages only, or everything again (`refresh`).
    fn page_reads(&mut self, refresh: bool) -> Vec<Request> {
        if !self.model.conn.is_connected() {
            return vec![];
        }
        if self.on_kperf() {
            return self.kperf_reads(refresh);
        }
        let mut requests = self.list_page_reads(refresh);
        if matches!(self.page, Page::Hosts | Page::Programs) && self.detail.is_none() {
            requests.extend(self.quality_reads());
        }
        requests.extend(self.day_reads());
        requests
    }

    /// Whether the lists show 24-hour strips and the chart: the *traffic* columns with totals
    /// (rates, `d`, go with the trend of the last polls), from a scribed that has them.
    fn shows_day(&self) -> bool {
        self.settings.column_set() == ColumnSet::Traffic
            && !self.settings.per_second()
            && !self.model.row_hours.unsupported
    }

    /// The hours of the rows on screen: all of them again every [`OVERVIEW_EVERY`], and in
    /// between those that came on screen (scrolled, sorted, opened).
    fn day_reads(&mut self) -> Vec<Request> {
        if !self.shows_day() || !self.model.conn.is_connected() {
            return vec![];
        }
        let wanted: BTreeSet<(&'static str, String)> = match self.page {
            Page::Hosts => self
                .host_rows_on_screen()
                .into_iter()
                .map(|n| (HOSTS, n))
                .collect(),
            Page::Programs => {
                let programs = self.program_list().into_iter().map(|p| p.path.clone());
                let hosts = self.open_programs.iter().flat_map(|p| {
                    self.tree_hosts(p)
                        .iter()
                        .map(|h| h.name.clone())
                        .collect::<Vec<_>>()
                });
                programs
                    .map(|p| (PROGRAMS, p))
                    .chain(hosts.map(|h| (HOSTS, h)))
                    .collect()
            }
            _ => return vec![],
        };
        if wanted.is_empty() {
            return vec![];
        }
        let now = self.now();
        let mut requests = Vec::new();
        let since_ms = Some(self.now_ms() - (view::DAY_HOURS as i64 - 1) * 3_600_000);
        if self
            .day_read
            .is_none_or(|at| now.duration_since(at).map_or(true, |d| d >= OVERVIEW_EVERY))
        {
            self.day_read = Some(now);
            self.day_asked.clear();
            self.model.row_hours.keep(&wanted);
            requests.push(Request::HostHours(pb::ListHostHoursRequest {
                host: String::new(),
                since_ms,
            }));
        }
        for kind in [HOSTS, PROGRAMS] {
            let names: Vec<String> = wanted
                .iter()
                .filter(|w| w.0 == kind && !self.day_asked.contains(*w))
                .map(|w| w.1.clone())
                .take(ROW_HOURS_ASKED)
                .collect();
            if !names.is_empty() {
                self.day_asked
                    .extend(names.iter().map(|n| (kind, n.clone())));
                requests.push(Request::RowHours(pb::ListRowHoursRequest {
                    kind: kind.into(),
                    names,
                    since_ms,
                }));
            }
        }
        requests
    }

    /// The hosts behind the host list's rows on screen (a domain's row stands for its hosts).
    fn host_rows_on_screen(&self) -> Vec<String> {
        let domains = self.model.hosts.query().domains;
        self.model
            .hosts
            .rows(self.host_first, self.rows)
            .into_iter()
            .enumerate()
            .filter_map(|(i, h)| {
                let h = h?;
                Some(match self.folded.rows.get(self.host_first as usize + i) {
                    Some(Row::Group { hosts, .. }) if domains => hosts.clone(),
                    _ => vec![h.name.clone()],
                })
            })
            .flatten()
            .collect()
    }

    /// Connections in each of the last 24 hours of `hosts` added up; empty until all were read.
    fn hosts_day(&self, hosts: &[String], now_ms: i64) -> Vec<u64> {
        if !self.shows_day() {
            return vec![];
        }
        let mut sum = vec![0u64; view::DAY_HOURS as usize];
        for host in hosts {
            let Some(h) = self.model.row_hours.host(host) else {
                return vec![];
            };
            for (s, v) in sum.iter_mut().zip(view::hourly(h, view::DAY_HOURS, now_ms)) {
                *s += v;
            }
        }
        sum
    }

    /// A program's connections in each of the last 24 hours; empty until read.
    fn program_day(&self, path: &str, now_ms: i64) -> Vec<u64> {
        self.model
            .row_hours
            .program(path)
            .filter(|_| self.shows_day())
            .map(|h| view::hourly(h, view::DAY_HOURS, now_ms))
            .unwrap_or_default()
    }

    /// The chart above a list, with the selected row's part.
    fn list_chart(&self, row: Option<(&str, &[u64])>, now_ms: i64) -> Option<view::ListChart> {
        let all = self.model.overview_hours.as_ref()?;
        self.shows_day()
            .then(|| view::list_chart(all, row.filter(|(_, v)| !v.is_empty()), now_ms))
    }

    /// The kperf page's reads: its live view (opened, replaced when the selection or the step
    /// changed, stopped for a section that is off or a module that isn't running) and, every
    /// [`kperf::CAPTURES_EVERY`] or while one runs, the captures.
    fn kperf_reads(&mut self, refresh: bool) -> Vec<Request> {
        let mut requests = Vec::new();
        let want = if self.model.module_running(kperf::MODULE) {
            self.kperf.request(
                self.settings.refresh_interval(),
                self.model.module(kperf::MODULE),
            )
        } else {
            None
        };
        if want != self.kperf.watching {
            self.kperf.watch(want.clone());
            requests.push(Request::Watch(want));
        }
        let now = self.now();
        let running = self
            .model
            .captures
            .as_ref()
            .is_some_and(|l| l.items.iter().any(|c| c.state == "running"));
        let due = self.captures_read.is_none_or(|at| {
            running
                || now
                    .duration_since(at)
                    .is_ok_and(|d| d >= kperf::CAPTURES_EVERY)
        });
        if (refresh || self.captures_read.is_none())
            && due
            && self.model.module(kperf::MODULE).is_some_and(|m| m.enabled)
        {
            self.captures_read = Some(now);
            requests.push(Request::Captures(kperf::MODULE.into()));
        }
        requests
    }

    /// kperf's connection times for the quality columns, every [`kperf::QUALITY_EVERY`] at
    /// most, while that set is shown and kperf runs.
    fn quality_reads(&mut self) -> Vec<Request> {
        if self.settings.column_set() != ColumnSet::Quality
            || !self.model.module_running(kperf::MODULE)
        {
            return vec![];
        }
        let now = self.now();
        let due = self.quality_read.is_none_or(|at| {
            now.duration_since(at)
                .is_ok_and(|d| d >= kperf::QUALITY_EVERY)
        });
        if !due {
            return vec![];
        }
        self.quality_read = Some(now);
        vec![Request::Quality]
    }

    /// The host list's, the programs', the Overview's and Settings' reads.
    fn list_page_reads(&mut self, refresh: bool) -> Vec<Request> {
        match (&self.page, &self.detail) {
            (Page::Hosts, Some(host)) => vec![self.hours_request(host)],
            (Page::Hosts, None) => {
                self.model.hosts.keep_only(self.host_first, self.rows);
                let requests = if refresh {
                    self.model.hosts.refresh(self.host_first, self.rows)
                } else {
                    self.model.hosts.missing(self.host_first, self.rows)
                };
                requests
                    .into_iter()
                    .map(Request::Hosts)
                    .chain(self.keep_reads())
                    .collect()
            }
            (Page::Programs, _) if refresh || self.model.processes.is_none() => {
                let mut requests = vec![Request::Processes(pb::ListProcessesRequest::default())];
                requests.extend(self.keep_reads());
                requests.extend(self.tree_reads());
                requests
            }
            (Page::Alerts, _) => self.keep_reads().into_iter().collect(),
            (Page::Settings, _) if refresh || self.model.interfaces.is_none() => {
                vec![
                    Request::Config,
                    Request::ConfigFile,
                    Request::Interfaces,
                    Request::Storage,
                ]
            }
            (Page::Doctor, _) if refresh || self.model.interfaces.is_none() => {
                vec![Request::Interfaces]
            }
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

    /// The keep rules behind the desktop's *Keep history* buttons and whether history and alerts
    /// can be cleaned up, once per connection.
    fn keep_reads(&self) -> Option<Request> {
        self.model.storage.is_none().then_some(Request::Storage)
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
        if self
            .loading
            .as_ref()
            .is_some_and(|page| answers(page, &event))
        {
            self.loading = None;
            self.model.mark_dirty();
        }
        match &event {
            Event::Done(outcome) => {
                if let Some(why) = &outcome.effect.refused {
                    self.access = Access::Refused(why.clone());
                }
                // A capture started or stopped: its list is read with the next status.
                self.captures_read = None;
                if outcome.effect.storage_changed {
                    self.model.cleanup = None;
                    requests.push(Request::Storage);
                    if outcome.effect.alerts_deleted {
                        self.alerts_waiting = true;
                        requests.push(Request::Alerts);
                    }
                } else if matches!(self.model.cleanup, Some((_, None)))
                    && matches!(
                        outcome.message.level,
                        crate::Level::Error | crate::Level::Warn
                    )
                {
                    // The count failed or was refused: its message says why.
                    self.model.cleanup = None;
                }
                if outcome.effect.config_saved {
                    // scribe.toml was written: close the editor, read the file and config again.
                    self.config_edit = None;
                    self.model.config_check = None;
                    requests.extend([Request::Config, Request::ConfigFile]);
                }
            }
            Event::Conn(state) if state.is_connected() => {
                // (Re)connected: everything on screen is read again.
                self.model.apply(event);
                self.overview_read = None;
                self.day_read = None;
                self.model.row_hours = Default::default();
                self.quality_read = None;
                self.captures_read = None;
                self.kperf.watching = None;
                return self.page_reads(true);
            }
            Event::Conn(_) => {
                self.kperf.watching = None;
                self.loading = None;
            }
            Event::Frame(_) => {
                let Event::Frame(frame) = event else {
                    unreachable!()
                };
                if self.on_kperf() {
                    self.kperf.frame(*frame);
                    self.model.mark_dirty();
                }
                return vec![];
            }
            Event::WatchEnded(why) => {
                self.kperf.ended(why.clone());
                self.model.mark_dirty();
                return vec![];
            }
            Event::Alerts(_) | Event::Alert(_) if self.pending_alert.is_some() => {
                self.model.apply(event);
                self.select_pending_alert();
                self.flush_model_messages();
                return requests;
            }
            // The selection stays on its alert when others come in above it, so `a` and `b` never
            // act on another one than the person chose.
            Event::Alerts(_) | Event::Alert(_) => {
                let selected = self.alert_row_selected();
                let id = self.alert_list().get(selected).map(|a| a.id);
                self.model.apply(event);
                if let Some(row) =
                    id.and_then(|id| self.alert_list().iter().position(|a| a.id == id))
                {
                    self.alert_selected = row;
                }
                // Deleted alerts take their marks and undo with them.
                let model = &self.model;
                self.marked_alerts.retain(|id| model.alert(*id).is_some());
                self.list_arrived |= std::mem::take(&mut self.alerts_waiting);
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
                let Event::Hosts(request, mut page) = event else {
                    unreachable!()
                };
                let now = self.now();
                if self.open_programs.contains(&request.process)
                    && request == self.tree_request(&request.process)
                {
                    for h in &page.items {
                        self.live_tree.record(
                            &tree_key(&request.process, &h.name),
                            now,
                            h.conn_count,
                            h.bytes_out,
                        );
                    }
                    self.list_arrived |= self.trees_waiting.remove(&request.process);
                    self.trees.insert(request.process.clone(), page);
                    self.clamp_tree_cursor();
                    self.model.mark_dirty();
                    return self.day_reads();
                }
                for h in &page.items {
                    self.live_hosts
                        .record(&h.name, now, h.conn_count, h.bytes_out);
                }
                let q = self.model.hosts.query().clone();
                let whole = q.one_read() && q.request(0) == request;
                if q.active && whole {
                    self.active_cut = page.items.len() as u64 >= ACTIVE_LIMIT;
                    page = self.active_page(page);
                }
                if q.domains && whole {
                    if !q.active {
                        self.domain_cut = page.items.len() as u64 >= DOMAIN_LIMIT;
                    }
                    // Each group's readings, under a key of its own.
                    let folded =
                        group::fold(page.items.clone(), &BTreeSet::new(), SortBy::Name, false);
                    for (row, h) in folded.rows.iter().zip(&folded.hosts) {
                        if let Row::Group { domain, .. } = row {
                            self.live_hosts.record(
                                &group::tracker_key(domain),
                                now,
                                h.conn_count,
                                h.bytes_out,
                            );
                        }
                    }
                    self.fold_source = Some((request.clone(), page.items.clone()));
                    page = self.fold_page(page.items);
                } else if !q.domains {
                    self.folded = Folded::default();
                    self.fold_source = None;
                }
                self.model.apply(Event::Hosts(request, page));
                self.follow_host_row();
                self.keep_in_window();
                if self.list_waiting
                    && self.model.hosts.total().is_some()
                    && self.rows_on_screen_read()
                {
                    self.list_waiting = false;
                    self.list_arrived = true;
                }
                return self.page_reads(false);
            }
            Event::Processes(page) => {
                let now = self.now();
                for p in &page.items {
                    self.live_programs
                        .record(&p.path, now, p.conns, p.bytes_out);
                }
                self.model.apply(event);
                self.follow_program_row();
                self.returned_row();
                self.clamp_tree_cursor();
                self.flush_model_messages();
                requests.extend(self.day_reads());
                return requests;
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
        if self.confirm.as_ref().is_some_and(|c| c.until <= self.now()) {
            self.confirm = None;
            self.say(Message::warn("not confirmed: nothing done"));
        }
        let due = self.switches.tick(self.now());
        if due.is_empty() {
            return vec![];
        }
        self.model.mark_dirty();
        self.apply_switches(due)
    }

    /// When something changes on its own next (a countdown or a message ends).
    pub fn next_wakeup(&self) -> Option<SystemTime> {
        [
            self.switches.next_deadline(),
            self.messages.expires(),
            self.confirm.as_ref().map(|c| c.until),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Whether to redraw for data now: coalesced to the refresh interval, never while frozen;
    /// countdowns redraw every tick.
    pub fn redraw_due(&mut self) -> bool {
        let now = self.now();
        let dirty = self.model.is_dirty();
        if !self.switches.is_empty() || self.confirm.is_some() {
            self.drawn_at(now);
            return true;
        }
        // A status-bar message that came or went: at once (an action's result lasts 3–6 s,
        // which a 5 or 10 s refresh would miss), except while frozen.
        if !self.settings.frozen() && self.message_on_screen(now) != self.drawn_message {
            self.drawn_at(now);
            return true;
        }
        // The list the user just re-sorted, re-filtered or scrolled came back: at once, not at the
        // refresh, and while frozen too (they asked for these rows).
        if std::mem::take(&mut self.list_arrived) {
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
        self.returned_to = None;
        if let Some(text) = self.editing.as_mut() {
            match key {
                Key::Char(c) => text.push(c),
                Key::Backspace => {
                    text.pop();
                }
                Key::Enter => {
                    let search = self.editing.take().unwrap_or_default();
                    if self.page == Page::Programs {
                        return self.search_programs(search);
                    }
                    return self.set_host_query(|q| q.name_contains = search);
                }
                Key::Esc => self.editing = None,
                _ => {}
            }
            return vec![];
        }
        if let Key::Alt(c) = key {
            self.choosing_mode = false;
            return match mode_for(c) {
                Some(mode) => self.choose_mode(mode),
                None => vec![],
            };
        }
        if std::mem::take(&mut self.choosing_mode) {
            match key {
                Key::Char(c) if mode_for(c).is_some() => {
                    return self.choose_mode(mode_for(c).unwrap_or_default())
                }
                Key::Esc | Key::Char('m') => {
                    self.say(Message::info("mode: unchanged"));
                    return vec![];
                }
                // Anything else closes the chooser and does what it does.
                _ => {}
            }
        }
        let muting = std::mem::take(&mut self.muting);
        if !muting.is_empty() {
            match key {
                Key::Char(c) if view::MUTES.iter().any(|m| m.0 == c) => {
                    return self.mute(muting, c);
                }
                Key::Esc | Key::Enter | Key::Char('M') => {
                    self.say(Message::info("mute: nothing done"));
                    return vec![];
                }
                // Anything else closes the question and does what it does.
                _ => {}
            }
        }
        if let Some(confirm) = self.confirm.take() {
            match key {
                Key::Enter => return self.confirmed(confirm),
                Key::Char(c) if c == confirm.key => return self.confirmed(confirm),
                Key::Esc => {
                    self.say(Message::warn("cancelled: nothing done"));
                    return vec![];
                }
                // Anything else drops the question and does what it does.
                _ => {}
            }
        }
        if self.flavor == Flavor::Terminal && self.model.cleanup.is_some() {
            if let Some(requests) = self.cleanup_key(key) {
                return requests;
            }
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
                match c {
                    '<' | '>' | 'r' if !works_on(SwitchKey::Sort, &self.page) => {
                        return self.not_here(c)
                    }
                    '<' | '>' => return self.step_sort(c == '>'),
                    'r' => {
                        let reverse = !self.settings.reverse;
                        let sort = self.settings.sort.clone();
                        return self.set_sort(&sort, reverse);
                    }
                    'X' if self.lists() => return self.clear_filters(),
                    'C' if self.lists() && self.flavor == Flavor::Terminal => {
                        return self.open_cleanup()
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        match self.page.clone() {
            Page::Hosts => self.hosts_key(key),
            Page::Alerts => self.alerts_key(key),
            Page::Programs if key == Key::Backspace && self.back_to_alerts() => {
                self.go(Page::Alerts)
            }
            Page::Programs => self.programs_key(key),
            Page::Module(id) if key == Key::Char('e') => {
                let on = self.model.module(&id).is_some_and(|m| m.enabled);
                self.set_module(&id, !on)
            }
            Page::Module(id) if id == kperf::MODULE => self.kperf_key(key),
            _ => match key {
                Key::Char(c) => self.not_here(c),
                _ => vec![],
            },
        }
    }

    /// A key of another page: nothing happens, and the status bar says where it works. Keys that
    /// mean nothing anywhere stay silent.
    fn not_here(&mut self, c: char) -> Vec<Request> {
        let place = match c {
            'a' | 'A' | 'M' | 'u' | 'D' | 'p' => "on Alerts",
            'B' => "on Hosts",
            'b' | ' ' | 'U' => "on Hosts and Alerts",
            'F' | '/' | '<' | '>' | 'r' => "on Hosts and Programs",
            'X' => "on Hosts, Alerts and Programs",
            'C' if self.flavor == Flavor::Terminal => "on Hosts, Alerts and Programs",
            'e' => "on a module's page",
            _ => return vec![],
        };
        let key = if c == ' ' {
            "Space".to_owned()
        } else {
            c.to_string()
        };
        // On the host list these wait for the details to close.
        let text = if self.page == Page::Hosts && self.detail.is_some() && " F/XC".contains(c) {
            format!("{key}: close the details first (Esc)")
        } else {
            format!("{key}: works {place}")
        };
        self.say(Message::info(text));
        vec![]
    }

    /// Whether a list is on the screen (not a host's details).
    fn lists(&self) -> bool {
        match self.page {
            Page::Hosts => self.detail.is_none(),
            Page::Alerts | Page::Programs => true,
            _ => false,
        }
    }

    /// `X`: takes away every filter and the search of the list shown.
    fn clear_filters(&mut self) -> Vec<Request> {
        let narrowed = match self.page {
            Page::Alerts => self.alert_show != view::AlertShow::All,
            Page::Programs => self.settings.active_only() || !self.program_search.is_empty(),
            _ => {
                let q = self.model.hosts.query();
                self.settings.active_only()
                    || self.settings.host_filter() != "all"
                    || !self.settings.host_type().is_empty()
                    || !q.process.is_empty()
                    || !q.name_contains.is_empty()
            }
        };
        if !narrowed {
            self.say(Message::info("no filter is on"));
            return vec![];
        }
        self.say(Message::info("filters cleared: showing all"));
        match self.page {
            Page::Alerts => self.filter("alerts:all"),
            Page::Programs => {
                let mut requests = self.filter("programs:all");
                requests.extend(self.search_programs(String::new()));
                requests
            }
            _ => {
                let mut requests = self.filter("hosts:all");
                requests.extend(self.filter("hosts:type:all"));
                requests.extend(self.set_host_query(|q| {
                    q.process.clear();
                    q.name_contains.clear();
                }));
                requests
            }
        }
    }

    /// A click on something the terminal draws that has no key of its own, by the id it was
    /// drawn with: what narrows a list ([`view::narrowed`]) or a cleanup's age.
    pub fn click(&mut self, id: &str) -> Vec<Request> {
        self.model.mark_dirty();
        self.editing = None;
        match id {
            "search" => self.clear_search(),
            "process" => self.clear_process(),
            "marks" => self.key(Key::Char('U')),
            "follow" => self.key(Key::Char('F')),
            _ => match (id.strip_prefix("older:"), &self.model.cleanup) {
                (Some(age), Some((c, _))) => {
                    let (alerts, kept) = (c.alerts, c.request.include_kept);
                    match view::CLEANUP_AGES.iter().find(|a| a.0 == age) {
                        Some(&(_, s)) => self.preview_cleanup(alerts, s, kept),
                        None => vec![],
                    }
                }
                _ => self.filter(id),
            },
        }
    }

    /// `C`: the terminal's cleanup panel, of alerts on Alerts and of the history elsewhere;
    /// scribed counts at once, nothing goes before Enter.
    fn open_cleanup(&mut self) -> Vec<Request> {
        let alerts = self.page == Page::Alerts;
        let mut requests = self.preview_cleanup(alerts, view::CLEANUP_AGES[1].1, false);
        if !requests.is_empty() {
            // The sizes beside it as they are now.
            requests.push(Request::Storage);
        }
        requests
    }

    /// Keys of the cleanup panel. `None`: another key, which closes it and does what it does.
    fn cleanup_key(&mut self, key: Key) -> Option<Vec<Request>> {
        let (cleanup, reply) = self.model.cleanup.as_ref()?;
        let (alerts, kept) = (cleanup.alerts, cleanup.request.include_kept);
        let age = cleanup.request.older_than_s.unwrap_or(0);
        let counted = reply.as_ref().map(action::pruned_total);
        let ages = view::CLEANUP_AGES;
        let at = ages.iter().position(|a| a.1 == age).unwrap_or(1);
        Some(match key {
            Key::Left | Key::Right => {
                let to = match key {
                    Key::Left => at.saturating_sub(1),
                    _ => (at + 1).min(ages.len() - 1),
                };
                if to == at {
                    return Some(vec![]);
                }
                self.preview_cleanup(alerts, ages[to].1, kept)
            }
            Key::Char('k') => self.preview_cleanup(alerts, age, !kept),
            Key::Enter => match counted {
                None => {
                    self.say(Message::info("clean up: still counting"));
                    vec![]
                }
                Some(0) => {
                    self.say(Message::info("clean up: nothing to delete"));
                    vec![]
                }
                Some(_) => self.clean_up(),
            },
            Key::Esc | Key::Char('C') => {
                self.say(Message::info("clean up: nothing deleted"));
                self.cancel_cleanup()
            }
            _ => {
                self.model.cleanup = None;
                return None;
            }
        })
    }

    /// Keys on the kperf page: `j k ↑ ↓ Home End` move over the summary and the sections (the
    /// selected one is shown live beside the list), Esc and `←` go back to the summary.
    fn kperf_key(&mut self, key: Key) -> Vec<Request> {
        let rows = Kperf::ROWS as u64;
        let row = match key {
            Key::Esc | Key::Left => 0,
            Key::Down | Key::Up | Key::Char('j') | Key::Char('k') | Key::Home | Key::End => {
                Self::move_by(self.kperf.selected as u64, rows, key, rows) as usize
            }
            Key::PageDown => rows as usize - 1,
            Key::PageUp => 0,
            Key::Char(c) => return self.not_here(c),
            _ => return vec![],
        };
        self.kperf_select(row)
    }

    fn kperf_select(&mut self, row: usize) -> Vec<Request> {
        if !self.kperf.select(row) {
            return vec![];
        }
        self.model.mark_dirty();
        self.page_reads(false)
    }

    /// A click on row `index` of the page's list (counted from the top of the whole list):
    /// selects it; a click on the selected row opens it, as Enter does.
    pub fn click_row(&mut self, index: u64) -> Vec<Request> {
        self.model.mark_dirty();
        self.returned_to = None;
        self.muting.clear();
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
                if (index as usize) < self.alert_list().len() {
                    self.alert_selected = index as usize;
                }
                vec![]
            }
            Page::Module(ref id) if id == kperf::MODULE => self.kperf_select(index as usize),
            Page::Programs => {
                let rows = self.program_flat();
                let Some(&(i, j)) = rows.get(index as usize) else {
                    return vec![];
                };
                if index as usize == self.program_cursor() {
                    return self.programs_key(Key::Enter);
                }
                (self.program_selected, self.tree_selected) = (i, j);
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

    fn rows_on_screen_read(&self) -> bool {
        let rows = self.model.hosts.rows(self.host_first, self.rows);
        rows.iter().all(Option::is_some)
    }

    /// New data or another window height: the selected row stays in sight, or the list where it
    /// was scrolled to by hand.
    fn keep_in_window(&mut self) {
        if !self.host_scrolled {
            return self.scroll_to_selection();
        }
        // While the list is read again its length isn't known: nothing to cut off yet.
        if let Some(total) = self.model.hosts.total() {
            self.host_selected = self.host_selected.min(total.saturating_sub(1));
            self.host_first = self.host_first.min(total.saturating_sub(self.rows));
        }
    }

    fn scroll_to_selection(&mut self) {
        self.host_scrolled = false;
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
        if self.detail.is_none() && self.model.hosts.query().domains {
            if let Some(requests) = self.fold_key(key) {
                return requests;
            }
        }
        match key {
            Key::Backspace if self.back_to_alerts() => self.go(Page::Alerts),
            Key::Backspace if self.can_go_back() => self.back_to_programs(),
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
            Key::Char(c @ ('b' | 'B'))
                if self.detail.is_none() && !self.marked_hosts.is_empty() =>
            {
                let hosts: Vec<String> = self.marked_hosts.iter().cloned().collect();
                let n = hosts.len();
                let (action, what) = if c == 'b' {
                    (Action::BaselineAdd { hosts }, "add to the baseline")
                } else {
                    (Action::BaselineRemove { hosts }, "remove from the baseline")
                };
                self.ask(
                    c,
                    vec![action],
                    format!("{what} {} marked? (one audited call)", hosts_word(n)),
                )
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
            Key::Char(' ') if self.detail.is_none() => {
                if let Some(name) = self
                    .model
                    .hosts
                    .get(self.host_selected)
                    .map(|h| h.name.clone())
                {
                    if !self.marked_hosts.remove(&name) {
                        self.marked_hosts.insert(name);
                    }
                    self.hosts_key(Key::Down)
                } else {
                    vec![]
                }
            }
            Key::Char('U') => {
                let n = std::mem::take(&mut self.marked_hosts).len();
                self.say_unmarked(n);
                vec![]
            }
            Key::Char('F') if self.detail.is_none() || self.follow_host.is_some() => {
                self.follow_host = match self.follow_host.take() {
                    Some(_) => {
                        self.say(Message::info("follow: off"));
                        None
                    }
                    None => {
                        let name = self
                            .model
                            .hosts
                            .get(self.host_selected)
                            .map(|h| h.name.clone());
                        if let Some(n) = &name {
                            self.say(Message::info(format!("following {n} (F: stop)")));
                        }
                        name
                    }
                };
                vec![]
            }
            Key::Char(c) if !matches!(c, 'j' | 'k') => self.not_here(c),
            // Desktop: the details are a drawer beside the list, so the next row opens that host.
            _ if self.detail.is_some() && self.flavor == Flavor::Desktop => {
                let total = self.model.hosts.total().unwrap_or(0);
                let to = Self::move_by(self.host_selected, total, key, self.rows);
                if to == self.host_selected {
                    return vec![];
                }
                self.host_selected = to;
                self.scroll_to_selection();
                let name = match self.folded_group(to) {
                    true => None,
                    false => self.model.hosts.get(to).map(|h| h.name.clone()),
                };
                match name {
                    Some(name) => self.open_host(&name),
                    // A domain's row, or one not read yet: the list goes on without details.
                    None => {
                        self.detail = None;
                        self.model.host_hours = None;
                        self.page_reads(false)
                    }
                }
            }
            _ if self.detail.is_none() => {
                let total = self.model.hosts.total().unwrap_or(0);
                self.host_selected = Self::move_by(self.host_selected, total, key, self.rows);
                self.scroll_to_selection();
                if self.follow_host.is_some() {
                    // Moving the cursor follows the row it lands on.
                    self.follow_host = self
                        .model
                        .hosts
                        .get(self.host_selected)
                        .map(|h| h.name.clone());
                }
                self.page_reads(false)
            }
            _ => vec![],
        }
    }

    /// Keys on a folded host list's group and member rows (2.6 item 9): Enter and `→` open a
    /// group, Enter and `←` close it (`←` on a member closes its group), Space marks a group's
    /// hosts, `b` / `B` act on them after one confirmation. `None`: the key works as on a host.
    fn fold_key(&mut self, key: Key) -> Option<Vec<Request>> {
        let row = self.folded.rows.get(self.host_selected as usize)?.clone();
        match (key, row) {
            (
                Key::Enter | Key::Right,
                Row::Group {
                    domain,
                    open: false,
                    ..
                },
            ) => {
                self.open_domains.insert(domain);
                Some(self.refold())
            }
            (Key::Right, Row::Group { open: true, .. }) => Some(self.hosts_key(Key::Down)),
            (
                Key::Enter | Key::Left,
                Row::Group {
                    domain, open: true, ..
                },
            ) => {
                self.open_domains.remove(&domain);
                Some(self.refold())
            }
            (Key::Left, Row::Member { domain }) => {
                self.open_domains.remove(&domain);
                let requests = self.refold();
                if let Some(row) = self.folded.position(&domain, true) {
                    self.host_selected = row as u64;
                    self.scroll_to_selection();
                }
                Some(requests)
            }
            (Key::Char(' '), Row::Group { hosts, .. }) => {
                if hosts.iter().all(|h| self.marked_hosts.contains(h)) {
                    for h in &hosts {
                        self.marked_hosts.remove(h);
                    }
                } else {
                    self.marked_hosts.extend(hosts);
                }
                Some(self.hosts_key(Key::Down))
            }
            (Key::Char(c @ ('b' | 'B')), Row::Group { domain, hosts, .. })
                if self.marked_hosts.is_empty() =>
            {
                let n = hosts.len();
                let (action, what) = if c == 'b' {
                    (Action::BaselineAdd { hosts }, "add to the baseline")
                } else {
                    (Action::BaselineRemove { hosts }, "remove from the baseline")
                };
                Some(self.ask(
                    c,
                    vec![action],
                    format!(
                        "{what} the {} of {domain}? (one audited call)",
                        hosts_word(n)
                    ),
                ))
            }
            _ => None,
        }
    }

    /// Whether row `index` of the host list is a domain with its hosts folded under it.
    fn folded_group(&self, index: u64) -> bool {
        self.model.hosts.query().domains
            && matches!(
                self.folded.rows.get(index as usize),
                Some(Row::Group { .. })
            )
    }

    /// Folds the last domains read again (a group opened or closed).
    fn refold(&mut self) -> Vec<Request> {
        if let Some((request, items)) = self.fold_source.clone() {
            let page = self.fold_page(items);
            self.model.apply(Event::Hosts(request, page));
        }
        self.model.mark_dirty();
        vec![]
    }

    fn fold_page(&mut self, items: Vec<pb::Host>) -> pb::HostPage {
        self.folded = group::fold(
            items,
            &self.open_domains,
            SortBy::from_setting(&self.settings.sort),
            self.settings.reverse,
        );
        pb::HostPage {
            total: Some(self.folded.hosts.len() as u64),
            items: self.folded.hosts.clone(),
        }
    }

    /// The read of a program's hosts for its tree.
    fn tree_request(&self, path: &str) -> pb::ListHostsRequest {
        pb::ListHostsRequest {
            conn_type: String::new(),
            name_contains: String::new(),
            offset: 0,
            limit: TREE_HOSTS,
            sort: self.settings.host_sort().into(),
            filter: "all".into(),
            process: path.to_owned(),
        }
    }

    /// The open trees read again (a refresh, a new sort).
    fn tree_reads(&self) -> Vec<Request> {
        if !self.model.conn.is_connected() {
            return vec![];
        }
        self.open_programs
            .iter()
            .map(|p| Request::Hosts(self.tree_request(p)))
            .collect()
    }

    /// A program's tree as listed: in the sort switch's order.
    fn tree_hosts(&self, path: &str) -> Vec<pb::Host> {
        let mut hosts = self
            .trees
            .get(path)
            .map(|t| t.items.clone())
            .unwrap_or_default();
        live::sort_hosts(
            &mut hosts,
            SortBy::from_setting(&self.settings.sort),
            self.settings.reverse,
        );
        hosts
    }

    /// The Programs page's rows: each program, then its open tree's hosts.
    fn program_flat(&self) -> Vec<(usize, Option<usize>)> {
        let mut rows = Vec::new();
        for (i, p) in self.program_list().iter().enumerate() {
            rows.push((i, None));
            if self.open_programs.contains(&p.path) {
                let n = self.trees.get(&p.path).map_or(0, |t| t.items.len());
                rows.extend((0..n).map(|j| (i, Some(j))));
            }
        }
        rows
    }

    /// The cursor's row among [`Self::program_flat`].
    fn program_cursor(&self) -> usize {
        self.program_flat()
            .iter()
            .position(|r| *r == (self.program_selected, self.tree_selected))
            .unwrap_or(0)
    }

    /// Keeps the cursor on a host of its program's tree (it may have shrunk or closed).
    fn clamp_tree_cursor(&mut self) {
        let Some(j) = self.tree_selected else {
            return;
        };
        let n = self
            .program_list()
            .get(self.program_selected)
            .filter(|p| self.open_programs.contains(&p.path))
            .and_then(|p| self.trees.get(&p.path))
            .map_or(0, |t| t.items.len());
        self.tree_selected = (n > 0).then(|| j.min(n - 1));
    }

    fn say_unmarked(&mut self, n: usize) {
        self.say(Message::info(match n {
            0 => "nothing marked".to_owned(),
            1 => "1 mark cleared".to_owned(),
            n => format!("{n} marks cleared"),
        }));
    }

    /// Asks the one confirmation for actions on marked rows (ui-spec 2.6 item 7).
    fn ask(&mut self, key: char, actions: Vec<Action>, question: String) -> Vec<Request> {
        // Refused up front as one action would be (not connected, not allowed).
        if let Some(first) = actions.first() {
            if let Err(message) = action::check(first, &self.model, &self.access) {
                if message.level != crate::Level::Info || actions.len() == 1 {
                    self.say(message);
                    return vec![];
                }
            }
        }
        self.confirm = Some(Confirm {
            key,
            actions,
            question: format!("{question}  {key} or Enter: yes · Esc: no"),
            page: self.page.clone(),
            until: self.now() + CONFIRM_FOR,
        });
        vec![]
    }

    /// Runs the confirmed actions, one call each; the marks they acted on are cleared.
    fn confirmed(&mut self, confirm: Confirm) -> Vec<Request> {
        let mut requests = Vec::new();
        let mut said = Vec::new();
        for a in confirm.actions {
            match action::check(&a, &self.model, &self.access) {
                Ok(()) => {
                    said.extend(self.asking(&a));
                    requests.push(Request::Act(a));
                }
                Err(message) => said.push(message),
            }
        }
        match confirm.page {
            Page::Alerts => self.marked_alerts.clear(),
            _ => self.marked_hosts.clear(),
        }
        if !requests.is_empty() {
            said.insert(
                0,
                Message::info(match requests.len() {
                    1 => "sent: 1 call".to_owned(),
                    n => format!("sent: {n} calls"),
                }),
            );
        }
        let now = self.now();
        self.messages.say_all(said, now);
        self.remember_silenced(&requests);
        requests
    }

    /// The alerts the Alerts page lists, newest first.
    fn alert_list(&self) -> Vec<&pb::Alert> {
        self.model
            .alerts
            .iter()
            .filter(|a| self.alert_show.shows(a.acknowledged))
            .collect()
    }

    /// The selected alert's row, kept on the list (acknowledging one can take it off).
    fn alert_row_selected(&self) -> usize {
        self.alert_selected
            .min(self.alert_list().len().saturating_sub(1))
    }

    /// Marks alert `id`, or takes its mark away (the desktop's circle in front of the row); the
    /// selection stays where it is.
    pub fn mark_alert(&mut self, id: u64) {
        if !self.marked_alerts.remove(&id) && self.model.alert(id).is_some() {
            self.marked_alerts.insert(id);
        }
        self.muting.clear();
        self.model.mark_dirty();
    }

    /// Asks how long to mute the marked alerts, or the selected one.
    fn ask_mute(&mut self, selected: Option<u64>) {
        let ids: Vec<u64> = if self.marked_alerts.is_empty() {
            selected.into_iter().collect()
        } else {
            self.marked_alerts.iter().copied().collect()
        };
        let mut refused = None;
        let ids: Vec<u64> = ids
            .into_iter()
            .filter(|id| {
                let action = Action::Mute { id: *id, for_s: 0 };
                match action::check(&action, &self.model, &self.access) {
                    Ok(()) => true,
                    Err(message) => {
                        refused = Some(message);
                        false
                    }
                }
            })
            .collect();
        match refused {
            Some(message) if ids.is_empty() => self.say(message),
            _ => self.muting = ids,
        }
    }

    fn mute_question(&self) -> Option<String> {
        if self.muting.is_empty() {
            return None;
        }
        let choices = view::MUTES.map(|(key, label, _)| format!("{key} {label}"));
        Some(format!(
            "mute {} for: {} · Esc no",
            alerts_word(self.muting.len()),
            choices.join(" · ")
        ))
    }

    fn mute(&mut self, ids: Vec<u64>, choice: char) -> Vec<Request> {
        let Some((_, _, for_s)) = view::MUTES.into_iter().find(|m| m.0 == choice) else {
            return vec![];
        };
        self.marked_alerts.clear();
        self.act_all(ids.into_iter().map(|id| Action::Mute { id, for_s }))
    }

    /// `u`: opens the alerts last acknowledged or muted here again, or the selected one when that
    /// is another silent alert.
    fn undo_silence(&mut self, selected: Option<u64>) -> Vec<Request> {
        let silent = |id: &u64| self.model.alert(*id).is_some_and(|a| a.acknowledged);
        let last: Vec<u64> = self.undo.iter().copied().filter(silent).collect();
        let ids = match selected.filter(silent) {
            Some(id) if !last.contains(&id) => vec![id],
            _ => last,
        };
        if ids.is_empty() {
            self.say(Message::info("nothing to undo"));
            return vec![];
        }
        self.act_all(ids.into_iter().map(|id| Action::Reopen { id }))
    }

    /// One call per action, without a question.
    fn act_all(&mut self, actions: impl Iterator<Item = Action>) -> Vec<Request> {
        let actions: Vec<Action> = actions.collect();
        let requests: Vec<Request> = actions.into_iter().flat_map(|a| self.act(a)).collect();
        self.remember_silenced(&requests);
        requests
    }

    /// What `u` takes back: the alerts these requests acknowledge or mute.
    fn remember_silenced(&mut self, requests: &[Request]) {
        let ids: Vec<u64> = requests
            .iter()
            .filter_map(|r| match r {
                Request::Act(Action::Acknowledge { id } | Action::Mute { id, .. }) => Some(*id),
                _ => None,
            })
            .collect();
        if !ids.is_empty() {
            self.undo = ids;
        }
    }

    /// Marks every alert listed, or takes the marks away when they all have one.
    fn mark_all_alerts(&mut self) {
        let shown: Vec<u64> = self.alert_list().iter().map(|a| a.id).collect();
        if shown.iter().all(|id| self.marked_alerts.contains(id)) {
            let n = std::mem::take(&mut self.marked_alerts).len();
            self.say_unmarked(n);
        } else {
            self.marked_alerts.extend(shown);
        }
    }

    /// The program behind alert `id` on Programs, with its hosts open.
    fn show_program_of(&mut self, id: u64) -> Vec<Request> {
        let Some(path) = self.model.alert(id).and_then(|a| a.process_path.clone()) else {
            self.say(Message::info(format!("alert {id} names no program")));
            return vec![];
        };
        // A program that is quiet now would be missing from the active ones.
        let mut requests = if self.settings.active_only() {
            self.filter("programs:all")
        } else {
            vec![]
        };
        self.open_programs.insert(path.clone());
        requests.extend(self.go(Page::Programs));
        self.from_alert = Some(Page::Programs);
        self.returned_to = Some(ProgramRow { path, host: None });
        self.returned_row();
        requests
    }

    fn alert_detail(&self, a: &pb::Alert, now_ms: i64) -> view::AlertDetail {
        let host = crate::data::alert_host(a);
        let same: Vec<&pb::Alert> = self
            .model
            .alerts
            .iter()
            .filter(|o| crate::data::alert_host(o) == host && o.process_path == a.process_path)
            .collect();
        // Only a host loaded for another page is known here; no call for it.
        let on_list = (0..self.model.hosts.total().unwrap_or(0))
            .filter_map(|i| self.model.hosts.get(i))
            .chain(self.model.busiest.iter().flatten())
            .find(|h| h.name == host)
            .map(|h| h.on_list);
        view::alert_detail(a, &same, on_list, now_ms)
    }

    /// The details of alert `id`'s host.
    fn show_host_of(&mut self, id: u64) -> Vec<Request> {
        let Some(host) = action::alert_hosts(&self.model, id).pop() else {
            return vec![];
        };
        self.say(Message::info(format!("{host} (Backspace: back to Alerts)")));
        let requests = self.open_host(&host);
        self.from_alert = Some(Page::Hosts);
        requests
    }

    /// Whether the page shown was opened from an alert, so there is a way back to it.
    fn back_to_alerts(&self) -> bool {
        self.from_alert.as_ref() == Some(&self.page)
    }

    fn alerts_key(&mut self, key: Key) -> Vec<Request> {
        self.alert_selected = self.alert_row_selected();
        let id = self.alert_list().get(self.alert_selected).map(|a| a.id);
        match key {
            Key::Char('a') if !self.marked_alerts.is_empty() => {
                let ids: Vec<u64> = self
                    .marked_alerts
                    .iter()
                    .copied()
                    .filter(|id| self.model.alert(*id).is_some_and(|a| !action::for_good(a)))
                    .collect();
                if ids.is_empty() {
                    self.say(Message::info("the marked alerts are acknowledged already"));
                    return vec![];
                }
                let n = ids.len();
                let actions = ids
                    .into_iter()
                    .map(|id| Action::Acknowledge { id })
                    .collect();
                self.ask(
                    'a',
                    actions,
                    format!(
                        "acknowledge {} marked? ({n} audited call{})",
                        alerts_word(n),
                        if n == 1 { "" } else { "s" }
                    ),
                )
            }
            Key::Char('b') if !self.marked_alerts.is_empty() => {
                let mut hosts: Vec<String> = self
                    .marked_alerts
                    .iter()
                    .flat_map(|id| action::alert_hosts(&self.model, *id))
                    .collect();
                hosts.sort();
                hosts.dedup();
                let n = hosts.len();
                self.ask(
                    'b',
                    vec![Action::BaselineAdd { hosts }],
                    format!(
                        "add the {} of {} marked to the baseline? (one audited call)",
                        hosts_word(n),
                        alerts_word(self.marked_alerts.len())
                    ),
                )
            }
            Key::Char(' ') => {
                if let Some(id) = id {
                    self.mark_alert(id);
                    return self.alerts_key(Key::Down);
                }
                vec![]
            }
            Key::Char('U') => {
                let n = std::mem::take(&mut self.marked_alerts).len();
                self.say_unmarked(n);
                vec![]
            }
            Key::Char('a') => self.act_all(id.map(|id| Action::Acknowledge { id }).into_iter()),
            Key::Char('M') => {
                self.ask_mute(id);
                vec![]
            }
            Key::Char('u') => self.undo_silence(id),
            Key::Char('D') => {
                self.alert_details = !self.alert_details && id.is_some();
                vec![]
            }
            Key::Esc if self.alert_details => {
                self.alert_details = false;
                vec![]
            }
            Key::Char('A') => {
                self.mark_all_alerts();
                vec![]
            }
            Key::Char('p') => id.map_or_else(Vec::new, |id| self.show_program_of(id)),
            Key::Enter => id.map_or_else(Vec::new, |id| self.show_host_of(id)),
            Key::Char('b') => match id {
                Some(id) => {
                    let hosts = action::alert_hosts(&self.model, id);
                    self.act(Action::BaselineAdd { hosts })
                }
                None => vec![],
            },
            Key::Char(c) if !matches!(c, 'j' | 'k') => self.not_here(c),
            _ => {
                let total = self.alert_list().len() as u64;
                self.alert_selected =
                    Self::move_by(self.alert_selected as u64, total, key, self.rows) as usize;
                vec![]
            }
        }
    }

    fn programs_key(&mut self, key: Key) -> Vec<Request> {
        let selected_path = self
            .program_list()
            .get(self.program_selected)
            .map(|p| p.path.clone());
        let tree_host = match (&selected_path, self.tree_selected) {
            (Some(path), Some(j)) => self.tree_hosts(path).get(j).map(|h| h.name.clone()),
            _ => None,
        };
        match key {
            // A program's hosts in place (2.6 item 8): → opens, → again steps into them.
            Key::Right => match selected_path {
                Some(path) if self.tree_selected.is_none() => {
                    if self.open_programs.insert(path.clone()) {
                        self.trees_waiting.insert(path.clone());
                        self.model.mark_dirty();
                        if self.model.conn.is_connected() {
                            return vec![Request::Hosts(self.tree_request(&path))];
                        }
                    } else if self.trees.get(&path).is_some_and(|t| !t.items.is_empty()) {
                        self.tree_selected = Some(0);
                    }
                    vec![]
                }
                _ => vec![],
            },
            // ← closes the program's tree (from the program or one of its hosts).
            Key::Left => {
                if let Some(path) = selected_path {
                    if self.open_programs.remove(&path) {
                        self.trees.remove(&path);
                        self.tree_selected = None;
                        self.model.mark_dirty();
                    }
                }
                vec![]
            }
            Key::Enter if tree_host.is_some() => {
                let host = tree_host.unwrap_or_default();
                self.say(Message::info(format!(
                    "{host} (Backspace: back to Programs)"
                )));
                let requests = self.open_host(&host);
                self.opened_from = selected_path.map(|path| ProgramRow {
                    path,
                    host: Some(host),
                });
                requests
            }
            Key::Char('/') => {
                self.editing = Some(self.program_search.clone());
                vec![]
            }
            Key::Esc if !self.program_search.is_empty() => {
                self.say(Message::info("showing all programs"));
                self.search_programs(String::new())
            }
            Key::Char('F') => {
                self.tree_selected = None;
                self.follow_program = match self.follow_program.take() {
                    Some(_) => {
                        self.say(Message::info("follow: off"));
                        None
                    }
                    None => {
                        if let Some(p) = &selected_path {
                            self.say(Message::info(format!(
                                "following {} (F: stop)",
                                crate::format::program_name(p)
                            )));
                        }
                        selected_path
                    }
                };
                vec![]
            }
            Key::Char(c) if !matches!(c, 'j' | 'k') => self.not_here(c),
            Key::Enter => match selected_path {
                Some(path) => {
                    self.page = Page::Hosts;
                    self.detail = None;
                    self.say(Message::info(format!(
                        "hosts of {path} (Backspace: back to Programs, Esc: all hosts)"
                    )));
                    self.set_host_query(|q| q.process = path)
                }
                None => vec![],
            },
            _ => {
                let rows = self.program_flat();
                let at = Self::move_by(
                    self.program_cursor() as u64,
                    rows.len() as u64,
                    key,
                    self.rows,
                ) as usize;
                if let Some(&(i, j)) = rows.get(at) {
                    (self.program_selected, self.tree_selected) = (i, j);
                }
                if self.follow_program.is_some() {
                    self.follow_program = self
                        .program_list()
                        .get(self.program_selected)
                        .map(|p| p.path.clone());
                }
                vec![]
            }
        }
    }

    /// Whether Hosts was opened from a program or one of its hosts, so there is a way back.
    fn can_go_back(&self) -> bool {
        self.opened_from.is_some() || !self.model.hosts.query().process.is_empty()
    }

    /// From a program's hosts, or one of them, back to Programs, as it was left: the same row
    /// selected, the same programs open. The program filter goes with it.
    fn back_to_programs(&mut self) -> Vec<Request> {
        let row = self.opened_from.take().unwrap_or_else(|| ProgramRow {
            path: self.model.hosts.query().process.clone(),
            host: None,
        });
        let mut requests = self.go(Page::Programs);
        // The host list isn't shown: it is read again when it is opened.
        requests.extend(self.set_host_query(|q| q.process.clear()));
        self.list_waiting = false;
        self.returned_to = Some(row);
        self.returned_row();
        requests
    }

    fn returned_row(&mut self) {
        let Some(ProgramRow { path, host }) = &self.returned_to else {
            return;
        };
        if let Some(i) = self.program_list().iter().position(|p| p.path == *path) {
            let j = host
                .as_ref()
                .and_then(|name| self.tree_hosts(path).iter().position(|h| h.name == *name));
            (self.program_selected, self.tree_selected) = (i, j);
        }
    }

    /// The programs as listed: sorted by the sort switch, only the active ones with `x`.
    fn program_list(&self) -> Vec<&pb::Process> {
        let Some(page) = self.model.processes.as_ref() else {
            return vec![];
        };
        let mut list: Vec<&pb::Process> = page.items.iter().collect();
        if !self.program_search.is_empty() {
            let search = self.program_search.to_lowercase();
            list.retain(|p| p.path.to_lowercase().contains(&search));
        }
        if self.settings.active_only() {
            let (data_ms, every) = (self.data_ms(), self.settings.refresh_interval());
            list.retain(|p| {
                live::active(
                    self.live_programs.rose(&p.path),
                    p.last_seen_ms,
                    data_ms,
                    every,
                )
            });
        }
        live::sort_programs(
            &mut list,
            SortBy::from_setting(&self.settings.sort),
            self.settings.reverse,
        );
        list
    }

    /// Programs lists those whose path contains `search`, whatever the case; empty: all of them.
    /// The cursor stays on its program while that is listed.
    fn search_programs(&mut self, search: String) -> Vec<Request> {
        let selected = self
            .program_list()
            .get(self.program_selected)
            .map(|p| p.path.clone());
        self.program_search = search.trim().to_owned();
        self.tree_selected = None;
        self.program_selected = self
            .program_list()
            .iter()
            .position(|p| Some(&p.path) == selected.as_ref())
            .unwrap_or(0);
        self.day_reads()
    }

    /// The time of the latest status in ms (ages and activity count from it).
    fn data_ms(&self) -> i64 {
        let now_ms = self.now_ms();
        self.model.status_at().map_or(now_ms, |t| {
            t.duration_since(SystemTime::UNIX_EPOCH)
                .map_or(now_ms, |d| d.as_millis() as i64)
        })
    }

    /// The active-only read: the hosts active since the last refresh, sorted here.
    fn active_page(&self, page: pb::HostPage) -> pb::HostPage {
        let (data_ms, every) = (self.data_ms(), self.settings.refresh_interval());
        let mut items: Vec<pb::Host> = page
            .items
            .into_iter()
            .filter(|h| {
                live::active(
                    self.live_hosts.rose(&h.name),
                    h.last_seen_ms,
                    data_ms,
                    every,
                )
            })
            .collect();
        live::sort_hosts(
            &mut items,
            SortBy::from_setting(&self.settings.sort),
            self.settings.reverse,
        );
        pb::HostPage {
            total: Some(items.len() as u64),
            items,
        }
    }

    /// Puts the cursor back on the followed host if its page is loaded.
    fn follow_host_row(&mut self) {
        let Some(name) = &self.follow_host else {
            return;
        };
        if let Some(row) = self.model.hosts.position(name) {
            self.host_selected = row;
        }
    }

    fn follow_program_row(&mut self) {
        let Some(path) = &self.follow_program else {
            return;
        };
        if let Some(i) = self.program_list().iter().position(|p| p.path == *path) {
            self.program_selected = i;
        }
        self.clamp_tree_cursor();
    }

    /// `<` / `>`: the sort before or after the current one; the order stays as it is.
    fn step_sort(&mut self, forward: bool) -> Vec<Request> {
        let values = SwitchKey::Sort.values();
        let at = values
            .iter()
            .position(|v| *v == self.settings.sort)
            .unwrap_or(0);
        let next = if forward {
            (at + 1) % values.len()
        } else {
            (at + values.len() - 1) % values.len()
        };
        let reverse = self.settings.reverse;
        self.set_sort(values[next], reverse)
    }

    /// Sorts by the sort switch's `value` (`connections` …), at once; the desktop calls it for a
    /// click on a column header: the column already sorted turns the order over.
    pub fn sort_by(&mut self, value: &str) -> Vec<Request> {
        self.model.mark_dirty();
        if !SwitchKey::Sort.values().contains(&value) {
            return vec![];
        }
        let reverse = if value == self.settings.sort {
            !self.settings.reverse
        } else {
            false
        };
        self.set_sort(value, reverse)
    }

    fn set_sort(&mut self, value: &str, reverse: bool) -> Vec<Request> {
        self.switches.cancel(SwitchKey::Sort);
        self.settings.sort = value.to_owned();
        self.settings.reverse = reverse;
        let arrow = live::arrow(SortBy::from_setting(value), reverse);
        self.say(Message::ok(format!(
            "sort: {value} {arrow}{}",
            if reverse { " (reversed, r)" } else { "" }
        )));
        self.list_order_changed()
    }

    /// The sort or the active-only switch changed: the host list is read again in the new
    /// order, the program list re-sorted; the selection follows its row when `F` is on.
    fn list_order_changed(&mut self) -> Vec<Request> {
        let (sort, filter, conn_type, reverse, active, domains) = (
            self.settings.host_sort().to_owned(),
            self.settings.host_filter().to_owned(),
            self.settings.host_type().to_owned(),
            self.settings.reverse,
            self.settings.active_only(),
            self.settings.domains(),
        );
        self.follow_program_row();
        let mut requests = self.set_host_query(|q| {
            q.sort = sort;
            q.filter = filter;
            q.conn_type = conn_type;
            q.reverse = reverse;
            q.active = active;
            q.domains = domains;
        });
        // A new order folds the domains read again and reads the open trees in it.
        if domains {
            let page = self.fold_source.clone();
            if let Some((request, items)) = page {
                if self.model.hosts.query().request(0) == request {
                    let page = self.fold_page(items);
                    self.model.apply(Event::Hosts(request, page));
                }
            }
        }
        let trees = self.tree_reads();
        if !trees.is_empty() {
            self.trees_waiting = self.open_programs.clone();
        }
        requests.extend(trees);
        requests
    }

    fn set_host_query(&mut self, change: impl FnOnce(&mut crate::data::HostQuery)) -> Vec<Request> {
        let mut q = self.model.hosts.query().clone();
        change(&mut q);
        if self.model.hosts.set_query(q) {
            self.host_first = 0;
            self.host_scrolled = false;
            self.host_selected = 0;
            self.list_waiting = true;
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
            SwitchKey::KperfSections => match self.kperf.view() {
                kperf::SUMMARY_VIEW => crate::view::UNKNOWN.into(),
                view => kperf::modes(self.model.module(kperf::MODULE))
                    .remove(view)
                    .unwrap_or_else(|| crate::view::UNKNOWN.into()),
            },
            // The running capture's window when it is one of the switch's values.
            SwitchKey::KperfCapture => {
                let running = self
                    .model
                    .captures
                    .as_ref()
                    .and_then(|l| l.items.iter().find(|c| c.state == "running"));
                match running {
                    Some(c) => {
                        let window = kperf::step_text(c.for_ms);
                        if switch.values().contains(&window.as_str()) {
                            window
                        } else {
                            "on".into()
                        }
                    }
                    None => "off".into(),
                }
            }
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

    /// Why a control switch can't be changed now (refused or not connected), said in the status
    /// bar; `None` when it can.
    fn control_refused(&mut self, switch: SwitchKey) -> Option<()> {
        if let Some(why) = self.access.refusal() {
            let text = format!("{}: not allowed — {why}", switch.label());
            self.say(Message::warn(text));
            return Some(());
        }
        if !self.model.conn.is_connected() {
            self.say(Message::warn(format!(
                "{}: not connected to scribed",
                switch.label()
            )));
            return Some(());
        }
        None
    }

    /// A mode picked (the chooser, Alt+L / Alt+C / Alt+A, Settings): counts down to it like a
    /// switch, so Enter applies it now and Esc cancels.
    pub fn choose_mode(&mut self, mode: &str) -> Vec<Request> {
        self.model.mark_dirty();
        let switch = SwitchKey::Mode;
        if !switch.values().contains(&mode) || self.control_refused(switch).is_some() {
            return vec![];
        }
        let current = self.current(switch);
        let now = self.now();
        if let Press::Back { to } =
            self.switches
                .choose(switch, &current, mode, switch.values(), now)
        {
            self.say(Message::info(format!(
                "mode: already {to} — nothing to change"
            )));
        }
        vec![]
    }

    /// The mode chooser's line in the status bar.
    fn mode_question(&self) -> String {
        let now = self.current(SwitchKey::Mode);
        let now = if now.is_empty() { "?".to_owned() } else { now };
        match view::picked_over(&self.model) {
            // Picking the file's mode forgets the remembered one.
            Some(file) => {
                format!("mode (now {now}, scribe.toml: {file}): l · c · a · Esc keep")
            }
            None => format!("mode (now {now}): l learn · c caution · a alert · Esc keep"),
        }
    }

    /// A filter button above a list (`hosts:new`, `alerts:open`, `programs:active`, …):
    /// applies at once, as the switches it stands for would after their countdown.
    pub fn filter(&mut self, id: &str) -> Vec<Request> {
        self.model.mark_dirty();
        let (active, filter) = match id {
            "alerts:open" | "alerts:acknowledged" | "alerts:all" => {
                self.alert_show = match id {
                    "alerts:open" => view::AlertShow::Open,
                    "alerts:acknowledged" => view::AlertShow::Acknowledged,
                    _ => view::AlertShow::All,
                };
                self.alert_selected = 0;
                return vec![];
            }
            // The ✕ of a filter takes away that one only.
            "hosts:any" if self.settings.active_only() => ("active", Some("all")),
            "hosts:any" => ("all", Some("all")),
            "hosts:idle-too" => ("all", None),
            "hosts:active" => ("active", Some("all")),
            "hosts:new" => ("all", Some("new")),
            "hosts:flagged" => ("all", Some("alerted")),
            "hosts:all" => ("all", Some("all")),
            "hosts:domains" | "hosts:hosts" => {
                self.switches.cancel(SwitchKey::Group);
                let value = &id["hosts:".len()..];
                if self.current(SwitchKey::Group) == value {
                    return vec![];
                }
                self.settings.set(SwitchKey::Group, value);
                return self.view_changed(SwitchKey::Group);
            }
            _ if id.starts_with("hosts:type:") => {
                let value = &id["hosts:type:".len()..];
                if !SwitchKey::Type.values().contains(&value) {
                    return vec![];
                }
                self.switches.cancel(SwitchKey::Type);
                if self.current(SwitchKey::Type) == value {
                    return vec![];
                }
                self.settings.set(SwitchKey::Type, value);
                return self.view_changed(SwitchKey::Type);
            }
            "programs:active" => ("active", None),
            "programs:all" => ("all", None),
            _ => return vec![],
        };
        let mut requests = Vec::new();
        let mut changes = vec![(SwitchKey::Active, active)];
        changes.extend(filter.map(|f| (SwitchKey::Filter, f)));
        for (switch, value) in changes {
            self.switches.cancel(switch);
            if self.current(switch) != value {
                self.settings.set(switch, value);
                requests.extend(self.view_changed(switch));
            }
        }
        requests
    }

    fn press(&mut self, switch: SwitchKey) -> Vec<Request> {
        if switch == SwitchKey::Filter && self.page == Page::Alerts {
            // On Alerts, f steps through open, acknowledged and all at once.
            self.alert_show = self.alert_show.next();
            self.alert_selected = 0;
            self.say(Message::info(format!(
                "alerts: {} (f for the next)",
                self.alert_show.label()
            )));
            return vec![];
        }
        if !works_on(switch, &self.page) {
            // It would change a list that isn't on the screen, unseen.
            self.say(Message::info(format!(
                "{}: {} works on {}",
                switch.key(),
                switch.label(),
                works_where(switch)
            )));
            return vec![];
        }
        if switch == SwitchKey::Sort {
            return self.step_sort(true);
        }
        if switch == SwitchKey::Window && self.detail.is_none() {
            self.say(Message::info(
                "w: the window of a host's chart — open its details first (Enter)",
            ));
            return vec![];
        }
        if switch == SwitchKey::Mode {
            // A chooser instead of a cycle: a wrong press can't land on alert.
            if self.control_refused(switch).is_some() {
                return vec![];
            }
            self.choosing_mode = true;
            // Whether the mode is a picked one shows in the question.
            return match self.flavor {
                Flavor::Terminal => vec![Request::Config],
                Flavor::Desktop => vec![],
            };
        }
        let on_kperf = self.page == Page::Module("kperf".into());
        if matches!(switch, SwitchKey::KperfSections | SwitchKey::KperfCapture) && !on_kperf {
            self.say(Message::info(format!(
                "{}: works on the kperf page",
                switch.key()
            )));
            return vec![];
        }
        if on_kperf && switch == SwitchKey::KperfSections {
            // No API call changes a section's mode (no SetModuleConfig): say how instead of
            // counting down to a refusal.
            let view = self.kperf.view();
            if view == kperf::SUMMARY_VIEW {
                self.say(Message::info("o: select a section first (j k)"));
                return vec![];
            }
            let current = self.current(switch);
            let values = switch.values();
            let next = values
                .iter()
                .position(|v| *v == current)
                .map_or(values[0], |i| values[(i + 1) % values.len()]);
            self.say(Message::warn(format!(
                "kperf {view}: scribed has no call to change a section's mode yet — set \
                 [modules.kperf.sections] {view} = \"{next}\" in scribe.toml, then reload the \
                 config (Settings, or scribe daemon reset --config)"
            )));
            return vec![];
        }
        if on_kperf && switch == SwitchKey::KperfCapture && self.kperf.view() != kperf::SUMMARY_VIEW
        {
            let view = self.kperf.view();
            if kperf::modes(self.model.module(kperf::MODULE))
                .get(view)
                .is_some_and(|m| m == "off")
            {
                self.say(Message::warn(format!(
                    "c: {view} is off — nothing to capture"
                )));
                return vec![];
            }
        }
        if switch.kind() == SwitchKind::Control && self.control_refused(switch).is_some() {
            return vec![];
        }
        let current = self.current(switch);
        let values = self.values(switch);
        if switch.at_once() {
            let next = values
                .iter()
                .position(|v| *v == current)
                .map_or(values[0], |i| values[(i + 1) % values.len()]);
            self.settings.set(switch, next);
            self.say(Message::ok(format!(
                "{}: {current} → {next}",
                switch.label()
            )));
            return self.view_changed(switch);
        }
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
                    module: kperf::MODULE.into(),
                    views: vec![self.kperf.view().into()],
                    every_ms: kperf::CAPTURE_STEP_MS,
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
            SwitchKey::Refresh => {
                let mut requests = vec![Request::SetRefresh(self.settings.refresh_interval())];
                // The kperf live view steps at the refresh interval.
                if self.on_kperf() {
                    requests.extend(self.page_reads(false));
                }
                requests
            }
            SwitchKey::Columns => {
                self.quality_read = None;
                self.page_reads(false)
            }
            SwitchKey::Sort
            | SwitchKey::Filter
            | SwitchKey::Type
            | SwitchKey::Active
            | SwitchKey::Group => {
                if key == SwitchKey::Active {
                    self.program_selected = 0;
                    self.tree_selected = None;
                }
                self.list_order_changed()
            }
            SwitchKey::Window => match &self.detail {
                Some(host) => vec![self.hours_request(&host.clone())],
                None => vec![],
            },
            SwitchKey::Freeze if !self.settings.frozen() => self.page_reads(true),
            // What came in before is on the screen that stays.
            SwitchKey::Freeze => {
                self.list_arrived = false;
                vec![]
            }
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

    // ------------------------------------------------------------------- config and modules

    /// Opens Settings' config editor on the file as scribed gave it (secrets as `<set>`).
    pub fn edit_config(&mut self) -> Vec<Request> {
        match &self.model.config_file {
            Some(f) if !f.path.is_empty() => {
                self.config_edit = Some(ConfigEdit {
                    text: f.toml.clone(),
                    fingerprint: f.fingerprint.clone(),
                });
                self.model.config_check = None;
                self.model.mark_dirty();
                vec![]
            }
            Some(_) => {
                self.say(Message::warn(
                    "config: scribed runs with built-in defaults, there is no scribe.toml to edit",
                ));
                vec![]
            }
            None => {
                self.say(Message::warn(
                    "config: this scribed doesn't give its config file (older than the app)",
                ));
                vec![]
            }
        }
    }

    /// The editor's text changed: scribed checks it (the interface waits for typing to pause).
    pub fn config_text(&mut self, text: String) -> Vec<Request> {
        let Some(edit) = &mut self.config_edit else {
            return vec![];
        };
        edit.text = text.clone();
        self.model.mark_dirty();
        vec![Request::CheckConfig {
            toml: text,
            fingerprint: edit.fingerprint.clone(),
        }]
    }

    /// Closes the editor without saving.
    pub fn cancel_config_edit(&mut self) -> Vec<Request> {
        self.config_edit = None;
        self.model.config_check = None;
        self.model.mark_dirty();
        vec![Request::ConfigFile]
    }

    /// Saves the edit through the elevated scribe (the OS prompt), once scribed's check of this
    /// very text passed.
    pub fn save_config(&mut self) -> Vec<Request> {
        let Some(edit) = self.config_edit.clone() else {
            return vec![];
        };
        match &self.model.config_check {
            Some((text, check)) if *text == edit.text && check.ok => self.act(Action::SaveConfig {
                text: edit.text,
                fingerprint: edit.fingerprint,
            }),
            Some((text, _)) if *text == edit.text => {
                self.say(Message::warn("save config: fix what the check found first"));
                vec![]
            }
            _ => {
                self.say(Message::info("save config: checking the edit first…"));
                self.config_text(edit.text)
            }
        }
    }

    /// The editor as Settings shows it.
    pub fn config_editor(&self) -> Option<view::ConfigEditor> {
        let edit = self.config_edit.as_ref()?;
        let check = self
            .model
            .config_check
            .as_ref()
            .filter(|(text, _)| *text == edit.text)
            .map(|(_, c)| c);
        let unchanged = self
            .model
            .config_file
            .as_ref()
            .is_some_and(|f| f.toml == edit.text);
        Some(view::ConfigEditor::build(&edit.text, unchanged, check))
    }

    /// Turns a module on or off (`[modules] enabled`) through the elevated scribe, which
    /// restarts scribed. The terminal UI says the command instead: an OS prompt can't share the
    /// terminal with it.
    pub fn set_module(&mut self, id: &str, on: bool) -> Vec<Request> {
        if self.flavor == Flavor::Terminal {
            let verb = if on { "enable" } else { "disable" };
            let admin = crate::doctor::as_admin(self.local.os);
            self.say(Message::info(format!(
                "turn {id} {}: run `scribe modules {verb} {id}` {admin} (it restarts scribed)",
                if on { "on" } else { "off" }
            )));
            return vec![];
        }
        self.act(Action::SetModule {
            id: id.to_owned(),
            on,
        })
    }

    /// Opens the `index`th page of the tab row (the desktop's navigation: pages past the tenth
    /// have no number key).
    pub fn open_tab(&mut self, index: usize) -> Vec<Request> {
        match self.pages().get(index).cloned() {
            Some(page) => self.go(page),
            None => vec![],
        }
    }

    /// Clears the search of the list shown (the × next to it).
    pub fn clear_search(&mut self) -> Vec<Request> {
        self.model.mark_dirty();
        self.editing = None;
        if self.page == Page::Programs {
            return self.search_programs(String::new());
        }
        self.set_host_query(|q| q.name_contains.clear())
    }

    /// Clears the host list's program filter (the × next to it).
    pub fn clear_process(&mut self) -> Vec<Request> {
        self.set_host_query(|q| q.process.clear())
    }

    /// Export to `path` (written by this program as the user).
    pub fn export(&mut self, path: PathBuf) -> Vec<Request> {
        self.act(Action::Export { path })
    }

    /// The desktop's Settings choice of capture adapters; empty: every connected one.
    pub fn set_interfaces(&mut self, names: Vec<String>) -> Vec<Request> {
        self.model.mark_dirty();
        self.act(Action::SetInterfaces { names })
    }

    /// The desktop's cleanup dialog: counts what deleting the history (or the `alerts`) older
    /// than `older_than_s` would take; nothing is deleted before [`Ui::clean_up`].
    pub fn preview_cleanup(
        &mut self,
        alerts: bool,
        older_than_s: u64,
        include_kept: bool,
    ) -> Vec<Request> {
        self.model.mark_dirty();
        let cleanup = Cleanup {
            alerts,
            request: pb::PruneHistoryRequest {
                older_than_s: Some(older_than_s),
                include_kept,
                ..Default::default()
            },
        };
        let requests = self.act(Action::PreviewCleanup(cleanup.clone()));
        self.model.cleanup = (!requests.is_empty()).then_some((cleanup, None));
        requests
    }

    /// Deletes what the preview counted; without one there is nothing to do.
    pub fn clean_up(&mut self) -> Vec<Request> {
        self.model.mark_dirty();
        match &self.model.cleanup {
            Some((cleanup, Some(_))) => {
                let cleanup = cleanup.clone();
                self.act(Action::CleanUp(cleanup))
            }
            _ => vec![],
        }
    }

    pub fn cancel_cleanup(&mut self) -> Vec<Request> {
        self.model.mark_dirty();
        self.model.cleanup = None;
        vec![]
    }

    /// Settings' rule editor: keeps what `filter` picks `for_s` seconds (0: forever).
    pub fn add_keep_rule(&mut self, filter: pb::RecordFilter, for_s: u64) -> Vec<Request> {
        self.model.mark_dirty();
        self.act(Action::KeepRules {
            add: vec![pb::KeepRule {
                filter: Some(filter),
                for_s,
                ..Default::default()
            }],
            remove: vec![],
        })
    }

    pub fn remove_keep_rule(&mut self, id: u64) -> Vec<Request> {
        self.model.mark_dirty();
        self.act(Action::KeepRules {
            add: vec![],
            remove: vec![id],
        })
    }

    /// The *Keep history* button of the open host or the selected program: keeps it for good, or
    /// takes that rule away again.
    pub fn keep_history(&mut self) -> Vec<Request> {
        let (filter, kept) = match self.screen().page {
            PageView::Hosts(p) => match p.detail {
                Some(d) => (view::host_filter(&d.name), d.kept),
                None => return vec![],
            },
            PageView::Programs(p) => match p.rows.into_iter().find(|r| r.selected) {
                Some(r) => (view::program_filter(&r.path), p.kept),
                None => return vec![],
            },
            _ => return vec![],
        };
        match kept {
            Some(k) if k.id == 0 => {
                self.say(Message::info(
                    "kept by a rule in scribe.toml; edit it there",
                ));
                vec![]
            }
            Some(k) => self.remove_keep_rule(k.id),
            None => self.add_keep_rule(filter, 0),
        }
    }

    /// A button of the desktop's Settings page or tray popover.
    pub fn control(&mut self, control: Control) -> Vec<Request> {
        self.model.mark_dirty();
        self.act(control.action())
    }

    /// Opens a host's details on the Hosts page (from the Overview or a `scribe://host/` link).
    pub fn open_host(&mut self, name: &str) -> Vec<Request> {
        let mut requests = self.leave_kperf(&Page::Hosts);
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
        requests.push(self.hours_request(name));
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
        if !self
            .model
            .alerts
            .iter()
            .any(|a| a.id == id && self.alert_show.shows(a.acknowledged))
        {
            // A linked alert is shown whatever the filter.
            self.alert_show = view::AlertShow::All;
        }
        match self.alert_list().iter().position(|a| a.id == id) {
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
                off: self.page_off(p),
                section: match p {
                    Page::Overview | Page::Hosts | Page::Alerts | Page::Programs => Section::Main,
                    Page::Module(_) => Section::Modules,
                    Page::Keys | Page::Settings | Page::Doctor => Section::More,
                },
            })
            .collect();
        let mode_question = self
            .choosing_mode
            .then(|| self.mode_question())
            .or_else(|| self.mute_question());
        let mut status_bar = StatusBar::build(
            &self.model,
            self.switches.view(now),
            mode_question
                .as_deref()
                .or(self.confirm.as_ref().map(|c| c.question.as_str())),
            self.messages.current(now),
        );
        status_bar.choice = mode_question.is_some();
        // The key line names the pages in use: modules that are off, Doctor and pages without a
        // number key stay in the tabs only, so the switches and Quit keep their room.
        let mut key_items: Vec<KeyItem> = tabs
            .iter()
            .filter(|t| !t.off && !t.key.is_empty() && t.label != "Doctor")
            .map(|t| KeyItem {
                key: t.key.clone(),
                label: t.label.clone(),
                active: t.active,
            })
            .collect();
        let following = match self.page {
            Page::Hosts => self.follow_host.is_some(),
            Page::Programs => self.follow_program.is_some(),
            _ => false,
        };
        let mut switches = vec![
            ("m", "Mode", false),
            ("i", "Intvl", false),
            ("h", "Hiber", false),
        ];
        if matches!(self.page, Page::Hosts | Page::Programs) {
            switches.extend([
                ("d", "PerSec", self.settings.per_second()),
                ("x", "Active", self.settings.active_only()),
                ("F", "Follow", following),
            ]);
        }
        if self.page == Page::Hosts && self.flavor == Flavor::Desktop {
            switches.push(("g", "Domain", self.settings.domains()));
        }
        for (key, label, active) in switches {
            key_items.push(KeyItem {
                key: key.into(),
                label: label.into(),
                active,
            });
        }
        if self.flavor == Flavor::Terminal {
            key_items.push(KeyItem {
                key: "q".into(),
                label: "Quit".into(),
                active: false,
            });
            // After Quit, so a narrow terminal drops these first.
            let more: &[(&str, &str, bool)] = match self.page {
                Page::Hosts if self.detail.is_none() => &[
                    ("g", "Domain", self.settings.domains()),
                    ("C", "Clean", false),
                ],
                Page::Alerts => &[
                    ("a", "Ack", false),
                    ("M", "Mute", false),
                    ("C", "Clean", false),
                    ("D", "Detail", self.alert_details),
                ],
                Page::Programs => &[("C", "Clean", false)],
                _ => &[],
            };
            for (key, label, active) in more {
                key_items.push(KeyItem {
                    key: (*key).into(),
                    label: (*label).into(),
                    active: *active,
                });
            }
        }
        let page = self.page_view(&tabs, now_ms);
        let banners: Vec<Banner> = view::banners(&self.model);
        let loading = self
            .loading
            .as_ref()
            .filter(|p| **p == self.page)
            .map(loading_text);
        // Brief, so it goes before the standing lines (ready, hibernating, critical metrics),
        // not before countdowns, questions or messages.
        if let (Some(text), view::Tone::Quiet | view::Tone::Critical) = (&loading, status_bar.tone)
        {
            status_bar.text = text.clone();
            status_bar.tone = view::Tone::Info;
        }
        Screen {
            loading,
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
        if self.flavor == Flavor::Terminal && self.lists() {
            if let Some(page) = view::cleanup_page(&self.model) {
                return PageView::Cleanup(page);
            }
        }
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
                let selected = self.alert_row_selected();
                let rows: Vec<_> = self
                    .alert_list()
                    .into_iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let mut row = view::alert_row(a, data_ms, i == selected);
                        row.marked = self.marked_alerts.contains(&a.id);
                        row
                    })
                    .collect();
                let open = self.model.alerts.iter().filter(|a| !a.acknowledged).count() as u64;
                let detail = rows
                    .get(selected)
                    .filter(|_| self.alert_details)
                    .and_then(|r| self.model.alert(r.id))
                    .map(|a| Box::new(self.alert_detail(a, data_ms)));
                PageView::Alerts(view::AlertsPage {
                    detail,
                    filters: view::alert_filters(self.alert_show),
                    selected: (!rows.is_empty()).then_some(selected),
                    empty: rows.is_empty().then(|| match self.alert_show {
                        view::AlertShow::All => "no alerts".to_owned(),
                        show => format!("no {} alerts (f shows the others)", show.label()),
                    }),
                    rows,
                    open,
                    acknowledged: self.model.alerts.len() as u64 - open,
                    total: self.model.alerts_total,
                    marked: self.marked_alerts.len() as u64,
                    footer: if self.marked_alerts.is_empty() {
                        "streamed live · D details · a acknowledge · M mute · u undo · b add host to baseline · Enter host · p program · Space A mark"
                            .into()
                    } else {
                        format!(
                            "{} marked: a acknowledge · M mute · b add their hosts to the baseline · U unmark",
                            self.marked_alerts.len()
                        )
                    },
                    can_clean_up: self.model.storage.is_some(),
                    cleanup: view::cleanup_view(&self.model, true),
                    muting: if self.muting.is_empty() {
                        vec![]
                    } else {
                        view::MUTES
                            .map(|(key, label, _)| view::MuteChoice {
                                key: key.into(),
                                label: label.into(),
                            })
                            .into()
                    },
                })
            }
            Page::Programs => {
                let page = self.model.processes.as_ref();
                let every = self.settings.refresh_interval();
                let day = self.shows_day();
                let columns = view::program_columns(&self.settings, day);
                let set = self.settings.column_set();
                let mut flat = 0u64;
                let cursor = self.program_cursor();
                let rows: Vec<_> = self
                    .program_list()
                    .into_iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let tracker = &self.live_programs;
                        let live = RowLive {
                            rate: tracker.rate(&p.path),
                            trend: tracker.trend(&p.path),
                            day: self.program_day(&p.path, data_ms),
                            active: live::active(
                                tracker.rose(&p.path),
                                p.last_seen_ms,
                                data_ms,
                                every,
                            ),
                            marked: false,
                        };
                        let mut row = view::program_row(
                            p,
                            data_ms,
                            i == self.program_selected && self.tree_selected.is_none(),
                            &live,
                        );
                        row.index = flat;
                        flat += 1;
                        if set != ColumnSet::Traffic {
                            row.cells = view::program_cells(&columns, &self.model, p, &row);
                        }
                        if self.open_programs.contains(&p.path) {
                            row.open = true;
                            row.tree_loading = !self.trees.contains_key(&p.path);
                            let tree = self.trees.get(&p.path);
                            row.tree_more = tree
                                .and_then(|t| t.total)
                                .filter(|&n| n > tree.map_or(0, |t| t.items.len() as u64))
                                .map(|n| {
                                    format!(
                                        "+{} more · Enter: all of them",
                                        crate::format::number(
                                            n - tree.map_or(0, |t| t.items.len() as u64)
                                        )
                                    )
                                });
                            row.tree = self
                                .tree_hosts(&p.path)
                                .iter()
                                .map(|h| {
                                    let key = tree_key(&p.path, &h.name);
                                    let tracker = &self.live_tree;
                                    let live = RowLive {
                                        rate: tracker.rate(&key),
                                        trend: tracker.trend(&key),
                                        day: self.hosts_day(std::slice::from_ref(&h.name), data_ms),
                                        active: live::active(
                                            tracker.rose(&key),
                                            h.last_seen_ms,
                                            data_ms,
                                            every,
                                        ),
                                        marked: false,
                                    };
                                    let mut host = view::host_row(
                                        &self.model,
                                        h,
                                        flat,
                                        flat as usize == cursor,
                                        data_ms,
                                        &live,
                                    );
                                    host.depth = 1;
                                    flat += 1;
                                    if set != ColumnSet::Traffic {
                                        host.cells = view::tree_host_cells(
                                            &columns,
                                            &self.model,
                                            &p.path,
                                            &host,
                                        );
                                    }
                                    host
                                })
                                .collect();
                        }
                        row
                    })
                    .collect();
                let active_only = self.settings.active_only();
                let mut footer = format!(
                    "sorted by {} (s < > r) · / search · → its hosts here · Enter: hosts of this program · F follow",
                    self.settings.sort
                );
                if active_only {
                    footer = format!("active since the last refresh (x) · {footer}");
                }
                if !self.open_programs.is_empty() {
                    footer.push_str(" · under a program: each host's totals, ← closes");
                }
                if let Some(note) = self.column_note(true) {
                    footer = format!("{note} · {footer}");
                }
                let chosen = rows.iter().find_map(|r: &view::ProgramRow| {
                    if r.selected {
                        return Some((r.name.as_str(), r.day_values.as_slice()));
                    }
                    let h = r.tree.iter().find(|h| h.selected)?;
                    Some((h.name.as_str(), h.day_values.as_slice()))
                });
                let chart = self.list_chart(chosen, data_ms);
                PageView::Programs(view::ProgramsPage {
                    back: self.back_to_alerts(),
                    day,
                    chart,
                    filters: view::program_filters(active_only),
                    columns,
                    column_set: set,
                    per_second: self.settings.per_second(),
                    active_only,
                    following: self.follow_program.clone(),
                    can_keep: self.model.storage.is_some(),
                    kept: rows
                        .iter()
                        .find(|r| r.selected)
                        .and_then(|r| view::kept(&self.model, &view::program_filter(&r.path))),
                    selected: (!rows.is_empty()).then_some(cursor),
                    total: if self.program_search.is_empty() {
                        page.and_then(|p| p.total)
                    } else {
                        page.map(|_| rows.len() as u64)
                    },
                    loading: page.is_none(),
                    search: (!self.program_search.is_empty()).then(|| self.program_search.clone()),
                    editing: self.editing.clone(),
                    empty: (page.is_some() && rows.is_empty()).then(|| {
                        if !self.program_search.is_empty() {
                            format!(
                                "no program matches \"{}\"{} (Esc: all)",
                                self.program_search,
                                if active_only { " and is active" } else { "" }
                            )
                        } else if active_only && page.is_some_and(|p| !p.items.is_empty()) {
                            "no program active since the last refresh (x to show all)".to_owned()
                        } else {
                            "no programs recorded yet".to_owned()
                        }
                    }),
                    rows,
                    footer,
                })
            }
            Page::Module(id) if id == kperf::MODULE => {
                PageView::Kperf(kperf::page(&self.model, &self.kperf, data_ms))
            }
            Page::Module(id) => PageView::Module(view::module_page(&self.model, id, data_ms)),
            Page::Settings => {
                let mut page = view::settings_page(&self.model, &self.access, now_ms);
                page.editor = self.config_editor();
                PageView::Settings(page)
            }
            Page::Doctor => {
                PageView::Doctor(crate::doctor::page(&self.model, &self.access, &self.local))
            }
        }
    }

    /// What a column set other than *traffic* says in a list's footer (`programs`: the
    /// Programs page's).
    fn column_note(&self, programs: bool) -> Option<String> {
        match self.settings.column_set() {
            ColumnSet::Traffic => None,
            ColumnSet::Security => Some(
                "security columns (v): score = the highest of the alerts held; the TLS name is \
                 the host's"
                    .into(),
            ),
            ColumnSet::Quality => Some(if !self.model.module_running(kperf::MODULE) {
                "quality columns (v): kperf is not running here, so no connection times".into()
            } else {
                match &self.model.quality {
                    None => "quality columns (v): reading kperf's connection times…".into(),
                    Some(q) if q.is_empty() => {
                        "quality columns (v): kperf stored no connection times in the last hour"
                            .into()
                    }
                    Some(q) if programs && !q.by_process() => {
                        "quality columns (v): kperf's by_process is off, so times are per host \
                         (→ opens a program's hosts)"
                            .into()
                    }
                    Some(_) => "quality columns (v): kperf's last hour, p50 · retrans: \
                                connections that retransmitted · DNS is per resolver (kperf page)"
                        .into(),
                }
            }),
        }
    }

    fn hosts_view(&self, now_ms: i64) -> view::HostsPage {
        let q = self.model.hosts.query();
        let day = self.shows_day();
        let columns = view::host_columns(&self.settings, day);
        let set = self.settings.column_set();
        let rows: Vec<Option<view::HostRow>> = self
            .model
            .hosts
            .rows(self.host_first, self.rows)
            .into_iter()
            .enumerate()
            .map(|(i, h)| {
                let index = self.host_first + i as u64;
                h.map(|h| {
                    let fold = if q.domains {
                        self.folded.rows.get(index as usize)
                    } else {
                        None
                    };
                    let (key, marked) = match fold {
                        Some(Row::Group { domain, hosts, .. }) => (
                            group::tracker_key(domain),
                            hosts.iter().all(|m| self.marked_hosts.contains(m)),
                        ),
                        _ => (h.name.clone(), self.marked_hosts.contains(&h.name)),
                    };
                    let tracker = &self.live_hosts;
                    let live = RowLive {
                        rate: tracker.rate(&key),
                        trend: tracker.trend(&key),
                        day: match fold {
                            Some(Row::Group { hosts, .. }) => self.hosts_day(hosts, now_ms),
                            _ => self.hosts_day(std::slice::from_ref(&h.name), now_ms),
                        },
                        active: live::active(
                            tracker.rose(&key),
                            h.last_seen_ms,
                            now_ms,
                            self.settings.refresh_interval(),
                        ),
                        marked,
                    };
                    let mut row = view::host_row(
                        &self.model,
                        h,
                        index,
                        index == self.host_selected,
                        now_ms,
                        &live,
                    );
                    match fold {
                        Some(Row::Group { hosts, open, .. }) => {
                            row.group = Some(hosts.len() as u64);
                            row.open = *open;
                            if hosts.iter().any(|m| self.model.alerted(m)) && !row.alerted {
                                row.alerted = true;
                                row.flags.push("alert".into());
                            }
                        }
                        Some(Row::Member { .. }) => row.depth = 1,
                        _ => {}
                    }
                    if set != ColumnSet::Traffic {
                        let members = match fold {
                            Some(Row::Group { hosts, .. }) => hosts.clone(),
                            _ => vec![h.name.clone()],
                        };
                        row.cells = view::host_cells(
                            &columns,
                            &self.model,
                            h,
                            &row,
                            &members,
                            self.settings.per_second(),
                        );
                    }
                    row
                })
            })
            .collect();
        let total = self.model.hosts.total();
        let empty = match total {
            Some(0) if q.active => {
                Some("no host active since the last refresh (x to show all)".to_owned())
            }
            Some(0) if !q.conn_type.is_empty() => Some(format!(
                "no hosts with type \"{}\" match (t to change)",
                scribe_api::type_text(&q.conn_type, false)
            )),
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
        let mut footer = if self.marked_hosts.is_empty() {
            format!(
                "sorted by {} (s < > r) · filter {} (f) · Enter details · b baseline · / search",
                self.settings.sort, self.settings.filter
            )
        } else {
            format!(
                "{} marked: b add to the baseline · B remove · U unmark · sorted by {} · filter {}",
                self.marked_hosts.len(),
                self.settings.sort,
                self.settings.filter
            )
        };
        if !q.conn_type.is_empty() {
            footer = format!(
                "only {} (t) · {footer}",
                scribe_api::type_text(&q.conn_type, false)
            );
        }
        if q.active {
            footer = format!(
                "active since the last refresh{} (x) · {footer}",
                if self.active_cut {
                    format!(", the {ACTIVE_LIMIT} newest")
                } else {
                    String::new()
                }
            );
        }
        if q.domains {
            let groups = self
                .folded
                .rows
                .iter()
                .filter(|r| matches!(r, Row::Group { .. }))
                .count();
            footer = format!(
                "by domain (g: back to single hosts){} · {} · Enter or → open · ← close · {footer}",
                if self.domain_cut && !q.active {
                    format!(", the first {DOMAIN_LIMIT} hosts")
                } else {
                    String::new()
                },
                match groups {
                    1 => "1 domain with several hosts".to_owned(),
                    n => format!("{n} domains with several hosts"),
                }
            );
        }
        if let Some(name) = &self.follow_host {
            footer = format!("following {name} (F) · {footer}");
        }
        if let Some(note) = self.column_note(false) {
            footer = format!("{note} · {footer}");
        }
        let chart = self.list_chart(
            rows.iter()
                .flatten()
                .find(|r| r.selected)
                .map(|r| (r.name.as_str(), r.day_values.as_slice())),
            now_ms,
        );
        view::HostsPage {
            day,
            chart,
            filters: view::host_filters(q.active, &self.settings.filter),
            types: view::host_types(&self.settings.conn_type),
            columns,
            per_second: self.settings.per_second(),
            active_only: q.active,
            domains: q.domains,
            column_set: set,
            marked: self.marked_hosts.len() as u64,
            following: self.follow_host.clone(),
            rows,
            first: self.host_first,
            selected: self.host_selected,
            total,
            sort: self.settings.sort.clone(),
            filter: self.settings.filter.clone(),
            process: (!q.process.is_empty()).then(|| q.process.clone()),
            back: self.back_to_alerts() || self.can_go_back(),
            back_to: if self.back_to_alerts() {
                "Alerts"
            } else {
                "Programs"
            }
            .into(),
            search: (!q.name_contains.is_empty()).then(|| q.name_contains.clone()),
            editing: self.editing.clone(),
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
            can_keep: self.model.storage.is_some(),
            kept: view::kept(&self.model, &view::host_filter(name)),
            name: name.to_owned(),
            found: host.is_some(),
            conns: host.map_or_else(dash, |h| crate::format::number(h.conn_count)),
            requests: host.map_or_else(dash, |h| crate::format::number(h.req_count)),
            sent: host.map_or_else(dash, |h| crate::format::bytes(h.bytes_out)),
            types: host.map_or_else(Vec::new, |h| {
                h.types
                    .iter()
                    .map(|t| {
                        format!(
                            "{} {}",
                            scribe_api::type_text(&t.conn_type, t.sure_count == 0),
                            crate::format::number(t.conn_count)
                        )
                    })
                    .collect()
            }),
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

fn hosts_word(n: usize) -> String {
    if n == 1 {
        "1 host".into()
    } else {
        format!("{n} hosts")
    }
}

fn alerts_word(n: usize) -> String {
    if n == 1 {
        "1 alert".into()
    } else {
        format!("{n} alerts")
    }
}

/// The key a program's tree host's readings are kept under.
/// Whether pressing `switch` on `page` changes something there. The kperf switches say more
/// themselves.
fn works_on(switch: SwitchKey, page: &Page) -> bool {
    match switch {
        SwitchKey::Sort | SwitchKey::Rates | SwitchKey::Active | SwitchKey::Columns => {
            matches!(page, Page::Hosts | Page::Programs)
        }
        SwitchKey::Window | SwitchKey::Filter | SwitchKey::Type | SwitchKey::Group => {
            *page == Page::Hosts
        }
        _ => true,
    }
}

fn works_where(switch: SwitchKey) -> &'static str {
    match switch {
        SwitchKey::Window => "a host's details (Hosts, Enter)",
        SwitchKey::Filter => "Hosts and Alerts",
        SwitchKey::Type | SwitchKey::Group => "Hosts",
        _ => "Hosts and Programs",
    }
}

fn tree_key(path: &str, host: &str) -> String {
    format!("{path}\u{0}{host}")
}
