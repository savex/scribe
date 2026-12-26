//! What the interfaces know about scribed (ui-spec 2.3 *Data*): the latest status, the alerts
//! (listed, then followed), the window of hosts on screen, programs, a host's hourly counters and
//! the config. [`Model::apply`] takes the driver's [`Event`]s; [`RedrawGate`] coalesces redraws
//! to the refresh interval, so an alert burst costs one redraw per interval.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, SystemTime};

use scribe_api::pb;
use serde::Serialize;

use crate::action::Outcome;
use crate::conn::ConnState;
use crate::Message;

/// Hosts asked for per `ListHosts` call.
pub const PAGE_SIZE: u64 = 200;
/// Alerts kept (the newest); older ones are on the daemon.
pub const ALERTS_KEPT: usize = 1000;
/// How often the host counts of the summary (total, new, plaintext, unresolved) are read: each is
/// a `ListHosts` call.
pub const HOST_COUNTS_EVERY: Duration = Duration::from_secs(10);
/// Hosts read for the active-only list (ui-spec 2.6 item 2): the most recently seen first, so
/// the active ones lead; more active hosts than this in one refresh are cut (the footer says so).
pub const ACTIVE_LIMIT: u64 = 500;
/// Hosts read for the list folded by domain (2.6 item 9), in the sort switch's order: more than
/// this are cut (the footer says so).
pub const DOMAIN_LIMIT: u64 = 2_000;

/// Which hosts the host list shows (the `ListHosts` arguments but the page).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct HostQuery {
    /// `ListHostsRequest.sort` name (`last_seen`, …).
    pub sort: String,
    /// `ListHostsRequest.filter` name (`all`, `new`, …).
    pub filter: String,
    /// `ListHostsRequest.conn_type`; empty for all.
    pub conn_type: String,
    /// Only hosts of this program (Programs page, Enter).
    pub process: String,
    /// The search (`/`).
    pub name_contains: String,
    /// The other way round (`r`): scribed sorts one way only, so the window reads its pages from
    /// the end of the list.
    pub reverse: bool,
    /// Only hosts active since the last refresh (`x`): one read of the [`ACTIVE_LIMIT`] most
    /// recently seen hosts, filtered and sorted here.
    pub active: bool,
    /// Folded by domain (`g`): one read of the [`DOMAIN_LIMIT`] first hosts (with `x`, the
    /// active-only read), folded and sorted here.
    pub domains: bool,
}

impl HostQuery {
    /// The request for the page at `offset` (of scribed's order).
    pub fn request(&self, offset: u64) -> pb::ListHostsRequest {
        if self.domains && !self.active {
            return pb::ListHostsRequest {
                name_contains: self.name_contains.clone(),
                offset: 0,
                limit: DOMAIN_LIMIT,
                sort: self.sort.clone(),
                filter: self.filter.clone(),
                process: self.process.clone(),
                conn_type: self.conn_type.clone(),
            };
        }
        if self.active {
            return pb::ListHostsRequest {
                name_contains: self.name_contains.clone(),
                offset: 0,
                limit: ACTIVE_LIMIT,
                sort: "last_seen".into(),
                filter: self.filter.clone(),
                process: self.process.clone(),
                conn_type: self.conn_type.clone(),
            };
        }
        pb::ListHostsRequest {
            name_contains: self.name_contains.clone(),
            offset,
            limit: PAGE_SIZE,
            sort: self.sort.clone(),
            filter: self.filter.clone(),
            process: self.process.clone(),
            conn_type: self.conn_type.clone(),
        }
    }

    /// Whether rows map to scribed's order from its end.
    fn reads_backwards(&self) -> bool {
        self.reverse && !self.one_read()
    }

    /// The whole list is one read, filtered, folded and sorted here (active only, domains).
    pub fn one_read(&self) -> bool {
        self.active || self.domains
    }
}

/// The pages of the host list that are loaded: only those on screen and one more, so 10,000 hosts
/// never come over at once.
#[derive(Debug, Clone, Default)]
pub struct HostWindow {
    query: HostQuery,
    total: Option<u64>,
    pages: BTreeMap<u64, Vec<pb::Host>>,
}

impl HostWindow {
    pub fn query(&self) -> &HostQuery {
        &self.query
    }

    /// Shows other hosts: what was loaded is dropped. Returns whether it changed.
    pub fn set_query(&mut self, query: HostQuery) -> bool {
        if query == self.query {
            return false;
        }
        self.query = query;
        self.total = None;
        self.pages.clear();
        true
    }

    /// Hosts matching the query, once a page told.
    pub fn total(&self) -> Option<u64> {
        self.total
    }

    /// Offsets (in scribed's order) of the pages rows `first .. first + rows` need, plus the
    /// page after them once the total is known (before that, only the first page is asked for).
    /// Reversed, row `i` is scribed's row `total - 1 - i`, so the pages come from the end once
    /// the first one told the total. The active list is one read.
    pub fn wanted(&self, first: u64, rows: u64) -> Vec<u64> {
        if self.query.one_read() {
            return vec![0];
        }
        let ahead = if self.total.is_some() { PAGE_SIZE } else { 0 };
        let end = first + rows.max(1) + ahead;
        if self.query.reads_backwards() {
            let Some(total) = self.total.filter(|t| *t > 0) else {
                return vec![0];
            };
            // Rows first .. end are scribed's rows total - end .. total - first.
            let (lo, hi) = (
                total.saturating_sub(end.min(total)),
                total - first.min(total),
            );
            let start = lo / PAGE_SIZE * PAGE_SIZE;
            return (start..hi.max(start + 1))
                .step_by(PAGE_SIZE as usize)
                .collect();
        }
        let start = first / PAGE_SIZE * PAGE_SIZE;
        let end = self.total.map_or(end, |t| end.min(t.max(1)));
        (start..end).step_by(PAGE_SIZE as usize).collect()
    }

    /// Requests for the pages rows `first .. first + rows` need that aren't loaded.
    pub fn missing(&self, first: u64, rows: u64) -> Vec<pb::ListHostsRequest> {
        self.wanted(first, rows)
            .into_iter()
            .filter(|o| !self.pages.contains_key(o))
            .map(|o| self.query.request(o))
            .collect()
    }

    /// Requests to read every wanted page again (the refresh).
    pub fn refresh(&self, first: u64, rows: u64) -> Vec<pb::ListHostsRequest> {
        self.wanted(first, rows)
            .into_iter()
            .map(|o| self.query.request(o))
            .collect()
    }

    /// Keeps a page that answered `request`; one for another query (the user moved on) is
    /// dropped. Pages no longer wanted around `first` are let go.
    pub fn store(&mut self, request: &pb::ListHostsRequest, page: pb::HostPage) -> bool {
        if self.query.request(request.offset) != *request {
            return false;
        }
        self.total = Some(page.total.unwrap_or(page.items.len() as u64));
        self.pages.insert(request.offset, page.items);
        true
    }

    /// Lets go of pages outside what rows `first .. first + rows` need.
    pub fn keep_only(&mut self, first: u64, rows: u64) {
        let wanted: BTreeSet<u64> = self.wanted(first, rows).into_iter().collect();
        self.pages.retain(|o, _| wanted.contains(o));
    }

    /// The host at row `index`, if its page is loaded.
    pub fn get(&self, index: u64) -> Option<&pb::Host> {
        let at = if self.query.reads_backwards() {
            self.total?.checked_sub(index + 1)?
        } else {
            index
        };
        let offset = at / PAGE_SIZE * PAGE_SIZE;
        self.pages
            .get(&offset)
            .and_then(|p| p.get((at - offset) as usize))
    }

    /// The row of the loaded host named `name`.
    pub fn position(&self, name: &str) -> Option<u64> {
        let at = self.pages.iter().find_map(|(offset, page)| {
            page.iter()
                .position(|h| h.name == name)
                .map(|i| offset + i as u64)
        })?;
        if self.query.reads_backwards() {
            self.total?.checked_sub(at + 1)
        } else {
            Some(at)
        }
    }

    /// Every loaded host, in no particular order.
    pub fn loaded(&self) -> impl Iterator<Item = &pb::Host> {
        self.pages.values().flatten()
    }

    /// Rows `first .. first + rows` that exist (`None` while their page loads).
    pub fn rows(&self, first: u64, rows: u64) -> Vec<Option<&pb::Host>> {
        let end = self.total.map_or(first + rows, |t| (first + rows).min(t));
        (first..end.max(first)).map(|i| self.get(i)).collect()
    }

    /// How many pages are held (for tests of the paging).
    pub fn pages_loaded(&self) -> usize {
        self.pages.len()
    }

    /// Updates a host in the loaded pages (after a baseline edit), so the list shows it at once.
    pub fn set_listed(&mut self, name: &str, on_list: bool) {
        for h in self.pages.values_mut().flatten() {
            if h.name == name {
                h.on_list = on_list;
            }
        }
    }
}

/// Host counts of the summary's hosts line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct HostCounts {
    pub total: u64,
    pub new: u64,
    pub plaintext: u64,
    pub unresolved: u64,
}

/// What the driver reports.
#[derive(Debug, Clone)]
pub enum Event {
    Conn(ConnState),
    /// A `GetStatus` answer, read at `at`.
    Status(Box<pb::Status>, SystemTime),
    /// The newest alerts, listed after (re)connecting.
    Alerts(pb::AlertPage),
    /// A new alert from `WatchAlerts`.
    Alert(Box<pb::Alert>),
    /// A page of hosts for `request`.
    Hosts(pb::ListHostsRequest, pb::HostPage),
    HostCounts(HostCounts),
    Processes(pb::ProcessPage),
    /// A host's hourly counters; an empty host is every host added up (the Overview chart).
    HostHours(pb::HostHours),
    /// Hourly counters of the rows a list shows; `None`: this scribed can't (older).
    RowHours(pb::ListRowHoursRequest, Option<pb::RowHours>),
    /// The busiest hosts (most connections first), for the Overview.
    Busiest(pb::HostPage),
    Config(pb::ConfigReply),
    /// scribe.toml as text (`GetConfigFile`, Settings' editor).
    ConfigFile(pb::ConfigFile),
    /// scribed's check of an edited text (`CheckConfig`): the text checked and the answer.
    ConfigCheck(String, pb::ConfigCheck),
    /// The capture adapters (`ListInterfaces`).
    Interfaces(pb::InterfaceList),
    /// `GetStorage`.
    Storage(Box<pb::StorageInfo>),
    Modules(pb::ModuleList),
    /// A frame of the module live view being followed (`WatchModule`, the kperf page).
    Frame(Box<pb::LiveFrame>),
    /// That live view ended: why, when it failed or couldn't open; `None` when scribed ended it.
    WatchEnded(Option<String>),
    /// A module's captures (`ListCaptures`), the running one first.
    Captures(pb::CaptureList),
    /// kperf's per-host connection times of the last hour (the quality columns, ui-spec 2.6
    /// item 10).
    Quality(Box<crate::kperf::Quality>),
    /// An action's outcome: its message for the status bar, and what it changed.
    Done(Box<Outcome>),
}

/// Hourly counters of the hosts and programs listed, by name (the 24-hour strips and the chart
/// above the lists). A name asked for that had no traffic holds an empty entry.
#[derive(Debug, Clone, Default)]
pub struct RowHours {
    hosts: HashMap<String, pb::HostHours>,
    programs: HashMap<String, pb::HostHours>,
    /// This scribed has no `ListRowHours`.
    pub unsupported: bool,
}

impl RowHours {
    fn store(&mut self, request: &pb::ListRowHoursRequest, answer: Option<pb::RowHours>) {
        let Some(answer) = answer else {
            self.unsupported = true;
            return;
        };
        let map = if request.kind == PROGRAMS {
            &mut self.programs
        } else {
            &mut self.hosts
        };
        for name in &request.names {
            map.insert(name.clone(), pb::HostHours::default());
        }
        for h in answer.items {
            map.insert(h.host.clone(), h);
        }
    }

    /// Forgets the names that aren't in `wanted` (kind, name): the rows no longer listed.
    pub fn keep(&mut self, wanted: &BTreeSet<(&'static str, String)>) {
        self.hosts
            .retain(|n, _| wanted.contains(&(HOSTS, n.clone())));
        self.programs
            .retain(|n, _| wanted.contains(&(PROGRAMS, n.clone())));
    }

    /// `name`'s hours, once read.
    pub fn host(&self, name: &str) -> Option<&pb::HostHours> {
        self.hosts.get(name)
    }

    pub fn program(&self, path: &str) -> Option<&pb::HostHours> {
        self.programs.get(path)
    }
}

/// `ListRowHoursRequest.kind` for hosts and for programs.
pub const HOSTS: &str = "hosts";
pub const PROGRAMS: &str = "programs";

/// A status and when it was read, to work out rates the status doesn't carry.
#[derive(Debug, Clone)]
struct Reading {
    status: pb::Status,
    at: SystemTime,
}

/// Rates worked out from two statuses in a row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Rates {
    pub payloads_per_s: f64,
    pub dns_per_s: f64,
}

/// Everything known about scribed.
#[derive(Debug, Clone)]
pub struct Model {
    pub conn: ConnState,
    latest: Option<Reading>,
    previous: Option<Reading>,
    /// Newest first.
    pub alerts: Vec<pb::Alert>,
    /// Alerts on the daemon when they were listed, plus those followed since.
    pub alerts_total: u64,
    pub hosts: HostWindow,
    pub host_counts: Option<HostCounts>,
    pub processes: Option<pb::ProcessPage>,
    /// The detail page's host and its hourly counters.
    pub host_hours: Option<pb::HostHours>,
    /// Every host's hourly counters added up (the desktop's Overview chart, the lists' chart).
    pub overview_hours: Option<pb::HostHours>,
    /// Hourly counters of the rows listed.
    pub row_hours: RowHours,
    /// The hosts with the most connections (the desktop's Overview).
    pub busiest: Option<Vec<pb::Host>>,
    pub config: Option<pb::ConfigReply>,
    /// scribe.toml as text; `None` until read (or an older scribed).
    pub config_file: Option<pb::ConfigFile>,
    /// The last check of an edited text: the text and scribed's answer.
    pub config_check: Option<(String, pb::ConfigCheck)>,
    /// The capture adapters and the choice; `None` until read (or an older scribed).
    pub interfaces: Option<pb::InterfaceList>,
    /// The history's size, periods and keep rules; `None` until read (or an older scribed).
    pub storage: Option<pb::StorageInfo>,
    /// The cleanup being prepared: what was asked, and what it would delete once counted.
    pub cleanup: Option<(pb::PruneHistoryRequest, Option<pb::PruneHistoryReply>)>,
    pub modules: Vec<pb::Module>,
    /// kperf's captures, the running one first (the kperf page).
    pub captures: Option<pb::CaptureList>,
    /// kperf's connection times by host and program (the quality columns).
    pub quality: Option<crate::kperf::Quality>,
    /// New flows per second of the last [`crate::live::TREND_POLLS`] statuses, in tenths,
    /// oldest first (the summary's trend line, ui-spec 2.6 item 6).
    new_per_s: std::collections::VecDeque<u64>,
    /// Messages from the driver, waiting for the status bar.
    pub messages: Vec<Message>,
    dirty: bool,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            conn: ConnState::Connecting {
                socket: String::new(),
            },
            latest: None,
            previous: None,
            alerts: Vec::new(),
            alerts_total: 0,
            hosts: HostWindow::default(),
            host_counts: None,
            processes: None,
            host_hours: None,
            overview_hours: None,
            row_hours: RowHours::default(),
            busiest: None,
            config: None,
            config_file: None,
            config_check: None,
            interfaces: None,
            storage: None,
            cleanup: None,
            modules: Vec::new(),
            captures: None,
            quality: None,
            new_per_s: Default::default(),
            messages: Vec::new(),
            dirty: true,
        }
    }
}

impl Model {
    pub fn status(&self) -> Option<&pb::Status> {
        self.latest.as_ref().map(|r| &r.status)
    }

    /// The status read before the latest (for items that turn warning when they rise).
    pub fn previous_status(&self) -> Option<&pb::Status> {
        self.previous.as_ref().map(|r| &r.status)
    }

    /// New flows per second of the last statuses, in tenths, oldest first.
    pub fn new_per_s_trend(&self) -> Vec<u64> {
        self.new_per_s.iter().copied().collect()
    }

    /// When the latest status was read.
    pub fn status_at(&self) -> Option<SystemTime> {
        self.latest.as_ref().map(|r| r.at)
    }

    /// Payloads and DNS answers per second between the last two statuses.
    pub fn rates(&self) -> Rates {
        let (Some(new), Some(old)) = (&self.latest, &self.previous) else {
            return Rates::default();
        };
        let secs = new
            .at
            .duration_since(old.at)
            .map_or(0.0, |d| d.as_secs_f64());
        let (Some(a), Some(b)) = (&new.status.counters, &old.status.counters) else {
            return Rates::default();
        };
        if secs <= 0.0 || new.status.counters_since_ms != old.status.counters_since_ms {
            return Rates::default();
        }
        let per_s = |now: u64, before: u64| now.saturating_sub(before) as f64 / secs;
        Rates {
            payloads_per_s: per_s(a.payloads, b.payloads),
            dns_per_s: per_s(a.dns_responses, b.dns_responses),
        }
    }

    /// A module as the status reports it.
    pub fn module(&self, id: &str) -> Option<&pb::Module> {
        self.modules.iter().find(|m| m.id == id)
    }

    /// Whether `id` is enabled and running (its calls answer).
    pub fn module_running(&self, id: &str) -> bool {
        self.module(id)
            .is_some_and(|m| m.enabled && m.state == "running")
    }

    /// Whether a host has an alert among those held.
    pub fn alerted(&self, host: &str) -> bool {
        self.alerts.iter().any(|a| alert_host(a) == host)
    }

    pub fn alert(&self, id: u64) -> Option<&pb::Alert> {
        self.alerts.iter().find(|a| a.id == id)
    }

    /// Takes in what the driver reports; returns whether the screen needs a redraw.
    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Conn(state) => {
                if !state.is_connected() {
                    self.previous = None;
                }
                self.conn = state;
            }
            Event::Status(status, at) => {
                self.end_mutes(epoch_ms(at));
                self.modules = status.modules.clone();
                let per_s = match (&status.counters, status.run_state.as_str()) {
                    (Some(c), "running") if c.flows_per_s.is_finite() => {
                        (c.flows_per_s.max(0.0) * 10.0).round() as u64
                    }
                    _ => 0,
                };
                self.new_per_s.push_back(per_s);
                while self.new_per_s.len() > crate::live::TREND_POLLS {
                    self.new_per_s.pop_front();
                }
                self.previous = self.latest.take();
                self.latest = Some(Reading {
                    status: *status,
                    at,
                });
            }
            Event::Alerts(page) => {
                let mut alerts = page.items;
                alerts.sort_by_key(|a| std::cmp::Reverse(a.id));
                alerts.truncate(ALERTS_KEPT);
                self.alerts_total = page.total.unwrap_or(alerts.len() as u64);
                self.alerts = alerts;
            }
            Event::Alert(alert) => {
                if let Some(old) = self.alerts.iter_mut().find(|a| a.id == alert.id) {
                    *old = *alert;
                } else {
                    self.alerts.insert(0, *alert);
                    self.alerts.truncate(ALERTS_KEPT);
                    self.alerts_total += 1;
                }
            }
            Event::Hosts(request, page) => {
                self.hosts.store(&request, page);
            }
            Event::HostCounts(counts) => self.host_counts = Some(counts),
            Event::Processes(page) => self.processes = Some(page),
            Event::HostHours(hours) if hours.host.is_empty() => self.overview_hours = Some(hours),
            Event::HostHours(hours) => self.host_hours = Some(hours),
            Event::RowHours(request, answer) => self.row_hours.store(&request, answer),
            Event::Busiest(page) => self.busiest = Some(page.items),
            Event::Config(config) => self.config = Some(config),
            Event::ConfigFile(file) => self.config_file = Some(file),
            Event::ConfigCheck(text, check) => self.config_check = Some((text, check)),
            Event::Interfaces(list) => self.interfaces = Some(list),
            Event::Storage(info) => self.storage = Some(*info),
            Event::Modules(list) => self.modules = list.items,
            Event::Captures(list) => self.captures = Some(list),
            Event::Quality(q) => self.quality = Some(*q),
            // The page's own state keeps frames ([`crate::ui::Ui`]).
            Event::Frame(_) | Event::WatchEnded(_) => {}
            Event::Done(outcome) => {
                let Outcome { message, effect } = *outcome;
                if let Some(id) = effect.acknowledged {
                    self.silenced(id, true, None);
                }
                if let Some((id, for_s)) = effect.muted {
                    let now = self.status_at().unwrap_or(SystemTime::UNIX_EPOCH);
                    let until = epoch_ms(now) + for_s as i64 * 1_000;
                    self.silenced(id, true, Some(until));
                }
                if let Some(id) = effect.reopened {
                    self.silenced(id, false, None);
                }
                for (host, on_list) in &effect.listed {
                    self.hosts.set_listed(host, *on_list);
                }
                if let Some(list) = effect.interfaces {
                    self.interfaces = Some(list);
                }
                if let Some((request, reply)) = effect.preview {
                    // Only the one still shown: another choice may have been made since.
                    if let Some((asked, answer)) = &mut self.cleanup {
                        if *asked == request {
                            *answer = Some(reply);
                        }
                    }
                }
                if let Some(status) = effect.status {
                    let at = self.status_at().unwrap_or(SystemTime::UNIX_EPOCH);
                    self.modules = status.modules.clone();
                    // Counters may have been reset: no rate from the reading before.
                    self.previous = None;
                    self.latest = Some(Reading { status, at });
                }
                self.messages.push(message);
            }
        }
        self.dirty = true;
    }

    /// Alert `id` was acknowledged, muted or opened again: so is every alert for its host and
    /// program, as scribed keeps it.
    fn silenced(&mut self, id: u64, acknowledged: bool, muted_until_ms: Option<i64>) {
        let Some(of) = self.alert(id).cloned() else {
            return;
        };
        for a in &mut self.alerts {
            if alert_host(a) == alert_host(&of) && a.process_path == of.process_path {
                a.acknowledged = acknowledged;
                a.muted_until_ms = muted_until_ms;
            }
        }
        self.dirty = true;
    }

    /// Mutes that are over by `now_ms`: those alerts are open again.
    fn end_mutes(&mut self, now_ms: i64) {
        for a in &mut self.alerts {
            if a.muted_until_ms.is_some_and(|until| until <= now_ms) {
                a.acknowledged = false;
                a.muted_until_ms = None;
            }
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Clears the flag after a redraw.
    pub fn drawn(&mut self) {
        self.dirty = false;
    }
}

/// The host an alert is about: its name, or the address of `dst` when it has none.
pub fn alert_host(a: &pb::Alert) -> &str {
    match &a.host {
        Some(h) => h,
        None => a.dst.rsplit_once(':').map_or(a.dst.as_str(), |(ip, _)| {
            ip.trim_start_matches('[').trim_end_matches(']')
        }),
    }
}

fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Redraws at most once per refresh interval for data, at once for the user's own input.
#[derive(Debug, Clone, Default)]
pub struct RedrawGate {
    last: Option<SystemTime>,
}

impl RedrawGate {
    /// Whether to redraw at `now`: something changed and the interval since the last redraw has
    /// passed (never while frozen). Records the redraw when it says yes.
    pub fn due(&mut self, dirty: bool, interval: Duration, frozen: bool, now: SystemTime) -> bool {
        if !dirty || frozen {
            return false;
        }
        let ready = self
            .last
            .is_none_or(|last| now.duration_since(last).is_ok_and(|d| d >= interval));
        if ready {
            self.last = Some(now);
        }
        ready
    }

    /// A redraw outside the gate (a key press): the interval counts from it.
    pub fn drawn(&mut self, now: SystemTime) {
        self.last = Some(now);
    }
}
