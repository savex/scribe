//! What the interfaces know about scribed (ui-spec 2.3 *Data*): the latest status, the alerts
//! (listed, then followed), the window of hosts on screen, programs, a host's hourly counters and
//! the config. [`Model::apply`] takes the driver's [`Event`]s; [`RedrawGate`] coalesces redraws
//! to the refresh interval, so an alert burst costs one redraw per interval.

use std::collections::{BTreeMap, BTreeSet};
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

/// Which hosts the host list shows (the `ListHosts` arguments but the page).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct HostQuery {
    /// `ListHostsRequest.sort` name (`last_seen`, …).
    pub sort: String,
    /// `ListHostsRequest.filter` name (`all`, `new`, …).
    pub filter: String,
    /// Only hosts of this program (Programs page, Enter).
    pub process: String,
    /// The search (`/`).
    pub name_contains: String,
}

impl HostQuery {
    /// The request for the page at `offset`.
    pub fn request(&self, offset: u64) -> pb::ListHostsRequest {
        pb::ListHostsRequest {
            name_contains: self.name_contains.clone(),
            offset,
            limit: PAGE_SIZE,
            sort: self.sort.clone(),
            filter: self.filter.clone(),
            process: self.process.clone(),
        }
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

    /// Offsets of the pages rows `first .. first + rows` need, plus the page after them once the
    /// total is known (before that, only the first page is asked for).
    pub fn wanted(&self, first: u64, rows: u64) -> Vec<u64> {
        let start = first / PAGE_SIZE * PAGE_SIZE;
        let ahead = if self.total.is_some() { PAGE_SIZE } else { 0 };
        let end = first + rows.max(1) + ahead;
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
        let query = HostQuery {
            sort: request.sort.clone(),
            filter: request.filter.clone(),
            process: request.process.clone(),
            name_contains: request.name_contains.clone(),
        };
        if query != self.query {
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
        let offset = index / PAGE_SIZE * PAGE_SIZE;
        self.pages
            .get(&offset)
            .and_then(|p| p.get((index - offset) as usize))
    }

    /// The row of the loaded host named `name`.
    pub fn position(&self, name: &str) -> Option<u64> {
        self.pages.iter().find_map(|(offset, page)| {
            page.iter()
                .position(|h| h.name == name)
                .map(|i| offset + i as u64)
        })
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
    /// The busiest hosts (most connections first), for the Overview.
    Busiest(pb::HostPage),
    Config(pb::ConfigReply),
    Modules(pb::ModuleList),
    /// An action's outcome: its message for the status bar, and what it changed.
    Done(Box<Outcome>),
}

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
    /// Every host's hourly counters added up (the desktop's Overview chart).
    pub overview_hours: Option<pb::HostHours>,
    /// The hosts with the most connections (the desktop's Overview).
    pub busiest: Option<Vec<pb::Host>>,
    pub config: Option<pb::ConfigReply>,
    pub modules: Vec<pb::Module>,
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
            busiest: None,
            config: None,
            modules: Vec::new(),
            messages: Vec::new(),
            dirty: true,
        }
    }
}

impl Model {
    pub fn status(&self) -> Option<&pb::Status> {
        self.latest.as_ref().map(|r| &r.status)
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
                self.modules = status.modules.clone();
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
            Event::Busiest(page) => self.busiest = Some(page.items),
            Event::Config(config) => self.config = Some(config),
            Event::Modules(list) => self.modules = list.items,
            Event::Done(outcome) => {
                let Outcome { message, effect } = *outcome;
                if let Some(id) = effect.acknowledged {
                    self.acknowledged(id);
                }
                for (host, on_list) in &effect.listed {
                    self.hosts.set_listed(host, *on_list);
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

    /// Marks an alert acknowledged here (after `AckAlert` worked).
    pub fn acknowledged(&mut self, id: u64) {
        if let Some(a) = self.alerts.iter_mut().find(|a| a.id == id) {
            a.acknowledged = true;
            self.dirty = true;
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
