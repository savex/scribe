use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use scribe_core::{ConnType, FlowEvent, MetricSample, ModuleRecord, Security, TypeLabel};

/// Version of the stored record layout. Bump on incompatible changes.
/// 2: module records, metric samples and module state (specs 10.3).
/// 5: the recording computer in `machine` (backend option `machine`; specs 10.3.3).
/// 9: connections by type per host (`host_types`), the type in flow and alert records.
/// 6: the Postgres state store keeps each computer's state apart (`machine` in every state table).
pub const SCHEMA_VERSION: u32 = 9;

pub type HostId = i64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub id: HostId,
    pub name: String,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub conn_count: u64,
    pub req_count: u64,
    pub bytes_out: u64,
    pub tls_seen: bool,
    pub plaintext_seen: bool,
    /// The real name is unknown: the host is an IP, or only an ECH outer name was seen (FR-7).
    /// Only ever turns on.
    pub unresolved: bool,
    /// Its connections by type, most first (schema v9).
    pub types: Vec<TypeCount>,
}

/// How many connections were of one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeCount {
    pub conn_type: ConnType,
    pub conns: u64,
    /// Of these, the ones whose content showed the type; the others are guesses (port, program).
    pub sure: u64,
}

impl TypeCount {
    /// One connection of this type.
    pub fn one(label: TypeLabel) -> Self {
        Self {
            conn_type: label.conn_type,
            conns: 1,
            sure: u64::from(!label.guessed),
        }
    }

    /// The type, a guess while no connection's content showed it.
    pub fn label(&self) -> TypeLabel {
        TypeLabel {
            conn_type: self.conn_type,
            guessed: self.sure == 0,
        }
    }
}

/// Adds `more` to `counts`, most connections first, ties in [`ConnType`] order.
pub fn add_types(counts: &mut Vec<TypeCount>, more: &[TypeCount]) {
    for t in more {
        match counts.iter_mut().find(|c| c.conn_type == t.conn_type) {
            Some(c) => {
                c.conns += t.conns;
                c.sure += t.sure;
            }
            None => counts.push(*t),
        }
    }
    counts.sort_by_key(|c| (std::cmp::Reverse(c.conns), c.conn_type));
}

/// Counter increments for one host. Backends must apply these as deltas
/// (e.g. `ON CONFLICT ... DO UPDATE SET n = n + excluded.n`), never read-modify-write.
#[derive(Debug, Clone)]
pub struct HostDelta {
    pub name: String,
    pub seen_at: SystemTime,
    pub connections: u64,
    pub requests: u64,
    pub bytes_out: u64,
    pub security: Security,
    /// The flow had no real name (no host name, or only an ECH outer name).
    pub unresolved: bool,
    /// The process that made the flow: the same deltas also count per process + host (FR-9).
    pub process: Option<String>,
    /// Connections by type to add. Counted apart from `connections`, so labels can be added to
    /// connections counted before (schema v9).
    pub types: Vec<TypeCount>,
}

/// Counters for one process + host pair (FR-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessHost {
    pub process: String,
    pub host: String,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub conn_count: u64,
    pub req_count: u64,
    pub bytes_out: u64,
}

/// One host's counters for one hour (FR-9; schema v4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHour {
    pub host: String,
    /// Start of the hour.
    pub hour: SystemTime,
    pub conn_count: u64,
    pub req_count: u64,
    pub bytes_out: u64,
}

/// Whose hourly buckets [`crate::StateStore::rows_hours`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoursOf {
    /// Host names.
    Hosts,
    /// Programs, by path (schema v7).
    Processes,
}

/// The start of the hour `t` falls in.
pub fn hour_of(t: SystemTime) -> SystemTime {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs - secs % 3600)
}

/// Order of [`HostQuery`] results; ties are broken by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HostSort {
    /// A to Z (byte order).
    #[default]
    Name,
    /// Newest `last_seen` first.
    LastSeen,
    /// Most connections first.
    Connections,
    /// Most bytes sent first.
    BytesOut,
}

/// Which hosts a listing returns, in which order. Every condition that is set must hold.
#[derive(Debug, Clone, Default)]
pub struct HostQuery {
    pub name_contains: Option<String>,
    pub offset: usize,
    /// `None` returns all remaining rows.
    pub limit: Option<usize>,
    pub sort: HostSort,
    /// Only hosts with plaintext seen.
    pub plaintext: bool,
    /// Only unresolved hosts.
    pub unresolved: bool,
    /// Only hosts not in this profile's baseline.
    pub not_in_baseline: Option<String>,
    /// Only hosts this process path reached (its per-process counters).
    pub process: Option<String>,
    /// Only hosts with a connection of this type.
    pub conn_type: Option<ConnType>,
    /// Only hosts with one of these names.
    pub names: Option<Vec<String>>,
}

impl HostQuery {
    /// Whether `host` passes the filters that need nothing but the host itself (name, plaintext,
    /// unresolved, type, names); backends check the baseline and process conditions themselves.
    pub fn matches(&self, host: &Host) -> bool {
        self.name_contains
            .as_deref()
            .is_none_or(|s| host.name.contains(s))
            && (!self.plaintext || host.plaintext_seen)
            && (!self.unresolved || host.unresolved)
            && self
                .conn_type
                .is_none_or(|t| host.types.iter().any(|c| c.conn_type == t))
            && self
                .names
                .as_ref()
                .is_none_or(|names| names.contains(&host.name))
    }

    /// Sorts `hosts` in this query's order.
    pub fn sort_hosts(&self, hosts: &mut [Host]) {
        match self.sort {
            HostSort::Name => hosts.sort_by(|a, b| a.name.cmp(&b.name)),
            HostSort::LastSeen => {
                hosts.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.name.cmp(&b.name)))
            }
            HostSort::Connections => {
                hosts.sort_by(|a, b| b.conn_count.cmp(&a.conn_count).then(a.name.cmp(&b.name)))
            }
            HostSort::BytesOut => {
                hosts.sort_by(|a, b| b.bytes_out.cmp(&a.bytes_out).then(a.name.cmp(&b.name)))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Total matching rows, if the backend can count cheaply.
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySource {
    Learned,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineEntry {
    pub host: String,
    pub source: EntrySource,
    pub added_at: SystemTime,
}

/// The list of known hosts for one profile (e.g. "default", "work").
#[derive(Debug, Clone, Default)]
pub struct Baseline {
    pub profile: String,
    pub entries: Vec<BaselineEntry>,
}

impl Baseline {
    pub fn contains(&self, host: &str) -> bool {
        self.entries.iter().any(|e| e.host == host)
    }
}

/// Dedupe / acknowledgement state for alerts, keyed by host + process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertState {
    pub key: String,
    pub last_alerted: SystemTime,
    /// Silent for good.
    pub acknowledged: bool,
    /// Silent until then (`scribe alerts mute`, schema v8).
    pub muted_until: Option<SystemTime>,
}

impl AlertState {
    /// Whether alerts for this key are silent at `now`: acknowledged, or muted and not over yet.
    pub fn silent(&self, now: SystemTime) -> bool {
        self.acknowledged || self.muted_until.is_some_and(|until| until > now)
    }
}

#[derive(Debug, Clone)]
pub struct AlertRecord {
    pub ts: SystemTime,
    pub host: Option<String>,
    pub dst_ip: IpAddr,
    /// 0 in rows written before the port was stored.
    pub dst_port: u16,
    pub process_path: Option<String>,
    pub score: u32,
    pub reason: String,
    /// The flow's module notes (e.g. the URL); empty in older rows.
    pub notes: scribe_core::Notes,
    /// The connection's type; `None` in rows before schema v9.
    pub conn_type: Option<TypeLabel>,
    /// Place in the tamper-evident chain (NFR-18); `None` before the daemon sealed it.
    pub link: Option<ChainLink>,
}

/// One record's place in the audit / alert chain (NFR-18): a sequence number shared by audit and
/// alert records, and the HMAC of the record before it. Deleted or edited rows break the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    pub seq: u64,
    /// Lowercase hex HMAC-SHA256 of the previous record; empty for the first one.
    pub prev_hmac: String,
}

impl From<&scribe_core::Alert> for AlertRecord {
    fn from(a: &scribe_core::Alert) -> Self {
        Self {
            ts: a.ts,
            host: a.host.clone(),
            dst_ip: a.dst_ip,
            dst_port: a.dst_port,
            process_path: a.process_path.clone(),
            score: a.score,
            reason: a.reason.clone(),
            notes: a.notes.clone(),
            conn_type: a.conn_type,
            link: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub ts: SystemTime,
    pub message: String,
    /// Place in the tamper-evident chain (NFR-18); `None` before the daemon sealed it.
    pub link: Option<ChainLink>,
}

/// What a stored event is. Sinks subscribe by [`EventKind::name`]: `flow`, `alert`, `audit`,
/// `metric`, or a module record kind such as `url.request`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EventKind {
    Flow,
    Alert,
    Audit,
    /// Metric samples from any module.
    Metric,
    /// A module record kind, always `<module>.<name>`.
    Module(Cow<'static, str>),
}

impl EventKind {
    /// The core kinds, in the order the docs list them.
    pub const CORE: [EventKind; 4] = [
        EventKind::Flow,
        EventKind::Alert,
        EventKind::Audit,
        EventKind::Metric,
    ];

    pub fn name(&self) -> &str {
        match self {
            EventKind::Flow => "flow",
            EventKind::Alert => "alert",
            EventKind::Audit => "audit",
            EventKind::Metric => "metric",
            EventKind::Module(kind) => kind,
        }
    }

    /// The module that owns this kind, if any.
    pub fn module(&self) -> Option<&str> {
        match self {
            EventKind::Module(kind) => kind.split_once('.').map(|(m, _)| m),
            _ => None,
        }
    }

    /// Parse a name: a core kind, or `<module>.<name>` for a module record kind.
    pub fn parse(name: &str) -> Option<EventKind> {
        match name {
            "flow" => Some(EventKind::Flow),
            "alert" => Some(EventKind::Alert),
            "audit" => Some(EventKind::Audit),
            "metric" => Some(EventKind::Metric),
            _ => match name.split_once('.') {
                Some((module, rest)) if !module.is_empty() && !rest.is_empty() => {
                    Some(EventKind::Module(Cow::Owned(name.to_owned())))
                }
                _ => None,
            },
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone)]
pub enum StoredEvent {
    Flow(FlowEvent),
    Alert(AlertRecord),
    Audit(AuditRecord),
    Metric(MetricSample),
    Module(ModuleRecord),
}

impl StoredEvent {
    pub fn kind(&self) -> EventKind {
        match self {
            StoredEvent::Flow(_) => EventKind::Flow,
            StoredEvent::Alert(_) => EventKind::Alert,
            StoredEvent::Audit(_) => EventKind::Audit,
            StoredEvent::Metric(_) => EventKind::Metric,
            StoredEvent::Module(r) => EventKind::Module(r.kind.clone()),
        }
    }

    pub fn ts(&self) -> SystemTime {
        match self {
            StoredEvent::Flow(e) => e.ts,
            StoredEvent::Alert(e) => e.ts,
            StoredEvent::Audit(e) => e.ts,
            StoredEvent::Metric(e) => e.ts,
            StoredEvent::Module(e) => e.ts,
        }
    }

    /// The module that produced this event, if any.
    pub fn module(&self) -> Option<&str> {
        match self {
            StoredEvent::Metric(m) => Some(&m.module),
            StoredEvent::Module(r) => Some(&r.module),
            _ => None,
        }
    }
}

/// One module's stored state: key → JSON value.
pub type ModuleState = std::collections::BTreeMap<String, serde_json::Value>;

#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    pub since: Option<SystemTime>,
    pub until: Option<SystemTime>,
    pub kinds: Vec<EventKind>,
    pub offset: usize,
    pub limit: Option<usize>,
}

/// Samples of one metric (`scribe metrics show`, kperf spec 5.3).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricQuery {
    /// The metric's full name, e.g. `kperf.srtt_ms`.
    pub name: String,
    /// Only samples whose labels include each of these with the same value.
    pub labels: std::collections::BTreeMap<String, String>,
    pub since: Option<SystemTime>,
    pub until: Option<SystemTime>,
    /// The newest this many (all when `None`); returned oldest first either way.
    pub limit: Option<usize>,
}

/// One stored series: a metric name with one set of labels (`scribe metrics list`).
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSeries {
    pub name: String,
    pub labels: std::collections::BTreeMap<String, String>,
    /// Samples in the window asked for.
    pub samples: u64,
    pub first: SystemTime,
    pub last: SystemTime,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StoreCaps {
    pub transactions: bool,
    pub full_text_search: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SinkCaps {
    /// Supports [`crate::EventSink::query`].
    pub queryable: bool,
    /// Enforces retention itself; otherwise the manager does.
    pub native_retention: bool,
    pub max_batch: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Ok,
    Degraded(String),
    Down(String),
}
