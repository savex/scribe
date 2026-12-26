//! Deleting history: which records go (by age, or picked by a filter) and which stay although
//! their time is over (keep rules). [`RecordFilter::matches`] says what a filter means; the SQL
//! backends must agree with it (conformance suite).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use scribe_core::ConnType;
use serde_json::{json, Value};

use crate::codec::{encode, to_millis};
use crate::{EventKind, StoredEvent};

/// An address or a range of them (`192.0.2.7`, `192.0.2.0/24`, `2001:db8::/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpRange {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let same = |a: u128, b: u128, width: u32| {
            let shift = width - u32::from(self.prefix);
            shift >= 128 || a >> shift == b >> shift
        };
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => same(a.to_bits().into(), b.to_bits().into(), 32),
            (IpAddr::V6(a), IpAddr::V6(b)) => same(a.to_bits(), b.to_bits(), 128),
            _ => false,
        }
    }
}

impl FromStr for IpRange {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("\"{s}\" is not an address or a range such as 192.0.2.0/24");
        let (addr, prefix) = match s.trim().split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p.parse().ok().filter(|p| *p <= max).ok_or_else(bad)?,
        };
        Ok(Self { addr, prefix })
    }
}

impl std::fmt::Display for IpRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// Which records: every part that is set must match. Audit records and metric samples have none
/// of these and never match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordFilter {
    /// The program's whole path, or only its file name (any case).
    pub program: Option<String>,
    /// The host and everything below it (`example.com` also means `api.example.com`).
    pub host: Option<String>,
    pub port: Option<u16>,
    pub address: Option<IpRange>,
    /// Connections labelled with this type, guesses included.
    pub conn_type: Option<ConnType>,
    /// Hosts an alert was raised for.
    pub alerted: bool,
    /// Hosts not on the active profile's baseline.
    pub new_host: bool,
}

/// The hosts behind `alerted` and `new_host`, looked up when history is deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownHosts {
    pub alerted: Vec<String>,
    pub baseline: Vec<String>,
}

impl RecordFilter {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Checks and tidies what someone typed: trimmed, host in lower case without a last dot.
    pub fn checked(mut self) -> Result<Self, String> {
        let text = |s: Option<String>| s.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        self.program = text(self.program);
        self.host = text(self.host).map(|h| {
            h.trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase()
        });
        for part in [&self.program, &self.host].into_iter().flatten() {
            if part.len() > 1024 || part.chars().any(char::is_control) || part.is_empty() {
                return Err(format!("\"{part}\" can't be a program or a host"));
            }
        }
        if self.port == Some(0) {
            return Err("port must be between 1 and 65535".into());
        }
        if self.is_empty() {
            return Err(
                "name at least one of program, host, port, address, type, alerted or new".into(),
            );
        }
        Ok(self)
    }

    /// What it picks, in words: `ssh connections of curl to example.com, port 22`.
    pub fn describe(&self) -> String {
        let mut out = match self.conn_type {
            Some(t) => format!("{} connections", t.label()),
            None => "connections".to_owned(),
        };
        if let Some(p) = &self.program {
            out += &format!(" of {p}");
        }
        if let Some(h) = &self.host {
            out += &format!(" to {h}");
        }
        if let Some(a) = &self.address {
            out += &format!("{} {a}", if self.host.is_some() { " at" } else { " to" });
        }
        if let Some(p) = self.port {
            out += &format!(" on port {p}");
        }
        match (self.alerted, self.new_host) {
            (true, true) => out += " with new hosts that raised an alert",
            (true, false) => out += " with hosts that raised an alert",
            (false, true) => out += " with hosts not on the baseline",
            (false, false) => {}
        }
        out
    }

    /// The reference meaning; backends do the same in SQL.
    pub fn matches(&self, event: &StoredEvent, known: &KnownHosts) -> bool {
        if matches!(event, StoredEvent::Metric(_) | StoredEvent::Audit(_)) {
            return false;
        }
        let row = encode(event);
        let text = |key: &str| row.payload.get(key).and_then(Value::as_str);
        let host = row
            .host
            .as_deref()
            .or_else(|| text("dst_ip"))
            .map(str::to_ascii_lowercase);
        let program = self.program.as_ref().is_none_or(|want| {
            text("process_path").is_some_and(|path| {
                path == want || {
                    let (path, want) = (path.to_ascii_lowercase(), want.to_ascii_lowercase());
                    path.ends_with(&format!("/{want}")) || path.ends_with(&format!("\\{want}"))
                }
            })
        });
        let named = self.host.as_ref().is_none_or(|want| {
            host.as_ref()
                .is_some_and(|h| h == want || h.ends_with(&format!(".{want}")))
        });
        let port = self.port.is_none_or(|p| {
            row.payload.get("dst_port").and_then(Value::as_u64) == Some(u64::from(p))
        });
        let has_address = matches!(event, StoredEvent::Flow(_) | StoredEvent::Alert(_));
        let address = self.address.is_none_or(|range| {
            text("dst_ip")
                .filter(|_| has_address)
                .and_then(|ip| ip.parse().ok())
                .is_some_and(|ip| range.contains(ip))
        });
        let typed = self
            .conn_type
            .is_none_or(|t| text("conn_type") == Some(t.id()));
        let alerted = !self.alerted || host.as_ref().is_some_and(|h| known.alerted.contains(h));
        let new = !self.new_host || host.as_ref().is_some_and(|h| !known.baseline.contains(h));
        program && named && port && address && typed && alerted && new
    }
}

/// Records that match stay `keep` long, or for good. A rule only ever keeps longer: it never
/// deletes anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepRule {
    /// For rules added in the app or with `scribe storage keep`; 0 for those in scribe.toml.
    pub id: u64,
    pub filter: RecordFilter,
    /// `None`: forever.
    pub keep: Option<Duration>,
}

impl KeepRule {
    /// As the state store keeps it.
    pub fn to_json(&self) -> Value {
        let f = &self.filter;
        let mut v = json!({"id": self.id});
        let map = v.as_object_mut().expect("an object");
        let mut put = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                map.insert(key.into(), value);
            }
        };
        put("program", f.program.as_ref().map(|s| json!(s)));
        put("host", f.host.as_ref().map(|s| json!(s)));
        put("port", f.port.map(|p| json!(p)));
        put("address", f.address.map(|a| json!(a.to_string())));
        put("conn_type", f.conn_type.map(|t| json!(t.id())));
        put("alerted", f.alerted.then_some(json!(true)));
        put("new_host", f.new_host.then_some(json!(true)));
        put("for_s", self.keep.map(|d| json!(d.as_secs())));
        v
    }

    /// `None` when a part can't be read: the caller must not delete by a rule it half knows.
    pub fn from_json(v: &Value) -> Option<Self> {
        let map = v.as_object()?;
        let mut rule = Self {
            id: 0,
            filter: RecordFilter::default(),
            keep: None,
        };
        for (key, value) in map {
            let text = || value.as_str().map(str::to_owned);
            match key.as_str() {
                "id" => rule.id = value.as_u64()?,
                "program" => rule.filter.program = Some(text()?),
                "host" => rule.filter.host = Some(text()?),
                "port" => rule.filter.port = Some(value.as_u64()?.try_into().ok()?),
                "address" => rule.filter.address = Some(text()?.parse().ok()?),
                "conn_type" => rule.filter.conn_type = Some(ConnType::from_id(&text()?)?),
                "alerted" => rule.filter.alerted = value.as_bool()?,
                "new_host" => rule.filter.new_host = value.as_bool()?,
                "for_s" => rule.keep = Some(Duration::from_secs(value.as_u64()?)),
                _ => return None,
            }
        }
        Some(rule)
    }
}

/// One deletion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prune {
    /// Connections, module records and metric samples older than this go; `None` leaves them.
    pub history: Option<SystemTime>,
    pub alerts: Option<SystemTime>,
    pub audit: Option<SystemTime>,
    /// Only what this picks.
    pub only: Option<RecordFilter>,
    /// What these pick stays when it is from this time on (`None`: always).
    pub keep: Vec<(RecordFilter, Option<SystemTime>)>,
    pub known: KnownHosts,
    /// Count only.
    pub dry_run: bool,
}

impl Prune {
    /// The time limit for a kind of record.
    pub fn cutoff(&self, kind: &EventKind) -> Option<SystemTime> {
        match kind {
            EventKind::Alert => self.alerts,
            EventKind::Audit => self.audit,
            _ => self.history,
        }
    }

    /// Nothing older than this is touched by any part.
    pub fn latest(&self) -> Option<SystemTime> {
        self.history.max(self.alerts).max(self.audit)
    }

    /// Whether `event` is past its time and picked, before the keep rules.
    pub fn picks(&self, event: &StoredEvent) -> bool {
        self.cutoff(&event.kind()).is_some_and(|t| event.ts() < t)
            && self
                .only
                .as_ref()
                .is_none_or(|f| f.matches(event, &self.known))
    }

    pub fn keeps(&self, event: &StoredEvent) -> bool {
        self.keep.iter().any(|(f, since)| {
            since.is_none_or(|t| to_millis(event.ts()) >= to_millis(t))
                && f.matches(event, &self.known)
        })
    }
}

/// What a deletion removed, or would remove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Records by kind (`flow`, `alert`, `metric`, …).
    pub removed: BTreeMap<String, u64>,
    /// Records past their time that a keep rule holds.
    pub kept: u64,
    /// Sequence numbers of the removed alert and audit records, for the audit chain.
    pub chained: Vec<u64>,
}

impl Pruned {
    pub fn total(&self) -> u64 {
        self.removed.values().sum()
    }
}

/// What a sink holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SinkUsage {
    /// Bytes the data takes.
    pub bytes: u64,
    /// Bytes the database takes on disk, freed space included.
    pub file_bytes: u64,
    pub records: BTreeMap<String, u64>,
    pub oldest: Option<SystemTime>,
}

impl SinkUsage {
    pub fn total(&self) -> u64 {
        self.records.values().sum()
    }
}
