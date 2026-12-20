//! The live view of ui-spec 2.6 tier A, worked out from running totals: each list row (a host by
//! name, a program by path) keeps its last [`TREND_POLLS`] + 1 readings, which give its rate since
//! the last refresh (item 1), whether it is active (item 2) and its trend line (item 6). The
//! ordering helpers sort rows on the client the way scribed sorts them (item 4), for lists that
//! are held whole (programs, the active hosts).
//!
//! Readings are stamped by the caller's [`scribe_core::Clock`], so tests control time.

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime};

use scribe_api::pb;
use serde::Serialize;

/// Polls a trend line covers (ui-spec 2.6 item 6).
pub const TREND_POLLS: usize = 30;
/// Rows whose readings are kept at most; the least recently read go first. The host list holds
/// the rows on screen plus one page ([`crate::data::PAGE_SIZE`]), so this is several windows.
pub const TRACKED_ROWS: usize = 2000;
/// Two readings closer than this are one: the second replaces the first (a page read twice in a
/// row, e.g. after a key, would otherwise give a rate over a few milliseconds).
pub const MIN_GAP: Duration = Duration::from_millis(500);
/// A row not read for this long starts over: a rate over minutes says nothing about now.
pub const STALE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reading {
    at: SystemTime,
    conns: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct Ring {
    readings: VecDeque<Reading>,
    /// When it was last read, counted in [`Tracker`] reads (for evicting).
    touched: u64,
}

/// A row's rates between its last two readings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct RowRate {
    pub conns_per_s: f64,
    pub bytes_per_s: f64,
}

/// Readings of the rows of one list.
#[derive(Debug, Clone)]
pub struct Tracker {
    rows: HashMap<String, Ring>,
    reads: u64,
    cap: usize,
}

impl Default for Tracker {
    fn default() -> Self {
        Self::with_cap(TRACKED_ROWS)
    }
}

impl Tracker {
    /// A tracker keeping at most `cap` rows.
    pub fn with_cap(cap: usize) -> Self {
        Self {
            rows: HashMap::new(),
            reads: 0,
            cap: cap.max(1),
        }
    }

    /// Takes in row `id`'s totals read at `at`. Totals that went down (counters reset), a clock
    /// that went back or a reading older than [`STALE`] start the row over.
    pub fn record(&mut self, id: &str, at: SystemTime, conns: u64, bytes: u64) {
        self.reads += 1;
        let touched = self.reads;
        let ring = self.rows.entry(id.to_owned()).or_default();
        ring.touched = touched;
        let reading = Reading { at, conns, bytes };
        if let Some(last) = ring.readings.back().copied() {
            let gap = at.duration_since(last.at);
            let restart = match gap {
                Err(_) => true,
                Ok(gap) => gap > STALE || conns < last.conns || bytes < last.bytes,
            };
            if restart {
                ring.readings.clear();
            } else if gap.is_ok_and(|g| g < MIN_GAP) {
                ring.readings.pop_back();
            }
        }
        ring.readings.push_back(reading);
        while ring.readings.len() > TREND_POLLS + 1 {
            ring.readings.pop_front();
        }
        if self.rows.len() > self.cap {
            self.evict();
        }
    }

    /// Drops the least recently read rows, a tenth of the cap at a time.
    fn evict(&mut self) {
        let mut touched: Vec<u64> = self.rows.values().map(|r| r.touched).collect();
        touched.sort_unstable();
        let drop = (self.rows.len() - self.cap) + self.cap / 10;
        let Some(&limit) = touched.get(drop.min(touched.len()).saturating_sub(1)) else {
            return;
        };
        self.rows.retain(|_, r| r.touched > limit);
    }

    /// The last two readings of `id`.
    fn last_two(&self, id: &str) -> Option<(Reading, Reading)> {
        let r = &self.rows.get(id)?.readings;
        let n = r.len();
        (n >= 2).then(|| (r[n - 2], r[n - 1]))
    }

    /// `id`'s rates since the reading before the last; `None` until it was read twice.
    pub fn rate(&self, id: &str) -> Option<RowRate> {
        let (old, new) = self.last_two(id)?;
        let secs = new.at.duration_since(old.at).ok()?.as_secs_f64();
        if secs <= 0.0 {
            return None;
        }
        Some(RowRate {
            conns_per_s: new.conns.saturating_sub(old.conns) as f64 / secs,
            bytes_per_s: new.bytes.saturating_sub(old.bytes) as f64 / secs,
        })
    }

    /// Whether `id`'s connections or bytes went up between its last two readings.
    pub fn rose(&self, id: &str) -> bool {
        self.last_two(id)
            .is_some_and(|(old, new)| new.conns > old.conns || new.bytes > old.bytes)
    }

    /// New connections between each two readings in a row, oldest first: at most
    /// [`TREND_POLLS`] values, empty until the row was read twice.
    pub fn trend(&self, id: &str) -> Vec<u64> {
        let Some(ring) = self.rows.get(id) else {
            return vec![];
        };
        ring.readings
            .iter()
            .zip(ring.readings.iter().skip(1))
            .map(|(a, b)| b.conns.saturating_sub(a.conns))
            .collect()
    }

    /// Rows with readings (for tests of the cap).
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Forgets every row (counters reset, reconnected to another scribed).
    pub fn clear(&mut self) {
        self.rows.clear();
    }
}

/// Whether a row counts as active since the last refresh (ui-spec 2.6 item 2): its totals rose
/// between its last two readings, or scribed saw it after the refresh before, one `interval`
/// before the status time `data_ms` (so a row read once already counts). A row seen exactly
/// then was already in that refresh.
pub fn active(rose: bool, last_seen_ms: i64, data_ms: i64, interval: Duration) -> bool {
    rose || last_seen_ms > data_ms.saturating_sub(interval.as_millis() as i64)
}

/// What a list is sorted by: the values of the sort switch (ui-spec 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SortBy {
    LastSeen,
    Connections,
    Sent,
    Name,
}

impl SortBy {
    /// From the sort switch's value; anything else is last seen (the default).
    pub fn from_setting(value: &str) -> Self {
        match value {
            "connections" => Self::Connections,
            "sent" => Self::Sent,
            "name" => Self::Name,
            _ => Self::LastSeen,
        }
    }

    /// Whether the normal order is the values' ascending one (names A to Z); the others run most
    /// or newest first.
    pub fn ascending(self) -> bool {
        self == Self::Name
    }
}

/// The arrow a sorted column's header carries: `▼` for a descending order, `▲` for an ascending
/// one, `reverse` turning it over.
pub fn arrow(by: SortBy, reverse: bool) -> &'static str {
    if by.ascending() != reverse {
        "▲"
    } else {
        "▼"
    }
}

fn order(
    by: SortBy,
    reverse: bool,
    key: impl Fn() -> Ordering,
    name: impl Fn() -> Ordering,
) -> Ordering {
    let normal = match by {
        SortBy::Name => name(),
        _ => key().then_with(&name),
    };
    if reverse {
        normal.reverse()
    } else {
        normal
    }
}

/// Sorts hosts as scribed's `ListHosts` does (most or newest first, ties by name; names A to Z),
/// the other way round when `reverse`.
pub fn sort_hosts(hosts: &mut [pb::Host], by: SortBy, reverse: bool) {
    hosts.sort_by(|a, b| host_order(a, b, by, reverse));
}

/// The order of two hosts in [`sort_hosts`].
pub fn host_order(a: &pb::Host, b: &pb::Host, by: SortBy, reverse: bool) -> Ordering {
    order(
        by,
        reverse,
        || match by {
            SortBy::LastSeen => b.last_seen_ms.cmp(&a.last_seen_ms),
            SortBy::Connections => b.conn_count.cmp(&a.conn_count),
            SortBy::Sent => b.bytes_out.cmp(&a.bytes_out),
            SortBy::Name => Ordering::Equal,
        },
        || a.name.cmp(&b.name),
    )
}

/// Sorts programs as scribed's `ListProcesses` does, the other way round when `reverse`.
pub fn sort_programs(programs: &mut [&pb::Process], by: SortBy, reverse: bool) {
    programs.sort_by(|a, b| {
        order(
            by,
            reverse,
            || match by {
                SortBy::LastSeen => b.last_seen_ms.cmp(&a.last_seen_ms),
                SortBy::Connections => b.conns.cmp(&a.conns),
                SortBy::Sent => b.bytes_out.cmp(&a.bytes_out),
                SortBy::Name => Ordering::Equal,
            },
            || a.path.cmp(&b.path),
        )
    });
}
