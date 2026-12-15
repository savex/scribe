//! Tier 2 (spec 2.2): connection quality per remote host, from timings the sensor measured.
//!
//! Each interval collects handshake times per host (and program, with `by_process`) and DNS answer
//! times per resolver, then reports for each key the `count`, `p50`, `p90` and `max` as samples of
//! one metric with a `stat` label (`kperf.connect_rtt_ms {host, stat}`, `kperf.dns_ms {resolver,
//! stat}`). Only the `top` keys with the most timings get their own label; the rest are reported
//! together as `(other)`. Hosts are named as scribe names them everywhere else: the host name in
//! lower case, or the destination IP when there is none.

use std::collections::HashMap;
use std::time::Duration;

use crate::snapshot::Sample;

pub const CONNECT_RTT: &str = "kperf.connect_rtt_ms";
pub const DNS: &str = "kperf.dns_ms";
pub const METRICS: [&str; 2] = [CONNECT_RTT, DNS];

/// The label that collects every key past the cap.
pub const OTHER: &str = "(other)";
/// Timings kept per key and interval for the percentiles; `count` and `max` see them all.
pub const MAX_VALUES: usize = 4_096;
/// Keys tracked per interval; timings for further keys go straight to `(other)`.
pub const MAX_KEYS: usize = 10_000;

#[derive(Debug, Default, Clone)]
struct Values {
    count: u64,
    max: f64,
    kept: Vec<f64>,
}

impl Values {
    fn add(&mut self, ms: f64) {
        self.count += 1;
        self.max = self.max.max(ms);
        if self.kept.len() < MAX_VALUES {
            self.kept.push(ms);
        }
    }

    fn merge(&mut self, other: Values) {
        self.count += other.count;
        self.max = self.max.max(other.max);
        let room = MAX_VALUES - self.kept.len();
        self.kept.extend(other.kept.into_iter().take(room));
    }

    /// `count`, `p50`, `p90`, `max` (nearest rank).
    fn stats(mut self) -> [(&'static str, f64); 4] {
        self.kept.sort_by(f64::total_cmp);
        let rank = |p: f64| {
            let n = self.kept.len();
            let i = ((p * n as f64).ceil() as usize).clamp(1, n) - 1;
            self.kept[i]
        };
        [
            ("count", self.count as f64),
            ("p50", rank(0.5)),
            ("p90", rank(0.9)),
            ("max", self.max),
        ]
    }
}

/// A connection key: host, and the program when `by_process` is on.
type HostKey = (String, Option<String>);

#[derive(Debug, Default)]
struct Table<K> {
    keys: HashMap<K, Values>,
    other: Values,
}

impl<K: std::hash::Hash + Eq + Ord + Clone> Table<K> {
    fn add(&mut self, key: K, ms: f64) {
        if self.keys.len() >= MAX_KEYS && !self.keys.contains_key(&key) {
            self.other.add(ms);
            return;
        }
        self.keys.entry(key).or_default().add(ms);
    }

    /// The `top` keys by count (ties by key), then `(other)` if anything is left.
    fn drain(&mut self, top: usize) -> (Vec<(K, Values)>, Option<Values>) {
        let mut all: Vec<(K, Values)> = self.keys.drain().collect();
        all.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
        let mut other = std::mem::take(&mut self.other);
        for (_, v) in all.drain(top.min(all.len())..) {
            other.merge(v);
        }
        (all, (other.count > 0).then_some(other))
    }

    fn clear(&mut self) {
        self.keys.clear();
        self.other = Values::default();
    }
}

/// One interval's timings.
#[derive(Debug, Default)]
pub struct Quality {
    connects: Table<HostKey>,
    dns: Table<String>,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

impl Quality {
    pub fn connect(&mut self, host: String, process: Option<String>, handshake: Duration) {
        self.connects.add((host, process), ms(handshake));
    }

    pub fn dns(&mut self, resolver: String, rtt: Duration) {
        self.dns.add(resolver, ms(rtt));
    }

    pub fn clear(&mut self) {
        self.connects.clear();
        self.dns.clear();
    }

    /// The interval's samples, `top` keys per metric; starts the next interval.
    pub fn drain(&mut self, top: usize) -> Vec<Sample> {
        let mut out = Vec::new();
        let (hosts, other) = self.connects.drain(top);
        for ((host, process), values) in hosts {
            let mut labels = vec![("host", host)];
            if let Some(p) = process {
                labels.push(("process", p));
            }
            push_stats(&mut out, CONNECT_RTT, labels, values);
        }
        if let Some(values) = other {
            push_stats(&mut out, CONNECT_RTT, vec![("host", OTHER.into())], values);
        }
        let (resolvers, other) = self.dns.drain(top);
        for (resolver, values) in resolvers {
            push_stats(&mut out, DNS, vec![("resolver", resolver)], values);
        }
        if let Some(values) = other {
            push_stats(&mut out, DNS, vec![("resolver", OTHER.into())], values);
        }
        out
    }
}

fn push_stats(
    out: &mut Vec<Sample>,
    name: &'static str,
    labels: Vec<(&'static str, String)>,
    values: Values,
) {
    for (stat, value) in values.stats() {
        let mut l = labels.clone();
        l.push(("stat", stat.into()));
        out.push(Sample {
            name,
            labels: l,
            value,
        });
    }
}
