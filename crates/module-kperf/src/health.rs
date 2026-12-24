//! Health checks (spec 8): conditions measured on the computer, shown by `scribe daemon health`
//! as degraded and by `scribe daemon status` among the critical metrics, apart from the module's
//! own health (a failing source).
//!
//! | Check | Condition (defaults) | Guard |
//! |---|---|---|
//! | `kperf.retrans_high` | system retransmit ratio over 5 % | ≥ 1,000 segments sent in the interval |
//! | `kperf.if_errors` | an interface's errors + drops over 10 /s | — |
//! | `kperf.dns_slow` | DNS answer p90 over 500 ms (all resolvers) | ≥ 10 lookups in the interval |
//! | `kperf.cpu_pressure` | PSI `cpu some avg10` over 40 % (Linux) | — |
//! | `kperf.runq_slow` | run-queue p99 over 20 ms (Linux, `runqlat` loaded) | — |
//!
//! A condition is raised once it held for `for_intervals` intervals in a row and cleared after as
//! many clean ones. An interval without data for a check (the guard not met, a source that failed,
//! hibernation) neither raises nor clears it. A threshold of 0 turns its check off.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use scribe_module_api::Condition;
use serde::Deserialize;

use crate::snapshot::Snapshot;

pub const RETRANS_HIGH: &str = "kperf.retrans_high";
pub const IF_ERRORS: &str = "kperf.if_errors";
pub const DNS_SLOW: &str = "kperf.dns_slow";
pub const CPU_PRESSURE: &str = "kperf.cpu_pressure";
pub const RUNQ_SLOW: &str = "kperf.runq_slow";

/// Fewer segments sent than this in an interval say nothing about the retransmit ratio.
pub const MIN_SEGMENTS: u64 = 1_000;
/// Fewer DNS answers than this in an interval say nothing about their p90.
pub const MIN_LOOKUPS: u64 = 10;
pub const MAX_FOR_INTERVALS: u32 = 1_000;

/// `[modules.kperf.health]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    pub enabled: bool,
    /// Share of segments retransmitted, 0–1.
    pub retrans_ratio: f64,
    pub if_errors_per_s: f64,
    pub dns_p90_ms: f64,
    /// Percent, 0–100.
    pub cpu_pressure: f64,
    pub runq_p99_ms: f64,
    pub for_intervals: u32,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retrans_ratio: 0.05,
            if_errors_per_s: 10.0,
            dns_p90_ms: 500.0,
            cpu_pressure: 40.0,
            runq_p99_ms: 20.0,
            for_intervals: 5,
        }
    }
}

impl HealthConfig {
    /// The first bad value: (key, message).
    pub fn check(&self) -> Result<(), (&'static str, String)> {
        let limits = [
            ("retrans_ratio", self.retrans_ratio, 1.0),
            ("if_errors_per_s", self.if_errors_per_s, f64::MAX),
            ("dns_p90_ms", self.dns_p90_ms, f64::MAX),
            ("cpu_pressure", self.cpu_pressure, 100.0),
            ("runq_p99_ms", self.runq_p99_ms, f64::MAX),
        ];
        for (key, value, max) in limits {
            if !(0.0..=max).contains(&value) {
                let range = if max == f64::MAX {
                    "0 or more".to_owned()
                } else {
                    format!("between 0 and {max}")
                };
                return Err((
                    key,
                    format!("[modules.kperf.health] {key} must be {range} (0 turns the check off)"),
                ));
            }
        }
        if !(1..=MAX_FOR_INTERVALS).contains(&self.for_intervals) {
            return Err((
                "for_intervals",
                format!(
                    "[modules.kperf.health] for_intervals must be between 1 and {MAX_FOR_INTERVALS}"
                ),
            ));
        }
        Ok(())
    }

    /// The limits in effect, by the summary counter they apply to (`<section>.<counter>`, in its
    /// unit); a check that is off has none.
    pub fn limits(&self) -> BTreeMap<&'static str, f64> {
        [
            ("net.retrans_pct", self.threshold(RETRANS_HIGH) * 100.0),
            ("net.if_errors", self.threshold(IF_ERRORS)),
            ("net.dns_p90_ms", self.threshold(DNS_SLOW)),
            ("sched.pressure_pct", self.threshold(CPU_PRESSURE)),
            ("sched.runq_p99_ms", self.threshold(RUNQ_SLOW)),
        ]
        .into_iter()
        .filter(|(_, v)| *v > 0.0)
        .collect()
    }

    fn threshold(&self, check: &str) -> f64 {
        if !self.enabled {
            return 0.0;
        }
        match check {
            RETRANS_HIGH => self.retrans_ratio,
            IF_ERRORS => self.if_errors_per_s,
            DNS_SLOW => self.dns_p90_ms,
            CPU_PRESSURE => self.cpu_pressure,
            RUNQ_SLOW => self.runq_p99_ms,
            _ => 0.0,
        }
    }
}

/// One interval's measurements; `None` (or a missing interface) is no data.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Inputs {
    /// Segments sent and retransmitted in the interval.
    pub segments: Option<(u64, u64)>,
    /// Errors and drops per second, per interface.
    pub interfaces: Vec<(String, f64)>,
    /// DNS answers in the interval and their p90 in ms.
    pub dns: Option<(u64, f64)>,
    /// PSI `cpu some avg10`, percent.
    pub cpu_pressure: Option<f64>,
    /// Run-queue p99 in µs.
    pub runq_p99_us: Option<f64>,
}

impl Inputs {
    /// The system counters' part, from two readings `elapsed` apart: segments, interfaces and
    /// pressure. A counter that went backwards gives no data.
    pub fn from_counters(prev: &Snapshot, cur: &Snapshot, elapsed: Duration) -> Self {
        let delta = |a: Option<u64>, b: Option<u64>| b?.checked_sub(a?);
        let segments = delta(prev.tcp_out_segs, cur.tcp_out_segs)
            .zip(delta(prev.tcp_retrans_segs, cur.tcp_retrans_segs));
        let secs = elapsed.as_secs_f64();
        let interfaces = cur
            .interfaces
            .iter()
            .filter(|_| secs > 0.0)
            .filter_map(|now| {
                let before = prev.interfaces.iter().find(|i| i.name == now.name)?;
                let mut total = 0u64;
                for (a, b) in [
                    (before.errors_in, now.errors_in),
                    (before.errors_out, now.errors_out),
                    (before.drops_in, now.drops_in),
                ] {
                    total += b.checked_sub(a)?;
                }
                if let (Some(a), Some(b)) = (before.drops_out, now.drops_out) {
                    total += b.checked_sub(a)?;
                }
                Some((now.name.clone(), total as f64 / secs))
            })
            .collect();
        Self {
            segments,
            interfaces,
            dns: None,
            cpu_pressure: cur.cpu_pressure,
            runq_p99_us: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct State {
    bad: u32,
    good: u32,
    raised: Option<SystemTime>,
    detail: String,
}

/// The checks' state from one interval to the next.
#[derive(Debug, Default)]
pub struct Checks {
    config: HealthConfig,
    /// By (check, interface or "").
    states: BTreeMap<(&'static str, String), State>,
}

impl Checks {
    /// New thresholds take effect from the next interval; a check turned off drops its state
    /// (and its condition) at once.
    pub fn configure(&mut self, config: HealthConfig) {
        self.config = config;
        let config = &self.config;
        self.states
            .retain(|(check, _), _| config.threshold(check) > 0.0);
    }

    pub fn clear(&mut self) {
        self.states.clear();
    }

    /// One interval's measurements.
    pub fn observe(&mut self, now: SystemTime, inputs: &Inputs) {
        let mut seen: Vec<(&'static str, String, bool, String)> = Vec::new();
        let config = &self.config;
        let on = |check: &str| config.threshold(check) > 0.0;
        if let Some((sent, resent)) = inputs.segments.filter(|(sent, _)| *sent >= MIN_SEGMENTS) {
            if on(RETRANS_HIGH) {
                let ratio = (resent as f64 / sent as f64).min(1.0);
                seen.push((
                    RETRANS_HIGH,
                    String::new(),
                    ratio > config.retrans_ratio,
                    format!("{:.1}% of {sent} segments retransmitted", ratio * 100.0),
                ));
            }
        }
        if on(IF_ERRORS) {
            for (iface, rate) in &inputs.interfaces {
                seen.push((
                    IF_ERRORS,
                    iface.clone(),
                    *rate > config.if_errors_per_s,
                    format!("{iface}: {rate:.1} errors and drops/s"),
                ));
            }
        }
        if let Some((count, p90)) = inputs.dns.filter(|(count, _)| *count >= MIN_LOOKUPS) {
            if on(DNS_SLOW) {
                seen.push((
                    DNS_SLOW,
                    String::new(),
                    p90 > config.dns_p90_ms,
                    format!("DNS answers p90 {p90:.0} ms over {count} lookups"),
                ));
            }
        }
        if let Some(pressure) = inputs.cpu_pressure.filter(|_| on(CPU_PRESSURE)) {
            seen.push((
                CPU_PRESSURE,
                String::new(),
                pressure > config.cpu_pressure,
                format!("tasks waited for a CPU {pressure:.1}% of the time"),
            ));
        }
        if let Some(p99) = inputs.runq_p99_us.filter(|_| on(RUNQ_SLOW)) {
            let ms = p99 / 1_000.0;
            seen.push((
                RUNQ_SLOW,
                String::new(),
                ms > config.runq_p99_ms,
                format!("run-queue latency p99 up to {ms:.1} ms"),
            ));
        }
        let needed = config.for_intervals.max(1);
        for (check, key, bad, detail) in seen {
            let state = self.states.entry((check, key)).or_default();
            if bad {
                state.bad = state.bad.saturating_add(1);
                state.good = 0;
                if state.raised.is_some() || state.bad >= needed {
                    state.raised.get_or_insert(now);
                    state.detail = detail;
                }
            } else {
                state.good = state.good.saturating_add(1);
                state.bad = 0;
                if state.raised.is_some() && state.good >= needed {
                    state.raised = None;
                }
            }
        }
        self.states.retain(|_, s| s.raised.is_some() || s.bad > 0);
    }

    /// The conditions raised now, by check and interface.
    pub fn conditions(&self) -> Vec<Condition> {
        self.states
            .iter()
            .filter_map(|((check, _), s)| {
                Some(Condition {
                    id: (*check).to_owned(),
                    detail: s.detail.clone(),
                    since: s.raised?,
                })
            })
            .collect()
    }
}
