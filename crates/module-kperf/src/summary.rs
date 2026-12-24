//! Step 11 (spec 12.4): up to three counters from each section, the first page of kperf
//! (`scribe kperf summary`, and the TUI and desktop pages of phase 16).
//!
//! Every summary counter is read from samples kperf already makes: a live frame of the sections
//! that aren't `off`, with the per-interval ones (run-queue p99, connect and DNS times) from the
//! last interval. They come out as `kperf.summary {section, counter}`, plus `name` for the top
//! system call and tracepoints. A counter whose source isn't there (no PMU, no probe, not this
//! system) is simply missing.

use crate::perf::{CACHE_MISS_RATIO, CTX_SWITCHES, IPC};
use crate::probes::RUNQ;
use crate::quality::{CONNECT_RTT, DNS, OTHER, RETRANS, SRTT};
use crate::snapshot::Sample;
use crate::{events, Mode};

pub const SUMMARY: &str = "kperf.summary";
/// The live view and capture name for the summary.
pub const VIEW: &str = "summary";
/// The counters of each section, in the order they are shown.
pub const COUNTERS: [(&str, [&str; 3]); 8] = [
    ("cpu", ["cpu_pct", "ipc", "cache_miss_pct"]),
    ("sched", ["runq_p99_ms", "ctx_switches", "execs"]),
    ("syscalls", ["syscalls", "top_syscall", "error_pct"]),
    ("fs", ["opens", "open_errors", "dirty_mb"]),
    ("disk", ["iops", "mb", "io_p99_ms"]),
    ("net", ["retrans_pct", "connect_p50_ms", "dns_p90_ms"]),
    ("mem", ["available_mb", "major_faults", "pressure_pct"]),
    ("tracepoints", ["top", "top", "top"]),
];
/// More counters a live summary shows (not logged, not in `scribe kperf summary`): how full the
/// CPU and disks are, the network's traffic and what fails, for the interfaces' summary page.
pub const LIVE_COUNTERS: [(&str, &[&str]); 3] = [
    ("sched", &["pressure_pct"]),
    ("disk", &["busy_pct"]),
    (
        "net",
        &[
            "bytes_in",
            "bytes_out",
            "if_errors",
            "connect_fails",
            "timeouts",
        ],
    ),
];
/// Metrics only made once an interval, which a live summary takes from the last interval, and so
/// does a section's live view asked for with [`crate::available::INTERVAL_VIEW`].
pub const PER_INTERVAL: [&str; 5] = [RUNQ, CONNECT_RTT, DNS, SRTT, RETRANS];
/// Tracepoints shown.
pub const TOP_TRACEPOINTS: usize = 3;

fn has(s: &Sample, key: &str, value: &str) -> bool {
    s.labels.iter().any(|(k, v)| *k == key && v == value)
}

fn label<'a>(s: &'a Sample, key: &str) -> Option<&'a str> {
    s.labels
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

/// The sample `name` without labels.
fn plain(samples: &[Sample], name: &str) -> Option<f64> {
    samples
        .iter()
        .find(|s| s.name == name && s.labels.is_empty())
        .map(|s| s.value)
}

/// The sample `name` with label `key = value` and no other label.
fn only(samples: &[Sample], name: &str, key: &str, value: &str) -> Option<f64> {
    samples
        .iter()
        .find(|s| s.name == name && s.labels.len() == 1 && has(s, key, value))
        .map(|s| s.value)
}

fn sum(samples: &[Sample], name: &str) -> Option<f64> {
    let mut found = false;
    let total = samples
        .iter()
        .filter(|s| s.name == name)
        .inspect(|_| found = true)
        .map(|s| s.value)
        .sum();
    found.then_some(total)
}

/// The middle of the hosts' `stat = p50` values, each counted as often as its host's `count`.
fn weighted_median(samples: &[Sample], name: &str) -> Option<f64> {
    let key = |s: &Sample| -> Vec<(&'static str, String)> {
        s.labels
            .iter()
            .filter(|(k, _)| *k != "stat")
            .cloned()
            .collect()
    };
    let mut points: Vec<(f64, f64)> = samples
        .iter()
        .filter(|s| s.name == name && has(s, "stat", "p50"))
        .filter_map(|p50| {
            let k = key(p50);
            let count = samples
                .iter()
                .find(|c| c.name == name && has(c, "stat", "count") && key(c) == k)
                .map_or(1.0, |c| c.value);
            (count > 0.0).then_some((p50.value, count))
        })
        .collect();
    let total: f64 = points.iter().map(|(_, c)| c).sum();
    if total <= 0.0 {
        return None;
    }
    points.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut seen = 0.0;
    for (value, count) in points {
        seen += count;
        if seen * 2.0 >= total {
            return Some(value);
        }
    }
    None
}

/// The largest `name {stat}` value over every label set.
fn largest(samples: &[Sample], name: &str, stat: &str) -> Option<f64> {
    samples
        .iter()
        .filter(|s| s.name == name && has(s, "stat", stat))
        .map(|s| s.value)
        .reduce(f64::max)
}

/// The busiest `name {key}` other than `(other)`, with its name.
fn busiest<'a>(samples: &'a [Sample], name: &str, key: &str) -> Vec<(&'a str, f64)> {
    let mut items: Vec<(&str, f64)> = samples
        .iter()
        .filter(|s| s.name == name && s.labels.len() == 1)
        .filter_map(|s| Some((label(s, key)?, s.value)))
        .filter(|(n, _)| *n != OTHER)
        .collect();
    items.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
    items
}

/// The summary counters of `sections` from `samples` (a frame's, or an interval's).
pub fn summary(samples: &[Sample], sections: &[&str]) -> Vec<Sample> {
    let mut out = Vec::new();
    let mut push = |section: &'static str, counter: &'static str, value: Option<f64>| {
        if let Some(v) = value.filter(|v| v.is_finite()) {
            out.push(
                Sample::new(SUMMARY, v)
                    .with("section", section)
                    .with("counter", counter),
            );
        }
    };
    let pct = |v: Option<f64>| v.map(|r| r * 100.0);
    let mut named = Vec::new();
    for (section, _) in COUNTERS {
        if !sections.contains(&section) {
            continue;
        }
        match section {
            "cpu" => {
                push(section, "cpu_pct", plain(samples, "kperf.cpu_util"));
                push(section, "ipc", plain(samples, IPC));
                push(
                    section,
                    "cache_miss_pct",
                    pct(plain(samples, CACHE_MISS_RATIO)),
                );
            }
            "sched" => {
                push(
                    section,
                    "runq_p99_ms",
                    only(samples, RUNQ, "stat", "p99").map(|us| us / 1000.0),
                );
                push(section, "ctx_switches", plain(samples, CTX_SWITCHES));
                push(section, "execs", plain(samples, events::EXECS));
            }
            "syscalls" => {
                push(section, "syscalls", plain(samples, events::SYSCALLS_RATE));
                if let Some((name, v)) = busiest(samples, events::SYSCALLS_RATE, "syscall")
                    .first()
                    .copied()
                {
                    named.push(("syscalls", "top_syscall", name.to_owned(), v));
                }
                push(
                    section,
                    "error_pct",
                    pct(plain(samples, events::SYSCALL_ERROR_RATIO)),
                );
            }
            "fs" => {
                push(section, "opens", plain(samples, events::OPENS_RATE));
                push(section, "open_errors", plain(samples, events::OPEN_ERRORS));
                push(section, "dirty_mb", plain(samples, "kperf.dirty_mb"));
            }
            "disk" => {
                push(section, "iops", sum(samples, "kperf.disk_iops"));
                push(section, "mb", sum(samples, "kperf.disk_mb"));
                // The block probe's p99 over all disks (Linux); else the slowest disk's average.
                let p99 = only(samples, events::IO_LATENCY_MS, "stat", "p99")
                    .or_else(|| largest(samples, events::IO_LATENCY_MS, "avg"));
                push(section, "io_p99_ms", p99);
            }
            "net" => {
                push(
                    section,
                    "retrans_pct",
                    pct(plain(samples, "kperf.tcp_retrans_ratio")),
                );
                push(
                    section,
                    "connect_p50_ms",
                    weighted_median(samples, CONNECT_RTT),
                );
                push(section, "dns_p90_ms", largest(samples, DNS, "p90"));
            }
            "mem" => {
                push(
                    section,
                    "available_mb",
                    plain(samples, "kperf.mem_available_mb"),
                );
                push(
                    section,
                    "major_faults",
                    only(samples, "kperf.page_faults", "kind", "major"),
                );
                push(
                    section,
                    "pressure_pct",
                    plain(samples, "kperf.mem_pressure"),
                );
            }
            _ => {
                for (name, v) in busiest(samples, events::TRACEPOINT, "tracepoint")
                    .into_iter()
                    .take(TOP_TRACEPOINTS)
                {
                    named.push(("tracepoints", "top", name.to_owned(), v));
                }
            }
        }
    }
    for (section, counter, name, v) in named {
        out.push(
            Sample::new(SUMMARY, v)
                .with("section", section)
                .with("counter", counter)
                .with("name", &name),
        );
    }
    out
}

/// The [`LIVE_COUNTERS`] of `sections` from a frame's samples.
pub fn live(samples: &[Sample], sections: &[&str]) -> Vec<Sample> {
    let most = |name: &str| -> Option<f64> {
        samples
            .iter()
            .filter(|s| s.name == name)
            .map(|s| s.value)
            .reduce(f64::max)
    };
    // The worst interface's errors and drops together, as the health check's limit counts them.
    let mut errors: std::collections::BTreeMap<&str, f64> = Default::default();
    for s in samples {
        if s.name == "kperf.if_errors" || s.name == "kperf.if_drops" {
            if let Some(iface) = label(s, "iface") {
                *errors.entry(iface).or_default() += s.value;
            }
        }
    }
    let mut out = Vec::new();
    for (section, counters) in LIVE_COUNTERS {
        if !sections.contains(&section) {
            continue;
        }
        for counter in counters {
            let value = match *counter {
                "pressure_pct" => plain(samples, "kperf.cpu_pressure"),
                "busy_pct" => most("kperf.disk_util"),
                "bytes_in" => sum(samples, "kperf.if_bytes_in"),
                "bytes_out" => sum(samples, "kperf.if_bytes_out"),
                "if_errors" => errors.values().copied().reduce(f64::max),
                "connect_fails" => plain(samples, "kperf.tcp_connect_fails"),
                _ => plain(samples, "kperf.tcp_timeouts"),
            };
            if let Some(v) = value.filter(|v| v.is_finite()) {
                out.push(
                    Sample::new(SUMMARY, v)
                        .with("section", section)
                        .with("counter", counter),
                );
            }
        }
    }
    out
}

/// The sections a live summary shows (every one that isn't `off`) and those that are `off`.
pub fn split(modes: &[(&'static str, Mode)]) -> (Vec<&'static str>, Vec<&'static str>) {
    let names = |off: bool| -> Vec<&'static str> {
        modes
            .iter()
            .filter(|(_, m)| (*m == Mode::Off) == off)
            .map(|(n, _)| *n)
            .collect()
    };
    (names(false), names(true))
}

/// The note a live summary carries for sections that are `off` (`sections off: a, b`).
pub fn off_note(off: &[&str]) -> Option<String> {
    (!off.is_empty()).then(|| format!("sections off: {}", off.join(", ")))
}

/// Summary counters one live frame can hold for `sections`.
pub fn series(sections: &[&str]) -> u64 {
    let more: usize = LIVE_COUNTERS
        .iter()
        .filter(|(s, _)| sections.contains(s))
        .map(|(_, c)| c.len())
        .sum();
    (3 * sections.len() + more) as u64
}

/// Summary counters logged each interval with `summary = "log"`: for the sections on `demand`
/// (logged ones store their full series already), from what the system's own tables give
/// without perf or probes: `cpu` 1, `disk` 3, `net` 1 and `mem` 3 (2 without memory pressure).
pub fn logged_sections(modes: &[(&'static str, Mode)]) -> Vec<&'static str> {
    modes
        .iter()
        .filter(|(_, m)| *m == Mode::Demand)
        .map(|(n, _)| *n)
        .filter(|n| ["cpu", "disk", "net", "mem"].contains(n))
        .collect()
}
