//! Step 10 (spec 12.1): what the kernel probes for `syscalls`, `fs`, `disk`, `sched` and
//! `tracepoints` count, as samples for one interval (or one live frame).
//!
//! Every probe gives cumulative named counters ([`ProbeReading::Counters`]); a change between
//! two readings becomes rates per second. Per-name breakdowns keep the busiest names of the
//! interval and add the rest as `(other)`, as the drop reasons do. Program names are the kernel's
//! `comm` (at most 15 bytes): never a path or a command line (spec 12.1, privacy).
//!
//! [`ProbeReading::Counters`]: scribe_module_api::ProbeReading::Counters

use std::collections::BTreeMap;
use std::time::Duration;

use scribe_module_api::probe::{BLOCK_IO, OPENS, PROC_EVENTS, SYSCALLS, TRACEPOINTS};
use scribe_module_api::ProbeOptions;

use crate::quality::OTHER;
use crate::snapshot::Sample;

pub const SYSCALLS_RATE: &str = "kperf.syscalls";
pub const SYSCALL_ERROR_RATIO: &str = "kperf.syscall_error_ratio";
pub const OPENS_RATE: &str = "kperf.opens";
pub const OPEN_ERRORS: &str = "kperf.open_errors";
pub const IO_LATENCY_US: &str = "kperf.io_latency_us";
pub const IO_LATENCY_MS: &str = "kperf.io_latency_ms";
pub const IO_SIZE_KB: &str = "kperf.io_size_kb";
pub const EXECS: &str = "kperf.execs";
pub const FORKS: &str = "kperf.forks";
pub const SIGNALS: &str = "kperf.signals";
pub const TRACEPOINT: &str = "kperf.tracepoint";
pub const METRICS: [&str; 10] = [
    SYSCALLS_RATE,
    SYSCALL_ERROR_RATIO,
    OPENS_RATE,
    OPEN_ERRORS,
    IO_LATENCY_US,
    IO_SIZE_KB,
    EXECS,
    FORKS,
    SIGNALS,
    TRACEPOINT,
];
/// Names of system calls and signals with their own series per interval; programs.
pub const TOP_NAMES: usize = 10;
pub const TOP_PROGRAMS: usize = 5;
/// Buckets reported: block I/O times up to 2^24 µs (16 s), sizes up to 2^14 KiB (16 MiB).
pub const LATENCY_REPORTED: usize = 24;
pub const SIZE_REPORTED: usize = 14;
/// Tracepoints in `[modules.kperf.tracepoints] allow` at most (`sensor-linux`
/// `perf::MAX_TRACEPOINTS`).
pub const MAX_TRACEPOINTS: usize = 32;
/// The probes behind each section, as the configuration wants them when logged or watched.
pub const PROBES: [&str; 5] = [SYSCALLS, OPENS, BLOCK_IO, PROC_EVENTS, TRACEPOINTS];

/// The probe a section needs (`None`: none of these), with its options.
pub fn probe_for(section: &str, tracepoints: &[String]) -> Option<(&'static str, ProbeOptions)> {
    let probe = match section {
        "syscalls" => SYSCALLS,
        "fs" => OPENS,
        "disk" => BLOCK_IO,
        "sched" => PROC_EVENTS,
        "tracepoints" => TRACEPOINTS,
        _ => return None,
    };
    let options = ProbeOptions {
        tracepoints: if probe == TRACEPOINTS {
            tracepoints.to_vec()
        } else {
            Vec::new()
        },
        ..ProbeOptions::default()
    };
    Some((probe, options))
}

/// The section a probe serves.
pub fn section_of(probe: &str) -> &'static str {
    match probe {
        SYSCALLS => "syscalls",
        OPENS => "fs",
        BLOCK_IO => "disk",
        PROC_EVENTS => "sched",
        _ => "tracepoints",
    }
}

/// A tracepoint name as `[modules.kperf.tracepoints] allow` takes it: `<subsystem>:<name>`, both
/// lower-case letters, digits and `_`.
pub fn tracepoint_ok(name: &str) -> bool {
    let Some((sys, event)) = name.split_once(':') else {
        return false;
    };
    let ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 64
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    ok(sys) && ok(event)
}

/// The change of every counter whose key starts with `prefix`, by the rest of the key; a key
/// first seen counts from zero, one that went back gives nothing.
fn deltas<'a>(
    before: &BTreeMap<String, u64>,
    now: &'a BTreeMap<String, u64>,
    prefix: &str,
) -> Vec<(&'a str, u64)> {
    now.iter()
        .filter_map(|(k, n)| {
            let name = k.strip_prefix(prefix)?;
            let d = n.checked_sub(before.get(k).copied().unwrap_or(0))?;
            Some((name, d))
        })
        .collect()
}

/// The change of one counter: from zero when it is new, nothing when it went back or is gone.
fn delta(before: &BTreeMap<String, u64>, now: &BTreeMap<String, u64>, key: &str) -> Option<u64> {
    now.get(key)?
        .checked_sub(before.get(key).copied().unwrap_or(0))
}

/// `name {label}` per second for the `n` busiest of `items` (ties by name), the rest (and an
/// item already named `(other)`) as `(other)`; nothing for items that didn't move.
fn top(
    out: &mut Vec<Sample>,
    name: &'static str,
    label: &'static str,
    mut items: Vec<(&str, u64)>,
    n: usize,
    secs: f64,
) {
    let mut rest: u64 = items
        .iter()
        .filter(|(k, _)| *k == OTHER)
        .map(|(_, d)| d)
        .sum();
    items.retain(|(k, d)| *k != OTHER && *d > 0);
    items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    rest += items.iter().skip(n).map(|(_, d)| d).sum::<u64>();
    for (key, d) in items.into_iter().take(n) {
        out.push(Sample::new(name, d as f64 / secs).with(label, key));
    }
    if rest > 0 {
        out.push(Sample::new(name, rest as f64 / secs).with(label, OTHER));
    }
}

/// The samples of one probe's change over `elapsed`.
pub fn samples(
    probe: &str,
    before: &BTreeMap<String, u64>,
    now: &BTreeMap<String, u64>,
    elapsed: Duration,
) -> Vec<Sample> {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    match probe {
        SYSCALLS => {
            let calls = deltas(before, now, "calls/");
            let total: u64 = calls.iter().map(|(_, d)| d).sum();
            out.push(Sample::new(SYSCALLS_RATE, total as f64 / secs));
            if let (Some(errors), true) = (delta(before, now, "errors"), total > 0) {
                out.push(Sample::new(
                    SYSCALL_ERROR_RATIO,
                    (errors as f64 / total as f64).min(1.0),
                ));
            }
            top(&mut out, SYSCALLS_RATE, "syscall", calls, TOP_NAMES, secs);
            let programs = deltas(before, now, "comm/");
            top(
                &mut out,
                SYSCALLS_RATE,
                "program",
                programs,
                TOP_PROGRAMS,
                secs,
            );
        }
        OPENS => {
            if let Some(n) = delta(before, now, "opens") {
                out.push(Sample::new(OPENS_RATE, n as f64 / secs));
            }
            if let Some(n) = delta(before, now, "errors") {
                out.push(Sample::new(OPEN_ERRORS, n as f64 / secs));
            }
            let programs = deltas(before, now, "comm/");
            top(
                &mut out,
                OPENS_RATE,
                "program",
                programs,
                TOP_PROGRAMS,
                secs,
            );
        }
        BLOCK_IO => {
            let hist = |prefix: &str| -> Vec<u64> {
                (0..scribe_module_api::probe::HISTOGRAM_BUCKETS)
                    .map(|k| delta(before, now, &format!("{prefix}/{k}")).unwrap_or(0))
                    .collect()
            };
            let latency = hist("latency");
            if latency.iter().any(|n| *n > 0) {
                buckets(&mut out, IO_LATENCY_US, &latency, LATENCY_REPORTED);
                for (stat, q) in [("p50", 0.5), ("p99", 0.99)] {
                    out.push(
                        Sample::new(IO_LATENCY_MS, quantile(&latency, q) as f64 / 1000.0)
                            .with("stat", stat),
                    );
                }
            }
            let size = hist("size");
            if size.iter().any(|n| *n > 0) {
                buckets(&mut out, IO_SIZE_KB, &size, SIZE_REPORTED);
            }
        }
        PROC_EVENTS => {
            for (name, key) in [(EXECS, "execs"), (FORKS, "forks")] {
                if let Some(n) = delta(before, now, key) {
                    out.push(Sample::new(name, n as f64 / secs));
                }
            }
            let signals = deltas(before, now, "signal/");
            let total: u64 = signals.iter().map(|(_, d)| d).sum();
            out.push(Sample::new(SIGNALS, total as f64 / secs));
            top(&mut out, SIGNALS, "signal", signals, TOP_NAMES, secs);
            let programs = deltas(before, now, "comm/");
            top(&mut out, EXECS, "program", programs, TOP_PROGRAMS, secs);
        }
        TRACEPOINTS => {
            for (key, n) in now {
                if key.starts_with("missing/") {
                    continue;
                }
                if let Some(d) = n.checked_sub(before.get(key).copied().unwrap_or(0)) {
                    out.push(Sample::new(TRACEPOINT, d as f64 / secs).with("tracepoint", key));
                }
            }
        }
        _ => {}
    }
    out
}

/// Cumulative `{le = 2^(k+1)}` counts for the first `reported` buckets.
fn buckets(out: &mut Vec<Sample>, name: &'static str, slots: &[u64], reported: usize) {
    let mut cumulative = 0u64;
    for (k, n) in slots.iter().take(reported).enumerate() {
        cumulative += n;
        out.push(Sample::new(name, cumulative as f64).with("le", &(1u64 << (k + 1)).to_string()));
    }
}

/// The upper bound of the bucket holding quantile `q` (nearest rank).
fn quantile(slots: &[u64], q: f64) -> u64 {
    let total: u64 = slots.iter().sum();
    let rank = ((q * total as f64).ceil() as u64).max(1);
    let mut seen = 0u64;
    for (k, n) in slots.iter().enumerate() {
        seen += n;
        if seen >= rank {
            return 1u64 << (k + 1);
        }
    }
    1u64 << slots.len()
}

/// Tracepoints a reading says couldn't be opened, with a reason for each.
pub fn missing_tracepoints(reading: Option<&BTreeMap<String, u64>>) -> Vec<String> {
    let Some(reading) = reading else {
        return Vec::new();
    };
    reading
        .iter()
        .filter_map(|(key, errno)| {
            let name = key.strip_prefix("missing/")?;
            Some(match errno {
                2 => format!("tracepoints: {name} is not a tracepoint of this kernel"),
                n => format!(
                    "tracepoints: {name}: {}",
                    std::io::Error::from_raw_os_error(*n as i32)
                ),
            })
        })
        .collect()
}

/// About how many samples one interval of each section's probe gives: `syscalls` the total, the
/// error ratio, 11 names and 6 programs; `fs` 2 and 6 programs; `disk` the buckets and 2
/// percentiles; `sched` 3, 11 signals and 6 programs; `tracepoints` one per name.
pub fn series(probe: &str, tracepoints: usize) -> u64 {
    match probe {
        SYSCALLS => 19,
        OPENS => 8,
        BLOCK_IO => (LATENCY_REPORTED + SIZE_REPORTED + 2) as u64,
        PROC_EVENTS => 20,
        _ => tracepoints as u64,
    }
}
