//! Step 4b (spec 2.4), with `perf = true`:
//!
//! - the `perf` probe (Linux, opened by the probe host with `CAP_PERFMON`): system-wide context
//!   switches and CPU migrations per second (section `sched`), and with a PMU (`perf_hardware =
//!   "auto"`, section `cpu`) instructions per cycle, the cache and branch miss ratios and, where the
//!   PMU counts them, the shares of cycles stalled in the front end and the back end;
//! - the `skb_drop` eBPF probe (Linux, section `net`): packets the kernel dropped per second,
//!   `kperf.skb_drops` in total and `{reason}` for the 10 most frequent reasons of the interval,
//!   the rest as `(other)`; kernels before 5.17 give one count, reason `unknown`;
//! - with `perf_cgroups` (section `cpu`): per listed cgroup (a systemd service, a container) its CPU
//!   time in ms per second, context switches per second and, with a PMU, instructions per cycle,
//!   `{cgroup}`; a cgroup that doesn't exist (yet) is a health warning and is tried again every
//!   [`CGROUP_RETRY_TICKS`] intervals;
//! - scribed's own cost from `getrusage` (Linux, macOS; section `cpu`): CPU time in ms per second,
//!   context switches and page faults per second, over all of scribed's threads.
//!
//! Counters are cumulative; each interval reports the change as a rate (ratios as the share of the
//! interval's counts). A counter that went backwards (a CPU went offline) or is missing from a
//! reading gives no value that interval.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use scribe_module_api::probe::{PERF, SKB_DROP};
use scribe_module_api::{Probe, ProbeHost, ProbeOptions, ProbeReading};

use crate::probes::ProbeState;
use crate::quality::OTHER;
use crate::snapshot::Sample;

pub const CTX_SWITCHES: &str = "kperf.ctx_switches";
pub const CPU_MIGRATIONS: &str = "kperf.cpu_migrations";
pub const IPC: &str = "kperf.ipc";
pub const CACHE_MISS_RATIO: &str = "kperf.cache_miss_ratio";
pub const BRANCH_MISS_RATIO: &str = "kperf.branch_miss_ratio";
pub const STALLED_FRONTEND_RATIO: &str = "kperf.stalled_frontend_ratio";
pub const STALLED_BACKEND_RATIO: &str = "kperf.stalled_backend_ratio";
pub const SKB_DROPS: &str = "kperf.skb_drops";
pub const SELF_TASK_CLOCK: &str = "kperf.self_task_clock_ms";
pub const SELF_CTX_SWITCHES: &str = "kperf.self_ctx_switches";
pub const SELF_PAGE_FAULTS: &str = "kperf.self_page_faults";
pub const CGROUP_CPU: &str = "kperf.cgroup_cpu_ms";
pub const CGROUP_CTX_SWITCHES: &str = "kperf.cgroup_ctx_switches";
pub const CGROUP_IPC: &str = "kperf.cgroup_ipc";
/// Cgroups in `perf_cgroups` at most (`sensor-linux` `perf::MAX_CGROUPS`).
pub const MAX_CGROUPS: usize = 16;
/// Intervals between tries to open cgroups that were missing.
pub const CGROUP_RETRY_TICKS: u32 = 10;
pub const METRICS: [&str; 14] = [
    STALLED_FRONTEND_RATIO,
    STALLED_BACKEND_RATIO,
    CGROUP_CPU,
    CGROUP_CTX_SWITCHES,
    CGROUP_IPC,
    CTX_SWITCHES,
    CPU_MIGRATIONS,
    IPC,
    CACHE_MISS_RATIO,
    BRANCH_MISS_RATIO,
    SKB_DROPS,
    SELF_TASK_CLOCK,
    SELF_CTX_SWITCHES,
    SELF_PAGE_FAULTS,
];
/// Drop reasons with their own series per interval.
pub const TOP_REASONS: usize = 10;
/// The probe's key telling whether hardware counters run (`sensor-linux` `perf::PMU`).
pub const PMU: &str = "pmu";

/// One probe that reads cumulative named counters: open / closed, its state and last reading.
#[derive(Default)]
pub struct Counted {
    probe: Option<Box<dyn Probe>>,
    options: Option<ProbeOptions>,
    prev: Option<(SystemTime, BTreeMap<String, u64>)>,
    pub state: ProbeState,
    /// Opening failed: a health warning until the next sync.
    open_warning: Option<String>,
    /// The last read failed: a warning until the next read.
    read_warning: Option<String>,
}

impl Counted {
    /// Opens `name` with `options` when wanted (again, for other options), closes it otherwise.
    pub fn sync(
        &mut self,
        host: Option<&dyn ProbeHost>,
        name: &str,
        want: Option<ProbeOptions>,
        now: SystemTime,
    ) {
        self.open_warning = None;
        if self.probe.is_some() && want.as_ref() != self.options.as_ref() {
            self.close();
        }
        let Some(options) = want else {
            self.close();
            return;
        };
        let Some(host) = host else {
            self.close();
            self.state = ProbeState::NoHost;
            return;
        };
        if self.probe.is_some() {
            return;
        }
        match host.open(name, &options) {
            Ok(p) => {
                self.probe = Some(p);
                self.options = Some(options);
                self.state = ProbeState::Loaded;
                self.prev = None;
                let _ = self.take(name, now); // the baseline
            }
            Err(e) => {
                self.open_warning = Some(format!("{name}: {e}"));
                self.state = ProbeState::Failed(e.to_string());
            }
        }
    }

    pub fn close(&mut self) {
        self.probe = None;
        self.options = None;
        self.prev = None;
        self.state = ProbeState::Off;
    }

    /// Health warnings from opening and the last read.
    pub fn warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.open_warning.iter().chain(&self.read_warning).cloned()
    }

    pub fn is_open(&self) -> bool {
        self.probe.is_some()
    }

    /// The options it is open with.
    pub fn options(&self) -> Option<&ProbeOptions> {
        self.options.as_ref()
    }

    /// The last reading (for `pmu`).
    pub fn last(&self) -> Option<&BTreeMap<String, u64>> {
        self.prev.as_ref().map(|(_, c)| c)
    }

    /// The counters before and now and the time between the two reads; none on the first read
    /// after opening.
    pub fn take(&mut self, name: &str, at: SystemTime) -> Option<Change> {
        self.read_warning = None;
        let probe = self.probe.as_mut()?;
        let now = match probe.read() {
            Ok(ProbeReading::Counters(c)) => c,
            Ok(_) => return None,
            Err(e) => {
                self.read_warning = Some(format!("{name}: {e}"));
                return None;
            }
        };
        let (then, before) = self.prev.replace((at, now.clone()))?;
        Some(Change {
            before,
            now,
            elapsed: at.duration_since(then).unwrap_or_default(),
        })
    }
}

/// Two readings of a counter probe.
#[derive(Debug, Clone)]
pub struct Change {
    pub before: BTreeMap<String, u64>,
    pub now: BTreeMap<String, u64>,
    pub elapsed: Duration,
}

/// What the configuration wants of the `perf` probe: `None` for nothing. Cgroups with `cpu`.
pub fn perf_options(
    sched: bool,
    cpu: bool,
    hardware: bool,
    cgroups: &[String],
) -> Option<ProbeOptions> {
    (sched || cpu).then(|| ProbeOptions {
        tgid: None,
        hardware: cpu && hardware,
        cgroups: if cpu { cgroups.to_vec() } else { Vec::new() },
        tracepoints: Vec::new(),
    })
}

/// A `perf_cgroups` entry as written, checked: a path below the cgroup root without `.`, `..`,
/// empty parts or `@`; leading and trailing slashes are dropped.
pub fn cgroup_path(raw: &str) -> Result<String, String> {
    let path = raw.trim_matches('/');
    if path.is_empty()
        || path.contains(scribe_module_api::probe::CGROUP_SEP)
        || path
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(format!(
            "[modules.kperf] perf_cgroups: {raw:?} is not a cgroup path such as \"system.slice/nginx.service\""
        ));
    }
    Ok(path.to_owned())
}

/// The cgroups a reading says couldn't be opened, with a reason for each.
pub fn missing_cgroups(reading: Option<&BTreeMap<String, u64>>) -> Vec<String> {
    let Some(reading) = reading else {
        return Vec::new();
    };
    reading
        .iter()
        .filter_map(|(key, errno)| {
            let path = key.strip_prefix("missing@")?;
            Some(match errno {
                2 => format!(
                    "perf_cgroups: {path} not found under /sys/fs/cgroup (not running yet?)"
                ),
                95 => format!(
                    "perf_cgroups: {path}: this kernel can't count per cgroup (no perf_event \
                     controller on its cgroup hierarchy)"
                ),
                n => format!(
                    "perf_cgroups: {path}: {}",
                    std::io::Error::from_raw_os_error(*n as i32)
                ),
            })
        })
        .collect()
}

/// Per cgroup in one interval: CPU ms per second, context switches per second, IPC with a PMU.
pub fn cgroup_samples(
    before: &BTreeMap<String, u64>,
    now: &BTreeMap<String, u64>,
    elapsed: Duration,
) -> Vec<Sample> {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return Vec::new();
    }
    let paths: std::collections::BTreeSet<&str> = now
        .keys()
        .filter_map(|k| k.split_once(scribe_module_api::probe::CGROUP_SEP))
        .filter(|(event, _)| *event != "missing")
        .map(|(_, path)| path)
        .collect();
    let mut out = Vec::new();
    for path in paths {
        let key = |event: &str| format!("{event}{}{path}", scribe_module_api::probe::CGROUP_SEP);
        let d = |event: &str| delta(before, now, &key(event));
        if let Some(ns) = d("task_clock") {
            out.push(Sample::new(CGROUP_CPU, ns as f64 / 1e6 / secs).with("cgroup", path));
        }
        if let Some(n) = d("ctx_switches") {
            out.push(Sample::new(CGROUP_CTX_SWITCHES, n as f64 / secs).with("cgroup", path));
        }
        if let (Some(i), Some(c)) = (d("instructions"), d("cycles")) {
            if c > 0 {
                out.push(Sample::new(CGROUP_IPC, i as f64 / c as f64).with("cgroup", path));
            }
        }
    }
    out
}

/// The `skb_drop` probe's options when wanted.
pub fn drop_options(net: bool) -> Option<ProbeOptions> {
    net.then(ProbeOptions::default)
}

fn delta(before: &BTreeMap<String, u64>, now: &BTreeMap<String, u64>, key: &str) -> Option<u64> {
    now.get(key)?.checked_sub(*before.get(key)?)
}

/// The `perf` probe's samples for one interval.
pub fn perf_samples(
    before: &BTreeMap<String, u64>,
    now: &BTreeMap<String, u64>,
    elapsed: Duration,
    sched: bool,
    cpu: bool,
) -> Vec<Sample> {
    let mut out = Vec::new();
    let secs = elapsed.as_secs_f64();
    if sched && secs > 0.0 {
        for (name, key) in [
            (CTX_SWITCHES, "ctx_switches"),
            (CPU_MIGRATIONS, "cpu_migrations"),
        ] {
            if let Some(d) = delta(before, now, key) {
                out.push(Sample::new(name, d as f64 / secs));
            }
        }
    }
    if cpu {
        for (name, part, whole) in [
            (IPC, "instructions", "cycles"),
            (CACHE_MISS_RATIO, "cache_misses", "cache_references"),
            (BRANCH_MISS_RATIO, "branch_misses", "branches"),
            (
                STALLED_FRONTEND_RATIO,
                "stalled_frontend",
                "frontend_cycles",
            ),
            (STALLED_BACKEND_RATIO, "stalled_backend", "backend_cycles"),
        ] {
            if let (Some(p), Some(w)) = (delta(before, now, part), delta(before, now, whole)) {
                if w > 0 {
                    out.push(Sample::new(name, p as f64 / w as f64));
                }
            }
        }
    }
    out
}

/// The `skb_drop` probe's samples for one interval: the total and the [`TOP_REASONS`] busiest
/// reasons (ties by name), the rest as `(other)`, per second. Nothing for a reading without
/// change data.
pub fn drop_samples(
    before: &BTreeMap<String, u64>,
    now: &BTreeMap<String, u64>,
    elapsed: Duration,
) -> Vec<Sample> {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return Vec::new();
    }
    let mut reasons: Vec<(&str, u64)> = now
        .iter()
        .filter_map(|(k, n)| {
            // A reason first seen this interval counted from zero.
            let d = n.checked_sub(before.get(k).copied().unwrap_or(0))?;
            (d > 0).then_some((k.as_str(), d))
        })
        .collect();
    let total: u64 = reasons.iter().map(|(_, d)| d).sum();
    let mut out = vec![Sample::new(SKB_DROPS, total as f64 / secs)];
    reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let rest: u64 = reasons.iter().skip(TOP_REASONS).map(|(_, d)| d).sum();
    for (reason, d) in reasons.into_iter().take(TOP_REASONS) {
        out.push(Sample::new(SKB_DROPS, d as f64 / secs).with("reason", reason));
    }
    if rest > 0 {
        out.push(Sample::new(SKB_DROPS, rest as f64 / secs).with("reason", OTHER));
    }
    out
}

/// scribed's own resource use so far (`getrusage(RUSAGE_SELF)`): CPU time, context switches and
/// page faults over all its threads.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SelfUsage {
    pub cpu: Duration,
    pub ctx_switches: u64,
    pub page_faults: u64,
}

/// This process's usage; `None` where the system has no `getrusage` (Windows).
pub fn self_usage() -> Option<SelfUsage> {
    #[cfg(unix)]
    {
        let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: getrusage fills the struct it is given.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: filled by the successful call above.
        let ru = unsafe { ru.assume_init() };
        let tv = |t: libc::timeval| {
            Duration::from_secs(t.tv_sec.max(0) as u64)
                + Duration::from_micros(t.tv_usec.max(0) as u64)
        };
        let n = |v: libc::c_long| v.max(0) as u64;
        Some(SelfUsage {
            cpu: tv(ru.ru_utime) + tv(ru.ru_stime),
            ctx_switches: n(ru.ru_nvcsw) + n(ru.ru_nivcsw),
            page_faults: n(ru.ru_minflt) + n(ru.ru_majflt),
        })
    }
    #[cfg(not(unix))]
    None
}

/// scribed's own cost over one interval.
pub fn self_samples(before: &SelfUsage, now: &SelfUsage, elapsed: Duration) -> Vec<Sample> {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(cpu) = now.cpu.checked_sub(before.cpu) {
        out.push(Sample::new(
            SELF_TASK_CLOCK,
            cpu.as_secs_f64() * 1_000.0 / secs,
        ));
    }
    for (name, a, b) in [
        (SELF_CTX_SWITCHES, before.ctx_switches, now.ctx_switches),
        (SELF_PAGE_FAULTS, before.page_faults, now.page_faults),
    ] {
        if let Some(d) = b.checked_sub(a) {
            out.push(Sample::new(name, d as f64 / secs));
        }
    }
    out
}

/// What `scribe kperf status` says about the PMU: `off` (not wanted), `yes`, `no PMU`, or
/// `unknown` before the first reading.
pub fn pmu_state(perf: &Counted, wanted: bool) -> &'static str {
    if !wanted || !perf.is_open() {
        return "off";
    }
    match perf.last().and_then(|c| c.get(PMU)) {
        Some(1) => "yes",
        Some(_) => "no PMU",
        None => "unknown",
    }
}

/// The probe names, for warnings.
pub const PROBE_NAMES: [&str; 2] = [PERF, SKB_DROP];
