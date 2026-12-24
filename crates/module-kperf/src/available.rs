//! Which metrics a section's live view can give on this system with this configuration, so an
//! interface can list every value before the first one is in (`details.metrics`; spec 12.4).
//! Values that depend on the hardware or on what happens (stalled cycles, `(other)`) are not
//! listed: they are shown once seen.

use std::collections::BTreeMap;

/// The live view that adds the last interval's values to the sections asked for with it: what
/// kperf only makes once an interval (per-host times, run-queue latency). Only viewers ask for
/// it; captures don't, so they never store a value twice.
pub const INTERVAL_VIEW: &str = "interval";

/// What decides which metrics there are.
#[derive(Debug, Clone, Copy, Default)]
pub struct System {
    pub linux: bool,
    pub macos: bool,
    pub windows: bool,
    /// `hosts = true`: per-host values.
    pub hosts: bool,
    /// `perf = true`.
    pub perf: bool,
    /// Hardware counters are wanted and not known to be missing.
    pub hardware: bool,
    /// Cgroups are listed in `perf_cgroups`.
    pub cgroups: bool,
    /// `sched = "log"`: the run-queue probe runs.
    pub runq: bool,
    /// The kernel probes of `sched` and `disk` open for a live view.
    pub sched_probe: bool,
    pub disk_probe: bool,
}

/// The metrics of each section, without the `kperf.` prefix.
pub fn metrics(s: System) -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut out: BTreeMap<&'static str, Vec<&'static str>> = BTreeMap::new();
    let mut add = |section, there: bool, names: &[&'static str]| {
        let list = out.entry(section).or_default();
        if there {
            list.extend(names);
        }
    };
    add(
        "net",
        true,
        &[
            "tcp_out_segs",
            "tcp_retrans_segs",
            "tcp_retrans_ratio",
            "tcp_connect_fails",
            "udp_rcvbuf_errors",
            "if_bytes_in",
            "if_bytes_out",
            "if_errors",
            "if_drops",
        ],
    );
    add("net", !s.macos, &["tcp_resets_out"]);
    add("net", !s.windows, &["tcp_timeouts"]);
    add("net", s.linux && s.perf, &["skb_drops"]);
    add("net", s.hosts, &["connect_rtt_ms", "dns_ms"]);
    add("net", s.hosts && s.linux, &["srtt_ms"]);
    add("net", s.hosts && (s.linux || s.windows), &["retrans"]);
    add("sched", true, &["load"]);
    add("sched", s.linux, &["cpu_pressure"]);
    add("sched", s.linux && s.runq, &["runq_latency_us"]);
    add(
        "sched",
        s.linux && s.perf,
        &["ctx_switches", "cpu_migrations"],
    );
    add("sched", s.sched_probe, &["execs", "forks", "signals"]);
    add("cpu", true, &["cpu_util"]);
    add(
        "cpu",
        s.linux && s.perf && s.hardware,
        &["ipc", "cache_miss_ratio", "branch_miss_ratio"],
    );
    add(
        "cpu",
        s.linux && s.perf && s.cgroups,
        &["cgroup_cpu_ms", "cgroup_ctx_switches"],
    );
    add(
        "mem",
        true,
        &["page_faults", "swap_in", "swap_out", "mem_available_mb"],
    );
    add("mem", s.linux, &["mem_pressure"]);
    add("disk", true, &["disk_iops", "disk_mb", "io_latency_ms"]);
    add("disk", s.linux, &["disk_util"]);
    add("disk", s.disk_probe, &["io_latency_us", "io_size_kb"]);
    add(
        "fs",
        s.linux,
        &["dirty_mb", "writeback_mb", "opens", "open_errors"],
    );
    add("syscalls", s.linux, &["syscalls", "syscall_error_ratio"]);
    add("tracepoints", s.linux, &["tracepoint"]);
    out
}
