//! One reading of the system's counters, and the samples two readings give.

use std::time::Duration;

/// Cumulative counters and gauges as the OS reports them at one moment. `None`: this system has
/// no such counter (macOS has no "resets sent", Windows no "timeouts").
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub tcp_out_segs: Option<u64>,
    pub tcp_retrans_segs: Option<u64>,
    pub tcp_connect_fails: Option<u64>,
    pub tcp_resets_out: Option<u64>,
    pub tcp_timeouts: Option<u64>,
    pub udp_rcvbuf_errors: Option<u64>,
    /// Interfaces that are up and not loopback, in any order.
    pub interfaces: Vec<Interface>,
    /// One-minute load average.
    pub load: Option<f64>,
    /// Linux PSI `cpu some avg10`, in percent.
    pub cpu_pressure: Option<f64>,
    /// CPU time since boot, all CPUs together (section `cpu`).
    pub cpu: Option<CpuTimes>,
    /// Paging and free memory (section `mem`).
    pub mem: Memory,
    /// Whole disks, in any order (section `disk`).
    pub disks: Vec<Disk>,
    /// Linux page cache waiting to be written (section `fs`).
    pub file_cache: FileCache,
}

/// Page cache not yet on disk, in bytes (Linux `/proc/meminfo` `Dirty`, `Writeback`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileCache {
    pub dirty: Option<u64>,
    pub writeback: Option<u64>,
}

/// Cumulative CPU time in the system's own unit (ticks, 100 ns): only the share matters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimes {
    /// Not idle (I/O wait counts as idle).
    pub busy: u64,
    pub total: u64,
}

/// Cumulative page faults and swapped pages, and the memory available now. `None` where the
/// system has no such value.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Memory {
    /// Faults served without reading from disk.
    pub minor_faults: Option<u64>,
    /// Faults that read a page from disk (or swap).
    pub major_faults: Option<u64>,
    /// Pages read from and written to swap.
    pub swap_in: Option<u64>,
    pub swap_out: Option<u64>,
    /// Linux PSI `memory some avg10`, in percent.
    pub pressure: Option<f64>,
    /// Memory that can be given to programs without swapping, in bytes.
    pub available: Option<u64>,
}

/// One disk's cumulative counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Disk {
    pub name: String,
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    /// Time with at least one I/O in flight, in ms (Linux `io_ticks`).
    pub busy_ms: Option<u64>,
    /// Time the completed reads and writes took together, in µs (for their average).
    pub io_time_us: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub errors_in: u64,
    pub errors_out: u64,
    pub drops_in: u64,
    /// macOS keeps no output drop count.
    pub drops_out: Option<u64>,
}

/// One value for the emitter: `kperf.<name>` with its labels.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: &'static str,
    pub labels: Vec<(&'static str, String)>,
    pub value: f64,
}

impl Sample {
    pub(crate) fn new(name: &'static str, value: f64) -> Self {
        Self {
            name,
            labels: Vec::new(),
            value,
        }
    }

    pub(crate) fn with(mut self, key: &'static str, value: &str) -> Self {
        self.labels.push((key, value.to_owned()));
        self
    }
}

/// Disks with a series at most (spec 12.1: `{disk}`), the busiest by name like interfaces.
pub const MAX_DISKS: usize = 16;

/// Every metric kperf reports in this version, as declared in its manifest.
pub const METRICS: [&str; 25] = [
    "kperf.tcp_out_segs",
    "kperf.tcp_retrans_segs",
    "kperf.tcp_retrans_ratio",
    "kperf.tcp_connect_fails",
    "kperf.tcp_resets_out",
    "kperf.tcp_timeouts",
    "kperf.udp_rcvbuf_errors",
    "kperf.if_bytes_in",
    "kperf.if_bytes_out",
    "kperf.if_errors",
    "kperf.if_drops",
    "kperf.load",
    "kperf.cpu_pressure",
    "kperf.cpu_util",
    "kperf.page_faults",
    "kperf.swap_in",
    "kperf.swap_out",
    "kperf.mem_pressure",
    "kperf.mem_available_mb",
    "kperf.disk_iops",
    "kperf.disk_mb",
    "kperf.disk_util",
    "kperf.io_latency_ms",
    "kperf.dirty_mb",
    "kperf.writeback_mb",
];

/// The interfaces worth a series: some traffic so far, at most `max` of them, by name (so the
/// same ones keep their series from one interval to the next).
pub fn select_interfaces(mut interfaces: Vec<Interface>, max: usize) -> Vec<Interface> {
    interfaces.retain(|i| i.bytes_in > 0 || i.bytes_out > 0);
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces.dedup_by(|a, b| a.name == b.name);
    interfaces.truncate(max);
    interfaces
}

/// The disks worth a series: some I/O so far, at most `max` of them, by name.
pub fn select_disks(mut disks: Vec<Disk>, max: usize) -> Vec<Disk> {
    disks.retain(|d| d.reads > 0 || d.writes > 0);
    disks.sort_by(|a, b| a.name.cmp(&b.name));
    disks.dedup_by(|a, b| a.name == b.name);
    disks.truncate(max);
    disks
}

/// What a section contributes. `net`: TCP, UDP and interface rates; `sched`: load and pressure;
/// `cpu`: CPU use; `mem`: paging and free memory; `disk`: I/O per disk; `fs`: page cache not yet
/// written. `syscalls` and `tracepoints` come from probes only (as do parts of `sched`, `disk`
/// and `fs`, [`crate::events`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Wanted {
    pub net: bool,
    pub sched: bool,
    pub cpu: bool,
    pub mem: bool,
    pub disk: bool,
    pub fs: bool,
    pub syscalls: bool,
    pub tracepoints: bool,
}

impl Wanted {
    /// Adds the section `name` (unknown names add nothing).
    pub fn add(&mut self, name: &str) {
        match name {
            "net" => self.net = true,
            "sched" => self.sched = true,
            "cpu" => self.cpu = true,
            "mem" => self.mem = true,
            "disk" => self.disk = true,
            "fs" => self.fs = true,
            "syscalls" => self.syscalls = true,
            "tracepoints" => self.tracepoints = true,
            _ => {}
        }
    }

    /// Whether section `name` is in.
    pub fn has(self, name: &str) -> bool {
        match name {
            "net" => self.net,
            "sched" => self.sched,
            "cpu" => self.cpu,
            "mem" => self.mem,
            "disk" => self.disk,
            "fs" => self.fs,
            "syscalls" => self.syscalls,
            "tracepoints" => self.tracepoints,
            _ => false,
        }
    }

    pub fn any(self) -> bool {
        self.net
            || self.sched
            || self.cpu
            || self.mem
            || self.disk
            || self.fs
            || self.syscalls
            || self.tracepoints
    }

    /// Sections in either.
    pub fn or(self, other: Self) -> Self {
        Self {
            net: self.net || other.net,
            sched: self.sched || other.sched,
            cpu: self.cpu || other.cpu,
            mem: self.mem || other.mem,
            disk: self.disk || other.disk,
            fs: self.fs || other.fs,
            syscalls: self.syscalls || other.syscalls,
            tracepoints: self.tracepoints || other.tracepoints,
        }
    }
}

/// Samples for the interval between `prev` and `cur`: counters as rates per second, gauges as
/// read. A counter that went backwards (reset, or a 32-bit counter that wrapped) gives no sample
/// this time; one missing from either reading neither.
pub fn samples(prev: &Snapshot, cur: &Snapshot, elapsed: Duration, wanted: Wanted) -> Vec<Sample> {
    let mut out = Vec::new();
    let secs = elapsed.as_secs_f64();
    let rate = |a: Option<u64>, b: Option<u64>| -> Option<f64> {
        let d = b?.checked_sub(a?)?;
        (secs > 0.0).then_some(d as f64 / secs)
    };
    if wanted.net {
        let counters = [
            ("kperf.tcp_out_segs", prev.tcp_out_segs, cur.tcp_out_segs),
            (
                "kperf.tcp_retrans_segs",
                prev.tcp_retrans_segs,
                cur.tcp_retrans_segs,
            ),
            (
                "kperf.tcp_connect_fails",
                prev.tcp_connect_fails,
                cur.tcp_connect_fails,
            ),
            (
                "kperf.tcp_resets_out",
                prev.tcp_resets_out,
                cur.tcp_resets_out,
            ),
            ("kperf.tcp_timeouts", prev.tcp_timeouts, cur.tcp_timeouts),
            (
                "kperf.udp_rcvbuf_errors",
                prev.udp_rcvbuf_errors,
                cur.udp_rcvbuf_errors,
            ),
        ];
        for (name, a, b) in counters {
            if let Some(v) = rate(a, b) {
                out.push(Sample::new(name, v));
            }
        }
        let sent = cur
            .tcp_out_segs
            .zip(prev.tcp_out_segs)
            .and_then(|(b, a)| b.checked_sub(a));
        let resent = cur
            .tcp_retrans_segs
            .zip(prev.tcp_retrans_segs)
            .and_then(|(b, a)| b.checked_sub(a));
        if let (Some(sent), Some(resent)) = (sent, resent) {
            if sent > 0 {
                out.push(Sample::new(
                    "kperf.tcp_retrans_ratio",
                    (resent as f64 / sent as f64).min(1.0),
                ));
            }
        }
        for now in &cur.interfaces {
            let Some(before) = prev.interfaces.iter().find(|i| i.name == now.name) else {
                continue; // new this interval: its first rate comes next time
            };
            let iface = now.name.as_str();
            let pairs = [
                ("kperf.if_bytes_in", None, before.bytes_in, now.bytes_in),
                ("kperf.if_bytes_out", None, before.bytes_out, now.bytes_out),
                (
                    "kperf.if_errors",
                    Some("in"),
                    before.errors_in,
                    now.errors_in,
                ),
                (
                    "kperf.if_errors",
                    Some("out"),
                    before.errors_out,
                    now.errors_out,
                ),
                ("kperf.if_drops", Some("in"), before.drops_in, now.drops_in),
            ];
            for (name, dir, a, b) in pairs {
                if let Some(v) = rate(Some(a), Some(b)) {
                    let s = Sample::new(name, v).with("iface", iface);
                    out.push(match dir {
                        Some(d) => s.with("dir", d),
                        None => s,
                    });
                }
            }
            if let Some(v) = rate(before.drops_out, now.drops_out) {
                out.push(
                    Sample::new("kperf.if_drops", v)
                        .with("iface", iface)
                        .with("dir", "out"),
                );
            }
        }
    }
    if wanted.sched {
        if let Some(v) = cur.load {
            out.push(Sample::new("kperf.load", v));
        }
        if let Some(v) = cur.cpu_pressure {
            out.push(Sample::new("kperf.cpu_pressure", v));
        }
    }
    if wanted.cpu {
        if let (Some(a), Some(b)) = (prev.cpu, cur.cpu) {
            if let (Some(busy), Some(total)) =
                (b.busy.checked_sub(a.busy), b.total.checked_sub(a.total))
            {
                if total > 0 {
                    let share = (busy as f64 / total as f64).min(1.0);
                    out.push(Sample::new("kperf.cpu_util", share * 100.0));
                }
            }
        }
    }
    if wanted.mem {
        let (a, b) = (&prev.mem, &cur.mem);
        for (kind, x, y) in [
            ("minor", a.minor_faults, b.minor_faults),
            ("major", a.major_faults, b.major_faults),
        ] {
            if let Some(v) = rate(x, y) {
                out.push(Sample::new("kperf.page_faults", v).with("kind", kind));
            }
        }
        if let Some(v) = rate(a.swap_in, b.swap_in) {
            out.push(Sample::new("kperf.swap_in", v));
        }
        if let Some(v) = rate(a.swap_out, b.swap_out) {
            out.push(Sample::new("kperf.swap_out", v));
        }
        if let Some(v) = b.pressure {
            out.push(Sample::new("kperf.mem_pressure", v));
        }
        if let Some(v) = b.available {
            out.push(Sample::new("kperf.mem_available_mb", v as f64 / MB));
        }
    }
    if wanted.fs {
        for (name, v) in [
            ("kperf.dirty_mb", cur.file_cache.dirty),
            ("kperf.writeback_mb", cur.file_cache.writeback),
        ] {
            if let Some(v) = v {
                out.push(Sample::new(name, v as f64 / MB));
            }
        }
    }
    if wanted.disk {
        for now in &cur.disks {
            let Some(before) = prev.disks.iter().find(|d| d.name == now.name) else {
                continue;
            };
            out.extend(disk_samples(before, now, secs));
        }
    }
    out
}

/// Bytes in a megabyte (MB as disks and `free` count them: 2^20).
const MB: f64 = 1_048_576.0;

/// One disk's samples over `secs`: operations and MB per second each way, how busy it was, and
/// the average time an operation took.
fn disk_samples(before: &Disk, now: &Disk, secs: f64) -> Vec<Sample> {
    let mut out = Vec::new();
    if secs <= 0.0 {
        return out;
    }
    let disk = now.name.as_str();
    let d = |a: u64, b: u64| b.checked_sub(a);
    let ops = [
        (
            "read",
            d(before.reads, now.reads),
            d(before.read_bytes, now.read_bytes),
        ),
        (
            "write",
            d(before.writes, now.writes),
            d(before.write_bytes, now.write_bytes),
        ),
    ];
    for (dir, n, bytes) in ops {
        if let Some(n) = n {
            out.push(
                Sample::new("kperf.disk_iops", n as f64 / secs)
                    .with("disk", disk)
                    .with("dir", dir),
            );
        }
        if let Some(b) = bytes {
            out.push(
                Sample::new("kperf.disk_mb", b as f64 / MB / secs)
                    .with("disk", disk)
                    .with("dir", dir),
            );
        }
    }
    if let Some(ms) = before.busy_ms.zip(now.busy_ms).and_then(|(a, b)| d(a, b)) {
        let share = (ms as f64 / 1000.0 / secs).min(1.0);
        out.push(Sample::new("kperf.disk_util", share * 100.0).with("disk", disk));
    }
    let done = d(before.reads + before.writes, now.reads + now.writes);
    let took = before
        .io_time_us
        .zip(now.io_time_us)
        .and_then(|(a, b)| d(a, b));
    if let (Some(n), Some(us)) = (done, took) {
        if n > 0 {
            out.push(
                Sample::new("kperf.io_latency_ms", us as f64 / 1000.0 / n as f64)
                    .with("disk", disk)
                    .with("stat", "avg"),
            );
        }
    }
    out
}
