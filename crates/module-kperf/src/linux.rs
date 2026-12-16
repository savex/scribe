//! Linux: `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/dev`, `/proc/loadavg`,
//! `/proc/pressure/cpu`; interface flags from `/sys/class/net/<name>/flags`; `/proc/stat` (CPU),
//! `/proc/vmstat`, `/proc/meminfo`, `/proc/pressure/memory` (memory), `/proc/diskstats` (disks
//! that `/sys/block/<name>/device` shows to be devices). Every file is readable by any user. The
//! parsers take the files' text, so tests run on every system.

use std::collections::HashMap;

use crate::snapshot::{CpuTimes, Disk, FileCache, Interface, Memory, Snapshot};

/// `/proc/diskstats` counts sectors of 512 bytes whatever the disk's own sector size.
const SECTOR: u64 = 512;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;

/// `Prefix.Name → value` from the header / value line pairs of `/proc/net/snmp` and
/// `/proc/net/netstat` (`Tcp: … OutSegs …` then `Tcp: … 1234 …`). Negative values (`MaxConn` is
/// -1) and unreadable ones are left out.
pub fn parse_pairs(text: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let mut lines = text.lines();
    while let (Some(head), Some(values)) = (lines.next(), lines.next()) {
        let (Some((prefix, names)), Some((prefix2, numbers))) =
            (head.split_once(':'), values.split_once(':'))
        else {
            continue;
        };
        if prefix != prefix2 {
            continue; // out of step: a malformed file
        }
        for (name, number) in names.split_whitespace().zip(numbers.split_whitespace()) {
            if let Ok(v) = number.parse::<u64>() {
                out.insert(format!("{prefix}.{name}"), v);
            }
        }
    }
    out
}

/// Interfaces from `/proc/net/dev`, each with `keep(name)` deciding whether it is up and not
/// loopback.
pub fn parse_dev(text: &str, keep: impl Fn(&str) -> bool) -> Vec<Interface> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || name.contains('|') || !keep(name) {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .map(|v| v.parse().unwrap_or(0))
                .collect();
            // receive: bytes packets errs drop fifo frame compressed multicast; transmit: bytes
            // packets errs drop fifo colls carrier compressed
            (f.len() >= 16).then(|| Interface {
                name: name.to_owned(),
                bytes_in: f[0],
                errors_in: f[2],
                drops_in: f[3],
                bytes_out: f[8],
                errors_out: f[10],
                drops_out: Some(f[11]),
            })
        })
        .collect()
}

/// The 1-minute load from `/proc/loadavg`.
pub fn parse_loadavg(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// Busy and total CPU time from the `cpu` line of `/proc/stat` (all CPUs, in ticks): user, nice,
/// system, idle, iowait, irq, softirq, steal. Idle and iowait are not busy; guest time is already
/// in user and nice.
pub fn parse_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    if v.len() < 4 {
        return None;
    }
    let total: u64 = v.iter().sum();
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some(CpuTimes {
        busy: total - idle,
        total,
    })
}

/// `name value` lines (`/proc/vmstat`; `/proc/meminfo` with its `:` and ` kB`).
pub fn parse_table(text: &str) -> HashMap<&str, u64> {
    text.lines()
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let name = parts.next()?.trim_end_matches(':');
            Some((name, parts.next()?.parse().ok()?))
        })
        .collect()
}

/// Faults and swap from `/proc/vmstat` (`pgfault` counts the major ones too), available memory
/// from `/proc/meminfo` (`MemAvailable`, in kB), pressure from `/proc/pressure/memory`.
pub fn memory_from(vmstat: Option<&str>, meminfo: Option<&str>, pressure: Option<&str>) -> Memory {
    let vm = vmstat.map(parse_table).unwrap_or_default();
    let major = vm.get("pgmajfault").copied();
    Memory {
        minor_faults: vm
            .get("pgfault")
            .map(|all| all.saturating_sub(major.unwrap_or(0))),
        major_faults: major,
        swap_in: vm.get("pswpin").copied(),
        swap_out: vm.get("pswpout").copied(),
        pressure: pressure.and_then(parse_pressure),
        available: meminfo
            .map(parse_table)
            .and_then(|m| m.get("MemAvailable").copied())
            .map(|kb| kb * 1024),
    }
}

/// Dirty and writeback page cache from `/proc/meminfo` (kB).
pub fn file_cache_from(meminfo: Option<&str>) -> FileCache {
    let m = meminfo.map(parse_table).unwrap_or_default();
    FileCache {
        dirty: m.get("Dirty").map(|kb| kb * 1024),
        writeback: m.get("Writeback").map(|kb| kb * 1024),
    }
}

/// Disks from `/proc/diskstats` that `keep(name)` takes (whole devices, not partitions or loop
/// devices). Fields after the name: reads, merged, sectors read, ms reading, writes, merged,
/// sectors written, ms writing, in flight, ms busy, …
pub fn parse_diskstats(text: &str, keep: impl Fn(&str) -> bool) -> Vec<Disk> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.nth(2)?;
            if !keep(name) {
                return None;
            }
            let f: Vec<u64> = parts.take(10).map(|v| v.parse().unwrap_or(0)).collect();
            (f.len() == 10).then(|| Disk {
                name: name.to_owned(),
                reads: f[0],
                read_bytes: f[2] * SECTOR,
                writes: f[4],
                write_bytes: f[6] * SECTOR,
                busy_ms: Some(f[9]),
                io_time_us: Some((f[3] + f[7]) * 1000),
            })
        })
        .collect()
}

/// Whether a block device is worth a series: a device (not a partition, device-mapper or md
/// volume, whose I/O its disks count already) and not a loop, RAM or zram device.
pub fn disk_keep(name: &str, is_device: impl Fn(&str) -> bool) -> bool {
    !["loop", "ram", "zram"].iter().any(|p| name.starts_with(p)) && is_device(name)
}

/// `some avg10` from `/proc/pressure/cpu`, in percent.
pub fn parse_pressure(text: &str) -> Option<f64> {
    let some = text.lines().find(|l| l.starts_with("some "))?;
    some.split_whitespace()
        .find_map(|kv| kv.strip_prefix("avg10="))?
        .parse()
        .ok()
}

/// Whether `/sys/class/net/<name>/flags` (`0x1003`) says up and not loopback.
pub fn flags_keep(flags: &str) -> bool {
    let hex = flags.trim().trim_start_matches("0x");
    u32::from_str_radix(hex, 16).is_ok_and(|f| f & IFF_UP != 0 && f & IFF_LOOPBACK == 0)
}

/// The texts of the CPU, memory and disk files (any may be missing), and which disks to keep.
#[derive(Default)]
pub struct SystemFiles<'a> {
    pub stat: Option<&'a str>,
    pub vmstat: Option<&'a str>,
    pub meminfo: Option<&'a str>,
    pub memory_pressure: Option<&'a str>,
    pub diskstats: Option<&'a str>,
}

impl SystemFiles<'_> {
    /// Adds CPU, memory and disks to `snap`.
    pub fn fill(&self, snap: &mut Snapshot, keep_disk: impl Fn(&str) -> bool) {
        snap.cpu = self.stat.and_then(parse_stat);
        snap.mem = memory_from(self.vmstat, self.meminfo, self.memory_pressure);
        snap.file_cache = file_cache_from(self.meminfo);
        snap.disks = self
            .diskstats
            .map(|t| parse_diskstats(t, keep_disk))
            .unwrap_or_default();
    }
}

/// A snapshot from the texts of the network and load files (any of them may be missing).
pub fn snapshot_from(
    snmp: Option<&str>,
    netstat: Option<&str>,
    dev: Option<&str>,
    keep: impl Fn(&str) -> bool,
    loadavg: Option<&str>,
    pressure: Option<&str>,
) -> Snapshot {
    let mut pairs = snmp.map(parse_pairs).unwrap_or_default();
    pairs.extend(netstat.map(parse_pairs).unwrap_or_default());
    let get = |k: &str| pairs.get(k).copied();
    Snapshot {
        tcp_out_segs: get("Tcp.OutSegs"),
        tcp_retrans_segs: get("Tcp.RetransSegs"),
        tcp_connect_fails: get("Tcp.AttemptFails"),
        tcp_resets_out: get("Tcp.OutRsts"),
        tcp_timeouts: get("TcpExt.TCPTimeouts"),
        udp_rcvbuf_errors: get("Udp.RcvbufErrors"),
        interfaces: dev.map(|d| parse_dev(d, keep)).unwrap_or_default(),
        load: loadavg.and_then(parse_loadavg),
        cpu_pressure: pressure.and_then(parse_pressure),
        ..Snapshot::default()
    }
}

/// Read this system's files.
#[cfg(target_os = "linux")]
pub fn read() -> Snapshot {
    let file = |p: &str| std::fs::read_to_string(p).ok();
    let keep = |name: &str| {
        std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .is_ok_and(|f| flags_keep(&f))
    };
    let mut snap = snapshot_from(
        file("/proc/net/snmp").as_deref(),
        file("/proc/net/netstat").as_deref(),
        file("/proc/net/dev").as_deref(),
        keep,
        file("/proc/loadavg").as_deref(),
        file("/proc/pressure/cpu").as_deref(),
    );
    let (stat, vmstat, meminfo, memory_pressure, diskstats) = (
        file("/proc/stat"),
        file("/proc/vmstat"),
        file("/proc/meminfo"),
        file("/proc/pressure/memory"),
        file("/proc/diskstats"),
    );
    SystemFiles {
        stat: stat.as_deref(),
        vmstat: vmstat.as_deref(),
        meminfo: meminfo.as_deref(),
        memory_pressure: memory_pressure.as_deref(),
        diskstats: diskstats.as_deref(),
    }
    .fill(&mut snap, |name| {
        disk_keep(name, |n| {
            std::path::Path::new(&format!("/sys/block/{n}/device")).exists()
        })
    });
    snap
}
