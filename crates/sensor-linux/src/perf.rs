//! kperf's perf counters (kperf spec 2.4) and drop-reason names: `perf_event_open` in counting
//! mode only (no sampling, no ring buffers), system-wide, one group per CPU, opened on the
//! privileged side (it needs `CAP_PERFMON`) and read by the module without privileges.
//!
//! Groups: software (`ctx_switches`, `cpu_migrations`), and with hardware wanted and a PMU
//! present, three pairs (`cycles` / `instructions`, `cache_references` / `cache_misses`,
//! `branches` / `branch_misses`): pairs rather than one group of six, so each fits the PMU's
//! counters and its ratio is measured over the same time. Two more pairs count the cycles stalled
//! in the front end and the back end (`stalled_frontend` / `stalled_backend`, each with its own
//! `cycles`); many PMUs have no such events (most Intel CPUs), so each opens only where it can and
//! its absence changes nothing else. What each reading adds is scaled by the `time_enabled /
//! time_running` of its own span (multiplexing), not the cumulative factor; a group that ran under
//! 10 % of the span on any CPU gives no values in that reading, and the span carries over.
//!
//! Decoding, scaling and the CPU list build on every system, so their tests run anywhere; the
//! syscalls are Linux only.

use std::collections::BTreeMap;

/// `PERF_TYPE_HARDWARE`, `PERF_TYPE_SOFTWARE`, `PERF_TYPE_TRACEPOINT`.
pub const TYPE_HARDWARE: u32 = 0;
pub const TYPE_SOFTWARE: u32 = 1;
pub const TYPE_TRACEPOINT: u32 = 2;
/// Tracepoints the `tracepoints` probe counts at most.
pub const MAX_TRACEPOINTS: usize = 32;
/// Where tracefs is mounted, in the order tried.
pub const TRACEFS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
/// `PERF_ATTR_SIZE_VER1`: up to `config2`.
pub const ATTR_SIZE: usize = 72;
/// `PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING | PERF_FORMAT_GROUP`.
pub const READ_FORMAT: u64 = 1 | 2 | 8;
/// A group that ran less than this share of the time it was enabled gives no values.
pub const MIN_RUNNING: f64 = 0.1;

/// The groups: each a list of (name, type, config); the first is the leader.
pub const SOFTWARE: &[(&str, u32, u64)] = &[
    ("ctx_switches", TYPE_SOFTWARE, 3), // PERF_COUNT_SW_CONTEXT_SWITCHES
    ("cpu_migrations", TYPE_SOFTWARE, 4), // PERF_COUNT_SW_CPU_MIGRATIONS
];
pub const HARDWARE: &[&[(&str, u32, u64)]] = &[
    &[
        ("cycles", TYPE_HARDWARE, 0),       // PERF_COUNT_HW_CPU_CYCLES
        ("instructions", TYPE_HARDWARE, 1), // PERF_COUNT_HW_INSTRUCTIONS
    ],
    &[
        ("cache_references", TYPE_HARDWARE, 2),
        ("cache_misses", TYPE_HARDWARE, 3),
    ],
    &[
        ("branches", TYPE_HARDWARE, 4),
        ("branch_misses", TYPE_HARDWARE, 5),
    ],
];
/// Hardware pairs opened where the PMU has them, each on its own: stalled cycles against cycles.
pub const STALLS: &[&[(&str, u32, u64)]] = &[
    &[
        ("frontend_cycles", TYPE_HARDWARE, 0),
        ("stalled_frontend", TYPE_HARDWARE, 7), // PERF_COUNT_HW_STALLED_CYCLES_FRONTEND
    ],
    &[
        ("backend_cycles", TYPE_HARDWARE, 0),
        ("stalled_backend", TYPE_HARDWARE, 8), // PERF_COUNT_HW_STALLED_CYCLES_BACKEND
    ],
];
/// Per cgroup: CPU time (ns) and context switches; with a PMU also [`HARDWARE`]'s first pair.
pub const CGROUP_SOFTWARE: &[(&str, u32, u64)] = &[
    ("task_clock", TYPE_SOFTWARE, 1),   // PERF_COUNT_SW_TASK_CLOCK
    ("ctx_switches", TYPE_SOFTWARE, 3), // PERF_COUNT_SW_CONTEXT_SWITCHES
];
/// Cgroups counted at most.
pub const MAX_CGROUPS: usize = 16;

/// `<event>@<cgroup>` for a cgroup's counter; the event alone system-wide.
pub fn counter_key(event: &str, cgroup: Option<&str>) -> String {
    match cgroup {
        Some(path) => format!("{event}{}{path}", scribe_module_api::probe::CGROUP_SEP),
        None => event.to_owned(),
    }
}

/// The directories to try for a cgroup path: cgroup v2's unified tree, then v1's `perf_event`
/// hierarchy. `None` for a path that leaves the tree (`..`) or is empty.
pub fn cgroup_dirs(path: &str) -> Option<[String; 2]> {
    let path = path.trim_matches('/');
    if path.is_empty()
        || path
            .split('/')
            .any(|p| p == ".." || p == "." || p.is_empty())
    {
        return None;
    }
    Some([
        format!("/sys/fs/cgroup/{path}"),
        format!("/sys/fs/cgroup/perf_event/{path}"),
    ])
}

/// `missing@<path>`'s value for a cgroup that exists but this kernel can't count per cgroup
/// (`EOPNOTSUPP`).
pub const CGROUP_UNSUPPORTED: u64 = 95;

/// The key telling whether hardware counters run (1) or the machine has no PMU (0); only in
/// readings of a probe opened with hardware wanted.
pub const PMU: &str = "pmu";

/// A tracepoint name as `<subsystem>:<name>`, both parts lower-case letters, digits and `_`:
/// its two parts, else `None` (so a name can't reach outside tracefs' `events/`).
pub fn tracepoint_parts(name: &str) -> Option<(&str, &str)> {
    let (sys, event) = name.split_once(':')?;
    let ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 64
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    (ok(sys) && ok(event)).then_some((sys, event))
}

/// The `tracepoints` probe's key for a tracepoint that couldn't be opened.
pub fn tracepoint_missing(name: &str) -> String {
    format!("missing/{name}")
}

/// `struct perf_event_attr` (first [`ATTR_SIZE`] bytes) counting one event; `exclude_hv`.
pub fn attr(kind: u32, config: u64) -> [u8; ATTR_SIZE] {
    let mut a = [0u8; ATTR_SIZE];
    a[0..4].copy_from_slice(&kind.to_ne_bytes());
    a[4..8].copy_from_slice(&(ATTR_SIZE as u32).to_ne_bytes());
    a[8..16].copy_from_slice(&config.to_ne_bytes());
    // sample_period (16), sample_type (24): 0, counting only.
    a[32..40].copy_from_slice(&READ_FORMAT.to_ne_bytes());
    let exclude_hv: u64 = 1 << 6;
    a[40..48].copy_from_slice(&exclude_hv.to_ne_bytes());
    a
}

/// One `read` of a group leader with [`READ_FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRead {
    pub enabled: u64,
    pub running: u64,
    pub values: Vec<u64>,
}

/// `{ nr, time_enabled, time_running, values[nr] }`; `None` when short.
pub fn decode_group(bytes: &[u8]) -> Option<GroupRead> {
    let (words, _) = bytes.as_chunks::<8>();
    let word = |i: usize| words.get(i).map(|w| u64::from_ne_bytes(*w));
    let nr = usize::try_from(word(0)?).ok()?;
    let values = (0..nr).map(|i| word(3 + i)).collect::<Option<Vec<_>>>()?;
    Some(GroupRead {
        enabled: word(1)?,
        running: word(2)?,
        values,
    })
}

/// One CPU's group, scaled reading by reading: each reading adds what was counted since the
/// previous one, scaled by that span's own `time_enabled / time_running`. Scaling the cumulative
/// counts by the cumulative factor instead re-scales the whole history whenever multiplexing
/// starts or stops, and pulls every interval's ratios towards it (found on a hybrid
/// i9-14900KF, 2026-12-18: IPC 12 % low, the cache-miss ratio 86 % low while another program held
/// counters).
#[derive(Debug, Clone, Default)]
pub struct Scaled {
    last: Option<GroupRead>,
    totals: Vec<u64>,
}

impl Scaled {
    /// The running totals after `read`; `None` when the group ran under [`MIN_RUNNING`] of the
    /// span since the last accepted reading (that span then carries over into the next one, so
    /// nothing is lost). A span never enabled adds its counts unscaled (zeros).
    pub fn update(&mut self, read: &GroupRead) -> Option<&[u64]> {
        let (enabled, running, values) = match &self.last {
            Some(last) if last.values.len() == read.values.len() => (
                read.enabled.saturating_sub(last.enabled),
                read.running.saturating_sub(last.running),
                read.values
                    .iter()
                    .zip(&last.values)
                    .map(|(now, before)| now.saturating_sub(*before))
                    .collect::<Vec<_>>(),
            ),
            _ => (read.enabled, read.running, read.values.clone()),
        };
        let factor = if enabled == 0 {
            1.0
        } else if running == 0 || (running as f64) < MIN_RUNNING * enabled as f64 {
            return None;
        } else {
            enabled as f64 / running as f64
        };
        if self.totals.len() != values.len() {
            self.totals = vec![0; values.len()];
        }
        for (total, v) in self.totals.iter_mut().zip(values) {
            *total = total.saturating_add((v as f64 * factor).round() as u64);
        }
        self.last = Some(read.clone());
        Some(&self.totals)
    }
}

/// Adds one CPU's scaled totals (from [`Scaled::update`]) per CPU of `group` into `out`: nothing
/// for the whole group when any CPU's are missing, so a cumulative sum never mixes CPUs in and
/// out.
pub fn add_group(
    out: &mut BTreeMap<String, u64>,
    group: &[(&str, u32, u64)],
    per_cpu: &[Option<Vec<u64>>],
) {
    let mut sums = vec![0u64; group.len()];
    for values in per_cpu {
        let Some(values) = values else {
            return;
        };
        if values.len() != group.len() {
            return;
        }
        for (sum, v) in sums.iter_mut().zip(values) {
            *sum = sum.saturating_add(*v);
        }
    }
    for ((name, _, _), sum) in group.iter().zip(sums) {
        out.insert((*name).to_owned(), sum);
    }
}

/// CPUs in a `/sys/devices/system/cpu/online` list such as `0-3,6,8-9`.
pub fn parse_cpu_list(text: &str) -> Vec<u32> {
    let mut cpus = Vec::new();
    for part in text.trim().split(',').filter(|p| !p.is_empty()) {
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        if let (Ok(from), Ok(to)) = (from.trim().parse::<u32>(), to.trim().parse::<u32>()) {
            if to >= from && to - from < 4096 {
                cpus.extend(from..=to);
            }
        }
    }
    cpus
}

/// The refusal when `perf_event_open` is denied (kperf spec 11.1).
pub fn denied(paranoid: Option<i32>) -> String {
    match paranoid {
        Some(level) if level > 2 => format!(
            "perf counters are blocked by `kernel.perf_event_paranoid = {level}` on this kernel; \
             set it to 2 (`sysctl kernel.perf_event_paranoid=2`, persistent in /etc/sysctl.d/) or \
             leave perf = false"
        ),
        _ => "perf counters were refused: scribed needs CAP_PERFMON for them (kept by the \
              capability keeper when scribed starts as root)"
            .to_owned(),
    }
}

/// A drop reason's name as the kernel spells it, made short: `SKB_DROP_REASON_NO_SOCKET` →
/// `no_socket`.
pub fn reason_name(raw: &str) -> String {
    raw.strip_prefix("SKB_DROP_REASON_")
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

/// The drop counts by name: `names[i]` for slot `i` (from the kernel's BTF), else `reason_<i>`;
/// the last two slots are `other` and [`scribe_module_api::probe::DROP_UNKNOWN`]. Zero counts are
/// left out.
pub fn drop_counters(slots: &[u64], names: &BTreeMap<u32, String>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (i, n) in slots.iter().enumerate() {
        if *n == 0 {
            continue;
        }
        let name = match i {
            DROP_OTHER => "other".to_owned(),
            DROP_UNKNOWN => scribe_module_api::probe::DROP_UNKNOWN.to_owned(),
            _ => names
                .get(&(i as u32))
                .cloned()
                .unwrap_or_else(|| format!("reason_{i}")),
        };
        *out.entry(name).or_insert(0) += n;
    }
    out
}

/// `KPERF_DROP_SLOTS`, `KPERF_DROP_OTHER`, `KPERF_DROP_UNKNOWN`.
pub const DROP_SLOTS: usize = 256;
pub const DROP_OTHER: usize = 254;
pub const DROP_UNKNOWN: usize = 255;
/// `sizeof(struct kperf_drops)`.
pub const DROPS_SIZE: usize = DROP_SLOTS * 8;

/// The per-CPU arrays of `skb_drops` summed over CPUs.
pub fn sum_drops(region: &[u8]) -> Vec<u64> {
    let mut total = vec![0u64; DROP_SLOTS];
    let (cpus, _) = region.as_chunks::<DROPS_SIZE>();
    for cpu in cpus {
        let (words, _) = cpu.as_chunks::<8>();
        for (slot, bytes) in total.iter_mut().zip(words) {
            *slot += u64::from_ne_bytes(*bytes);
        }
    }
    total
}

#[cfg(target_os = "linux")]
pub use linux::{drop_reason_names, open_counters, open_tracepoints, PerfCounters, Tracepoints};

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::*;

    const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
    const PERF_FLAG_PID_CGROUP: libc::c_ulong = 4;

    /// Who to count: everything on the CPU, or one cgroup (its directory) there.
    #[derive(Clone, Copy)]
    enum Target<'a> {
        System,
        Cgroup(&'a std::fs::File),
    }

    fn open(
        kind: u32,
        config: u64,
        target: Target<'_>,
        cpu: u32,
        group: Option<&OwnedFd>,
    ) -> std::io::Result<OwnedFd> {
        let a = attr(kind, config);
        let group_fd = group.map_or(-1, |g| g.as_raw_fd());
        let (pid, flags) = match target {
            Target::System => (-1, PERF_FLAG_FD_CLOEXEC),
            Target::Cgroup(dir) => (dir.as_raw_fd(), PERF_FLAG_FD_CLOEXEC | PERF_FLAG_PID_CGROUP),
        };
        // SAFETY: `a` is a valid perf_event_attr of the size it states; the kernel only reads it.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                a.as_ptr(),
                pid as libc::pid_t,
                cpu as libc::c_int,
                group_fd as libc::c_int,
                flags,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor the kernel just returned.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    }

    /// One group on one CPU: the leader first.
    fn open_group(
        group: &[(&str, u32, u64)],
        target: Target<'_>,
        cpu: u32,
    ) -> std::io::Result<Vec<OwnedFd>> {
        let mut fds: Vec<OwnedFd> = Vec::new();
        for (_, kind, config) in group {
            let fd = open(*kind, *config, target, cpu, fds.first())?;
            fds.push(fd);
        }
        Ok(fds)
    }

    /// One group on every CPU.
    fn open_everywhere(
        group: &[(&str, u32, u64)],
        target: Target<'_>,
        cpus: &[u32],
    ) -> std::io::Result<Vec<Vec<OwnedFd>>> {
        cpus.iter()
            .map(|&cpu| open_group(group, target, cpu))
            .collect()
    }

    fn paranoid() -> Option<i32> {
        std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// One group of events on every CPU, for the system or one cgroup.
    struct Set {
        events: &'static [(&'static str, u32, u64)],
        cgroup: Option<String>,
        per_cpu: Vec<Vec<OwnedFd>>,
        scaled: Vec<Scaled>,
    }

    impl Set {
        fn new(
            events: &'static [(&'static str, u32, u64)],
            cgroup: Option<String>,
            per_cpu: Vec<Vec<OwnedFd>>,
        ) -> Set {
            let scaled = vec![Scaled::default(); per_cpu.len()];
            Set {
                events,
                cgroup,
                per_cpu,
                scaled,
            }
        }
    }

    /// The counters of every online CPU.
    pub struct PerfCounters {
        sets: Vec<Set>,
        hardware: Option<bool>,
        /// Cgroups that couldn't be opened, with the OS error number.
        missing: Vec<(String, i32)>,
    }

    /// Opens the counters (privileged side). Software counters must open, else the reason;
    /// hardware ones only where the machine has a PMU (`hardware` wanted); each of `cgroups`
    /// that exists (at most [`MAX_CGROUPS`]).
    pub fn open_counters(hardware: bool, cgroups: &[String]) -> Result<PerfCounters, String> {
        let cpus = std::fs::read_to_string("/sys/devices/system/cpu/online")
            .map(|t| parse_cpu_list(&t))
            .unwrap_or_default();
        if cpus.is_empty() {
            return Err("perf: no online CPUs listed in /sys/devices/system/cpu/online".into());
        }
        let mut sets = Vec::new();
        match open_everywhere(SOFTWARE, Target::System, &cpus) {
            Ok(per_cpu) => sets.push(Set::new(SOFTWARE, None, per_cpu)),
            Err(e)
                if e.raw_os_error() == Some(libc::EACCES)
                    || e.raw_os_error() == Some(libc::EPERM) =>
            {
                return Err(denied(paranoid()));
            }
            Err(e) => return Err(format!("perf: software counters: {e}")),
        }
        let mut pmu = None;
        if hardware {
            // No PMU (ENOENT, EOPNOTSUPP), or a PMU too small for a pair: no hardware at all.
            let opened: std::io::Result<Vec<Set>> = HARDWARE
                .iter()
                .map(|group| {
                    Ok(Set::new(
                        group,
                        None,
                        open_everywhere(group, Target::System, &cpus)?,
                    ))
                })
                .collect();
            pmu = Some(match opened {
                Ok(hw) => {
                    sets.extend(hw);
                    // Optional: a PMU without stall events still counts the rest.
                    for group in STALLS {
                        if let Ok(per_cpu) = open_everywhere(group, Target::System, &cpus) {
                            sets.push(Set::new(group, None, per_cpu));
                        }
                    }
                    true
                }
                Err(_) => false,
            });
        }
        let mut missing = Vec::new();
        for path in cgroups.iter().take(MAX_CGROUPS) {
            let Some(dirs) = cgroup_dirs(path) else {
                missing.push((path.clone(), libc::EINVAL));
                continue;
            };
            let dir = dirs.iter().find_map(|d| std::fs::File::open(d).ok());
            let Some(dir) = dir else {
                missing.push((path.clone(), libc::ENOENT));
                continue;
            };
            let mut groups = vec![CGROUP_SOFTWARE];
            if pmu == Some(true) {
                groups.push(HARDWARE[0]);
            }
            for group in groups {
                match open_everywhere(group, Target::Cgroup(&dir), &cpus) {
                    Ok(per_cpu) => sets.push(Set::new(
                        group,
                        Some(path.trim_matches('/').to_owned()),
                        per_cpu,
                    )),
                    Err(e) => {
                        // ENOENT for a directory that exists: the kernel finds no perf_event
                        // controller on this cgroup's hierarchy (not built in, or not enabled
                        // there).
                        let errno = match e.raw_os_error() {
                            Some(libc::ENOENT) => libc::EOPNOTSUPP,
                            other => other.unwrap_or(libc::EIO),
                        };
                        missing.push((path.clone(), errno));
                        break;
                    }
                }
            }
            // The counters hold the cgroup; its directory can close.
        }
        Ok(PerfCounters {
            sets,
            hardware: pmu,
            missing,
        })
    }

    impl PerfCounters {
        /// Every set's scaled sums over the CPUs, cgroup counters as `<event>@<path>`, plus
        /// [`PMU`] with hardware wanted and `missing@<path>` per cgroup not counted.
        pub fn read(&mut self) -> BTreeMap<String, u64> {
            let mut out = BTreeMap::new();
            for set in &mut self.sets {
                let n = set.events.len();
                let values: Vec<Option<Vec<u64>>> = set
                    .per_cpu
                    .iter()
                    .zip(set.scaled.iter_mut())
                    .map(|(fds, scaled)| {
                        read_group(&fds[0], n).and_then(|r| scaled.update(&r).map(<[u64]>::to_vec))
                    })
                    .collect();
                let mut sums = BTreeMap::new();
                add_group(&mut sums, set.events, &values);
                for (event, v) in sums {
                    out.insert(counter_key(&event, set.cgroup.as_deref()), v);
                }
            }
            if let Some(pmu) = self.hardware {
                out.insert(PMU.to_owned(), u64::from(pmu));
            }
            for (path, errno) in &self.missing {
                out.insert(counter_key("missing", Some(path)), *errno as u64);
            }
            out
        }
    }

    /// Tracepoints counted on every online CPU (the `tracepoints` probe).
    pub struct Tracepoints {
        counted: Vec<(String, u64, Vec<OwnedFd>, Vec<Scaled>)>,
        missing: Vec<(String, i32)>,
    }

    /// A tracepoint's id from tracefs (readable by root only on most systems).
    fn tracepoint_id(sys: &str, event: &str) -> std::io::Result<u64> {
        let mut last = std::io::Error::from_raw_os_error(libc::ENOENT);
        for root in TRACEFS {
            match std::fs::read_to_string(format!("{root}/events/{sys}/{event}/id")) {
                Ok(text) => {
                    return text
                        .trim()
                        .parse()
                        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Opens each of `names` (`<subsystem>:<name>`, at most [`MAX_TRACEPOINTS`]) counting on
    /// every online CPU. One that doesn't exist or can't be opened is listed as missing; perf
    /// refused altogether is an error.
    pub fn open_tracepoints(names: &[String]) -> Result<Tracepoints, String> {
        let cpus = std::fs::read_to_string("/sys/devices/system/cpu/online")
            .map(|t| parse_cpu_list(&t))
            .unwrap_or_default();
        if cpus.is_empty() {
            return Err("perf: no online CPUs listed in /sys/devices/system/cpu/online".into());
        }
        let mut out = Tracepoints {
            counted: Vec::new(),
            missing: Vec::new(),
        };
        for name in names.iter().take(MAX_TRACEPOINTS) {
            let Some((sys, event)) = tracepoint_parts(name) else {
                out.missing.push((name.clone(), libc::EINVAL));
                continue;
            };
            let id = match tracepoint_id(sys, event) {
                Ok(id) => id,
                Err(e) => {
                    out.missing
                        .push((name.clone(), e.raw_os_error().unwrap_or(libc::EIO)));
                    continue;
                }
            };
            let opened: std::io::Result<Vec<OwnedFd>> = cpus
                .iter()
                .map(|&cpu| open(TYPE_TRACEPOINT, id, Target::System, cpu, None))
                .collect();
            match opened {
                Ok(fds) => {
                    let scaled = vec![Scaled::default(); fds.len()];
                    out.counted.push((name.clone(), id, fds, scaled));
                }
                Err(e)
                    if e.raw_os_error() == Some(libc::EACCES)
                        || e.raw_os_error() == Some(libc::EPERM) =>
                {
                    return Err(denied(paranoid()));
                }
                Err(e) => out
                    .missing
                    .push((name.clone(), e.raw_os_error().unwrap_or(libc::EIO))),
            }
        }
        Ok(out)
    }

    impl Tracepoints {
        /// Each tracepoint's count over the CPUs, plus `missing/<name>` = errno for the others.
        pub fn read(&mut self) -> BTreeMap<String, u64> {
            let mut out = BTreeMap::new();
            for (name, id, fds, scaled) in &mut self.counted {
                let values: Vec<Option<Vec<u64>>> = fds
                    .iter()
                    .zip(scaled.iter_mut())
                    .map(|(fd, s)| {
                        read_group(fd, 1).and_then(|r| s.update(&r).map(<[u64]>::to_vec))
                    })
                    .collect();
                add_group(&mut out, &[(name.as_str(), TYPE_TRACEPOINT, *id)], &values);
            }
            for (name, errno) in &self.missing {
                out.insert(tracepoint_missing(name), *errno as u64);
            }
            out
        }
    }

    fn read_group(leader: &OwnedFd, n: usize) -> Option<GroupRead> {
        let mut buf = vec![0u8; 8 * (3 + n)];
        // SAFETY: reading into a buffer of the given length from a descriptor this owns.
        let got = unsafe { libc::read(leader.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if got < 0 {
            return None; // ENODEV: the CPU went offline
        }
        decode_group(&buf[..got as usize])
    }

    /// The kernel's `enum skb_drop_reason` (from its BTF): value → short name. Empty on kernels
    /// without drop reasons or BTF.
    pub fn drop_reason_names() -> BTreeMap<u32, String> {
        use libbpf_rs::btf::{types::Enum, Btf};
        let Ok(btf) = Btf::from_vmlinux() else {
            return BTreeMap::new();
        };
        let Some(reasons) = btf.type_by_name::<Enum<'_>>("skb_drop_reason") else {
            return BTreeMap::new();
        };
        reasons
            .iter()
            .filter_map(|m| {
                let value = u32::try_from(m.value).ok()?;
                Some((value, reason_name(&m.name?.to_string_lossy())))
            })
            .collect()
    }
}
