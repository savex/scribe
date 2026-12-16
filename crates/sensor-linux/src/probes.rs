//! kperf's fixed probes (`src/bpf/kperf.bpf.c`, kperf spec 4) and the probe host that loads them.
//!
//! [`LinuxProbeHost::open`] runs on the privileged side (the capability keeper, or scribed while it
//! is still root): it starts one thread per probe that loads and attaches the programs and keeps
//! them until the probe is dropped, and hands the maps' file descriptors back. The module reads
//! them through `mmap` only (histogram array, ring buffer), never with `bpf()` calls, which
//! kernels before 6.5 refuse to unprivileged callers while unprivileged BPF is disabled.
//!
//! The layouts mirror `src/bpf/kperf.h`. Decoding and the ring-buffer consumer build on every
//! system, so their tests run anywhere; the loader is Linux only.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use scribe_module_api::probe::COMM_OTHER;
use scribe_module_api::Retransmit;

/// `KPERF_RUNQ_SLOTS`.
pub const RUNQ_SLOTS: usize = 27;
/// `KPERF_MAX_CPUS`.
pub const MAX_CPUS: usize = 512;
/// `sizeof(struct kperf_runq_hist)`.
pub const RUNQ_HIST_SIZE: usize = RUNQ_SLOTS * 8;
/// `sizeof(struct kperf_retransmit)`.
pub const RETRANSMIT_SIZE: usize = 40;
/// `max_entries` of the `retransmits` ring buffer.
pub const RETRANSMIT_RING: usize = 1 << 20;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
/// Ring buffer record header: `len` (with the busy and discard bits), `pg_off`.
const RINGBUF_HDR: usize = 8;
const RINGBUF_BUSY: u32 = 1 << 31;
const RINGBUF_DISCARD: u32 = 1 << 30;

/// The per-CPU histograms of `runq_hist` (an array map's values, back to back) summed over CPUs.
pub fn sum_histograms(region: &[u8]) -> Vec<u64> {
    let mut total = vec![0u64; RUNQ_SLOTS];
    let (cpus, _) = region.as_chunks::<RUNQ_HIST_SIZE>();
    for cpu in cpus {
        let (words, _) = cpu.as_chunks::<8>();
        for (slot, bytes) in total.iter_mut().zip(words) {
            *slot += u64::from_ne_bytes(*bytes);
        }
    }
    total
}

fn addr(family: u16, raw: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))),
        AF_INET6 => {
            let o: [u8; 16] = raw[..16].try_into().ok()?;
            let v6 = Ipv6Addr::from(o);
            // A dual-stack socket talking IPv4 reports a mapped address.
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            })
        }
        _ => None,
    }
}

/// `KPERF_COMM_LEN`, `KPERF_COMM_SLOTS`; `sizeof(struct kperf_comms)`.
pub const COMM_LEN: usize = 16;
pub const COMM_SLOTS: usize = 256;
pub const COMMS_SIZE: usize = COMM_SLOTS * (COMM_LEN + 8) + 8;
/// `KPERF_SYSCALL_SLOTS`, `KPERF_SYSCALL_OTHER`; `sizeof(struct kperf_syscalls)`.
pub const SYSCALL_SLOTS: usize = 512;
pub const SYSCALL_OTHER: usize = 511;
pub const SYSCALLS_SIZE: usize = SYSCALL_SLOTS * 8 + 8;
/// `sizeof(struct kperf_opens)`.
pub const OPENS_SIZE: usize = 16;
/// `KPERF_BLOCK_SLOTS`; `sizeof(struct kperf_block)`.
pub const BLOCK_SLOTS: usize = 27;
pub const BLOCK_SIZE: usize = 2 * BLOCK_SLOTS * 8;
/// `KPERF_SIGNALS`; `sizeof(struct kperf_procs)`.
pub const SIGNALS: usize = 64;
pub const PROCS_SIZE: usize = (2 + SIGNALS) * 8;

/// The `u64`s of one CPU's entry, summed into `sums` (as long as the shorter of the two).
fn add_words(sums: &mut [u64], entry: &[u8]) {
    let (words, _) = entry.as_chunks::<8>();
    for (sum, w) in sums.iter_mut().zip(words) {
        *sum = sum.saturating_add(u64::from_ne_bytes(*w));
    }
}

/// An array map's per-CPU entries of `size` bytes (`cpus` of them, back to back) summed word by
/// word: `size / 8` sums.
pub fn sum_entries(region: &[u8], size: usize, cpus: usize) -> Vec<u64> {
    let mut sums = vec![0u64; size / 8];
    for entry in region.chunks_exact(size).take(cpus) {
        add_words(&mut sums, entry);
    }
    sums
}

/// The per-CPU program tables of a `struct kperf_comms` map, merged by name into `out` as
/// `comm/<name>`, with the names that found no slot as `comm/(other)`.
pub fn add_comms(out: &mut BTreeMap<String, u64>, region: &[u8], cpus: usize) {
    let mut other = 0u64;
    for table in region.as_chunks::<COMMS_SIZE>().0.iter().take(cpus) {
        for slot in table[..COMM_SLOTS * (COMM_LEN + 8)]
            .as_chunks::<{ COMM_LEN + 8 }>()
            .0
        {
            let count = u64::from_ne_bytes(slot[COMM_LEN..].try_into().expect("8 bytes"));
            let raw = &slot[..COMM_LEN];
            let len = raw.iter().position(|&b| b == 0).unwrap_or(COMM_LEN);
            if len == 0 || count == 0 {
                continue;
            }
            let name = String::from_utf8_lossy(&raw[..len]).into_owned();
            *out.entry(format!("comm/{name}")).or_default() += count;
        }
        other += u64::from_ne_bytes(table[COMMS_SIZE - 8..].try_into().expect("8 bytes"));
    }
    if other > 0 {
        *out.entry(format!("comm/{COMM_OTHER}")).or_default() += other;
    }
}

/// The `syscalls` probe's counters: `calls/<name>` (names from `table`, numbers past it as
/// `syscall_<n>`, the last slot as `calls/(other)`), `errors`, and the programs.
pub fn syscall_counters(
    counts: &[u8],
    comms: &[u8],
    cpus: usize,
    table: &[(u16, &str)],
) -> BTreeMap<String, u64> {
    let sums = sum_entries(counts, SYSCALLS_SIZE, cpus);
    let mut out = BTreeMap::new();
    for (nr, &n) in sums[..SYSCALL_SLOTS].iter().enumerate() {
        if n == 0 {
            continue;
        }
        let name = if nr == SYSCALL_OTHER {
            COMM_OTHER.to_owned()
        } else {
            crate::syscall_names::name(table, nr as u16)
        };
        out.insert(format!("calls/{name}"), n);
    }
    out.insert("errors".into(), sums[SYSCALL_SLOTS]);
    add_comms(&mut out, comms, cpus);
    out
}

/// The `opens` probe's counters: `opens`, `errors` and the programs.
pub fn open_counters(counts: &[u8], comms: &[u8], cpus: usize) -> BTreeMap<String, u64> {
    let sums = sum_entries(counts, OPENS_SIZE, cpus);
    let mut out = BTreeMap::from([("opens".into(), sums[0]), ("errors".into(), sums[1])]);
    add_comms(&mut out, comms, cpus);
    out
}

/// The `block_io` probe's counters: `latency/<k>` and `size/<k>` per bucket.
pub fn block_counters(region: &[u8], cpus: usize) -> BTreeMap<String, u64> {
    let sums = sum_entries(region, BLOCK_SIZE, cpus);
    let mut out = BTreeMap::new();
    for k in 0..BLOCK_SLOTS {
        out.insert(format!("latency/{k}"), sums[k]);
        out.insert(format!("size/{k}"), sums[BLOCK_SLOTS + k]);
    }
    out
}

/// Linux signal names by number (the same on x86_64 and arm64); real-time signals as
/// `SIGRTMIN+<n>`, the catch-all slot 0 as `(other)`.
pub fn signal_name(n: usize) -> String {
    const NAMES: [&str; 32] = [
        "(other)",
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGTRAP",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGUSR1",
        "SIGSEGV",
        "SIGUSR2",
        "SIGPIPE",
        "SIGALRM",
        "SIGTERM",
        "SIGSTKFLT",
        "SIGCHLD",
        "SIGCONT",
        "SIGSTOP",
        "SIGTSTP",
        "SIGTTIN",
        "SIGTTOU",
        "SIGURG",
        "SIGXCPU",
        "SIGXFSZ",
        "SIGVTALRM",
        "SIGPROF",
        "SIGWINCH",
        "SIGIO",
        "SIGPWR",
        "SIGSYS",
    ];
    match NAMES.get(n) {
        Some(name) => (*name).to_owned(),
        None if n < SIGNALS => format!("SIGRTMIN+{}", n - 32),
        None => COMM_OTHER.to_owned(),
    }
}

/// The `proc_events` probe's counters: `execs`, `forks`, `signal/<SIGNAME>` and the programs.
pub fn proc_counters(counts: &[u8], comms: &[u8], cpus: usize) -> BTreeMap<String, u64> {
    let sums = sum_entries(counts, PROCS_SIZE, cpus);
    let mut out = BTreeMap::from([("execs".into(), sums[0]), ("forks".into(), sums[1])]);
    for (n, &count) in sums[2..].iter().enumerate() {
        if count > 0 {
            out.insert(format!("signal/{}", signal_name(n)), count);
        }
    }
    add_comms(&mut out, comms, cpus);
    out
}

/// One slot of a program table as the probe writes it (tests).
pub fn comm_slot(name: &str, count: u64) -> [u8; COMM_LEN + 8] {
    let mut b = [0u8; COMM_LEN + 8];
    let n = name.len().min(COMM_LEN - 1);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
    b[COMM_LEN..].copy_from_slice(&count.to_ne_bytes());
    b
}

/// Whether this kernel's `block_rq_issue` still passes the queue first (before 5.11), from a
/// `uname` release such as `5.10.0-21-amd64`.
pub fn block_issue_has_queue(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    (major, minor) < (5, 11)
}

/// The per-CPU counters of `retrans_lost` summed.
pub fn sum_counters(region: &[u8]) -> u64 {
    let (words, _) = region.as_chunks::<8>();
    words.iter().map(|w| u64::from_ne_bytes(*w)).sum()
}

/// One `struct kperf_retransmit`; `None` when short or of another family.
pub fn decode_retransmit(rec: &[u8]) -> Option<Retransmit> {
    if rec.len() < RETRANSMIT_SIZE {
        return None;
    }
    let family = u16::from_ne_bytes([rec[0], rec[1]]);
    let sport = u16::from_ne_bytes([rec[2], rec[3]]);
    let dport = u16::from_be_bytes([rec[4], rec[5]]);
    Some(Retransmit {
        local: SocketAddr::new(addr(family, &rec[8..24])?, sport),
        remote: SocketAddr::new(addr(family, &rec[24..40])?, dport),
    })
}

/// The bytes the probe writes for `r` (tests).
pub fn encode_retransmit(r: &Retransmit) -> [u8; RETRANSMIT_SIZE] {
    let mut b = [0u8; RETRANSMIT_SIZE];
    let family = if r.local.is_ipv4() { AF_INET } else { AF_INET6 };
    b[0..2].copy_from_slice(&family.to_ne_bytes());
    b[2..4].copy_from_slice(&r.local.port().to_ne_bytes());
    b[4..6].copy_from_slice(&r.remote.port().to_be_bytes());
    for (at, ip) in [(8, r.local.ip()), (24, r.remote.ip())] {
        match ip {
            IpAddr::V4(v4) => b[at..at + 4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => b[at..at + 16].copy_from_slice(&v6.octets()),
        }
    }
    b
}

/// Reads the records between the consumer and producer positions of a BPF ring buffer whose data
/// area (`size` bytes, a power of two) is mapped twice in a row in `data` (as the kernel maps it,
/// so a record that wraps is contiguous). Calls `record` for each committed, not discarded one
/// and returns the new consumer position; stops at a record still being written.
pub fn consume(
    consumer: u64,
    producer: u64,
    data: &[u8],
    size: usize,
    mut record: impl FnMut(&[u8]),
) -> u64 {
    let mask = size as u64 - 1;
    let mut pos = consumer;
    while pos < producer {
        let at = (pos & mask) as usize;
        if at + RINGBUF_HDR > data.len() {
            break;
        }
        let len = u32::from_ne_bytes(data[at..at + 4].try_into().expect("4 bytes"));
        if len & RINGBUF_BUSY != 0 {
            break;
        }
        let body = (len & !(RINGBUF_BUSY | RINGBUF_DISCARD)) as usize;
        let start = at + RINGBUF_HDR;
        if len & RINGBUF_DISCARD == 0 && start + body <= data.len() {
            record(&data[start..start + body]);
        }
        pos += ((RINGBUF_HDR + body + 7) & !7) as u64;
    }
    pos
}

/// A committed record as the kernel lays it out at a position of the data area (tests).
pub fn ring_record(body: &[u8], discarded: bool) -> Vec<u8> {
    let mut len = body.len() as u32;
    if discarded {
        len |= RINGBUF_DISCARD;
    }
    let mut b = Vec::new();
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes()); // pg_off
    b.extend_from_slice(body);
    b.resize((b.len() + 7) & !7, 0);
    b
}

#[cfg(target_os = "linux")]
pub use host::{LinuxProbeHost, Runner};

#[cfg(target_os = "linux")]
mod host {
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use libbpf_rs::skel::{OpenSkel, SkelBuilder};
    use libbpf_rs::Link;
    use std::collections::BTreeMap;

    use scribe_module_api::probe::{
        BLOCK_IO, OPENS, PERF, PROC_EVENTS, RUNQLAT, SKB_DROP, SYSCALLS, TCP_RETRANSMIT,
        TRACEPOINTS,
    };
    use scribe_module_api::{Probe, ProbeError, ProbeHost, ProbeOptions, ProbeReading};

    use super::*;

    #[allow(clippy::all, clippy::pedantic, unsafe_op_in_unsafe_fn)]
    mod skel {
        include!(concat!(env!("OUT_DIR"), "/kperf.skel.rs"));
    }
    use skel::KperfSkelBuilder;

    /// Runs a job on the privileged side: the capability keeper once scribed dropped root, else
    /// right away. Threads the job starts inherit its capabilities.
    pub type Runner = Arc<dyn Fn(Box<dyn FnOnce() + Send>) + Send + Sync>;

    /// Loads kperf's probes (kperf spec 4).
    pub struct LinuxProbeHost {
        runner: Runner,
    }

    impl LinuxProbeHost {
        pub fn new(runner: Runner) -> Self {
            Self { runner }
        }
    }

    type Loaded = (Vec<OwnedFd>, mpsc::Sender<()>);

    impl ProbeHost for LinuxProbeHost {
        fn open(&self, name: &str, options: &ProbeOptions) -> Result<Box<dyn Probe>, ProbeError> {
            if name == PERF {
                return self.open_perf(options.hardware, options.cgroups.clone());
            }
            if name == TRACEPOINTS {
                return self.open_tracepoints(options.tracepoints.clone());
            }
            if ![
                RUNQLAT,
                TCP_RETRANSMIT,
                SKB_DROP,
                SYSCALLS,
                OPENS,
                BLOCK_IO,
                PROC_EVENTS,
            ]
            .contains(&name)
            {
                return Err(ProbeError::Unknown(name.to_owned()));
            }
            let (tx, rx) = mpsc::sync_channel::<Result<Loaded, String>>(1);
            let (handle_tx, handle_rx) = mpsc::sync_channel::<std::io::Result<JoinHandle<()>>>(1);
            let probe = name.to_owned();
            let options = options.clone();
            (self.runner)(Box::new(move || {
                let spawned = std::thread::Builder::new()
                    .name(format!("kperf-{probe}"))
                    .spawn(move || hold(&probe, &options, tx));
                let _ = handle_tx.send(spawned);
            }));
            let thread = handle_rx
                .recv()
                .map_err(|_| ProbeError::Unavailable("the privileged side is gone".into()))?
                .map_err(|e| ProbeError::Unavailable(format!("probe thread: {e}")))?;
            let loaded = rx
                .recv()
                .unwrap_or_else(|_| Err("the probe thread ended".into()));
            let (fds, stop) = match loaded {
                Ok(l) => l,
                Err(why) => {
                    let _ = thread.join();
                    return Err(ProbeError::Unavailable(why));
                }
            };
            let keep = Keep {
                stop: Some(stop),
                thread: Some(thread),
            };
            Ok(match name {
                RUNQLAT => Box::new(RunqProbe::new(&fds[0], keep).map_err(read_error)?),
                SKB_DROP => Box::new(DropProbe::new(&fds[0], keep).map_err(read_error)?),
                TCP_RETRANSMIT => {
                    Box::new(RetransmitProbe::new(&fds[0], &fds[1], keep).map_err(read_error)?)
                }
                _ => Box::new(CountsProbe::new(name, &fds, keep).map_err(read_error)?),
            })
        }
    }

    impl LinuxProbeHost {
        /// Perf counters need no thread: the privileged side opens them and the descriptors
        /// count until dropped.
        fn open_perf(
            &self,
            hardware: bool,
            cgroups: Vec<String>,
        ) -> Result<Box<dyn Probe>, ProbeError> {
            let (tx, rx) = mpsc::sync_channel(1);
            (self.runner)(Box::new(move || {
                let _ = tx.send(crate::perf::open_counters(hardware, &cgroups));
            }));
            let counters = rx
                .recv()
                .map_err(|_| ProbeError::Unavailable("the privileged side is gone".into()))?
                .map_err(ProbeError::Unavailable)?;
            Ok(Box::new(PerfProbe { counters }))
        }

        /// Tracepoints are counted with perf, like [`Self::open_perf`]; their ids come from
        /// tracefs, which only the privileged side may read.
        fn open_tracepoints(&self, names: Vec<String>) -> Result<Box<dyn Probe>, ProbeError> {
            let (tx, rx) = mpsc::sync_channel(1);
            (self.runner)(Box::new(move || {
                let _ = tx.send(crate::perf::open_tracepoints(&names));
            }));
            let counters = rx
                .recv()
                .map_err(|_| ProbeError::Unavailable("the privileged side is gone".into()))?
                .map_err(ProbeError::Unavailable)?;
            Ok(Box::new(TracepointProbe { counters }))
        }
    }

    struct TracepointProbe {
        counters: crate::perf::Tracepoints,
    }

    impl Probe for TracepointProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            Ok(ProbeReading::Counters(self.counters.read()))
        }
    }

    /// The step 10 probes: per-CPU arrays (one entry per possible CPU) read through mmap.
    struct CountsProbe {
        name: &'static str,
        maps: Vec<Mapping>,
        cpus: usize,
        _keep: Keep,
    }

    /// Each map of a step 10 probe, with its entry size, in the order `attach` hands them back.
    fn entry_sizes(name: &str) -> &'static [usize] {
        match name {
            SYSCALLS => &[SYSCALLS_SIZE, COMMS_SIZE],
            OPENS => &[OPENS_SIZE, COMMS_SIZE],
            BLOCK_IO => &[BLOCK_SIZE],
            _ => &[PROCS_SIZE, COMMS_SIZE],
        }
    }

    fn possible_cpus() -> std::io::Result<usize> {
        libbpf_rs::num_possible_cpus().map_err(|e| std::io::Error::other(e.to_string()))
    }

    impl CountsProbe {
        fn new(name: &str, fds: &[OwnedFd], keep: Keep) -> std::io::Result<Self> {
            let cpus = possible_cpus()?;
            let maps = fds
                .iter()
                .zip(entry_sizes(name))
                .map(|(fd, size)| Mapping::new(fd, round_up(cpus * size, page()), 0, false))
                .collect::<std::io::Result<Vec<_>>>()?;
            let name = [SYSCALLS, OPENS, BLOCK_IO, PROC_EVENTS]
                .into_iter()
                .find(|n| *n == name)
                .unwrap_or(PROC_EVENTS);
            Ok(Self {
                name,
                maps,
                cpus,
                _keep: keep,
            })
        }
    }

    impl Probe for CountsProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            let map = |i: usize| self.maps[i].bytes();
            let cpus = self.cpus;
            Ok(ProbeReading::Counters(match self.name {
                SYSCALLS => {
                    syscall_counters(map(0), map(1), cpus, crate::syscall_names::this_arch())
                }
                OPENS => open_counters(map(0), map(1), cpus),
                BLOCK_IO => block_counters(map(0), cpus),
                _ => proc_counters(map(0), map(1), cpus),
            }))
        }
    }

    struct PerfProbe {
        counters: crate::perf::PerfCounters,
    }

    impl Probe for PerfProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            Ok(ProbeReading::Counters(self.counters.read()))
        }
    }

    fn read_error(e: std::io::Error) -> ProbeError {
        ProbeError::Read(e.to_string())
    }

    /// The probe thread: loads and attaches, sends the maps back, keeps the programs until the
    /// probe is dropped.
    fn hold(name: &str, options: &ProbeOptions, tx: mpsc::SyncSender<Result<Loaded, String>>) {
        let mut object = MaybeUninit::uninit();
        let mut fallback = MaybeUninit::uninit();
        let attached = match attach(name, options, true, &mut object) {
            // Kernels before 5.17 have no drop reason argument: count drops without it.
            Err(first) if name == SKB_DROP => attach(name, options, false, &mut fallback)
                .map_err(|second| format!("{first}; without reasons: {second}")),
            other => other,
        };
        let (links, fds) = match attached {
            Ok(a) => a,
            Err(e) => {
                let _ = tx.send(Err(e));
                return;
            }
        };
        let (stop_tx, stop_rx) = mpsc::channel();
        if tx.send(Ok((fds, stop_tx))).is_err() {
            return;
        }
        // Until the probe is dropped (its sender with it).
        let _ = stop_rx.recv();
        drop(links);
    }

    fn attach(
        name: &str,
        options: &ProbeOptions,
        reasons: bool,
        object: &mut MaybeUninit<libbpf_rs::OpenObject>,
    ) -> Result<(Vec<Link>, Vec<OwnedFd>), String> {
        let fail = |what: &str, e: libbpf_rs::Error| format!("{name}: {what}: {e}");
        let mut open = KperfSkelBuilder::default()
            .open(object)
            .map_err(|e| fail("open", e))?;
        let runq = name == RUNQLAT;
        let retrans = name == TCP_RETRANSMIT;
        let drop = name == SKB_DROP;
        let syscalls = name == SYSCALLS;
        let opens = name == OPENS;
        let block = name == BLOCK_IO;
        let procs = name == PROC_EVENTS;
        let block_old = block && block_issue_has_queue(&kernel_release());
        open.progs.runq_wakeup.set_autoload(runq);
        open.progs.runq_wakeup_new.set_autoload(runq);
        open.progs.runq_switch.set_autoload(runq);
        open.progs.tcp_retransmit.set_autoload(retrans);
        open.progs.skb_drop.set_autoload(drop && reasons);
        open.progs.skb_drop_any.set_autoload(drop && !reasons);
        let _ = open.maps.runq_hist.set_autocreate(runq);
        let _ = open.maps.runq_start.set_autocreate(runq);
        let _ = open.maps.retransmits.set_autocreate(retrans);
        let _ = open.maps.retrans_lost.set_autocreate(retrans);
        let _ = open.maps.skb_drops.set_autocreate(drop);
        open.progs.syscall_enter.set_autoload(syscalls);
        open.progs.syscall_exit.set_autoload(syscalls);
        open.progs.open_exit_openat.set_autoload(opens);
        open.progs.open_exit_open.set_autoload(opens);
        open.progs.open_exit_openat2.set_autoload(opens);
        open.progs.block_issue.set_autoload(block && !block_old);
        open.progs.block_issue_old.set_autoload(block_old);
        open.progs.block_complete.set_autoload(block);
        open.progs.proc_exec.set_autoload(procs);
        open.progs.proc_fork.set_autoload(procs);
        open.progs.proc_signal.set_autoload(procs);
        let cpus = u32::try_from(libbpf_rs::num_possible_cpus().map_err(|e| fail("CPUs", e))?)
            .unwrap_or(u32::MAX);
        for (map, wanted) in [
            (&mut open.maps.syscall_counts, syscalls),
            (&mut open.maps.syscall_comms, syscalls),
            (&mut open.maps.open_counts, opens),
            (&mut open.maps.open_comms, opens),
            (&mut open.maps.block_hist, block),
            (&mut open.maps.proc_counts, procs),
            (&mut open.maps.exec_comms, procs),
        ] {
            let _ = map.set_autocreate(wanted);
            if wanted {
                map.set_max_entries(cpus)
                    .map_err(|e| fail("sizing a map", e))?;
            }
        }
        let _ = open.maps.block_start.set_autocreate(block);
        if let Some(rodata) = open.maps.rodata_data.as_deref_mut() {
            rodata.targ_tgid = options.tgid.unwrap_or(0);
        }
        let skel = open.load().map_err(|e| fail("load", e))?;
        let dup = |fd: std::os::fd::BorrowedFd<'_>| {
            fd.try_clone_to_owned()
                .map_err(|e| format!("{name}: duplicating a map: {e}"))
        };
        let (links, fds) = if runq {
            let links = vec![
                skel.progs
                    .runq_wakeup
                    .attach()
                    .map_err(|e| fail("attach sched_wakeup", e))?,
                skel.progs
                    .runq_wakeup_new
                    .attach()
                    .map_err(|e| fail("attach sched_wakeup_new", e))?,
                skel.progs
                    .runq_switch
                    .attach()
                    .map_err(|e| fail("attach sched_switch", e))?,
            ];
            (links, vec![dup(skel.maps.runq_hist.as_fd())?])
        } else if drop {
            let prog = if reasons {
                &skel.progs.skb_drop
            } else {
                &skel.progs.skb_drop_any
            };
            let links = vec![prog.attach().map_err(|e| fail("attach kfree_skb", e))?];
            (links, vec![dup(skel.maps.skb_drops.as_fd())?])
        } else if syscalls {
            let links = vec![
                skel.progs
                    .syscall_enter
                    .attach()
                    .map_err(|e| fail("attach sys_enter", e))?,
                skel.progs
                    .syscall_exit
                    .attach()
                    .map_err(|e| fail("attach sys_exit", e))?,
            ];
            (
                links,
                vec![
                    dup(skel.maps.syscall_counts.as_fd())?,
                    dup(skel.maps.syscall_comms.as_fd())?,
                ],
            )
        } else if opens {
            // openat everywhere; open (not on arm64) and openat2 (5.6+) where they exist.
            let mut links = vec![skel
                .progs
                .open_exit_openat
                .attach()
                .map_err(|e| fail("attach syscalls:sys_exit_openat (tracefs mounted?)", e))?];
            // Tried only where tracefs lists them, so libbpf logs no failure for a missing one.
            let exists = |event: &str| {
                crate::perf::TRACEFS.iter().any(|root| {
                    std::path::Path::new(&format!("{root}/events/syscalls/{event}")).is_dir()
                })
            };
            if exists("sys_exit_open") {
                links.extend(skel.progs.open_exit_open.attach().ok());
            }
            if exists("sys_exit_openat2") {
                links.extend(skel.progs.open_exit_openat2.attach().ok());
            }
            (
                links,
                vec![
                    dup(skel.maps.open_counts.as_fd())?,
                    dup(skel.maps.open_comms.as_fd())?,
                ],
            )
        } else if block {
            let issue = if block_old {
                &skel.progs.block_issue_old
            } else {
                &skel.progs.block_issue
            };
            let links = vec![
                issue
                    .attach()
                    .map_err(|e| fail("attach block_rq_issue", e))?,
                skel.progs
                    .block_complete
                    .attach()
                    .map_err(|e| fail("attach block_rq_complete", e))?,
            ];
            (links, vec![dup(skel.maps.block_hist.as_fd())?])
        } else if procs {
            let links = vec![
                skel.progs
                    .proc_exec
                    .attach()
                    .map_err(|e| fail("attach sched_process_exec", e))?,
                skel.progs
                    .proc_fork
                    .attach()
                    .map_err(|e| fail("attach sched_process_fork", e))?,
                skel.progs
                    .proc_signal
                    .attach()
                    .map_err(|e| fail("attach signal_generate", e))?,
            ];
            (
                links,
                vec![
                    dup(skel.maps.proc_counts.as_fd())?,
                    dup(skel.maps.exec_comms.as_fd())?,
                ],
            )
        } else {
            let links = vec![skel
                .progs
                .tcp_retransmit
                .attach()
                .map_err(|e| fail("attach tcp_retransmit_skb", e))?];
            (
                links,
                vec![
                    dup(skel.maps.retransmits.as_fd())?,
                    dup(skel.maps.retrans_lost.as_fd())?,
                ],
            )
        };
        Ok((links, fds))
    }

    /// This kernel's release (`uname -r`).
    fn kernel_release() -> String {
        // SAFETY: utsname is plain data that uname fills.
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::uname(&mut u) } != 0 {
            return String::new();
        }
        // SAFETY: uname wrote a NUL-terminated release.
        unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    /// Stops the probe thread (detaching the programs) when the probe is dropped.
    struct Keep {
        stop: Option<mpsc::Sender<()>>,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for Keep {
        fn drop(&mut self) {
            drop(self.stop.take());
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// A shared mapping of a map's file descriptor.
    struct Mapping {
        ptr: *mut libc::c_void,
        len: usize,
    }

    // SAFETY: the mapping is only read (or written at the consumer position) through `&mut self`
    // of the probe that owns it.
    unsafe impl Send for Mapping {}

    fn page() -> usize {
        // SAFETY: sysconf has no preconditions.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    impl Mapping {
        fn new(fd: &OwnedFd, len: usize, offset: usize, write: bool) -> std::io::Result<Self> {
            let prot = libc::PROT_READ | if write { libc::PROT_WRITE } else { 0 };
            // SAFETY: a fresh shared mapping of a map fd this probe holds; checked below.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    prot,
                    libc::MAP_SHARED,
                    fd.as_fd().as_raw_fd(),
                    offset as libc::off_t,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self { ptr, len })
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: `len` bytes are mapped readable for the mapping's life.
            unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
        }

        fn u64_at(&self, at: usize) -> &AtomicU64 {
            // SAFETY: page-aligned mapping; `at` is a multiple of 8 within it.
            unsafe { &*self.ptr.cast::<u8>().add(at).cast::<AtomicU64>() }
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: unmapping what `new` mapped.
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }

    fn round_up(n: usize, to: usize) -> usize {
        n.div_ceil(to) * to
    }

    struct RunqProbe {
        hist: Mapping,
        _keep: Keep,
    }

    impl RunqProbe {
        fn new(fd: &OwnedFd, keep: Keep) -> std::io::Result<Self> {
            let len = round_up(MAX_CPUS * RUNQ_HIST_SIZE, page());
            Ok(Self {
                hist: Mapping::new(fd, len, 0, false)?,
                _keep: keep,
            })
        }
    }

    impl Probe for RunqProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            let region = &self.hist.bytes()[..MAX_CPUS * RUNQ_HIST_SIZE];
            Ok(ProbeReading::Histogram(sum_histograms(region)))
        }
    }

    struct DropProbe {
        drops: Mapping,
        names: BTreeMap<u32, String>,
        _keep: Keep,
    }

    impl DropProbe {
        fn new(fd: &OwnedFd, keep: Keep) -> std::io::Result<Self> {
            let len = round_up(MAX_CPUS * crate::perf::DROPS_SIZE, page());
            Ok(Self {
                drops: Mapping::new(fd, len, 0, false)?,
                names: crate::perf::drop_reason_names(),
                _keep: keep,
            })
        }
    }

    impl Probe for DropProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            let region = &self.drops.bytes()[..MAX_CPUS * crate::perf::DROPS_SIZE];
            let slots = crate::perf::sum_drops(region);
            Ok(ProbeReading::Counters(crate::perf::drop_counters(
                &slots,
                &self.names,
            )))
        }
    }

    struct RetransmitProbe {
        /// The consumer position page (writable).
        consumer: Mapping,
        /// The producer position page, then the data area twice.
        producer: Mapping,
        lost: Mapping,
        _keep: Keep,
    }

    impl RetransmitProbe {
        fn new(ring: &OwnedFd, lost: &OwnedFd, keep: Keep) -> std::io::Result<Self> {
            let page = page();
            Ok(Self {
                consumer: Mapping::new(ring, page, 0, true)?,
                producer: Mapping::new(ring, page + 2 * RETRANSMIT_RING, page, false)?,
                lost: Mapping::new(lost, round_up(MAX_CPUS * 8, page), 0, false)?,
                _keep: keep,
            })
        }
    }

    impl Probe for RetransmitProbe {
        fn read(&mut self) -> Result<ProbeReading, ProbeError> {
            let page = page();
            let cons = self.consumer.u64_at(0).load(Ordering::Acquire);
            let prod = self.producer.u64_at(0).load(Ordering::Acquire);
            let data = &self.producer.bytes()[page..];
            let mut events = Vec::new();
            let next = consume(cons, prod, data, RETRANSMIT_RING, |rec| {
                if let Some(r) = decode_retransmit(rec) {
                    events.push(r);
                }
            });
            self.consumer.u64_at(0).store(next, Ordering::Release);
            let lost = sum_counters(&self.lost.bytes()[..MAX_CPUS * 8]);
            Ok(ProbeReading::Retransmits { events, lost })
        }
    }
}
