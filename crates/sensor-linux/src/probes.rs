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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

    use scribe_module_api::probe::{PERF, RUNQLAT, SKB_DROP, TCP_RETRANSMIT};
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
            if ![RUNQLAT, TCP_RETRANSMIT, SKB_DROP].contains(&name) {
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
                _ => Box::new(RetransmitProbe::new(&fds[0], &fds[1], keep).map_err(read_error)?),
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
