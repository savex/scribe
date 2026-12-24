//! Kernel metrics module (`kperf`, plan phase 15; spec `workfiles/kperf-spec.md`).
//!
//! This version reads the system-wide counters of spec section 2.1 on every `interval` tick and
//! reports them as metric samples (`kperf.<name>`): TCP segments sent and retransmitted, the
//! retransmit ratio, failed connects, resets sent, retransmit timeouts, UDP datagrams dropped for
//! full buffers and, per interface (`{iface}`, `{dir}`), bytes, errors and drops, all as rates per
//! second over the interval; the load average and Linux CPU pressure as read.
//!
//! The metrics are grouped in sections (spec 12): `net` (the counters), `sched` (load and
//! pressure), `cpu` (CPU use), `mem` (paging, swap, free memory) and `disk` (I/O per disk) can be
//! logged in this version; each section is `off`, `demand` (live views and captures) or `log`.
//! Other sections are accepted as `off` or `demand` only.
//!
//! | System | Source |
//! |---|---|
//! | Linux | `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/dev`, `/proc/loadavg`, `/proc/pressure/cpu`; `/proc/stat`, `/proc/vmstat`, `/proc/meminfo`, `/proc/pressure/memory`, `/proc/diskstats` |
//! | macOS | `sysctl` `net.inet.tcp.stats`, `net.inet.udp.stats`, `NET_RT_IFLIST2`; `getloadavg`; `host_statistics` (CPU), `host_statistics64` (memory); IOKit block storage statistics |
//! | Windows | IP Helper `GetTcpStatisticsEx2`, `GetUdpStatisticsEx2`, `GetIfTable2`; PDH processor queue, `Memory` and `PhysicalDisk` counters; `GetSystemTimes`, `GlobalMemoryStatusEx` |
//!
//! With `hosts` on (default), the `net` section also reports connection quality per remote host
//! (spec 2.2, [`quality`]): handshake times (`kperf.connect_rtt_ms`) and DNS answer times per
//! resolver (`kperf.dns_ms`), which the packet sensors measure; the module gets them through its
//! flow hook and reports `count`, `p50`, `p90` and `max` per interval for the `top_hosts` busiest.
//! On Linux each tick also reads the open TCP sockets (`sock_diag`, [`sockdiag`]) for each
//! connection's smoothed RTT (`kperf.srtt_ms`) and retransmits (`kperf.retrans`) per host; on
//! Windows the sensor's retransmit events (`FlowHook::on_retransmit`) give `kperf.retrans`
//! ([`sockets`]).
//!
//! On Linux with the eBPF sensor, kernel probes loaded by scribed's probe host ([`probes`]) add
//! run-queue latency (`kperf.runq_latency_us`, with `sched = "log"`) and give `kperf.retrans`
//! from every retransmitted segment instead of the sockets' counters. The module reads them
//! without privileges; it declares `Privilege::Bpf` for the host to load them.
//!
//! With `perf = true` ([`perf`]): Linux perf counters (context switches, migrations, IPC and miss
//! ratios with a PMU), packet drops by reason and scribed's own cost.
//!
//! Nothing is kept across restarts: after a start or a wake-up the first reading is only the
//! baseline for the next interval.

pub mod available;
pub mod events;
pub mod health;
pub mod linux;
pub mod live;
pub mod macos;
pub mod perf;
pub mod probes;
pub mod quality;
pub mod snapshot;
pub mod sockdiag;
pub mod sockets;
pub mod summary;
pub mod windows;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use scribe_core::{FlowKind, HumanDuration, MetricSample, Protocol};
use scribe_module_api::{
    ConfigDoc, DnsTiming, FlowContext, FlowHook, HookOutput, Live, LiveFrame, Manifest, Module,
    ModuleContext, ModuleError, ModuleHealth, Privilege, ProbeOptions, Reload, Retransmit,
    SectionError, Source, LIVE_LINGER, LIVE_MAX_STEP,
};
use serde::Deserialize;

pub use snapshot::{
    samples, select_disks, select_interfaces, CpuTimes, Disk, FileCache, Interface, Memory, Sample,
    Snapshot, Wanted, MAX_DISKS, METRICS,
};

pub const ID: &str = "kperf";
pub const MIN_INTERVAL: Duration = Duration::from_secs(10);
pub const MAX_INTERVAL: Duration = Duration::from_secs(3600);
pub const MAX_INTERFACES: usize = 64;
pub const MAX_TOP_HOSTS: usize = 200;
/// `capture_max`: the longest capture allowed (spec 12.2), default and ceiling.
pub const DEFAULT_CAPTURE_MAX: Duration = Duration::from_secs(600);

/// How a section is collected (spec 12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    /// Live views and captures only (later in phase 15): nothing is logged.
    Demand,
    /// Also logged every `interval`.
    Log,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Demand => "demand",
            Mode::Log => "log",
        }
    }
}

/// `[modules.kperf.sections]`, defaults as spec 12.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sections {
    pub net: Mode,
    pub sched: Mode,
    pub cpu: Mode,
    pub mem: Mode,
    pub disk: Mode,
    pub fs: Mode,
    pub syscalls: Mode,
    pub tracepoints: Mode,
}

impl Default for Sections {
    fn default() -> Self {
        Self {
            net: Mode::Log,
            sched: Mode::Demand,
            cpu: Mode::Demand,
            mem: Mode::Demand,
            disk: Mode::Demand,
            fs: Mode::Off,
            syscalls: Mode::Off,
            tracepoints: Mode::Off,
        }
    }
}

impl Sections {
    fn all(&self) -> [(&'static str, Mode); 8] {
        [
            ("net", self.net),
            ("sched", self.sched),
            ("cpu", self.cpu),
            ("mem", self.mem),
            ("disk", self.disk),
            ("fs", self.fs),
            ("syscalls", self.syscalls),
            ("tracepoints", self.tracepoints),
        ]
    }

    fn wanted(&self) -> Wanted {
        Wanted {
            net: self.net == Mode::Log,
            sched: self.sched == Mode::Log,
            cpu: self.cpu == Mode::Log,
            mem: self.mem == Mode::Log,
            disk: self.disk == Mode::Log,
            fs: self.fs == Mode::Log,
            syscalls: self.syscalls == Mode::Log,
            tracepoints: self.tracepoints == Mode::Log,
        }
    }
}

/// Whose run-queue latency `runqlat` measures (spec 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunqScope {
    /// scribed's own threads: cheap enough to leave on.
    Scribed,
    /// Every task.
    All,
}

impl RunqScope {
    fn as_str(self) -> &'static str {
        match self {
            RunqScope::Scribed => "scribed",
            RunqScope::All => "all",
        }
    }
}

use live::LIVE_SECTIONS as LIVE_SECTIONS_ALL;

/// Sections that come from kernel probes only, so Linux only.
pub const LINUX_ONLY: [&str; 3] = ["syscalls", "fs", "tracepoints"];

/// `[modules.kperf.tracepoints]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TracepointsSection {
    allow: Vec<String>,
}

impl Default for TracepointsSection {
    fn default() -> Self {
        Self {
            allow: DEFAULT_TRACEPOINTS.map(str::to_owned).to_vec(),
        }
    }
}

/// `allow` by default (spec 12.3).
pub const DEFAULT_TRACEPOINTS: [&str; 3] = [
    "skb:kfree_skb",
    "tcp:tcp_retransmit_skb",
    "sched:sched_switch",
];

/// `summary` (spec 12.3): the summary counters logged every interval for the sections that are
/// only on `demand`, or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SummaryMode {
    Log,
    Off,
}

impl SummaryMode {
    fn as_str(self) -> &'static str {
        match self {
            SummaryMode::Log => "log",
            SummaryMode::Off => "off",
        }
    }
}

/// `perf_hardware` (spec 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PerfHardware {
    /// Hardware counters where the machine has a PMU.
    Auto,
    Off,
}

impl PerfHardware {
    fn as_str(self) -> &'static str {
        match self {
            PerfHardware::Auto => "auto",
            PerfHardware::Off => "off",
        }
    }
}

/// The perf and drop probes and scribed's own usage (step 4b), behind one lock.
#[derive(Default)]
struct PerfState {
    perf: perf::Counted,
    drops: perf::Counted,
    /// The last `getrusage` and when.
    usage: Option<(SystemTime, perf::SelfUsage)>,
    /// Cgroups the last reading couldn't count, as warnings, and intervals since they were
    /// tried.
    cgroup_warnings: Vec<String>,
    cgroup_retry: u32,
    /// The step 10 probes of logged sections, by probe name.
    bpf: BTreeMap<&'static str, perf::Counted>,
    /// Tracepoints the last reading couldn't count.
    tracepoint_warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Section {
    interval: HumanDuration,
    max_interfaces: usize,
    hosts: bool,
    top_hosts: usize,
    by_process: bool,
    runq_scope: RunqScope,
    sections: Sections,
    health: health::HealthConfig,
    perf: bool,
    perf_hardware: PerfHardware,
    perf_cgroups: Vec<String>,
    capture_max: HumanDuration,
    summary: SummaryMode,
    tracepoints: TracepointsSection,
}

impl Default for Section {
    fn default() -> Self {
        Self {
            interval: HumanDuration::from_secs(60),
            max_interfaces: 16,
            hosts: true,
            top_hosts: 20,
            by_process: false,
            runq_scope: RunqScope::Scribed,
            sections: Sections::default(),
            health: health::HealthConfig::default(),
            perf: false,
            perf_hardware: PerfHardware::Auto,
            perf_cgroups: Vec::new(),
            capture_max: HumanDuration::from_secs(DEFAULT_CAPTURE_MAX.as_secs()),
            summary: SummaryMode::Log,
            tracepoints: TracepointsSection::default(),
        }
    }
}

/// Reads the system's counters; tests give their own.
pub type Reader = Box<dyn FnMut() -> Snapshot + Send>;

/// Lists the open TCP sockets with `tcp_info`; `None` where the system can't.
pub type SocketReader =
    Box<dyn FnMut() -> Option<std::io::Result<Vec<sockdiag::TcpSocket>>> + Send>;

pub struct KperfModule {
    manifest: Manifest,
    interval: Duration,
    max_interfaces: usize,
    /// Tier 2 is collected (`hosts` on and `net` logged).
    hosts: bool,
    top_hosts: usize,
    by_process: bool,
    runq_scope: RunqScope,
    sections: Sections,
    /// Kernel probes (Linux with eBPF), behind a lock for the same reason as `reader`.
    probes: Mutex<probes::Probes>,
    /// macOS: `struct tcpstat` through the root helper (step 12).
    tcp_stats: Mutex<probes::TcpStats>,
    /// Behind a lock only because `Module` is `Sync`; only the module host's thread reads.
    reader: Mutex<Reader>,
    /// This interval's timings, filled by the flow hook on the pipeline's thread.
    quality: Mutex<quality::Quality>,
    /// Behind a lock for the same reason as `reader`.
    socket_reader: Mutex<SocketReader>,
    /// Flow names for open sockets, filled by the flow hook, read on each tick.
    sockets: Mutex<sockets::Sockets>,
    ctx: Option<ModuleContext>,
    paused: bool,
    /// The last reading and when it was taken.
    prev: Option<(SystemTime, Snapshot)>,
    /// `summary`.
    summary: SummaryMode,
    /// The last interval's per-interval samples (run-queue latency, connect and DNS times) for a
    /// live summary ([`summary::PER_INTERVAL`]).
    last_interval: Vec<Sample>,
    health: ModuleHealth,
    /// For `details` (`scribe kperf status`): the last tick, what it emitted, and the sources.
    last_tick: Option<(SystemTime, TickCounts)>,
    counters_read: bool,
    socket_error: Option<String>,
    /// Health checks (spec 8).
    health_config: health::HealthConfig,
    checks: health::Checks,
    /// `perf` and `perf_hardware` (step 4b).
    perf: bool,
    perf_hardware: PerfHardware,
    perf_cgroups: Vec<String>,
    perf_state: Mutex<PerfState>,
    capture_max: Duration,
    /// Live views (step 7), behind a lock for the same reason as `reader`.
    live: Mutex<live::LiveState>,
    /// Whether this is Linux: `syscalls`, `fs` and `tracepoints` need its kernel probes.
    linux: bool,
    /// Whether this is macOS's own reader ([`Default`]; [`Self::as_macos`] in tests): the TCP
    /// counters come through the root helper when there is one. Modules with a scripted reader
    /// act the same on every system.
    macos: bool,
    /// `[modules.kperf.tracepoints] allow`.
    tracepoints: Vec<String>,
}

/// What one tick emitted.
#[derive(Debug, Clone, Copy, Default)]
struct TickCounts {
    samples: usize,
    hosts: usize,
}

impl Default for KperfModule {
    fn default() -> Self {
        let mut m = Self::with_readers(os_reader(), os_socket_reader());
        m.macos = cfg!(target_os = "macos");
        m
    }
}

/// This system's socket reader: `sock_diag` on Linux, none elsewhere (macOS and Windows per-host
/// RTT come later, spec 11 questions 2 and 4).
pub fn os_socket_reader() -> SocketReader {
    #[cfg(target_os = "linux")]
    return Box::new(|| Some(sockdiag::dump()));
    #[allow(unreachable_code)]
    Box::new(|| None)
}

/// This system's reader; one that reads nothing where there is none.
pub fn os_reader() -> Reader {
    #[cfg(target_os = "linux")]
    return Box::new(linux::read);
    #[cfg(target_os = "macos")]
    return Box::new(macos::read);
    #[cfg(windows)]
    {
        let mut pdh = windows::Pdh::open();
        return Box::new(move || windows::read(pdh.as_mut()));
    }
    #[allow(unreachable_code)]
    Box::new(Snapshot::default)
}

impl KperfModule {
    /// With `reader` for the counters and no socket reader.
    pub fn with_reader(reader: Reader) -> Self {
        Self::with_readers(reader, Box::new(|| None))
    }

    pub fn with_readers(reader: Reader, socket_reader: SocketReader) -> Self {
        let mut manifest = Manifest::new(ID, 1, "Measures how this computer's network is doing: adapter, IP, TCP, UDP and socket counters, \
             connection quality (round-trip times and retransmits) by host and program, and load. \
             Stored as metrics and shown live.");
        manifest.metrics.extend(METRICS);
        manifest.metrics.extend(quality::METRICS);
        manifest.metrics.extend(perf::METRICS);
        manifest.metrics.extend(events::METRICS);
        manifest.metrics.push(summary::SUMMARY);
        let section = Section::default();
        Self {
            manifest,
            interval: section.interval.into(),
            max_interfaces: section.max_interfaces,
            hosts: section.hosts && section.sections.net == Mode::Log,
            top_hosts: section.top_hosts,
            by_process: section.by_process,
            runq_scope: section.runq_scope,
            sections: section.sections,
            probes: Mutex::new(probes::Probes::default()),
            tcp_stats: Mutex::new(probes::TcpStats::default()),
            reader: Mutex::new(reader),
            quality: Mutex::new(quality::Quality::default()),
            socket_reader: Mutex::new(socket_reader),
            sockets: Mutex::new(sockets::Sockets::default()),
            ctx: None,
            paused: false,
            prev: None,
            summary: SummaryMode::Log,
            last_interval: Vec::new(),
            health: ModuleHealth::Healthy,
            last_tick: None,
            counters_read: false,
            socket_error: None,
            health_config: section.health.clone(),
            checks: health::Checks::default(),
            perf: section.perf,
            perf_hardware: section.perf_hardware,
            perf_cgroups: Vec::new(),
            perf_state: Mutex::new(PerfState::default()),
            capture_max: DEFAULT_CAPTURE_MAX,
            live: Mutex::new(live::LiveState::default()),
            linux: cfg!(target_os = "linux"),
            macos: false,
            tracepoints: DEFAULT_TRACEPOINTS.map(str::to_owned).to_vec(),
        }
    }

    /// As on Linux, whatever this system is: tests of the probe sections on any system.
    pub fn as_linux(mut self) -> Self {
        self.linux = true;
        self.macos = false;
        self
    }

    /// As on macOS, whatever this system is: tests of the root helper's TCP counters.
    pub fn as_macos(mut self) -> Self {
        self.linux = false;
        self.macos = true;
        self
    }

    /// Whether the TCP counters should come through the root helper (macOS, `net` not off).
    fn wants_tcp_stats(&self) -> bool {
        self.macos && self.sections.net != Mode::Off
    }

    /// The step 10 probes the logged sections want, with their options.
    fn wanted_bpf(&self) -> Vec<(&'static str, ProbeOptions)> {
        self.sections
            .all()
            .into_iter()
            .filter(|(_, mode)| *mode == Mode::Log)
            .filter_map(|(name, _)| events::probe_for(name, &self.tracepoints))
            .filter(|_| self.linux)
            .collect()
    }

    /// Whether some section needs a step 10 probe: `fs`, `syscalls` and `tracepoints` whenever
    /// they are on (they have nothing else), `sched` and `disk` only when logged (their live
    /// views use the probes only where kperf declares the privilege anyway, [`Self::live_bpf`]).
    fn may_bpf(&self) -> bool {
        self.linux
            && self.sections.all().into_iter().any(|(name, mode)| {
                events::probe_for(name, &[]).is_some()
                    && match mode {
                        Mode::Off => false,
                        Mode::Log => true,
                        Mode::Demand => LINUX_ONLY.contains(&name),
                    }
            })
    }

    /// The metrics each section's live view can give here ([`available`]).
    fn metrics(
        &self,
        logged: &perf::Counted,
        live: &perf::Counted,
    ) -> BTreeMap<&'static str, Vec<&'static str>> {
        let hardware = self.perf_hardware == PerfHardware::Auto;
        available::metrics(available::System {
            linux: self.linux,
            macos: self.macos || cfg!(target_os = "macos") && !self.linux,
            windows: cfg!(windows) && !self.linux && !self.macos,
            hosts: self.hosts,
            perf: self.perf,
            hardware: hardware
                && [logged, live]
                    .iter()
                    .all(|c| perf::pmu_state(c, true) != "no PMU"),
            cgroups: !self.perf_cgroups.is_empty(),
            runq: self.sections.sched == Mode::Log,
            sched_probe: self.live_bpf("sched"),
            disk_probe: self.live_bpf("disk"),
        })
    }

    /// Whether a live view of `section` opens its step 10 probe.
    fn live_bpf(&self, section: &str) -> bool {
        self.linux
            && events::probe_for(section, &[]).is_some()
            && (LINUX_ONLY.contains(&section)
                || self.manifest.needs.privileges.contains(&Privilege::Bpf))
    }

    /// The system's counters, without touching health (live views read between ticks).
    fn read_counters(&mut self) -> Snapshot {
        let mut snap = (self.reader.get_mut().unwrap_or_else(|p| p.into_inner()))();
        let tcpstat = self
            .tcp_stats
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .read();
        if let Some(bytes) = tcpstat {
            let [sent, resent, drops, timeouts] = macos::parse_tcpstat(&bytes);
            if sent.is_some() {
                snap.tcp_out_segs = sent;
                snap.tcp_retrans_segs = resent;
                snap.tcp_connect_fails = drops;
                snap.tcp_timeouts = timeouts;
            }
        }
        snap.interfaces =
            select_interfaces(std::mem::take(&mut snap.interfaces), self.max_interfaces);
        snap.disks = select_disks(std::mem::take(&mut snap.disks), MAX_DISKS);
        snap
    }

    fn read(&mut self) -> Snapshot {
        let snap = self.read_counters();
        self.counters_read = snap != Snapshot::default();
        self.health = if snap == Snapshot::default() {
            ModuleHealth::Degraded("no counters could be read on this system".into())
        } else {
            ModuleHealth::Healthy
        };
        snap
    }

    fn probes(&mut self) -> &mut probes::Probes {
        self.probes.get_mut().unwrap_or_else(|p| p.into_inner())
    }

    /// The probes the configuration wants: `runqlat` for `sched = "log"`, `tcp_retransmit` for
    /// per-host values.
    fn wanted_probes(&self) -> (Option<ProbeOptions>, bool) {
        let runq = (self.sections.sched == Mode::Log).then(|| ProbeOptions {
            tgid: (self.runq_scope == RunqScope::Scribed).then(std::process::id),
            hardware: false,
            cgroups: Vec::new(),
            tracepoints: Vec::new(),
        });
        (runq, self.hosts)
    }

    /// The perf and drop probes the configuration wants (step 4b).
    fn wanted_perf(&self) -> (Option<ProbeOptions>, Option<ProbeOptions>) {
        if !self.perf {
            return (None, None);
        }
        let s = &self.sections;
        (
            perf::perf_options(
                s.sched == Mode::Log,
                s.cpu == Mode::Log,
                self.perf_hardware == PerfHardware::Auto,
                &self.perf_cgroups,
            ),
            perf::drop_options(s.net == Mode::Log),
        )
    }

    fn live_state(&mut self) -> &mut live::LiveState {
        self.live.get_mut().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether a live view may open perf counters or the drop probe (then kperf needs the probe
    /// host even with nothing logged).
    fn live_perf(&self) -> bool {
        let s = &self.sections;
        self.perf && [s.net, s.sched, s.cpu].iter().any(|m| *m != Mode::Off)
    }

    fn perf_state(&mut self) -> &mut PerfState {
        self.perf_state.get_mut().unwrap_or_else(|p| p.into_inner())
    }

    /// Opens and closes probes to match the configuration (while running).
    fn sync_probes(&mut self) {
        if self.paused {
            return;
        }
        let Some((host, now)) = self.ctx.as_ref().map(|c| (c.probes.clone(), c.now())) else {
            return;
        };
        let wants_tcp_stats = self.wants_tcp_stats();
        self.tcp_stats
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .sync(host.as_deref(), wants_tcp_stats);
        // macOS's host is the root helper, with `tcp_stats` only: the kernel probes see none.
        let host = host.filter(|_| !self.macos);
        let (runq, retrans) = self.wanted_probes();
        self.probes().sync(host.as_deref(), runq, retrans);
        let (want_perf, want_drops) = self.wanted_perf();
        let self_cost = self.perf && self.sections.cpu == Mode::Log;
        let state = self.perf_state();
        state.perf.sync(
            host.as_deref(),
            scribe_module_api::probe::PERF,
            want_perf,
            now,
        );
        state.drops.sync(
            host.as_deref(),
            scribe_module_api::probe::SKB_DROP,
            want_drops,
            now,
        );
        if !self_cost {
            state.usage = None;
        } else if state.usage.is_none() {
            state.usage = perf::self_usage().map(|u| (now, u));
        }
        let wanted = self.wanted_bpf();
        let state = self.perf_state();
        for probe in events::PROBES {
            let want = wanted
                .iter()
                .find(|(p, _)| *p == probe)
                .map(|(_, o)| o.clone());
            if want.is_none() && !state.bpf.contains_key(probe) {
                continue;
            }
            let counted = state.bpf.entry(probe).or_default();
            counted.sync(host.as_deref(), probe, want, now);
            if !counted.is_open() && counted.options().is_none() && counted.warnings().count() == 0
            {
                state.bpf.remove(probe);
            }
        }
    }

    fn close_perf(&mut self) {
        let state = self.perf_state();
        state.perf.close();
        state.drops.close();
        state.usage = None;
        state.cgroup_warnings.clear();
        state.cgroup_retry = 0;
        state.bpf.clear();
        state.tracepoint_warnings.clear();
    }

    /// This interval's perf, drop and self samples (step 4b).
    fn perf_samples(&mut self, now: SystemTime) -> Vec<Sample> {
        let sched = self.sections.sched == Mode::Log;
        let cpu = self.sections.cpu == Mode::Log;
        let state = self.perf_state();
        let mut out = Vec::new();
        if let Some(c) = state.perf.take(scribe_module_api::probe::PERF, now) {
            out.extend(perf::perf_samples(&c.before, &c.now, c.elapsed, sched, cpu));
            if cpu {
                out.extend(perf::cgroup_samples(&c.before, &c.now, c.elapsed));
            }
        }
        state.cgroup_warnings = perf::missing_cgroups(state.perf.last());
        if state.cgroup_warnings.is_empty() {
            state.cgroup_retry = 0;
        } else {
            state.cgroup_retry += 1;
        }
        if let Some(c) = state.drops.take(scribe_module_api::probe::SKB_DROP, now) {
            out.extend(perf::drop_samples(&c.before, &c.now, c.elapsed));
        }
        if let Some((then, before)) = state.usage {
            if let Some(cur) = perf::self_usage() {
                let elapsed = now.duration_since(then).unwrap_or_default();
                out.extend(perf::self_samples(&before, &cur, elapsed));
                state.usage = Some((now, cur));
            }
        }
        for (probe, counted) in &mut state.bpf {
            if let Some(c) = counted.take(probe, now) {
                out.extend(events::samples(probe, &c.before, &c.now, c.elapsed));
            }
        }
        state.tracepoint_warnings = events::missing_tracepoints(
            state
                .bpf
                .get(scribe_module_api::probe::TRACEPOINTS)
                .and_then(perf::Counted::last),
        );
        out
    }

    /// Hands the `tcp_retransmit` probe's events to the per-connection counts; whether the probe
    /// is open.
    fn take_probe_retransmits(&mut self) -> bool {
        let Some(events) = self.probes().retransmits() else {
            return false;
        };
        let mut sockets = self.sockets();
        for r in events {
            sockets.retransmit(r.local, r.remote);
        }
        true
    }

    /// Adds probe warnings to a healthy state.
    fn probe_health(&mut self) {
        let mut warnings = self.probes().warnings();
        let state = self.perf_state();
        warnings.extend(state.perf.warnings());
        warnings.extend(state.drops.warnings());
        warnings.extend(state.cgroup_warnings.iter().cloned());
        warnings.extend(state.bpf.values().flat_map(perf::Counted::warnings));
        warnings.extend(state.tracepoint_warnings.iter().cloned());
        if !warnings.is_empty() && self.health == ModuleHealth::Healthy {
            self.health = ModuleHealth::Degraded(warnings.join("; "));
        }
    }

    fn quality(&self) -> std::sync::MutexGuard<'_, quality::Quality> {
        self.quality.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn sockets(&self) -> std::sync::MutexGuard<'_, sockets::Sockets> {
        self.sockets.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Reads the open sockets into this interval's per-host values (only the retransmit baselines
    /// with `baseline`); a failure is a health warning.
    fn read_sockets(&mut self, baseline: bool) -> Option<String> {
        let counters = !self.take_probe_retransmits();
        let reader = self
            .socket_reader
            .get_mut()
            .unwrap_or_else(|p| p.into_inner());
        let Some(result) = reader() else {
            // No socket list (Windows, macOS): the interval's retransmit events. Names of flows
            // are kept for about an hour of disuse.
            if !baseline {
                let keep = (3_600 / self.interval.as_secs().max(1)).max(2);
                let readings = self.sockets().tick_events(keep);
                self.quality().sockets(readings);
            }
            return None;
        };
        self.socket_error = result.as_ref().err().map(ToString::to_string);
        match result {
            Ok(list) => {
                let readings = self.sockets().read(&list, counters);
                if !baseline {
                    self.quality().sockets(readings);
                }
                None
            }
            Err(e) => {
                self.sockets().clear();
                Some(if e.kind() == std::io::ErrorKind::NotFound {
                    "open sockets could not be read: this kernel has no sock_diag for TCP \
                     (CONFIG_INET_DIAG / tcp_diag); no per-host srtt or retransmits"
                        .to_owned()
                } else {
                    format!("open sockets could not be read: {e}")
                })
            }
        }
    }

    /// Take a reading as the baseline for the next interval.
    fn baseline(&mut self, now: SystemTime) {
        // Probes first: the first reading already has the root helper's TCP counters.
        self.sync_probes();
        let snap = self.read();
        self.prev = Some((now, snap));
        if self.hosts {
            if let Some(warning) = self.read_sockets(true) {
                if self.health == ModuleHealth::Healthy {
                    self.health = ModuleHealth::Degraded(warning);
                }
            }
        }
        self.probe_health();
    }
}

impl Module for KperfModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn configure(&mut self, doc: &ConfigDoc<'_>) -> Result<Reload, ModuleError> {
        let section: Section = doc.section(ID)?;
        let interval: Duration = section.interval.into();
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval) {
            return Err(SectionError::new(
                format!(
                    "[modules.kperf] interval must be between {}s and {}s",
                    MIN_INTERVAL.as_secs(),
                    MAX_INTERVAL.as_secs()
                ),
                doc.span_of(&["modules", ID, "interval"]),
            )
            .into());
        }
        if !(1..=MAX_INTERFACES).contains(&section.max_interfaces) {
            return Err(SectionError::new(
                format!("[modules.kperf] max_interfaces must be between 1 and {MAX_INTERFACES}"),
                doc.span_of(&["modules", ID, "max_interfaces"]),
            )
            .into());
        }
        if !(1..=MAX_TOP_HOSTS).contains(&section.top_hosts) {
            return Err(SectionError::new(
                format!("[modules.kperf] top_hosts must be between 1 and {MAX_TOP_HOSTS}"),
                doc.span_of(&["modules", ID, "top_hosts"]),
            )
            .into());
        }
        if let Some((name, mode)) = section
            .sections
            .all()
            .into_iter()
            .find(|(name, mode)| *mode != Mode::Off && !self.linux && LINUX_ONLY.contains(name))
        {
            return Err(SectionError::new(
                format!(
                    "[modules.kperf.sections] {name} = \"{}\": only on Linux (it counts with \
                     kernel probes); use \"off\" here",
                    mode.as_str()
                ),
                doc.span_of(&["modules", ID, "sections", name]),
            )
            .into());
        }
        let allow = &section.tracepoints.allow;
        if allow.len() > events::MAX_TRACEPOINTS {
            return Err(SectionError::new(
                format!(
                    "[modules.kperf.tracepoints] allow lists {} tracepoints; at most {}",
                    allow.len(),
                    events::MAX_TRACEPOINTS
                ),
                doc.span_of(&["modules", ID, "tracepoints", "allow"]),
            )
            .into());
        }
        if let Some(bad) = allow.iter().find(|t| !events::tracepoint_ok(t)) {
            return Err(SectionError::new(
                format!(
                    "[modules.kperf.tracepoints] allow: {bad:?} is not a tracepoint name such as \"sched:sched_switch\""
                ),
                doc.span_of(&["modules", ID, "tracepoints", "allow"]),
            )
            .into());
        }
        let capture_max: Duration = section.capture_max.into();
        if !(Duration::from_secs(1)..=scribe_module_api::CAPTURE_MAX).contains(&capture_max) {
            return Err(SectionError::new(
                "[modules.kperf] capture_max must be between 1s and 1h",
                doc.span_of(&["modules", ID, "capture_max"]),
            )
            .into());
        }
        if section.perf_cgroups.len() > perf::MAX_CGROUPS {
            return Err(SectionError::new(
                format!(
                    "[modules.kperf] perf_cgroups lists {} cgroups; at most {}",
                    section.perf_cgroups.len(),
                    perf::MAX_CGROUPS
                ),
                doc.span_of(&["modules", ID, "perf_cgroups"]),
            )
            .into());
        }
        let cgroups = section
            .perf_cgroups
            .iter()
            .map(|c| perf::cgroup_path(c))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|message| {
                SectionError::new(message, doc.span_of(&["modules", ID, "perf_cgroups"]))
            })?;
        if let Err((key, message)) = section.health.check() {
            return Err(
                SectionError::new(message, doc.span_of(&["modules", ID, "health", key])).into(),
            );
        }
        self.checks.configure(section.health.clone());
        self.health_config = section.health;
        self.interval = interval;
        self.max_interfaces = section.max_interfaces;
        self.hosts = section.hosts && section.sections.net == Mode::Log;
        self.top_hosts = section.top_hosts;
        if section.by_process != self.by_process || !self.hosts {
            self.quality().clear(); // keys of the other shape
            self.sockets().forget_names();
        }
        if !self.hosts {
            self.sockets().clear();
        }
        self.by_process = section.by_process;
        self.runq_scope = section.runq_scope;
        self.sections = section.sections;
        self.perf = section.perf;
        self.perf_hardware = section.perf_hardware;
        self.perf_cgroups = cgroups;
        self.capture_max = capture_max;
        self.summary = section.summary;
        let mut allow = section.tracepoints.allow;
        allow.sort();
        allow.dedup();
        self.tracepoints = allow;
        let (runq, retrans) = self.wanted_probes();
        let (want_perf, want_drops) = self.wanted_perf();
        self.manifest.needs.privileges = if runq.is_some()
            || retrans
            || want_perf.is_some()
            || want_drops.is_some()
            || self.live_perf()
            || self.may_bpf()
        {
            vec![Privilege::Bpf]
        } else {
            Vec::new()
        };
        if self.wants_tcp_stats() {
            self.manifest.needs.privileges.push(Privilege::RootCounters);
        }
        self.sync_probes();
        Ok(Reload::Live)
    }

    fn start(&mut self, ctx: ModuleContext) -> Result<(), ModuleError> {
        let now = ctx.now();
        self.ctx = Some(ctx);
        self.paused = false;
        self.baseline(now);
        Ok(())
    }

    fn pause(&mut self) {
        self.paused = true;
        self.prev = None;
        self.probes().close();
        self.tcp_stats
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .close();
        self.close_perf();
        self.live_state().close();
        self.quality().clear();
        self.sockets().clear();
    }

    fn resume(&mut self) {
        self.paused = false;
        if let Some(now) = self.ctx.as_ref().map(ModuleContext::now) {
            self.baseline(now);
        }
    }

    fn stop(&mut self) {
        self.ctx = None;
        self.prev = None;
        self.checks.clear();
        self.probes().close();
        self.tcp_stats
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .close();
        self.close_perf();
        self.live_state().close();
        self.quality().clear();
        self.sockets().clear();
    }

    fn health(&self) -> ModuleHealth {
        self.health.clone()
    }

    fn conditions(&self) -> Vec<scribe_module_api::Condition> {
        self.checks.conditions()
    }

    /// For `scribe kperf status`: the sections and settings in effect, where each per-host measure
    /// comes from, each probe's state and what the last tick wrote.
    fn details(&self) -> Option<serde_json::Value> {
        let probes = self.probes.lock().unwrap_or_else(|p| p.into_inner());
        let (runq, retrans_probe) = probes.states();
        let perf_state = self.perf_state.lock().unwrap_or_else(|p| p.into_inner());
        let live = self.live.lock().unwrap_or_else(|p| p.into_inner());
        let sections: serde_json::Map<String, serde_json::Value> = self
            .sections
            .all()
            .into_iter()
            .map(|(name, mode)| (name.to_owned(), mode.as_str().into()))
            .collect();
        let socket_source = if cfg!(target_os = "linux") {
            match &self.socket_error {
                Some(e) => format!("sock_diag failed: {e}"),
                None => "sock_diag".into(),
            }
        } else {
            "none".into()
        };
        let retrans_source = if !self.hosts {
            "off".to_owned()
        } else if probes.has_retransmits() {
            "tcp_retransmit probe".into()
        } else if cfg!(windows) {
            "Kernel-Network events".into()
        } else {
            socket_source.clone()
        };
        let mut out = serde_json::json!({
            "interval_s": self.interval.as_secs(),
            "summary": self.summary.as_str(),
            "sections": sections,
            "limits": self.health_config.limits(),
            "hosts": self.hosts,
            "top_hosts": self.top_hosts,
            "by_process": self.by_process,
            "runq_scope": self.runq_scope.as_str(),
            "running": self.ctx.is_some() && !self.paused,
            "sources": {
                "counters": if self.counters_read { "ok" } else { "none" },
                "srtt": if self.hosts { socket_source } else { "off".into() },
                "retrans": retrans_source,
            },
            "probes": {
                "runqlat": runq.describe(),
                "tcp_retransmit": retrans_probe.describe(),
                "perf": perf_state.perf.state.describe(),
                "skb_drop": perf_state.drops.state.describe(),
                "tcp_stats": match self.tcp_stats.lock().unwrap_or_else(|p| p.into_inner()).state() {
                    // scribed runs as root (or not as `[daemon] user`): sysctl answers directly.
                    probes::ProbeState::NoHost => "no root helper: read directly".to_owned(),
                    state => state.describe(),
                },
            },
            "perf": self.perf,
            "perf_cgroups": self.perf_cgroups,
            "capture_max_s": self.capture_max.as_secs(),
            "pmu": perf::pmu_state(
                &perf_state.perf,
                self.perf && self.sections.cpu == Mode::Log && self.perf_hardware == PerfHardware::Auto,
            ),
        });
        out["metrics"] = serde_json::json!(self.metrics(&perf_state.perf, &live.perf));
        // Whether an interval has passed: before, a live view has none of what is made once an
        // interval.
        out["interval_done"] = self.last_tick.is_some().into();
        for probe in events::PROBES {
            let state = perf_state
                .bpf
                .get(probe)
                .map_or_else(|| "off".to_owned(), |c| c.state.describe());
            out["probes"][probe] = state.into();
        }
        out["tracepoints"] = self.tracepoints.clone().into();
        out["live"] = serde_json::json!({
            "viewers": live.viewers.len(),
            "perf": live.perf.state.describe(),
            "skb_drop": live.drops.state.describe(),
        });
        for (probe, counted) in &live.bpf {
            out["live"][*probe] = counted.state.describe().into();
        }
        if let Some((at, counts)) = self.last_tick {
            out["last_tick_ms"] = at
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
                .into();
            out["samples_last_tick"] = counts.samples.into();
            out["hosts_last_tick"] = counts.hosts.into();
        }
        Some(out)
    }

    fn effective_config(&self) -> Option<toml::Table> {
        let mut table = toml::Table::new();
        table.insert(
            "interval".into(),
            toml::Value::String(HumanDuration::from_secs(self.interval.as_secs()).to_string()),
        );
        table.insert(
            "max_interfaces".into(),
            toml::Value::Integer(i64::try_from(self.max_interfaces).unwrap_or(i64::MAX)),
        );
        let sections: toml::Table = self
            .sections
            .all()
            .into_iter()
            .map(|(name, mode)| (name.to_owned(), toml::Value::String(mode.as_str().into())))
            .collect();
        table.insert("hosts".into(), toml::Value::Boolean(self.hosts));
        table.insert(
            "top_hosts".into(),
            toml::Value::Integer(i64::try_from(self.top_hosts).unwrap_or(i64::MAX)),
        );
        table.insert("by_process".into(), toml::Value::Boolean(self.by_process));
        table.insert("perf".into(), toml::Value::Boolean(self.perf));
        table.insert(
            "perf_hardware".into(),
            toml::Value::String(self.perf_hardware.as_str().into()),
        );
        table.insert(
            "summary".into(),
            toml::Value::String(self.summary.as_str().into()),
        );
        table.insert(
            "capture_max".into(),
            toml::Value::String(HumanDuration::from_secs(self.capture_max.as_secs()).to_string()),
        );
        table.insert(
            "perf_cgroups".into(),
            toml::Value::Array(
                self.perf_cgroups
                    .iter()
                    .map(|c| toml::Value::String(c.clone()))
                    .collect(),
            ),
        );
        table.insert(
            "runq_scope".into(),
            toml::Value::String(self.runq_scope.as_str().into()),
        );
        table.insert("sections".into(), toml::Value::Table(sections));
        let mut tracepoints = toml::Table::new();
        tracepoints.insert(
            "allow".into(),
            toml::Value::Array(
                self.tracepoints
                    .iter()
                    .map(|t| toml::Value::String(t.clone()))
                    .collect(),
            ),
        );
        table.insert("tracepoints".into(), toml::Value::Table(tracepoints));
        let h = &self.health_config;
        let mut health = toml::Table::new();
        health.insert("enabled".into(), toml::Value::Boolean(h.enabled));
        for (key, value) in [
            ("retrans_ratio", h.retrans_ratio),
            ("if_errors_per_s", h.if_errors_per_s),
            ("dns_p90_ms", h.dns_p90_ms),
            ("cpu_pressure", h.cpu_pressure),
            ("runq_p99_ms", h.runq_p99_ms),
        ] {
            health.insert(key.into(), toml::Value::Float(value));
        }
        health.insert(
            "for_intervals".into(),
            toml::Value::Integer(i64::from(h.for_intervals)),
        );
        table.insert("health".into(), toml::Value::Table(health));
        Some(table)
    }

    fn source(&mut self) -> Option<&mut dyn Source> {
        Some(self)
    }

    fn live(&mut self) -> Option<&mut dyn Live> {
        Some(self)
    }

    fn flow_hook(&self) -> Option<&dyn FlowHook> {
        Some(self)
    }
}

impl KperfModule {
    /// The key a flow is reported under: host name in lower case, else the destination IP; the
    /// program with `by_process`.
    fn host(&self, e: &scribe_core::FlowEvent) -> sockets::HostKey {
        let host = match &e.hostname {
            Some(name) => name.to_ascii_lowercase(),
            None => e.dst_ip.to_string(),
        };
        let process = if self.by_process {
            e.process_path.clone()
        } else {
            None
        };
        (host, process)
    }
}

impl FlowHook for KperfModule {
    fn on_flow(&self, flow: &FlowContext<'_>) -> HookOutput {
        if !self.hosts || self.paused || flow.event.kind != FlowKind::NewFlow {
            return HookOutput::default();
        }
        if let Some(handshake) = flow.handshake {
            let (host, process) = self.host(flow.event);
            self.quality().connect(host, process, handshake);
        }
        if flow.event.proto == Protocol::Tcp {
            let e = flow.event;
            self.sockets().flow(
                e.src,
                std::net::SocketAddr::new(e.dst_ip, e.dst_port),
                self.host(e),
            );
        }
        HookOutput::default()
    }

    fn on_dns(&self, dns: &DnsTiming) {
        if self.hosts && !self.paused {
            self.quality().dns(dns.resolver.to_string(), dns.rtt);
        }
    }

    fn on_retransmit(&self, retransmit: &Retransmit) {
        if self.hosts && !self.paused {
            self.sockets()
                .retransmit(retransmit.local, retransmit.remote);
        }
    }
}

impl Source for KperfModule {
    fn interval(&self) -> Duration {
        self.interval
    }

    fn tick(&mut self, now: SystemTime) {
        if self.paused || self.ctx.is_none() {
            return;
        }
        let wanted = self.sections.wanted();
        let cur = self.read();
        self.probes().begin_tick();
        let runq = if wanted.sched {
            self.probes().runq_samples()
        } else {
            Vec::new()
        };
        let perf_samples = self.perf_samples(now);
        if self.perf_state().cgroup_retry >= perf::CGROUP_RETRY_TICKS {
            // Missing cgroups may exist by now (a service started): open the counters again.
            let state = self.perf_state();
            state.perf.close();
            state.cgroup_retry = 0;
            self.sync_probes();
        }
        if self.hosts {
            if let Some(warning) = self.read_sockets(false) {
                if self.health == ModuleHealth::Healthy {
                    self.health = ModuleHealth::Degraded(warning);
                }
            }
        }
        self.probe_health();
        let dns = self.hosts.then(|| self.quality().dns_overall()).flatten();
        let hosts = if self.hosts {
            let top = self.top_hosts;
            self.quality().drain(top)
        } else {
            Vec::new()
        };
        if let Some((then, prev)) = &self.prev {
            let elapsed = now.duration_since(*then).unwrap_or_default();
            let mut inputs = health::Inputs::from_counters(prev, &cur, elapsed);
            if self.sections.net == Mode::Off {
                inputs.segments = None;
                inputs.interfaces.clear();
            }
            if self.sections.sched == Mode::Off {
                inputs.cpu_pressure = None;
            }
            inputs.dns = dns;
            inputs.runq_p99_us = runq
                .iter()
                .find(|s| s.labels.iter().any(|(k, v)| *k == "stat" && v == "p99"))
                .map(|s| s.value);
            self.checks.observe(now, &inputs);
        }
        if let Some(ctx) = &self.ctx {
            let counters = match &self.prev {
                Some((then, prev)) => {
                    let elapsed = now.duration_since(*then).unwrap_or_default();
                    samples(prev, &cur, elapsed, wanted)
                }
                None => Vec::new(),
            };
            let hosts_seen: std::collections::BTreeSet<&str> = hosts
                .iter()
                .flat_map(|s| s.labels.iter())
                .filter(|(k, _)| *k == "host")
                .map(|(_, v)| v.as_str())
                .collect();
            let counts = TickCounts {
                samples: counters.len() + runq.len() + hosts.len() + perf_samples.len(),
                hosts: hosts_seen.len(),
            };
            self.last_tick = Some((now, counts));
            let logged_summary = match (&self.prev, self.summary) {
                (Some((then, prev)), SummaryMode::Log) => {
                    let demand = summary::logged_sections(&self.sections.all());
                    let mut wanted = Wanted::default();
                    demand.iter().for_each(|n| wanted.add(n));
                    let elapsed = now.duration_since(*then).unwrap_or_default();
                    summary::summary(&samples(prev, &cur, elapsed, wanted), &demand)
                }
                _ => Vec::new(),
            };
            self.last_interval = runq
                .iter()
                .chain(hosts.iter())
                .filter(|s| summary::PER_INTERVAL.contains(&s.name))
                .cloned()
                .collect();
            for s in counters
                .into_iter()
                .chain(runq)
                .chain(perf_samples)
                .chain(hosts)
                .chain(logged_summary)
            {
                ctx.emitter.metric(metric(s, now));
            }
        }
        self.prev = Some((now, cur));
    }
}

fn metric(s: Sample, now: SystemTime) -> MetricSample {
    MetricSample {
        ts: now,
        module: ID.into(),
        name: s.name.into(),
        labels: s
            .labels
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<BTreeMap<_, _>>(),
        value: s.value,
    }
}

impl Live for KperfModule {
    fn frame(
        &mut self,
        viewer: u64,
        views: &[String],
        now: SystemTime,
    ) -> Result<LiveFrame, String> {
        let with_interval = views.len() > 1 && views.iter().any(|v| v == available::INTERVAL_VIEW);
        let sections: Vec<String> = views
            .iter()
            .filter(|v| !with_interval || *v != available::INTERVAL_VIEW)
            .cloned()
            .collect();
        let views = sections.as_slice();
        let summary_view = views.len() == 1 && views[0] == summary::VIEW;
        let (on, off) = summary::split(&self.sections.all());
        let shown = if summary_view {
            live::chosen(&[], &self.sections.all())?
        } else {
            live::chosen(views, &self.sections.all())?
        };
        let last_interval = if summary_view || with_interval {
            self.last_interval
                .iter()
                .filter(|s| {
                    shown.has(if s.name == probes::RUNQ {
                        "sched"
                    } else {
                        "net"
                    })
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if self.paused || self.ctx.is_none() {
            return Ok(LiveFrame {
                samples: Vec::new(),
                notes: vec!["kperf is paused (scribed is hibernating)".into()],
            });
        }
        // macOS's host is the root helper (`tcp_stats` only): live probes see none.
        let host = self
            .ctx
            .as_ref()
            .and_then(|c| c.probes.clone())
            .filter(|_| !self.macos);
        let perf_on = self.perf;
        let hardware = self.perf_hardware == PerfHardware::Auto;
        let cgroups = self.perf_cgroups.clone();
        let live_bpf: Vec<&str> = LIVE_SECTIONS_ALL
            .into_iter()
            .filter(|s| self.live_bpf(s))
            .collect();
        let tracepoints = self.tracepoints.clone();
        let cur = self.read_counters();
        let state = self.live_state();
        if !state.viewers.contains_key(&viewer) && state.viewers.len() >= live::MAX_VIEWERS {
            return Err(format!(
                "kperf: at most {} live viewers at a time",
                live::MAX_VIEWERS
            ));
        }
        state
            .viewers
            .entry(viewer)
            .and_modify(|v| v.shown = shown)
            .or_insert_with(|| live::Viewer::new(shown, now))
            .last = now;
        state.empty_since = None;
        let all = state.union();
        let mut notes = Vec::new();
        let (mut cur_perf, mut cur_drops) = (None, None);
        if perf_on {
            let want = perf::perf_options(all.sched, all.cpu, hardware, &cgroups);
            let was = state.perf.options().cloned();
            state
                .perf
                .sync(host.as_deref(), scribe_module_api::probe::PERF, want, now);
            if state.perf.options() != was.as_ref() {
                state.viewers.values_mut().for_each(|v| v.perf = None);
            } else {
                let _ = state.perf.take(scribe_module_api::probe::PERF, now);
            }
            cur_perf = state.perf.last().cloned();
            let want = perf::drop_options(all.net);
            let was = state.drops.options().cloned();
            state.drops.sync(
                host.as_deref(),
                scribe_module_api::probe::SKB_DROP,
                want,
                now,
            );
            if state.drops.options() != was.as_ref() {
                state.viewers.values_mut().for_each(|v| v.drops = None);
            } else {
                let _ = state.drops.take(scribe_module_api::probe::SKB_DROP, now);
            }
            cur_drops = state.drops.last().cloned();
            notes.extend(state.perf.warnings());
            notes.extend(state.drops.warnings());
            notes.extend(
                perf::missing_cgroups(cur_perf.as_ref())
                    .into_iter()
                    .filter(|_| shown.cpu),
            );
        } else if shown.cpu || shown.sched || shown.net {
            notes.push("perf counters and drops are off (perf = false in [modules.kperf])".into());
        }
        // The step 10 probes for the sections any viewer shows.
        let mut cur_bpf = BTreeMap::new();
        for probe in events::PROBES {
            let section = events::section_of(probe);
            let want = (live_bpf.contains(&section) && all.has(section))
                .then(|| events::probe_for(section, &tracepoints).map(|(_, o)| o))
                .flatten();
            if want.is_none() && !state.bpf.contains_key(probe) {
                continue;
            }
            let counted = state.bpf.entry(probe).or_default();
            let was = counted.options().cloned();
            counted.sync(host.as_deref(), probe, want.clone(), now);
            if counted.options() != was.as_ref() {
                state.viewers.values_mut().for_each(|v| {
                    v.bpf.remove(probe);
                });
            } else {
                let _ = counted.take(probe, now);
            }
            if shown.has(section) {
                notes.extend(counted.warnings());
                if probe == scribe_module_api::probe::TRACEPOINTS {
                    notes.extend(events::missing_tracepoints(counted.last()));
                }
            }
            if let Some(last) = counted.last() {
                cur_bpf.insert(probe, last.clone());
            }
            if want.is_none() {
                state.bpf.remove(probe);
            }
        }
        let v = state.viewers.get_mut(&viewer).expect("inserted above");
        let mut out = Vec::new();
        match &v.snap {
            Some((then, prev)) => {
                let elapsed = now.duration_since(*then).unwrap_or_default();
                out.extend(samples(prev, &cur, elapsed, shown));
            }
            None => notes.push("first frame: rates from the next one".into()),
        }
        if let (Some((then, before)), Some(now_map)) = (&v.perf, &cur_perf) {
            let elapsed = now.duration_since(*then).unwrap_or_default();
            out.extend(perf::perf_samples(
                before,
                now_map,
                elapsed,
                shown.sched,
                shown.cpu,
            ));
            if shown.cpu {
                out.extend(perf::cgroup_samples(before, now_map, elapsed));
            }
        }
        if let (Some((then, before)), Some(now_map), true) = (&v.drops, &cur_drops, shown.net) {
            let elapsed = now.duration_since(*then).unwrap_or_default();
            out.extend(perf::drop_samples(before, now_map, elapsed));
        }
        for (probe, now_map) in &cur_bpf {
            if !shown.has(events::section_of(probe)) {
                continue;
            }
            if let Some((then, before)) = v.bpf.get(probe) {
                let elapsed = now.duration_since(*then).unwrap_or_default();
                out.extend(events::samples(probe, before, now_map, elapsed));
            }
        }
        v.snap = Some((now, cur));
        v.perf = cur_perf.map(|c| (now, c));
        v.drops = cur_drops.map(|c| (now, c));
        v.bpf = cur_bpf.into_iter().map(|(p, m)| (p, (now, m))).collect();
        out.extend(last_interval);
        if summary_view {
            let more = summary::live(&out, &on);
            out = summary::summary(&out, &on);
            out.extend(more);
            notes.extend(summary::off_note(&off));
        }
        Ok(LiveFrame {
            samples: out.into_iter().map(|s| metric(s, now)).collect(),
            notes,
        })
    }

    fn capture_max(&self) -> Option<Duration> {
        Some(self.capture_max)
    }

    fn series(&self, views: &[String]) -> Result<u64, String> {
        if views.len() == 1 && views[0] == summary::VIEW {
            live::chosen(&[], &self.sections.all())?;
            return Ok(summary::series(&summary::split(&self.sections.all()).0));
        }
        let shown = live::chosen(views, &self.sections.all())?;
        let probes: u64 = events::PROBES
            .iter()
            .filter(|p| {
                let section = events::section_of(p);
                self.live_bpf(section) && shown.has(section)
            })
            .map(|p| events::series(p, self.tracepoints.len()))
            .sum();
        let (interfaces, disks) = self
            .prev
            .as_ref()
            .map_or((self.max_interfaces, MAX_DISKS), |(_, s)| {
                (s.interfaces.len(), s.disks.len())
            });
        Ok(probes + live::series(shown, interfaces, disks, self.perf, self.perf_cgroups.len()))
    }

    fn leave(&mut self, viewer: u64, now: SystemTime) {
        let state = self.live_state();
        if state.viewers.remove(&viewer).is_some() && state.viewers.is_empty() {
            state.empty_since = Some(now);
        }
    }

    fn idle(&mut self, now: SystemTime) {
        let state = self.live_state();
        // A viewer that stopped asking without leaving (it can't, through the daemon; a guard).
        let before = state.viewers.len();
        state.viewers.retain(|_, v| {
            now.duration_since(v.last).unwrap_or_default() <= LIVE_MAX_STEP + LIVE_LINGER
        });
        if before > 0 && state.viewers.is_empty() && state.empty_since.is_none() {
            state.empty_since = Some(now);
        }
        if let Some(since) = state.empty_since {
            if state.viewers.is_empty()
                && now.duration_since(since).unwrap_or_default() >= LIVE_LINGER
            {
                state.close();
            }
        }
    }
}
