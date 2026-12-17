//! Kernel probes through the daemon's probe host (spec 4, step 4; Linux with eBPF):
//!
//! - `runqlat` for `kperf.runq_latency_us` (section `sched`, spec 2.3): the time from a task's
//!   wakeup to running, per interval as cumulative log2 buckets `{le}` (times **below** `le`
//!   microseconds, `le` = 2, 4 … 131,072) and `{stat = p50 | p99}` (the `le` of the bucket the
//!   quantile falls in). Only scribed's threads with `runq_scope = "scribed"` (default), every
//!   task with `"all"`.
//! - `tcp_retransmit` for `kperf.retrans` (spec 2.2): every retransmitted segment with its
//!   addresses, closed connections and SYN retries included; it replaces the `sock_diag` counters
//!   for retransmits while it is open.
//!
//! `runqlat` failing to open where there is a host (no eBPF, no capabilities, an old kernel) is a
//! health warning; kperf goes on without it. Without `tcp_retransmit` the socket counters stand
//! in, without a warning. Systems without a probe host (macOS, Windows) have neither, silently; macOS's
//! host (the root helper) serves only `tcp_stats` ([`TcpStats`]). Probes are closed while hibernating and opened again on waking.

use scribe_module_api::probe::{HISTOGRAM_BUCKETS, RUNQLAT, TCP_RETRANSMIT, TCP_STATS};
use scribe_module_api::{Probe, ProbeHost, ProbeOptions, ProbeReading, Retransmit};

use crate::snapshot::Sample;

pub const RUNQ: &str = "kperf.runq_latency_us";
/// Cumulative buckets reported: `le` = 2^1 … 2^17 µs.
pub const RUNQ_REPORTED: usize = 17;

#[derive(Default)]
pub struct Probes {
    runq: Option<Box<dyn Probe>>,
    /// The last cumulative histogram read.
    runq_prev: Option<Vec<u64>>,
    runq_options: Option<ProbeOptions>,
    retrans: Option<Box<dyn Probe>>,
    retrans_lost: u64,
    /// From opening, until the next [`Probes::sync`].
    open_warnings: Vec<String>,
    /// From reading, until the next [`Probes::begin_tick`].
    read_warnings: Vec<String>,
    /// What became of the last attempt to open each probe, for `scribe kperf status`.
    runq_state: ProbeState,
    retrans_state: ProbeState,
}

/// One probe's state for `scribe kperf status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProbeState {
    /// Not wanted, or closed (hibernation).
    #[default]
    Off,
    Loaded,
    /// This system has no probe host (macOS, Windows).
    NoHost,
    Failed(String),
}

impl ProbeState {
    pub fn describe(&self) -> String {
        match self {
            ProbeState::Off => "off".into(),
            ProbeState::Loaded => "loaded".into(),
            ProbeState::NoHost => "not on this system".into(),
            ProbeState::Failed(why) => format!("failed: {why}"),
        }
    }
}

impl Probes {
    /// Opens the probes wanted that aren't open (again, for other options) and closes those not
    /// wanted. `host` is `None` where the system has none: then nothing opens, silently.
    /// `tcp_retransmit` failing to open is silent too (the socket counters stand in); `runqlat`
    /// failing is a warning until the next sync.
    pub fn sync(
        &mut self,
        host: Option<&dyn ProbeHost>,
        runq: Option<ProbeOptions>,
        retrans: bool,
    ) {
        self.open_warnings.clear();
        if self.runq.is_some() && runq.as_ref() != self.runq_options.as_ref() {
            self.close_runq();
        }
        let Some(host) = host else {
            self.close();
            let state = |wanted: bool| {
                if wanted {
                    ProbeState::NoHost
                } else {
                    ProbeState::Off
                }
            };
            self.runq_state = state(runq.is_some());
            self.retrans_state = state(retrans);
            return;
        };
        match runq {
            Some(options) if self.runq.is_none() => match host.open(RUNQLAT, &options) {
                Ok(p) => {
                    self.runq = Some(p);
                    self.runq_options = Some(options);
                    self.runq_state = ProbeState::Loaded;
                    self.runq_samples(); // the baseline
                }
                Err(e) => {
                    self.open_warnings.push(format!("{RUNQLAT}: {e}"));
                    self.runq_state = ProbeState::Failed(e.to_string());
                }
            },
            None => self.close_runq(),
            Some(_) => {}
        }
        match (retrans, self.retrans.is_some()) {
            (true, false) => match host.open(TCP_RETRANSMIT, &ProbeOptions::default()) {
                Ok(p) => {
                    self.retrans = Some(p);
                    self.retrans_lost = 0;
                    self.retrans_state = ProbeState::Loaded;
                    let _ = self.retransmits(); // nothing from before
                }
                Err(e) => self.retrans_state = ProbeState::Failed(e.to_string()),
            },
            (false, true) => {
                self.retrans = None;
                self.retrans_state = ProbeState::Off;
            }
            _ => {}
        }
    }

    /// Each probe's state: (`runqlat`, `tcp_retransmit`).
    pub fn states(&self) -> (&ProbeState, &ProbeState) {
        (&self.runq_state, &self.retrans_state)
    }

    pub fn has_runq(&self) -> bool {
        self.runq.is_some()
    }

    /// Closes `runqlat` (to load it again with other options).
    pub fn close_runq(&mut self) {
        self.runq = None;
        self.runq_prev = None;
        self.runq_options = None;
        self.runq_state = ProbeState::Off;
    }

    pub fn close(&mut self) {
        self.close_runq();
        self.retrans = None;
        self.retrans_state = ProbeState::Off;
        self.open_warnings.clear();
        self.read_warnings.clear();
    }

    /// Starts a tick: read warnings of the last one are dropped.
    pub fn begin_tick(&mut self) {
        self.read_warnings.clear();
    }

    /// Health warnings from opening or reading probes.
    pub fn warnings(&self) -> Vec<String> {
        self.open_warnings
            .iter()
            .chain(&self.read_warnings)
            .cloned()
            .collect()
    }

    /// Whether `tcp_retransmit` is open (retransmits come from it, not from counters).
    pub fn has_retransmits(&self) -> bool {
        self.retrans.is_some()
    }

    /// The interval's run-queue samples (none on the first read after opening).
    pub fn runq_samples(&mut self) -> Vec<Sample> {
        let Some(probe) = self.runq.as_mut() else {
            return Vec::new();
        };
        let now = match probe.read() {
            Ok(ProbeReading::Histogram(h)) => h,
            Ok(_) => return Vec::new(),
            Err(e) => {
                self.read_warnings.push(format!("{RUNQLAT}: {e}"));
                return Vec::new();
            }
        };
        let out = match &self.runq_prev {
            Some(prev) => {
                let delta: Vec<u64> = now
                    .iter()
                    .zip(prev.iter().chain(std::iter::repeat(&0)))
                    .map(|(n, p)| n.saturating_sub(*p))
                    .collect();
                histogram_samples(&delta)
            }
            None => Vec::new(),
        };
        self.runq_prev = Some(now);
        out
    }

    /// Retransmits since the last read; `None` without the probe.
    pub fn retransmits(&mut self) -> Option<Vec<Retransmit>> {
        let probe = self.retrans.as_mut()?;
        match probe.read() {
            Ok(ProbeReading::Retransmits { events, lost }) => {
                if lost > self.retrans_lost {
                    self.read_warnings.push(format!(
                        "{TCP_RETRANSMIT}: {} events lost (ring buffer full)",
                        lost - self.retrans_lost
                    ));
                    self.retrans_lost = lost;
                }
                Some(events)
            }
            Ok(_) => Some(Vec::new()),
            Err(e) => {
                self.read_warnings.push(format!("{TCP_RETRANSMIT}: {e}"));
                Some(Vec::new())
            }
        }
    }
}

/// Samples for one interval's histogram (`HISTOGRAM_BUCKETS` slots: slot k counts times in
/// [2^k, 2^(k+1)) µs): cumulative `{le = 2^(k+1)}` for k < [`RUNQ_REPORTED`], and `p50` / `p99`.
/// Nothing for an interval without samples.
pub fn histogram_samples(slots: &[u64]) -> Vec<Sample> {
    let total: u64 = slots.iter().take(HISTOGRAM_BUCKETS).sum();
    if total == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cumulative = 0u64;
    for (k, n) in slots.iter().take(RUNQ_REPORTED).enumerate() {
        cumulative += n;
        out.push(Sample {
            name: RUNQ,
            labels: vec![("le", (1u64 << (k + 1)).to_string())],
            value: cumulative as f64,
        });
    }
    for (stat, q) in [("p50", 0.5), ("p99", 0.99)] {
        let rank = ((q * total as f64).ceil() as u64).max(1);
        let mut seen = 0u64;
        let mut le = 1u64 << slots.len().min(HISTOGRAM_BUCKETS);
        for (k, n) in slots.iter().enumerate() {
            seen += n;
            if seen >= rank {
                le = 1u64 << (k + 1);
                break;
            }
        }
        out.push(Sample {
            name: RUNQ,
            labels: vec![("stat", stat.into())],
            value: le as f64,
        });
    }
    out
}

/// macOS: `struct tcpstat` through the root helper (step 12). macOS 27 shows it to root only, so
/// scribed running as `[daemon] user` reads zeros itself; with the helper's probe open, the TCP
/// counters (segments sent and retransmitted, connect drops, timeouts) come from it instead.
#[derive(Default)]
pub struct TcpStats {
    probe: Option<Box<dyn Probe>>,
    state: ProbeState,
}

impl TcpStats {
    /// Opens the probe when `wanted` and closed, closes it when not. Without a host (scribed runs
    /// as root, or not on macOS) nothing opens and the counters come from `sysctl` directly.
    pub fn sync(&mut self, host: Option<&dyn ProbeHost>, wanted: bool) {
        if !wanted {
            self.close();
            return;
        }
        if self.probe.is_some() {
            return;
        }
        let Some(host) = host else {
            self.state = ProbeState::NoHost;
            return;
        };
        match host.open(TCP_STATS, &ProbeOptions::default()) {
            Ok(p) => {
                self.probe = Some(p);
                self.state = ProbeState::Loaded;
            }
            Err(e) => self.state = ProbeState::Failed(e.to_string()),
        }
    }

    pub fn close(&mut self) {
        self.probe = None;
        self.state = ProbeState::Off;
    }

    pub fn state(&self) -> &ProbeState {
        &self.state
    }

    /// The struct, when the probe is open and answers; a failed read keeps the probe open and
    /// says why in the state (the helper may come back), and the counters read directly stand.
    pub fn read(&mut self) -> Option<Vec<u8>> {
        let result = self.probe.as_mut()?.read();
        match result {
            Ok(ProbeReading::Raw(bytes)) => {
                self.state = ProbeState::Loaded;
                Some(bytes)
            }
            Ok(other) => {
                self.state = ProbeState::Failed(format!("unexpected reading {other:?}"));
                None
            }
            Err(e) => {
                self.state = ProbeState::Failed(e.to_string());
                None
            }
        }
    }
}
