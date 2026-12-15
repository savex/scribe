//! Kernel probes for modules (specs 7.4.4, kperf spec 4): modules never load eBPF programs
//! themselves. They ask the sensors' probe host for one of a fixed set of probes **by name**; the
//! host loads and attaches it in the privileged part of scribed (the capability keeper on Linux)
//! and gives back a [`Probe`] that the module reads without privileges. Dropping the probe
//! detaches it.
//!
//! The daemon offers a host only to modules whose manifest declares [`Privilege::Bpf`]
//! ([`crate::Privilege`]), and only on systems with one (Linux).

use std::fmt;

use crate::Retransmit;

/// Run-queue latency: a log2 histogram of the time from a task's wakeup to running.
pub const RUNQLAT: &str = "runqlat";
/// Every TCP segment the kernel sends again (`tcp:tcp_retransmit_skb`), with its addresses.
pub const TCP_RETRANSMIT: &str = "tcp_retransmit";
/// The probes a host knows.
pub const PROBES: [&str; 2] = [RUNQLAT, TCP_RETRANSMIT];

/// Buckets of [`ProbeReading::Histogram`]: bucket `k` counts values below `2^(k+1)` µs and at
/// least `2^k` (bucket 0: below 2 µs); the last also takes everything longer.
pub const HISTOGRAM_BUCKETS: usize = 27;

/// How to load a probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOptions {
    /// `runqlat`: only the threads of this process (`runq_scope = "scribed"`); `None`: all.
    pub tgid: Option<u32>,
}

/// What one read of a probe gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeReading {
    /// Counts per [`HISTOGRAM_BUCKETS`] bucket since the probe was attached (cumulative).
    Histogram(Vec<u64>),
    /// Retransmitted segments since the last read, and how many the kernel couldn't hand over
    /// since the probe was attached (ring buffer full).
    Retransmits { events: Vec<Retransmit>, lost: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// No such probe.
    Unknown(String),
    /// This system or kernel can't load it (no eBPF, no BTF, no capabilities).
    Unavailable(String),
    /// Reading an attached probe failed.
    Read(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeError::Unknown(name) => write!(f, "no probe named '{name}'"),
            ProbeError::Unavailable(why) => write!(f, "probe unavailable: {why}"),
            ProbeError::Read(why) => write!(f, "probe read failed: {why}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// An attached probe. Reading needs no privileges; dropping it detaches the probe.
pub trait Probe: Send {
    fn read(&mut self) -> Result<ProbeReading, ProbeError>;
}

/// Loads fixed probes in the privileged part of scribed.
pub trait ProbeHost: Send + Sync {
    fn open(&self, name: &str, options: &ProbeOptions) -> Result<Box<dyn Probe>, ProbeError>;
}
