use std::fmt;
use std::sync::mpsc::{SendError, Sender};
use std::sync::Arc;
use std::time::Duration;

use crate::Observation;

/// Where a sensor sends its observations. Cheap to clone and usable from any thread; `send`
/// never blocks. The daemon hands sensors one that feeds its async loop directly (no forwarding
/// thread, so one thread wake-up less per observation); tests and conformance suites pass a
/// `std::sync::mpsc::Sender` with `.into()`.
#[derive(Clone)]
pub struct ObservationSender(Arc<dyn Fn(Observation) -> Option<Observation> + Send + Sync>);

impl ObservationSender {
    /// `deliver` hands the observation on and returns `None`, or gives it back when the receiver
    /// is gone.
    pub fn new(
        deliver: impl Fn(Observation) -> Option<Observation> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(deliver))
    }

    /// Fails only when the receiving side has gone away; the sensor should stop sending then.
    /// Same error as `std::sync::mpsc::Sender::send`, so sensors use it the same way.
    #[allow(clippy::result_large_err)]
    pub fn send(&self, obs: Observation) -> Result<(), SendError<Observation>> {
        match (self.0)(obs) {
            None => Ok(()),
            Some(back) => Err(SendError(back)),
        }
    }
}

impl From<Sender<Observation>> for ObservationSender {
    fn from(tx: Sender<Observation>) -> Self {
        Self::new(move |obs| tx.send(obs).err().map(|e| e.0))
    }
}

impl fmt::Debug for ObservationSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObservationSender")
    }
}

/// A platform capture backend. Implementations push observations (normalized events plus the
/// first client bytes) into `out`. `start` may be called again after `stop`.
pub trait Sensor: Send {
    fn name(&self) -> &'static str;
    /// Whether events carry pid / process path.
    fn has_process_info(&self) -> bool;
    fn start(&mut self, out: ObservationSender) -> Result<(), SensorError>;
    fn stop(&mut self);
    /// Whether an enabled module needs client bytes past the first request (set before `start`).
    /// Sensors that always send what they have can ignore it.
    fn set_payload(&mut self, _needed: bool) {}
    /// How many new flows got a process: the socket-table lookup (with its table reads) and
    /// native sensors that join kernel records with packets.
    fn attribution(&self) -> Option<AttributionStats> {
        None
    }
    /// The network adapters packet capture can use, and which it uses now (empty for sensors that
    /// don't capture packets).
    fn interfaces(&self) -> Vec<Interface> {
        Vec::new()
    }
    /// Capture on these adapters from the next `start` (empty = automatic). `false` when this
    /// sensor has no adapters to choose.
    fn set_interfaces(&mut self, _names: Vec<String>) -> bool {
        false
    }
}

/// A network adapter as packet capture sees it (`scribe interfaces`, the desktop app's Capture
/// settings).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    /// The capture device name (`\\Device\\NPF_{…}` on Windows, `en0` on macOS, `eth0` on Linux).
    pub name: String,
    /// What the system calls it (the adapter's name on Windows); may be empty.
    pub description: String,
    pub addresses: Vec<std::net::IpAddr>,
    /// Up, connected and with an address other than a link-local one: automatic capture takes it.
    pub connected: bool,
    /// Captured on now.
    pub captured: bool,
}

/// Process attribution: new flows that got a process or not, and for the socket-table lookup
/// (plan option P) how long reading the table takes (all zero for native sensors).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttributionStats {
    /// New flows that got their process from the table.
    pub attributed: u64,
    /// New flows whose socket was not in the table (already closed, or not readable).
    pub missed: u64,
    /// Reads of the whole table.
    pub scans: u64,
    /// Reads that took longer than the scan budget; each one spaces the next reads out.
    pub slow_scans: u64,
    pub last_scan: Duration,
    pub max_scan: Duration,
}

impl AttributionStats {
    /// Share of new flows with a process, `None` before the first one.
    pub fn hit_rate(&self) -> Option<f64> {
        let total = self.attributed + self.missed;
        (total > 0).then_some(self.attributed as f64 / total as f64)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SensorError {
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    #[error("permission denied: {0}")]
    Permission(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
