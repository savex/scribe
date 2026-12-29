//! Interface between `scribed` and its modules (specs 7.4).
//!
//! A module is compiled in, chosen by Cargo feature, and registered with the daemon's
//! `ModuleRegistry`. It describes itself with a [`Manifest`], reads its own config section through
//! [`ConfigDoc`], and produces data only through the generic outputs: flow notes (from a
//! [`FlowHook`]), module records, metric samples and module state (through the [`Emitter`]).
//! New modules must pass `scribe-module-conformance`.

mod config;
mod manifest;
pub mod probe;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::{Clock, FlowEvent};
use serde_json::Value;

pub use config::{ConfigDoc, SectionError};
pub use manifest::{Access, Call, Manifest, ManifestError, Needs, Privilege, RecordKind};
pub use probe::{Probe, ProbeError, ProbeHost, ProbeOptions, ProbeReading};
pub use scribe_core::{MetricSample, ModuleRecord, Notes};

/// Boxed future for the object-safe traits here.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Read access to stored module records, for a module's API service (specs 7.4.5). The daemon
/// implements it over its event sinks, so a module never depends on storage.
pub trait RecordReader: Send + Sync {
    /// Up to `limit` records of `kind` (e.g. `url.request`), newest last: only those for `host`
    /// when given, and only from `since` on when given.
    fn records<'a>(
        &'a self,
        kind: &'a str,
        host: Option<&'a str>,
        since: Option<SystemTime>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ModuleRecord>, String>>;
}

/// How a new config was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reload {
    /// Every change took effect.
    Live,
    /// These settings changed but only apply after a restart (the old values stay in use).
    NeedsRestart(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleHealth {
    Healthy,
    Degraded(String),
    Unhealthy(String),
}

/// A condition a module measured on the computer (kperf: "the network is lossy"), kept apart from
/// the module's own [`ModuleHealth`]: `scribe daemon health` shows it as degraded, `scribe daemon
/// status` among the critical metrics. Never an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// `<module>.<check>`, e.g. `kperf.retrans_high`; the same id may appear more than once with
    /// different details (one per interface).
    pub id: String,
    /// What was measured, e.g. `7.2% of segments retransmitted`.
    pub detail: String,
    /// When it was raised.
    pub since: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum ModuleError {
    #[error(transparent)]
    Config(#[from] SectionError),
    #[error("cannot start: {0}")]
    Start(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
}

/// Where a module sends what it produces. Calls never block: the daemon queues the data and
/// counts drops when a queue is full.
pub trait Emitter: Send + Sync {
    fn record(&self, record: ModuleRecord);
    fn metric(&self, sample: MetricSample);
    /// Store `value` under `key` in this module's state (`module_state`).
    fn put_state(&self, key: &str, value: Value);
}

/// What a module gets when it starts.
#[derive(Clone)]
pub struct ModuleContext {
    pub clock: Arc<dyn Clock>,
    pub emitter: Arc<dyn Emitter>,
    /// This module's state as stored, read by the daemon before `start`.
    pub state: BTreeMap<String, Value>,
    /// The daemon's `data_dir`, for files a module keeps (keys, caches); `None` in tests that
    /// give the module no directory.
    pub data_dir: Option<PathBuf>,
    /// Kernel probes ([`probe`]), for modules that declare [`Privilege::Bpf`] on systems that
    /// have them; `None` otherwise.
    pub probes: Option<Arc<dyn ProbeHost>>,
    /// Which program has a local TCP connection open; `None` with `[sensor] process_lookup` off
    /// and where scribed can't read the socket table.
    pub processes: Option<Arc<dyn ProcessLookup>>,
}

/// The programs behind this computer's own connections, from the OS socket table. A lookup may
/// read the whole table: not for a flow hook or an async task.
pub trait ProcessLookup: Send + Sync {
    /// The path of the program whose TCP socket goes from `local` to `remote`.
    fn program(&self, local: SocketAddr, remote: SocketAddr) -> Option<String>;
}

impl ModuleContext {
    pub fn now(&self) -> SystemTime {
        self.clock.now()
    }
}

/// A flow as a hook sees it.
#[derive(Debug, Clone, Copy)]
pub struct FlowContext<'a> {
    pub event: &'a FlowEvent,
    /// The first client bytes of the flow or of this payload chunk (`FlowKind::Payload`),
    /// when the sensor saw them and some enabled module needs payload.
    pub head: Option<&'a [u8]>,
    /// TCP `NewFlow`: SYN to SYN-ACK, when the sensor saw both (see [`Observation::handshake`]).
    ///
    /// [`Observation::handshake`]: scribe_core::Observation::handshake
    pub handshake: Option<Duration>,
}

impl<'a> FlowContext<'a> {
    /// The hook's view of one observation.
    pub fn of(obs: &'a scribe_core::Observation) -> Self {
        Self {
            event: &obs.event,
            head: obs.head.as_deref(),
            handshake: obs.handshake,
        }
    }
}

/// A plain DNS answer the sensor timed against its query (spec kperf 5.2). Answers are never
/// flows: they reach [`FlowHook::on_dns`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsTiming {
    pub resolver: std::net::IpAddr,
    pub rtt: Duration,
}

/// One TCP segment the client retransmitted, data or SYN, as the OS reported it (Windows
/// Kernel-Network; spec kperf 2.2). Retransmits are never flows: they reach
/// [`FlowHook::on_retransmit`] only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retransmit {
    pub local: std::net::SocketAddr,
    pub remote: std::net::SocketAddr,
}

/// A policy input from a module. `reason` is namespaced with the module id
/// (e.g. `url.credentials_in_query`); its score comes from `[policy.scores]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub reason: String,
    pub detail: Option<String>,
}

/// What a hook returns for one flow.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HookOutput {
    /// Attached to the flow under the module's id.
    pub note: Option<Value>,
    pub signals: Vec<Signal>,
}

impl HookOutput {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn note(value: Value) -> Self {
        Self {
            note: Some(value),
            signals: Vec::new(),
        }
    }
}

/// Sees each flow. Must be fast (the daemon enforces a time budget) and must never panic on
/// any input; a panic disables the module.
pub trait FlowHook: Send + Sync {
    fn on_flow(&self, flow: &FlowContext<'_>) -> HookOutput;

    /// A timed DNS answer; most hooks ignore them.
    fn on_dns(&self, _dns: &DnsTiming) {}

    /// A retransmitted TCP segment; most hooks ignore them.
    fn on_retransmit(&self, _retransmit: &Retransmit) {}
}

/// Produces data on its own schedule (timers, kernel feeds).
pub trait Source: Send {
    /// How often the daemon calls [`Source::tick`].
    fn interval(&self) -> Duration;
    fn tick(&mut self, now: SystemTime);
}

/// Shortest and longest step of a live view, and the default (kperf spec 12.2).
pub const LIVE_MIN_STEP: Duration = Duration::from_millis(250);
pub const LIVE_MAX_STEP: Duration = Duration::from_secs(10);
pub const LIVE_DEFAULT_STEP: Duration = Duration::from_secs(1);
/// What a module keeps open after its last viewer left, in case one comes back.
pub const LIVE_LINGER: Duration = Duration::from_secs(10);

/// Shortest and longest step of a capture, and the longest any module may allow (kperf spec 12.2).
pub const CAPTURE_MIN_STEP: Duration = Duration::from_millis(250);
pub const CAPTURE_MAX_STEP: Duration = Duration::from_secs(60);
pub const CAPTURE_MAX: Duration = Duration::from_secs(3600);

/// One frame of a live view: samples named as the logged ones, nothing stored.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LiveFrame {
    pub samples: Vec<scribe_core::MetricSample>,
    /// What is missing and why (a probe that couldn't open, rates from the next frame).
    pub notes: Vec<String>,
}

/// A view of a module's own counters on request (`scribe <module> live`), opened by the first
/// viewer and closed [`LIVE_LINGER`] after the last. Each viewer has its own id and step, so rates
/// are per viewer.
pub trait Live: Send {
    /// One frame for `viewer` showing `views` (empty: the module's default). A view that is
    /// unknown, switched off or not offered is an error (the stream ends with it).
    fn frame(
        &mut self,
        viewer: u64,
        views: &[String],
        now: SystemTime,
    ) -> Result<LiveFrame, String>;
    /// `viewer` went away.
    fn leave(&mut self, viewer: u64, now: SystemTime);
    /// Called about every second while the module runs: close what no viewer has used for
    /// [`LIVE_LINGER`].
    fn idle(&mut self, now: SystemTime);
    /// The longest capture of this view the module allows (its config, at most [`CAPTURE_MAX`]);
    /// `None` (the default): no captures. A capture is a viewer whose frames scribed stores,
    /// labelled `capture = <id>`.
    fn capture_max(&self) -> Option<Duration> {
        None
    }
    /// About how many samples one frame of `views` holds, for a capture's row estimate; a view
    /// it refuses is an error, as in [`Live::frame`].
    fn series(&self, _views: &[String]) -> Result<u64, String> {
        Ok(0)
    }
}

/// A scribed module. Lifecycle: `configure` → `start` → (`pause` ↔ `resume`, `configure`)* → `stop`;
/// `start` may follow `stop` again.
pub trait Module: Send + Sync {
    fn manifest(&self) -> &Manifest;
    /// Read this module's section (`[modules.<id>]`); called before `start` and on every reload.
    fn configure(&mut self, doc: &ConfigDoc<'_>) -> Result<Reload, ModuleError>;
    fn start(&mut self, ctx: ModuleContext) -> Result<(), ModuleError>;
    /// Stop producing anything until `resume` (hibernation).
    fn pause(&mut self);
    fn resume(&mut self);
    fn stop(&mut self);
    fn health(&self) -> ModuleHealth;
    /// Conditions raised now ([`Condition`]); read with the status, so keep it cheap. Ids start
    /// with the module's id and a dot. Default: none.
    fn conditions(&self) -> Vec<Condition> {
        Vec::new()
    }
    /// The module's own status for `GetModule` (e.g. `scribe kperf status`): a small JSON object
    /// read from the daemon's status snapshot, so keep it cheap. `None` (the default): nothing.
    fn details(&self) -> Option<serde_json::Value> {
        None
    }
    /// The settings in use, as the `[modules.<id>]` table `scribed --check-config` prints.
    fn effective_config(&self) -> Option<toml::Table> {
        None
    }
    fn flow_hook(&self) -> Option<&dyn FlowHook> {
        None
    }
    fn source(&mut self) -> Option<&mut dyn Source> {
        None
    }
    /// A live view ([`Live`]); `None` (the default): the module has none.
    fn live(&mut self) -> Option<&mut dyn Live> {
        None
    }
}
