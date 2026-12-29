//! scribed's process lifecycle: arguments, config, logging, storage, then wait for a stop signal.
//!
//! Exit codes: 0 success, 1 runtime failure, 2 usage or configuration error.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use clap::Parser;
use scribe_alerts::{Dispatcher, LogOutput, WebhookOutput};
use scribe_core::{Clock, Observation, ObservationSender, Sensor, SystemClock, VERSION};
use scribe_enrich::Enricher;
use scribe_module_api::{ConfigDoc, ProcessLookup};
use scribe_policy::{Policy, ThreatSet};
use scribe_storage_api::{AlertRecord, StorageError, StoredEvent};
use scribe_storage_manager::{
    BufferLimits, CacheLimits, Registry, RunOptions, SpoolOptions, Storage, StorageManager,
};
use tracing::{debug, error, info, warn};

use crate::api::{Api, ApiServer, Layout, SensorInfo, Snapshot};
use crate::chain::Chain;
use crate::config::{self, Settings};
use crate::kept_mode::KeptMode;
use crate::logging;
use crate::modules::{self, ModuleHost, Output, OutputQueue, QUEUE};
use crate::pipeline::{self, Pipeline, Status, Writes};
use crate::security;
use crate::threats;

pub const EXIT_FAILURE: u8 = 1;
pub const EXIT_CONFIG: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "scribed",
    version = VERSION,
    about = "scribe daemon: tracks outgoing connections from this host"
)]
pub struct Args {
    /// Config file to use instead of SCRIBE_CONFIG or the OS default
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Check the config, print the effective config and exit
    #[arg(long)]
    pub check_config: bool,

    /// Run under the Windows service control manager (set by the installer; Windows only)
    #[arg(long)]
    pub service: bool,

    /// Store a secret (e.g. a webhook's `secret`) read from standard input under this reference
    /// (file:, keychain:, dpapi:, secret-service:) and exit
    #[arg(long, value_name = "REFERENCE", conflicts_with_all = ["check_config", "service"])]
    pub set_secret: Option<String>,

    /// With --set-secret: store a new random key and print it, instead of reading standard input
    #[arg(long, requires = "set_secret")]
    pub generate: bool,

    /// Internal: the root helper of the macOS privilege split, started by scribed itself
    #[arg(long, hide = true, conflicts_with_all = ["check_config", "service", "set_secret"])]
    pub privileged_helper: bool,
}

/// Files scribed creates (database, spool, logs, audit chain) get no access for others: mode
/// `0640`, folders `0750`, whatever umask the service manager or shell left (specs 12.1.1, data
/// at rest). The systemd unit sets the same with `UMask=0027`; launchd and a shell usually leave
/// `0022`. Only the binary does this: tests run scribed's library inside other processes.
#[cfg(unix)]
fn restrict_umask() {
    // SAFETY: umask has no preconditions and cannot fail; called before any thread starts.
    unsafe {
        libc::umask(0o027);
    }
}

#[cfg(not(unix))]
fn restrict_umask() {}

/// Entry point of the `scribed` binary.
pub fn main() -> ExitCode {
    restrict_umask();
    let args = Args::parse();
    if args.privileged_helper {
        #[cfg(unix)]
        return crate::helper::run();
        #[cfg(not(unix))]
        return ExitCode::from(EXIT_CONFIG);
    }
    if let Some(reference) = &args.set_secret {
        let value = if args.generate {
            None
        } else {
            let mut input = Vec::new();
            if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut input) {
                eprintln!("scribed: cannot read the secret from standard input: {e}");
                return ExitCode::from(EXIT_FAILURE);
            }
            Some(input)
        };
        return match set_secret(reference, value) {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("scribed: {e}");
                ExitCode::from(EXIT_CONFIG)
            }
        };
    }
    if args.service {
        #[cfg(windows)]
        return crate::service::run_windows_service();
        #[cfg(not(windows))]
        {
            eprintln!("scribed: --service is for Windows; use the systemd unit or launchd plist in packaging/");
            return ExitCode::from(EXIT_CONFIG);
        }
    }
    run(
        args,
        std::env::var_os("SCRIBE_CONFIG"),
        std::env::var("SCRIBE_LOG").ok(),
    )
}

/// `scribed --set-secret <reference>`: store `value` (one trailing newline dropped), or with
/// `None` a new random 32-byte key as hex, which the message then shows so it can be given to
/// the receiver. Returns what to print.
pub fn set_secret(reference: &str, value: Option<Vec<u8>>) -> Result<String, String> {
    let r: scribe_secrets::SecretRef = reference.parse().map_err(|e| format!("{e}"))?;
    match value {
        Some(mut bytes) => {
            if bytes.ends_with(b"\n") {
                bytes.pop();
                if bytes.ends_with(b"\r") {
                    bytes.pop();
                }
            }
            if bytes.is_empty() {
                return Err(
                    "nothing on standard input; pipe the secret in, or use --generate".into(),
                );
            }
            let stored = scribe_secrets::store(&r, &bytes);
            bytes.fill(0);
            stored.map_err(|e| e.to_string())?;
            Ok(format!("stored the secret in {r}"))
        }
        None => {
            let mut raw = [0u8; 32];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
                .map_err(|_| "no random bytes available".to_owned())?;
            let key: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            raw.fill(0);
            scribe_secrets::store(&r, key.as_bytes()).map_err(|e| e.to_string())?;
            Ok(format!(
                "stored a new key in {r}; the webhook receiver checks signatures with this key:\n{key}"
            ))
        }
    }
}

/// Runs scribed with explicit inputs, so tests don't depend on the process environment.
pub fn run(args: Args, config_env: Option<OsString>, log_filter: Option<String>) -> ExitCode {
    run_until(args, config_env, log_filter, shutdown_signal())
}

/// [`run`] that stops when `shutdown` completes (the Windows service stop request).
pub fn run_until(
    args: Args,
    config_env: Option<OsString>,
    log_filter: Option<String>,
    shutdown: impl Future<Output = ()>,
) -> ExitCode {
    let settings = match config::load_settings(args.config.as_deref(), config_env) {
        Ok(settings) => settings,
        Err(e) => {
            eprintln!("scribed: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    if args.check_config {
        print!("{}", settings.effective_toml());
        return ExitCode::SUCCESS;
    }

    let (guard, warnings) = match logging::init(&settings.log, log_filter.as_deref()) {
        Ok(logger) => logger,
        Err(e) => {
            eprintln!("scribed: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    for warning in warnings.iter().chain(&settings.warnings) {
        warn!("{warning}");
    }

    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")
        .and_then(|rt| rt.block_on(serve(settings, shutdown)));
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e:#}");
            eprintln!("scribed: {e:#}");
            ExitCode::from(EXIT_FAILURE)
        }
    };
    drop(guard);
    code
}

/// Opens storage, starts the platform sensor and runs the capture pipeline until `shutdown`
/// completes.
pub async fn serve(settings: Settings, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    let helper = privileged_helper(&settings)?;
    #[cfg(unix)]
    let probes = helper.as_ref().map(|h| h.probe_host());
    #[cfg(not(unix))]
    let probes = None;
    let devices =
        crate::interfaces::effective(&settings.data_dir, &settings.config.sensor.devices());
    let processes = process_lookup(&settings, &helper);
    let sensor = platform_sensor(&settings, helper, devices);
    let options = ServeOptions {
        processes,
        commands: None,
        api_socket: Some(settings.api_socket.clone()),
        probes,
        authoriser: crate::elevation::os(),
        ..ServeOptions::default()
    };
    serve_full(settings, sensor, options, shutdown).await
}

/// What [`serve_full`] runs besides capture.
#[derive(Default)]
pub struct ServeOptions {
    /// Commands from the caller (tests); the local API sends its own.
    pub commands: Option<tokio::sync::mpsc::Receiver<Command>>,
    /// Serve the local API here. [`serve`] uses `[api] socket`; tests pass a temp path or none.
    pub api_socket: Option<PathBuf>,
    /// Wall-clock time for the pipeline, policy, storage and alerts; `None` = the system clock.
    /// The time-squeezed soak passes a faster one (`scribe-load --time-scale`). Timers that pace
    /// work (batch window, retention runs, retries) stay on real time.
    pub clock: Option<Arc<dyn Clock>>,
    /// The probe host for modules where it isn't the Linux one: macOS's root helper
    /// (`tcp_stats`, kperf step 12). Tests pass a fake.
    pub probes: Option<Arc<dyn scribe_module_api::ProbeHost>>,
    /// Which program has a connection open, for modules. [`serve`] passes the OS's socket table;
    /// tests pass a fake or none.
    pub processes: Option<Arc<dyn ProcessLookup>>,
    /// Asked about control calls from callers outside root and the admin group (ui-spec 2.4).
    /// [`serve`] passes the OS's ([`crate::elevation::os`]); `None` refuses them, so tests never
    /// reach the real polkit unless they pass it.
    pub authoriser: Option<Arc<dyn scribe_api::access::Authoriser>>,
}

impl std::fmt::Debug for ServeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeOptions")
            .field("commands", &self.commands.is_some())
            .field("api_socket", &self.api_socket)
            .field("clock", &self.clock.as_ref().map(|_| "custom"))
            .field("probes", &self.probes.is_some())
            .field("processes", &self.processes.is_some())
            .field("authoriser", &self.authoriser.is_some())
            .finish()
    }
}

/// Entries in the DNS (IP → name) cache.
pub const DNS_CACHE_ENTRIES: usize = 100_000;

/// How long [`Command::Silence`] keeps an alert's host + process silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceFor {
    /// Acknowledged.
    Good,
    /// Muted.
    Time(Duration),
    /// Not any more.
    Nothing,
}

/// Requests to the running daemon (`scribe daemon …`; the local API sends them from phase 10).
/// Each one answers with the status after it ran.
#[derive(Debug)]
pub enum Command {
    Hibernate {
        for_: Option<Duration>,
        caller: String,
        reply: tokio::sync::oneshot::Sender<Status>,
    },
    Wakeup {
        caller: String,
        reply: tokio::sync::oneshot::Sender<Status>,
    },
    /// `reset --counters` / `--caches` (`--config` is a reload, see SIGHUP).
    Reset {
        counters: bool,
        caches: bool,
        caller: String,
        reply: tokio::sync::oneshot::Sender<Status>,
    },
    /// `scribe mode`: answers with the previous mode.
    SetMode {
        mode: scribe_core::Mode,
        caller: String,
        reply: tokio::sync::oneshot::Sender<scribe_core::Mode>,
    },
    /// `scribe baseline add|rm`.
    EditBaseline {
        add: Vec<String>,
        remove: Vec<String>,
        caller: String,
        reply: tokio::sync::oneshot::Sender<pipeline::BaselineEdit>,
    },
    /// `scribe alerts ack|mute|unack` (`mute_for`: only that long; `off`: take it back): answers
    /// whether it changed anything and until when it is muted.
    Silence {
        id: u64,
        alert: scribe_core::Alert,
        state: Option<scribe_storage_api::AlertState>,
        how: SilenceFor,
        caller: String,
        reply: tokio::sync::oneshot::Sender<(bool, Option<SystemTime>)>,
    },
    /// Store an `audit` event (refused API calls), sealed into the chain like the others.
    Audit { message: String },
    Status {
        reply: tokio::sync::oneshot::Sender<Status>,
    },
    /// `reset --config` (also SIGHUP): re-read the config file and apply what can change live.
    Reload {
        caller: String,
        reply: tokio::sync::oneshot::Sender<Result<ReloadReport, String>>,
    },
    /// One frame of a module's live view (`WatchModule`).
    Live {
        module: String,
        viewer: u64,
        views: Vec<String>,
        reply: tokio::sync::oneshot::Sender<
            Result<(std::time::SystemTime, scribe_module_api::LiveFrame), modules::LiveError>,
        >,
    },
    /// A live viewer went away.
    LiveLeave { module: String, viewer: u64 },
    /// `StartCapture`.
    CaptureStart {
        module: String,
        views: Vec<String>,
        every: Duration,
        window: Duration,
        dry_run: bool,
        caller: String,
        reply: tokio::sync::oneshot::Sender<Result<modules::CaptureInfo, modules::CaptureError>>,
    },
    /// The running capture's next step: whether it still runs.
    CaptureStep {
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// `StopCapture`.
    CaptureStop {
        caller: String,
        reply: tokio::sync::oneshot::Sender<Option<modules::CaptureInfo>>,
    },
    /// The running capture and the ones that ended since scribed started.
    Captures {
        reply: tokio::sync::oneshot::Sender<Vec<modules::CaptureInfo>>,
    },
    /// Everything the API reports from the loop: status, sensor, config and rates.
    Describe {
        reply: tokio::sync::oneshot::Sender<Box<Snapshot>>,
    },
    /// The running config for `GetConfig`: redacted TOML, where it came from, when it was loaded.
    /// A copy of the running settings (`GetConfigFile`, `CheckConfig` do their file work off
    /// the loop).
    Settings {
        reply: tokio::sync::oneshot::Sender<Box<config::Settings>>,
    },
    Config {
        reply: tokio::sync::oneshot::Sender<ConfigView>,
    },
    /// The adapters for `ListInterfaces`.
    Interfaces {
        reply: tokio::sync::oneshot::Sender<InterfaceState>,
    },
    /// `scribe interfaces set`: capture on these adapters (empty = automatic) from now on.
    SetInterfaces {
        names: Vec<String>,
        caller: String,
        reply: tokio::sync::oneshot::Sender<Result<InterfaceState, InterfaceError>>,
    },
}

/// The adapters packet capture can use, which it uses and why (`ListInterfaces`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceState {
    pub interfaces: Vec<scribe_core::Interface>,
    /// The adapters chosen; empty = automatic.
    pub chosen: Vec<String>,
    /// `"config"` (scribe.toml) or `"scribed"` (`SetInterfaces`, kept in the data folder).
    pub source: &'static str,
}

/// Why `SetInterfaces` was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InterfaceError {
    #[error("this sensor sees every adapter itself; there are none to choose")]
    NoAdapters,
    #[error("no adapter {0:?} (scribe interfaces lists them)")]
    Unknown(String),
    #[error("cannot keep the choice in the data folder: {0}")]
    Save(String),
}

/// The running config as the API shows it (secrets as `<set>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigView {
    pub toml: String,
    pub path: String,
    pub loaded: std::time::SystemTime,
}

/// What a config reload did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// Changed keys that now apply.
    pub applied: Vec<String>,
    /// Changed keys that apply after a restart.
    pub needs_restart: Vec<String>,
}

/// What a reload changed, for the main loop to take over.
struct Reloaded {
    report: ReloadReport,
    writes: Writes,
    /// New alert outputs when `[alerts]` changed.
    outputs: Option<Dispatcher>,
    /// Threat lists read again when `[policy]` changed; the downloads restart with them.
    threat_lists: Option<BTreeMap<String, ThreatSet>>,
}

#[cfg(unix)]
type Hangup = Option<tokio::signal::unix::Signal>;
/// No hangup signal outside Unix (a type of its own rather than `()`, so binding it is not a unit `let`).
#[cfg(not(unix))]
struct Hangup;

#[cfg(unix)]
fn hangup_signal() -> Hangup {
    use tokio::signal::unix::{signal, SignalKind};
    signal(SignalKind::hangup()).ok()
}

#[cfg(not(unix))]
fn hangup_signal() -> Hangup {
    Hangup
}

/// Completes on SIGHUP (Unix only).
#[cfg(unix)]
async fn hangup(signal: &mut Hangup) {
    match signal {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(not(unix))]
async fn hangup(_signal: &mut Hangup) {
    std::future::pending::<()>().await
}

/// Re-read the config `running` came from and apply what can change live (specs 8.5.2).
/// Everything that can fail is checked before anything changes.
async fn reload(
    running: &mut Settings,
    pipeline: &mut Pipeline,
    storage: &Storage,
    clock: &Arc<dyn Clock>,
    caller: &str,
) -> Result<Reloaded, String> {
    let new = config::reload::reread(running).map_err(|e| e.to_string())?;
    let plan = config::reload::plan(running, new);
    // Built first: a webhook whose secret can't be read rejects the whole reload.
    let outputs = if plan.changed("alerts") {
        Some(alert_outputs(&plan.settings, clock.clone())?)
    } else {
        None
    };
    let threat_lists = if plan.changed("policy") {
        Some(threats::load_all(&plan.settings.threat_sources()).map_err(|e| format!("{e:#}"))?)
    } else {
        None
    };
    let baseline = if plan.changed("profile") {
        match storage.state().baseline(&plan.settings.profile).await {
            Ok(b) => Some(b.entries.into_iter().map(|e| e.host).collect::<Vec<_>>()),
            Err(StorageError::NotImplemented(_)) => Some(Vec::new()),
            Err(e) => {
                return Err(format!(
                    "cannot read the baseline of profile \"{}\": {e}",
                    plan.settings.profile
                ))
            }
        }
    } else {
        None
    };
    let mut needs_restart: Vec<String> =
        plan.needs_restart.iter().map(|k| (*k).to_owned()).collect();
    if plan.changed("modules") {
        let keys = pipeline
            .modules_mut()
            .reconfigure(&ConfigDoc::new(&plan.settings.text))?;
        needs_restart.extend(keys);
    }
    let settings = &plan.settings;
    if let Some(lists) = &threat_lists {
        let policy = pipeline.policy_mut();
        policy.set_config(settings.policy_config());
        policy.set_threats(threats::merged(lists));
    }
    if plan.changed("mode") {
        pipeline.policy_mut().set_mode(settings.mode);
    }
    if let Some(hosts) = baseline {
        pipeline.set_profile(settings.profile.clone());
        pipeline.policy_mut().replace_baseline(hosts);
    }
    if plan.changed("daemon") {
        pipeline.set_max_hibernate(settings.config.daemon.max_hibernate.map(|d| d.get()));
    }
    storage
        .retention()
        .set_policy(config::retention_policy(&settings.config));
    if plan.changed("log.level") {
        if let Err(e) = logging::set_level(settings.log.level.as_str()) {
            warn!("cannot change the log level: {e}");
        }
    }
    for warning in &settings.warnings {
        warn!("{warning}");
    }
    let report = ReloadReport {
        applied: plan.applied.iter().map(|k| (*k).to_owned()).collect(),
        needs_restart,
    };
    let message = format!(
        "config reloaded by {caller}: applied [{}]; needs restart [{}]",
        report.applied.join(", "),
        report.needs_restart.join(", ")
    );
    info!("{message}");
    let mut writes = Writes::default();
    writes.events.push(audit(clock.now(), message));
    *running = plan.settings;
    Ok(Reloaded {
        report,
        writes,
        outputs,
        threat_lists,
    })
}

/// [`serve`] with a given sensor (tests pass `FakeSensor`). Observations still queued at shutdown
/// are processed before storage closes.
pub async fn serve_with(
    settings: Settings,
    sensor: Box<dyn Sensor>,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    serve_controlled(settings, sensor, None, shutdown).await
}

async fn next_command(rx: &mut Option<tokio::sync::mpsc::Receiver<Command>>) -> Option<Command> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// [`serve_with`] that also takes [`Command`]s.
pub async fn serve_controlled(
    settings: Settings,
    sensor: Box<dyn Sensor>,
    commands: Option<tokio::sync::mpsc::Receiver<Command>>,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let options = ServeOptions {
        commands,
        ..ServeOptions::default()
    };
    serve_full(settings, sensor, options, shutdown).await
}

/// The next command from the caller or from the local API.
async fn next_of(
    a: &mut Option<tokio::sync::mpsc::Receiver<Command>>,
    b: &mut Option<tokio::sync::mpsc::Receiver<Command>>,
) -> Option<Command> {
    tokio::select! {
        Some(cmd) = next_command(a) => Some(cmd),
        Some(cmd) = next_command(b) => Some(cmd),
        else => None,
    }
}

/// Commands waiting from the local API.
const API_COMMANDS: usize = 64;

/// Opens the API socket (named pipe on Windows) and lets `groups` in; on failure scribed keeps
/// capturing without it (and says why).
fn bind_api(path: &std::path::Path, groups: &[&str]) -> Option<scribe_api::transport::Listener> {
    match scribe_api::transport::bind(path, groups) {
        Ok(listener) => {
            info!(socket = %path.display(), "local API listening");
            Some(listener)
        }
        Err(e) => {
            warn!("local API not available ({e}); scribe and the UI cannot reach this scribed");
            None
        }
    }
}

/// Flows and stored events per second over the last minute (`scribe daemon status`).
#[derive(Default)]
struct Rates {
    samples: VecDeque<(SystemTime, u64, u64)>,
}

const RATE_WINDOW: Duration = Duration::from_secs(60);

impl Rates {
    fn sample(&mut self, now: SystemTime, flows: u64, events: u64) {
        self.samples.push_back((now, flows, events));
        while let Some((t, ..)) = self.samples.front() {
            match now.duration_since(*t) {
                Ok(age) if age > RATE_WINDOW => {
                    self.samples.pop_front();
                }
                _ => break,
            }
        }
    }

    fn per_second(&self) -> (f64, f64) {
        let (Some(first), Some(last)) = (self.samples.front(), self.samples.back()) else {
            return (0.0, 0.0);
        };
        let secs = last
            .0
            .duration_since(first.0)
            .unwrap_or_default()
            .as_secs_f64();
        if secs <= 0.0 {
            return (0.0, 0.0);
        }
        (
            last.1.saturating_sub(first.1) as f64 / secs,
            last.2.saturating_sub(first.2) as f64 / secs,
        )
    }
}

/// Events queued for storage so far (the busiest sink's count).
fn events_queued(storage: &Storage) -> u64 {
    storage
        .sink_status()
        .iter()
        .map(|s| s.queued)
        .max()
        .unwrap_or(0)
}

/// Running without process info on a system that has a native sensor.
/// Linux and Windows run the pcap sensor only when their native sensor can't start.
fn is_fallback(sensor: &dyn Sensor) -> bool {
    cfg!(any(target_os = "linux", windows)) && sensor.name().starts_with("pcap")
}

/// [`serve`] with every part chosen by the caller.
pub async fn serve_full(
    settings: Settings,
    mut sensor: Box<dyn Sensor>,
    options: ServeOptions,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let ServeOptions {
        mut commands,
        api_socket,
        clock,
        probes,
        processes,
        authoriser,
    } = options;
    info!(version = VERSION, "scribed starting");
    for line in settings.summary() {
        info!("{line}");
    }

    for dir in [&settings.data_dir, &settings.limits.spool_dir] {
        security::create_dir(dir)
            .with_context(|| format!("cannot create folder {}", dir.display()))?;
    }
    security::strict_modes(&settings).map_err(|e| anyhow::anyhow!("refusing to start: {e}"))?;
    let chain = Chain::open(&settings.data_dir).map_err(anyhow::Error::msg)?;
    let removed = Arc::new(crate::chain::Removed::open(
        &settings.data_dir,
        chain.key().clone(),
    ));
    let marker = settings.data_dir.join(RUNNING_MARKER);
    let unclean = std::fs::read_to_string(&marker).ok();

    let registry = Registry::with_builtin();
    let manager =
        StorageManager::from_config(&registry, &settings.storage).context("cannot open storage")?;
    match manager.migrate().await {
        Ok(()) => info!("storage ready"),
        Err(StorageError::NotImplemented(op)) => {
            warn!("storage backend is not implemented yet ({op}); nothing will be stored")
        }
        Err(e) => return Err(e).context("storage migration failed"),
    }
    // An insert-only account (Postgres `roles.sql`) can neither read nor delete history.
    for (config, sink) in settings.storage.sinks.iter().zip(manager.sinks()) {
        let caps = sink.capabilities();
        if !caps.queryable {
            info!(
                "sink \"{}\" can't be read back with this account; history is read from another sink",
                config.name
            );
        }
        if caps.native_retention && config.retention.is_some() {
            info!(
                "sink \"{}\" keeps no retention of its own here: old rows are deleted on the server, \
                 so its `retention` doesn't apply",
                config.name
            );
        }
    }

    let clock: Arc<dyn Clock> = clock.unwrap_or_else(|| Arc::new(SystemClock));
    let started_at = clock.now();
    let limits = &settings.limits;
    let storage = Arc::new(manager.start(RunOptions {
        clock: clock.clone(),
        spool: Some(SpoolOptions::new(
            &limits.spool_dir,
            limits.spool_max_size,
            limits.spool_min_free,
        )),
        buffer: BufferLimits {
            max_events: limits.buffer_events,
            max_memory: limits.buffer_memory,
        },
        cache: CacheLimits {
            max_hosts: limits.cache_hosts,
            max_memory: limits.cache_memory,
        },
        retention: config::retention_policy(&settings.config),
        before_delete: Some({
            let removed = removed.clone();
            Arc::new(move |sink: &str, seqs: &[u64]| removed.note(sink, seqs))
        }),
        ..RunOptions::default()
    }));

    {
        let storage = storage.clone();
        tokio::spawn(async move { crate::label_history::run(&storage, started_at).await });
    }

    let mut host = ModuleHost::new(
        modules::instantiate(
            &modules::builtin(),
            settings.config.modules.enabled.get_ref(),
        ),
        &ConfigDoc::new(&settings.text),
    )
    .map_err(anyhow::Error::msg)?
    .with_data_dir(settings.data_dir.clone());
    // Set once scribed drops root (`[daemon] user`): probes loaded later (after hibernation) are
    // loaded on the thread that kept the capture capabilities.
    let keeper_slot: Arc<std::sync::OnceLock<crate::privileges::Keeper>> = Arc::default();
    #[cfg(target_os = "linux")]
    {
        let slot = keeper_slot.clone();
        let runner: scribe_sensor_linux::probes::Runner = Arc::new(move |job| match slot.get() {
            Some(keeper) => keeper.run(job),
            None => job(),
        });
        host = host.with_probes(Arc::new(scribe_sensor_linux::probes::LinuxProbeHost::new(
            runner,
        )));
    }
    if let Some(probes) = probes {
        host = host.with_probes(probes);
    }
    if let Some(processes) = processes {
        host = host.with_processes(processes);
    }
    let mut state = BTreeMap::new();
    for id in host.ids() {
        match storage.state().module_state(id).await {
            Ok(s) => {
                state.insert(id.to_owned(), s);
            }
            Err(StorageError::NotImplemented(_)) => {}
            Err(e) => warn!(module = id, "cannot read module state: {e}"),
        }
    }
    let queue = OutputQueue::new(QUEUE);
    for (id, started) in host.start(clock.clone(), |id| queue.emitter(id), state) {
        match started {
            Ok(()) => info!(module = id, "module {id} started"),
            Err(e) => warn!(module = id, "module {id} did not start: {e}"),
        }
    }

    let mut threat_lists = threats::load_all(&settings.threat_sources())?;
    let threats = threats::merged(&threat_lists);
    let baseline = match storage.state().baseline(&settings.profile).await {
        Ok(b) => b.entries.into_iter().map(|e| e.host).collect(),
        Err(StorageError::NotImplemented(_)) => Vec::new(),
        Err(e) => {
            warn!(
                "cannot read the baseline of profile \"{}\": {e}",
                settings.profile
            );
            Vec::new()
        }
    };
    let known_processes = match storage.state().process_hosts(None).await {
        Ok(rows) => rows.into_iter().map(|r| r.process).collect(),
        Err(StorageError::NotImplemented(_)) => Vec::new(),
        Err(e) => {
            warn!("cannot read known processes: {e}");
            Vec::new()
        }
    };
    let listed = baseline.len();
    let (mode, mut kept_mode) = KeptMode::start(&storage, settings.mode).await;
    let mut policy_config = settings.policy_config();
    policy_config.mode = mode;
    let mut policy = Policy::new(policy_config, clock.clone())
        .with_baseline(baseline)
        .with_known_processes::<Vec<String>, String>(known_processes)
        .with_threats(threats);
    kept_mode.resume_learning(&mut policy);
    kept_mode.update_learning(&storage, &policy).await;
    restore_alerts(&mut policy, storage.state(), clock.now()).await;
    info!(
        mode = %policy.mode(),
        profile = %settings.profile,
        baseline = listed,
        "policy ready"
    );
    let enricher = Enricher::new(clock.clone(), DNS_CACHE_ENTRIES);
    let mut pipeline = Pipeline::new(
        clock.clone(),
        settings.profile.clone(),
        enricher,
        host,
        policy,
    )
    .with_max_hibernate(settings.config.daemon.max_hibernate.map(|d| d.get()));

    // The sensor's threads send straight into the async loop's queue: one wake-up per
    // observation, no forwarding thread. Like the channel it replaces, the queue doesn't block
    // the sensor; the loop keeps up (load test, NFR-1).
    let (obs_tx, mut obs_rx) = tokio::sync::mpsc::unbounded_channel::<Observation>();
    let sensor_tx = ObservationSender::new(move |obs| obs_tx.send(obs).err().map(|e| e.0));
    let restart_tx = sensor_tx.clone();
    sensor.set_payload(pipeline.modules().needs_payload());
    let mut capturing = match sensor.start(sensor_tx) {
        Ok(()) => {
            info!(
                sensor = sensor.name(),
                process_info = sensor.has_process_info(),
                "capture started"
            );
            true
        }
        Err(e) => {
            warn!(
                sensor = sensor.name(),
                "capture is not available ({e}); scribed runs without a sensor and keeps trying"
            );
            false
        }
    };

    let (alerts_tx, _) = tokio::sync::broadcast::channel::<AlertRecord>(crate::api::ALERT_BACKLOG);
    let outputs = alert_outputs(&settings, clock.clone()).map_err(|e| anyhow::anyhow!(e))?;
    let mut writer = Writer::new(chain, alerts_tx.clone(), outputs);
    let mut started = Writes::default();
    if let Some(previous) = unclean {
        warn!(
            "the previous run did not stop cleanly ({})",
            previous.trim()
        );
        started.events.push(audit(
            clock.now(),
            format!(
                "previous run did not stop cleanly (crash or kill): {}",
                previous.trim()
            ),
        ));
    }
    std::fs::write(
        &marker,
        format!(
            "pid {} started {}\n",
            std::process::id(),
            pipeline::humantime_rfc3339(clock.now())
        ),
    )
    .with_context(|| format!("cannot write {}", marker.display()))?;
    started.events.push(audit(
        clock.now(),
        format!("scribed {VERSION} started (sensor {})", sensor.name()),
    ));
    writer.apply(&storage, pipeline.profile(), started).await;

    // The socket is opened before dropping privileges: its folder belongs to root.
    let (stop_api, stopping_api) = tokio::sync::watch::channel(false);
    let mut api_commands = None;
    let admin_group = settings.config.api.admin_group.get_ref().clone();
    let groups = [scribe_api::transport::READ_GROUP, admin_group.as_str()];
    let api_server = match api_socket.as_deref().and_then(|p| bind_api(p, &groups)) {
        Some(listener) => {
            let (tx, rx) = tokio::sync::mpsc::channel(API_COMMANDS);
            api_commands = Some(rx);
            let api = Api {
                commands: tx,
                storage: storage.clone(),
                alerts: alerts_tx.clone(),
                stopping: stopping_api,
                policy: scribe_api::access::AccessPolicy {
                    admin_group: admin_group.clone(),
                },
                authoriser: authoriser.clone(),
                layout: Layout::of(&settings),
                audit_key: writer.chain.key().clone(),
                removed: removed.clone(),
            };
            let enabled = settings.config.modules.enabled.get_ref();
            #[allow(unused_mut)]
            let mut modules = tonic::service::Routes::default();
            #[cfg(feature = "url")]
            if enabled.iter().any(|id| id == scribe_module_url::ID) {
                let reader = Arc::new(crate::api::StoredRecords(storage.clone()));
                modules = modules.add_service(scribe_module_url::api::service(reader));
            }
            #[cfg(feature = "encdns")]
            if enabled.iter().any(|id| id == scribe_module_encdns::ID) {
                let reader = Arc::new(crate::api::StoredRecords(storage.clone()));
                modules = modules.add_service(scribe_module_encdns::api::service(reader));
            }
            #[cfg(feature = "tlsproxy")]
            if enabled.iter().any(|id| id == scribe_module_tlsproxy::ID) {
                let reader = Arc::new(crate::api::StoredRecords(storage.clone()));
                modules = modules.add_service(scribe_module_tlsproxy::api::service(
                    reader,
                    &settings.data_dir,
                ));
            }
            let _ = enabled;
            Some(ApiServer::spawn(listener, api, stop_api, modules))
        }
        None => {
            drop((stop_api, stopping_api));
            None
        }
    };
    let modules_built: Vec<(&'static str, u32, &'static str)> = modules::builtin()
        .iter()
        .map(|m| {
            let module = (m.make)();
            let manifest = module.manifest();
            (m.id, manifest.version, manifest.description)
        })
        .collect();
    let mut config_loaded = clock.now();
    let mut rates = Rates::default();
    let hours_keep = settings.config.storage.hours.keep.map(Duration::from);
    let mut next_prune = clock.now();

    let user = settings.config.daemon.user.trim();
    if !user.is_empty() {
        let dropped = crate::privileges::drop_to(user, &settings.data_dir)
            .map_err(|e| anyhow::anyhow!("cannot run as {user}: {e}"))?;
        if let Some(k) = dropped {
            let _ = keeper_slot.set(k);
        }
        match keeper_slot.get() {
            Some(k) => info!(
                user,
                "running as {user}; capture restarts keep {}",
                if k.kept().is_empty() {
                    "no capabilities".to_owned()
                } else {
                    k.kept().join(", ")
                }
            ),
            None => info!(user, "running as {user}"),
        }
    }
    crate::service::notify("READY=1\nSTATUS=capturing");
    info!("scribed started; waiting for a stop signal");
    let mut running = settings.clone();
    // The adapters capture uses: the choice kept in the data folder, or scribe.toml's.
    let mut chosen =
        crate::interfaces::effective(&settings.data_dir, &settings.config.sensor.devices());
    let mut hup = hangup_signal();
    let mut drain = Drain::default();
    let mut watch = crate::capture::Watch::default();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut feeds = threats::Feeds::start(&settings.threat_sources(), clock.clone());
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(obs) = obs_rx.recv() => {
                let writes = pipeline.process(obs);
                writer.apply(&storage, pipeline.profile(), writes).await;
            }
            Some(cmd) = next_of(&mut commands, &mut api_commands) => {
                let was = pipeline.is_hibernating();
                let reply = match cmd {
                    Command::Describe { reply } => {
                        let (flows_per_s, events_per_s) = rates.per_second();
                        let snapshot = Snapshot {
                            status: pipeline.status(),
                            sensor: SensorInfo {
                                name: sensor.name().to_owned(),
                                process_info: sensor.has_process_info(),
                                capturing,
                                fallback: is_fallback(sensor.as_ref()),
                                attribution: sensor.attribution(),
                            },
                            started: started_at,
                            now: clock.now(),
                            config_path: running.source.to_string(),
                            config_loaded,
                            flows_per_s,
                            events_per_s,
                            module_drops: pipeline
                                .modules()
                                .ids()
                                .into_iter()
                                .map(|id| (id.to_owned(), queue.dropped_by(id)))
                                .collect(),
                            modules_built: modules_built.clone(),
                            sealed_seq: writer.chain.seq(),
                        };
                        let _ = reply.send(Box::new(snapshot));
                        continue;
                    }
                    Command::Settings { reply } => {
                        let _ = reply.send(Box::new(running.clone()));
                        continue;
                    }
                    Command::Config { reply } => {
                        let _ = reply.send(ConfigView {
                            toml: running.redacted_toml(),
                            path: running.source.to_string(),
                            loaded: config_loaded,
                        });
                        continue;
                    }
                    Command::Hibernate { for_, caller, reply } => {
                        let writes = pipeline.hibernate(for_, &caller);
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        storage.flush().await;
                        reply
                    }
                    Command::Wakeup { caller, reply } => {
                        let writes = pipeline.wakeup(&caller);
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        reply
                    }
                    Command::Reset { counters, caches, caller, reply } => {
                        if counters {
                            pipeline.reset_counters();
                        }
                        if caches {
                            storage.flush().await;
                            storage.clear_cache();
                            pipeline.clear_caches();
                        }
                        let parts: Vec<&str> = [(counters, "counters"), (caches, "caches")]
                            .into_iter()
                            .filter_map(|(on, name)| on.then_some(name))
                            .collect();
                        info!(counters, caches, caller = %caller, "runtime reset");
                        let mut writes = Writes::default();
                        writes.events.push(audit(
                            clock.now(),
                            format!("runtime reset by {caller}: {}", parts.join(", ")),
                        ));
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        reply
                    }
                    Command::SetMode { mode, caller, reply } => {
                        let (previous, writes) = pipeline.set_mode(mode, &caller);
                        info!(caller = %caller, "mode set to {mode} (was {previous})");
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        kept_mode.update(&storage, mode, running.mode).await;
                        kept_mode.update_learning(&storage, pipeline.policy()).await;
                        let _ = reply.send(previous);
                        continue;
                    }
                    Command::EditBaseline { add, remove, caller, reply } => {
                        let (edit, writes) = pipeline.edit_baseline(&add, &remove, &caller);
                        info!(
                            caller = %caller,
                            added = edit.added.len(),
                            removed = edit.removed.len(),
                            "baseline edited"
                        );
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        let _ = reply.send(edit);
                        continue;
                    }
                    Command::Silence { id, alert, state, how, caller, reply } => {
                        let (silence, until) = match how {
                            SilenceFor::Good => (pipeline::Silence::ForGood, None),
                            SilenceFor::Time(d) => {
                                let until = clock.now() + d;
                                (pipeline::Silence::Until(until), Some(until))
                            }
                            SilenceFor::Nothing => (pipeline::Silence::Off, None),
                        };
                        let (changed, writes) = pipeline.silence(id, &alert, state, silence, &caller);
                        info!(caller = %caller, alert = id, changed, "alert silenced: {how:?}");
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        let _ = reply.send((changed, until));
                        continue;
                    }
                    Command::Audit { message } => {
                        let mut writes = Writes::default();
                        writes.events.push(audit(clock.now(), message));
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        continue;
                    }
                    Command::Interfaces { reply } => {
                        let _ = reply.send(interface_state(sensor.as_ref(), &running, &chosen));
                        continue;
                    }
                    Command::SetInterfaces { names, caller, reply } => {
                        let result = set_interfaces(&mut sensor, &running, names.clone());
                        if result.is_ok() {
                            let previous = std::mem::replace(&mut chosen, names);
                            let shown = |n: &[String]| if n.is_empty() { "automatic".to_owned() } else { n.join(", ") };
                            let message = format!(
                                "capture adapters set to {} (were {}) by {caller}",
                                shown(&chosen),
                                shown(&previous)
                            );
                            info!(caller = %caller, "{message}");
                            if !pipeline.is_hibernating() {
                                capturing = restart_capture(&mut sensor, keeper_slot.get(), &restart_tx);
                            }
                            let mut writes = Writes::default();
                            writes.events.push(audit(clock.now(), message));
                            writer.apply(&storage, pipeline.profile(), writes).await;
                        }
                        let _ = reply.send(result.map(|()| interface_state(sensor.as_ref(), &running, &chosen)));
                        continue;
                    }
                    Command::Status { reply } => reply,
                    Command::Live { module, viewer, views, reply } => {
                        let _ = reply.send(pipeline.modules_mut().live_frame(&module, viewer, &views));
                        continue;
                    }
                    Command::LiveLeave { module, viewer } => {
                        pipeline.modules_mut().live_leave(&module, viewer);
                        continue;
                    }
                    Command::CaptureStart { module, views, every, window, dry_run, caller, reply } => {
                        let started = pipeline.modules_mut().capture_start(&module, &views, every, window, dry_run);
                        if let (Ok(c), false) = (&started, dry_run) {
                            info!(caller = %caller, capture = %c.id, module = %module, "capture started");
                        }
                        let _ = reply.send(started);
                        continue;
                    }
                    Command::CaptureStep { reply } => {
                        let _ = reply.send(pipeline.modules_mut().capture_step());
                        continue;
                    }
                    Command::CaptureStop { caller, reply } => {
                        let _ = reply.send(pipeline.modules_mut().capture_stop(&caller));
                        continue;
                    }
                    Command::Captures { reply } => {
                        let _ = reply.send(pipeline.modules().captures());
                        continue;
                    }
                    Command::Reload { caller, reply } => {
                        let result = reload(&mut running, &mut pipeline, &storage, &clock, &caller).await;
                        let result = match result {
                            Ok(Reloaded { report, writes, outputs, threat_lists: lists }) => {
                                if let Some(outputs) = outputs {
                                    writer.set_outputs(outputs);
                                }
                                if let Some(lists) = lists {
                                    threat_lists = lists;
                                    feeds = threats::Feeds::start(&running.threat_sources(), clock.clone());
                                }
                                writer.apply(&storage, pipeline.profile(), writes).await;
                                config_loaded = clock.now();
                                follow_interfaces(&mut sensor, keeper_slot.get(), &restart_tx, &mut capturing, &running, &mut chosen, pipeline.is_hibernating());
                                Ok(report)
                            }
                            Err(e) => {
                                warn!("config reload by {caller} rejected; the running config stays: {e}");
                                Err(e)
                            }
                        };
                        let _ = reply.send(result);
                        continue;
                    }
                };
                follow_state(was, &pipeline, &mut sensor, keeper_slot.get(), &restart_tx, &mut capturing);
                let _ = reply.send(pipeline.status());
            }
            _ = hangup(&mut hup) => {
                match reload(&mut running, &mut pipeline, &storage, &clock, "SIGHUP").await {
                    Ok(Reloaded { writes, outputs, threat_lists: lists, .. }) => {
                        if let Some(outputs) = outputs {
                            writer.set_outputs(outputs);
                        }
                        if let Some(lists) = lists {
                            threat_lists = lists;
                            feeds = threats::Feeds::start(&running.threat_sources(), clock.clone());
                        }
                        writer.apply(&storage, pipeline.profile(), writes).await;
                        config_loaded = clock.now();
                        follow_interfaces(&mut sensor, keeper_slot.get(), &restart_tx, &mut capturing, &running, &mut chosen, pipeline.is_hibernating());
                    }
                    Err(e) => warn!("config reload (SIGHUP) rejected; the running config stays: {e}"),
                }
            }
            Some((name, set)) = feeds.next() => {
                threat_lists.insert(name, set);
                let all = threats::merged(&threat_lists);
                info!(lists = threat_lists.len(), entries = all.len(), "threat lists updated");
                pipeline.policy_mut().set_threats(all);
            }
            _ = ticker.tick() => {
                let was = pipeline.is_hibernating();
                let writes = pipeline.tick();
                writer.apply(&storage, pipeline.profile(), writes).await;
                writer.outputs.tick();
                follow_state(was, &pipeline, &mut sensor, keeper_slot.get(), &restart_tx, &mut capturing);
                if !pipeline.is_hibernating() {
                    keep_capturing(&mut watch, &mut sensor, keeper_slot.get(), &restart_tx, &chosen, &mut capturing);
                }
                // Also what the end of learn_for or a reload made of it.
                kept_mode.update(&storage, pipeline.policy().mode(), running.mode).await;
                if !pipeline.is_hibernating() {
                    kept_mode.update_learning(&storage, pipeline.policy()).await;
                }
                pipeline.modules_mut().tick();
                drain.run(queue.take(), &storage).await;
                rates.sample(clock.now(), pipeline.counters().flows, events_queued(&storage));
                if let Some(keep) = hours_keep {
                    let now = clock.now();
                    if now >= next_prune {
                        next_prune = now + PRUNE_EVERY;
                        prune_hours(storage.state(), now, keep).await;
                    }
                }
            }
        }
    }
    info!("stop signal received; shutting down");
    crate::service::notify("STOPPING=1");
    if let Some(server) = api_server {
        server.shutdown().await;
        // Only the daemon that bound the socket removes it (a pipe goes away by itself).
        #[cfg(unix)]
        if let Some(path) = api_socket.as_deref() {
            let _ = std::fs::remove_file(path);
        }
    }
    drop(api_commands);

    sensor.stop();
    drop(sensor);
    drop(restart_tx);
    // Whatever the sensor delivered before it stopped is still processed.
    while let Ok(Some(obs)) = tokio::time::timeout(Duration::from_millis(200), obs_rx.recv()).await
    {
        let writes = pipeline.process(obs);
        writer.apply(&storage, pipeline.profile(), writes).await;
    }
    kept_mode
        .update(&storage, pipeline.policy().mode(), running.mode)
        .await;
    kept_mode.update_learning(&storage, pipeline.policy()).await;
    let mut writes = pipeline.flush();
    writes
        .events
        .push(audit(clock.now(), "scribed stopped".into()));
    writer.apply(&storage, pipeline.profile(), writes).await;
    let counters = pipeline.counters().clone();
    info!(
        observations = counters.observations,
        flows = counters.flows,
        alerts = counters.alerts,
        "pipeline stopped"
    );

    let host = pipeline.modules_mut();
    host.stop();
    drain.run(queue.take(), &storage).await;
    for status in host.status() {
        info!(module = status.id, "module {} stopped", status.id);
    }
    if queue.dropped() > 0 {
        warn!(
            dropped = queue.dropped(),
            "module output dropped because its queue was full"
        );
    }

    let late = writer.outputs.close(OUTPUTS_GRACE);
    if !late.is_empty() {
        warn!("alert outputs still busy at shutdown: {}", late.join(", "));
    }
    match Arc::try_unwrap(storage) {
        Ok(storage) => storage.shutdown().await,
        Err(storage) => {
            warn!("storage is still in use at shutdown; flushing it instead");
            storage.flush().await;
        }
    }
    let _ = std::fs::remove_file(&marker);
    info!("scribed stopped");
    Ok(())
}

/// Writes queued module output to storage; warns once per kind of failure.
#[derive(Default)]
struct Drain {
    warned: bool,
}

impl Drain {
    async fn run(&mut self, items: Vec<Output>, storage: &Storage) {
        let mut events: Vec<StoredEvent> = Vec::new();
        for item in items {
            match item {
                Output::Event(e) => events.push(e),
                Output::State { module, key, value } => {
                    if let Err(e) = storage.state().put_module_state(module, &key, &value).await {
                        self.warn(&e);
                    }
                }
            }
        }
        if !events.is_empty() {
            storage.publish(&events);
        }
    }

    fn warn(&mut self, e: &StorageError) {
        if !self.warned {
            self.warned = true;
            warn!("module output not stored: {e}");
        }
    }
}

/// Completes on Ctrl-C, or on SIGTERM on Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(e) => {
                warn!("cannot listen for SIGTERM ({e}); only Ctrl-C stops scribed");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The sensor for this system, with the pcap sensor as the fallback when the native one can't
/// start (specs 8.4). macOS uses pcap until the Network Extension arrives (phase 9).
/// The macOS privilege split: scribed started as root with `[daemon] user` keeps a root helper
/// for capture and the socket table, so it can drop to that user and still restart capture
/// (after hibernation) and attribute other users' flows. `None` elsewhere.
#[cfg(unix)]
type Helper = Option<Arc<crate::helper::HelperClient>>;
#[cfg(not(unix))]
type Helper = Option<std::convert::Infallible>;

fn privileged_helper(settings: &Settings) -> anyhow::Result<Helper> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        if root && !settings.config.daemon.user.trim().is_empty() {
            let helper = crate::helper::spawn().context("cannot start the privileged helper")?;
            info!("privileged helper started: capture and the socket table stay root, scribed will not");
            return Ok(Some(helper));
        }
    }
    let _ = settings;
    Ok(None)
}

fn platform_sensor(settings: &Settings, helper: Helper, devices: Vec<String>) -> Box<dyn Sensor> {
    #[allow(unused_mut)]
    let mut pcap = scribe_sensor_pcap::PcapSensor::with_interfaces(devices.clone());
    #[cfg(unix)]
    if let Some(h) = &helper {
        pcap = pcap.with_opener(h.opener());
        if settings.config.sensor.process_lookup {
            let paths = scribe_process::Paths::new(h.table(), Arc::new(SystemClock));
            pcap = pcap.with_programs(scribe_sensor_pcap::flows::Programs(Arc::new(
                move |pid, name| paths.path_of(pid, name),
            )));
        }
    }
    let pcap: Box<dyn Sensor> = Box::new(pcap);
    let pcap = match helper {
        #[cfg(unix)]
        Some(h) if settings.config.sensor.process_lookup => attributed(pcap, h.table()),
        _ => with_process_lookup(settings, pcap),
    };
    #[cfg(target_os = "linux")]
    return Box::new(FallbackSensor::new(
        Box::new(scribe_sensor_linux::EbpfSensor::default()),
        pcap,
    ));
    #[cfg(windows)]
    return Box::new(FallbackSensor::new(
        Box::new(scribe_sensor_windows::EtwSensor::with_interfaces(devices)),
        pcap,
    ));
    #[cfg(not(any(target_os = "linux", windows)))]
    return pcap;
}

/// The socket table for modules ([`ProcessLookup`]), read by the root helper where there is one.
fn process_lookup(settings: &Settings, helper: &Helper) -> Option<Arc<dyn ProcessLookup>> {
    struct Programs(std::sync::Mutex<scribe_process::Resolver>);
    impl ProcessLookup for Programs {
        fn program(
            &self,
            local: std::net::SocketAddr,
            remote: std::net::SocketAddr,
        ) -> Option<String> {
            let mut resolver = self.0.lock().unwrap_or_else(|p| p.into_inner());
            resolver
                .lookup(scribe_process::Transport::Tcp, local, remote)?
                .path
        }
    }
    if !settings.config.sensor.process_lookup {
        return None;
    }
    let table = match helper {
        #[cfg(unix)]
        Some(h) => Some(h.table()),
        _ => scribe_process::os_table(),
    }?;
    let resolver = scribe_process::Resolver::new(table, Arc::new(SystemClock));
    Some(Arc::new(Programs(std::sync::Mutex::new(resolver))))
}

/// The pcap sensor with process attribution from the OS socket table (`[sensor] process_lookup`,
/// plan option P), where this system has a reader.
pub fn with_process_lookup(settings: &Settings, sensor: Box<dyn Sensor>) -> Box<dyn Sensor> {
    if !settings.config.sensor.process_lookup {
        return sensor;
    }
    match scribe_process::os_table() {
        Some(table) => attributed(sensor, table),
        None => sensor,
    }
}

fn attributed(
    sensor: Box<dyn Sensor>,
    table: Box<dyn scribe_process::SocketTable>,
) -> Box<dyn Sensor> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    Box::new(scribe_process::Attributed::new(
        sensor,
        scribe_process::Resolver::new(table, clock),
    ))
}

/// A native sensor with a fallback: `start` tries the native one and, if it can't run, the
/// fallback; status then reports the fallback (no process info).
pub struct FallbackSensor {
    primary: Box<dyn Sensor>,
    fallback: Box<dyn Sensor>,
    using_fallback: bool,
}

impl FallbackSensor {
    pub fn new(primary: Box<dyn Sensor>, fallback: Box<dyn Sensor>) -> Self {
        Self {
            primary,
            fallback,
            using_fallback: false,
        }
    }

    fn active(&self) -> &dyn Sensor {
        if self.using_fallback {
            self.fallback.as_ref()
        } else {
            self.primary.as_ref()
        }
    }
}

impl Sensor for FallbackSensor {
    fn name(&self) -> &'static str {
        self.active().name()
    }

    fn has_process_info(&self) -> bool {
        self.active().has_process_info()
    }

    fn attribution(&self) -> Option<scribe_core::AttributionStats> {
        self.active().attribution()
    }

    fn set_payload(&mut self, needed: bool) {
        self.primary.set_payload(needed);
        self.fallback.set_payload(needed);
    }

    fn interfaces(&self) -> Vec<scribe_core::Interface> {
        // None while the eBPF sensor runs: it sees every adapter, there is nothing to choose.
        self.active().interfaces()
    }

    fn set_interfaces(&mut self, names: Vec<String>) -> bool {
        let primary = self.primary.set_interfaces(names.clone());
        self.fallback.set_interfaces(names) || primary
    }

    fn start(&mut self, out: ObservationSender) -> Result<(), scribe_core::SensorError> {
        if !self.using_fallback {
            match self.primary.start(out.clone()) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    warn!(
                        "{} sensor is not available ({e}); falling back to {} (no process info)",
                        self.primary.name(),
                        self.fallback.name()
                    );
                    self.using_fallback = true;
                }
            }
        }
        self.fallback.start(out)
    }

    fn stop(&mut self) {
        if self.using_fallback {
            self.fallback.stop();
        } else {
            self.primary.stop();
        }
    }
}

/// Every threat list merged, as it can be loaded now: files (one that can't be read is an
/// error) and the last good copy of each download (`crate::threats`).
pub fn load_threats(settings: &Settings) -> anyhow::Result<ThreatSet> {
    Ok(threats::merged(&threats::load_all(
        &settings.threat_sources(),
    )?))
}

/// How often old hourly buckets are deleted.
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// Delete hourly buckets older than `keep` (`[storage.hours] keep`).
async fn prune_hours(state: &dyn scribe_storage_api::StateStore, now: SystemTime, keep: Duration) {
    let Some(cutoff) = now.checked_sub(keep) else {
        return;
    };
    match state.prune_host_hours(cutoff).await {
        Ok(0) | Err(StorageError::NotImplemented(_)) => {}
        Ok(n) => info!(removed = n, "old hourly counters deleted"),
        Err(e) => warn!("cannot delete old hourly counters: {e}"),
    }
}

/// Bring back acknowledgements, and dedupe for alerts still inside their window, from the state
/// store (specs 8.5), so a restart doesn't repeat alerts someone already handled.
async fn restore_alerts(
    policy: &mut Policy,
    state: &dyn scribe_storage_api::StateStore,
    now: SystemTime,
) {
    let states = match state.alert_states().await {
        Ok(states) => states,
        Err(StorageError::NotImplemented(_)) => return,
        Err(e) => {
            warn!("cannot read the stored alert state ({e}); acknowledged alerts may repeat");
            return;
        }
    };
    let window = policy.config().dedupe_window;
    let (mut acknowledged, mut recent) = (0usize, 0usize);
    for s in states {
        let fresh = now
            .duration_since(s.last_alerted)
            .map_or(true, |age| age < window);
        if s.silent(now) || fresh {
            policy.restore_muted(
                scribe_policy::alert_from_key(&s.key, s.last_alerted),
                s.acknowledged,
                s.muted_until,
            );
            if s.silent(now) {
                acknowledged += 1;
            } else {
                recent += 1;
            }
        }
    }
    info!(acknowledged, recent, "alert state restored");
}

/// Marks a running daemon in `data_dir`; still there at the next start means a crash or kill.
pub const RUNNING_MARKER: &str = "scribed.running";

fn audit(ts: std::time::SystemTime, message: String) -> StoredEvent {
    StoredEvent::Audit(scribe_storage_api::AuditRecord {
        ts,
        message,
        link: None,
    })
}

/// How long alert outputs get at shutdown to finish their queues.
const OUTPUTS_GRACE: Duration = Duration::from_secs(3);

/// scribed's own alert outputs from `[alerts]` (phase 11). Fails when a webhook's secret can't
/// be read, so a start or reload with a broken webhook is refused rather than silently quiet.
pub fn alert_outputs(settings: &Settings, clock: Arc<dyn Clock>) -> Result<Dispatcher, String> {
    let config = &settings.config.alerts;
    let mut outputs: Vec<Arc<dyn scribe_core::AlertOutput>> = Vec::new();
    if config.log {
        outputs.push(Arc::new(LogOutput));
    }
    let machine = settings.machine.clone();
    for hook in &config.webhooks {
        let h = hook.get_ref();
        let reference: scribe_secrets::SecretRef = h
            .secret
            .parse()
            .map_err(|e| format!("webhook \"{}\": {e}", h.name))?;
        let secret = scribe_secrets::read(&reference)
            .map_err(|e| format!("webhook \"{}\": cannot read its secret: {e}", h.name))?;
        let client = scribe_net::Client::new(scribe_net::Options {
            timeout: h.timeout.get(),
            pin_sha256: h.pin_sha256.clone(),
            ..scribe_net::Options::default()
        })
        .map_err(|e| format!("webhook \"{}\": {e}", h.name))?;
        outputs.push(Arc::new(WebhookOutput::new(
            h.name.clone(),
            h.url.clone(),
            client,
            secret,
            machine.clone(),
            clock.clone(),
        )));
    }
    let dispatcher = Dispatcher::new(outputs, config.max_per_minute, clock);
    info!(
        outputs = %dispatcher.names().join(", "),
        max_per_minute = config.max_per_minute,
        "alert outputs ready"
    );
    Ok(dispatcher)
}

/// This machine's host name: the default `[daemon] machine` (sink rows, webhook payloads).
pub fn machine_name() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its length; gethostname writes at most that much.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            let name = String::from_utf8_lossy(&buf[..end]).into_owned();
            if !name.is_empty() {
                return name;
            }
        }
    }
    #[cfg(windows)]
    if let Some(name) = std::env::var_os("COMPUTERNAME") {
        return name.to_string_lossy().into_owned();
    }
    "unknown".to_owned()
}

/// Seals audit and alert records into the chain, applies pipeline writes to storage and hands
/// alerts to the outputs; storage errors are logged once until a write succeeds again.
struct Writer {
    chain: Chain,
    failing: bool,
    /// Sealed alerts for `WatchAlerts` clients.
    alerts: tokio::sync::broadcast::Sender<AlertRecord>,
    outputs: Dispatcher,
}

impl Writer {
    fn new(
        chain: Chain,
        alerts: tokio::sync::broadcast::Sender<AlertRecord>,
        outputs: Dispatcher,
    ) -> Self {
        Self {
            chain,
            failing: false,
            alerts,
            outputs,
        }
    }

    /// Swap the outputs after a reload; the old ones finish their queues on their own.
    fn set_outputs(&mut self, outputs: Dispatcher) {
        let old = std::mem::replace(&mut self.outputs, outputs);
        let _ = old.close(Duration::ZERO);
    }

    async fn apply(&mut self, storage: &Storage, profile: &str, mut writes: Writes) {
        if let Err(e) = self.chain.seal(&mut writes.events) {
            warn!("cannot save the audit chain state: {e}");
        }
        if self.alerts.receiver_count() > 0 {
            for event in &writes.events {
                if let StoredEvent::Alert(a) = event {
                    let _ = self.alerts.send(a.clone());
                }
            }
        }
        for alert in &writes.alerts {
            self.outputs.send(alert);
        }
        if writes.is_empty() {
            return;
        }
        let errors = pipeline::store(storage, profile, &writes).await;
        match errors.first() {
            Some(e) if !self.failing => {
                self.failing = true;
                warn!("pipeline writes not stored: {e}");
            }
            Some(_) => {}
            None => self.failing = false,
        }
    }
}

/// Starts the sensor, on the thread that kept the capture capabilities when scribed dropped root.
fn start_sensor(
    sensor: &mut Box<dyn Sensor>,
    keeper: Option<&crate::privileges::Keeper>,
    tx: ObservationSender,
) -> Result<(), scribe_core::SensorError> {
    let Some(keeper) = keeper else {
        return sensor.start(tx);
    };
    let mut owned = std::mem::replace(sensor, Box::new(Stopped));
    let (back, result) = keeper.run(move || {
        let result = owned.start(tx);
        (owned, result)
    });
    *sensor = back;
    result
}

/// What `ListInterfaces` answers.
fn interface_state(sensor: &dyn Sensor, running: &Settings, chosen: &[String]) -> InterfaceState {
    let file = running.config.sensor.devices();
    InterfaceState {
        interfaces: sensor.interfaces(),
        chosen: chosen.to_vec(),
        source: if chosen == file.as_slice() {
            "config"
        } else {
            "scribed"
        },
    }
}

/// Checks `names` against the adapters there are, keeps the choice and hands it to the sensor
/// (the caller restarts capture).
fn set_interfaces(
    sensor: &mut Box<dyn Sensor>,
    running: &Settings,
    names: Vec<String>,
) -> Result<(), InterfaceError> {
    let there = sensor.interfaces();
    if there.is_empty() {
        return Err(InterfaceError::NoAdapters);
    }
    if let Some(gone) = names.iter().find(|n| !there.iter().any(|i| &i.name == *n)) {
        return Err(InterfaceError::Unknown(gone.clone()));
    }
    crate::interfaces::save(&running.data_dir, &names, &running.config.sensor.devices())
        .map_err(|e| InterfaceError::Save(e.to_string()))?;
    if !sensor.set_interfaces(names) {
        return Err(InterfaceError::NoAdapters);
    }
    Ok(())
}

/// Stops capture and starts it again (new adapters); `false` when it doesn't start.
fn restart_capture(
    sensor: &mut Box<dyn Sensor>,
    keeper: Option<&crate::privileges::Keeper>,
    tx: &ObservationSender,
) -> bool {
    sensor.stop();
    match start_sensor(sensor, keeper, tx.clone()) {
        Ok(()) => true,
        Err(e) => {
            warn!(sensor = sensor.name(), "capture did not start again ({e})");
            false
        }
    }
}

/// Every second: start capture again while it isn't running (at boot, scribed can be up before the
/// network), and move it when it runs on no connected adapter ([`crate::capture`]).
fn keep_capturing(
    watch: &mut crate::capture::Watch,
    sensor: &mut Box<dyn Sensor>,
    keeper: Option<&crate::privileges::Keeper>,
    tx: &ObservationSender,
    chosen: &[String],
    capturing: &mut bool,
) {
    if !*capturing {
        if watch.retry_now() {
            match start_sensor(sensor, keeper, tx.clone()) {
                Ok(()) => {
                    *capturing = true;
                    info!(sensor = sensor.name(), "capture started after a retry");
                }
                Err(e) => debug!(sensor = sensor.name(), "capture still not available ({e})"),
            }
        }
    } else if watch.running() && watch.misses_all(&sensor.interfaces(), chosen) {
        info!(
            sensor = sensor.name(),
            "capture runs on no connected adapter; restarting it"
        );
        *capturing = restart_capture(sensor, keeper, tx);
    }
}

/// After a reload: when `[sensor] interfaces` now says something else, the file wins over a
/// choice made in scribed, and capture restarts on the new adapters.
fn follow_interfaces(
    sensor: &mut Box<dyn Sensor>,
    keeper: Option<&crate::privileges::Keeper>,
    tx: &ObservationSender,
    capturing: &mut bool,
    running: &Settings,
    chosen: &mut Vec<String>,
    hibernating: bool,
) {
    let now = crate::interfaces::effective(&running.data_dir, &running.config.sensor.devices());
    if now == *chosen {
        return;
    }
    info!(
        "capture adapters now {} (scribe.toml)",
        if now.is_empty() {
            "automatic".to_owned()
        } else {
            now.join(", ")
        }
    );
    *chosen = now.clone();
    if sensor.set_interfaces(now) && !hibernating {
        *capturing = restart_capture(sensor, keeper, tx);
    }
}

/// Stands in for the sensor while it is being started on another thread.
struct Stopped;

impl Sensor for Stopped {
    fn name(&self) -> &'static str {
        "none"
    }
    fn has_process_info(&self) -> bool {
        false
    }
    fn start(&mut self, _out: ObservationSender) -> Result<(), scribe_core::SensorError> {
        Ok(())
    }
    fn stop(&mut self) {}
}

/// Stop the sensor when the pipeline started hibernating, start it again when it woke up.
fn follow_state(
    was_hibernating: bool,
    pipeline: &Pipeline,
    sensor: &mut Box<dyn Sensor>,
    keeper: Option<&crate::privileges::Keeper>,
    tx: &ObservationSender,
    capturing: &mut bool,
) {
    match (was_hibernating, pipeline.is_hibernating()) {
        (false, true) => {
            sensor.stop();
            *capturing = false;
            if let pipeline::DaemonState::Hibernating { until, caller, .. } = pipeline.state() {
                warn!(
                    caller = %caller,
                    until = %until.map_or_else(|| "woken up".to_owned(), pipeline::humantime_rfc3339),
                    "hibernating: capture stopped"
                );
            }
        }
        (true, false) => match start_sensor(sensor, keeper, tx.clone()) {
            Ok(()) => {
                *capturing = true;
                info!(sensor = sensor.name(), "woke up: capture started again");
            }
            Err(e) => warn!(
                sensor = sensor.name(),
                "woke up, but capture is not available: {e}"
            ),
        },
        _ => {}
    }
}
