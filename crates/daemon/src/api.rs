//! The daemon side of the local API (specs 6.3): the `Scribe` gRPC service and `grpc.health.v1`.
//!
//! Pipeline state comes from the main loop through [`Command::Describe`]; storage is read directly
//! (it is shared with the loop), so listing hosts or alerts never holds up capture.
//! Control calls (mode, ack, baseline edits, reset, hibernate, wakeup) need root or the admin
//! group, or the OS's yes through the [`Authoriser`] (polkit, Authorization Services; ui-spec
//! 2.4); each one, and each refusal, is logged and stored as an `audit` event, an elevated one
//! naming how (`elevated=polkit`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_api::access::{Access, AccessPolicy, Authoriser};
use scribe_api::pb;
use scribe_api::pb::scribe_server::Scribe;
use scribe_core::AttributionStats;
use scribe_storage_api::{
    AlertRecord, EntrySource, EventKind, EventQuery, Health, Host, HostQuery, HostSort, HoursOf,
    ProcessHost, StorageError, StoredEvent,
};
use scribe_storage_manager::{SinkStatus, StateStatus, Storage, StorageHealth};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::{Request, Response, Status as RpcStatus};
use tracing::{info, warn};

use crate::app::{Command, SilenceFor};
use crate::config::{self, Settings};
use crate::modules::{CaptureError, CaptureInfo, LiveError, RunState};
use crate::pipeline::{DaemonState, Status};

/// How long a call waits for the main loop before reporting it stuck.
pub const LOOP_TIMEOUT: Duration = Duration::from_secs(2);
/// New alerts kept for slow `WatchAlerts` clients; older ones are skipped.
pub const ALERT_BACKLOG: usize = 256;
/// Hosts read from the state store per page while exporting.
const EXPORT_PAGE: usize = 500;
/// Spool or buffer use above this share of its limit is a critical metric.
const HIGH_WATER: f64 = 0.8;
/// Below this share of new flows with a process (socket table or native sensor), the hit rate is a
/// critical metric (once there are [`ATTRIBUTION_MIN_FLOWS`] new flows to judge by).
pub const ATTRIBUTION_LOW: f64 = 0.5;
pub const ATTRIBUTION_MIN_FLOWS: u64 = 100;
/// How often `grpc.health.v1` is brought up to date.
const HEALTH_EVERY: Duration = Duration::from_secs(2);

/// What the main loop knows: the pipeline status plus sensor, config and rate details.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub status: Status,
    pub sensor: SensorInfo,
    pub started: SystemTime,
    pub now: SystemTime,
    pub config_path: String,
    pub config_loaded: SystemTime,
    pub flows_per_s: f64,
    pub events_per_s: f64,
    /// Module output dropped because the queue was full, per module.
    pub module_drops: BTreeMap<String, u64>,
    /// Modules built into this `scribed`, enabled or not.
    /// Id and version of each.
    /// Id, version and description of each module built in.
    pub modules_built: Vec<(&'static str, u32, &'static str)>,
    /// The last sequence number sealed into the audit chain.
    pub sealed_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorInfo {
    pub name: String,
    pub process_info: bool,
    /// Started and not stopped (false while hibernating or when it could not start).
    pub capturing: bool,
    /// Running without process info on a system that has a native sensor.
    pub fallback: bool,
    /// How many new flows got a process, for a sensor that reports it (socket-table lookup or
    /// the eBPF sensor).
    pub attribution: Option<AttributionStats>,
}

/// Storage parts of the status, read without the main loop.
#[derive(Debug, Clone)]
pub struct StorageView {
    pub health: StorageHealth,
    pub sinks: Vec<SinkStatus>,
    pub state: StateStatus,
}

impl StorageView {
    pub async fn read(storage: &Storage) -> Self {
        Self {
            health: storage.health().await,
            sinks: storage.sink_status(),
            state: storage.state_status(),
        }
    }
}

/// The parts of the settings the API reports; fixed until a restart.
#[derive(Debug, Clone)]
pub struct Layout {
    pub state_kind: String,
    /// Sink name → backend kind.
    pub sink_kinds: Vec<(String, String)>,
    pub spool_max_size: u64,
    pub buffer_events: u64,
}

impl Layout {
    pub fn of(settings: &Settings) -> Self {
        Self {
            state_kind: settings.storage.state.kind.clone(),
            sink_kinds: settings
                .storage
                .sinks
                .iter()
                .map(|s| (s.name.clone(), s.backend.kind.clone()))
                .collect(),
            spool_max_size: settings.limits.spool_max_size,
            buffer_events: settings.limits.buffer_events,
        }
    }
}

pub fn epoch_ms(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

fn from_ms(ms: i64) -> SystemTime {
    if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms as u64)
    } else {
        UNIX_EPOCH - Duration::from_millis(ms.unsigned_abs())
    }
}

fn health_name(h: &Health) -> (&'static str, String) {
    match h {
        Health::Ok => ("ok", String::new()),
        Health::Degraded(why) => ("degraded", why.clone()),
        Health::Down(why) => ("down", why.clone()),
    }
}

fn run_state_name(state: &RunState) -> &'static str {
    match state {
        RunState::Configured => "configured",
        RunState::Running => "running",
        RunState::Paused => "paused",
        RunState::Failed(_) => "failed",
        RunState::Stopped => "stopped",
    }
}

/// Everything dropped that should have been kept: sink queue and write failures, spool overflow,
/// the state-store buffer and module output. Observations seen while hibernating aren't drops.
fn total_drops(snap: &Snapshot, view: &StorageView) -> u64 {
    let sinks: u64 = view
        .sinks
        .iter()
        .map(|s| s.dropped_queue_full + s.dropped_write_failed + s.spool_dropped)
        .sum();
    sinks + view.state.dropped + snap.module_drops.values().sum::<u64>()
}

/// The metrics that need attention (specs 6.2.1), most serious first.
pub fn critical(snap: &Snapshot, view: &StorageView, layout: &Layout) -> Vec<pb::Critical> {
    let mut out = Vec::new();
    let mut add = |kind: &str, detail: String| {
        out.push(pb::Critical {
            kind: kind.into(),
            detail,
        })
    };
    let hibernating = matches!(snap.status.state, DaemonState::Hibernating { .. });
    if !snap.sensor.capturing && !hibernating {
        add(
            "sensor_detached",
            format!("{} sensor is not capturing", snap.sensor.name),
        );
    }
    if let Health::Down(why) = &view.health.state {
        add("state_unhealthy", format!("state store: {why}"));
    }
    for (name, health) in &view.health.sinks {
        if let Health::Down(why) = health {
            add("sink_unhealthy", format!("{name}: {why}"));
        }
    }
    let drops = total_drops(snap, view);
    if drops > 0 {
        add("drops", format!("{drops} records dropped since start"));
    }
    for s in &view.sinks {
        if s.spool_events > 0 {
            add(
                "sink_spooling",
                format!("{}: spooling {} events", s.name, s.spool_events),
            );
        }
    }
    let spooled: u64 = view.sinks.iter().map(|s| s.spool_bytes).sum();
    if layout.spool_max_size > 0 && spooled as f64 > HIGH_WATER * layout.spool_max_size as f64 {
        add(
            "spool_high",
            format!("spool holds {spooled} of {} bytes", layout.spool_max_size),
        );
    }
    if view.state.buffered > 0 {
        add(
            "state_buffering",
            format!("state store buffering {} writes", view.state.buffered),
        );
        if layout.buffer_events > 0
            && view.state.buffered as f64 > HIGH_WATER * layout.buffer_events as f64
        {
            add(
                "buffer_high",
                format!(
                    "state buffer holds {} of {} writes",
                    view.state.buffered, layout.buffer_events
                ),
            );
        }
    }
    if snap.sensor.fallback {
        add(
            "fallback_sensor",
            if snap.sensor.process_info {
                format!(
                    "{} sensor in use: process info from the socket table (very short connections may have none)",
                    snap.sensor.name
                )
            } else {
                format!("{} sensor in use: no process info", snap.sensor.name)
            },
        );
    }
    if let Some(a) = &snap.sensor.attribution {
        let flows = a.attributed + a.missed;
        if let Some(rate) = a
            .hit_rate()
            .filter(|r| flows >= ATTRIBUTION_MIN_FLOWS && *r < ATTRIBUTION_LOW)
        {
            add(
                "attribution_low",
                format!(
                    "only {} of {flows} new flows ({:.0}%) got a process; is scribed allowed to read other processes?",
                    a.attributed,
                    rate * 100.0
                ),
            );
        }
    }
    for m in &snap.status.modules {
        if let RunState::Failed(why) = &m.state {
            add("module_failed", format!("{}: {why}", m.id));
        }
    }
    // Conditions measured on the computer (kperf spec 8): degraded, never unhealthy.
    for c in snap.status.modules.iter().flat_map(|m| &m.conditions) {
        add(&c.id, format!("{} ({})", c.id, c.detail));
    }
    if let DaemonState::Hibernating { since, until, .. } = &snap.status.state {
        let until = until.map_or_else(
            || "someone wakes it up".to_owned(),
            crate::pipeline::humantime_rfc3339,
        );
        add(
            "hibernating",
            format!(
                "hibernating since {} until {until}",
                crate::pipeline::humantime_rfc3339(*since)
            ),
        );
    }
    out
}

/// `GetStatus` from the loop's snapshot and the storage view.
pub fn status_message(snap: &Snapshot, view: &StorageView, layout: &Layout) -> pb::Status {
    let s = &snap.status;
    let (since, until, by) = match &s.state {
        DaemonState::Running => (None, None, String::new()),
        DaemonState::Hibernating {
            since,
            until,
            caller,
        } => (Some(epoch_ms(*since)), until.map(epoch_ms), caller.clone()),
    };
    let (state_health, state_detail) = health_name(&view.health.state);
    let sink_health: HashMap<&str, &Health> = view
        .health
        .sinks
        .iter()
        .map(|(n, h)| (n.as_str(), h))
        .collect();
    let c = &s.counters;
    pb::Status {
        api_version: scribe_api::API_VERSION,
        daemon_version: scribe_core::VERSION.to_owned(),
        run_state: s.state.name().to_owned(),
        hibernating_since_ms: since,
        hibernating_until_ms: until,
        hibernated_by: by,
        uptime_s: snap
            .now
            .duration_since(snap.started)
            .unwrap_or_default()
            .as_secs(),
        config_path: snap.config_path.clone(),
        config_loaded_ms: epoch_ms(snap.config_loaded),
        mode: scribe_api::mode_to_api(s.mode),
        profile: s.profile.clone(),
        learn_until_ms: s.learn_until.map(epoch_ms),
        sensor: Some(pb::Sensor {
            name: snap.sensor.name.clone(),
            process_info: snap.sensor.process_info,
            health: if !snap.sensor.capturing {
                "detached"
            } else if snap.sensor.fallback {
                "fallback"
            } else {
                "ok"
            }
            .into(),
            fallback: snap.sensor.fallback,
            attribution: snap.sensor.attribution.map(|a| pb::Attribution {
                attributed: a.attributed,
                missed: a.missed,
                scans: a.scans,
                slow_scans: a.slow_scans,
                last_scan_s: a.last_scan.as_secs_f64(),
                max_scan_s: a.max_scan.as_secs_f64(),
            }),
        }),
        storage: Some(pb::Storage {
            state: Some(pb::StorageTarget {
                name: "state".into(),
                kind: layout.state_kind.clone(),
                health: state_health.into(),
                detail: state_detail,
            }),
            sinks: layout
                .sink_kinds
                .iter()
                .map(|(name, kind)| {
                    let (health, detail) = sink_health
                        .get(name.as_str())
                        .map_or(("ok", String::new()), |h| health_name(h));
                    pb::StorageTarget {
                        name: name.clone(),
                        kind: kind.clone(),
                        health: health.into(),
                        detail,
                    }
                })
                .collect(),
        }),
        counters_since_ms: epoch_ms(c.since),
        counters: Some(pb::Counters {
            observations: c.observations,
            flows: c.flows,
            payloads: c.payloads,
            dns_responses: c.dns_responses,
            alerts: c.alerts,
            new_hosts: c.baseline_added,
            quic_unfinished: c.quic_unfinished,
            dropped_hibernating: c.dropped_hibernating,
            flows_per_s: snap.flows_per_s,
            events_per_s: snap.events_per_s,
            drops: total_drops(snap, view),
        }),
        critical: critical(snap, view, layout),
        modules: modules(snap),
        held_quic: s.held_quic as u64,
        dns_entries: s.dns_entries as u64,
    }
}

/// Every module built into this `scribed`; the enabled ones with their run state.
pub fn modules(snap: &Snapshot) -> Vec<pb::Module> {
    snap.modules_built
        .iter()
        .map(
            |(id, version, description)| match snap.status.modules.iter().find(|m| m.id == *id) {
                Some(m) => pb::Module {
                    description: (*description).to_owned(),
                    id: m.id.to_owned(),
                    version: m.version,
                    enabled: true,
                    state: run_state_name(&m.state).into(),
                    health: match (&m.state, &m.health) {
                        (RunState::Failed(why), _) => why.clone(),
                        (_, scribe_module_api::ModuleHealth::Healthy) => "ok".into(),
                        (_, scribe_module_api::ModuleHealth::Degraded(why))
                        | (_, scribe_module_api::ModuleHealth::Unhealthy(why)) => why.clone(),
                    },
                    over_budget: m.over_budget,
                    drops: snap.module_drops.get(m.id).copied().unwrap_or(0),
                    details_json: m
                        .details
                        .as_ref()
                        .map(serde_json::Value::to_string)
                        .unwrap_or_default(),
                    conditions: m
                        .conditions
                        .iter()
                        .map(|c| pb::ModuleCondition {
                            id: c.id.clone(),
                            detail: c.detail.clone(),
                            since_ms: epoch_ms(c.since),
                        })
                        .collect(),
                },
                None => pb::Module {
                    id: (*id).to_owned(),
                    description: (*description).to_owned(),
                    version: *version,
                    enabled: false,
                    state: "stopped".into(),
                    health: "not enabled".into(),
                    ..Default::default()
                },
            },
        )
        .collect()
}

/// `Health`: unhealthy when the loop doesn't answer, the sensor isn't attached (and the daemon
/// isn't hibernating on purpose) or the state store is down; degraded with any critical metric.
pub fn health(snap: Option<&Snapshot>, view: &StorageView, layout: &Layout) -> pb::HealthReply {
    use pb::health_reply::Level;
    let Some(snap) = snap else {
        return pb::HealthReply {
            level: Level::Unhealthy as i32,
            reasons: vec!["the pipeline does not answer".into()],
        };
    };
    let items = critical(snap, view, layout);
    let unhealthy: Vec<String> = items
        .iter()
        .filter(|c| c.kind == "sensor_detached" || c.kind == "state_unhealthy")
        .map(|c| c.detail.clone())
        .collect();
    let (level, reasons) = if !unhealthy.is_empty() {
        (Level::Unhealthy, unhealthy)
    } else if !items.is_empty() {
        (
            Level::Degraded,
            items.into_iter().map(|c| c.detail).collect(),
        )
    } else {
        (Level::Healthy, Vec::new())
    };
    pb::HealthReply {
        level: level as i32,
        reasons,
    }
}

/// What `VerifyAudit` reports for `events` (audit and alert records) and the last sealed sequence.
/// `explained(from, to)`: scribed deleted those records itself, their time was over.
pub fn audit_report(
    key: &ring::hmac::Key,
    events: &[StoredEvent],
    sealed_seq: u64,
    explained: impl Fn(u64, u64) -> bool,
) -> pb::AuditReport {
    use crate::chain::{verify, ChainProblem};
    let seqs: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            StoredEvent::Audit(a) => a.link.as_ref().map(|l| l.seq),
            StoredEvent::Alert(a) => a.link.as_ref().map(|l| l.seq),
            _ => None,
        })
        .collect();
    let first_seq = seqs.iter().copied().min().unwrap_or(0);
    let last_seq = seqs.iter().copied().max().unwrap_or(0);
    let problem = |kind: &str, seq: u64, next: u64| pb::AuditProblem {
        kind: kind.into(),
        seq,
        next,
    };
    let mut problems: Vec<pb::AuditProblem> = verify(key, events)
        .into_iter()
        .filter(
            |p| !matches!(p, ChainProblem::Gap { after, next } if explained(after + 1, next - 1)),
        )
        .map(|p| match p {
            ChainProblem::Gap { after, next } => problem("gap", after, next),
            ChainProblem::Mismatch { seq } => problem("mismatch", seq, 0),
            ChainProblem::Unlinked => problem("unlinked", 0, 0),
        })
        .collect();
    if sealed_seq > last_seq && !explained(last_seq + 1, sealed_seq) {
        problems.push(problem("missing_tail", last_seq, sealed_seq));
    }
    pb::AuditReport {
        records: seqs.len() as u64,
        first_seq,
        last_seq,
        sealed_seq,
        problems,
    }
}

fn host_message(h: &Host, listed: &HashSet<String>, processes: &[String]) -> pb::Host {
    pb::Host {
        name: h.name.clone(),
        on_list: listed.contains(&h.name),
        first_seen_ms: epoch_ms(h.first_seen),
        last_seen_ms: epoch_ms(h.last_seen),
        conn_count: h.conn_count,
        req_count: h.req_count,
        bytes_out: h.bytes_out,
        tls_seen: h.tls_seen,
        plaintext_seen: h.plaintext_seen,
        processes: processes.to_vec(),
        unresolved: h.unresolved,
        // ECH is reported per flow; the host record doesn't keep it yet.
        ech: false,
        types: h
            .types
            .iter()
            .map(|t| pb::HostType {
                conn_type: t.conn_type.id().into(),
                conn_count: t.conns,
                sure_count: t.sure,
            })
            .collect(),
    }
}

/// One `Process` per program from the per-process counters; a host not in `listed` is new.
pub fn process_totals(rows: &[ProcessHost], listed: &HashSet<String>) -> Vec<pb::Process> {
    let mut by_path: BTreeMap<&str, pb::Process> = BTreeMap::new();
    for row in rows {
        let p = by_path
            .entry(row.process.as_str())
            .or_insert_with(|| pb::Process {
                path: row.process.clone(),
                first_seen_ms: i64::MAX,
                ..Default::default()
            });
        p.hosts += 1;
        p.conns += row.conn_count;
        p.bytes_out += row.bytes_out;
        p.new_hosts += u64::from(!listed.contains(&row.host));
        p.first_seen_ms = p.first_seen_ms.min(epoch_ms(row.first_seen));
        p.last_seen_ms = p.last_seen_ms.max(epoch_ms(row.last_seen));
    }
    by_path.into_values().collect()
}

pub fn alert_message(a: &AlertRecord, acknowledged: bool) -> pb::Alert {
    pb::Alert {
        id: a.link.as_ref().map_or(0, |l| l.seq),
        ts_ms: epoch_ms(a.ts),
        host: a.host.clone(),
        dst: std::net::SocketAddr::new(a.dst_ip, a.dst_port).to_string(),
        process_path: a.process_path.clone(),
        score: a.score,
        reason: a.reason.clone(),
        acknowledged,
        notes: a
            .notes
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        muted_until_ms: None,
        conn_type: a.conn_type.map(|t| t.conn_type.id().into()),
        type_guessed: a.conn_type.is_some_and(|t| t.guessed),
    }
}

/// How long `MuteAlert` may silence an alert: one minute to one year.
const MUTE_MIN_S: u64 = 60;
const MUTE_MAX_S: u64 = 366 * 86_400;

fn entry_message(e: &scribe_storage_api::BaselineEntry) -> pb::BaselineEntry {
    pb::BaselineEntry {
        host: e.host.clone(),
        source: match e.source {
            EntrySource::Learned => "learned",
            EntrySource::Manual => "manual",
        }
        .into(),
        added_at_ms: epoch_ms(e.added_at),
    }
}

fn storage_error(what: &str, e: StorageError) -> RpcStatus {
    match e {
        StorageError::NotImplemented(_) | StorageError::Unsupported(_) => {
            RpcStatus::unimplemented(format!("{what}: {e}"))
        }
        e => RpcStatus::unavailable(format!("{what}: {e}")),
    }
}

/// Everything the service needs; cheap to clone.
#[derive(Clone)]
pub struct Api {
    pub commands: mpsc::Sender<Command>,
    pub storage: Arc<Storage>,
    pub alerts: broadcast::Sender<AlertRecord>,
    pub stopping: watch::Receiver<bool>,
    pub policy: AccessPolicy,
    /// Asked about control calls from callers outside root and the admin group; `None` refuses
    /// them ([`crate::elevation::os`] in production).
    pub authoriser: Option<Arc<dyn Authoriser>>,
    pub layout: Layout,
    /// The audit chain key, for `VerifyAudit`.
    pub audit_key: ring::hmac::Key,
    /// What scribed deleted itself, for `VerifyAudit`.
    pub removed: Arc<crate::chain::Removed>,
}

type Reply<T> = Result<Response<T>, RpcStatus>;
type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, RpcStatus>> + Send>>;

impl Api {
    /// The main loop's snapshot; `unavailable` when it doesn't answer in time.
    pub async fn snapshot(&self) -> Result<Snapshot, RpcStatus> {
        self.ask(LOOP_TIMEOUT, |reply| Command::Describe { reply })
            .await
            .map(|snap| *snap)
    }

    /// Silences the host + process of alert `id`, or takes that back.
    async fn silence(
        &self,
        id: u64,
        how: SilenceFor,
        caller: String,
    ) -> Result<(bool, Option<SystemTime>), RpcStatus> {
        let record = self.find_alert(id).await?;
        let alert = record_to_alert(&record);
        let key = scribe_policy::alert_key(&alert);
        let state = match self.storage.state().get_alert_state(&key).await {
            Ok(s) => s,
            Err(StorageError::NotImplemented(_)) => None,
            Err(e) => return Err(storage_error("alert state", e)),
        };
        self.ask(CONTROL_TIMEOUT, |reply| Command::Silence {
            id,
            alert,
            state,
            how,
            caller,
            reply,
        })
        .await
    }

    /// Sends a command to the main loop and waits up to `limit` for its answer.
    async fn ask<R>(
        &self,
        limit: Duration,
        make: impl FnOnce(oneshot::Sender<R>) -> Command,
    ) -> Result<R, RpcStatus> {
        let (reply, answer) = oneshot::channel();
        let stuck = || RpcStatus::unavailable("the pipeline does not answer");
        let stopping = || RpcStatus::unavailable("scribed is stopping");
        tokio::time::timeout(limit, self.commands.send(make(reply)))
            .await
            .map_err(|_| stuck())?
            .map_err(|_| stopping())?;
        tokio::time::timeout(limit, answer)
            .await
            .map_err(|_| stuck())?
            .map_err(|_| stopping())
    }

    /// The caller of a control call, described for logs and audit events (with `elevated=…`
    /// when the OS allowed it). A refusal is logged and stored as an `audit` event before it is
    /// returned.
    async fn control<T>(&self, request: &Request<T>, call: &str) -> Result<String, RpcStatus> {
        let granted = self
            .policy
            .authorise(request, Access::Control, self.authoriser.as_deref())
            .await;
        match granted {
            Ok(grant) => {
                let who = grant.describe();
                info!(caller = %who, call, "control call");
                Ok(who)
            }
            Err(e) => {
                let who = scribe_api::access::caller(request)
                    .map_or_else(|_| "an unidentified caller".to_owned(), |c| c.describe());
                warn!(caller = %who, call, "control call refused: {}", e.message());
                let message = format!("refused {call} from {who}: {}", e.message());
                let _ = tokio::time::timeout(
                    LOOP_TIMEOUT,
                    self.commands.send(Command::Audit { message }),
                )
                .await;
                Err(e)
            }
        }
    }

    /// One live frame from the main loop, as the API sends it.
    async fn live_frame(
        &self,
        module: &str,
        viewer: u64,
        views: &[String],
    ) -> Result<pb::LiveFrame, RpcStatus> {
        let answer = self
            .ask(LOOP_TIMEOUT, |reply| Command::Live {
                module: module.to_owned(),
                viewer,
                views: views.to_vec(),
                reply,
            })
            .await?;
        answer
            .map(|(ts, frame)| live_frame_message(ts, frame))
            .map_err(|e| live_status(module, e))
    }

    async fn status_now(&self) -> Result<pb::Status, RpcStatus> {
        let snap = self.snapshot().await?;
        let view = StorageView::read(&self.storage).await;
        Ok(status_message(&snap, &view, &self.layout))
    }

    /// The stored alert whose chain sequence is `id`.
    async fn find_alert(&self, id: u64) -> Result<AlertRecord, RpcStatus> {
        let mut offset = 0;
        loop {
            let query = EventQuery {
                kinds: vec![EventKind::Alert],
                offset,
                limit: Some(FIND_PAGE),
                ..Default::default()
            };
            let page = self
                .storage
                .query(&query)
                .await
                .map_err(|e| storage_error("alerts", e))?;
            let n = page.items.len();
            for event in page.items {
                if let StoredEvent::Alert(a) = event {
                    if a.link.as_ref().is_some_and(|l| l.seq == id) {
                        return Ok(a);
                    }
                }
            }
            if n < FIND_PAGE {
                return Err(RpcStatus::not_found(format!("no alert {id}")));
            }
            offset += n;
        }
    }

    async fn health_now(&self) -> pb::HealthReply {
        let snap = self.snapshot().await.ok();
        let view = StorageView::read(&self.storage).await;
        health(snap.as_ref(), &view, &self.layout)
    }

    async fn listed(&self, profile: &str) -> Result<HashSet<String>, RpcStatus> {
        match self.storage.state().baseline(profile).await {
            Ok(b) => Ok(b.entries.into_iter().map(|e| e.host).collect()),
            Err(StorageError::NotImplemented(_)) => Ok(HashSet::new()),
            Err(e) => Err(storage_error("baseline", e)),
        }
    }

    /// Hosts an alert was raised for: the host part of every stored alert state's key (a name,
    /// or the address when there was none).
    async fn alerted_hosts(&self) -> Result<Vec<String>, RpcStatus> {
        match self.storage.state().alert_states().await {
            Ok(states) => {
                let mut hosts: Vec<String> = states
                    .iter()
                    .map(|s| {
                        s.key
                            .split_once('|')
                            .map_or(&s.key[..], |(h, _)| h)
                            .to_owned()
                    })
                    .collect();
                hosts.sort();
                hosts.dedup();
                Ok(hosts)
            }
            Err(StorageError::NotImplemented(_)) => Ok(Vec::new()),
            Err(e) => Err(storage_error("alert state", e)),
        }
    }

    async fn processes(&self) -> HashMap<String, Vec<String>> {
        let mut by_host: HashMap<String, Vec<String>> = HashMap::new();
        if let Ok(rows) = self.storage.state().process_hosts(None).await {
            for row in rows {
                by_host.entry(row.host).or_default().push(row.process);
            }
        }
        by_host
    }

    /// Sends what `items` yields to a new stream, ending it when the daemon stops or the client
    /// goes away.
    fn stream<T: Send + 'static>(
        &self,
        produce: impl FnOnce(
                mpsc::Sender<Result<T, RpcStatus>>,
            ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>>
            + Send
            + 'static,
    ) -> BoxStream<T> {
        let (tx, rx) = mpsc::channel(64);
        let mut stopping = self.stopping.clone();
        tokio::spawn(async move {
            if *stopping.borrow() {
                return;
            }
            let closed = tx.clone();
            tokio::select! {
                _ = produce(tx) => {}
                _ = stopping.changed() => {}
                _ = closed.closed() => {}
            }
        });
        Box::pin(ReceiverStream::new(rx))
    }
}

/// Names one `ListRowHours` call may ask for (the list folded by domain reads as many hosts).
const MAX_ROW_HOURS: usize = 2_000;

/// How far back `ListHostHours` and `ListRowHours` look without `since_ms`.
const DEFAULT_HOURS: Duration = Duration::from_secs(24 * 3600);
/// `QueryMetrics` without `since_ms`: the last hour.
const DEFAULT_METRIC_WINDOW: Duration = Duration::from_secs(3600);
/// Most samples one `QueryMetrics` returns (well under the message limit with labels).
pub const MAX_METRIC_SAMPLES: usize = 20_000;
/// Most series one `ListMetricSeries` returns.
pub const MAX_METRIC_SERIES: usize = 5_000;

/// Audit and alert records read per page while verifying the chain.
const VERIFY_PAGE: usize = 10_000;

/// Alerts read per page while looking one up by id.
const FIND_PAGE: usize = 1000;
/// How long a control call waits for the main loop (a reload reads threat lists).
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// Hosts one `EditBaseline` call may name.
const MAX_EDIT: usize = 1000;
/// The longest config text `CheckConfig` reads (the shipped file is about 20 KiB).
const MAX_CONFIG_TEXT: usize = 1024 * 1024;
/// The longest host name (RFC 1035).
const MAX_HOST: usize = 253;

/// A host name or IP as typed, lower-cased; names with spaces, slashes or control characters
/// are refused.
fn host_name(raw: &str) -> Result<String, RpcStatus> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = host.is_empty()
        || host.len() > MAX_HOST
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#')
        });
    if bad {
        Err(RpcStatus::invalid_argument(format!(
            "\"{raw}\" is not a host name or IP address"
        )))
    } else {
        Ok(host)
    }
}

fn record_to_alert(a: &AlertRecord) -> scribe_core::Alert {
    scribe_core::Alert {
        ts: a.ts,
        host: a.host.clone(),
        dst_ip: a.dst_ip,
        dst_port: a.dst_port,
        process_path: a.process_path.clone(),
        score: a.score,
        reason: a.reason.clone(),
        notes: a.notes.clone(),
        conn_type: a.conn_type,
    }
}

#[tonic::async_trait]
impl Scribe for Api {
    async fn get_status(&self, request: Request<pb::StatusRequest>) -> Reply<pb::Status> {
        self.policy.check(&request, Access::Read)?;
        let snap = self.snapshot().await?;
        let view = StorageView::read(&self.storage).await;
        Ok(Response::new(status_message(&snap, &view, &self.layout)))
    }

    async fn health(&self, request: Request<pb::HealthRequest>) -> Reply<pb::HealthReply> {
        self.policy.check(&request, Access::Read)?;
        Ok(Response::new(self.health_now().await))
    }

    async fn list_hosts(&self, request: Request<pb::ListHostsRequest>) -> Reply<pb::HostPage> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        let sort = scribe_api::choice("sort", &r.sort, &scribe_api::HOST_SORTS)
            .map_err(RpcStatus::invalid_argument)?;
        let filter = scribe_api::choice("filter", &r.filter, &scribe_api::HOST_FILTERS)
            .map_err(RpcStatus::invalid_argument)?;
        let conn_type = scribe_api::conn_type(&r.conn_type).map_err(RpcStatus::invalid_argument)?;
        let profile = self.snapshot().await?.status.profile;
        let mut query = HostQuery {
            name_contains: (!r.name_contains.is_empty()).then(|| r.name_contains.clone()),
            offset: r.offset as usize,
            limit: (r.limit > 0).then_some(r.limit as usize),
            sort: match sort {
                "last_seen" => HostSort::LastSeen,
                "connections" => HostSort::Connections,
                "sent" => HostSort::BytesOut,
                _ => HostSort::Name,
            },
            process: (!r.process.is_empty()).then(|| r.process.clone()),
            conn_type,
            ..Default::default()
        };
        match filter {
            "new" => query.not_in_baseline = Some(profile.clone()),
            "plaintext" => query.plaintext = true,
            "unresolved" => query.unresolved = true,
            "alerted" => query.names = Some(self.alerted_hosts().await?),
            _ => {}
        }
        let page = self
            .storage
            .state()
            .list_hosts(&query)
            .await
            .map_err(|e| storage_error("hosts", e))?;
        let listed = self.listed(&profile).await?;
        let processes = self.processes().await;
        Ok(Response::new(pb::HostPage {
            items: page
                .items
                .iter()
                .map(|h| {
                    host_message(
                        h,
                        &listed,
                        processes.get(&h.name).map_or(&[][..], Vec::as_slice),
                    )
                })
                .collect(),
            total: page.total,
        }))
    }

    async fn list_processes(
        &self,
        request: Request<pb::ListProcessesRequest>,
    ) -> Reply<pb::ProcessPage> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        scribe_api::choice("sort", &r.sort, &scribe_api::PROCESS_SORTS)
            .map_err(RpcStatus::invalid_argument)?;
        let profile = self.snapshot().await?.status.profile;
        let rows = match self.storage.state().process_hosts(None).await {
            Ok(rows) => rows,
            Err(e) => return Err(storage_error("per-process counters", e)),
        };
        let listed = self.listed(&profile).await?;
        let page =
            scribe_api::process_page(process_totals(&rows, &listed), &r.sort, r.offset, r.limit)
                .map_err(RpcStatus::invalid_argument)?;
        Ok(Response::new(page))
    }

    async fn get_config(&self, request: Request<pb::GetConfigRequest>) -> Reply<pb::ConfigReply> {
        self.policy.check(&request, Access::Read)?;
        let view = self
            .ask(LOOP_TIMEOUT, |reply| Command::Config { reply })
            .await?;
        Ok(Response::new(pb::ConfigReply {
            toml: view.toml,
            path: view.path,
            loaded_ms: epoch_ms(view.loaded),
        }))
    }

    async fn get_config_file(
        &self,
        request: Request<pb::GetConfigFileRequest>,
    ) -> Reply<pb::ConfigFile> {
        self.policy.check(&request, Access::Read)?;
        let running = self
            .ask(LOOP_TIMEOUT, |reply| Command::Settings { reply })
            .await?;
        let view = tokio::task::spawn_blocking(move || config::edit::file_view(&running))
            .await
            .map_err(|e| RpcStatus::internal(e.to_string()))?
            .map_err(RpcStatus::unavailable)?;
        Ok(Response::new(pb::ConfigFile {
            toml: view.text,
            path: view.path,
            fingerprint: view.fingerprint,
            note: scribe_api::config_file::EDIT_NOTE.to_owned(),
        }))
    }

    async fn check_config(
        &self,
        request: Request<pb::CheckConfigRequest>,
    ) -> Reply<pb::ConfigCheck> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        if r.toml.len() > MAX_CONFIG_TEXT {
            return Err(RpcStatus::invalid_argument(format!(
                "the config text is over {} KiB",
                MAX_CONFIG_TEXT / 1024
            )));
        }
        let running = self
            .ask(LOOP_TIMEOUT, |reply| Command::Settings { reply })
            .await?;
        let check = tokio::task::spawn_blocking(move || {
            config::edit::check(&running, &r.toml, &r.fingerprint)
        })
        .await
        .map_err(|e| RpcStatus::internal(e.to_string()))?
        .map_err(RpcStatus::failed_precondition)?;
        Ok(Response::new(pb::ConfigCheck {
            ok: check.ok(),
            problems: check
                .problems
                .into_iter()
                .map(|p| pb::ConfigProblem {
                    line: p.line,
                    column: p.column,
                    message: p.message,
                })
                .collect(),
            applied: check.applied,
            needs_restart: check.needs_restart,
            locked: check.locked,
            stale: check.stale,
        }))
    }

    async fn list_interfaces(
        &self,
        request: Request<pb::ListInterfacesRequest>,
    ) -> Reply<pb::InterfaceList> {
        self.policy.check(&request, Access::Read)?;
        let state = self
            .ask(LOOP_TIMEOUT, |reply| Command::Interfaces { reply })
            .await?;
        Ok(Response::new(interface_list(state)))
    }

    async fn list_host_hours(
        &self,
        request: Request<pb::ListHostHoursRequest>,
    ) -> Reply<pb::HostHours> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        // An empty host: every host's hours added up (the desktop's Overview chart).
        let host = if r.host.trim().is_empty() {
            String::new()
        } else {
            host_name(&r.host)?
        };
        let since = match r.since_ms {
            Some(ms) => from_ms(ms),
            None => SystemTime::now()
                .checked_sub(DEFAULT_HOURS)
                .unwrap_or(UNIX_EPOCH),
        };
        let rows = self
            .storage
            .state()
            .host_hours(&host, since)
            .await
            .map_err(|e| storage_error("hourly counters", e))?;
        Ok(Response::new(pb::HostHours {
            host,
            items: rows
                .iter()
                .map(|b| pb::HostHour {
                    hour_ms: epoch_ms(b.hour),
                    conn_count: b.conn_count,
                    req_count: b.req_count,
                    bytes_out: b.bytes_out,
                })
                .collect(),
        }))
    }

    async fn list_row_hours(
        &self,
        request: Request<pb::ListRowHoursRequest>,
    ) -> Reply<pb::RowHours> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        let of = match r.kind.as_str() {
            "" | "hosts" => HoursOf::Hosts,
            "programs" => HoursOf::Processes,
            other => {
                return Err(RpcStatus::invalid_argument(format!(
                    "unknown kind \"{other}\"; use hosts or programs"
                )))
            }
        };
        if r.names.len() > MAX_ROW_HOURS {
            return Err(RpcStatus::invalid_argument(format!(
                "{} names; at most {MAX_ROW_HOURS} per call",
                r.names.len()
            )));
        }
        let since = match r.since_ms {
            Some(ms) => from_ms(ms),
            None => SystemTime::now()
                .checked_sub(DEFAULT_HOURS)
                .unwrap_or(UNIX_EPOCH),
        };
        let rows = self
            .storage
            .state()
            .rows_hours(of, &r.names, since)
            .await
            .map_err(|e| storage_error("hourly counters", e))?;
        // Ordered by name: a new name starts a new entry.
        let mut items: Vec<pb::HostHours> = Vec::new();
        for b in rows {
            let hour = pb::HostHour {
                hour_ms: epoch_ms(b.hour),
                conn_count: b.conn_count,
                req_count: b.req_count,
                bytes_out: b.bytes_out,
            };
            match items.last_mut() {
                Some(last) if last.host == b.host => last.items.push(hour),
                _ => items.push(pb::HostHours {
                    host: b.host,
                    items: vec![hour],
                }),
            }
        }
        Ok(Response::new(pb::RowHours { items }))
    }

    async fn list_alerts(&self, request: Request<pb::ListAlertsRequest>) -> Reply<pb::AlertPage> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        let query = EventQuery {
            since: r.since_ms.map(from_ms),
            until: None,
            kinds: vec![EventKind::Alert],
            offset: r.offset as usize,
            limit: (r.limit > 0).then_some(r.limit as usize),
        };
        let page = self
            .storage
            .query(&query)
            .await
            .map_err(|e| storage_error("alerts", e))?;
        // Per key: silent, and until when if only for a while.
        let mut silent: HashMap<String, (bool, Option<SystemTime>)> = HashMap::new();
        let mut items = Vec::new();
        for event in &page.items {
            let StoredEvent::Alert(a) = event else {
                continue;
            };
            let key = scribe_policy::alert_key_for(
                a.host.as_deref(),
                a.dst_ip,
                a.process_path.as_deref(),
            );
            let (ack, until) = match silent.get(&key) {
                Some(v) => *v,
                None => {
                    let v = match self.storage.state().get_alert_state(&key).await {
                        Ok(Some(s)) if s.acknowledged => (true, None),
                        // scribed's own clock says whether a mute is over.
                        Ok(Some(s)) if s.muted_until.is_some() => {
                            let muted = s.silent(self.snapshot().await?.now);
                            (muted, s.muted_until.filter(|_| muted))
                        }
                        _ => (false, None),
                    };
                    silent.insert(key, v);
                    v
                }
            };
            items.push(pb::Alert {
                muted_until_ms: until.map(epoch_ms),
                ..alert_message(a, ack)
            });
        }
        Ok(Response::new(pb::AlertPage {
            items,
            total: page.total,
        }))
    }

    type WatchModuleStream = BoxStream<pb::LiveFrame>;

    async fn watch_module(
        &self,
        request: Request<pb::WatchModuleRequest>,
    ) -> Reply<Self::WatchModuleStream> {
        self.policy.check(&request, Access::Read)?;
        let req = request.into_inner();
        let step = match req.every_ms {
            0 => scribe_module_api::LIVE_DEFAULT_STEP,
            ms => Duration::from_millis(u64::from(ms)),
        };
        if !(scribe_module_api::LIVE_MIN_STEP..=scribe_module_api::LIVE_MAX_STEP).contains(&step) {
            return Err(RpcStatus::invalid_argument(format!(
                "every_ms must be between {} and {}",
                scribe_module_api::LIVE_MIN_STEP.as_millis(),
                scribe_module_api::LIVE_MAX_STEP.as_millis()
            )));
        }
        let viewer = NEXT_VIEWER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let leave = LiveLeave {
            commands: self.commands.clone(),
            module: req.module.clone(),
            viewer,
        };
        // The first frame answers the request, so a refusal is the call's status.
        let first = self.live_frame(&req.module, viewer, &req.views).await?;
        let api = self.clone();
        Ok(Response::new(self.stream(move |tx| {
            Box::pin(async move {
                let _leave = leave; // tells the module when the stream ends, however it ends
                if tx.send(Ok(first)).await.is_err() {
                    return;
                }
                let mut every = tokio::time::interval(step);
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                every.tick().await;
                loop {
                    every.tick().await;
                    let frame = api.live_frame(&req.module, viewer, &req.views).await;
                    let end = frame.is_err();
                    if tx.send(frame).await.is_err() || end {
                        break;
                    }
                }
            })
        })))
    }

    async fn start_capture(&self, request: Request<pb::StartCaptureRequest>) -> Reply<pb::Capture> {
        let caller = self.control(&request, "StartCapture").await?;
        let r = request.into_inner();
        let every = match r.every_ms {
            0 => scribe_module_api::LIVE_DEFAULT_STEP,
            ms => Duration::from_millis(u64::from(ms)),
        };
        let window = Duration::from_millis(r.for_ms);
        let module = r.module.clone();
        let started = self
            .ask(CONTROL_TIMEOUT, |reply| Command::CaptureStart {
                module: r.module,
                views: r.views,
                every,
                window,
                dry_run: r.dry_run,
                caller,
                reply,
            })
            .await?;
        let info = match started {
            Ok(info) => info,
            Err(CaptureError::Busy(running)) => {
                return Err(RpcStatus::already_exists(format!(
                    "capture {} of module {} is running until {}; scribe {} capture --stop ends it",
                    running.id,
                    running.module,
                    scribe_core::time::rfc3339_ms(epoch_ms(running.started + running.window)),
                    running.module
                )))
            }
            Err(CaptureError::Invalid(why)) => return Err(RpcStatus::invalid_argument(why)),
            Err(CaptureError::Live(e)) => return Err(live_status(&module, e)),
        };
        if !r.dry_run {
            let api = self.clone();
            let mut stopping = self.stopping.clone();
            tokio::spawn(async move {
                let mut every = tokio::time::interval(every);
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                every.tick().await;
                loop {
                    tokio::select! {
                        _ = every.tick() => {}
                        _ = stopping.changed() => break,
                    }
                    match api
                        .ask(LOOP_TIMEOUT, |reply| Command::CaptureStep { reply })
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) | Err(_) => break,
                    }
                }
            });
        }
        Ok(Response::new(capture_message(&info)))
    }

    async fn stop_capture(&self, request: Request<pb::StopCaptureRequest>) -> Reply<pb::Capture> {
        let caller = self.control(&request, "StopCapture").await?;
        let stopped = self
            .ask(CONTROL_TIMEOUT, |reply| Command::CaptureStop {
                caller,
                reply,
            })
            .await?;
        stopped
            .map(|c| Response::new(capture_message(&c)))
            .ok_or_else(|| RpcStatus::not_found("no capture is running"))
    }

    async fn list_captures(
        &self,
        request: Request<pb::ListCapturesRequest>,
    ) -> Reply<pb::CaptureList> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        let module = r.module.trim().to_owned();
        if module.is_empty() {
            return Err(RpcStatus::invalid_argument("a module id is needed"));
        }
        let since = match r.since_ms {
            Some(ms) => from_ms(ms),
            None => SystemTime::now()
                .checked_sub(DEFAULT_CAPTURE_WINDOW)
                .unwrap_or(UNIX_EPOCH),
        };
        let mut items: Vec<CaptureInfo> = self
            .ask(LOOP_TIMEOUT, |reply| Command::Captures { reply })
            .await?
            .into_iter()
            .filter(|c| c.module == module && c.ended.is_none_or(|e| e >= since))
            .collect();
        let query = scribe_storage_api::MetricQuery {
            name: format!("{module}.capture"),
            labels: Default::default(),
            since: Some(since),
            until: None,
            limit: Some(MAX_CAPTURES),
        };
        let stored = self
            .storage
            .metrics(&query)
            .await
            .map_err(|e| storage_error("captures", e))?;
        for m in stored.items.into_iter().rev() {
            let Some(c) = crate::modules::from_summary(&module, m.ts, &m.labels, m.value) else {
                continue;
            };
            if !items.iter().any(|known| known.id == c.id) {
                items.push(c);
            }
        }
        // The running one first, then by start, newest first.
        items.sort_by_key(|c| (c.ended.is_some(), std::cmp::Reverse(c.started)));
        items.truncate(MAX_CAPTURES);
        Ok(Response::new(pb::CaptureList {
            items: items.iter().map(capture_message).collect(),
        }))
    }

    type WatchAlertsStream = BoxStream<pb::Alert>;

    async fn watch_alerts(
        &self,
        request: Request<pb::WatchAlertsRequest>,
    ) -> Reply<Self::WatchAlertsStream> {
        self.policy.check(&request, Access::Read)?;
        let mut alerts = self.alerts.subscribe();
        Ok(Response::new(self.stream(move |tx| {
            Box::pin(async move {
                loop {
                    match alerts.recv().await {
                        Ok(a) => {
                            if tx.send(Ok(alert_message(&a, false))).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            warn!("an alert watcher fell behind; {n} alerts skipped for it");
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            })
        })))
    }

    async fn get_baseline(&self, request: Request<pb::GetBaselineRequest>) -> Reply<pb::Baseline> {
        self.policy.check(&request, Access::Read)?;
        let mut profile = request.into_inner().profile;
        if profile.is_empty() {
            profile = self.snapshot().await?.status.profile;
        }
        let baseline = match self.storage.state().baseline(&profile).await {
            Ok(b) => b,
            Err(StorageError::NotImplemented(_)) => scribe_storage_api::Baseline {
                profile: profile.clone(),
                entries: Vec::new(),
            },
            Err(e) => return Err(storage_error("baseline", e)),
        };
        Ok(Response::new(pb::Baseline {
            profile,
            entries: baseline.entries.iter().map(entry_message).collect(),
        }))
    }

    type ExportStream = BoxStream<pb::ExportItem>;

    async fn export(&self, request: Request<pb::ExportRequest>) -> Reply<Self::ExportStream> {
        self.policy.check(&request, Access::Read)?;
        let profile = self.snapshot().await?.status.profile;
        let listed = self.listed(&profile).await?;
        let processes = self.processes().await;
        let api = self.clone();
        Ok(Response::new(self.stream(move |tx| {
            Box::pin(async move {
                use pb::export_item::Item;
                let mut offset = 0;
                loop {
                    let query = HostQuery {
                        name_contains: None,
                        offset,
                        limit: Some(EXPORT_PAGE),
                        ..Default::default()
                    };
                    let page = match api.storage.state().list_hosts(&query).await {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = tx.send(Err(storage_error("hosts", e))).await;
                            return;
                        }
                    };
                    let n = page.items.len();
                    for h in &page.items {
                        let item = host_message(
                            h,
                            &listed,
                            processes.get(&h.name).map_or(&[][..], Vec::as_slice),
                        );
                        let item = pb::ExportItem {
                            item: Some(Item::Host(item)),
                        };
                        if tx.send(Ok(item)).await.is_err() {
                            return;
                        }
                    }
                    if n < EXPORT_PAGE {
                        break;
                    }
                    offset += n;
                }
                match api.storage.state().baseline(&profile).await {
                    Ok(b) => {
                        for e in &b.entries {
                            let item = pb::ExportItem {
                                item: Some(Item::BaselineEntry(entry_message(e))),
                            };
                            if tx.send(Ok(item)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(StorageError::NotImplemented(_)) => {}
                    Err(e) => {
                        let _ = tx.send(Err(storage_error("baseline", e))).await;
                    }
                }
            })
        })))
    }

    async fn verify_audit(
        &self,
        request: Request<pb::VerifyAuditRequest>,
    ) -> Reply<pb::AuditReport> {
        self.policy.check(&request, Access::Read)?;
        // The last sealed number first, then the records still queued for the sinks: one sealed
        // in between would otherwise be reported as missing.
        let sealed_seq = self.snapshot().await?.sealed_seq;
        self.storage.flush().await;
        let mut events = Vec::new();
        let kinds = [EventKind::Audit, EventKind::Alert];
        let sink = self.storage.query_sink(&kinds).unwrap_or("").to_owned();
        let mut offset = 0;
        loop {
            let query = EventQuery {
                kinds: kinds.to_vec(),
                offset,
                limit: Some(VERIFY_PAGE),
                ..Default::default()
            };
            let page = self
                .storage
                .query(&query)
                .await
                .map_err(|e| storage_error("audit records", e))?;
            let n = page.items.len();
            events.extend(page.items);
            if n < VERIFY_PAGE {
                break;
            }
            offset += n;
        }
        Ok(Response::new(audit_report(
            &self.audit_key,
            &events,
            sealed_seq,
            |from, to| self.removed.explains(&sink, from, to),
        )))
    }

    async fn list_modules(
        &self,
        request: Request<pb::ListModulesRequest>,
    ) -> Reply<pb::ModuleList> {
        self.policy.check(&request, Access::Read)?;
        let snap = self.snapshot().await?;
        Ok(Response::new(pb::ModuleList {
            items: modules(&snap),
        }))
    }

    async fn get_module(&self, request: Request<pb::GetModuleRequest>) -> Reply<pb::Module> {
        self.policy.check(&request, Access::Read)?;
        let id = request.into_inner().id;
        let snap = self.snapshot().await?;
        modules(&snap)
            .into_iter()
            .find(|m| m.id == id)
            .map(Response::new)
            .ok_or_else(|| {
                RpcStatus::not_found(format!("module {id} is not built into this scribed"))
            })
    }

    async fn query_metrics(
        &self,
        request: Request<pb::QueryMetricsRequest>,
    ) -> Reply<pb::MetricPage> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        if r.name.trim().is_empty() {
            return Err(RpcStatus::invalid_argument("a metric name is needed"));
        }
        let limit = match r.limit {
            0 => MAX_METRIC_SAMPLES,
            n => usize::try_from(n)
                .unwrap_or(usize::MAX)
                .min(MAX_METRIC_SAMPLES),
        };
        let since = match r.since_ms {
            Some(ms) => from_ms(ms),
            None => SystemTime::now()
                .checked_sub(DEFAULT_METRIC_WINDOW)
                .unwrap_or(UNIX_EPOCH),
        };
        let query = scribe_storage_api::MetricQuery {
            name: r.name.trim().to_owned(),
            labels: r.labels.into_iter().collect(),
            since: Some(since),
            until: r.until_ms.map(from_ms),
            limit: Some(limit),
        };
        let page = self
            .storage
            .metrics(&query)
            .await
            .map_err(|e| storage_error("metric samples", e))?;
        Ok(Response::new(pb::MetricPage {
            total: page.total.unwrap_or(page.items.len() as u64),
            items: page
                .items
                .into_iter()
                .map(|m| pb::MetricPoint {
                    ts_ms: epoch_ms(m.ts),
                    labels: m.labels.into_iter().collect(),
                    value: m.value,
                })
                .collect(),
        }))
    }

    async fn list_metric_series(
        &self,
        request: Request<pb::ListMetricSeriesRequest>,
    ) -> Reply<pb::MetricSeriesList> {
        self.policy.check(&request, Access::Read)?;
        let r = request.into_inner();
        let since = match r.since_ms {
            Some(ms) => from_ms(ms),
            None => SystemTime::now()
                .checked_sub(DEFAULT_HOURS)
                .unwrap_or(UNIX_EPOCH),
        };
        // One more than the limit tells whether the list was cut.
        let mut series = self
            .storage
            .metric_series(r.prefix.trim(), Some(since), MAX_METRIC_SERIES + 1)
            .await
            .map_err(|e| storage_error("metric series", e))?;
        let truncated = series.len() > MAX_METRIC_SERIES;
        series.truncate(MAX_METRIC_SERIES);
        Ok(Response::new(pb::MetricSeriesList {
            items: series
                .into_iter()
                .map(|s| pb::MetricSeries {
                    name: s.name,
                    labels: s.labels.into_iter().collect(),
                    samples: s.samples,
                    first_ms: epoch_ms(s.first),
                    last_ms: epoch_ms(s.last),
                })
                .collect(),
            truncated,
        }))
    }

    async fn get_storage(&self, request: Request<pb::GetStorageRequest>) -> Reply<pb::StorageInfo> {
        self.policy.check(&request, Access::Read)?;
        let sinks = self.storage.retention().info().await;
        Ok(Response::new(pb::StorageInfo {
            sinks: sinks
                .into_iter()
                .map(|s| {
                    let usage = s.usage.unwrap_or_default();
                    pb::HistorySink {
                        name: s.name,
                        kind: s.kind,
                        deletes: s.deletes,
                        bytes: usage.bytes,
                        file_bytes: usage.file_bytes,
                        records: counts(&usage.records),
                        oldest_ms: usage.oldest.map(epoch_ms),
                        history_s: seconds(s.periods.history),
                        alerts_s: seconds(s.periods.alerts),
                        audit_s: seconds(s.periods.audit),
                        max_size: s.max_size.unwrap_or(0),
                    }
                })
                .collect(),
            keep: self.keep_rules().await?,
        }))
    }

    async fn prune_history(
        &self,
        request: Request<pb::PruneHistoryRequest>,
    ) -> Reply<pb::PruneHistoryReply> {
        let dry_run = request.get_ref().dry_run;
        let caller = if dry_run {
            self.policy.check(&request, Access::Read)?;
            String::new()
        } else {
            self.control(&request, "PruneHistory").await?
        };
        let r = request.into_inner();
        let only = r.filter.map(filter_from).transpose()?;
        if r.older_than_s.is_none() && r.max_size.is_none() && only.is_none() && !r.compact {
            return Err(RpcStatus::invalid_argument(
                "say what to delete: an age, a size, or which connections",
            ));
        }
        let mut what: Vec<String> = Vec::new();
        what.extend(only.as_ref().map(|f| f.describe()));
        what.extend(older_than(r.older_than_s));
        what.extend(
            r.max_size
                .map(|b| format!("down to {}", scribe_core::units::human_bytes(b))),
        );
        if r.include_kept {
            what.push("keep rules ignored".into());
        }
        let cleanup = scribe_storage_manager::Cleanup {
            alerts: false,
            older_than: r.older_than_s.map(Duration::from_secs),
            max_size: r.max_size,
            only,
            include_kept: r.include_kept,
            compact: r.compact,
            dry_run,
        };
        self.clean_up(cleanup, "history", &caller, &what).await
    }

    async fn prune_alerts(
        &self,
        request: Request<pb::PruneAlertsRequest>,
    ) -> Reply<pb::PruneHistoryReply> {
        let dry_run = request.get_ref().dry_run;
        let caller = if dry_run {
            self.policy.check(&request, Access::Read)?;
            String::new()
        } else {
            self.control(&request, "PruneAlerts").await?
        };
        let r = request.into_inner();
        let only = r.filter.map(filter_from).transpose()?;
        if r.older_than_s.is_none() && only.is_none() {
            return Err(RpcStatus::invalid_argument(
                "say which alerts to delete: an age, or which connections they are about",
            ));
        }
        let mut what: Vec<String> = Vec::new();
        what.extend(only.as_ref().map(|f| f.describe()));
        what.extend(older_than(r.older_than_s));
        if r.include_kept {
            what.push("keep rules ignored".into());
        }
        let cleanup = scribe_storage_manager::Cleanup {
            alerts: true,
            older_than: r.older_than_s.map(Duration::from_secs),
            only,
            include_kept: r.include_kept,
            dry_run,
            ..Default::default()
        };
        self.clean_up(cleanup, "alerts", &caller, &what).await
    }

    async fn edit_keep_rules(
        &self,
        request: Request<pb::EditKeepRulesRequest>,
    ) -> Reply<pb::KeepRules> {
        let caller = self.control(&request, "EditKeepRules").await?;
        let r = request.into_inner();
        let add = r
            .add
            .into_iter()
            .map(|rule| {
                Ok(scribe_storage_api::KeepRule {
                    id: 0,
                    filter: filter_from(rule.filter.unwrap_or_default())?,
                    keep: (rule.for_s > 0).then(|| Duration::from_secs(rule.for_s)),
                })
            })
            .collect::<Result<Vec<_>, RpcStatus>>()?;
        let retention = self.storage.retention();
        let before = retention
            .added_rules()
            .await
            .map_err(|e| storage_error("keep rules", e))?;
        if let Some(id) = r
            .remove
            .iter()
            .find(|id| !before.iter().any(|b| b.id == **id))
        {
            return Err(RpcStatus::not_found(format!("no added keep rule {id}")));
        }
        let mut changes: Vec<String> = before
            .iter()
            .filter(|b| r.remove.contains(&b.id))
            .map(|b| format!("no longer {}", b.filter.describe()))
            .collect();
        changes.extend(add.iter().map(|a| {
            let time = a.keep.map_or("forever".to_owned(), |d| {
                format!("for {}", scribe_core::HumanDuration::from_secs(d.as_secs()))
            });
            format!("{} {time}", a.filter.describe())
        }));
        retention
            .edit_rules(add, &r.remove)
            .await
            .map_err(|e| match e {
                StorageError::Config(m) => RpcStatus::invalid_argument(m),
                e => storage_error("keep rules", e),
            })?;
        if !changes.is_empty() {
            self.audit(format!(
                "keep rules changed by {caller}: {}",
                changes.join("; ")
            ))
            .await;
        }
        Ok(Response::new(pb::KeepRules {
            keep: self.keep_rules().await?,
        }))
    }

    async fn ack_alert(&self, request: Request<pb::AckAlertRequest>) -> Reply<pb::AckAlertReply> {
        let caller = self.control(&request, "AckAlert").await?;
        let (changed, _) = self
            .silence(request.into_inner().id, SilenceFor::Good, caller)
            .await?;
        Ok(Response::new(pb::AckAlertReply { changed }))
    }

    async fn mute_alert(
        &self,
        request: Request<pb::MuteAlertRequest>,
    ) -> Reply<pb::MuteAlertReply> {
        let caller = self.control(&request, "MuteAlert").await?;
        let r = request.into_inner();
        if !(MUTE_MIN_S..=MUTE_MAX_S).contains(&r.for_s) {
            return Err(RpcStatus::invalid_argument(
                "an alert is muted for one minute to one year",
            ));
        }
        let how = SilenceFor::Time(Duration::from_secs(r.for_s));
        let (_, until) = self.silence(r.id, how, caller).await?;
        Ok(Response::new(pb::MuteAlertReply {
            muted_until_ms: until.map_or(0, epoch_ms),
        }))
    }

    async fn unack_alert(
        &self,
        request: Request<pb::UnackAlertRequest>,
    ) -> Reply<pb::UnackAlertReply> {
        let caller = self.control(&request, "UnackAlert").await?;
        let (changed, _) = self
            .silence(request.into_inner().id, SilenceFor::Nothing, caller)
            .await?;
        Ok(Response::new(pb::UnackAlertReply { changed }))
    }

    async fn set_interfaces(
        &self,
        request: Request<pb::SetInterfacesRequest>,
    ) -> Reply<pb::InterfaceList> {
        let caller = self.control(&request, "SetInterfaces").await?;
        let mut names: Vec<String> = Vec::new();
        for n in &request.get_ref().names {
            let n = n.trim();
            if n.is_empty() || n.len() > 256 || n.chars().any(char::is_control) {
                return Err(RpcStatus::invalid_argument(format!(
                    "not an adapter name: {n:?}"
                )));
            }
            if !names.iter().any(|m| m == n) {
                names.push(n.to_owned());
            }
        }
        let result = self
            .ask(CONTROL_TIMEOUT, |reply| Command::SetInterfaces {
                names,
                caller,
                reply,
            })
            .await?;
        match result {
            Ok(state) => Ok(Response::new(interface_list(state))),
            Err(e @ crate::app::InterfaceError::NoAdapters) => {
                Err(RpcStatus::failed_precondition(e.to_string()))
            }
            Err(e @ crate::app::InterfaceError::Unknown(_)) => {
                Err(RpcStatus::invalid_argument(e.to_string()))
            }
            Err(e) => Err(RpcStatus::internal(e.to_string())),
        }
    }

    async fn set_mode(&self, request: Request<pb::SetModeRequest>) -> Reply<pb::SetModeReply> {
        let caller = self.control(&request, "SetMode").await?;
        let mode = scribe_api::mode_from_api(&request.get_ref().mode)
            .map_err(RpcStatus::invalid_argument)?;
        let previous = self
            .ask(CONTROL_TIMEOUT, |reply| Command::SetMode {
                mode,
                caller,
                reply,
            })
            .await?;
        Ok(Response::new(pb::SetModeReply {
            previous: scribe_api::mode_to_api(previous),
            mode: scribe_api::mode_to_api(mode),
        }))
    }

    async fn edit_baseline(
        &self,
        request: Request<pb::EditBaselineRequest>,
    ) -> Reply<pb::EditBaselineReply> {
        let caller = self.control(&request, "EditBaseline").await?;
        let r = request.into_inner();
        if r.add.len() + r.remove.len() > MAX_EDIT {
            return Err(RpcStatus::invalid_argument(format!(
                "at most {MAX_EDIT} hosts per call"
            )));
        }
        let add = r
            .add
            .iter()
            .map(|h| host_name(h))
            .collect::<Result<Vec<_>, _>>()?;
        let remove = r
            .remove
            .iter()
            .map(|h| host_name(h))
            .collect::<Result<Vec<_>, _>>()?;
        let edit = self
            .ask(CONTROL_TIMEOUT, |reply| Command::EditBaseline {
                add,
                remove,
                caller,
                reply,
            })
            .await?;
        Ok(Response::new(pb::EditBaselineReply {
            added: edit.added,
            removed: edit.removed,
            unchanged: edit.unchanged,
        }))
    }

    /// `config` goes first: when the file is rejected nothing else is reset.
    async fn reset(&self, request: Request<pb::ResetRequest>) -> Reply<pb::ResetReply> {
        let caller = self.control(&request, "Reset").await?;
        let r = request.into_inner();
        let all = !(r.counters || r.caches || r.config);
        let (counters, caches, config) = (all || r.counters, all || r.caches, all || r.config);
        let mut reply = pb::ResetReply::default();
        if config {
            let who = caller.clone();
            let report = self
                .ask(CONTROL_TIMEOUT, |reply| Command::Reload {
                    caller: who,
                    reply,
                })
                .await?
                .map_err(|e| {
                    RpcStatus::invalid_argument(format!(
                        "config not reloaded; the running config stays: {e}"
                    ))
                })?;
            reply.done.push("config".into());
            reply.applied = report.applied;
            reply.needs_restart = report.needs_restart;
        }
        if counters || caches {
            self.ask(CONTROL_TIMEOUT, |reply| Command::Reset {
                counters,
                caches,
                caller,
                reply,
            })
            .await?;
            if counters {
                reply.done.push("counters".into());
            }
            if caches {
                reply.done.push("caches".into());
            }
        }
        reply.status = Some(self.status_now().await?);
        Ok(Response::new(reply))
    }

    async fn hibernate(&self, request: Request<pb::HibernateRequest>) -> Reply<pb::Status> {
        let caller = self.control(&request, "Hibernate").await?;
        let for_ = request.into_inner().for_s.map(Duration::from_secs);
        if for_ == Some(Duration::ZERO) {
            return Err(RpcStatus::invalid_argument(
                "hibernate for zero seconds: leave out the duration for the maximum",
            ));
        }
        self.ask(CONTROL_TIMEOUT, |reply| Command::Hibernate {
            for_,
            caller,
            reply,
        })
        .await?;
        Ok(Response::new(self.status_now().await?))
    }

    async fn wakeup(&self, request: Request<pb::WakeupRequest>) -> Reply<pb::Status> {
        let caller = self.control(&request, "Wakeup").await?;
        self.ask(CONTROL_TIMEOUT, |reply| Command::Wakeup { caller, reply })
            .await?;
        Ok(Response::new(self.status_now().await?))
    }
}

/// Every kind of history, for `scribe storage` and the desktop app.
impl Api {
    /// Deletes (or counts) and writes what went to the audit log; `subject` is `history` or
    /// `alerts`.
    async fn clean_up(
        &self,
        cleanup: scribe_storage_manager::Cleanup,
        subject: &str,
        caller: &str,
        what: &[String],
    ) -> Reply<pb::PruneHistoryReply> {
        // Records still queued count too.
        self.storage.flush().await;
        let storage = self.storage.clone();
        let dry_run = cleanup.dry_run;
        // A task of its own: a client that goes away doesn't stop it halfway.
        let done = tokio::spawn(async move { storage.retention().clean_up(&cleanup).await })
            .await
            .map_err(|e| RpcStatus::internal(format!("cleaning up: {e}")))?
            .map_err(|e| storage_error("cleaning up", e))?;
        if !dry_run {
            let n: u64 = done.iter().map(|s| s.pruned.total()).sum();
            let what = if what.is_empty() {
                "space given back".to_owned()
            } else {
                what.join(", ")
            };
            self.audit(format!(
                "{subject} cleaned up by {caller}: {n} records deleted ({what})"
            ))
            .await;
        }
        Ok(Response::new(pb::PruneHistoryReply {
            sinks: done
                .into_iter()
                .map(|s| pb::PrunedSink {
                    name: s.name,
                    records: counts(&s.pruned.removed),
                    kept: s.pruned.kept,
                    bytes_before: s.bytes_before,
                    bytes_after: s.bytes_after,
                    note: s.note.unwrap_or_default(),
                })
                .collect(),
        }))
    }

    async fn keep_rules(&self) -> Result<Vec<pb::KeepRule>, RpcStatus> {
        let retention = self.storage.retention();
        let added = retention
            .added_rules()
            .await
            .map_err(|e| storage_error("keep rules", e))?;
        let config = retention.policy().keep;
        Ok(config
            .iter()
            .map(|r| rule_message(r, "config"))
            .chain(added.iter().map(|r| rule_message(r, "added")))
            .collect())
    }

    async fn audit(&self, message: String) {
        info!("{message}");
        let _ = tokio::time::timeout(LOOP_TIMEOUT, self.commands.send(Command::Audit { message }))
            .await;
    }
}

/// A cleanup's age in the audit log; none for "whatever its age".
fn older_than(s: Option<u64>) -> Option<String> {
    s.filter(|s| *s > 0)
        .map(|s| format!("older than {}", scribe_core::HumanDuration::from_secs(s)))
}

fn filter_from(f: pb::RecordFilter) -> Result<scribe_storage_api::RecordFilter, RpcStatus> {
    let text = |s: String| Some(s).filter(|s| !s.is_empty());
    let read = || {
        scribe_storage_api::RecordFilter {
            port: match f.port {
                0 => None,
                p => Some(u16::try_from(p).map_err(|_| "port must be between 1 and 65535")?),
            },
            address: text(f.address.trim().to_owned())
                .map(|a| a.parse())
                .transpose()?,
            conn_type: scribe_api::conn_type(&f.conn_type)?,
            program: text(f.program.clone()),
            host: text(f.host.clone()),
            alerted: f.alerted,
            new_host: f.new_host,
        }
        .checked()
    };
    read().map_err(RpcStatus::invalid_argument)
}

/// A number of seconds; 0 = forever.
fn seconds(d: Option<Duration>) -> u64 {
    d.map_or(0, |d| d.as_secs())
}

fn rule_message(r: &scribe_storage_api::KeepRule, source: &str) -> pb::KeepRule {
    let f = &r.filter;
    pb::KeepRule {
        id: r.id,
        filter: Some(pb::RecordFilter {
            program: f.program.clone().unwrap_or_default(),
            host: f.host.clone().unwrap_or_default(),
            port: f.port.unwrap_or(0).into(),
            address: f.address.map(|a| a.to_string()).unwrap_or_default(),
            conn_type: f.conn_type.map(|t| t.id().to_owned()).unwrap_or_default(),
            alerted: f.alerted,
            new_host: f.new_host,
        }),
        for_s: seconds(r.keep),
        source: source.into(),
        text: f.describe(),
    }
}

fn counts(records: &std::collections::BTreeMap<String, u64>) -> Vec<pb::KindCount> {
    records
        .iter()
        .map(|(kind, count)| pb::KindCount {
            kind: kind.clone(),
            count: *count,
        })
        .collect()
}

/// Module records read back from the event sinks, for module services ([`RecordReader`]).
pub struct StoredRecords(pub Arc<Storage>);

impl scribe_module_api::RecordReader for StoredRecords {
    fn records<'a>(
        &'a self,
        kind: &'a str,
        host: Option<&'a str>,
        since: Option<SystemTime>,
        limit: usize,
    ) -> scribe_module_api::BoxFuture<'a, Result<Vec<scribe_core::ModuleRecord>, String>> {
        Box::pin(async move {
            let mut kept = std::collections::VecDeque::with_capacity(limit.min(1024));
            let mut offset = 0;
            loop {
                let query = EventQuery {
                    since,
                    kinds: vec![EventKind::Module(kind.to_owned().into())],
                    offset,
                    limit: Some(FIND_PAGE),
                    ..Default::default()
                };
                let page = self.0.query(&query).await.map_err(|e| e.to_string())?;
                let n = page.items.len();
                for event in page.items {
                    if let StoredEvent::Module(r) = event {
                        if host.is_none_or(|h| r.host.as_deref() == Some(h)) {
                            if kept.len() == limit {
                                kept.pop_front();
                            }
                            if limit > 0 {
                                kept.push_back(r);
                            }
                        }
                    }
                }
                if n < FIND_PAGE {
                    return Ok(kept.into());
                }
                offset += n;
            }
        })
    }
}

/// The running API server.
pub struct ApiServer {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// How long shutdown waits for open calls before closing them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

impl ApiServer {
    /// Serves `api` and `grpc.health.v1` on `listener`.
    /// `modules` holds the services of the enabled modules.
    pub fn spawn(
        listener: scribe_api::transport::Listener,
        api: Api,
        stop: watch::Sender<bool>,
        modules: tonic::service::Routes,
    ) -> Self {
        let (reporter, health_service) = tonic_health::server::health_reporter();
        let routes = modules
            .add_service(scribe_api::service(api.clone()))
            .add_service(health_service);
        let mut stopping = api.stopping.clone();
        let mut watcher = api.stopping.clone();
        let task = tokio::spawn(async move {
            let checker = tokio::spawn(async move {
                type Served = pb::scribe_server::ScribeServer<Api>;
                let mut every = tokio::time::interval(HEALTH_EVERY);
                loop {
                    tokio::select! {
                        _ = every.tick() => {}
                        _ = watcher.changed() => break,
                    }
                    let reply = api.health_now().await;
                    if reply.level == pb::health_reply::Level::Unhealthy as i32 {
                        reporter.set_not_serving::<Served>().await;
                        reporter
                            .set_service_status("", tonic_health::ServingStatus::NotServing)
                            .await;
                    } else {
                        reporter.set_serving::<Served>().await;
                        reporter
                            .set_service_status("", tonic_health::ServingStatus::Serving)
                            .await;
                    }
                }
            });
            let result = scribe_api::transport::serve(listener, routes, async move {
                let _ = stopping.wait_for(|s| *s).await;
            })
            .await;
            checker.abort();
            match result {
                Ok(()) => info!("local API stopped"),
                Err(e) => warn!("local API stopped with an error: {e}"),
            }
        });
        Self { stop, task }
    }

    /// Ends streams, then stops serving; calls still open after a grace period are cut.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let mut task = self.task;
        if tokio::time::timeout(SHUTDOWN_GRACE, &mut task)
            .await
            .is_err()
        {
            warn!("local API calls still open after {SHUTDOWN_GRACE:?}; closing them");
            task.abort();
            let _ = task.await;
        }
    }
}

/// Live viewer ids, unique for the daemon's lifetime.
static NEXT_VIEWER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Tells the module a live viewer left when the stream's task ends (client gone, daemon stopping,
/// or an error).
struct LiveLeave {
    commands: mpsc::Sender<Command>,
    module: String,
    viewer: u64,
}

impl Drop for LiveLeave {
    fn drop(&mut self) {
        let _ = self.commands.try_send(Command::LiveLeave {
            module: std::mem::take(&mut self.module),
            viewer: self.viewer,
        });
    }
}

fn live_frame_message(ts: SystemTime, frame: scribe_module_api::LiveFrame) -> pb::LiveFrame {
    pb::LiveFrame {
        ts_ms: epoch_ms(ts),
        samples: frame
            .samples
            .into_iter()
            .map(|s| pb::LiveSample {
                name: s.name.into_owned(),
                labels: s.labels.into_iter().collect(),
                value: s.value,
            })
            .collect(),
        notes: frame.notes,
    }
}

/// `ListCaptures` without `since_ms`: the last 30 days.
const DEFAULT_CAPTURE_WINDOW: Duration = Duration::from_secs(30 * 86_400);
/// Most captures one `ListCaptures` returns.
const MAX_CAPTURES: usize = 1_000;

/// A live view's refusal as the API's status.
fn live_status(module: &str, e: LiveError) -> RpcStatus {
    match e {
        LiveError::NoModule => {
            RpcStatus::not_found(format!("no module {module} is built and enabled"))
        }
        LiveError::NoLiveView => {
            RpcStatus::unimplemented(format!("module {module} has no live view"))
        }
        LiveError::Refused(why) => RpcStatus::invalid_argument(why),
        LiveError::NotRunning(why) => RpcStatus::failed_precondition(why),
    }
}

fn capture_message(c: &CaptureInfo) -> pb::Capture {
    pb::Capture {
        id: c.id.clone(),
        module: c.module.clone(),
        views: c.views.clone(),
        every_ms: u32::try_from(c.every.as_millis()).unwrap_or(u32::MAX),
        for_ms: u64::try_from(c.window.as_millis()).unwrap_or(u64::MAX),
        started_ms: epoch_ms(c.started),
        ended_ms: c.ended.map_or(0, epoch_ms),
        rows: c.rows,
        state: c.state.word().into(),
        detail: c.state.detail(),
        series: c.series,
        expected_rows: c.expected_rows,
        notes: c.notes.clone(),
    }
}

/// `ListInterfaces` / `SetInterfaces` answer.
fn interface_list(state: crate::app::InterfaceState) -> pb::InterfaceList {
    pb::InterfaceList {
        interfaces: state
            .interfaces
            .into_iter()
            .map(|i| pb::Interface {
                name: i.name,
                description: i.description,
                addresses: i.addresses.iter().map(ToString::to_string).collect(),
                connected: i.connected,
                captured: i.captured,
            })
            .collect(),
        chosen: state.chosen,
        source: state.source.to_owned(),
    }
}
