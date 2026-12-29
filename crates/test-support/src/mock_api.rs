//! `MockApiServer`: the local API answered from a UI mock scenario (`ui/tests/mocks/api-scenarios/`)
//! over the real transport, so the CLI and the UI can be tested without a daemon, capture rights
//! or real traffic. Feature `mock-api`.
//!
//! A scenario holds the messages the read calls return (`status`, `hosts`, `alerts`,
//! `baseline`, `processes`, `config`, `config_file`, `metrics`, `captures`), may `extends` another file and
//! `generate` many hosts. `live` holds the frames `WatchModule` streams, by `<module>` or
//! `<module>/<view>` (one view asked: its frames, else the module's), all sent at once before
//! the stream ends (a UI follows the view again at its next refresh); `step` moves their values.
//! Without `processes`, `ListProcesses` adds up the hosts each program reached. Control calls change the
//! mock's state the way scribed would (mode, acknowledgements, baseline, hibernation), without
//! access checks. `connect` (refused connections) and the `stream` / `timeline` sections are for the
//! UI's own harness and aren't played here.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use scribe_api::pb::scribe_server::Scribe;
use scribe_api::pb::{self, health_reply::Level};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio_stream::Stream;
use tonic::{Request, Response, Status as RpcStatus};

type Reply<T> = Result<Response<T>, RpcStatus>;
type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, RpcStatus>> + Send>>;

/// What a scenario holds, as API messages.
#[derive(Debug, Clone, Default)]
pub struct Scenario {
    pub name: String,
    pub status: pb::Status,
    pub hosts: Vec<pb::Host>,
    pub alerts: Vec<pb::Alert>,
    pub baseline: pb::Baseline,
    /// `ListProcesses`' programs; `None` adds them up from the hosts.
    pub processes: Option<Vec<pb::Process>>,
    /// `GetConfig`'s reply.
    pub config: pb::ConfigReply,
    /// `GetConfigFile`'s reply (`config_file` in the file). `CheckConfig` checks an edit against
    /// it: TOML syntax, locked settings, the fingerprint; changed sections apply, a changed
    /// module list needs a restart.
    pub config_file: pb::ConfigFile,
    /// `ListHostHours`' buckets per host (`host_hours` in the file: a list of `HostHours`).
    pub host_hours: Vec<pb::HostHours>,
    /// `ListRowHours`' buckets per program (`process_hours` in the file, as `host_hours`).
    pub process_hours: Vec<pb::HostHours>,
    /// The scenario expects connections to be refused (`daemon-down`).
    pub refuses_connections: bool,
    /// Stored metric samples as (name, point), oldest first; `metrics` in the file (an object of
    /// metric names and `MetricPoint` lists) or set by tests.
    pub metrics: Vec<(String, pb::MetricPoint)>,
    /// Live frames by module id, or `<module>/<view>` for one view (a kperf section, `summary`),
    /// sent in order by `WatchModule` (then the stream ends); `live` in the file (an object of
    /// such keys and frame lists) or set by tests. A module in the status without frames has no
    /// live view.
    pub live: Vec<(String, pb::LiveFrame)>,
    /// Captures, the running one first; `StartCapture` adds one (id `20270115-080000`, started
    /// at 1,800,000,000 s) estimating `capture_series` samples a step. `captures` (a
    /// `CaptureList`) and `capture_series` in the file.
    pub captures: Vec<pb::Capture>,
    pub capture_series: u64,
    /// `ListInterfaces`' reply; `SetInterfaces` changes `chosen`, `source` and the `captured`
    /// marks. `interfaces` (an `InterfaceList`) in the file.
    pub interfaces: pb::InterfaceList,
    /// `GetStorage`'s answer; keep rules can be edited, a cleanup deletes the first sink's
    /// `flow` records whatever it asks for. `storage` in the file.
    pub storage: pb::StorageInfo,
    /// Steps of made-up traffic taken ([`MockApiServer::step`]).
    pub steps: u64,
}

fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(existing) if existing.is_object() && v.is_object() => merge(existing, v),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

/// The file with `extends` applied (the extending file wins key by key).
fn load_merged(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut doc: Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(parent) = doc.get("extends").and_then(Value::as_str) {
        let mut base = load_merged(&path.with_file_name(parent))?;
        let own = std::mem::take(&mut doc);
        merge(&mut base, own);
        doc = base;
    }
    Ok(doc)
}

fn section<T: serde::de::DeserializeOwned + Default>(doc: &Value, key: &str) -> Result<T, String> {
    match doc.get(key) {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("{key}: {e}")),
        None => Ok(T::default()),
    }
}

/// An object of lists (`live`, `metrics`) as (key, item) pairs, in key order.
fn keyed<T: serde::de::DeserializeOwned>(
    doc: &Value,
    key: &str,
) -> Result<Vec<(String, T)>, String> {
    let Some(map) = doc.get(key).and_then(Value::as_object) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, list) in map {
        let items: Vec<T> =
            serde_json::from_value(list.clone()).map_err(|e| format!("{key}.{name}: {e}"))?;
        out.extend(items.into_iter().map(|item| (name.clone(), item)));
    }
    Ok(out)
}

/// `generate.hosts`: `count` hosts named by `name_pattern` (`{n}` = 1, 2, …), deterministic.
fn generated_hosts(spec: &Value) -> Vec<pb::Host> {
    let count = spec["count"].as_u64().unwrap_or(0);
    let pattern = spec["name_pattern"]
        .as_str()
        .unwrap_or("host-{n}.example.com");
    let ratio = spec["on_list_ratio"].as_f64().unwrap_or(0.0);
    let (min, max) = (
        spec.pointer("/conn_count/min")
            .and_then(Value::as_u64)
            .unwrap_or(1),
        spec.pointer("/conn_count/max")
            .and_then(Value::as_u64)
            .unwrap_or(1),
    );
    let mut state = spec["seed"].as_u64().unwrap_or(1).max(1);
    let mut next = move || {
        // xorshift64: the same hosts every run.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (1..=count)
        .map(|n| {
            let r = next();
            pb::Host {
                name: pattern.replace("{n}", &n.to_string()),
                on_list: (r % 1000) as f64 / 1000.0 < ratio,
                conn_count: min + r % (max - min + 1).max(1),
                tls_seen: true,
                first_seen_ms: 1_700_000_000_000,
                last_seen_ms: 1_700_000_000_000,
                types: vec![pb::HostType {
                    conn_type: "https".into(),
                    conn_count: min + r % (max - min + 1).max(1),
                    sure_count: 1,
                }],
                ..Default::default()
            }
        })
        .collect()
}

impl Scenario {
    /// Moves the scenario on by step `step` of made-up traffic, seen at `now_ms`, for the live
    /// view (ui-spec 2.6; `scribe-mock-api --live`, tests of rates and trends): every third host
    /// (by its place, turning with the step) gets one to four connections and some bytes, and so
    /// do its programs; the status counters add them up, QUIC flows held rise every fifth step
    /// and a spooling sink holds more. Nothing moves while hibernating.
    pub fn step(&mut self, step: u64, now_ms: i64) {
        if self.status.run_state == "hibernating" {
            return;
        }
        let mut flows = 0;
        for (i, h) in self.hosts.iter_mut().enumerate() {
            let i = i as u64;
            if !(step + i).is_multiple_of(3) {
                continue;
            }
            let conns = 1 + (step + i) % 4;
            let bytes = conns * 517 * (1 + i % 3);
            h.conn_count += conns;
            if let Some(t) = h.types.first_mut() {
                t.conn_count += conns;
            }
            h.bytes_out += bytes;
            h.last_seen_ms = now_ms;
            flows += conns;
            for p in self.processes.iter_mut().flatten() {
                if h.processes.contains(&p.path) {
                    p.conns += conns;
                    p.bytes_out += bytes;
                    p.last_seen_ms = now_ms;
                }
            }
        }
        if let Some(c) = self.status.counters.as_mut() {
            c.flows += flows;
            c.observations += flows * 3;
            c.payloads += flows * 2;
            c.dns_responses += flows;
            c.flows_per_s = flows as f64;
        }
        if step.is_multiple_of(5) {
            self.status.held_quic += 1;
        }
        if let Some(storage) = self.status.storage.as_mut() {
            for t in storage.state.iter_mut().chain(storage.sinks.iter_mut()) {
                t.detail = grow_spool(&t.detail, flows);
            }
        }
        // Live frames move up and down a little (bounded: two steps up, two down).
        for (i, (_, frame)) in self.live.iter_mut().enumerate() {
            for (j, sample) in frame.samples.iter_mut().enumerate() {
                let up = (step / 2 + (i + j) as u64).is_multiple_of(2);
                sample.value *= if up { 1.05 } else { 1.0 / 1.05 };
            }
            frame.ts_ms = now_ms;
        }
        self.status.uptime_s += 1;
    }

    /// Reads `path` (with `extends`) into API messages.
    pub fn load(path: &Path) -> Result<Self, String> {
        let doc = load_merged(path)?;
        let page: pb::HostPage = section(&doc, "hosts")?;
        let mut hosts = page.items;
        if let Some(spec) = doc.pointer("/generate/hosts") {
            hosts = generated_hosts(spec);
        }
        let alerts: pb::AlertPage = section(&doc, "alerts")?;
        let processes = match doc.get("processes") {
            Some(_) => Some(section::<pb::ProcessPage>(&doc, "processes")?.items),
            None => None,
        };
        Ok(Self {
            name: doc["scenario"].as_str().unwrap_or_default().to_owned(),
            status: section(&doc, "status")?,
            hosts,
            alerts: alerts.items,
            baseline: section(&doc, "baseline")?,
            processes,
            config: section(&doc, "config")?,
            config_file: section(&doc, "config_file")?,
            host_hours: section(&doc, "host_hours")?,
            process_hours: section(&doc, "process_hours")?,
            refuses_connections: doc.get("connect").is_some(),
            metrics: keyed::<pb::MetricPoint>(&doc, "metrics")?,
            live: keyed::<pb::LiveFrame>(&doc, "live")?,
            captures: section::<pb::CaptureList>(&doc, "captures")?.items,
            capture_series: doc["capture_series"].as_u64().unwrap_or(0),
            interfaces: section(&doc, "interfaces")?,
            storage: section(&doc, "storage")?,
            steps: 0,
        })
    }

    /// `ui/tests/mocks/api-scenarios/<name>.json` under `repo`.
    pub fn named(repo: &Path, name: &str) -> Result<Self, String> {
        Self::load(&repo.join(format!("ui/tests/mocks/api-scenarios/{name}.json")))
    }
}

/// The answer to `r` from `of`, as scribed gives it: names with buckets from the hour holding
/// `since_ms` on, ordered by name.
pub fn row_hours(of: &[pb::HostHours], r: &pb::ListRowHoursRequest) -> pb::RowHours {
    let from = r
        .since_ms
        .map_or(i64::MIN, |ms| ms - ms.rem_euclid(3_600_000));
    let mut items: Vec<pb::HostHours> = of
        .iter()
        .filter(|h| r.names.contains(&h.host))
        .map(|h| pb::HostHours {
            host: h.host.clone(),
            items: h
                .items
                .iter()
                .filter(|b| b.hour_ms >= from)
                .copied()
                .collect(),
        })
        .filter(|h| !h.items.is_empty())
        .collect();
    items.sort_by(|a, b| a.host.cmp(&b.host));
    pb::RowHours { items }
}

/// The scenario's state behind the service; control calls change it.
struct MockApi {
    state: Arc<Mutex<Scenario>>,
    raised: tokio::sync::broadcast::Sender<pb::Alert>,
    /// Set when the server stops, so open alert streams end as scribed's do.
    closing: tokio::sync::watch::Receiver<bool>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl MockApi {
    fn with<T>(&self, f: impl FnOnce(&mut Scenario) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

fn page<T: Clone>(items: &[T], offset: u64, limit: u64) -> Vec<T> {
    let start = (offset as usize).min(items.len());
    let end = if limit == 0 {
        items.len()
    } else {
        (start + limit as usize).min(items.len())
    };
    items[start..end].to_vec()
}

/// Sorts as scribed does (`ListHostsRequest.sort`), ties by name.
fn sort_hosts(hosts: &mut [pb::Host], sort: &str) {
    hosts.sort_by(|a, b| {
        let by = match sort {
            "last_seen" => b.last_seen_ms.cmp(&a.last_seen_ms),
            "connections" => b.conn_count.cmp(&a.conn_count),
            "sent" => b.bytes_out.cmp(&a.bytes_out),
            _ => std::cmp::Ordering::Equal,
        };
        by.then_with(|| a.name.cmp(&b.name))
    });
}

/// Programs added up from the hosts each reached (a host's counters count for each of its
/// programs: the mock has no per-process counters).
fn processes_of(hosts: &[pb::Host]) -> Vec<pb::Process> {
    let mut by_path: std::collections::BTreeMap<&str, pb::Process> = Default::default();
    for h in hosts {
        for path in &h.processes {
            let p = by_path.entry(path).or_insert_with(|| pb::Process {
                path: path.clone(),
                first_seen_ms: i64::MAX,
                ..Default::default()
            });
            p.hosts += 1;
            p.conns += h.conn_count;
            p.bytes_out += h.bytes_out;
            p.new_hosts += u64::from(!h.on_list);
            p.first_seen_ms = p.first_seen_ms.min(h.first_seen_ms);
            p.last_seen_ms = p.last_seen_ms.max(h.last_seen_ms);
        }
    }
    by_path.into_values().collect()
}

#[tonic::async_trait]
impl Scribe for MockApi {
    async fn get_status(&self, _: Request<pb::StatusRequest>) -> Reply<pb::Status> {
        Ok(Response::new(self.with(|s| s.status.clone())))
    }

    async fn health(&self, _: Request<pb::HealthRequest>) -> Reply<pb::HealthReply> {
        Ok(Response::new(self.with(|s| {
            let reasons: Vec<String> = s.status.critical.iter().map(|c| c.detail.clone()).collect();
            let level = if s
                .status
                .critical
                .iter()
                .any(|c| c.kind == "sensor_detached")
            {
                Level::Unhealthy
            } else if reasons.is_empty() {
                Level::Healthy
            } else {
                Level::Degraded
            };
            pb::HealthReply {
                level: level as i32,
                reasons,
            }
        })))
    }

    async fn list_hosts(&self, r: Request<pb::ListHostsRequest>) -> Reply<pb::HostPage> {
        let r = r.into_inner();
        let sort = scribe_api::choice("sort", &r.sort, &scribe_api::HOST_SORTS)
            .map_err(RpcStatus::invalid_argument)?;
        let filter = scribe_api::choice("filter", &r.filter, &scribe_api::HOST_FILTERS)
            .map_err(RpcStatus::invalid_argument)?;
        scribe_api::conn_type(&r.conn_type).map_err(RpcStatus::invalid_argument)?;
        Ok(Response::new(self.with(|s| {
            let alerted = |h: &pb::Host| {
                s.alerts.iter().any(|a| {
                    a.host.as_deref() == Some(h.name.as_str())
                        || (a.host.is_none()
                            && a.dst.rsplit_once(':').map(|(ip, _)| ip) == Some(h.name.as_str()))
                })
            };
            let mut matching: Vec<pb::Host> = s
                .hosts
                .iter()
                .filter(|h| {
                    h.name.contains(&r.name_contains)
                        && (r.process.is_empty() || h.processes.contains(&r.process))
                        && (r.conn_type.is_empty()
                            || h.types.iter().any(|t| t.conn_type == r.conn_type))
                        && match filter {
                            "new" => !h.on_list,
                            "plaintext" => h.plaintext_seen,
                            "unresolved" => h.unresolved,
                            "alerted" => alerted(h),
                            _ => true,
                        }
                })
                .cloned()
                .collect();
            sort_hosts(&mut matching, sort);
            pb::HostPage {
                total: Some(matching.len() as u64),
                items: page(&matching, r.offset, r.limit),
            }
        })))
    }

    async fn list_processes(&self, r: Request<pb::ListProcessesRequest>) -> Reply<pb::ProcessPage> {
        let r = r.into_inner();
        let items = self.with(|s| {
            s.processes
                .clone()
                .unwrap_or_else(|| processes_of(&s.hosts))
        });
        scribe_api::process_page(items, &r.sort, r.offset, r.limit)
            .map(Response::new)
            .map_err(RpcStatus::invalid_argument)
    }

    async fn get_config(&self, _: Request<pb::GetConfigRequest>) -> Reply<pb::ConfigReply> {
        Ok(Response::new(self.with(|s| s.config.clone())))
    }

    async fn get_config_file(&self, _: Request<pb::GetConfigFileRequest>) -> Reply<pb::ConfigFile> {
        Ok(Response::new(self.with(|s| s.config_file.clone())))
    }

    async fn check_config(&self, r: Request<pb::CheckConfigRequest>) -> Reply<pb::ConfigCheck> {
        let r = r.into_inner();
        let file = self.with(|s| s.config_file.clone());
        let check = scribe_api::config_file::offline_check(&file, &r.toml, &r.fingerprint);
        Ok(Response::new(check))
    }

    async fn list_host_hours(&self, r: Request<pb::ListHostHoursRequest>) -> Reply<pb::HostHours> {
        let r = r.into_inner();
        // As scribed: from the hour holding `since_ms` on; an empty host adds every host up.
        let from = r
            .since_ms
            .map_or(i64::MIN, |ms| ms - ms.rem_euclid(3_600_000));
        let items = self.with(|s| {
            let mut sum: Vec<pb::HostHour> = Vec::new();
            for hours in s
                .host_hours
                .iter()
                .filter(|h| r.host.is_empty() || h.host == r.host)
            {
                for b in hours.items.iter().filter(|b| b.hour_ms >= from) {
                    match sum.iter_mut().find(|x| x.hour_ms == b.hour_ms) {
                        Some(x) => {
                            x.conn_count += b.conn_count;
                            x.req_count += b.req_count;
                            x.bytes_out += b.bytes_out;
                        }
                        None => sum.push(*b),
                    }
                }
            }
            sum.sort_by_key(|b| b.hour_ms);
            sum
        });
        Ok(Response::new(pb::HostHours {
            host: r.host,
            items,
        }))
    }

    async fn list_row_hours(&self, r: Request<pb::ListRowHoursRequest>) -> Reply<pb::RowHours> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let of = if r.kind == "programs" {
                &s.process_hours
            } else {
                &s.host_hours
            };
            row_hours(of, &r)
        })))
    }

    async fn list_alerts(&self, r: Request<pb::ListAlertsRequest>) -> Reply<pb::AlertPage> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let mut alerts = s.alerts.clone();
            alerts.sort_by_key(|a| a.id);
            alerts.retain(|a| r.since_ms.is_none_or(|since| a.ts_ms >= since));
            pb::AlertPage {
                total: Some(alerts.len() as u64),
                items: page(&alerts, r.offset, r.limit),
            }
        })))
    }

    type WatchAlertsStream = BoxStream<pb::Alert>;

    async fn watch_alerts(
        &self,
        _: Request<pb::WatchAlertsRequest>,
    ) -> Reply<Self::WatchAlertsStream> {
        let mut raised = self.raised.subscribe();
        let mut closing = self.closing.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    // The only change is to `true` (stopping); a dropped sender also ends it.
                    _ = closing.changed() => break,
                    item = raised.recv() => match item {
                        Ok(alert) => {
                            if tx.send(Ok(alert)).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn get_baseline(&self, _: Request<pb::GetBaselineRequest>) -> Reply<pb::Baseline> {
        Ok(Response::new(self.with(|s| s.baseline.clone())))
    }

    type ExportStream = BoxStream<pb::ExportItem>;

    async fn export(&self, _: Request<pb::ExportRequest>) -> Reply<Self::ExportStream> {
        let items: Vec<Result<pb::ExportItem, RpcStatus>> = self.with(|s| {
            use pb::export_item::Item;
            s.hosts
                .iter()
                .map(|h| Item::Host(h.clone()))
                .chain(
                    s.baseline
                        .entries
                        .iter()
                        .map(|e| Item::BaselineEntry(e.clone())),
                )
                .map(|item| Ok(pb::ExportItem { item: Some(item) }))
                .collect()
        });
        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }

    async fn verify_audit(&self, _: Request<pb::VerifyAuditRequest>) -> Reply<pb::AuditReport> {
        Ok(Response::new(pb::AuditReport::default()))
    }

    async fn list_modules(&self, _: Request<pb::ListModulesRequest>) -> Reply<pb::ModuleList> {
        Ok(Response::new(pb::ModuleList {
            items: self.with(|s| s.status.modules.clone()),
        }))
    }

    async fn get_module(&self, r: Request<pb::GetModuleRequest>) -> Reply<pb::Module> {
        let id = r.into_inner().id;
        self.with(|s| s.status.modules.iter().find(|m| m.id == id).cloned())
            .map(Response::new)
            .ok_or_else(|| {
                RpcStatus::not_found(format!("module {id} is not built into this scribed"))
            })
    }

    async fn start_capture(&self, r: Request<pb::StartCaptureRequest>) -> Reply<pb::Capture> {
        let r = r.into_inner();
        self.with(|s| {
            if let Some(running) = s.captures.iter().find(|c| c.state == "running") {
                return Err(RpcStatus::already_exists(format!(
                    "capture {} of module {} is running",
                    running.id, running.module
                )));
            }
            let every_ms = if r.every_ms == 0 { 1_000 } else { r.every_ms };
            let mut c = pb::Capture {
                module: r.module,
                views: r.views,
                every_ms,
                for_ms: r.for_ms,
                state: "running".into(),
                series: s.capture_series,
                expected_rows: s.capture_series * (r.for_ms / u64::from(every_ms)),
                ..Default::default()
            };
            if !r.dry_run {
                c.id = "20270115-080000".into();
                c.started_ms = 1_800_000_000_000;
                s.captures.insert(0, c.clone());
            }
            Ok(Response::new(c))
        })
    }

    async fn stop_capture(&self, _: Request<pb::StopCaptureRequest>) -> Reply<pb::Capture> {
        self.with(|s| {
            let c = s
                .captures
                .iter_mut()
                .find(|c| c.state == "running")
                .ok_or_else(|| RpcStatus::not_found("no capture is running"))?;
            c.state = "stopped".into();
            c.detail = "stopped by a test".into();
            c.ended_ms = c.started_ms + 5_000;
            c.rows = 5 * c.series;
            Ok(Response::new(c.clone()))
        })
    }

    async fn list_captures(&self, _: Request<pb::ListCapturesRequest>) -> Reply<pb::CaptureList> {
        Ok(Response::new(pb::CaptureList {
            items: self.with(|s| s.captures.clone()),
        }))
    }

    type WatchModuleStream = BoxStream<pb::LiveFrame>;

    async fn watch_module(
        &self,
        r: Request<pb::WatchModuleRequest>,
    ) -> Reply<Self::WatchModuleStream> {
        let r = r.into_inner();
        let module = r.module;
        // One view (a section, `summary`; `interval` only adds to a section's): its own frames
        // when the scenario has them.
        let sections = r.views.iter().filter(|v| *v != "interval").count();
        let view = (sections == 1).then(|| format!("{module}/{}", r.views[0]));
        let (known, frames, any) = self.with(|s| {
            let of = |key: &str| -> Vec<Result<pb::LiveFrame, RpcStatus>> {
                s.live
                    .iter()
                    .filter(|(id, _)| id == key)
                    .map(|(_, f)| Ok(f.clone()))
                    .collect()
            };
            let mut frames = view.as_deref().map(of).unwrap_or_default();
            if frames.is_empty() {
                frames = of(&module);
            }
            let prefix = format!("{module}/");
            (
                s.status.modules.iter().any(|m| m.id == module),
                frames,
                s.live
                    .iter()
                    .any(|(id, _)| *id == module || id.starts_with(&prefix)),
            )
        });
        if !known {
            return Err(RpcStatus::not_found(format!(
                "no module {module} is built and enabled"
            )));
        }
        if !any {
            return Err(RpcStatus::unimplemented(format!(
                "module {module} has no live view"
            )));
        }
        let frames = if frames.is_empty() {
            vec![Ok(pb::LiveFrame {
                ts_ms: now_ms(),
                notes: vec![format!(
                    "the mock scenario has no frames for {}",
                    r.views.join(", ")
                )],
                ..Default::default()
            })]
        } else {
            frames
        };
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }

    async fn query_metrics(&self, r: Request<pb::QueryMetricsRequest>) -> Reply<pb::MetricPage> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let items: Vec<pb::MetricPoint> = s
                .metrics
                .iter()
                .filter(|(name, p)| {
                    *name == r.name
                        && r.since_ms.is_none_or(|t| p.ts_ms >= t)
                        && r.until_ms.is_none_or(|t| p.ts_ms < t)
                        && r.labels.iter().all(|(k, v)| p.labels.get(k) == Some(v))
                })
                .map(|(_, p)| p.clone())
                .collect();
            pb::MetricPage {
                total: items.len() as u64,
                items,
            }
        })))
    }

    async fn list_metric_series(
        &self,
        r: Request<pb::ListMetricSeriesRequest>,
    ) -> Reply<pb::MetricSeriesList> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let mut series: std::collections::BTreeMap<String, pb::MetricSeries> =
                Default::default();
            for (name, p) in &s.metrics {
                if !name.starts_with(&r.prefix) || r.since_ms.is_some_and(|t| p.ts_ms < t) {
                    continue;
                }
                let labels: std::collections::BTreeMap<_, _> = p.labels.iter().collect();
                let e = series
                    .entry(format!("{name} {labels:?}"))
                    .or_insert_with(|| pb::MetricSeries {
                        name: name.clone(),
                        labels: p.labels.clone(),
                        samples: 0,
                        first_ms: p.ts_ms,
                        last_ms: p.ts_ms,
                    });
                e.samples += 1;
                e.first_ms = e.first_ms.min(p.ts_ms);
                e.last_ms = e.last_ms.max(p.ts_ms);
            }
            pb::MetricSeriesList {
                items: series.into_values().collect(),
                truncated: false,
            }
        })))
    }

    async fn ack_alert(&self, r: Request<pb::AckAlertRequest>) -> Reply<pb::AckAlertReply> {
        let id = r.into_inner().id;
        self.with(|s| match s.alerts.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                let changed = !a.acknowledged || a.muted_until_ms.is_some();
                a.acknowledged = true;
                a.muted_until_ms = None;
                Ok(Response::new(pb::AckAlertReply { changed }))
            }
            None => Err(RpcStatus::not_found(format!("no alert {id}"))),
        })
    }

    async fn mute_alert(&self, r: Request<pb::MuteAlertRequest>) -> Reply<pb::MuteAlertReply> {
        let r = r.into_inner();
        self.with(|s| {
            let until = now_ms() + r.for_s as i64 * 1_000;
            match s.alerts.iter_mut().find(|a| a.id == r.id) {
                Some(a) => {
                    a.acknowledged = true;
                    a.muted_until_ms = Some(until);
                    Ok(Response::new(pb::MuteAlertReply {
                        muted_until_ms: until,
                    }))
                }
                None => Err(RpcStatus::not_found(format!("no alert {}", r.id))),
            }
        })
    }

    async fn unack_alert(&self, r: Request<pb::UnackAlertRequest>) -> Reply<pb::UnackAlertReply> {
        let id = r.into_inner().id;
        self.with(|s| match s.alerts.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                let changed = a.acknowledged;
                a.acknowledged = false;
                a.muted_until_ms = None;
                Ok(Response::new(pb::UnackAlertReply { changed }))
            }
            None => Err(RpcStatus::not_found(format!("no alert {id}"))),
        })
    }

    async fn list_interfaces(
        &self,
        _: Request<pb::ListInterfacesRequest>,
    ) -> Reply<pb::InterfaceList> {
        Ok(Response::new(self.with(|s| s.interfaces.clone())))
    }

    async fn get_storage(&self, _: Request<pb::GetStorageRequest>) -> Reply<pb::StorageInfo> {
        Ok(Response::new(self.with(|s| s.storage.clone())))
    }

    async fn prune_history(
        &self,
        r: Request<pb::PruneHistoryRequest>,
    ) -> Reply<pb::PruneHistoryReply> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            pb::PruneHistoryReply {
                sinks: s
                    .storage
                    .sinks
                    .iter_mut()
                    .take(1)
                    .map(|sink| {
                        let flows: Vec<_> = sink
                            .records
                            .iter()
                            .filter(|k| k.kind == "flow")
                            .cloned()
                            .collect();
                        if !r.dry_run {
                            sink.records.retain(|k| k.kind != "flow");
                        }
                        pb::PrunedSink {
                            name: sink.name.clone(),
                            records: flows,
                            kept: if r.include_kept { 0 } else { 12 },
                            bytes_before: sink.bytes,
                            bytes_after: sink.bytes / 2,
                            note: String::new(),
                        }
                    })
                    .collect(),
            }
        })))
    }

    async fn prune_alerts(
        &self,
        r: Request<pb::PruneAlertsRequest>,
    ) -> Reply<pb::PruneHistoryReply> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let newest = s.alerts.iter().map(|a| a.ts_ms).max().unwrap_or(0);
            let limit = newest - r.older_than_s.unwrap_or(0) as i64 * 1000;
            let old = |a: &pb::Alert| a.ts_ms < limit;
            let count = s.alerts.iter().filter(|a| old(a)).count() as u64;
            if !r.dry_run {
                s.alerts.retain(|a| !old(a));
            }
            pb::PruneHistoryReply {
                sinks: vec![pb::PrunedSink {
                    name: "local".into(),
                    records: (count > 0)
                        .then(|| pb::KindCount {
                            kind: "alert".into(),
                            count,
                        })
                        .into_iter()
                        .collect(),
                    ..Default::default()
                }],
            }
        })))
    }

    async fn edit_keep_rules(&self, r: Request<pb::EditKeepRulesRequest>) -> Reply<pb::KeepRules> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let keep = &mut s.storage.keep;
            keep.retain(|k| k.id == 0 || !r.remove.contains(&k.id));
            for mut rule in r.add {
                rule.id = keep.iter().map(|k| k.id).max().unwrap_or(0) + 1;
                rule.source = "added".into();
                rule.text = "a rule".into();
                keep.push(rule);
            }
            pb::KeepRules { keep: keep.clone() }
        })))
    }

    async fn set_interfaces(
        &self,
        r: Request<pb::SetInterfacesRequest>,
    ) -> Reply<pb::InterfaceList> {
        let names = r.into_inner().names;
        self.with(|s| {
            let list = &mut s.interfaces;
            if list.interfaces.is_empty() {
                return Err(RpcStatus::failed_precondition(
                    "this sensor sees every adapter itself; there are none to choose",
                ));
            }
            if let Some(gone) = names
                .iter()
                .find(|n| !list.interfaces.iter().any(|i| &i.name == *n))
            {
                return Err(RpcStatus::invalid_argument(format!("no adapter {gone:?}")));
            }
            for i in &mut list.interfaces {
                i.captured = if names.is_empty() {
                    i.connected
                } else {
                    names.contains(&i.name)
                };
            }
            list.chosen = names;
            list.source = "scribed".into();
            Ok(list.clone())
        })
        .map(Response::new)
    }

    async fn set_mode(&self, r: Request<pb::SetModeRequest>) -> Reply<pb::SetModeReply> {
        let mode =
            scribe_api::mode_from_api(&r.into_inner().mode).map_err(RpcStatus::invalid_argument)?;
        Ok(Response::new(self.with(|s| {
            let previous = std::mem::replace(&mut s.status.mode, scribe_api::mode_to_api(mode));
            pb::SetModeReply {
                previous,
                mode: s.status.mode.clone(),
            }
        })))
    }

    async fn edit_baseline(
        &self,
        r: Request<pb::EditBaselineRequest>,
    ) -> Reply<pb::EditBaselineReply> {
        let r = r.into_inner();
        Ok(Response::new(self.with(|s| {
            let mut reply = pb::EditBaselineReply::default();
            for host in r.add {
                let host = host.to_ascii_lowercase();
                if s.baseline.entries.iter().any(|e| e.host == host) {
                    reply.unchanged.push(host);
                } else {
                    s.baseline.entries.push(pb::BaselineEntry {
                        host: host.clone(),
                        source: "manual".into(),
                        added_at_ms: now_ms(),
                    });
                    reply.added.push(host);
                }
            }
            for host in r.remove {
                let host = host.to_ascii_lowercase();
                let before = s.baseline.entries.len();
                s.baseline.entries.retain(|e| e.host != host);
                if s.baseline.entries.len() < before {
                    reply.removed.push(host);
                } else {
                    reply.unchanged.push(host);
                }
            }
            for h in &mut s.hosts {
                h.on_list = s.baseline.entries.iter().any(|e| e.host == h.name);
            }
            reply
        })))
    }

    async fn reset(&self, r: Request<pb::ResetRequest>) -> Reply<pb::ResetReply> {
        let r = r.into_inner();
        let all = !(r.counters || r.caches || r.config);
        Ok(Response::new(self.with(|s| {
            let mut done = Vec::new();
            if all || r.config {
                done.push("config".to_owned());
            }
            if all || r.counters {
                s.status.counters = Some(pb::Counters::default());
                s.status.counters_since_ms = now_ms();
                done.push("counters".into());
            }
            if all || r.caches {
                done.push("caches".into());
            }
            pb::ResetReply {
                done,
                status: Some(s.status.clone()),
                ..Default::default()
            }
        })))
    }

    async fn hibernate(&self, r: Request<pb::HibernateRequest>) -> Reply<pb::Status> {
        let for_s = r.into_inner().for_s.unwrap_or(4 * 3600);
        Ok(Response::new(self.with(|s| {
            let now = now_ms();
            s.status.run_state = "hibernating".into();
            s.status.hibernating_since_ms.get_or_insert(now);
            s.status.hibernating_until_ms = Some(now + for_s as i64 * 1000);
            s.status.hibernated_by = "mock".into();
            s.status.clone()
        })))
    }

    async fn wakeup(&self, _: Request<pb::WakeupRequest>) -> Reply<pb::Status> {
        Ok(Response::new(self.with(|s| {
            s.status.run_state = "running".into();
            s.status.hibernating_since_ms = None;
            s.status.hibernating_until_ms = None;
            s.status.hibernated_by.clear();
            s.status.critical.retain(|c| c.kind != "hibernating");
            s.status.clone()
        })))
    }
}

/// A scenario served on a socket (named pipe on Windows); stops when dropped.
pub struct MockApiServer {
    pub socket: PathBuf,
    state: Arc<Mutex<Scenario>>,
    raised: tokio::sync::broadcast::Sender<pb::Alert>,
    closing: tokio::sync::watch::Sender<bool>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// A sink detail `spooling 1,204 events …` (or `spooling: …`) with `more` events added; other
/// details as they are.
fn grow_spool(detail: &str, more: u64) -> String {
    let Some(at) = detail.find("spooling") else {
        return detail.to_owned();
    };
    let after = at + "spooling".len();
    let start =
        after + (detail.len() - after - detail[after..].trim_start_matches([' ', ':']).len());
    let len = detail[start..]
        .find(|c: char| !c.is_ascii_digit() && c != ',')
        .unwrap_or(detail.len() - start);
    let Ok(n) = detail[start..start + len].replace(',', "").parse::<u64>() else {
        return detail.to_owned();
    };
    let digits = (n + more).to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(c);
    }
    format!("{}{grouped}{}", &detail[..start], &detail[start + len..])
}

impl MockApiServer {
    /// Moves the served scenario on by one step of made-up traffic ([`Scenario::step`]), seen
    /// now; returns the step's number (from 1).
    pub fn step(&self) -> u64 {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.steps += 1;
        let step = s.steps;
        s.step(step, now_ms());
        step
    }

    /// Serves `scenario` at `socket` on the current Tokio runtime.
    pub fn start(scenario: Scenario, socket: &Path) -> Result<Self, String> {
        let listener = scribe_api::transport::bind(socket, &[]).map_err(|e| e.to_string())?;
        let state = Arc::new(Mutex::new(scenario));
        let (raised, _) = tokio::sync::broadcast::channel(256);
        let (closing, closing_rx) = tokio::sync::watch::channel(false);
        let routes = tonic::service::Routes::new(scribe_api::service(MockApi {
            state: state.clone(),
            raised: raised.clone(),
            closing: closing_rx,
        }));
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = scribe_api::transport::serve(listener, routes, async {
                let _ = stopped.await;
            })
            .await;
        });
        Ok(Self {
            socket: socket.to_owned(),
            state,
            raised,
            closing,
            stop: Some(stop),
            task: Some(task),
        })
    }

    /// Raise an alert as scribed would: it is listed from now on and sent to every
    /// `WatchAlerts` client connected at this moment. Returns how many clients got it.
    pub fn raise(&self, alert: pb::Alert) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .alerts
            .push(alert.clone());
        self.raised.send(alert).unwrap_or(0)
    }

    /// `WatchAlerts` clients connected now.
    pub fn watchers(&self) -> usize {
        self.raised.receiver_count()
    }

    /// The scenario as control calls left it.
    pub fn scenario(&self) -> Scenario {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub async fn stop(mut self) {
        let _ = self.closing.send(true);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Drop for MockApiServer {
    fn drop(&mut self) {
        let _ = self.closing.send(true);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
