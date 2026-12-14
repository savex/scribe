//! Plays one `testdata/scenarios/*.yaml` file (format: `testdata/scenarios/README.md`).
//!
//! Until the daemon pipeline exists (plan phase 5), the runner stands in for it with the real
//! parts: `ModuleHost` with the built-in and test modules, the `Policy` engine, and a
//! `MemoryStore` for host counters through the `StateStore` API. Scenario features that need
//! phase 5 (hibernate, wakeup, reset, run states, runtime and per-process counters) are refused
//! with a clear message; their tests are marked `#[ignore]`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::{Alert, Clock, FlowKind, HumanDuration, Mode, Observation};
use scribe_daemon::modules::ModuleHost;
use scribe_daemon::pipeline::{store, Pipeline, RuntimeCounters, Store, Writes, NO_DESTINATION};
use scribe_enrich::Enricher;
use scribe_module_api::{ConfigDoc, Module};
use scribe_policy::{alert_key, Policy, PolicyConfig, ThreatSet};
use scribe_storage_api::{StateStore, StoredEvent};
use scribe_test_support::{flow, FakeClock, MemoryStore, RecordingEmitter, TagModule, TicksModule};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub description: String,
    pub mode: Mode,
    pub learn_for: Option<String>,
    pub then: Option<Mode>,
    pub profile: String,
    #[serde(default)]
    pub baseline: Vec<String>,
    pub dedupe_window: Option<String>,
    pub max_hibernate: Option<String>,
    pub modules: Option<Vec<String>>,
    #[serde(default)]
    pub threat_list: Vec<String>,
    #[serde(default)]
    pub scores: BTreeMap<String, u8>,
    pub events: Vec<Event>,
    pub expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub at: String,
    pub dst: Option<String>,
    pub proto: Option<String>,
    pub host: Option<String>,
    pub security: Option<String>,
    #[serde(default)]
    pub ech: bool,
    pub head_bytes: Option<usize>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    #[serde(default)]
    pub bytes: u64,
    pub kind: Option<String>,
    pub url: Option<String>,
    pub api: Option<Api>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
    pub set_mode: Option<Mode>,
    pub ack: Option<usize>,
    pub baseline_add: Option<String>,
    pub baseline_rm: Option<String>,
    pub hibernate: Option<serde_yaml_ng::Value>,
    pub wakeup: Option<bool>,
    pub reset: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub mode: Option<Mode>,
    pub run_state: Option<String>,
    pub alerts: Option<Vec<ExpectedAlert>>,
    pub baseline_added: Option<Vec<String>>,
    pub hosts: Option<BTreeMap<String, ExpectedHost>>,
    pub processes: Option<serde_yaml_ng::Value>,
    pub signals: Option<Vec<String>>,
    pub runtime: Option<serde_yaml_ng::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedAlert {
    pub host: Option<String>,
    pub dst: Option<String>,
    pub process: Option<String>,
    pub reason: String,
    pub notes: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedHost {
    pub connections: Option<u64>,
    pub requests: Option<u64>,
    pub bytes: Option<u64>,
    pub tls_seen: Option<bool>,
    pub plaintext_seen: Option<bool>,
    pub unresolved: Option<bool>,
}

/// An event time such as `0s`, `30s` or `61m` (config durations refuse zero; offsets don't).
fn offset(text: &str) -> Option<Duration> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    if !digits.is_empty() && digits.bytes().all(|b| b == b'0') && digits.len() < text.len() {
        return Some(Duration::ZERO);
    }
    text.parse::<HumanDuration>().ok().map(HumanDuration::get)
}

fn duration(text: &str) -> Duration {
    offset(text).unwrap_or_else(|| panic!("bad duration {text:?}"))
}

/// Parse scenario text; errors name the line and column. Event times are checked here too.
pub fn parse(text: &str) -> Result<Scenario, String> {
    let scenario: Scenario = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
    for (i, e) in scenario.events.iter().enumerate() {
        if offset(&e.at).is_none() {
            return Err(format!(
                "event {i}: bad time {:?}: use a duration such as 30s or 61m",
                e.at
            ));
        }
    }
    Ok(scenario)
}

pub fn load(name: &str) -> Scenario {
    let path = scribe_tests::testdata(&format!("scenarios/{name}.yaml"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let scenario = parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(scenario.name, name, "name must match the file name");
    assert!(
        !scenario.description.trim().is_empty(),
        "{name}: description is empty"
    );
    // The policy engine holds one baseline: the active profile's.
    assert!(!scenario.profile.is_empty(), "{name}: profile is empty");
    scenario
}

/// Parts of a scenario the runner can't play before phase 5.
pub fn needs_phase_5(s: &Scenario) -> Vec<&'static str> {
    let mut out = Vec::new();
    for e in &s.events {
        if let Some(api) = &e.api {
            if api.reset.iter().flatten().any(|r| r == "config") {
                out.push("api reset config (reload)");
            }
        }
    }
    out
}

/// What a played scenario produced.
#[derive(Debug, Default)]
struct Outcome {
    alerts: Vec<Alert>,
    baseline_added: Vec<String>,
    signals: Vec<String>,
}

fn modules(ids: &[String]) -> Vec<Box<dyn Module>> {
    ids.iter()
        .map(|id| -> Box<dyn Module> {
            match id.as_str() {
                "url" => Box::new(scribe_module_url::UrlModule::default()),
                "encdns" => Box::new(scribe_module_encdns::EncdnsModule::default()),
                "tag" => Box::new(TagModule::default()),
                "ticks" => Box::new(TicksModule::default()),
                other => panic!("unknown module {other:?} in scenario"),
            }
        })
        .collect()
}

fn observation(e: &Event, now: SystemTime) -> Observation {
    let dst = e.dst.as_deref().expect("a flow event needs `dst`");
    let mut b = flow(dst).at(now).bytes(e.bytes);
    match e.proto.as_deref().unwrap_or("tcp") {
        "tcp" => {}
        "udp" => b = b.udp(),
        "quic" => b = b.quic(),
        other => panic!("unknown proto {other:?}"),
    }
    if let Some(host) = &e.host {
        b = b.host(host);
    }
    if let Some(process) = &e.process {
        b = b.process(e.pid.unwrap_or(1), process);
    }
    if e.ech {
        b = b.ech();
    }
    let kind = e.kind.as_deref().unwrap_or("new_flow");
    match kind {
        "new_flow" => {}
        "request" => {
            let url = e.url.as_deref().expect("a request event needs `url`");
            b = b.http_get(url);
        }
        "close" => b = b.close(),
        other => panic!("unknown kind {other:?}"),
    }
    match e.security.as_deref() {
        None if kind == "request" => {}
        None | Some("unknown") => {}
        Some("tls") => b = b.tls(),
        Some("plaintext") => b = b.plaintext(),
        Some("quic") => b = b.quic(),
        Some(other) => panic!("unknown security {other:?}"),
    }
    let mut obs = b.observe();
    if let Some(n) = e.head_bytes {
        obs = Observation::new(obs.event).with_head(&vec![0x16; n]);
    }
    if kind == "new_flow" {
        obs.event.kind = FlowKind::NewFlow;
    }
    obs
}

/// Play `s` and check every expectation; panics with the scenario name on a mismatch.
pub fn run(s: &Scenario) {
    let unsupported = needs_phase_5(s);
    assert!(
        unsupported.is_empty(),
        "scenario {} needs the daemon run states and counters of plan phase 5: {}",
        s.name,
        unsupported.join(", ")
    );
    let clock = FakeClock::default();
    let start = clock.now();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());

    let ids = s.modules.clone().unwrap_or_else(|| vec!["url".into()]);
    let mut host = ModuleHost::new(modules(&ids), &ConfigDoc::new("")).unwrap();
    for (id, started) in host.start(
        clock_dyn.clone(),
        |_| Arc::new(RecordingEmitter::default()),
        BTreeMap::new(),
    ) {
        started.unwrap_or_else(|e| panic!("module {id} did not start: {e}"));
    }

    let mut config = PolicyConfig {
        mode: s.mode,
        learn_for: s.learn_for.as_deref().map(duration),
        then: s.then.unwrap_or(Mode::Caution),
        ..Default::default()
    };
    if let Some(w) = &s.dedupe_window {
        config.dedupe_window = duration(w);
    }
    config.scores.modules = s.scores.clone();
    let mut threats = ThreatSet::default();
    for entry in &s.threat_list {
        assert!(
            threats.add_ip(entry) || threats.add_domain(entry),
            "bad threat entry {entry:?}"
        );
    }
    let policy = Policy::new(config, clock_dyn.clone())
        .with_baseline(s.baseline.iter().cloned())
        .with_threats(threats);
    let enricher = Enricher::new(clock_dyn.clone(), 1_000);
    let mut pipeline = Pipeline::new(clock_dyn, s.profile.clone(), enricher, host, policy)
        .with_max_hibernate(Some(duration(s.max_hibernate.as_deref().unwrap_or("4h"))));
    let target = Doubles::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut out = Outcome::default();

    let apply = |w: Writes, out: &mut Outcome| {
        for r in &w.signals {
            if !out.signals.contains(r) {
                out.signals.push(r.clone());
            }
        }
        out.baseline_added
            .extend(w.baseline.iter().map(|b| b.host.clone()));
        out.alerts.extend(w.alerts.iter().cloned());
        for updated in &w.alert_updates {
            let key = alert_key(updated);
            let earlier = out
                .alerts
                .iter_mut()
                .rfind(|a| a.ts == updated.ts && alert_key(a) == key)
                .expect("an update for an alert that was raised");
            *earlier = updated.clone();
        }
        let errors = rt.block_on(store(&target, &s.profile, &w));
        assert!(errors.is_empty(), "{}: storage errors {errors:?}", s.name);
    };

    for e in &s.events {
        clock.set(start + duration(&e.at));
        // What the daemon's one-second tick would have done by now (a hibernation ending).
        if pipeline.wakeup_due() {
            let w = pipeline.tick();
            apply(w, &mut out);
        }
        if let Some(api) = &e.api {
            if let Some(mode) = api.set_mode {
                pipeline.policy_mut().set_mode(mode);
            }
            if let Some(i) = api.ack {
                let alert = out
                    .alerts
                    .get(i)
                    .unwrap_or_else(|| panic!("ack {i}: no such alert"))
                    .clone();
                pipeline.policy_mut().acknowledge(&alert);
            }
            if let Some(h) = &api.baseline_add {
                pipeline.policy_mut().add_to_baseline(h.clone());
            }
            if let Some(h) = &api.baseline_rm {
                pipeline.policy_mut().remove_from_baseline(h);
            }
            if let Some(h) = &api.hibernate {
                let for_ = h.get("for").and_then(|v| v.as_str()).map(duration);
                let w = pipeline.hibernate(for_, "scenario");
                apply(w, &mut out);
            }
            if api.wakeup == Some(true) {
                let w = pipeline.wakeup("scenario");
                apply(w, &mut out);
            }
            for what in api.reset.iter().flatten() {
                match what.as_str() {
                    "counters" => pipeline.reset_counters(),
                    "caches" => pipeline.clear_caches(),
                    other => panic!("{}: reset {other} is not supported by the runner", s.name),
                }
            }
            continue;
        }
        let w = pipeline.process(observation(e, clock.now()));
        apply(w, &mut out);
    }
    if let Some(state) = &s.expect.run_state {
        assert_eq!(pipeline.state().name(), state, "{}: run_state", s.name);
    }
    if let Some(runtime) = &s.expect.runtime {
        check_runtime(&s.name, runtime, pipeline.counters());
    }
    check(s, pipeline.policy(), &target.state, &out);
}

/// The pipeline's storage target: `MemoryStore` for state; published events are kept in memory.
#[derive(Default)]
struct Doubles {
    state: MemoryStore,
    events: std::sync::Mutex<Vec<StoredEvent>>,
}

impl Store for Doubles {
    fn publish(&self, events: &[StoredEvent]) {
        self.events.lock().unwrap().extend_from_slice(events);
    }

    fn state(&self) -> &dyn StateStore {
        &self.state
    }
}

fn check(s: &Scenario, policy: &Policy, store: &MemoryStore, out: &Outcome) {
    let name = &s.name;
    if let Some(mode) = s.expect.mode {
        assert_eq!(policy.mode(), mode, "{name}: mode");
    }
    if let Some(expected) = &s.expect.alerts {
        let got: Vec<String> = out.alerts.iter().map(describe).collect();
        assert_eq!(out.alerts.len(), expected.len(), "{name}: alerts {got:#?}");
        for (i, (a, e)) in out.alerts.iter().zip(expected).enumerate() {
            let dst = (a.dst_ip != NO_DESTINATION || a.dst_port != 0)
                .then(|| SocketAddr::new(a.dst_ip, a.dst_port).to_string());
            assert_eq!(a.reason, e.reason, "{name}: alert {i} reason, got {got:#?}");
            assert_eq!(a.host, e.host, "{name}: alert {i} host");
            assert_eq!(dst, e.dst.clone(), "{name}: alert {i} dst");
            if let Some(p) = &e.process {
                assert_eq!(
                    a.process_path.as_ref(),
                    Some(p),
                    "{name}: alert {i} process"
                );
            }
            if let Some(notes) = &e.notes {
                for (module, value) in notes {
                    assert_eq!(
                        a.notes.get_str(module),
                        Some(value.as_str()),
                        "{name}: alert {i} note {module}"
                    );
                }
            }
        }
    }
    if let Some(expected) = &s.expect.baseline_added {
        assert_eq!(&out.baseline_added, expected, "{name}: baseline_added");
    }
    if let Some(expected) = &s.expect.signals {
        assert_eq!(&out.signals, expected, "{name}: signals");
    }
    if let Some(expected) = &s.expect.hosts {
        let hosts = store.hosts();
        for (key, e) in expected {
            let h = hosts
                .iter()
                .find(|h| &h.name == key)
                .unwrap_or_else(|| panic!("{name}: host {key} was not stored"));
            let field = |what: &str, got: u64, want: Option<u64>| {
                if let Some(want) = want {
                    assert_eq!(got, want, "{name}: {key} {what}");
                }
            };
            field("connections", h.conn_count, e.connections);
            field("requests", h.req_count, e.requests);
            field("bytes", h.bytes_out, e.bytes);
            if let Some(t) = e.tls_seen {
                assert_eq!(h.tls_seen, t, "{name}: {key} tls_seen");
            }
            if let Some(p) = e.plaintext_seen {
                assert_eq!(h.plaintext_seen, p, "{name}: {key} plaintext_seen");
            }
            if let Some(u) = e.unresolved {
                assert_eq!(h.unresolved, u, "{name}: {key} unresolved");
            }
        }
    }
    if let Some(expected) = &s.expect.processes {
        check_processes(name, expected, store);
    }
}

/// `runtime: { flows: N, … }` against the pipeline's runtime counters.
fn check_runtime(name: &str, expected: &serde_yaml_ng::Value, c: &RuntimeCounters) {
    for (field, want) in expected.as_mapping().expect("runtime is a map") {
        let want = want.as_u64().expect("a counter");
        let got = match field.as_str().expect("field name") {
            "flows" => c.flows,
            "observations" => c.observations,
            "alerts" => c.alerts,
            "payloads" => c.payloads,
            "dropped_hibernating" => c.dropped_hibernating,
            other => panic!("{name}: unknown runtime counter {other}"),
        };
        assert_eq!(got, want, "{name}: runtime {field:?}");
    }
}

/// `processes: { <path>: { <host>: { connections, requests, bytes } } }`, compared with the
/// store's per process + host counters (only the fields written).
fn check_processes(name: &str, expected: &serde_yaml_ng::Value, store: &MemoryStore) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let rows = rt.block_on(store.process_hosts(None)).unwrap();
    let processes = expected.as_mapping().expect("processes is a map");
    for (process, hosts) in processes {
        let process = process.as_str().expect("process path");
        for (host, fields) in hosts.as_mapping().expect("hosts is a map") {
            let host = host.as_str().expect("host name");
            let row = rows
                .iter()
                .find(|r| r.process == process && r.host == host)
                .unwrap_or_else(|| panic!("{name}: no counters for {process} → {host}"));
            for (field, want) in fields.as_mapping().expect("fields is a map") {
                let want = want.as_u64().expect("a counter");
                let got = match field.as_str().expect("field name") {
                    "connections" => row.conn_count,
                    "requests" => row.req_count,
                    "bytes" => row.bytes_out,
                    other => panic!("{name}: unknown process counter {other}"),
                };
                assert_eq!(got, want, "{name}: {process} → {host} {field:?}");
            }
        }
    }
}

fn describe(a: &Alert) -> String {
    format!(
        "{} {}:{} {} {}",
        a.reason,
        a.host.as_deref().unwrap_or("-"),
        a.dst_port,
        a.process_path.as_deref().unwrap_or("-"),
        a.dst_ip
    )
}
