//! The module host: notes, isolation, budgets, schedules and the output queue (NFR-20).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use scribe_core::Clock;
use scribe_daemon::modules::{ModuleHost, Output, OutputQueue, RunState};
use scribe_module_api::{ConfigDoc, Module, ModuleHealth};
use scribe_test_support::{flow, FakeClock, Fault, MisbehavingModule, TagModule, TicksModule};

fn host(modules: Vec<Box<dyn Module>>, text: &str) -> ModuleHost {
    ModuleHost::new(modules, &ConfigDoc::new(text)).unwrap()
}

fn start(host: &mut ModuleHost, clock: &FakeClock, queue: &OutputQueue) {
    let clock: Arc<dyn Clock> = Arc::new(clock.clone());
    for (id, result) in host.start(clock, |id| queue.emitter(id), BTreeMap::new()) {
        result.unwrap_or_else(|e| panic!("{id}: {e}"));
    }
}

fn http() -> scribe_core::Observation {
    flow("192.0.2.20:80")
        .http_get("http://plain.example.com/a")
        .observe()
}

#[test]
fn notes_are_keyed_by_module_and_output_is_queued() {
    let mut host = host(
        vec![Box::new(TagModule::default())],
        "[modules.tag]\nlabel = \"seen\"\n",
    );
    assert_eq!(host.ids(), ["tag"]);
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);
    assert!(host.needs_payload());

    let (notes, signals) = host.on_flow(&http());
    assert_eq!(notes.get_str("tag"), Some("seen"));
    assert!(signals.is_empty());

    let out = queue.take();
    assert_eq!(out.len(), 2, "one record and one state write");
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Event(e) if e.kind().name() == "tag.seen")));
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::State { module: "tag", key, .. } if key == "seen")));
}

#[test]
fn a_panicking_module_is_switched_off_and_the_others_keep_running() {
    let mut host = host(
        vec![
            Box::new(MisbehavingModule::new(Fault::PanicsOnPayload)),
            Box::new(TicksModule::new()),
        ],
        "",
    );
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);

    let bad = flow("192.0.2.20:80")
        .plaintext()
        .payload(&[0xff, 1])
        .observe();
    let (notes, _) = host.on_flow(&bad);
    assert!(notes.is_empty());
    let status = host.status();
    assert!(matches!(&status[0].state, RunState::Failed(why) if why.contains("cannot parse")));
    assert!(matches!(status[0].health, ModuleHealth::Degraded(_)));
    assert_eq!(status[1].state, RunState::Running);

    // The failed module gets no more flows; the source still ticks.
    let (notes, _) = host.on_flow(&http());
    assert!(notes.is_empty());
    clock.advance(Duration::from_secs(10));
    host.tick();
    assert_eq!(queue.take().len(), 1, "ticks.count still emitted");
}

#[test]
fn slow_hooks_are_counted() {
    let mut host = host(vec![Box::new(MisbehavingModule::new(Fault::Slow))], "")
        .with_budget(Duration::from_millis(1));
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);
    host.on_flow(&http());
    host.on_flow(&http());
    assert_eq!(host.status()[0].over_budget, 2);
}

#[test]
fn sources_tick_on_their_interval() {
    let mut host = host(
        vec![Box::new(TicksModule::new())],
        "[modules.ticks]\nevery = \"30s\"\n",
    );
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);
    host.tick();
    assert!(queue.take().is_empty(), "not due yet");
    clock.advance(Duration::from_secs(29));
    host.tick();
    assert!(queue.take().is_empty());
    clock.advance(Duration::from_secs(1));
    host.tick();
    host.tick();
    assert_eq!(queue.take().len(), 1, "once per interval");
    clock.advance(Duration::from_secs(30));
    host.tick();
    assert_eq!(queue.take().len(), 1);
}

#[test]
fn pause_resume_and_stop() {
    let mut host = host(
        vec![Box::new(TagModule::default()), Box::new(TicksModule::new())],
        "",
    );
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);

    host.pause();
    assert!(host.status().iter().all(|s| s.state == RunState::Paused));
    assert!(!host.needs_payload());
    assert!(host.on_flow(&http()).0.is_empty());
    clock.advance(Duration::from_secs(60));
    host.tick();
    assert!(queue.take().is_empty(), "nothing while paused");

    host.resume();
    assert_eq!(host.on_flow(&http()).0.get_str("tag"), Some("tagged"));
    host.stop();
    assert!(host.status().iter().all(|s| s.state == RunState::Stopped));
    assert!(host.on_flow(&http()).0.is_empty());
}

#[test]
fn reload_reports_settings_that_need_a_restart() {
    let mut host = host(vec![Box::new(TagModule::default())], "");
    let clock = FakeClock::default();
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);
    let restart = host
        .reconfigure(&ConfigDoc::new(
            "[modules.tag]\nlabel = \"x\"\nstrict = true\n",
        ))
        .unwrap();
    assert_eq!(restart, ["modules.tag.strict"]);
    assert_eq!(
        host.on_flow(&http()).0.get_str("tag"),
        Some("x"),
        "label applied live"
    );
    let err = host
        .reconfigure(&ConfigDoc::new("[modules.tag]\nlabel = \"\"\n"))
        .unwrap_err();
    assert!(err.contains("module tag: label must not be empty"), "{err}");
}

#[test]
fn a_full_queue_drops_and_counts() {
    let mut host = host(vec![Box::new(TagModule::default())], "");
    let clock = FakeClock::default();
    let queue = OutputQueue::new(1);
    start(&mut host, &clock, &queue);
    host.on_flow(&http());
    host.on_flow(&http());
    assert_eq!(queue.take().len(), 1);
    assert_eq!(queue.dropped(), 3);
}

#[test]
fn a_module_that_cannot_restart_is_marked_failed() {
    let mut host = host(vec![Box::new(MisbehavingModule::new(Fault::NoRestart))], "");
    let clock = FakeClock::default();
    let queue = OutputQueue::new(10);
    start(&mut host, &clock, &queue);
    host.stop();
    let results = host.start(
        Arc::new(clock.clone()),
        |id| queue.emitter(id),
        BTreeMap::new(),
    );
    assert!(results[0].1.is_err());
    assert!(matches!(host.status()[0].state, RunState::Failed(_)));
    assert!(matches!(
        host.status()[0].health,
        ModuleHealth::Unhealthy(_)
    ));
}

#[test]
fn configuration_errors_name_the_module() {
    let err = ModuleHost::new(
        vec![Box::new(TagModule::default())],
        &ConfigDoc::new("[modules.tag]\nnope = 1\n"),
    )
    .err()
    .unwrap();
    assert!(err.starts_with("module tag: "), "{err}");
}

#[test]
fn instantiate_follows_the_enabled_list() {
    use scribe_daemon::modules::{instantiate, ModuleSpec};
    let specs = [
        ModuleSpec {
            id: "tag",
            make: || Box::new(TagModule::default()),
        },
        ModuleSpec {
            id: "ticks",
            make: || Box::new(TicksModule::new()),
        },
    ];
    let ids = |enabled: &[&str]| -> Vec<&'static str> {
        let enabled: Vec<String> = enabled.iter().map(|s| s.to_string()).collect();
        instantiate(&specs, &enabled)
            .iter()
            .map(|m| m.manifest().id)
            .collect()
    };
    assert_eq!(ids(&["ticks", "tag"]), ["ticks", "tag"]);
    assert_eq!(ids(&["tag", "missing"]), ["tag"]);
    assert!(ids(&[]).is_empty());
}

/// Notes whether its context came with a probe host.
struct ProbeAsker {
    manifest: scribe_module_api::Manifest,
    got: Arc<std::sync::atomic::AtomicBool>,
}

impl ProbeAsker {
    fn new(id: &'static str, bpf: bool) -> (Self, Arc<std::sync::atomic::AtomicBool>) {
        let mut manifest = scribe_module_api::Manifest::new(id, 1, "asks for probes");
        if bpf {
            manifest
                .needs
                .privileges
                .push(scribe_module_api::Privilege::Bpf);
        }
        let got = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                manifest,
                got: got.clone(),
            },
            got,
        )
    }
}

impl Module for ProbeAsker {
    fn manifest(&self) -> &scribe_module_api::Manifest {
        &self.manifest
    }
    fn configure(
        &mut self,
        _doc: &ConfigDoc<'_>,
    ) -> Result<scribe_module_api::Reload, scribe_module_api::ModuleError> {
        Ok(scribe_module_api::Reload::Live)
    }
    fn start(
        &mut self,
        ctx: scribe_module_api::ModuleContext,
    ) -> Result<(), scribe_module_api::ModuleError> {
        self.got
            .store(ctx.probes.is_some(), std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn pause(&mut self) {}
    fn resume(&mut self) {}
    fn stop(&mut self) {}
    fn health(&self) -> ModuleHealth {
        ModuleHealth::Healthy
    }
}

#[test]
fn only_modules_that_declare_bpf_get_the_probe_host() {
    let (asker, asked) = ProbeAsker::new("asker", true);
    let (other, other_got) = ProbeAsker::new("other", false);
    let mut host = host(vec![Box::new(asker), Box::new(other)], "")
        .with_probes(Arc::new(scribe_test_support::FakeProbeHost::default()));
    start(&mut host, &FakeClock::default(), &OutputQueue::new(10));
    assert!(asked.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!other_got.load(std::sync::atomic::Ordering::SeqCst));
}

/// A module's conditions (kperf health checks, kperf spec 8) are in its status while it runs, and
/// the API reports them as degraded health, critical metrics and on the module.
#[test]
fn conditions_show_in_status_health_and_the_module() {
    use scribe_api::pb::health_reply::Level;
    use scribe_daemon::api::{critical, health, modules, Layout, Snapshot, StorageView};
    use scribe_daemon::pipeline::{DaemonState, RuntimeCounters, Status};
    use scribe_storage_api::Health;

    let mut host = host(
        vec![Box::new(TicksModule::new())],
        "[modules.ticks]\nevery = \"10s\"\nbusy_after = 2\n",
    );
    let clock = FakeClock::at_unix(1_800_000_000);
    let queue = OutputQueue::new(100);
    start(&mut host, &clock, &queue);
    clock.advance(Duration::from_secs(10));
    host.tick();
    assert!(host.status()[0].conditions.is_empty());
    clock.advance(Duration::from_secs(10));
    host.tick();
    let raised = clock.now();
    let status = host.status();
    assert_eq!(status[0].conditions.len(), 1);
    assert_eq!(status[0].conditions[0].id, "ticks.busy");
    assert_eq!(status[0].conditions[0].since, raised);

    let now = clock.now();
    let snap = Snapshot {
        status: Status {
            state: DaemonState::Running,
            mode: scribe_core::Mode::Learn,
            learn_until: None,
            profile: "default".into(),
            counters: RuntimeCounters {
                since: now,
                observations: 0,
                flows: 0,
                payloads: 0,
                dns_responses: 0,
                alerts: 0,
                baseline_added: 0,
                quic_unfinished: 0,
                dropped_hibernating: 0,
            },
            held_quic: 0,
            dns_entries: 0,
            modules: status,
        },
        sensor: scribe_daemon::api::SensorInfo {
            name: "fake".into(),
            process_info: true,
            capturing: true,
            fallback: false,
            attribution: None,
        },
        started: now,
        now,
        config_path: String::new(),
        config_loaded: now,
        flows_per_s: 0.0,
        events_per_s: 0.0,
        module_drops: BTreeMap::new(),
        modules_built: vec![("ticks", 1, "counts ticks")],
        sealed_seq: 0,
    };
    let view = StorageView {
        health: scribe_storage_manager::StorageHealth {
            overall: Health::Ok,
            state: Health::Ok,
            sinks: Vec::new(),
        },
        sinks: Vec::new(),
        state: Default::default(),
    };
    let layout = Layout {
        state_kind: "sqlite".into(),
        sink_kinds: Vec::new(),
        spool_max_size: 0,
        buffer_events: 0,
    };
    let items = critical(&snap, &view, &layout);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].kind, "ticks.busy");
    assert_eq!(items[0].detail, "ticks.busy (2 ticks)");
    let reply = health(Some(&snap), &view, &layout);
    assert_eq!(reply.level, Level::Degraded as i32);
    assert_eq!(reply.reasons, ["ticks.busy (2 ticks)"]);
    let module = &modules(&snap)[0];
    assert_eq!(module.conditions.len(), 1);
    assert_eq!(module.conditions[0].detail, "2 ticks");
    assert_eq!(module.conditions[0].since_ms, 1_800_000_020_000);

    host.pause();
    assert!(
        host.status()[0].conditions.is_empty(),
        "none while paused (hibernation)"
    );
}

/// Live frames (kperf spec 12.2): unknown modules, modules without a live view, modules not
/// running, and a live view that panics (the module is switched off, like a panicking hook).
#[test]
fn live_frames_reach_only_running_modules_with_a_live_view() {
    use scribe_daemon::modules::LiveError;

    let clock = FakeClock::at_unix(1_800_000_000);
    let queue = OutputQueue::new(100);
    let mut tags = host(vec![Box::new(TagModule::default())], "[modules.tag]\n");
    assert!(matches!(
        tags.live_frame("tag", 1, &[]),
        Err(LiveError::NotRunning(_))
    ));
    start(&mut tags, &clock, &queue);
    assert_eq!(tags.live_frame("nope", 1, &[]), Err(LiveError::NoModule));
    assert_eq!(tags.live_frame("tag", 1, &[]), Err(LiveError::NoLiveView));

    let mut faulty = host(
        vec![Box::new(MisbehavingModule::new(Fault::PanicsInLive))],
        "[modules.tag]\n",
    );
    start(&mut faulty, &clock, &queue);
    let Err(LiveError::NotRunning(why)) = faulty.live_frame("tag", 1, &[]) else {
        panic!("a panicking live view is an error");
    };
    assert!(why.contains("live view broke"), "{why}");
    assert!(
        matches!(&faulty.status()[0].state, RunState::Failed(why) if why.contains("live view panicked")),
        "{:?}",
        faulty.status()[0].state
    );
    assert!(matches!(
        faulty.live_frame("tag", 1, &[]),
        Err(LiveError::NotRunning(_))
    ));
    faulty.live_leave("tag", 1); // no panic, no effect
    faulty.tick();
}

/// Metric samples in the queue, as (name, labels, value).
fn metrics(queue: &OutputQueue) -> Vec<(String, BTreeMap<String, String>, f64)> {
    queue
        .take()
        .into_iter()
        .filter_map(|o| match o {
            Output::Event(scribe_storage_api::StoredEvent::Metric(m)) => {
                Some((m.name.into_owned(), m.labels, m.value))
            }
            _ => None,
        })
        .collect()
}

/// kperf with a reader whose `tcp_out_segs` grows by 1,000 a read.
fn kperf_host(clock: &FakeClock, queue: &OutputQueue) -> ModuleHost {
    use std::sync::atomic::{AtomicU64, Ordering};
    let segs = Arc::new(AtomicU64::new(0));
    let kperf = scribe_module_kperf::KperfModule::with_reader(Box::new(move || {
        scribe_module_kperf::Snapshot {
            tcp_out_segs: Some(segs.fetch_add(1_000, Ordering::Relaxed)),
            ..Default::default()
        }
    }));
    let mut host = host(
        vec![Box::new(kperf)],
        "[modules.kperf]\ncapture_max = \"1m\"\n",
    );
    start(&mut host, clock, queue);
    queue.take();
    host
}

/// Timed captures (kperf spec 12.2): a dry run estimates, one runs at a time, each step's samples
/// carry `capture = <id>`, and the window's end stores the summary `kperf.capture`.
#[test]
fn a_capture_stores_every_step_then_a_summary() {
    use scribe_daemon::modules::{from_summary, CaptureError, CaptureState};

    let clock = FakeClock::at_unix(1_800_000_000);
    let queue = OutputQueue::new(1_000);
    let mut host = kperf_host(&clock, &queue);
    let net = vec!["net".to_owned()];
    let (every, window) = (Duration::from_secs(1), Duration::from_secs(3));

    let plan = host
        .capture_start("kperf", &net, every, window, true)
        .unwrap();
    assert!(plan.id.is_empty());
    assert_eq!(
        plan.series, 7,
        "7 system net counters, no interfaces, no perf"
    );
    assert_eq!(plan.expected_rows, 21);
    assert!(host.captures().is_empty(), "a dry run starts nothing");

    let c = host
        .capture_start("kperf", &net, every, window, false)
        .unwrap();
    assert_eq!(c.id, "20270115-080000");
    assert_eq!(c.rows, 0, "the first frame is the baseline");
    let Err(CaptureError::Busy(running)) = host.capture_start("kperf", &net, every, window, false)
    else {
        panic!("one capture at a time");
    };
    assert_eq!(running.id, c.id);

    for step in 1..=3 {
        clock.advance(every);
        assert_eq!(host.capture_step(), step < 3, "step {step}");
    }
    assert!(!host.capture_step(), "ended");
    let out = metrics(&queue);
    let segs: Vec<f64> = out
        .iter()
        .filter(|(n, l, _)| n == "kperf.tcp_out_segs" && l.get("capture") == Some(&c.id))
        .map(|(_, _, v)| *v)
        .collect();
    assert_eq!(segs, [1_000.0; 3], "one sample a step, rates per second");
    let (_, labels, rows) = out
        .iter()
        .find(|(n, _, _)| n == "kperf.capture")
        .expect("the summary");
    assert_eq!(labels["state"], "done");
    assert_eq!(labels["views"], "net");
    assert_eq!(labels["every_ms"], "1000");
    let back = from_summary("kperf", clock.now(), labels, *rows).unwrap();
    assert_eq!(back.id, c.id);
    assert_eq!(back.rows, 3);
    assert_eq!(back.started, c.started);
    assert_eq!(back.state, CaptureState::Done);
    let listed = host.captures();
    assert_eq!(listed[0].state, CaptureState::Done);
    assert_eq!(listed[0].rows, 3);
}

#[test]
fn a_capture_ends_early_on_stop_and_on_hibernation() {
    use scribe_daemon::modules::CaptureState;

    let clock = FakeClock::at_unix(1_800_000_000);
    let queue = OutputQueue::new(1_000);
    let mut host = kperf_host(&clock, &queue);
    let (every, window) = (Duration::from_secs(1), Duration::from_secs(30));
    assert!(host.capture_stop("a test").is_none(), "nothing runs");

    let first = host
        .capture_start("kperf", &[], every, window, false)
        .unwrap();
    clock.advance(every);
    assert!(host.capture_step());
    let stopped = host.capture_stop("uid 501").unwrap();
    assert_eq!(stopped.id, first.id);
    assert_eq!(stopped.state, CaptureState::Stopped("uid 501".into()));
    assert!(!host.capture_step());

    clock.advance(every); // another second: another id
    let second = host
        .capture_start("kperf", &[], every, window, false)
        .unwrap();
    assert_ne!(second.id, first.id);
    host.pause();
    assert_eq!(host.captures()[0].state, CaptureState::Hibernated);
    let summaries: Vec<String> = metrics(&queue)
        .into_iter()
        .filter(|(n, _, _)| n == "kperf.capture")
        .map(|(_, l, _)| l["state"].clone())
        .collect();
    assert_eq!(summaries, ["stopped", "hibernated"]);
}

#[test]
fn captures_are_refused_with_the_reason() {
    use scribe_daemon::modules::{CaptureError, LiveError};

    let clock = FakeClock::at_unix(1_800_000_000);
    let queue = OutputQueue::new(1_000);
    let mut host = kperf_host(&clock, &queue);
    let s = Duration::from_secs;
    let invalid = |r: Result<_, CaptureError>| match r {
        Err(CaptureError::Invalid(why)) => why,
        other => panic!("{other:?}"),
    };
    assert!(
        invalid(host.capture_start("kperf", &[], Duration::from_millis(100), s(10), true))
            .contains("between 250 ms and 60 s")
    );
    assert!(
        invalid(host.capture_start("kperf", &[], s(1), s(120), true))
            .contains("capture_max of module kperf")
    );
    assert!(matches!(
        host.capture_start("kperf", &["fs".into()], s(1), s(10), true),
        Err(CaptureError::Live(LiveError::Refused(why))) if why.contains("fs is off")
    ));
    assert_eq!(
        host.capture_start("nope", &[], s(1), s(10), true),
        Err(CaptureError::Live(LiveError::NoModule))
    );

    let mut faulty = scribe_daemon::modules::ModuleHost::new(
        vec![Box::new(MisbehavingModule::new(Fault::PanicsInLive))],
        &ConfigDoc::new("[modules.tag]\n"),
    )
    .unwrap();
    start(&mut faulty, &clock, &queue);
    assert!(invalid(faulty.capture_start("tag", &[], s(1), s(10), true)).contains("no captures"));
}
