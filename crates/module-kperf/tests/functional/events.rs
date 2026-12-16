//! Step 10 (spec 12.1): samples from the `syscalls`, `opens`, `block_io`, `proc_events` and
//! `tracepoints` probes, which sections open them, and live views that open them on demand.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use scribe_core::{Clock, MetricSample};
use scribe_module_api::probe::{BLOCK_IO, OPENS, PROC_EVENTS, SYSCALLS, TRACEPOINTS};
use scribe_module_api::{ConfigDoc, Live, Module, ModuleHealth, ProbeReading, Source, LIVE_LINGER};
use scribe_module_kperf::events::{samples, tracepoint_ok};
use scribe_module_kperf::{KperfModule, Sample, Snapshot};
use scribe_test_support::{module_context, FakeClock, FakeProbeHost, RecordingEmitter};

fn map(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
}

fn find(s: &[Sample], name: &str, label: Option<(&str, &str)>) -> Option<f64> {
    s.iter()
        .find(|x| {
            x.name == name
                && match label {
                    None => x.labels.is_empty(),
                    Some((k, v)) => x.labels.iter().any(|(k2, v2)| *k2 == k && v2 == v),
                }
        })
        .map(|x| x.value)
}

const TEN: Duration = Duration::from_secs(10);

#[test]
fn system_calls_give_a_total_an_error_ratio_and_the_busiest_names_and_programs() {
    let mut before = vec![("errors", 0), ("comm/nginx", 0)];
    let mut now = vec![("errors", 50), ("comm/nginx", 600), ("comm/(other)", 40)];
    // 12 system calls, the busiest 1,100 calls, then 1,000, 900 …
    let names: Vec<String> = (0..12).map(|i| format!("calls/c{i:02}")).collect();
    for (i, n) in names.iter().enumerate() {
        before.push((n, 0));
        now.push((n, 1_100 - 100 * i as u64));
    }
    for p in 0..6 {
        now.push((
            ["comm/a", "comm/b", "comm/c", "comm/d", "comm/e", "comm/f"][p],
            10,
        ));
    }
    let s = samples(SYSCALLS, &map(&before), &map(&now), TEN);
    let total: u64 = (0..12).map(|i| 1_100 - 100 * i).sum();
    assert_eq!(find(&s, "kperf.syscalls", None), Some(total as f64 / 10.0));
    assert_eq!(
        find(&s, "kperf.syscall_error_ratio", None),
        Some(50.0 / total as f64)
    );
    assert_eq!(
        find(&s, "kperf.syscalls", Some(("syscall", "c00"))),
        Some(110.0)
    );
    assert_eq!(
        find(&s, "kperf.syscalls", Some(("syscall", "c10"))),
        None,
        "past the top 10"
    );
    // c10 and c11: 100 + 0.
    assert_eq!(
        find(&s, "kperf.syscalls", Some(("syscall", "(other)"))),
        Some(10.0)
    );
    assert_eq!(
        find(&s, "kperf.syscalls", Some(("program", "nginx"))),
        Some(60.0)
    );
    // 5 programs kept (nginx and four of a–f by name), the rest with the probe's own (other).
    let programs = s
        .iter()
        .filter(|x| {
            x.labels
                .iter()
                .any(|(k, v)| *k == "program" && v != "(other)")
        })
        .count();
    assert_eq!(programs, 5);
    assert_eq!(
        find(&s, "kperf.syscalls", Some(("program", "(other)"))),
        Some(6.0)
    );
}

#[test]
fn opens_block_io_and_process_events() {
    let s = samples(
        OPENS,
        &map(&[("opens", 0), ("errors", 0)]),
        &map(&[("opens", 300), ("errors", 20), ("comm/sh", 300)]),
        TEN,
    );
    assert_eq!(find(&s, "kperf.opens", None), Some(30.0));
    assert_eq!(find(&s, "kperf.open_errors", None), Some(2.0));
    assert_eq!(find(&s, "kperf.opens", Some(("program", "sh"))), Some(30.0));

    // 98 requests in [64, 128) µs, 2 in [16, 32) ms; all of 4–8 KiB.
    let s = samples(
        BLOCK_IO,
        &BTreeMap::new(),
        &map(&[("latency/6", 98), ("latency/14", 2), ("size/2", 100)]),
        TEN,
    );
    assert_eq!(
        find(&s, "kperf.io_latency_ms", Some(("stat", "p50"))),
        Some(0.128)
    );
    assert_eq!(
        find(&s, "kperf.io_latency_ms", Some(("stat", "p99"))),
        Some(32.768)
    );
    assert_eq!(
        find(&s, "kperf.io_latency_us", Some(("le", "128"))),
        Some(98.0)
    );
    assert_eq!(
        find(&s, "kperf.io_latency_us", Some(("le", "16777216"))),
        Some(100.0)
    );
    assert_eq!(find(&s, "kperf.io_size_kb", Some(("le", "4"))), Some(0.0));
    assert_eq!(find(&s, "kperf.io_size_kb", Some(("le", "8"))), Some(100.0));
    let idle = samples(
        BLOCK_IO,
        &map(&[("latency/6", 5)]),
        &map(&[("latency/6", 5)]),
        TEN,
    );
    assert!(idle.is_empty(), "no I/O: no buckets, no percentiles");

    let s = samples(
        PROC_EVENTS,
        &map(&[("execs", 10), ("forks", 10)]),
        &map(&[
            ("execs", 30),
            ("forks", 50),
            ("signal/SIGCHLD", 40),
            ("signal/SIGTERM", 10),
            ("comm/true", 20),
        ]),
        TEN,
    );
    assert_eq!(find(&s, "kperf.execs", None), Some(2.0));
    assert_eq!(find(&s, "kperf.forks", None), Some(4.0));
    assert_eq!(find(&s, "kperf.signals", None), Some(5.0));
    assert_eq!(
        find(&s, "kperf.signals", Some(("signal", "SIGCHLD"))),
        Some(4.0)
    );
    assert_eq!(
        find(&s, "kperf.execs", Some(("program", "true"))),
        Some(2.0)
    );
}

#[test]
fn tracepoints_are_rates_by_name_and_missing_ones_are_named() {
    let s = samples(
        TRACEPOINTS,
        &map(&[("sched:sched_switch", 1_000)]),
        &map(&[("sched:sched_switch", 6_000), ("missing/nosuch:x", 2)]),
        TEN,
    );
    assert_eq!(s.len(), 1);
    assert_eq!(
        find(
            &s,
            "kperf.tracepoint",
            Some(("tracepoint", "sched:sched_switch"))
        ),
        Some(500.0)
    );
    let missing =
        scribe_module_kperf::events::missing_tracepoints(Some(&map(&[("missing/nosuch:x", 2)])));
    assert_eq!(
        missing,
        ["tracepoints: nosuch:x is not a tracepoint of this kernel"]
    );
    assert!(tracepoint_ok("skb:kfree_skb"));
    assert!(!tracepoint_ok("skb/kfree_skb") && !tracepoint_ok("../a:b") && !tracepoint_ok("A:b"));
}

fn counters(pairs: &[(&str, u64)]) -> ProbeReading {
    ProbeReading::Counters(map(pairs))
}

fn started(
    config: &str,
    probes: &FakeProbeHost,
) -> (KperfModule, FakeClock, Arc<RecordingEmitter>) {
    let mut m = KperfModule::with_reader(Box::new(|| Snapshot {
        tcp_out_segs: Some(1_000),
        ..Snapshot::default()
    }))
    .as_linux();
    m.configure(&ConfigDoc::new(config)).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (mut ctx, emitter) = module_context(&clock);
    ctx.probes = Some(Arc::new(probes.clone()));
    m.start(ctx).unwrap();
    (m, clock, emitter)
}

fn value(metrics: &[MetricSample], name: &str) -> Option<f64> {
    metrics
        .iter()
        .find(|s| s.name == name && s.labels.is_empty())
        .map(|s| s.value)
}

#[test]
fn logged_sections_open_their_probes_and_report_each_interval() {
    let probes = FakeProbeHost::default();
    probes.queue(SYSCALLS, counters(&[("calls/read", 100), ("errors", 0)]));
    probes.queue(SYSCALLS, counters(&[("calls/read", 700), ("errors", 6)]));
    probes.queue(
        TRACEPOINTS,
        counters(&[("sched:sched_switch", 0), ("missing/nosuch:x", 2)]),
    );
    let (mut m, clock, emitter) = started(
        "[modules.kperf.sections]\nsyscalls = \"log\"\nfs = \"log\"\ndisk = \"log\"\n\
         sched = \"log\"\ntracepoints = \"log\"\n\
         [modules.kperf.tracepoints]\nallow = [\"sched:sched_switch\", \"nosuch:x\"]\n",
        &probes,
    );
    let opened: Vec<String> = probes.opened().into_iter().map(|(n, _)| n).collect();
    for probe in [SYSCALLS, OPENS, BLOCK_IO, PROC_EVENTS, TRACEPOINTS] {
        assert!(opened.contains(&probe.to_owned()), "{probe}: {opened:?}");
    }
    let (_, options) = probes
        .opened()
        .into_iter()
        .find(|(n, _)| n == TRACEPOINTS)
        .unwrap();
    assert_eq!(options.tracepoints, ["nosuch:x", "sched:sched_switch"]);
    clock.advance(Duration::from_secs(60));
    m.tick(clock.now());
    let metrics = emitter.metrics();
    assert_eq!(value(&metrics, "kperf.syscalls"), Some(10.0));
    assert_eq!(value(&metrics, "kperf.syscall_error_ratio"), Some(0.01));
    match m.health() {
        ModuleHealth::Degraded(why) => assert!(why.contains("nosuch:x"), "{why}"),
        other => panic!("a missing tracepoint is a warning: {other:?}"),
    }
    let details = m.details().unwrap();
    assert_eq!(details["probes"]["syscalls"], "loaded");
    m.pause();
    assert_eq!(probes.open_now(), 0, "hibernation closes them");
}

#[test]
fn demand_sections_open_nothing_until_watched_then_close_after_the_last_viewer() {
    let probes = FakeProbeHost::default();
    let (mut m, clock, _emitter) = started(
        "[modules.kperf.sections]\nnet = \"off\"\nsyscalls = \"demand\"\n",
        &probes,
    );
    assert!(probes.opened().iter().all(|(n, _)| n != SYSCALLS));
    probes.queue(SYSCALLS, counters(&[("calls/read", 0)]));
    probes.queue(SYSCALLS, counters(&[("calls/read", 500)]));
    let views = ["syscalls".to_owned()];
    m.frame(1, &views, clock.now()).unwrap();
    assert!(probes.opened().iter().any(|(n, _)| n == SYSCALLS));
    clock.advance(Duration::from_secs(1));
    let frame = m.frame(1, &views, clock.now()).unwrap();
    let total = frame
        .samples
        .iter()
        .find(|s| s.name == "kperf.syscalls" && s.labels.is_empty())
        .map(|s| s.value);
    assert_eq!(total, Some(500.0));
    m.leave(1, clock.now());
    clock.advance(LIVE_LINGER);
    m.idle(clock.now());
    assert_eq!(
        probes.open_now(),
        0,
        "closed {LIVE_LINGER:?} after the last viewer"
    );
}

#[test]
fn probe_sections_are_estimated_for_captures() {
    let probes = FakeProbeHost::default();
    let (m, _clock, _emitter) = started(
        "[modules.kperf.sections]\nsyscalls = \"demand\"\ntracepoints = \"demand\"\n",
        &probes,
    );
    let views = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(m.series(&views(&["syscalls"])), Ok(19));
    assert_eq!(
        m.series(&views(&["tracepoints"])),
        Ok(3),
        "the default allowlist"
    );
}
