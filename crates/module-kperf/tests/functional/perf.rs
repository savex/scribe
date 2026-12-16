//! Step 4b (spec 2.4) through a fake probe host: perf counters as rates and ratios, drops per
//! reason, scribed's own cost, which probes open for which settings, and failures.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use scribe_core::MetricSample;
use scribe_module_api::probe::{PERF, SKB_DROP};
use scribe_module_api::{
    ConfigDoc, Module, ModuleHealth, Privilege, ProbeError, ProbeOptions, ProbeReading, Source,
};
use scribe_module_kperf::perf::{
    drop_samples, self_samples, self_usage, SelfUsage, BRANCH_MISS_RATIO, CACHE_MISS_RATIO,
    CPU_MIGRATIONS, CTX_SWITCHES, IPC, SELF_CTX_SWITCHES, SELF_PAGE_FAULTS, SELF_TASK_CLOCK,
    SKB_DROPS,
};
use scribe_module_kperf::{KperfModule, Snapshot};
use scribe_test_support::{module_context, FakeClock, FakeProbeHost, RecordingEmitter};

const ALL: &str =
    "[modules.kperf]\nperf = true\n[modules.kperf.sections]\nsched = \"log\"\ncpu = \"log\"\n";

fn counters(pairs: &[(&str, u64)]) -> ProbeReading {
    ProbeReading::Counters(pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect())
}

fn started(
    config: &str,
    probes: &FakeProbeHost,
) -> (KperfModule, FakeClock, Arc<RecordingEmitter>) {
    let mut m = KperfModule::with_reader(Box::new(|| Snapshot {
        tcp_out_segs: Some(1_000),
        ..Snapshot::default()
    }));
    m.configure(&ConfigDoc::new(config)).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (mut ctx, emitter) = module_context(&clock);
    ctx.probes = Some(Arc::new(probes.clone()));
    m.start(ctx).unwrap();
    (m, clock, emitter)
}

fn tick(m: &mut KperfModule, clock: &FakeClock) {
    clock.advance(Duration::from_secs(60));
    m.tick(scribe_core::Clock::now(clock));
}

fn value(metrics: &[MetricSample], name: &str) -> Option<f64> {
    metrics
        .iter()
        .rev()
        .find(|s| s.name == name && s.labels.is_empty())
        .map(|s| s.value)
}

#[test]
fn perf_counters_give_rates_and_ratios_per_interval() {
    let probes = FakeProbeHost::default();
    probes.queue(
        PERF,
        counters(&[
            ("pmu", 1),
            ("ctx_switches", 1_000),
            ("cpu_migrations", 10),
            ("cycles", 1_000_000),
            ("instructions", 1_500_000),
            ("cache_references", 1_000),
            ("cache_misses", 100),
            ("branches", 5_000),
            ("branch_misses", 50),
        ]),
    );
    probes.queue(
        PERF,
        counters(&[
            ("pmu", 1),
            ("ctx_switches", 7_000),
            ("cpu_migrations", 70),
            ("cycles", 3_000_000),
            ("instructions", 5_500_000),
            ("cache_references", 3_000),
            ("cache_misses", 300),
            ("branches", 9_000),
            ("branch_misses", 90),
        ]),
    );
    let (mut m, clock, emitter) = started(ALL, &probes);
    assert!(probes.opened().contains(&(
        PERF.into(),
        ProbeOptions {
            tgid: None,
            hardware: true
        }
    )));
    assert!(m.manifest().needs.privileges.contains(&Privilege::Bpf));
    tick(&mut m, &clock);
    let metrics = emitter.metrics();
    assert_eq!(value(&metrics, CTX_SWITCHES), Some(100.0));
    assert_eq!(value(&metrics, CPU_MIGRATIONS), Some(1.0));
    assert_eq!(value(&metrics, IPC), Some(2.0));
    assert_eq!(value(&metrics, CACHE_MISS_RATIO), Some(0.1));
    assert_eq!(value(&metrics, BRANCH_MISS_RATIO), Some(0.01));
    let details = m.details().unwrap();
    assert_eq!(details["probes"]["perf"], "loaded");
    assert_eq!(details["pmu"], "yes");
    assert_eq!(details["perf"], true);
    // scribed's own cost (getrusage) on Unix.
    if cfg!(unix) {
        assert!(value(&metrics, SELF_TASK_CLOCK).is_some(), "{metrics:?}");
    }
}

#[test]
fn without_a_pmu_there_are_no_hardware_series() {
    let probes = FakeProbeHost::default();
    probes.queue(PERF, counters(&[("pmu", 0), ("ctx_switches", 10)]));
    probes.queue(PERF, counters(&[("pmu", 0), ("ctx_switches", 70)]));
    let (mut m, clock, emitter) = started(ALL, &probes);
    tick(&mut m, &clock);
    let metrics = emitter.metrics();
    assert_eq!(value(&metrics, CTX_SWITCHES), Some(1.0));
    assert_eq!(value(&metrics, IPC), None);
    assert_eq!(m.details().unwrap()["pmu"], "no PMU");
}

#[test]
fn settings_choose_the_probes() {
    let probes = FakeProbeHost::default();
    let (_m, _clock, _emitter) = started(
        "[modules.kperf]\nperf = true\nperf_hardware = \"off\"\n[modules.kperf.sections]\nsched = \"log\"\ncpu = \"log\"\n",
        &probes,
    );
    let opened: Vec<(String, ProbeOptions)> = probes.opened();
    assert!(opened.contains(&(
        PERF.into(),
        ProbeOptions {
            tgid: None,
            hardware: false
        }
    )));
    assert!(
        opened.iter().any(|(n, _)| n == SKB_DROP),
        "net logs by default"
    );

    let none = FakeProbeHost::default();
    let (m, _clock, _emitter) = started("[modules.kperf.sections]\nsched = \"log\"\n", &none);
    assert!(
        none.opened()
            .iter()
            .all(|(n, _)| n != PERF && n != SKB_DROP),
        "perf is off by default: {:?}",
        none.opened()
    );
    assert_eq!(m.details().unwrap()["probes"]["perf"], "off");

    let only_drops = FakeProbeHost::default();
    let (mut m, _clock, _emitter) = started("[modules.kperf]\nperf = true\n", &only_drops);
    assert_eq!(
        only_drops
            .opened()
            .iter()
            .map(|(n, _)| n.as_str())
            .filter(|n| [PERF, SKB_DROP].contains(n))
            .collect::<Vec<_>>(),
        [SKB_DROP],
        "net log only: drops, no perf counters"
    );
    // Reload without perf closes the probes.
    m.configure(&ConfigDoc::new("")).unwrap();
    assert_eq!(only_drops.open_now(), 1, "only tcp_retransmit stays");
}

#[test]
fn drops_per_reason_with_the_busiest_ten() {
    let probes = FakeProbeHost::default();
    probes.queue(SKB_DROP, counters(&[("no_socket", 100)]));
    let mut later: Vec<(String, u64)> = (0..12)
        .map(|i| (format!("r{i:02}"), 60 * (i + 1)))
        .collect();
    later.push(("no_socket".into(), 160));
    probes.queue(
        SKB_DROP,
        ProbeReading::Counters(later.into_iter().collect()),
    );
    let (mut m, clock, emitter) = started("[modules.kperf]\nperf = true\n", &probes);
    tick(&mut m, &clock);
    let drops: BTreeMap<String, f64> = emitter
        .metrics()
        .iter()
        .filter(|s| s.name == SKB_DROPS)
        .map(|s| (s.labels.get("reason").cloned().unwrap_or_default(), s.value))
        .collect();
    // Total: 60 more no_socket + 60·(1+…+12) = 4,740 in 60 s.
    assert_eq!(drops[""], 79.0);
    assert_eq!(drops.len(), 1 + 10 + 1, "{drops:?}");
    assert_eq!(drops["r11"], 12.0);
    // r00 (1/s), r01 (2/s) and no_socket (1/s) fell out: r00 and no_socket tie at 1/s, by name.
    assert_eq!(drops["(other)"], 4.0, "{drops:?}");
    assert!(!drops.contains_key("r00"));
}

#[test]
fn drop_samples_count_new_reasons_from_zero_and_skip_resets() {
    let before = BTreeMap::from([("a".to_owned(), 10)]);
    let now = BTreeMap::from([("a".to_owned(), 5), ("b".to_owned(), 30)]);
    let s = drop_samples(&before, &now, Duration::from_secs(10));
    let get = |r: Option<&str>| {
        s.iter()
            .find(|x| x.labels.iter().map(|(_, v)| v.as_str()).next() == r)
            .map(|x| x.value)
    };
    assert_eq!(get(None), Some(3.0), "only b: a went backwards");
    assert_eq!(get(Some("b")), Some(3.0));
}

#[test]
fn self_cost_is_cpu_ms_per_second() {
    let before = SelfUsage {
        cpu: Duration::from_millis(1_000),
        ctx_switches: 10,
        page_faults: 100,
    };
    let now = SelfUsage {
        cpu: Duration::from_millis(1_600),
        ctx_switches: 70,
        page_faults: 700,
    };
    let s = self_samples(&before, &now, Duration::from_secs(60));
    let get = |n: &str| s.iter().find(|x| x.name == n).map(|x| x.value);
    assert_eq!(get(SELF_TASK_CLOCK), Some(10.0));
    assert_eq!(get(SELF_CTX_SWITCHES), Some(1.0));
    assert_eq!(get(SELF_PAGE_FAULTS), Some(10.0));
    if cfg!(unix) {
        assert!(self_usage().is_some());
    }
}

#[test]
fn refused_perf_counters_are_a_health_warning() {
    let probes = FakeProbeHost::default();
    probes.refuse(
        PERF,
        ProbeError::Unavailable(
            "perf counters are blocked by `kernel.perf_event_paranoid = 3` on this kernel".into(),
        ),
    );
    let (mut m, clock, _emitter) = started(ALL, &probes);
    tick(&mut m, &clock);
    let ModuleHealth::Degraded(why) = m.health() else {
        panic!("expected a warning, got {:?}", m.health());
    };
    assert!(why.contains("perf_event_paranoid = 3"), "{why}");
    let details = m.details().unwrap();
    assert!(details["probes"]["perf"]
        .as_str()
        .unwrap()
        .starts_with("failed: "));
    assert_eq!(details["pmu"], "off");
}

#[test]
fn hibernation_closes_the_counters() {
    let probes = FakeProbeHost::default();
    let (mut m, _clock, _emitter) = started(ALL, &probes);
    let open = probes.open_now();
    assert!(open >= 2);
    m.pause();
    assert_eq!(probes.open_now(), 0);
    m.resume();
    assert_eq!(probes.open_now(), open);
}
