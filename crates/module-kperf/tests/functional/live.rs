//! Step 7 (spec 12.2): live views through the `Live` trait, with a fake reader and probe host:
//! which sections a viewer may watch, rates per viewer, probes opened on demand and closed after
//! the last viewer left.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::Clock;
use scribe_module_api::probe::{PERF, SKB_DROP};
use scribe_module_api::{ConfigDoc, Live, Module, Privilege, ProbeReading, LIVE_LINGER};
use scribe_module_kperf::live::{chosen, Shown, MAX_VIEWERS};
use scribe_module_kperf::perf::{CTX_SWITCHES, IPC};
use scribe_module_kperf::{KperfModule, Mode, Snapshot};
use scribe_test_support::{module_context, FakeClock, FakeProbeHost};

const DEMAND: &str =
    "[modules.kperf]\nperf = true\n[modules.kperf.sections]\nsched = \"demand\"\ncpu = \"demand\"\n";

/// A module whose `tcp_out_segs` grows by 1,000 a reading.
fn started(config: &str, probes: &FakeProbeHost) -> (KperfModule, FakeClock) {
    let segs = Arc::new(AtomicU64::new(0));
    let mut m = KperfModule::with_reader(Box::new(move || Snapshot {
        tcp_out_segs: Some(segs.fetch_add(1_000, Ordering::Relaxed)),
        ..Snapshot::default()
    }));
    m.configure(&ConfigDoc::new(config)).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (mut ctx, _emitter) = module_context(&clock);
    ctx.probes = Some(Arc::new(probes.clone()));
    m.start(ctx).unwrap();
    (m, clock)
}

fn views(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

fn value(frame: &scribe_module_api::LiveFrame, name: &str) -> Option<f64> {
    frame
        .samples
        .iter()
        .find(|s| s.name == name && s.labels.is_empty())
        .map(|s| s.value)
}

fn counters(pairs: &[(&str, u64)]) -> ProbeReading {
    ProbeReading::Counters(pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect())
}

fn later(clock: &FakeClock, d: Duration) -> SystemTime {
    clock.advance(d);
    clock.now()
}

#[test]
fn sections_are_checked_against_the_config() {
    let modes = [
        ("net", Mode::Log),
        ("sched", Mode::Demand),
        ("cpu", Mode::Off),
        ("mem", Mode::Demand),
    ];
    assert_eq!(
        chosen(&[], &modes).unwrap(),
        Shown {
            net: true,
            sched: true,
            mem: true,
            ..Shown::default()
        }
    );
    assert!(chosen(&views(&["cpu"]), &modes)
        .unwrap_err()
        .contains("cpu is off"));
    assert!(chosen(&views(&["fs"]), &[("fs", Mode::Demand)]).unwrap().fs);
    assert!(chosen(&views(&["gpu"]), &modes)
        .unwrap_err()
        .contains("no section \"gpu\""));
    let off = [("net", Mode::Off), ("sched", Mode::Off), ("cpu", Mode::Off)];
    assert!(chosen(&[], &off).unwrap_err().contains("all off"));
}

#[test]
fn each_viewer_gets_rates_since_its_own_last_frame() {
    let probes = FakeProbeHost::default();
    let (mut m, clock) = started("[modules.kperf]\n", &probes);
    let first = m.frame(1, &views(&["net"]), clock.now()).unwrap();
    assert!(first.samples.is_empty());
    assert!(
        first.notes.iter().any(|n| n.contains("first frame")),
        "{first:?}"
    );
    // perf is off: said once per frame.
    assert!(first.notes.iter().any(|n| n.contains("perf = false")));

    // Viewer 2 starts a second later; the reader moves 1,000 segments a call.
    let now = later(&clock, Duration::from_secs(1));
    m.frame(2, &views(&["net"]), now).unwrap();
    let now = later(&clock, Duration::from_secs(1));
    let one = m.frame(1, &views(&["net"]), now).unwrap();
    // Viewer 1: 2,000 segments (its read and viewer 2's) over 2 s.
    assert_eq!(value(&one, "kperf.tcp_out_segs"), Some(1_000.0));
    let now = later(&clock, Duration::from_millis(500));
    let two = m.frame(2, &views(&["net"]), now).unwrap();
    // Viewer 2: 2,000 segments over 1.5 s.
    let rate = value(&two, "kperf.tcp_out_segs").unwrap();
    assert!((rate - 1_333.33).abs() < 0.01, "{rate}");
    assert_eq!(m.details().unwrap()["live"]["viewers"], 2);
}

#[test]
fn probes_open_on_demand_and_close_after_the_last_viewer() {
    let probes = FakeProbeHost::default();
    let (mut m, clock) = started(DEMAND, &probes);
    let perf_opens = |probes: &FakeProbeHost| -> Vec<scribe_module_api::ProbeOptions> {
        probes
            .opened()
            .into_iter()
            .filter(|(n, _)| n == PERF)
            .map(|(_, o)| o)
            .collect()
    };
    assert!(
        perf_opens(&probes).is_empty(),
        "sched and cpu aren't logged, so no perf counters open"
    );
    assert_eq!(
        m.manifest().needs.privileges,
        [Privilege::Bpf],
        "a live view may need the probe host"
    );

    probes.queue(PERF, counters(&[("ctx_switches", 100)]));
    probes.queue(PERF, counters(&[("ctx_switches", 1_100)]));
    m.frame(7, &views(&["sched"]), clock.now()).unwrap();
    let opened = perf_opens(&probes);
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert!(
        !opened[0].hardware,
        "sched alone needs no hardware counters"
    );
    let now = later(&clock, Duration::from_secs(1));
    let frame = m.frame(7, &views(&["sched"]), now).unwrap();
    assert_eq!(value(&frame, CTX_SWITCHES), Some(1_000.0));
    assert_eq!(m.details().unwrap()["live"]["perf"], "loaded");

    // A cpu viewer widens the counters: they reopen with hardware, rates start again.
    probes.queue(
        PERF,
        counters(&[("cycles", 0), ("instructions", 0), ("pmu", 1)]),
    );
    let now = later(&clock, Duration::from_secs(1));
    m.frame(8, &views(&["cpu"]), now).unwrap();
    let opened = perf_opens(&probes);
    assert_eq!(opened.len(), 2);
    assert!(opened[1].hardware);
    probes.queue(
        PERF,
        counters(&[("cycles", 1_000), ("instructions", 2_000), ("pmu", 1)]),
    );
    let now = later(&clock, Duration::from_secs(1));
    let cpu = m.frame(8, &views(&["cpu"]), now).unwrap();
    assert_eq!(value(&cpu, IPC), Some(2.0));

    // Both leave; the counters stay for LIVE_LINGER in case one comes back.
    m.leave(7, clock.now());
    m.leave(8, clock.now());
    m.idle(later(&clock, LIVE_LINGER - Duration::from_secs(1)));
    assert_eq!(m.details().unwrap()["live"]["perf"], "loaded");
    m.idle(later(&clock, Duration::from_secs(1)));
    assert_eq!(m.details().unwrap()["live"]["perf"], "off");
    assert_eq!(m.details().unwrap()["live"]["viewers"], 0);
}

#[test]
fn net_viewers_get_drops_by_reason() {
    let probes = FakeProbeHost::default();
    let (mut m, clock) = started("[modules.kperf]\nperf = true\n", &probes);
    probes.queue(SKB_DROP, counters(&[("no_socket", 10)]));
    probes.queue(SKB_DROP, counters(&[("no_socket", 40)]));
    m.frame(1, &views(&["net"]), clock.now()).unwrap();
    let now = later(&clock, Duration::from_secs(1));
    let frame = m.frame(1, &views(&["net"]), now).unwrap();
    let by_reason: BTreeMap<String, f64> = frame
        .samples
        .iter()
        .filter(|s| s.name == "kperf.skb_drops")
        .map(|s| (s.labels.get("reason").cloned().unwrap_or_default(), s.value))
        .collect();
    assert_eq!(by_reason.get("no_socket"), Some(&30.0), "{by_reason:?}");
}

#[test]
fn viewers_are_capped_and_a_paused_module_says_so() {
    let probes = FakeProbeHost::default();
    let (mut m, clock) = started("[modules.kperf]\n", &probes);
    for viewer in 0..MAX_VIEWERS as u64 {
        m.frame(viewer, &[], clock.now()).unwrap();
    }
    let err = m.frame(99, &[], clock.now()).unwrap_err();
    assert!(err.contains("at most 8 live viewers"), "{err}");
    m.frame(0, &[], clock.now()).expect("a viewer already in");

    m.pause();
    let frame = m.frame(0, &[], clock.now()).unwrap();
    assert!(frame.samples.is_empty());
    assert!(frame.notes[0].contains("paused"), "{frame:?}");
    assert_eq!(
        m.details().unwrap()["live"]["viewers"],
        0,
        "pausing drops the viewers"
    );
}

#[test]
fn a_viewer_that_stops_asking_is_dropped() {
    let probes = FakeProbeHost::default();
    let (mut m, clock) = started(DEMAND, &probes);
    m.frame(1, &views(&["sched"]), clock.now()).unwrap();
    m.idle(later(&clock, Duration::from_secs(21)));
    assert_eq!(m.details().unwrap()["live"]["viewers"], 0);
    m.idle(later(&clock, LIVE_LINGER));
    assert_eq!(m.details().unwrap()["live"]["perf"], "off");
}

#[test]
fn captures_are_estimated_per_section_and_capped_by_capture_max() {
    let probes = FakeProbeHost::default();
    let (m, _clock) = started(
        "[modules.kperf]\nperf = true\nperf_cgroups = [\"a.service\", \"b.service\"]\ncapture_max = \"30m\"\n[modules.kperf.sections]\ncpu = \"demand\"\n",
        &probes,
    );
    assert_eq!(m.capture_max(), Some(Duration::from_secs(1_800)));
    // net: 7 counters + 12 drops (no interfaces in the fake reading); sched: 2 + 2 perf;
    // cpu: CPU % + 5 ratios + 3 per cgroup; mem: 6; disk: 6 per disk (none in the reading).
    // On Linux, where perf = true declares the BPF privilege, the sched and disk views also open
    // their kernel probes: 20 and 40 more.
    let (sched, disk) = if cfg!(target_os = "linux") {
        (20, 40)
    } else {
        (0, 0)
    };
    assert_eq!(m.series(&views(&["net"])), Ok(19));
    assert_eq!(m.series(&views(&["sched"])), Ok(4 + sched));
    assert_eq!(m.series(&views(&["cpu"])), Ok(12));
    assert_eq!(m.series(&views(&["mem"])), Ok(6));
    assert_eq!(m.series(&views(&["disk"])), Ok(disk));
    assert_eq!(
        m.series(&[]),
        Ok(41 + sched + disk),
        "every section that isn't off"
    );
    assert!(m.series(&views(&["fs"])).unwrap_err().contains("fs is off"));

    let (plain, _) = started("[modules.kperf]\n", &probes);
    assert_eq!(
        plain.capture_max(),
        Some(Duration::from_secs(600)),
        "10 minutes by default"
    );
    // On Linux the default config declares the privilege (retransmits), so the probe opens too.
    assert_eq!(plain.series(&views(&["sched"])), Ok(2 + sched));
}
