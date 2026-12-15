//! The module with a fake reader: ticks, sections, hibernation and this system's own reader.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use scribe_module_api::{ConfigDoc, Module, ModuleHealth, Source};
use scribe_module_kperf::{os_reader, KperfModule, Snapshot};
use scribe_test_support::{module_context, FakeClock};

/// A reader whose next readings the test sets.
fn scripted(readings: Arc<Mutex<Vec<Snapshot>>>) -> KperfModule {
    KperfModule::with_reader(Box::new(move || {
        let mut r = readings.lock().unwrap();
        if r.len() > 1 {
            r.remove(0)
        } else {
            r[0].clone()
        }
    }))
}

fn reading(sent: u64, load: f64) -> Snapshot {
    Snapshot {
        tcp_out_segs: Some(sent),
        load: Some(load),
        ..Snapshot::default()
    }
}

fn configure(m: &mut KperfModule, text: &str) {
    m.configure(&ConfigDoc::new(text)).unwrap();
}

#[test]
fn the_first_reading_is_a_baseline_then_each_tick_reports_the_interval() {
    let readings = Arc::new(Mutex::new(vec![reading(1_000, 0.5), reading(7_000, 0.7)]));
    let mut m = scripted(readings);
    configure(
        &mut m,
        "[modules.kperf]\ninterval = \"60s\"\n[modules.kperf.sections]\nsched = \"log\"\n",
    );
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    assert!(emitter.metrics().is_empty(), "nothing at start");
    clock.advance(Duration::from_secs(60));
    m.tick(scribe_core::Clock::now(&clock));
    let metrics = emitter.metrics();
    let get = |n: &str| metrics.iter().find(|s| s.name == n).map(|s| s.value);
    assert_eq!(get("kperf.tcp_out_segs"), Some(100.0));
    assert_eq!(get("kperf.load"), Some(0.7));
    assert!(metrics
        .iter()
        .all(|s| s.module == "kperf" && s.ts == scribe_core::Clock::now(&clock)));
    assert_eq!(m.interval(), Duration::from_secs(60));
}

#[test]
fn demand_sections_log_nothing_yet() {
    let readings = Arc::new(Mutex::new(vec![reading(1_000, 0.5)]));
    let mut m = scripted(readings);
    configure(
        &mut m,
        "[modules.kperf.sections]\nnet = \"demand\"\nsched = \"off\"\n",
    );
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    clock.advance(Duration::from_secs(60));
    m.tick(scribe_core::Clock::now(&clock));
    assert!(emitter.metrics().is_empty());
}

#[test]
fn hibernation_reports_nothing_and_waking_takes_a_new_baseline() {
    let readings = Arc::new(Mutex::new(vec![reading(1_000, 0.5)]));
    let mut m = scripted(readings.clone());
    configure(&mut m, "");
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    m.pause();
    clock.advance(Duration::from_secs(3_600));
    *readings.lock().unwrap() = vec![reading(900_000, 0.5)];
    m.tick(scribe_core::Clock::now(&clock));
    assert!(emitter.metrics().is_empty(), "paused");
    m.resume(); // baseline 900,000 at this moment
    *readings.lock().unwrap() = vec![reading(906_000, 0.5)];
    clock.advance(Duration::from_secs(60));
    m.tick(scribe_core::Clock::now(&clock));
    let sent: Vec<f64> = emitter
        .metrics()
        .iter()
        .filter(|s| s.name == "kperf.tcp_out_segs")
        .map(|s| s.value)
        .collect();
    assert_eq!(sent, [100.0], "the hour asleep is not averaged in");
}

#[test]
fn a_reader_that_reads_nothing_is_degraded_not_failing() {
    let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
    configure(&mut m, "");
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, _emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    assert!(matches!(m.health(), ModuleHealth::Degraded(_)));
}

#[test]
fn effective_config_lists_every_section() {
    let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
    configure(
        &mut m,
        "[modules.kperf]\ninterval = \"5m\"\n[modules.kperf.sections]\nfs = \"demand\"\n",
    );
    let t = m.effective_config().unwrap();
    assert_eq!(t["interval"].as_str(), Some("5m"));
    assert_eq!(t["max_interfaces"].as_integer(), Some(16));
    let s = t["sections"].as_table().unwrap();
    assert_eq!(s.len(), 8);
    assert_eq!(s["net"].as_str(), Some("log"));
    assert_eq!(s["fs"].as_str(), Some("demand"));
    assert_eq!(s["syscalls"].as_str(), Some("off"));
}

/// This system's own counters (no privileges needed on any of the three).
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn this_systems_counters_can_be_read() {
    let s = (os_reader())();
    // macOS 27 shows TCP statistics only to root (see `macos::parse_tcpstat`).
    #[cfg(target_os = "macos")]
    // SAFETY: geteuid has no preconditions.
    let tcp_visible = unsafe { libc::geteuid() } == 0 || s.tcp_out_segs.is_some();
    #[cfg(not(target_os = "macos"))]
    let tcp_visible = true;
    if tcp_visible {
        assert!(s.tcp_out_segs.is_some(), "{s:?}");
        assert!(s.tcp_retrans_segs.is_some(), "{s:?}");
    }
    assert!(s.udp_rcvbuf_errors.is_some(), "{s:?}");
    assert!(s.interfaces.iter().any(|i| i.bytes_in > 0), "{s:?}");
    if cfg!(not(windows)) {
        assert!(s.load.is_some(), "{s:?}");
    }
}
