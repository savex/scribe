//! Health checks (spec 8): raised after `for_intervals`, cleared after as many clean ones, guards,
//! gaps, thresholds of 0, reload, and the module's conditions from its own readings.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use scribe_module_api::{ConfigDoc, Module, Source};
use scribe_module_kperf::health::{
    Checks, HealthConfig, Inputs, CPU_PRESSURE, DNS_SLOW, IF_ERRORS, RETRANS_HIGH, RUNQ_SLOW,
};
use scribe_module_kperf::{Interface, KperfModule, Snapshot};
use scribe_test_support::{module_context, FakeClock};

fn at(n: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + n * 60)
}

fn ids(c: &Checks) -> Vec<(String, String)> {
    c.conditions()
        .into_iter()
        .map(|c| (c.id, c.detail))
        .collect()
}

fn retrans(sent: u64, resent: u64) -> Inputs {
    Inputs {
        segments: Some((sent, resent)),
        ..Inputs::default()
    }
}

fn config(for_intervals: u32) -> HealthConfig {
    HealthConfig {
        for_intervals,
        ..HealthConfig::default()
    }
}

#[test]
fn raised_after_for_intervals_and_cleared_after_as_many_clean_ones() {
    let mut c = Checks::default();
    c.configure(config(3));
    for n in 0..2 {
        c.observe(at(n), &retrans(10_000, 800));
        assert!(c.conditions().is_empty(), "interval {n}");
    }
    c.observe(at(2), &retrans(10_000, 900));
    let raised = c.conditions();
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].id, RETRANS_HIGH);
    assert_eq!(raised[0].detail, "9.0% of 10000 segments retransmitted");
    assert_eq!(raised[0].since, at(2));

    // Still raised: the detail follows the latest bad interval, `since` stays.
    c.observe(at(3), &retrans(10_000, 600));
    assert_eq!(c.conditions()[0].since, at(2));
    assert!(c.conditions()[0].detail.starts_with("6.0%"));
    // One clean interval in between resets the clean count.
    c.observe(at(4), &retrans(10_000, 10));
    c.observe(at(5), &retrans(10_000, 10));
    c.observe(at(6), &retrans(10_000, 600));
    assert_eq!(c.conditions().len(), 1);
    for n in 7..9 {
        c.observe(at(n), &retrans(10_000, 10));
        assert_eq!(c.conditions().len(), 1, "interval {n}");
    }
    c.observe(at(9), &retrans(10_000, 10));
    assert!(c.conditions().is_empty());
}

#[test]
fn a_clean_interval_restarts_the_count_before_raising() {
    let mut c = Checks::default();
    c.configure(config(2));
    c.observe(at(0), &retrans(10_000, 900));
    c.observe(at(1), &retrans(10_000, 10));
    c.observe(at(2), &retrans(10_000, 900));
    assert!(c.conditions().is_empty());
    c.observe(at(3), &retrans(10_000, 900));
    assert_eq!(c.conditions().len(), 1);
}

#[test]
fn guards_and_gaps_neither_raise_nor_clear() {
    let mut c = Checks::default();
    c.configure(config(2));
    // Too few segments: no data, even at 50 %.
    for n in 0..4 {
        c.observe(at(n), &retrans(999, 500));
    }
    assert!(c.conditions().is_empty());
    c.observe(at(4), &retrans(10_000, 900));
    c.observe(at(5), &Inputs::default()); // a gap (hibernation, failed source)
    c.observe(at(6), &retrans(500, 0)); // under the guard
    c.observe(at(7), &retrans(10_000, 900));
    assert_eq!(c.conditions().len(), 1, "two bad intervals around the gaps");
    for n in 8..12 {
        c.observe(at(n), &Inputs::default());
    }
    assert_eq!(c.conditions().len(), 1, "gaps don't clear");

    // DNS needs 10 lookups.
    let dns = |count, p90| Inputs {
        dns: Some((count, p90)),
        ..Inputs::default()
    };
    let mut d = Checks::default();
    d.configure(config(1));
    d.observe(at(0), &dns(9, 2_000.0));
    assert!(d.conditions().is_empty());
    d.observe(at(1), &dns(10, 2_000.0));
    assert_eq!(
        ids(&d),
        [(
            DNS_SLOW.to_owned(),
            "DNS answers p90 2000 ms over 10 lookups".to_owned()
        )]
    );
}

#[test]
fn each_check_with_its_threshold_and_one_condition_per_interface() {
    let mut c = Checks::default();
    c.configure(config(1));
    c.observe(
        at(0),
        &Inputs {
            segments: Some((10_000, 100)), // 1 %: fine
            interfaces: vec![
                ("eth0".into(), 25.0),
                ("wlan0".into(), 2.0),
                ("eth1".into(), 10.5),
            ],
            dns: Some((50, 120.0)),
            cpu_pressure: Some(55.5),
            runq_p99_us: Some(32_768.0),
        },
    );
    assert_eq!(
        ids(&c),
        [
            (
                CPU_PRESSURE.to_owned(),
                "tasks waited for a CPU 55.5% of the time".to_owned()
            ),
            (
                IF_ERRORS.to_owned(),
                "eth0: 25.0 errors and drops/s".to_owned()
            ),
            (
                IF_ERRORS.to_owned(),
                "eth1: 10.5 errors and drops/s".to_owned()
            ),
            (
                RUNQ_SLOW.to_owned(),
                "run-queue latency p99 up to 32.8 ms".to_owned()
            ),
        ]
    );
}

#[test]
fn zero_turns_a_check_off_and_reload_applies_at_once() {
    let bad = Inputs {
        cpu_pressure: Some(90.0),
        segments: Some((10_000, 5_000)),
        ..Inputs::default()
    };
    let mut c = Checks::default();
    c.configure(config(1));
    c.observe(at(0), &bad);
    assert_eq!(c.conditions().len(), 2);
    c.configure(HealthConfig {
        cpu_pressure: 0.0,
        for_intervals: 1,
        ..HealthConfig::default()
    });
    assert_eq!(
        ids(&c)[0].0,
        RETRANS_HIGH,
        "the check turned off drops its condition"
    );
    assert_eq!(c.conditions().len(), 1);
    c.observe(at(1), &bad);
    assert_eq!(c.conditions().len(), 1);
    c.configure(HealthConfig {
        enabled: false,
        ..HealthConfig::default()
    });
    assert!(c.conditions().is_empty());
    c.observe(at(2), &bad);
    assert!(c.conditions().is_empty());
}

#[test]
fn inputs_from_counters_take_deltas_and_skip_resets() {
    let iface = |name: &str, errors: u64, drops_out: Option<u64>| Interface {
        name: name.into(),
        bytes_in: 1,
        bytes_out: 1,
        errors_in: errors,
        errors_out: 0,
        drops_in: errors,
        drops_out,
    };
    let prev = Snapshot {
        tcp_out_segs: Some(1_000),
        tcp_retrans_segs: Some(10),
        interfaces: vec![iface("eth0", 100, Some(0)), iface("en0", 50, None)],
        ..Snapshot::default()
    };
    let cur = Snapshot {
        tcp_out_segs: Some(5_000),
        tcp_retrans_segs: Some(5), // reset
        interfaces: vec![
            iface("eth0", 400, Some(600)),
            iface("en0", 80, None),
            iface("new0", 9, None),
        ],
        cpu_pressure: Some(3.0),
        ..Snapshot::default()
    };
    let inputs = Inputs::from_counters(&prev, &cur, Duration::from_secs(60));
    assert_eq!(inputs.segments, None);
    assert_eq!(
        inputs.interfaces,
        [("eth0".to_owned(), 20.0), ("en0".to_owned(), 1.0)]
    );
    assert_eq!(inputs.cpu_pressure, Some(3.0));
}

/// The module raises `kperf.retrans_high` from its own readings and drops it on stop.
#[test]
fn the_module_reports_conditions_from_its_readings() {
    let sent = Arc::new(Mutex::new(0u64));
    let reader_sent = sent.clone();
    let mut m = KperfModule::with_reader(Box::new(move || {
        let mut s = reader_sent.lock().unwrap();
        *s += 10_000;
        Snapshot {
            tcp_out_segs: Some(*s),
            tcp_retrans_segs: Some(*s / 10),
            ..Snapshot::default()
        }
    }));
    m.configure(&ConfigDoc::new(
        "[modules.kperf.health]\nfor_intervals = 2\n",
    ))
    .unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, _emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    let tick = |m: &mut KperfModule| {
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
    };
    tick(&mut m);
    assert!(m.conditions().is_empty());
    tick(&mut m);
    let c = m.conditions();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].id, RETRANS_HIGH);
    assert_eq!(c[0].detail, "10.0% of 10000 segments retransmitted");
    let effective = m.effective_config().unwrap();
    assert_eq!(effective["health"]["for_intervals"].as_integer(), Some(2));
    m.stop();
    assert!(m.conditions().is_empty());
}
