//! kperf's replayed scenario (kperf spec 9): the `kperf_three_hosts` capture goes through the pcap
//! flow tracker and the daemon's `Pipeline` (enrichment, module host) into kperf, with three
//! retransmits on the slow connection injected as the Windows sensor reports them
//! (`FlowKind::Retransmit`); one tick later the per-host and per-resolver series must hold the
//! capture's times.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use scribe_core::{Clock, FlowKind, MetricSample, Mode, Observation};
use scribe_daemon::modules::ModuleHost;
use scribe_daemon::pipeline::Pipeline;
use scribe_enrich::Enricher;
use scribe_module_api::{ConfigDoc, Emitter, Module};
use scribe_module_kperf::{KperfModule, Snapshot};
use scribe_policy::{Policy, PolicyConfig};
use scribe_sensor_pcap::flows::{replay, TrackerOptions};
use scribe_test_support::packets::pcap::BASE_TS_SECS;
use scribe_test_support::{FakeClock, RecordingEmitter};

/// The slow host's connection gets this many retransmits.
const RETRANSMITS: usize = 3;

fn counters(sent: u64, retransmitted: u64) -> Snapshot {
    Snapshot {
        tcp_out_segs: Some(sent),
        tcp_retrans_segs: Some(retransmitted),
        ..Snapshot::default()
    }
}

/// Play the capture and tick kperf once, 60 s after the start; kperf's samples.
fn play() -> Vec<MetricSample> {
    let capture = std::fs::read(scribe_tests::testdata("pcap/kperf_three_hosts.pcap")).unwrap();
    let observations = replay(&capture, TrackerOptions::default()).unwrap();

    let clock = FakeClock::at_unix(u64::from(BASE_TS_SECS));
    let start = clock.now();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    // The system counters: a baseline at the start, then 6,000 segments sent and 6 retransmitted.
    let readings = Arc::new(Mutex::new(vec![counters(10_000, 10), counters(16_000, 16)]));
    let reader = {
        let readings = readings.clone();
        move || {
            let mut r = readings.lock().unwrap();
            if r.len() > 1 {
                r.remove(0)
            } else {
                r[0].clone()
            }
        }
    };
    let kperf: Box<dyn Module> = Box::new(KperfModule::with_reader(Box::new(reader)));
    let config = "[modules.kperf]\ninterval = \"60s\"\n";
    let mut host = ModuleHost::new(vec![kperf], &ConfigDoc::new(config)).unwrap();
    let emitter = Arc::new(RecordingEmitter::default());
    for (id, started) in host.start(
        clock_dyn.clone(),
        |_| emitter.clone() as Arc<dyn Emitter>,
        BTreeMap::new(),
    ) {
        started.unwrap_or_else(|e| panic!("module {id} did not start: {e}"));
    }
    let policy = Policy::new(
        PolicyConfig {
            mode: Mode::Learn,
            ..Default::default()
        },
        clock_dyn.clone(),
    );
    let enricher = Enricher::new(clock_dyn.clone(), 1_000);
    let mut pipeline = Pipeline::new(clock_dyn, "default".to_owned(), enricher, host, policy);

    let mut injected = 0;
    for obs in observations {
        clock.set(obs.event.ts.max(start));
        let slow =
            obs.event.kind == FlowKind::NewFlow && obs.event.dst_ip.to_string() == "198.51.100.63";
        let event = obs.event.clone();
        pipeline.process(obs);
        if slow {
            for _ in 0..RETRANSMITS {
                let mut retransmit = Observation::new(event.clone());
                retransmit.event.kind = FlowKind::Retransmit;
                pipeline.process(retransmit);
                injected += 1;
            }
        }
    }
    assert_eq!(
        injected, RETRANSMITS,
        "the slow connection was in the capture"
    );

    clock.set(start + Duration::from_secs(60));
    pipeline.modules_mut().tick();
    let metrics = emitter.metrics();
    let now: SystemTime = clock.now();
    assert!(
        metrics.iter().all(|s| s.module == "kperf" && s.ts == now),
        "every sample is kperf's, at the tick"
    );
    metrics
}

/// `name {label=key, stat}` → value.
fn stat(samples: &[MetricSample], name: &str, label: &str, key: &str, stat: &str) -> Option<f64> {
    samples
        .iter()
        .find(|s| {
            s.name == name
                && s.labels.get(label).map(String::as_str) == Some(key)
                && s.labels.get("stat").map(String::as_str) == Some(stat)
        })
        .map(|s| s.value)
}

#[test]
fn kperf_three_hosts_gives_the_captured_times() {
    let samples = play();

    // Which series there are: one per host (and resolver), retransmits for the slow host only.
    let mut series: Vec<(String, String)> = samples
        .iter()
        .filter(|s| s.labels.get("stat").map(String::as_str) == Some("count"))
        .map(|s| {
            let key = s
                .labels
                .get("host")
                .or_else(|| s.labels.get("resolver"))
                .cloned()
                .unwrap_or_default();
            (s.name.to_string(), key)
        })
        .collect();
    series.sort();
    let expected: Vec<(String, String)> = [
        ("kperf.connect_rtt_ms", "a.example.com"),
        ("kperf.connect_rtt_ms", "b.example.com"),
        ("kperf.connect_rtt_ms", "slow.example.net"),
        ("kperf.dns_ms", "192.0.2.53"),
        ("kperf.retrans", "slow.example.net"),
    ]
    .into_iter()
    .map(|(n, k)| (n.to_owned(), k.to_owned()))
    .collect();
    assert_eq!(series, expected);

    // (metric, label, key) → count, p50, p90, max.
    let values = [
        (
            "kperf.connect_rtt_ms",
            "host",
            "a.example.com",
            [2.0, 12.0, 14.0, 14.0],
        ),
        (
            "kperf.connect_rtt_ms",
            "host",
            "b.example.com",
            [1.0, 18.0, 18.0, 18.0],
        ),
        // Counted from the first SYN: the retried one adds no second time.
        (
            "kperf.connect_rtt_ms",
            "host",
            "slow.example.net",
            [1.0, 250.0, 250.0, 250.0],
        ),
        (
            "kperf.dns_ms",
            "resolver",
            "192.0.2.53",
            [3.0, 12.0, 20.0, 20.0],
        ),
        // One connection retransmitted, three segments.
        (
            "kperf.retrans",
            "host",
            "slow.example.net",
            [1.0, 3.0, 3.0, 3.0],
        ),
    ];
    for (name, label, key, want) in values {
        for (s, w) in ["count", "p50", "p90", "max"].into_iter().zip(want) {
            assert_eq!(
                stat(&samples, name, label, key, s),
                Some(w),
                "{name} {{{label}={key}, stat={s}}}"
            );
        }
    }

    // The system counters of the same interval, as rates per second.
    let plain = |n: &str| {
        samples
            .iter()
            .find(|s| s.name == n && s.labels.is_empty())
            .map(|s| s.value)
    };
    assert_eq!(plain("kperf.tcp_out_segs"), Some(100.0));
    assert_eq!(plain("kperf.tcp_retrans_segs"), Some(0.1));
    assert_eq!(plain("kperf.tcp_retrans_ratio"), Some(0.001));
}
