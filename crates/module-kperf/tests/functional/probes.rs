//! kperf with kernel probes (spec 4, step 4) through a fake probe host.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scribe_core::MetricSample;
use scribe_module_api::probe::{HISTOGRAM_BUCKETS, RUNQLAT, TCP_RETRANSMIT};
use scribe_module_api::{
    ConfigDoc, FlowContext, Module, ModuleHealth, Privilege, ProbeError, ProbeOptions,
    ProbeReading, Retransmit, Source,
};
use scribe_module_kperf::probes::{histogram_samples, RUNQ};
use scribe_module_kperf::{KperfModule, Snapshot};
use scribe_test_support::{flow, module_context, FakeClock, FakeProbeHost, RecordingEmitter};

fn hist(slots: &[(usize, u64)]) -> Vec<u64> {
    let mut h = vec![0; HISTOGRAM_BUCKETS];
    for &(k, n) in slots {
        h[k] = n;
    }
    h
}

fn label(s: &MetricSample, key: &str) -> Option<String> {
    s.labels.get(key).cloned()
}

/// One more probe on Linux, where `sched = "log"` also opens `proc_events` (step 10).
const LINUX: usize = if cfg!(target_os = "linux") { 1 } else { 0 };

mod histogram {
    use super::*;

    fn value(s: &[scribe_module_kperf::Sample], key: &str, v: &str) -> Option<f64> {
        s.iter()
            .find(|x| x.labels.iter().any(|(k, l)| *k == key && l == v))
            .map(|x| x.value)
    }

    #[test]
    fn buckets_are_cumulative_below_each_power_of_two() {
        // 3 below 2 µs, 5 in [4, 8), 2 in [1024, 2048).
        let s = histogram_samples(&hist(&[(0, 3), (2, 5), (10, 2)]));
        assert!(s.iter().all(|x| x.name == RUNQ));
        assert_eq!(value(&s, "le", "2"), Some(3.0));
        assert_eq!(value(&s, "le", "4"), Some(3.0));
        assert_eq!(value(&s, "le", "8"), Some(8.0));
        assert_eq!(value(&s, "le", "2048"), Some(10.0));
        assert_eq!(value(&s, "le", "131072"), Some(10.0));
        assert_eq!(value(&s, "le", "262144"), None);
        assert_eq!(value(&s, "stat", "p50"), Some(8.0));
        assert_eq!(value(&s, "stat", "p99"), Some(2048.0));
    }

    #[test]
    fn an_interval_without_wakeups_reports_nothing() {
        assert!(histogram_samples(&hist(&[])).is_empty());
    }

    #[test]
    fn the_longest_times_count_in_the_quantiles_only() {
        let s = histogram_samples(&hist(&[(26, 4)]));
        assert_eq!(value(&s, "le", "131072"), Some(0.0));
        assert_eq!(value(&s, "stat", "p99"), Some((1u64 << 27) as f64));
    }
}

fn module() -> KperfModule {
    KperfModule::with_reader(Box::new(|| Snapshot {
        tcp_out_segs: Some(1_000),
        ..Snapshot::default()
    }))
}

fn started(
    config: &str,
    probes: &FakeProbeHost,
) -> (KperfModule, FakeClock, Arc<RecordingEmitter>) {
    let mut m = module();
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

fn runq(emitter: &RecordingEmitter, key: &str, v: &str) -> Option<f64> {
    emitter
        .metrics()
        .iter()
        .rev()
        .find(|s| s.name == RUNQ && label(s, key).as_deref() == Some(v))
        .map(|s| s.value)
}

const SCHED_LOG: &str = "[modules.kperf.sections]\nsched = \"log\"\n";

mod runqlat {
    use super::*;

    #[test]
    fn sched_log_opens_runqlat_for_scribeds_threads_and_reports_each_interval() {
        let probes = FakeProbeHost::default();
        probes.queue(RUNQLAT, ProbeReading::Histogram(hist(&[(1, 10)]))); // baseline
        probes.queue(RUNQLAT, ProbeReading::Histogram(hist(&[(1, 14), (3, 2)])));
        let (mut m, clock, emitter) = started(SCHED_LOG, &probes);
        assert!(m.manifest().needs.privileges.contains(&Privilege::Bpf));
        let opened = probes.opened();
        assert!(opened.contains(&(
            RUNQLAT.into(),
            ProbeOptions {
                tgid: Some(std::process::id()),
                hardware: false,
                cgroups: Vec::new(),
                tracepoints: Vec::new(),
            }
        )));
        tick(&mut m, &clock);
        // Only this interval's: 4 in [2, 4), 2 in [8, 16).
        assert_eq!(runq(&emitter, "le", "2"), Some(0.0));
        assert_eq!(runq(&emitter, "le", "4"), Some(4.0));
        assert_eq!(runq(&emitter, "le", "16"), Some(6.0));
        assert_eq!(runq(&emitter, "stat", "p50"), Some(4.0));
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn scope_all_measures_every_task_and_a_change_reloads_the_probe() {
        let probes = FakeProbeHost::default();
        let (mut m, _clock, _emitter) = started(SCHED_LOG, &probes);
        m.configure(&ConfigDoc::new(
            "[modules.kperf]\nrunq_scope = \"all\"\n[modules.kperf.sections]\nsched = \"log\"\n",
        ))
        .unwrap();
        let runqs: Vec<_> = probes
            .opened()
            .into_iter()
            .filter(|(n, _)| n == RUNQLAT)
            .collect();
        assert_eq!(runqs.len(), 2);
        assert_eq!(
            runqs[1].1,
            ProbeOptions {
                tgid: None,
                hardware: false,
                cgroups: Vec::new(),
                tracepoints: Vec::new(),
            }
        );
        assert_eq!(
            m.effective_config().unwrap()["runq_scope"].as_str(),
            Some("all")
        );
        // runqlat and tcp_retransmit (and on Linux proc_events for sched = "log").
        assert_eq!(probes.open_now(), 2 + LINUX);
    }

    #[test]
    fn without_sched_log_runqlat_stays_closed() {
        let probes = FakeProbeHost::default();
        let (mut m, clock, emitter) = started("", &probes);
        tick(&mut m, &clock);
        assert!(probes.opened().iter().all(|(n, _)| n != RUNQLAT));
        assert_eq!(runq(&emitter, "stat", "p50"), None);
    }

    #[test]
    fn a_probe_that_cannot_load_is_a_warning_and_the_counters_go_on() {
        let probes = FakeProbeHost::default();
        probes.refuse(
            RUNQLAT,
            ProbeError::Unavailable("this kernel has no BTF".into()),
        );
        let (mut m, clock, emitter) = started(SCHED_LOG, &probes);
        tick(&mut m, &clock);
        let ModuleHealth::Degraded(why) = m.health() else {
            panic!("expected a warning, got {:?}", m.health());
        };
        assert!(why.contains("runqlat") && why.contains("BTF"), "{why}");
        assert!(emitter
            .metrics()
            .iter()
            .any(|s| s.name == "kperf.tcp_out_segs"));
    }

    #[test]
    fn hibernation_closes_the_probes_and_waking_opens_them_again() {
        let probes = FakeProbeHost::default();
        let (mut m, _clock, _emitter) = started(SCHED_LOG, &probes);
        assert_eq!(probes.open_now(), 2 + LINUX);
        m.pause();
        assert_eq!(probes.open_now(), 0);
        m.resume();
        assert_eq!(probes.open_now(), 2 + LINUX);
        m.stop();
        assert_eq!(probes.open_now(), 0);
    }

    #[test]
    fn without_a_probe_host_nothing_is_opened_and_nothing_is_wrong() {
        let mut m = module();
        m.configure(&ConfigDoc::new(SCHED_LOG)).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        tick(&mut m, &clock);
        assert_eq!(m.health(), ModuleHealth::Healthy);
        assert_eq!(runq(&emitter, "stat", "p50"), None);
    }
}

mod retransmits {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn retrans(emitter: &RecordingEmitter, host: &str, stat: &str) -> Option<f64> {
        emitter
            .metrics()
            .iter()
            .find(|s| {
                s.name == "kperf.retrans"
                    && label(s, "host").as_deref() == Some(host)
                    && label(s, "stat").as_deref() == Some(stat)
            })
            .map(|s| s.value)
    }

    #[test]
    fn probe_events_give_retransmits_per_host() {
        let probes = FakeProbeHost::default();
        let (mut m, clock, emitter) = started("", &probes);
        assert!(probes.opened().iter().any(|(n, _)| n == TCP_RETRANSMIT));
        let mut obs = flow("198.51.100.7:443")
            .tls()
            .host("api.example.com")
            .observe();
        obs.event.src = addr("192.0.2.2:50000");
        m.flow_hook().unwrap().on_flow(&FlowContext::of(&obs));
        let segment = Retransmit {
            local: addr("192.0.2.2:50000"),
            remote: addr("198.51.100.7:443"),
        };
        probes.queue(
            TCP_RETRANSMIT,
            ProbeReading::Retransmits {
                events: vec![segment; 3],
                lost: 0,
            },
        );
        tick(&mut m, &clock);
        assert_eq!(retrans(&emitter, "api.example.com", "max"), Some(3.0));
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn lost_events_are_a_warning_for_the_interval() {
        let probes = FakeProbeHost::default();
        let (mut m, clock, _emitter) = started("", &probes);
        probes.queue(
            TCP_RETRANSMIT,
            ProbeReading::Retransmits {
                events: Vec::new(),
                lost: 7,
            },
        );
        tick(&mut m, &clock);
        let ModuleHealth::Degraded(why) = m.health() else {
            panic!("expected a warning, got {:?}", m.health());
        };
        assert!(why.contains("7 events lost"), "{why}");
        tick(&mut m, &clock);
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn a_retransmit_probe_that_cannot_load_is_silent() {
        let probes = FakeProbeHost::default();
        probes.refuse(TCP_RETRANSMIT, ProbeError::Unavailable("no eBPF".into()));
        let (mut m, clock, _emitter) = started("", &probes);
        tick(&mut m, &clock);
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn with_hosts_and_sched_off_no_privilege_is_declared() {
        let mut m = module();
        m.configure(&ConfigDoc::new("[modules.kperf]\nhosts = false\n"))
            .unwrap();
        assert!(m.manifest().needs.privileges.is_empty());
    }
}

mod details {
    use super::*;

    #[test]
    fn details_name_sources_probes_and_the_last_tick() {
        let probes = FakeProbeHost::default();
        probes.refuse(RUNQLAT, ProbeError::Unavailable("no BTF".into()));
        let (mut m, clock, emitter) = started(SCHED_LOG, &probes);
        let before = m.details().unwrap();
        assert!(before.get("last_tick_ms").is_none(), "{before}");
        assert_eq!(before["running"], true);
        assert_eq!(before["sections"]["sched"], "log");
        assert_eq!(before["runq_scope"], "scribed");
        assert_eq!(
            before["probes"]["runqlat"],
            "failed: probe unavailable: no BTF"
        );
        assert_eq!(before["probes"]["tcp_retransmit"], "loaded");
        assert_eq!(before["sources"]["retrans"], "tcp_retransmit probe");

        tick(&mut m, &clock);
        let after = m.details().unwrap();
        assert_eq!(
            after["samples_last_tick"],
            emitter.metrics().len() as u64,
            "{after}"
        );
        assert_eq!(after["hosts_last_tick"], 0);
        assert!(after["last_tick_ms"].as_u64().unwrap() > 0);

        m.pause();
        let paused = m.details().unwrap();
        assert_eq!(paused["running"], false);
        assert_eq!(paused["probes"]["tcp_retransmit"], "off");
    }

    #[test]
    fn without_a_probe_host_the_probes_are_not_on_this_system() {
        let mut m = module();
        m.configure(&ConfigDoc::new(SCHED_LOG)).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, _emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        let d = m.details().unwrap();
        assert_eq!(d["probes"]["runqlat"], "not on this system");
        assert_eq!(d["sources"]["counters"], "ok");
    }
}
