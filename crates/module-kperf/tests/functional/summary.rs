//! Step 11 (spec 12.4): the summary counters, the summary live view and logging them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use scribe_core::{Clock, MetricSample};
use scribe_module_api::{ConfigDoc, Live, Module, Source};
use scribe_module_kperf::summary::{live, summary, SUMMARY};
use scribe_module_kperf::{CpuTimes, KperfModule, Sample, Snapshot};
use scribe_test_support::{module_context, FakeClock, RecordingEmitter};

fn s(name: &'static str, labels: &[(&'static str, &str)], value: f64) -> Sample {
    Sample {
        name,
        labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        value,
    }
}

fn counter(out: &[Sample], section: &str, counter: &str) -> Option<f64> {
    out.iter()
        .find(|x| {
            x.labels
                .iter()
                .any(|(k, v)| *k == "section" && v == section)
                && x.labels
                    .iter()
                    .any(|(k, v)| *k == "counter" && v == counter)
        })
        .map(|x| x.value)
}

#[test]
fn each_section_gives_its_three_counters_from_the_samples_it_already_has() {
    let samples = vec![
        s("kperf.cpu_util", &[], 12.5),
        s("kperf.ipc", &[], 1.4),
        s("kperf.cache_miss_ratio", &[], 0.03),
        s("kperf.runq_latency_us", &[("stat", "p99")], 2_048.0),
        s("kperf.ctx_switches", &[], 900.0),
        s("kperf.execs", &[], 3.0),
        s("kperf.syscalls", &[], 5_000.0),
        s("kperf.syscalls", &[("syscall", "read")], 2_000.0),
        s("kperf.syscalls", &[("syscall", "(other)")], 2_500.0),
        s("kperf.syscalls", &[("program", "nginx")], 4_000.0),
        s("kperf.syscall_error_ratio", &[], 0.02),
        s(
            "kperf.disk_iops",
            &[("disk", "sda"), ("dir", "read")],
            100.0,
        ),
        s(
            "kperf.disk_iops",
            &[("disk", "sdb"), ("dir", "write")],
            50.0,
        ),
        s(
            "kperf.io_latency_ms",
            &[("disk", "sda"), ("stat", "avg")],
            0.4,
        ),
        s(
            "kperf.io_latency_ms",
            &[("disk", "sdb"), ("stat", "avg")],
            1.5,
        ),
        s("kperf.tcp_retrans_ratio", &[], 0.004),
        s("kperf.mem_available_mb", &[], 8_192.0),
        s("kperf.page_faults", &[("kind", "major")], 7.0),
        s(
            "kperf.tracepoint",
            &[("tracepoint", "sched:sched_switch")],
            800.0,
        ),
        s("kperf.tracepoint", &[("tracepoint", "skb:kfree_skb")], 20.0),
    ];
    let all = [
        "cpu",
        "sched",
        "syscalls",
        "fs",
        "disk",
        "net",
        "mem",
        "tracepoints",
    ];
    let out = summary(&samples, &all);
    assert!(out.iter().all(|x| x.name == SUMMARY));
    assert_eq!(counter(&out, "cpu", "cpu_pct"), Some(12.5));
    assert_eq!(counter(&out, "cpu", "cache_miss_pct"), Some(3.0));
    assert_eq!(counter(&out, "sched", "runq_p99_ms"), Some(2.048));
    assert_eq!(counter(&out, "syscalls", "error_pct"), Some(2.0));
    let top: Vec<_> = out
        .iter()
        .filter(|x| x.labels.iter().any(|(_, v)| v == "top_syscall"))
        .collect();
    assert_eq!(top.len(), 1);
    assert!(
        top[0].labels.contains(&("name", "read".into())),
        "(other) is never the top one"
    );
    assert_eq!(
        counter(&out, "disk", "iops"),
        Some(150.0),
        "summed over disks and directions"
    );
    assert_eq!(
        counter(&out, "disk", "io_p99_ms"),
        Some(1.5),
        "the slowest disk without the probe"
    );
    assert_eq!(
        counter(&out, "disk", "mb"),
        None,
        "no source: missing, not zero"
    );
    assert_eq!(counter(&out, "net", "retrans_pct"), Some(0.4));
    assert_eq!(counter(&out, "mem", "major_faults"), Some(7.0));
    assert_eq!(counter(&out, "fs", "opens"), None);
    let tps: Vec<_> = out
        .iter()
        .filter(|x| {
            x.labels
                .iter()
                .any(|(k, v)| *k == "section" && v == "tracepoints")
        })
        .collect();
    assert_eq!(tps.len(), 2);
    // Only the sections asked for.
    assert!(summary(&samples, &["mem"])
        .iter()
        .all(|x| x.labels.contains(&("section", "mem".into()))));
}

#[test]
fn the_probe_p99_wins_and_connect_times_are_the_count_weighted_middle() {
    let samples = vec![
        s("kperf.io_latency_ms", &[("stat", "p99")], 9.0),
        s(
            "kperf.io_latency_ms",
            &[("disk", "sda"), ("stat", "avg")],
            1.0,
        ),
        // 10 connections at 20 ms, one at 300 ms: the middle is 20.
        s(
            "kperf.connect_rtt_ms",
            &[("host", "example.com"), ("stat", "p50")],
            20.0,
        ),
        s(
            "kperf.connect_rtt_ms",
            &[("host", "example.com"), ("stat", "count")],
            10.0,
        ),
        s(
            "kperf.connect_rtt_ms",
            &[("host", "example.net"), ("stat", "p50")],
            300.0,
        ),
        s(
            "kperf.connect_rtt_ms",
            &[("host", "example.net"), ("stat", "count")],
            1.0,
        ),
        s(
            "kperf.dns_ms",
            &[("resolver", "192.0.2.53"), ("stat", "p90")],
            40.0,
        ),
        s(
            "kperf.dns_ms",
            &[("resolver", "198.51.100.53"), ("stat", "p90")],
            90.0,
        ),
    ];
    let out = summary(&samples, &["disk", "net"]);
    assert_eq!(counter(&out, "disk", "io_p99_ms"), Some(9.0));
    assert_eq!(counter(&out, "net", "connect_p50_ms"), Some(20.0));
    assert_eq!(
        counter(&out, "net", "dns_p90_ms"),
        Some(90.0),
        "the slowest resolver"
    );
}

#[test]
fn a_live_summary_adds_how_full_busy_and_failing() {
    let iface = |name, iface, dir, v| s(name, &[("iface", iface), ("dir", dir)], v);
    let samples = [
        s("kperf.cpu_pressure", &[], 12.0),
        s("kperf.disk_util", &[("disk", "sda")], 9.0),
        s("kperf.disk_util", &[("disk", "sdb")], 70.0),
        s("kperf.if_bytes_in", &[("iface", "eth0")], 100.0),
        s("kperf.if_bytes_in", &[("iface", "eth1")], 50.0),
        iface("kperf.if_errors", "eth0", "in", 1.0),
        iface("kperf.if_drops", "eth0", "out", 2.0),
        iface("kperf.if_errors", "eth1", "in", 2.5),
        s("kperf.tcp_timeouts", &[], 0.4),
    ];
    let out = live(&samples, &["sched", "disk", "net"]);
    assert_eq!(counter(&out, "sched", "pressure_pct"), Some(12.0));
    assert_eq!(counter(&out, "disk", "busy_pct"), Some(70.0), "the busiest");
    assert_eq!(counter(&out, "net", "bytes_in"), Some(150.0));
    assert_eq!(counter(&out, "net", "if_errors"), Some(3.0), "eth0's, both");
    assert_eq!(counter(&out, "net", "timeouts"), Some(0.4));
    assert_eq!(counter(&out, "net", "connect_fails"), None, "no source");
    assert_eq!(
        live(&samples, &["disk"]).len(),
        1,
        "sections asked for only"
    );
}

#[test]
fn details_carry_the_limits_in_effect() {
    let (m, _, _) = module("[modules.kperf.health]\ncpu_pressure = 0\ndns_p90_ms = 250\n");
    let limits = &m.details().unwrap()["limits"];
    assert_eq!(limits["net.dns_p90_ms"], 250.0);
    assert_eq!(limits["net.retrans_pct"], 5.0);
    assert!(limits.get("sched.pressure_pct").is_none(), "off: {limits}");
    let (m, _, _) = module("[modules.kperf.health]\nenabled = false\n");
    assert_eq!(m.details().unwrap()["limits"], serde_json::json!({}));
}

/// A reader whose CPU is a quarter busy from one reading to the next.
fn module(config: &str) -> (KperfModule, FakeClock, Arc<RecordingEmitter>) {
    let ticks = Arc::new(AtomicU64::new(0));
    let mut m = KperfModule::with_reader(Box::new(move || {
        let t = ticks.fetch_add(400, Ordering::Relaxed);
        Snapshot {
            tcp_out_segs: Some(t * 10),
            cpu: Some(CpuTimes {
                busy: t / 4,
                total: t,
            }),
            ..Snapshot::default()
        }
    }));
    m.configure(&ConfigDoc::new(config)).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    (m, clock, emitter)
}

fn summary_of(samples: &[MetricSample], section: &str, counter: &str) -> Option<f64> {
    samples
        .iter()
        .find(|x| {
            x.name == SUMMARY
                && x.labels.get("section").map(String::as_str) == Some(section)
                && x.labels.get("counter").map(String::as_str) == Some(counter)
        })
        .map(|x| x.value)
}

#[test]
fn the_summary_view_shows_every_section_that_is_not_off_and_names_the_off_ones() {
    let (mut m, clock, _) = module("");
    let views = vec!["summary".to_owned()];
    let first = m.frame(1, &views, clock.now()).unwrap();
    assert!(first.samples.is_empty(), "rates from the next frame");
    assert!(first
        .notes
        .contains(&"sections off: fs, syscalls, tracepoints".to_owned()));
    clock.advance(Duration::from_secs(1));
    let frame = m.frame(1, &views, clock.now()).unwrap();
    assert_eq!(
        summary_of(&frame.samples, "cpu", "cpu_pct"),
        Some(25.0),
        "cpu on demand"
    );
    assert!(frame.samples.iter().all(|x| x.name == SUMMARY));
    // 5 sections that aren't off, 3 counters each, and the live ones of sched, disk and net.
    assert_eq!(m.series(&views), Ok(15 + 7));
}

#[test]
fn logging_stores_the_counters_of_demand_sections_only() {
    let (mut m, clock, emitter) = module("");
    for _ in 0..2 {
        clock.advance(Duration::from_secs(60));
        m.tick(clock.now());
    }
    let metrics = emitter.metrics();
    assert_eq!(summary_of(&metrics, "cpu", "cpu_pct"), Some(25.0));
    assert_eq!(
        summary_of(&metrics, "net", "retrans_pct"),
        None,
        "net is logged in full already"
    );
    assert_eq!(
        m.effective_config().unwrap()["summary"].as_str(),
        Some("log")
    );

    let (mut off, clock, emitter) = module("[modules.kperf]\nsummary = \"off\"\n");
    for _ in 0..2 {
        clock.advance(Duration::from_secs(60));
        off.tick(clock.now());
    }
    assert!(emitter.metrics().iter().all(|x| x.name != SUMMARY));
}

#[test]
fn summary_takes_only_log_or_off() {
    let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
    let err = m
        .configure(&ConfigDoc::new("[modules.kperf]\nsummary = \"demand\"\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("expected `log` or `off`"), "{err}");
}

#[test]
fn a_section_view_adds_the_last_intervals_values_only_when_asked() {
    use scribe_module_kperf::available::INTERVAL_VIEW;
    use scribe_module_kperf::quality::CONNECT_RTT;
    let (mut m, clock, _) = module("");
    assert_eq!(m.details().unwrap()["interval_done"], false);
    let mut seen = scribe_test_support::flow("192.0.2.10:443")
        .tls()
        .host("api.example.com")
        .observe();
    seen.handshake = Some(Duration::from_millis(18));
    m.flow_hook()
        .unwrap()
        .on_flow(&scribe_module_api::FlowContext::of(&seen));
    clock.advance(Duration::from_secs(60));
    m.tick(clock.now());
    assert_eq!(m.details().unwrap()["interval_done"], true);
    let has = |m: &mut KperfModule, views: &[&str]| {
        let views: Vec<String> = views.iter().map(|v| (*v).to_owned()).collect();
        let frame = m.frame(1, &views, clock.now()).unwrap();
        frame.samples.iter().any(|s| s.name == CONNECT_RTT)
    };
    assert!(has(&mut m, &["net", INTERVAL_VIEW]));
    assert!(!has(&mut m, &["net"]), "scribe kperf live and captures");
    assert!(!has(&mut m, &["cpu", INTERVAL_VIEW]), "another section's");
    assert!(
        m.series(&["net".to_owned(), INTERVAL_VIEW.to_owned()])
            .is_err(),
        "a capture can't ask for it"
    );
}

#[test]
fn the_details_name_the_metrics_this_system_gives() {
    let metrics = |m: KperfModule| m.details().unwrap()["metrics"].clone();
    let has = |v: &serde_json::Value, section: &str, name: &str| {
        v[section].as_array().unwrap().iter().any(|m| m == name)
    };
    let mac = metrics(module("").0.as_macos());
    assert!(has(&mac, "net", "tcp_retrans_ratio") && has(&mac, "net", "connect_rtt_ms"));
    for (section, name) in [
        ("net", "tcp_resets_out"),
        ("net", "srtt_ms"),
        ("sched", "cpu_pressure"),
        ("mem", "mem_pressure"),
        ("cpu", "ipc"),
    ] {
        assert!(!has(&mac, section, name), "macOS has no {name}");
    }
    let linux = metrics(module("[modules.kperf]\nperf = true\n").0.as_linux());
    for (section, name) in [
        ("sched", "cpu_pressure"),
        ("cpu", "ipc"),
        ("disk", "disk_util"),
        ("syscalls", "syscalls"),
    ] {
        assert!(has(&linux, section, name), "Linux has {name}");
    }
}
