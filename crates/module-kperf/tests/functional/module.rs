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
    let mut m = KperfModule::with_reader(Box::new(Snapshot::default)).as_linux();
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
    let allow = t["tracepoints"]["allow"].as_array().unwrap();
    assert_eq!(allow.len(), 3, "the default allowlist: {allow:?}");
}

/// `syscalls`, `fs` and `tracepoints` count with kernel probes: off unless the system is Linux.
#[test]
fn probe_only_sections_need_linux() {
    let config = |m: &mut KperfModule, text: &str| m.configure(&ConfigDoc::new(text));
    for section in ["syscalls", "fs", "tracepoints"] {
        let text = format!("[modules.kperf.sections]\n{section} = \"demand\"\n");
        let mut linux = KperfModule::with_reader(Box::new(Snapshot::default)).as_linux();
        assert!(config(&mut linux, &text).is_ok(), "{section} on Linux");
        let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
        if cfg!(not(target_os = "linux")) {
            let err = config(&mut m, &text).unwrap_err().to_string();
            assert!(err.contains("only on Linux"), "{section}: {err}");
        }
    }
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
    // Sections cpu, mem and disk (step 9).
    let cpu = s.cpu.expect("CPU time");
    assert!(cpu.total > 0 && cpu.busy <= cpu.total, "{cpu:?}");
    assert!(s.mem.available.is_some_and(|a| a > 0), "{:?}", s.mem);
    assert!(s.mem.minor_faults.is_some_and(|f| f > 0), "{:?}", s.mem);
    assert!(s.mem.major_faults.is_some(), "{:?}", s.mem);
    if cfg!(not(windows)) {
        assert!(
            s.mem.swap_in.is_some() && s.mem.swap_out.is_some(),
            "{:?}",
            s.mem
        );
    }
    assert!(
        s.disks.iter().any(|d| d.reads > 0 && d.read_bytes > 0),
        "a disk that was read: {:?}",
        s.disks
    );
    eprintln!("cpu {cpu:?}\nmem {:?}\ndisks {:?}", s.mem, s.disks);
}

mod hosts {
    use super::*;
    use scribe_module_api::{DnsTiming, FlowContext};
    use scribe_test_support::flow;

    fn connect(m: &KperfModule, dst: &str, sni: Option<&str>, handshake_ms: u64) {
        let mut b = flow(dst).tls();
        if let Some(name) = sni {
            b = b.host(&name.to_ascii_uppercase()); // lower-cased as scribe names hosts
        }
        let mut obs = b.observe();
        obs.handshake = Some(Duration::from_millis(handshake_ms));
        m.flow_hook().unwrap().on_flow(&FlowContext::of(&obs));
    }

    fn run(config: &str, feed: impl Fn(&KperfModule)) -> Vec<scribe_core::MetricSample> {
        let mut m = KperfModule::with_reader(Box::new(|| reading(1_000, 0.5)));
        configure(&mut m, config);
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        feed(&m);
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        emitter
            .metrics()
            .into_iter()
            .filter(|s| s.name == "kperf.connect_rtt_ms" || s.name == "kperf.dns_ms")
            .collect()
    }

    fn value(
        s: &[scribe_core::MetricSample],
        name: &str,
        key: (&str, &str),
        stat: &str,
    ) -> Option<f64> {
        s.iter()
            .find(|x| {
                x.name == name
                    && x.labels.get(key.0).map(String::as_str) == Some(key.1)
                    && x.labels.get("stat").map(String::as_str) == Some(stat)
            })
            .map(|x| x.value)
    }

    #[test]
    fn handshakes_and_dns_answers_are_reported_per_host_and_resolver() {
        let s = run("", |m| {
            connect(m, "192.0.2.10:443", Some("api.example.com"), 30);
            connect(m, "192.0.2.10:443", Some("api.example.com"), 50);
            connect(m, "198.51.100.7:8443", None, 90);
            m.flow_hook().unwrap().on_dns(&DnsTiming {
                resolver: "192.0.2.53".parse().unwrap(),
                rtt: Duration::from_millis(12),
            });
        });
        assert_eq!(
            value(
                &s,
                "kperf.connect_rtt_ms",
                ("host", "api.example.com"),
                "count"
            ),
            Some(2.0)
        );
        assert_eq!(
            value(
                &s,
                "kperf.connect_rtt_ms",
                ("host", "api.example.com"),
                "max"
            ),
            Some(50.0)
        );
        assert_eq!(
            value(&s, "kperf.connect_rtt_ms", ("host", "198.51.100.7"), "p50"),
            Some(90.0)
        );
        assert_eq!(
            value(&s, "kperf.dns_ms", ("resolver", "192.0.2.53"), "p90"),
            Some(12.0)
        );
        assert!(s.iter().all(|x| !x.labels.contains_key("process")));
    }

    #[test]
    fn hosts_off_or_net_not_logged_reports_no_hosts() {
        let feed = |m: &KperfModule| connect(m, "192.0.2.10:443", Some("api.example.com"), 30);
        assert!(run("[modules.kperf]\nhosts = false\n", feed).is_empty());
        assert!(run("[modules.kperf.sections]\nnet = \"demand\"\n", feed).is_empty());
    }

    #[test]
    fn flows_without_a_handshake_time_are_not_counted() {
        let s = run("", |m| {
            let obs = flow("192.0.2.10:443").observe();
            m.flow_hook().unwrap().on_flow(&FlowContext::of(&obs));
        });
        assert!(s.is_empty());
    }

    #[test]
    fn program_labels_and_the_cap_follow_the_config() {
        let s = run("[modules.kperf]\ntop_hosts = 1\nby_process = true\n", |m| {
            for (dst, n) in [("192.0.2.1:443", 2), ("192.0.2.2:443", 1)] {
                for _ in 0..n {
                    let mut obs = flow(dst).observe();
                    obs.event.process_path = Some("/usr/bin/curl".into());
                    obs.handshake = Some(Duration::from_millis(10));
                    m.flow_hook().unwrap().on_flow(&FlowContext::of(&obs));
                }
            }
        });
        let hosts: Vec<(&str, Option<&str>)> = s
            .iter()
            .filter(|x| x.labels["stat"] == "count")
            .map(|x| {
                (
                    x.labels["host"].as_str(),
                    x.labels.get("process").map(String::as_str),
                )
            })
            .collect();
        assert_eq!(
            hosts,
            [("192.0.2.1", Some("/usr/bin/curl")), ("(other)", None)]
        );
    }

    #[test]
    fn hibernation_drops_the_interval_so_far() {
        let mut m = KperfModule::with_reader(Box::new(|| reading(1_000, 0.5)));
        configure(&mut m, "");
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        connect(&m, "192.0.2.10:443", Some("api.example.com"), 30);
        m.pause();
        m.resume();
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        assert!(!emitter
            .metrics()
            .iter()
            .any(|s| s.name == "kperf.connect_rtt_ms"));
    }

    #[test]
    fn bad_top_hosts_is_refused() {
        let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
        for bad in ["0", "201"] {
            let text = format!("[modules.kperf]\ntop_hosts = {bad}\n");
            let err = m.configure(&ConfigDoc::new(&text)).unwrap_err().to_string();
            assert!(err.contains("top_hosts must be between 1 and 200"), "{err}");
        }
    }
}

/// Step 9: `cpu`, `mem` and `disk` are logged when their section says `log` (no perf needed for
/// CPU %), and shown live when it says `demand`.
mod system_sections {
    use super::*;
    use scribe_module_api::Live;
    use scribe_module_kperf::{CpuTimes, Disk, Memory};

    fn system(step: u64) -> Snapshot {
        Snapshot {
            cpu: Some(CpuTimes {
                busy: 1_000 * step,
                total: 4_000 * step,
            }),
            mem: Memory {
                major_faults: Some(60 * step),
                available: Some(1 << 30),
                ..Memory::default()
            },
            disks: vec![Disk {
                name: "nvme0n1".into(),
                reads: 600 * step,
                writes: 60 * step,
                ..Disk::default()
            }],
            ..Snapshot::default()
        }
    }

    fn ticked(config: &str) -> Vec<scribe_core::MetricSample> {
        let readings = Arc::new(Mutex::new(vec![system(1), system(2)]));
        let mut m = scripted(readings);
        configure(&mut m, config);
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        emitter.metrics()
    }

    #[test]
    fn logged_sections_are_written_each_interval() {
        let metrics = ticked(
            "[modules.kperf.sections]\nnet = \"off\"\ncpu = \"log\"\nmem = \"log\"\ndisk = \"log\"\n",
        );
        let get = |n: &str, label: Option<(&str, &str)>| {
            metrics
                .iter()
                .find(|s| {
                    s.name == n
                        && label.is_none_or(|(k, v)| s.labels.get(k).map(String::as_str) == Some(v))
                })
                .map(|s| s.value)
        };
        assert_eq!(get("kperf.cpu_util", None), Some(25.0));
        assert_eq!(get("kperf.page_faults", Some(("kind", "major"))), Some(1.0));
        assert_eq!(get("kperf.mem_available_mb", None), Some(1_024.0));
        assert_eq!(get("kperf.disk_iops", Some(("dir", "read"))), Some(10.0));
        assert_eq!(
            get("kperf.disk_iops", Some(("disk", "nvme0n1"))),
            Some(10.0)
        );
        assert!(get("kperf.tcp_out_segs", None).is_none(), "net is off");
    }

    #[test]
    fn demand_sections_are_shown_live_but_not_logged() {
        // Only their summary counters are stored (summary = "log", the default), and none with
        // summary = "off".
        let demand = ticked("[modules.kperf.sections]\nnet = \"off\"\n");
        assert!(!demand.is_empty());
        assert!(
            demand.iter().all(|s| s.name == "kperf.summary"),
            "{demand:?}"
        );
        assert!(ticked(
            "[modules.kperf]\nsummary = \"off\"\n[modules.kperf.sections]\nnet = \"off\"\n"
        )
        .is_empty());
        let readings = Arc::new(Mutex::new(vec![system(1), system(2), system(3)]));
        let mut m = scripted(readings);
        configure(&mut m, "");
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, _emitter) = module_context(&clock);
        m.start(ctx).unwrap(); // reads system(1)
        let views = ["mem".to_owned(), "disk".to_owned()];
        let now = scribe_core::Clock::now(&clock);
        assert!(
            m.frame(1, &views, now).unwrap().samples.is_empty(),
            "first frame"
        );
        clock.advance(Duration::from_secs(1));
        let frame = m.frame(1, &views, scribe_core::Clock::now(&clock)).unwrap();
        let names: std::collections::BTreeSet<&str> =
            frame.samples.iter().map(|s| &*s.name).collect();
        assert!(names.contains("kperf.disk_iops") && names.contains("kperf.mem_available_mb"));
        assert!(
            !names.contains("kperf.cpu_util"),
            "cpu not asked for: {names:?}"
        );
        assert!(
            !frame.notes.iter().any(|n| n.contains("perf = false")),
            "mem and disk need no perf: {:?}",
            frame.notes
        );
    }
}
