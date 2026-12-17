//! INT-21: the load run's sensor, pipeline and measurements work together (a short run; the real
//! numbers come from `scribe-load` in release mode, `workfiles/load-test.md`).

use std::time::Duration;

use scribe_tests::load::{run, Options};

#[test]
fn a_short_load_run_stores_every_new_flow() {
    let report = run(&Options {
        rate: 200,
        duration: Duration::from_secs(1),
        hosts: 50,
        ..Options::default()
    })
    .unwrap();
    assert_eq!(report.sent.new_flows, 200);
    assert_eq!(report.lost_new_flows, 0, "{}", report.text());
    assert_eq!(report.stored_new_flows, 200);
    assert!(report.sent.dns_responses > 0 && report.sent.closes > 0);
    assert!(report.stored_hosts > 0 && report.stored_alerts > 0);
    if cfg!(unix) {
        assert!(report.peak_rss_mib.is_some() && report.cpu_percent.is_some());
    }
    assert!(report.text().contains("lost 0"));
}

#[test]
fn the_run_measurements_keep_a_fixed_size() {
    use scribe_tests::load::{LagHistogram, RssSamples};
    let mut lags = LagHistogram::new();
    assert_eq!(lags.percentile(0.5), None);
    for ms in [5, 1, 3, 2, 4] {
        lags.record(ms);
    }
    lags.record(90_000);
    assert_eq!(lags.percentile(0.0), Some(1));
    assert_eq!(lags.percentile(0.5), Some(4), "nearest rank of 6 samples");
    assert_eq!(
        lags.percentile(1.0),
        Some(90_000),
        "beyond the buckets: the exact maximum"
    );
    assert_eq!(lags.max(), Some(90_000));

    let tick = Duration::from_millis(250);
    let day = Duration::from_secs(86_400);
    let mut rss = RssSamples::new(day, tick);
    let ticks = (day.as_millis() / tick.as_millis()) as u32;
    for i in 0..ticks {
        rss.push(tick * i, if i < ticks / 2 { 10 } else { 20 });
    }
    assert!(rss.len() <= RssSamples::LIMIT && rss.len() > RssSamples::LIMIT * 9 / 10);
    assert_eq!(rss.median(Duration::ZERO, day / 4), Some(10));
    assert_eq!(rss.median(day * 3 / 4, day), Some(20));

    let mut short = RssSamples::new(Duration::from_secs(10), tick);
    for i in 0..40 {
        short.push(tick * i, 1);
    }
    assert_eq!(short.len(), 40, "short runs keep every sample");
}

#[test]
fn a_squeezed_run_stores_virtual_time_and_writes_samples() {
    let dir = scribe_test_support::tempdir().unwrap();
    let samples = dir.path().join("samples.csv");
    let data = dir.path().join("data");
    let report = run(&Options {
        rate: 20,
        duration: Duration::from_secs(10),
        hosts: 50,
        time_scale: 10,
        samples: Some(samples.clone()),
        sample_every: Duration::from_secs(2),
        data_dir: Some(data.clone()),
        ..Options::default()
    })
    .unwrap();
    assert_eq!(report.time_scale, 10);
    assert_eq!(report.rate, 200, "the real rate is the virtual one × 10");
    assert_eq!(report.sent.new_flows, 200);
    assert_eq!(report.lost_new_flows, 0, "{}", report.text());

    let db = rusqlite::Connection::open(data.join("events.db")).unwrap();
    let (first, last): (i64, i64) = db
        .query_row(
            "SELECT min(ts), max(ts) FROM events WHERE kind = 'flow'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let span = Duration::from_millis((last - first) as u64);
    assert!(
        span > Duration::from_secs(8),
        "1 s of real traffic spans about 10 s of stored time: {span:?}"
    );

    let text = std::fs::read_to_string(&samples).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("time_utc,virtual_h,rss_kib,heap_kib,heap_peak_kib,open_files,data_kib,spool_files")
    );
    let rows: Vec<&str> = lines.collect();
    assert!(
        // A row every 0.2 s real on a 250 ms tick, plus the last; a busy machine (the whole
        // suite in parallel) may manage only one periodic row in the 1 s run.
        rows.len() >= 2,
        "a periodic row and the last: {rows:?}"
    );
    assert!(rows.iter().all(|r| r.split(',').count() == 8));
}

/// `scribe-load --kperf` (kperf spec 12.5): kperf runs beside the load and logs only the sections
/// asked for.
#[test]
fn a_load_run_with_kperf_logs_its_sections() {
    let report = run(&Options {
        rate: 5,
        duration: Duration::from_secs(120),
        hosts: 20,
        time_scale: 60,
        kperf: Some(vec!["net".into()]),
        ..Options::default()
    })
    .unwrap();
    assert_eq!(report.lost_new_flows, 0, "{}", report.text());
    let kperf = report.kperf.as_ref().expect("kperf ran");
    assert!(kperf.metric_rows > 0, "{}", report.text());
    assert!(report.text().contains("kperf         net every 10 s: "));
}

#[test]
fn kperf_sections_are_checked() {
    use scribe_tests::load::kperf_config;
    let every = Duration::from_secs(10);
    let text = kperf_config(&["net".into(), "disk".into()], every).unwrap();
    assert!(text.contains("interval = \"10s\""), "{text}");
    assert!(text.contains("net = \"log\"") && text.contains("disk = \"log\""));
    assert!(text.contains("sched = \"off\"") && text.contains("syscalls = \"off\""));
    assert!(!kperf_config(&["default".into()], every)
        .unwrap()
        .contains("[modules.kperf.sections]"));
    let err = kperf_config(&["nett".into()], every)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown section \"nett\""), "{err}");
    assert!(kperf_config(&["default".into(), "net".into()], every).is_err());
}
