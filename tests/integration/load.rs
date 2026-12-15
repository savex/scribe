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
