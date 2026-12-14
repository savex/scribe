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
