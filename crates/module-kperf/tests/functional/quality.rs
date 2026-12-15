//! Tier 2 aggregation: statistics, the host cap and `(other)`, program labels.

use std::time::Duration;

use scribe_module_kperf::quality::{Quality, CONNECT_RTT, DNS, MAX_VALUES, OTHER};
use scribe_module_kperf::Sample;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// `stat` → value for one metric and key label.
fn stats(s: &[Sample], name: &str, key: (&str, &str)) -> Vec<(String, f64)> {
    s.iter()
        .filter(|x| x.name == name && x.labels.iter().any(|(k, v)| *k == key.0 && v == key.1))
        .map(|x| {
            let stat = x.labels.iter().find(|(k, _)| *k == "stat").unwrap();
            (stat.1.clone(), x.value)
        })
        .collect()
}

fn st(pairs: &[(&str, f64)]) -> Vec<(String, f64)> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

#[test]
fn each_host_gets_count_p50_p90_and_max() {
    let mut q = Quality::default();
    for n in 1..=10 {
        q.connect("api.example.com".into(), None, ms(n * 10));
    }
    q.dns("192.0.2.53".into(), ms(8));
    q.dns("192.0.2.53".into(), ms(12));
    let s = q.drain(20);
    assert_eq!(
        stats(&s, CONNECT_RTT, ("host", "api.example.com")),
        st(&[
            ("count", 10.0),
            ("p50", 50.0),
            ("p90", 90.0),
            ("max", 100.0)
        ])
    );
    assert_eq!(
        stats(&s, DNS, ("resolver", "192.0.2.53")),
        st(&[("count", 2.0), ("p50", 8.0), ("p90", 12.0), ("max", 12.0)])
    );
    assert_eq!(s.len(), 8);
    assert!(q.drain(20).is_empty(), "each interval starts empty");
}

#[test]
fn hosts_past_the_cap_are_reported_as_other() {
    let mut q = Quality::default();
    for (host, n) in [
        ("a.example.com", 3),
        ("b.example.com", 5),
        ("c.example.com", 1),
        ("d.example.com", 3),
    ] {
        for _ in 0..n {
            q.connect(host.into(), None, ms(n));
        }
    }
    let s = q.drain(2);
    let hosts: Vec<&str> = s
        .iter()
        .filter(|x| x.labels.iter().any(|(k, v)| *k == "stat" && v == "count"))
        .map(|x| x.labels[0].1.as_str())
        .collect();
    // By count, ties by name: b (5), a (3); d (3) and c (1) go to (other).
    assert_eq!(hosts, ["b.example.com", "a.example.com", OTHER]);
    assert_eq!(
        stats(&s, CONNECT_RTT, ("host", OTHER)),
        st(&[("count", 4.0), ("p50", 3.0), ("p90", 3.0), ("max", 3.0)])
    );
}

#[test]
fn with_programs_the_key_is_host_and_program() {
    let mut q = Quality::default();
    q.connect(
        "api.example.com".into(),
        Some("/usr/bin/curl".into()),
        ms(5),
    );
    q.connect(
        "api.example.com".into(),
        Some("/usr/bin/wget".into()),
        ms(7),
    );
    let s = q.drain(20);
    let programs: Vec<&str> = s
        .iter()
        .filter(|x| x.labels.iter().any(|(k, v)| *k == "stat" && v == "max"))
        .map(|x| {
            x.labels
                .iter()
                .find(|(k, _)| *k == "process")
                .unwrap()
                .1
                .as_str()
        })
        .collect();
    assert_eq!(programs, ["/usr/bin/curl", "/usr/bin/wget"]);
}

#[test]
fn count_and_max_see_every_timing_past_the_kept_ones() {
    let mut q = Quality::default();
    for _ in 0..MAX_VALUES + 10 {
        q.connect("busy.example.net".into(), None, ms(1));
    }
    q.connect("busy.example.net".into(), None, ms(900));
    let s = q.drain(20);
    let got = stats(&s, CONNECT_RTT, ("host", "busy.example.net"));
    assert_eq!(got[0], ("count".into(), (MAX_VALUES + 11) as f64));
    assert_eq!(got[3], ("max".into(), 900.0));
}
