//! Rates and gauges from two readings.

use std::time::Duration;

use scribe_module_kperf::{samples, select_interfaces, Interface, Sample, Snapshot, Wanted};

const ALL: Wanted = Wanted {
    net: true,
    sched: true,
};

fn iface(name: &str, bytes_in: u64, bytes_out: u64) -> Interface {
    Interface {
        name: name.into(),
        bytes_in,
        bytes_out,
        drops_out: Some(0),
        ..Interface::default()
    }
}

fn find<'a>(s: &'a [Sample], name: &str, labels: &[(&str, &str)]) -> Option<&'a Sample> {
    s.iter().find(|x| {
        x.name == name
            && x.labels.len() == labels.len()
            && labels
                .iter()
                .all(|(k, v)| x.labels.iter().any(|(k2, v2)| k2 == k && v2 == v))
    })
}

fn before() -> Snapshot {
    Snapshot {
        tcp_out_segs: Some(10_000),
        tcp_retrans_segs: Some(100),
        tcp_connect_fails: Some(5),
        tcp_resets_out: Some(1),
        tcp_timeouts: Some(2),
        udp_rcvbuf_errors: Some(0),
        interfaces: vec![iface("en0", 1_000, 2_000)],
        load: Some(0.4),
        cpu_pressure: None,
    }
}

#[test]
fn counters_become_rates_per_second_and_gauges_are_kept() {
    let mut after = before();
    after.tcp_out_segs = Some(16_000);
    after.tcp_retrans_segs = Some(160);
    after.tcp_connect_fails = Some(11);
    after.interfaces = vec![iface("en0", 61_000, 2_600)];
    after.load = Some(1.5);
    let s = samples(&before(), &after, Duration::from_secs(60), ALL);
    let v = |name, labels: &[(&str, &str)]| find(&s, name, labels).map(|x| x.value);
    assert_eq!(v("kperf.tcp_out_segs", &[]), Some(100.0));
    assert_eq!(v("kperf.tcp_retrans_segs", &[]), Some(1.0));
    assert_eq!(v("kperf.tcp_retrans_ratio", &[]), Some(0.01));
    assert_eq!(v("kperf.tcp_connect_fails", &[]), Some(0.1));
    assert_eq!(v("kperf.tcp_resets_out", &[]), Some(0.0));
    assert_eq!(v("kperf.if_bytes_in", &[("iface", "en0")]), Some(1_000.0));
    assert_eq!(v("kperf.if_bytes_out", &[("iface", "en0")]), Some(10.0));
    assert_eq!(
        v("kperf.if_errors", &[("iface", "en0"), ("dir", "in")]),
        Some(0.0)
    );
    assert_eq!(
        v("kperf.if_drops", &[("iface", "en0"), ("dir", "out")]),
        Some(0.0)
    );
    assert_eq!(v("kperf.load", &[]), Some(1.5));
    assert_eq!(v("kperf.cpu_pressure", &[]), None, "not on this system");
}

#[test]
fn a_counter_going_back_skips_one_sample() {
    let mut after = before();
    after.tcp_out_segs = Some(50); // reset, or a 32-bit counter that wrapped
    let s = samples(&before(), &after, Duration::from_secs(60), ALL);
    assert!(find(&s, "kperf.tcp_out_segs", &[]).is_none());
    assert!(find(&s, "kperf.tcp_retrans_ratio", &[]).is_none());
    assert!(
        find(&s, "kperf.tcp_retrans_segs", &[]).is_some(),
        "others still count"
    );
}

#[test]
fn no_segments_sent_gives_no_ratio_and_a_new_interface_waits_a_turn() {
    let mut after = before();
    after.interfaces.push(iface("en1", 5, 5));
    let s = samples(&before(), &after, Duration::from_secs(60), ALL);
    assert!(find(&s, "kperf.tcp_retrans_ratio", &[]).is_none());
    assert!(!s.iter().any(|x| x.labels.iter().any(|(_, v)| v == "en1")));
}

#[test]
fn sections_choose_what_is_reported() {
    let net_only = Wanted {
        net: true,
        sched: false,
    };
    let s = samples(&before(), &before(), Duration::from_secs(60), net_only);
    assert!(find(&s, "kperf.load", &[]).is_none());
    assert!(find(&s, "kperf.tcp_out_segs", &[]).is_some());
    let sched_only = Wanted {
        net: false,
        sched: true,
    };
    let s = samples(&before(), &before(), Duration::from_secs(60), sched_only);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].name, "kperf.load");
}

#[test]
fn no_time_passed_gives_no_rates() {
    let s = samples(&before(), &before(), Duration::ZERO, ALL);
    assert!(s
        .iter()
        .all(|x| x.name == "kperf.load" || x.name == "kperf.tcp_retrans_ratio"));
}

#[test]
fn interfaces_are_capped_by_name_and_idle_ones_left_out() {
    let list = vec![
        iface("en2", 1, 0),
        iface("utun0", 0, 0),
        iface("en0", 5, 5),
        iface("en1", 0, 9),
    ];
    let names: Vec<String> = select_interfaces(list, 2)
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert_eq!(names, ["en0", "en1"]);
}
