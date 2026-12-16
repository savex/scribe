//! Rates and gauges from two readings.

use std::time::Duration;

use scribe_module_kperf::{samples, select_interfaces, Interface, Sample, Snapshot, Wanted};

const ALL: Wanted = Wanted {
    net: true,
    sched: true,
    cpu: true,
    mem: true,
    disk: true,
    fs: true,
    syscalls: true,
    tracepoints: true,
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
        ..Snapshot::default()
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
        ..Wanted::default()
    };
    let s = samples(&before(), &before(), Duration::from_secs(60), net_only);
    assert!(find(&s, "kperf.load", &[]).is_none());
    assert!(find(&s, "kperf.tcp_out_segs", &[]).is_some());
    let sched_only = Wanted {
        sched: true,
        ..Wanted::default()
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

mod system {
    use super::*;
    use scribe_module_kperf::{select_disks, CpuTimes, Disk, Memory};

    fn disk(name: &str, reads: u64, writes: u64) -> Disk {
        Disk {
            name: name.into(),
            reads,
            writes,
            read_bytes: reads * 4_096,
            write_bytes: writes * 8_192,
            busy_ms: Some(reads + writes),
            io_time_us: Some((reads + writes) * 500),
        }
    }

    fn reading(busy: u64, faults: u64, reads: u64) -> Snapshot {
        Snapshot {
            cpu: Some(CpuTimes {
                busy,
                total: 10_000 + busy,
            }),
            mem: Memory {
                minor_faults: Some(faults),
                major_faults: Some(faults / 100),
                swap_in: Some(10),
                swap_out: Some(20),
                pressure: Some(1.5),
                available: Some(2 << 30),
            },
            disks: vec![disk("sda", reads, reads / 2)],
            ..Snapshot::default()
        }
    }

    #[test]
    fn cpu_memory_and_disks_become_rates_and_shares() {
        let s = samples(
            &reading(1_000, 60_000, 1_000),
            &reading(4_000, 120_000, 7_000),
            Duration::from_secs(60),
            ALL,
        );
        // 3,000 busy ticks of 3,000 more in all.
        assert_eq!(find(&s, "kperf.cpu_util", &[]).unwrap().value, 100.0);
        assert_eq!(
            find(&s, "kperf.page_faults", &[("kind", "minor")])
                .unwrap()
                .value,
            1_000.0
        );
        assert_eq!(
            find(&s, "kperf.page_faults", &[("kind", "major")])
                .unwrap()
                .value,
            10.0
        );
        assert_eq!(find(&s, "kperf.swap_in", &[]).unwrap().value, 0.0);
        assert_eq!(find(&s, "kperf.mem_pressure", &[]).unwrap().value, 1.5);
        assert_eq!(
            find(&s, "kperf.mem_available_mb", &[]).unwrap().value,
            2_048.0
        );
        let sda = |name, labels: &[(&str, &str)]| {
            let mut l = vec![("disk", "sda")];
            l.extend_from_slice(labels);
            find(&s, name, &l).unwrap().value
        };
        // 6,000 reads and 3,000 writes in 60 s.
        assert_eq!(sda("kperf.disk_iops", &[("dir", "read")]), 100.0);
        assert_eq!(sda("kperf.disk_iops", &[("dir", "write")]), 50.0);
        let mb = sda("kperf.disk_mb", &[("dir", "read")]);
        assert!(
            (mb - 6_000.0 * 4_096.0 / 1_048_576.0 / 60.0).abs() < 1e-9,
            "{mb}"
        );
        // 9,000 ms busy in 60 s.
        assert_eq!(sda("kperf.disk_util", &[]), 15.0);
        assert_eq!(sda("kperf.io_latency_ms", &[("stat", "avg")]), 0.5);
    }

    #[test]
    fn each_section_brings_its_own() {
        let (a, b) = (reading(1_000, 60_000, 10), reading(2_000, 61_000, 20));
        let names = |w: Wanted| -> Vec<&'static str> {
            let mut n: Vec<_> = samples(&a, &b, Duration::from_secs(10), w)
                .iter()
                .map(|s| s.name)
                .collect();
            n.dedup();
            n
        };
        let only = |f: fn(&mut Wanted)| {
            let mut w = Wanted::default();
            f(&mut w);
            w
        };
        assert_eq!(names(only(|w| w.cpu = true)), ["kperf.cpu_util"]);
        assert!(names(only(|w| w.mem = true)).iter().all(|n| [
            "kperf.page_faults",
            "kperf.swap_in",
            "kperf.swap_out",
            "kperf.mem_pressure",
            "kperf.mem_available_mb"
        ]
        .contains(n)));
        assert!(names(only(|w| w.disk = true))
            .iter()
            .all(|n| n.starts_with("kperf.disk_") || *n == "kperf.io_latency_ms"));
        assert!(names(Wanted::default()).is_empty());
    }

    #[test]
    fn a_disk_counter_going_back_or_a_new_disk_gives_nothing_for_it() {
        let a = reading(0, 0, 100);
        let mut b = reading(0, 0, 50);
        b.disks.push(disk("sdb", 10, 10));
        let s = samples(&a, &b, Duration::from_secs(10), ALL);
        assert!(
            find(&s, "kperf.disk_iops", &[("disk", "sdb"), ("dir", "read")]).is_none(),
            "first seen"
        );
        assert!(
            find(&s, "kperf.disk_iops", &[("disk", "sda"), ("dir", "read")]).is_none(),
            "went back"
        );
        // No operations: no average time, still the rates.
        let idle = samples(&a, &a, Duration::from_secs(10), ALL);
        assert!(find(
            &idle,
            "kperf.io_latency_ms",
            &[("disk", "sda"), ("stat", "avg")]
        )
        .is_none());
        assert_eq!(
            find(
                &idle,
                "kperf.disk_iops",
                &[("disk", "sda"), ("dir", "read")]
            )
            .unwrap()
            .value,
            0.0
        );
    }

    #[test]
    fn disks_are_capped_by_name_and_unused_ones_left_out() {
        let disks = vec![
            disk("sdc", 1, 0),
            disk("sda", 1, 0),
            disk("sdb", 0, 0),
            disk("sda", 2, 0),
        ];
        let kept = select_disks(disks, 2);
        let names: Vec<&str> = kept.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["sda", "sdc"]);
    }
}

#[test]
fn fs_reports_the_page_cache_waiting_to_be_written() {
    use scribe_module_kperf::FileCache;
    let snap = |dirty| Snapshot {
        file_cache: FileCache {
            dirty: Some(dirty),
            writeback: None,
        },
        ..Snapshot::default()
    };
    let fs = Wanted {
        fs: true,
        ..Wanted::default()
    };
    let out = samples(&snap(0), &snap(3 << 20), Duration::from_secs(60), fs);
    let dirty: Vec<_> = out.iter().filter(|s| s.name == "kperf.dirty_mb").collect();
    assert_eq!(dirty.len(), 1);
    assert_eq!(dirty[0].value, 3.0);
    assert!(out.iter().all(|s| s.name != "kperf.writeback_mb"));
}
