//! kperf's perf counters and drop reasons (kperf spec 2.4): the attr layout, group reads and
//! their scaling, the CPU list, drop-reason names and the per-CPU drop arrays.

use std::collections::BTreeMap;

use scribe_sensor_linux::perf::{
    add_group, attr, decode_group, denied, drop_counters, parse_cpu_list, reason_name, sum_drops,
    GroupRead, Scaled, ATTR_SIZE, DROPS_SIZE, DROP_OTHER, DROP_UNKNOWN, HARDWARE, SOFTWARE, STALLS,
};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn the_attr_counts_one_event_with_group_reads_and_no_sampling() {
    let a = attr(1, 3);
    assert_eq!(u32::from_ne_bytes(a[0..4].try_into().unwrap()), 1);
    assert_eq!(
        u32::from_ne_bytes(a[4..8].try_into().unwrap()),
        ATTR_SIZE as u32
    );
    assert_eq!(word(&a, 8), 3, "config");
    assert_eq!(word(&a, 16), 0, "no sample period");
    assert_eq!(word(&a, 24), 0, "no sample type");
    assert_eq!(word(&a, 32), 1 | 2 | 8, "enabled, running, group");
    assert_eq!(
        word(&a, 40),
        1 << 6,
        "only exclude_hv; enabled from the start"
    );
}

fn group_bytes(enabled: u64, running: u64, values: &[u64]) -> Vec<u8> {
    let mut b = Vec::new();
    for w in [values.len() as u64, enabled, running]
        .into_iter()
        .chain(values.iter().copied())
    {
        b.extend_from_slice(&w.to_ne_bytes());
    }
    b
}

#[test]
fn group_reads_decode_and_scale_to_the_enabled_time() {
    let read = decode_group(&group_bytes(1_000, 500, &[10, 20])).unwrap();
    assert_eq!(
        read,
        GroupRead {
            enabled: 1_000,
            running: 500,
            values: vec![10, 20]
        }
    );
    assert_eq!(Scaled::default().update(&read), Some(&[20u64, 40][..]));
    assert!(
        decode_group(&group_bytes(1, 1, &[1, 2])[..30]).is_none(),
        "short"
    );
    let rarely = GroupRead {
        enabled: 1_000,
        running: 99,
        values: vec![5],
    };
    assert_eq!(
        Scaled::default().update(&rarely),
        None,
        "ran under 10 % of the time"
    );
    let never_enabled = GroupRead {
        enabled: 0,
        running: 0,
        values: vec![0],
    };
    assert_eq!(Scaled::default().update(&never_enabled), Some(&[0u64][..]));
}

#[test]
fn each_span_is_scaled_by_its_own_running_time() {
    let at = |enabled, running, cycles, instructions| GroupRead {
        enabled,
        running,
        values: vec![cycles, instructions],
    };
    let mut s = Scaled::default();
    // A long history counted all the time at IPC 1.
    assert_eq!(
        s.update(&at(1_000, 1_000, 1_000_000, 1_000_000)),
        Some(&[1_000_000u64, 1_000_000][..])
    );
    // Then a span multiplexed half the time at IPC 2: the span alone is scaled by 2.
    let totals = s
        .update(&at(1_100, 1_050, 1_100_000, 1_200_000))
        .unwrap()
        .to_vec();
    assert_eq!(totals, [1_200_000, 1_400_000]);
    let ipc = (totals[1] - 1_000_000) as f64 / (totals[0] - 1_000_000) as f64;
    assert!(
        (ipc - 2.0).abs() < 1e-9,
        "the span's own IPC, not the history's: {ipc}"
    );
    // A span that ran under 10 % gives nothing and carries over into the next one.
    assert_eq!(s.update(&at(1_200, 1_055, 1_105_000, 1_210_000)), None);
    let totals = s
        .update(&at(1_300, 1_155, 1_205_000, 1_410_000))
        .unwrap()
        .to_vec();
    // 200 enabled, 105 running since the last accepted reading: 105,000 cycles x 200 / 105.
    assert_eq!(totals, [1_400_000, 1_800_000]);
}

#[test]
fn groups_sum_over_cpus_or_give_nothing() {
    let read = |a, b| Some(vec![a, b]);
    let mut out = BTreeMap::new();
    add_group(&mut out, SOFTWARE, &[read(5, 1), read(7, 2)]);
    assert_eq!(out["ctx_switches"], 12);
    assert_eq!(out["cpu_migrations"], 3);
    let mut partial = BTreeMap::new();
    add_group(&mut partial, HARDWARE[0], &[read(5, 1), None]);
    assert!(
        partial.is_empty(),
        "a CPU without a reading leaves the whole group out"
    );
}

#[test]
fn cpu_lists_and_refusals() {
    assert_eq!(parse_cpu_list("0-3,6,8-9\n"), [0, 1, 2, 3, 6, 8, 9]);
    assert_eq!(parse_cpu_list("0"), [0]);
    assert!(parse_cpu_list("").is_empty());
    assert!(parse_cpu_list("x-y").is_empty());
    assert!(denied(Some(3)).contains("kernel.perf_event_paranoid = 3"));
    assert!(denied(Some(3)).contains("sysctl kernel.perf_event_paranoid=2"));
    assert!(denied(Some(2)).contains("CAP_PERFMON"));
}

#[test]
fn drop_reasons_are_named_and_summed_over_cpus() {
    assert_eq!(reason_name("SKB_DROP_REASON_NO_SOCKET"), "no_socket");
    assert_eq!(reason_name("SKB_CONSUMED"), "skb_consumed");
    let mut region = vec![0u8; 2 * DROPS_SIZE];
    let mut put = |cpu: usize, slot: usize, n: u64| {
        let at = cpu * DROPS_SIZE + slot * 8;
        region[at..at + 8].copy_from_slice(&n.to_ne_bytes());
    };
    put(0, 2, 5);
    put(1, 2, 1);
    put(1, 77, 3);
    put(0, DROP_OTHER, 4);
    put(1, DROP_UNKNOWN, 9);
    let slots = sum_drops(&region);
    assert_eq!(slots[2], 6);
    let names = BTreeMap::from([(2, "no_socket".to_owned())]);
    let counters = drop_counters(&slots, &names);
    assert_eq!(
        counters,
        BTreeMap::from([
            ("no_socket".to_owned(), 6),
            ("other".to_owned(), 4),
            ("reason_77".to_owned(), 3),
            ("unknown".to_owned(), 9),
        ])
    );
}

#[test]
fn cgroup_paths_and_keys() {
    use scribe_sensor_linux::perf::{cgroup_dirs, counter_key};
    assert_eq!(
        cgroup_dirs("/system.slice/nginx.service/").unwrap(),
        [
            "/sys/fs/cgroup/system.slice/nginx.service".to_owned(),
            "/sys/fs/cgroup/perf_event/system.slice/nginx.service".to_owned(),
        ]
    );
    assert!(cgroup_dirs("a/../../etc").is_none());
    assert!(cgroup_dirs("").is_none());
    assert_eq!(
        counter_key("task_clock", Some("a.service")),
        "task_clock@a.service"
    );
    assert_eq!(counter_key("cycles", None), "cycles");
}

/// The optional stall pairs read as their own keys: each counts its own cycles, so a PMU that has
/// one pair and not the other still gives a ratio, and no key repeats another group's.
#[test]
fn stall_pairs_have_their_own_cycles_and_unique_names() {
    let mut names: Vec<&str> = SOFTWARE.iter().map(|e| e.0).collect();
    names.extend(HARDWARE.iter().flat_map(|g| g.iter().map(|e| e.0)));
    for pair in STALLS {
        assert_eq!(pair.len(), 2);
        assert_eq!((pair[0].1, pair[0].2), (0, 0), "cycles lead: {pair:?}");
        names.extend(pair.iter().map(|e| e.0));
    }
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "{names:?}");
    assert!(names.contains(&"stalled_frontend") && names.contains(&"stalled_backend"));
}

#[test]
fn tracepoint_names_stay_inside_tracefs() {
    use scribe_sensor_linux::perf::{tracepoint_missing, tracepoint_parts};
    assert_eq!(
        tracepoint_parts("sched:sched_switch"),
        Some(("sched", "sched_switch"))
    );
    for bad in ["sched", ":x", "x:", "../a:b", "a:b/c", "Sched:x", "a:b:c"] {
        assert_eq!(tracepoint_parts(bad), None, "{bad}");
    }
    assert_eq!(tracepoint_missing("a:b"), "missing/a:b");
}
