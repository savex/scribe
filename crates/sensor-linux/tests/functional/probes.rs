//! Decoding kperf's probe maps (`src/bpf/kperf.h`): histograms, retransmit records and the ring
//! buffer consumer, on any system.

use std::net::SocketAddr;

use scribe_module_api::Retransmit;
use scribe_sensor_linux::probes::{
    consume, decode_retransmit, encode_retransmit, ring_record, sum_counters, sum_histograms,
    RETRANSMIT_SIZE, RUNQ_HIST_SIZE, RUNQ_SLOTS,
};

fn r(local: &str, remote: &str) -> Retransmit {
    Retransmit {
        local: local.parse::<SocketAddr>().unwrap(),
        remote: remote.parse::<SocketAddr>().unwrap(),
    }
}

#[test]
fn histograms_are_summed_over_cpus() {
    let mut region = vec![0u8; 3 * RUNQ_HIST_SIZE];
    let mut put = |cpu: usize, slot: usize, n: u64| {
        let at = cpu * RUNQ_HIST_SIZE + slot * 8;
        region[at..at + 8].copy_from_slice(&n.to_ne_bytes());
    };
    put(0, 0, 5);
    put(1, 0, 2);
    put(2, RUNQ_SLOTS - 1, 7);
    let total = sum_histograms(&region);
    assert_eq!(total.len(), RUNQ_SLOTS);
    assert_eq!(total[0], 7);
    assert_eq!(total[RUNQ_SLOTS - 1], 7);
    assert_eq!(total.iter().sum::<u64>(), 14);
}

#[test]
fn lost_counts_are_summed_over_cpus() {
    let region: Vec<u8> = [3u64, 0, 4].iter().flat_map(|n| n.to_ne_bytes()).collect();
    assert_eq!(sum_counters(&region), 7);
}

#[test]
fn retransmit_records_round_trip_for_both_families() {
    for x in [
        r("192.0.2.2:50000", "198.51.100.7:443"),
        r("[2001:db8::2]:50000", "[2001:db8::7]:443"),
    ] {
        let bytes = encode_retransmit(&x);
        assert_eq!(bytes.len(), RETRANSMIT_SIZE);
        assert_eq!(decode_retransmit(&bytes), Some(x));
    }
}

#[test]
fn a_mapped_ipv4_address_is_reported_as_ipv4() {
    let mut bytes = encode_retransmit(&r("[::ffff:192.0.2.2]:50000", "[::ffff:198.51.100.7]:443"));
    bytes[0..2].copy_from_slice(&10u16.to_ne_bytes());
    assert_eq!(
        decode_retransmit(&bytes),
        Some(r("192.0.2.2:50000", "198.51.100.7:443"))
    );
}

#[test]
fn short_records_and_other_families_are_skipped() {
    let bytes = encode_retransmit(&r("192.0.2.2:50000", "198.51.100.7:443"));
    assert_eq!(decode_retransmit(&bytes[..RETRANSMIT_SIZE - 1]), None);
    let mut other = bytes;
    other[0..2].copy_from_slice(&1u16.to_ne_bytes()); // AF_UNIX
    assert_eq!(decode_retransmit(&other), None);
}

mod ring {
    use super::*;

    const SIZE: usize = 256;

    /// A data area mapped twice in a row, as the kernel maps it.
    fn area(records: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut one = vec![0u8; SIZE];
        for (at, rec) in records {
            for (i, b) in rec.iter().enumerate() {
                one[(at + i) % SIZE] = *b;
            }
        }
        [one.clone(), one].concat()
    }

    fn body(x: &Retransmit) -> Vec<u8> {
        encode_retransmit(x).to_vec()
    }

    #[test]
    fn committed_records_are_read_and_discarded_ones_skipped() {
        let a = r("192.0.2.2:50000", "198.51.100.7:443");
        let b = r("192.0.2.2:50001", "203.0.113.9:443");
        let rec_a = ring_record(&body(&a), false);
        let rec_x = ring_record(&body(&a), true);
        let rec_b = ring_record(&body(&b), false);
        let (la, lx, lb) = (rec_a.len(), rec_x.len(), rec_b.len());
        let data = area(&[(0, rec_a), (la, rec_x), (la + lx, rec_b)]);
        let mut seen = Vec::new();
        let end = (la + lx + lb) as u64;
        let next = consume(0, end, &data, SIZE, |rec| seen.push(decode_retransmit(rec)));
        assert_eq!(next, end);
        assert_eq!(seen, vec![Some(a), Some(b)]);
    }

    #[test]
    fn a_record_still_being_written_stops_the_read() {
        let a = r("192.0.2.2:50000", "198.51.100.7:443");
        let rec_a = ring_record(&body(&a), false);
        let mut busy = ring_record(&body(&a), false);
        let len = u32::from_ne_bytes(busy[0..4].try_into().unwrap()) | 1 << 31; // BPF_RINGBUF_BUSY_BIT
        busy[0..4].copy_from_slice(&len.to_ne_bytes());
        let la = rec_a.len();
        let data = area(&[(0, rec_a), (la, busy.clone())]);
        let mut n = 0;
        let next = consume(0, (la + busy.len()) as u64, &data, SIZE, |_| n += 1);
        assert_eq!((n, next), (1, la as u64));
    }

    #[test]
    fn a_record_that_wraps_is_read_whole() {
        let a = r("[2001:db8::2]:50000", "[2001:db8::7]:443");
        let rec = ring_record(&body(&a), false);
        let start = SIZE - 16;
        let data = area(&[(start, rec.clone())]);
        let mut seen = Vec::new();
        let from = (SIZE * 3 + start) as u64; // positions only grow
        let next = consume(from, from + rec.len() as u64, &data, SIZE, |b| {
            seen.push(decode_retransmit(b))
        });
        assert_eq!(next, from + rec.len() as u64);
        assert_eq!(seen, vec![Some(a)]);
    }
}

/// Step 10's maps: per-CPU entries summed, program tables merged by name.
mod step10 {
    use scribe_sensor_linux::probes::{
        add_comms, block_counters, block_issue_has_queue, comm_slot, open_counters, proc_counters,
        signal_name, sum_entries, syscall_counters, BLOCK_SIZE, COMMS_SIZE, COMM_SLOTS, OPENS_SIZE,
        PROCS_SIZE, SYSCALLS_SIZE, SYSCALL_OTHER,
    };
    use scribe_sensor_linux::syscall_names::{self, AARCH64, X86_64};
    use std::collections::BTreeMap;

    fn words(values: &[(usize, u64)], size: usize) -> Vec<u8> {
        let mut b = vec![0u8; size];
        for (at, v) in values {
            b[at * 8..at * 8 + 8].copy_from_slice(&v.to_ne_bytes());
        }
        b
    }

    /// A CPU's program table with `names` in slots from 0, and `other`.
    fn comms(names: &[(&str, u64)], other: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(COMMS_SIZE);
        for i in 0..COMM_SLOTS {
            match names.get(i) {
                Some((n, c)) => b.extend_from_slice(&comm_slot(n, *c)),
                None => b.extend_from_slice(&[0u8; 24]),
            }
        }
        b.extend_from_slice(&other.to_ne_bytes());
        b
    }

    #[test]
    fn entries_sum_over_cpus_and_ignore_cpus_past_the_count() {
        let mut region = words(&[(0, 3), (1, 4)], 16);
        region.extend(words(&[(0, 10)], 16));
        region.extend(words(&[(0, 1_000)], 16)); // a CPU past `cpus`
        assert_eq!(sum_entries(&region, 16, 2), [13, 4]);
    }

    #[test]
    fn program_tables_merge_by_name() {
        let mut region = comms(&[("nginx", 5), ("curl", 2)], 1);
        region.extend(comms(&[("curl", 3), ("kworker/0:1", 7)], 4));
        let mut out = BTreeMap::new();
        add_comms(&mut out, &region, 2);
        assert_eq!(out["comm/nginx"], 5);
        assert_eq!(out["comm/curl"], 5);
        assert_eq!(out["comm/kworker/0:1"], 7, "a slash in a name is kept");
        assert_eq!(out["comm/(other)"], 5);
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn system_calls_are_named_for_the_architecture() {
        let counts = words(
            &[(0, 100), (2, 7), (400, 1), (SYSCALL_OTHER, 2), (512, 9)],
            SYSCALLS_SIZE,
        );
        let out = syscall_counters(&counts, &comms(&[], 0), 1, X86_64);
        assert_eq!(out["calls/read"], 100);
        assert_eq!(out["calls/open"], 7);
        assert_eq!(out["calls/syscall_400"], 1, "not in the table");
        assert_eq!(out["calls/(other)"], 2);
        assert_eq!(out["errors"], 9);
        let arm = syscall_counters(&counts, &comms(&[], 0), 1, AARCH64);
        assert_eq!(arm["calls/io_setup"], 100, "aarch64's generic table");
        assert_eq!(syscall_names::name(AARCH64, 57), "close");
        assert_eq!(syscall_names::name(X86_64, 3), "close");
    }

    #[test]
    fn opens_blocks_and_process_events() {
        let opens = open_counters(
            &words(&[(0, 40), (1, 3)], OPENS_SIZE),
            &comms(&[("sh", 40)], 0),
            1,
        );
        assert_eq!(
            (opens["opens"], opens["errors"], opens["comm/sh"]),
            (40, 3, 40)
        );
        // latency slot 3, size slot 27 + 2 (= size/2).
        let block = block_counters(&words(&[(3, 5), (29, 5)], BLOCK_SIZE), 1);
        assert_eq!(block["latency/3"], 5);
        assert_eq!(block["size/2"], 5);
        assert_eq!(block.len(), 54);
        let procs = proc_counters(
            &words(
                &[(0, 6), (1, 8), (2 + 17, 4), (2 + 9, 1), (2 + 40, 2)],
                PROCS_SIZE,
            ),
            &comms(&[("true", 6)], 0),
            1,
        );
        assert_eq!((procs["execs"], procs["forks"]), (6, 8));
        assert_eq!(procs["signal/SIGCHLD"], 4);
        assert_eq!(procs["signal/SIGKILL"], 1);
        assert_eq!(procs["signal/SIGRTMIN+8"], 2);
        assert_eq!(procs["comm/true"], 6);
        assert_eq!(signal_name(0), "(other)");
        assert_eq!(signal_name(31), "SIGSYS");
    }

    #[test]
    fn block_issue_takes_the_queue_before_5_11() {
        assert!(block_issue_has_queue("5.10.0-21-amd64"));
        assert!(block_issue_has_queue("5.8.18"));
        assert!(!block_issue_has_queue("5.11.0"));
        assert!(!block_issue_has_queue("6.18.2-arch1-1"));
    }
}
