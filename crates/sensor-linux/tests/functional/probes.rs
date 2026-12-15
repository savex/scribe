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
