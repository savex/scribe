//! macOS parsers, from byte fixtures laid out at the SDK's offsets.

use scribe_module_kperf::macos::{parse_iflist2, parse_tcpstat, parse_udpstat, snapshot_from};

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
}

/// One `if_msghdr2` (160 bytes) for interface `index` with these flags and counters.
fn ifinfo2(index: u16, flags: i32, ibytes: u64, obytes: u64) -> Vec<u8> {
    let mut m = vec![0u8; 160];
    m[0..2].copy_from_slice(&160u16.to_ne_bytes());
    m[2] = 5; // RTM_VERSION
    m[3] = 18; // RTM_IFINFO2
    m[8..12].copy_from_slice(&flags.to_ne_bytes());
    m[12..14].copy_from_slice(&index.to_ne_bytes());
    put64(&mut m, 32 + 64, ibytes);
    put64(&mut m, 32 + 72, obytes);
    put64(&mut m, 32 + 32, 5); // ierrors
    put64(&mut m, 32 + 48, 6); // oerrors
    put64(&mut m, 32 + 96, 7); // iqdrops
    m
}

const UP_RUNNING: i32 = 0x1 | 0x40;

#[test]
fn tcp_and_udp_counters_come_from_their_offsets() {
    let mut tcp = vec![0u8; 912];
    put32(&mut tcp, 60, 80_000); // tcps_sndtotal
    put32(&mut tcp, 72, 400); // tcps_sndrexmitpack
    put32(&mut tcp, 16, 7); // tcps_conndrops
    put32(&mut tcp, 40, 31); // tcps_rexmttimeo
    put32(&mut tcp, 0, 900); // tcps_connattempt
    assert_eq!(
        parse_tcpstat(&tcp),
        [Some(80_000), Some(400), Some(7), Some(31)]
    );
    let mut udp = vec![0u8; 104];
    put32(&mut udp, 24, 2);
    assert_eq!(parse_udpstat(&udp), Some(2));

    let s = snapshot_from(Some(&tcp), Some(&udp), Vec::new(), Some(1.25));
    assert_eq!(s.tcp_resets_out, None, "macOS counts no resets sent");
    assert_eq!(s.cpu_pressure, None);
    assert_eq!(s.load, Some(1.25));
}

#[test]
fn an_all_zero_tcpstat_is_unreadable_not_idle() {
    // What macOS 27 gives a user other than root.
    assert_eq!(parse_tcpstat(&[0u8; 912]), [None; 4]);
    let s = snapshot_from(Some(&[0u8; 912]), None, Vec::new(), None);
    assert_eq!((s.tcp_out_segs, s.tcp_retrans_segs), (None, None));
}

#[test]
fn short_structs_give_no_values() {
    let mut short = [0u8; 64];
    put32(&mut short, 60, 5);
    assert_eq!(parse_tcpstat(&short), [Some(5), None, Some(0), Some(0)]);
    assert_eq!(parse_udpstat(&[0u8; 20]), None);
}

#[test]
fn the_interface_list_keeps_up_running_non_loopback_interfaces() {
    let mut buf = Vec::new();
    buf.extend(ifinfo2(1, UP_RUNNING | 0x8, 10, 10)); // lo0
    buf.extend(ifinfo2(4, UP_RUNNING, 1_000_000, 400_000)); // en0
    buf.extend(ifinfo2(5, 0x1, 50, 50)); // up, not running
                                         // A route message of another type is skipped by its length.
    let mut other = vec![0u8; 92];
    other[0..2].copy_from_slice(&92u16.to_ne_bytes());
    other[3] = 0x0c; // RTM_NEWADDR
    buf.extend(other);
    buf.extend(ifinfo2(9, UP_RUNNING, 5, 6)); // no name: skipped
    let names = |i: u16| match i {
        1 => Some("lo0".to_owned()),
        4 => Some("en0".to_owned()),
        5 => Some("en1".to_owned()),
        _ => None,
    };
    let list = parse_iflist2(&buf, names);
    assert_eq!(list.len(), 1, "{list:?}");
    let en0 = &list[0];
    assert_eq!(en0.name, "en0");
    assert_eq!((en0.bytes_in, en0.bytes_out), (1_000_000, 400_000));
    assert_eq!(
        (en0.errors_in, en0.errors_out, en0.drops_in, en0.drops_out),
        (5, 6, 7, None)
    );
}

#[test]
fn a_truncated_interface_list_stops_cleanly() {
    let mut buf = ifinfo2(4, UP_RUNNING, 1, 1);
    buf.extend_from_slice(&ifinfo2(5, UP_RUNNING, 1, 1)[..100]);
    let list = parse_iflist2(&buf, |i| Some(format!("en{i}")));
    assert_eq!(list.len(), 1);
}
