//! Linux `/proc` parsers, from fixtures shaped like a 6.x kernel's files.

use scribe_module_kperf::linux::{flags_keep, parse_dev, parse_pairs, snapshot_from};

const SNMP: &str = "\
Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 1000
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 500 20 7 3 12 90000 80000 400 0 25 0
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 3000 10 2 2900 2 0 0 0 0
";

const NETSTAT: &str = "\
TcpExt: SyncookiesSent TCPTimeouts TCPLossProbes
TcpExt: 0 31 9
IpExt: InNoRoutes InOctets
IpExt: 0 123456
";

const DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  5000      50    0    0    0     0          0         0     5000      50    0    0    0     0       0          0
  eth0: 1000000  800    1    2    0     0          0         0   400000     600    3    4    0     0       0          0
docker0:       0     0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
";

#[test]
fn snmp_and_netstat_pairs_are_read_by_name() {
    let p = parse_pairs(SNMP);
    assert_eq!(p["Tcp.OutSegs"], 80000);
    assert_eq!(p["Tcp.RetransSegs"], 400);
    assert_eq!(p["Udp.RcvbufErrors"], 2);
    assert!(!p.contains_key("Tcp.MaxConn"), "-1 is left out");
    assert_eq!(parse_pairs(NETSTAT)["TcpExt.TCPTimeouts"], 31);
}

#[test]
fn a_snapshot_takes_every_counter_and_only_kept_interfaces() {
    let keep = |name: &str| name != "lo";
    let s = snapshot_from(
        Some(SNMP),
        Some(NETSTAT),
        Some(DEV),
        keep,
        Some("0.52 0.58 0.59 1/389 12345\n"),
        Some("some avg10=1.50 avg60=0.80 avg300=0.20 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
    );
    assert_eq!(s.tcp_out_segs, Some(80000));
    assert_eq!(s.tcp_retrans_segs, Some(400));
    assert_eq!(s.tcp_connect_fails, Some(7));
    assert_eq!(s.tcp_resets_out, Some(25));
    assert_eq!(s.tcp_timeouts, Some(31));
    assert_eq!(s.udp_rcvbuf_errors, Some(2));
    assert_eq!(s.load, Some(0.52));
    assert_eq!(s.cpu_pressure, Some(1.5));
    let names: Vec<&str> = s.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["eth0", "docker0"]);
    let eth0 = &s.interfaces[0];
    assert_eq!(
        (
            eth0.bytes_in,
            eth0.errors_in,
            eth0.drops_in,
            eth0.bytes_out,
            eth0.errors_out,
            eth0.drops_out
        ),
        (1_000_000, 1, 2, 400_000, 3, Some(4))
    );
}

#[test]
fn missing_or_broken_files_give_no_values() {
    let s = snapshot_from(
        None,
        Some("TcpExt: A B\nIpExt: 1 2\n"),
        Some("garbage"),
        |_| true,
        Some(""),
        None,
    );
    assert_eq!(s.tcp_out_segs, None);
    assert_eq!(s.tcp_timeouts, None);
    assert!(s.interfaces.is_empty());
    assert_eq!(s.load, None);
    assert!(
        parse_dev("eth0: 1 2 3\n", |_| true).is_empty(),
        "too few fields"
    );
}

#[test]
fn interface_flags_need_up_and_not_loopback() {
    assert!(flags_keep("0x1003\n"));
    assert!(!flags_keep("0x9"), "loopback");
    assert!(!flags_keep("0x1002"), "down");
    assert!(!flags_keep("nonsense"));
}
