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

mod system {
    use scribe_module_kperf::linux::{
        disk_keep, memory_from, parse_diskstats, parse_stat, SystemFiles,
    };
    use scribe_module_kperf::{CpuTimes, Snapshot};

    const STAT: &str = "\
cpu  1000 50 400 8000 300 20 30 0 0 0
cpu0 500 25 200 4000 150 10 15 0 0 0
intr 12345
";

    const VMSTAT: &str = "\
nr_free_pages 100000
pgfault 90000
pgmajfault 1200
pswpin 40
pswpout 70
";

    const MEMINFO: &str = "\
MemTotal:        8000000 kB
MemFree:          500000 kB
MemAvailable:    3000000 kB
";

    const MEMORY_PRESSURE: &str = "\
some avg10=2.50 avg60=1.00 avg300=0.50 total=123456
full avg10=0.75 avg60=0.10 avg300=0.00 total=2345
";

    // A disk, its partition, a loop device and a device-mapper volume; an old kernel's short line.
    const DISKSTATS: &str = "\
 259       0 nvme0n1 5000 10 800000 2500 3000 20 600000 4500 0 6000 7000 0 0 0 0
 259       1 nvme0n1p1 4900 10 790000 2400 2900 20 590000 4400 0 5900 6800 0 0 0 0
   7       0 loop0 30 0 600 5 0 0 0 0 0 10 5 0 0 0 0
 253       0 dm-0 4800 0 780000 2300 2800 0 580000 4300 0 5800 6700 0 0 0 0
   8       0 sda 10 0 20
";

    #[test]
    fn cpu_time_counts_iowait_as_idle() {
        // busy: user 1000 + nice 50 + system 400 + irq 20 + softirq 30; idle 8000 + iowait 300.
        assert_eq!(
            parse_stat(STAT),
            Some(CpuTimes {
                busy: 1_500,
                total: 9_800
            })
        );
        assert_eq!(parse_stat("cpu  1 2\n"), None);
        assert_eq!(parse_stat("intr 5\n"), None);
    }

    #[test]
    fn memory_reads_faults_swap_pressure_and_available() {
        let m = memory_from(Some(VMSTAT), Some(MEMINFO), Some(MEMORY_PRESSURE));
        assert_eq!(
            m.minor_faults,
            Some(88_800),
            "pgfault includes the major ones"
        );
        assert_eq!(m.major_faults, Some(1_200));
        assert_eq!((m.swap_in, m.swap_out), (Some(40), Some(70)));
        assert_eq!(m.pressure, Some(2.5));
        assert_eq!(m.available, Some(3_000_000 * 1024));
        let none = memory_from(None, None, None);
        assert_eq!(none, Default::default());
    }

    #[test]
    fn diskstats_keeps_whole_devices_in_bytes_and_ms() {
        // nvme0n1 and sda are devices; partitions and dm volumes have no `device` link.
        let is_device = |n: &str| ["nvme0n1", "sda", "loop0"].contains(&n);
        let disks = parse_diskstats(DISKSTATS, |n| disk_keep(n, is_device));
        assert_eq!(disks.len(), 1, "{disks:?}");
        let d = &disks[0];
        assert_eq!(d.name, "nvme0n1");
        assert_eq!((d.reads, d.writes), (5_000, 3_000));
        assert_eq!(d.read_bytes, 800_000 * 512);
        assert_eq!(d.write_bytes, 600_000 * 512);
        assert_eq!(d.busy_ms, Some(6_000));
        assert_eq!(d.io_time_us, Some((2_500 + 4_500) * 1_000));
        assert!(!disk_keep("loop0", is_device), "loop devices never");
    }

    #[test]
    fn the_files_fill_a_snapshot() {
        let mut snap = Snapshot::default();
        SystemFiles {
            stat: Some(STAT),
            vmstat: Some(VMSTAT),
            meminfo: Some(MEMINFO),
            memory_pressure: None,
            diskstats: Some(DISKSTATS),
        }
        .fill(&mut snap, |n| n == "nvme0n1");
        assert!(snap.cpu.is_some());
        assert_eq!(snap.mem.major_faults, Some(1_200));
        assert_eq!(snap.mem.pressure, None);
        assert_eq!(snap.disks.len(), 1);
    }

    #[test]
    fn dirty_and_writeback_pages_come_from_meminfo() {
        use scribe_module_kperf::linux::file_cache_from;
        let c = file_cache_from(Some(
            "MemTotal: 100 kB\nDirty:  2048 kB\nWriteback:   0 kB\n",
        ));
        assert_eq!((c.dirty, c.writeback), (Some(2 << 20), Some(0)));
        assert_eq!(file_cache_from(None).dirty, None);
    }
}
