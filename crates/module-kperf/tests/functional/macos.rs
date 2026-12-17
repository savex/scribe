//! macOS parsers, from byte fixtures laid out at the SDK's offsets.

use std::sync::Arc;
use std::time::Duration;

use scribe_core::Clock;
use scribe_module_api::probe::TCP_STATS;
use scribe_module_api::{ConfigDoc, Module, Privilege, ProbeError, ProbeReading, Source};
use scribe_module_kperf::macos::{parse_iflist2, parse_tcpstat, parse_udpstat, snapshot_from};
use scribe_module_kperf::{KperfModule, Snapshot};
use scribe_test_support::clock::FakeClock;
use scribe_test_support::modules::{module_context, FakeProbeHost, RecordingEmitter};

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

mod system {
    use scribe_module_kperf::macos::{cpu_from, disk_from, memory_from, VmCounts};
    use scribe_module_kperf::CpuTimes;

    #[test]
    fn cpu_ticks_count_nice_as_busy() {
        // user, system, idle, nice
        assert_eq!(
            cpu_from([300, 100, 1_500, 100]),
            CpuTimes {
                busy: 500,
                total: 2_000
            }
        );
    }

    #[test]
    fn available_memory_is_what_programs_and_the_kernel_do_not_hold() {
        let vm = VmCounts {
            faults: 10_000,
            pageins: 300,
            swapins: 4,
            swapouts: 9,
            internal: 200_000,
            purgeable: 20_000,
            wired: 50_000,
            compressed: 30_000,
        };
        let page = 16_384;
        let m = memory_from(vm, page, Some(8 << 30));
        assert_eq!(m.minor_faults, Some(9_700));
        assert_eq!(m.major_faults, Some(300));
        assert_eq!((m.swap_in, m.swap_out), (Some(4), Some(9)));
        assert_eq!(m.pressure, None, "no PSI on macOS");
        // 8 GiB less (180,000 + 50,000 + 30,000) pages of 16 KiB.
        assert_eq!(m.available, Some((8 << 30) - 260_000 * page));
        assert_eq!(memory_from(vm, page, None).available, None);
        let full = memory_from(vm, page, Some(1 << 30));
        assert_eq!(full.available, Some(0), "never below zero");
    }

    #[test]
    fn a_disk_needs_its_four_counters_and_times_are_optional() {
        let stats = |key: &str| match key {
            "Operations (Read)" => Some(100),
            "Operations (Write)" => Some(50),
            "Bytes (Read)" => Some(409_600),
            "Bytes (Write)" => Some(204_800),
            "Total Time (Read)" => Some(3_000_000),
            "Total Time (Write)" => Some(1_500_000),
            _ => None,
        };
        let d = disk_from("disk0".into(), stats).unwrap();
        assert_eq!(
            (d.reads, d.writes, d.read_bytes, d.write_bytes),
            (100, 50, 409_600, 204_800)
        );
        assert_eq!(d.io_time_us, Some(4_500), "ns to µs");
        assert_eq!(d.busy_ms, None);
        let untimed = disk_from("disk1".into(), |k| {
            (!k.starts_with("Total Time")).then(|| stats(k)).flatten()
        })
        .unwrap();
        assert_eq!(untimed.io_time_us, None);
        assert!(disk_from("disk2".into(), |k| (k != "Bytes (Write)")
            .then(|| stats(k))
            .flatten())
        .is_none());
    }
}

/// A `struct tcpstat` as root sees it: `sent` segments, `resent` of them again.
fn tcpstat(sent: u32, resent: u32) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    put32(&mut b, 0, 9); // connection attempts
    put32(&mut b, 16, 2); // connect drops
    put32(&mut b, 60, sent);
    put32(&mut b, 72, resent);
    b
}

/// kperf as on macOS, run as `[daemon] user`: its own sysctl reads give no TCP counters (zeros,
/// read as none), only UDP.
fn unprivileged(
    config: &str,
    probes: Option<&FakeProbeHost>,
) -> (KperfModule, FakeClock, Arc<RecordingEmitter>) {
    let mut m = KperfModule::with_reader(Box::new(|| Snapshot {
        udp_rcvbuf_errors: Some(0),
        ..Snapshot::default()
    }))
    .as_macos();
    m.configure(&ConfigDoc::new(config)).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (mut ctx, emitter) = module_context(&clock);
    ctx.probes = probes.map(|p| Arc::new(p.clone()) as _);
    m.start(ctx).unwrap();
    (m, clock, emitter)
}

fn value(emitter: &RecordingEmitter, name: &str) -> Option<f64> {
    emitter
        .metrics()
        .iter()
        .find(|s| s.name == name && s.labels.is_empty())
        .map(|s| s.value)
}

#[test]
fn tcp_counters_come_from_the_root_helper() {
    let probes = FakeProbeHost::default();
    probes.queue(TCP_STATS, ProbeReading::Raw(tcpstat(10_000, 10)));
    probes.queue(TCP_STATS, ProbeReading::Raw(tcpstat(16_000, 70)));
    let (mut m, clock, emitter) = unprivileged("", Some(&probes));
    assert!(m
        .manifest()
        .needs
        .privileges
        .contains(&Privilege::RootCounters));
    let opened: Vec<String> = probes.opened().into_iter().map(|(n, _)| n).collect();
    assert_eq!(opened, [TCP_STATS], "the helper's host serves nothing else");
    clock.advance(Duration::from_secs(60));
    m.tick(clock.now());
    assert_eq!(value(&emitter, "kperf.tcp_out_segs"), Some(100.0));
    assert_eq!(value(&emitter, "kperf.tcp_retrans_segs"), Some(1.0));
    assert_eq!(value(&emitter, "kperf.tcp_retrans_ratio"), Some(0.01));
    assert_eq!(m.details().unwrap()["probes"]["tcp_stats"], "loaded");
    m.pause();
    assert_eq!(probes.open_now(), 0, "hibernation closes it");
}

#[test]
fn without_the_helper_or_with_net_off_nothing_is_asked() {
    // No helper (scribed runs as root and reads sysctl itself): no TCP counters from it.
    let (mut m, clock, emitter) = unprivileged("", None);
    clock.advance(Duration::from_secs(60));
    m.tick(clock.now());
    assert_eq!(value(&emitter, "kperf.tcp_out_segs"), None);
    assert_eq!(
        m.details().unwrap()["probes"]["tcp_stats"],
        "no root helper: read directly"
    );
    // net off: no privilege declared, the probe isn't opened.
    let probes = FakeProbeHost::default();
    let (m, _, _) = unprivileged("[modules.kperf.sections]\nnet = \"off\"\n", Some(&probes));
    assert!(!m
        .manifest()
        .needs
        .privileges
        .contains(&Privilege::RootCounters));
    assert!(probes.opened().is_empty());
    // Not on macOS: never declared.
    let mut linux = KperfModule::with_reader(Box::new(Snapshot::default)).as_linux();
    linux.configure(&ConfigDoc::new("")).unwrap();
    assert!(!linux
        .manifest()
        .needs
        .privileges
        .contains(&Privilege::RootCounters));
}

#[test]
fn a_refused_or_failing_helper_leaves_the_direct_reading() {
    let probes = FakeProbeHost::default();
    probes.refuse(TCP_STATS, ProbeError::Unavailable("helper gone".into()));
    let (mut m, clock, emitter) = unprivileged("", Some(&probes));
    clock.advance(Duration::from_secs(60));
    m.tick(clock.now());
    assert_eq!(value(&emitter, "kperf.tcp_out_segs"), None);
    assert_eq!(
        value(&emitter, "kperf.udp_rcvbuf_errors"),
        Some(0.0),
        "the rest still logs"
    );
    let state = m.details().unwrap()["probes"]["tcp_stats"].clone();
    assert!(state.as_str().unwrap().contains("helper gone"), "{state}");
}
