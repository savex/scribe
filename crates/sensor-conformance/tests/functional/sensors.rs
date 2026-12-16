//! Real sensors against the suite. Needs capture privileges:
//! `sudo -E cargo test -p scribe-sensor-conformance --test sensors -- --ignored`

use scribe_sensor_conformance::{run_sensor_suite, SuiteOptions};

fn loopback_interface() -> &'static str {
    if cfg!(target_os = "linux") {
        "lo"
    } else if cfg!(windows) {
        r"\Device\NPF_Loopback"
    } else {
        "lo0"
    }
}

#[test]
#[ignore = "needs capture privileges (root, or Npcap on Windows)"]
fn pcap_sensor_conforms() {
    let mut sensor = scribe_sensor_pcap::PcapSensor::new(Some(loopback_interface().into()));
    let opts = SuiteOptions {
        expect_process_info: false,
        names_flows: false,
        ..Default::default()
    };
    if let Err(failures) = run_sensor_suite(&mut sensor, &opts) {
        panic!("pcap sensor failed:\n{}", failures.join("\n"));
    }
}

/// The macOS privilege split: the device opened read-only by the root side and read through the
/// handed-over descriptor (in one process here; scribed passes it from its helper).
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs root (/dev/bpf*)"]
fn pcap_sensor_conforms_through_a_handed_over_device() {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    let opener: scribe_sensor_pcap::Opener = Arc::new(|interface| {
        let h = scribe_sensor_pcap::bpf::open_for_handover(interface)?;
        // SAFETY: reading the flags of a descriptor we hold.
        let flags = unsafe { libc::fcntl(h.fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            flags & libc::O_ACCMODE,
            libc::O_RDONLY,
            "a writable BPF descriptor can send packets"
        );
        Ok(h)
    });
    let mut sensor =
        scribe_sensor_pcap::PcapSensor::new(Some(loopback_interface().into())).with_opener(opener);
    let opts = SuiteOptions {
        expect_process_info: false,
        names_flows: false,
        ..Default::default()
    };
    if let Err(failures) = run_sensor_suite(&mut sensor, &opts) {
        panic!(
            "pcap sensor through a handed-over device failed:\n{}",
            failures.join("\n")
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root, or CAP_BPF, CAP_PERFMON and CAP_NET_RAW; kernel 5.8+ (6.0+ on arm64)"]
fn ebpf_sensor_conforms() {
    let mut sensor = scribe_sensor_linux::EbpfSensor::default();
    let opts = SuiteOptions {
        expect_process_info: true,
        names_flows: false,
        ..Default::default()
    };
    if let Err(failures) = run_sensor_suite(&mut sensor, &opts) {
        panic!("eBPF sensor failed:\n{}", failures.join("\n"));
    }
}

/// kperf's probes (kperf spec 4) load, attach and read through mmap on this kernel; dropping one
/// detaches it, so it loads again.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root, or CAP_BPF and CAP_PERFMON; kernel 5.8+ (6.0+ on arm64)"]
fn kperf_probes_load_and_read() {
    use std::sync::Arc;

    use scribe_module_api::probe::{RUNQLAT, TCP_RETRANSMIT};
    use scribe_module_api::{ProbeHost, ProbeOptions, ProbeReading};
    use scribe_sensor_linux::probes::LinuxProbeHost;

    let host = LinuxProbeHost::new(Arc::new(|job| job()));
    for round in 0..2 {
        let mut runq = host
            .open(RUNQLAT, &ProbeOptions::default())
            .unwrap_or_else(|e| panic!("runqlat (round {round}): {e}"));
        // Wakeups to measure: threads that sleep and wake.
        let sleepers: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..50 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                })
            })
            .collect();
        for t in sleepers {
            t.join().unwrap();
        }
        let ProbeReading::Histogram(h) = runq.read().expect("read runqlat") else {
            panic!("runqlat gave no histogram");
        };
        assert!(h.iter().sum::<u64>() > 0, "no run-queue latencies: {h:?}");
        drop(runq);

        let mut retrans = host
            .open(TCP_RETRANSMIT, &ProbeOptions::default())
            .unwrap_or_else(|e| panic!("tcp_retransmit (round {round}): {e}"));
        let ProbeReading::Retransmits { lost, .. } = retrans.read().expect("read tcp_retransmit")
        else {
            panic!("tcp_retransmit gave no events");
        };
        assert_eq!(lost, 0);
        if round == 0 {
            // A connect nobody answers (documentation address): the SYN is sent again after the
            // initial RTO of 1 s. Without a route there's nothing to retry.
            let peer: std::net::SocketAddr = "192.0.2.1:9".parse().unwrap();
            let refused = std::net::TcpStream::connect_timeout(
                &peer,
                std::time::Duration::from_millis(2_500),
            );
            match refused {
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    let ProbeReading::Retransmits { events, .. } =
                        retrans.read().expect("read tcp_retransmit")
                    else {
                        panic!("tcp_retransmit gave no events");
                    };
                    assert!(
                        events.iter().any(|r| r.remote == peer),
                        "no SYN retry to {peer} among {events:?}"
                    );
                }
                other => eprintln!("no SYN retry checked: connect to {peer} gave {other:?}"),
            }
        }
    }
    // Only scribed's threads: another process's tgid sees none of this one's wakeups.
    let mut scoped = host
        .open(
            RUNQLAT,
            &ProbeOptions {
                tgid: Some(u32::MAX),
                hardware: false,
            },
        )
        .expect("runqlat for one process");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let ProbeReading::Histogram(h) = scoped.read().expect("read") else {
        panic!("runqlat gave no histogram");
    };
    assert_eq!(h.iter().sum::<u64>(), 0, "{h:?}");
}

/// kperf's step-4b probes (kperf spec 2.4): system-wide software counters move; hardware ones are
/// there with a PMU and absent without (`pmu` says which; no PMU in containers, VMs without a
/// virtual PMU and, assumed, on CI); `skb_drop` loads (with reasons on 5.17+) and reads.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root, or CAP_BPF and CAP_PERFMON; kernel 5.8+ (6.0+ on arm64)"]
fn kperf_perf_counters_and_drops() {
    use std::sync::Arc;

    use scribe_module_api::probe::{PERF, SKB_DROP};
    use scribe_module_api::{ProbeHost, ProbeOptions, ProbeReading};
    use scribe_sensor_linux::probes::LinuxProbeHost;

    let host = LinuxProbeHost::new(Arc::new(|job| job()));
    let options = ProbeOptions {
        tgid: None,
        hardware: true,
    };
    let mut perf = match host.open(PERF, &options) {
        Ok(p) => p,
        Err(e) => panic!(
            "perf counters (perf_event_paranoid {:?}): {e}",
            std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
        ),
    };
    let read = |p: &mut Box<dyn scribe_module_api::Probe>| match p.read().expect("read perf") {
        ProbeReading::Counters(c) => c,
        other => panic!("perf gave {other:?}"),
    };
    let first = read(&mut perf);
    let sleepers: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..50 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            })
        })
        .collect();
    for t in sleepers {
        t.join().unwrap();
    }
    let second = read(&mut perf);
    assert!(
        second["ctx_switches"] > first["ctx_switches"],
        "context switches don't move: {first:?} → {second:?}"
    );
    eprintln!("perf counters: {second:?}");
    match second.get("pmu") {
        Some(1) => assert!(
            second.contains_key("cycles") || second.contains_key("instructions"),
            "a PMU without hardware values: {second:?}"
        ),
        Some(0) => assert!(!second.contains_key("cycles"), "{second:?}"),
        other => panic!("pmu key {other:?} in {second:?}"),
    }
    drop(perf);

    let mut drops = host
        .open(SKB_DROP, &ProbeOptions::default())
        .unwrap_or_else(|e| panic!("skb_drop: {e}"));
    // A UDP datagram to a closed local port is dropped (no socket).
    let (Ok(socket), Ok(closed)) = (
        std::net::UdpSocket::bind("127.0.0.1:0"),
        std::net::UdpSocket::bind("127.0.0.1:0"),
    ) else {
        eprintln!("no loopback: skb_drop loaded, drops not checked");
        return;
    };
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    for _ in 0..20 {
        let _ = socket.send_to(b"x", ("127.0.0.1", port));
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let ProbeReading::Counters(counts) = drops.read().expect("read skb_drop") else {
        panic!("skb_drop gave no counters");
    };
    eprintln!("drops: {counts:?}");
    assert!(
        counts.values().sum::<u64>() > 0,
        "no drops counted: {counts:?}"
    );
}

#[cfg(windows)]
#[test]
#[ignore = "needs Administrator rights (an ETW session)"]
fn etw_sensor_conforms() {
    // ETW alone, as on a machine without Npcap; events arrive about once a second.
    let mut sensor = scribe_sensor_windows::EtwSensor::default().without_packets();
    let opts = SuiteOptions {
        expect_process_info: true,
        names_flows: false,
        sees_payload: false,
        timeout: std::time::Duration::from_secs(5),
    };
    if let Err(failures) = run_sensor_suite(&mut sensor, &opts) {
        panic!("ETW sensor failed:\n{}", failures.join("\n"));
    }
}

// TODO: the macOS Network Extension bridge (option 9A) gets a test here once it exists.
