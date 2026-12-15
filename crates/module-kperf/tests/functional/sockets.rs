//! Per-host smoothed RTT and retransmits from open TCP sockets (step 3): the `sock_diag` messages,
//! naming sockets after their flows, retransmits per interval, and the module's samples.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scribe_module_api::{ConfigDoc, FlowContext, Module, ModuleHealth, Source};
use scribe_module_kperf::sockdiag::{
    done_message, error_message, parse, request, DiagError, TcpSocket, AF_INET, NLM_F_DUMP,
    SOCK_DIAG_BY_FAMILY, TCP_ESTABLISHED, TCP_LISTEN,
};
use scribe_module_kperf::sockets::{Reading, Sockets};
use scribe_module_kperf::{KperfModule, Snapshot};
use scribe_test_support::{flow, module_context, FakeClock};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn open(src: &str, dst: &str, cookie: u64, rtt_us: u32, total_retrans: u32) -> TcpSocket {
    TcpSocket {
        state: TCP_ESTABLISHED,
        src: addr(src),
        dst: addr(dst),
        cookie,
        rtt_us: Some(rtt_us),
        total_retrans: Some(total_retrans),
    }
}

fn listening(src: &str) -> TcpSocket {
    TcpSocket {
        state: TCP_LISTEN,
        src: addr(src),
        dst: addr(if src.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        }),
        cookie: 99,
        rtt_us: None,
        total_retrans: None,
    }
}

mod messages {
    use super::*;

    #[test]
    fn the_request_asks_for_established_and_listening_tcp_with_tcp_info() {
        let r = request(AF_INET, 7);
        assert_eq!(r.len(), 72);
        assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 72);
        assert_eq!(u16::from_ne_bytes([r[4], r[5]]), SOCK_DIAG_BY_FAMILY);
        assert_eq!(u16::from_ne_bytes([r[6], r[7]]) & NLM_F_DUMP, NLM_F_DUMP);
        assert_eq!(u32::from_ne_bytes(r[8..12].try_into().unwrap()), 7);
        assert_eq!(&r[16..20], &[AF_INET, 6, 1 << 1, 0]); // family, TCP, INET_DIAG_INFO
        let states = u32::from_ne_bytes(r[20..24].try_into().unwrap());
        assert_eq!(states, (1 << 1) | (1 << 10));
    }

    #[test]
    fn a_dump_reads_back_its_sockets_until_done() {
        let a = open(
            "192.0.2.2:50000",
            "198.51.100.7:443",
            0x1_0000_0002,
            23_500,
            4,
        );
        let b = open("[2001:db8::2]:50001", "[2001:db8::7]:443", 3, 900, 0);
        let l = listening("0.0.0.0:22");
        let mut buf = a.to_message(1);
        buf.extend(b.to_message(1));
        buf.extend(l.to_message(1));
        let first = parse(&buf).unwrap();
        assert_eq!(first.sockets, vec![a, b, l]);
        assert!(!first.done, "more to come");
        let last = parse(&done_message(1)).unwrap();
        assert!(last.done && last.sockets.is_empty());
    }

    #[test]
    fn kernel_errors_and_cut_messages_are_errors() {
        assert_eq!(parse(&error_message(-13, 1)), Err(DiagError::Kernel(-13)));
        let msg = open("192.0.2.2:50000", "198.51.100.7:443", 1, 1, 0).to_message(1);
        assert!(matches!(
            parse(&msg[..msg.len() - 8]),
            Err(DiagError::Malformed(_))
        ));
        let mut short_attr = msg.clone();
        short_attr[16 + 72] = 0xff; // attribute length past the message
        short_attr[16 + 73] = 0x7f;
        assert!(matches!(parse(&short_attr), Err(DiagError::Malformed(_))));
    }
}

mod naming {
    use super::*;

    fn key(host: &str) -> (String, Option<String>) {
        (host.into(), None)
    }

    #[test]
    fn sockets_go_under_their_flows_host_else_their_ip() {
        let mut s = Sockets::default();
        s.flow(
            addr("192.0.2.2:50000"),
            addr("198.51.100.7:443"),
            key("api.example.com"),
        );
        let r = s.read(
            &[
                open("192.0.2.2:50000", "198.51.100.7:443", 1, 20_000, 0),
                open("192.0.2.2:50001", "203.0.113.9:443", 2, 80_500, 0),
            ],
            true,
        );
        assert_eq!(
            r,
            vec![
                Reading {
                    key: key("api.example.com"),
                    srtt_ms: Some(20.0),
                    retrans: None,
                },
                Reading {
                    key: key("203.0.113.9"),
                    srtt_ms: Some(80.5),
                    retrans: None,
                },
            ],
            "the first reading is a baseline: no retransmits"
        );
    }

    #[test]
    fn loopback_accepted_and_listening_sockets_are_left_out() {
        let mut s = Sockets::default();
        let r = s.read(
            &[
                listening("0.0.0.0:8080"),
                listening("[2001:db8::2]:9000"),
                open("127.0.0.1:50000", "127.0.0.1:8080", 1, 50, 0),
                open("192.0.2.2:8080", "198.51.100.20:61000", 2, 900, 0), // accepted on 0.0.0.0:8080
                open("[2001:db8::2]:9000", "[2001:db8::20]:61000", 3, 900, 0), // accepted
                open("[::1]:50000", "[::1]:9", 4, 50, 0),
                open("192.0.2.2:50002", "198.51.100.7:443", 5, 9_000, 0),
            ],
            true,
        );
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].key.0, "198.51.100.7");
    }

    #[test]
    fn retransmits_are_counted_since_the_last_tick() {
        let mut s = Sockets::default();
        s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 5)],
            true,
        );
        let r = s.read(
            &[
                open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 8), // +3
                open("192.0.2.2:50001", "198.51.100.7:443", 2, 10, 2), // new since: all 2
            ],
            true,
        );
        let retrans: Vec<_> = r.iter().map(|x| x.retrans).collect();
        assert_eq!(retrans, vec![Some(3.0), Some(2.0)]);
        // No growth: no value (connections without retransmits give none).
        let r = s.read(
            &[open("192.0.2.2:50001", "198.51.100.7:443", 2, 10, 2)],
            true,
        );
        assert_eq!(r[0].retrans, None);
        assert_eq!(r[0].srtt_ms, Some(0.01));
        // The same cookie with a lower total is a new socket.
        let r = s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 1)],
            true,
        );
        assert_eq!(r[0].retrans, Some(1.0));
    }

    #[test]
    fn clearing_makes_the_next_reading_a_baseline_again() {
        let mut s = Sockets::default();
        s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 5)],
            true,
        );
        s.clear();
        let r = s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 9)],
            true,
        );
        assert_eq!(r[0].retrans, None);
    }

    #[test]
    fn names_of_flows_whose_socket_is_gone_are_dropped() {
        let mut s = Sockets::default();
        let (src, dst) = (addr("192.0.2.2:50000"), addr("198.51.100.7:443"));
        s.flow(src, dst, key("api.example.com"));
        s.read(&[], true); // noted this tick: kept though no socket yet
        let r = s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 1, 10, 0)],
            true,
        );
        assert_eq!(r[0].key.0, "api.example.com");
        s.read(&[], true); // socket gone
        let r = s.read(
            &[open("192.0.2.2:50000", "198.51.100.7:443", 2, 10, 0)],
            true,
        );
        assert_eq!(
            r[0].key.0, "198.51.100.7",
            "a later socket isn't the old flow"
        );
    }
}

mod module {
    use super::*;

    type Dumps = Arc<Mutex<Vec<std::io::Result<Vec<TcpSocket>>>>>;

    fn module(dumps: Dumps) -> KperfModule {
        KperfModule::with_readers(
            Box::new(|| Snapshot {
                tcp_out_segs: Some(1_000),
                ..Snapshot::default()
            }),
            Box::new(move || {
                let mut d = dumps.lock().unwrap();
                Some(if d.is_empty() {
                    Ok(Vec::new())
                } else {
                    d.remove(0)
                })
            }),
        )
    }

    fn connect(m: &KperfModule, src: &str, dst: &str, sni: &str) {
        let mut obs = flow(dst).tls().host(sni).observe();
        obs.event.src = addr(src);
        m.flow_hook().unwrap().on_flow(&FlowContext::of(&obs));
    }

    fn value(s: &[scribe_core::MetricSample], name: &str, host: &str, stat: &str) -> Option<f64> {
        s.iter()
            .find(|x| {
                x.name == name
                    && x.labels.get("host").map(String::as_str) == Some(host)
                    && x.labels.get("stat").map(String::as_str) == Some(stat)
            })
            .map(|x| x.value)
    }

    #[test]
    fn each_tick_reports_srtt_and_retransmits_per_host() {
        let dumps: Dumps = Arc::new(Mutex::new(vec![
            Ok(vec![open(
                "192.0.2.2:50000",
                "198.51.100.7:443",
                1,
                30_000,
                2,
            )]), // baseline
            Ok(vec![
                open("192.0.2.2:50000", "198.51.100.7:443", 1, 40_000, 5),
                open("192.0.2.2:50001", "198.51.100.7:443", 2, 20_000, 0),
                open("192.0.2.2:50002", "203.0.113.9:443", 3, 90_000, 1),
            ]),
        ]));
        let mut m = module(dumps);
        m.configure(&ConfigDoc::new("")).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        connect(&m, "192.0.2.2:50000", "198.51.100.7:443", "API.example.com");
        connect(&m, "192.0.2.2:50001", "198.51.100.7:443", "api.example.com");
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        let s = emitter.metrics();
        let host = "api.example.com";
        assert_eq!(value(&s, "kperf.srtt_ms", host, "count"), Some(2.0));
        assert_eq!(value(&s, "kperf.srtt_ms", host, "max"), Some(40.0));
        assert_eq!(value(&s, "kperf.srtt_ms", host, "p50"), Some(20.0));
        assert_eq!(value(&s, "kperf.retrans", host, "max"), Some(3.0));
        // Only connections that retransmitted count: one of the two.
        assert_eq!(value(&s, "kperf.retrans", host, "count"), Some(1.0));
        assert_eq!(value(&s, "kperf.retrans", host, "p50"), Some(3.0));
        assert_eq!(value(&s, "kperf.srtt_ms", "203.0.113.9", "p90"), Some(90.0));
        assert_eq!(
            value(&s, "kperf.retrans", "203.0.113.9", "count"),
            Some(1.0)
        );
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn a_failing_dump_is_a_warning_and_the_counters_go_on() {
        let dumps: Dumps = Arc::new(Mutex::new(vec![
            Ok(Vec::new()),
            Err(std::io::Error::from_raw_os_error(libc::EACCES)),
        ]));
        let mut m = module(dumps);
        m.configure(&ConfigDoc::new("")).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        assert!(
            matches!(m.health(), ModuleHealth::Degraded(ref w) if w.contains("open sockets")),
            "{:?}",
            m.health()
        );
        let s = emitter.metrics();
        assert!(s.iter().any(|x| x.name == "kperf.tcp_out_segs"));
        assert!(s.iter().all(|x| x.name != "kperf.srtt_ms"));
    }

    #[test]
    fn hosts_off_reads_no_sockets() {
        let dumps: Dumps = Arc::new(Mutex::new(vec![Ok(vec![open(
            "192.0.2.2:50000",
            "198.51.100.7:443",
            1,
            30_000,
            0,
        )])]));
        let mut m = module(dumps.clone());
        m.configure(&ConfigDoc::new("[modules.kperf]\nhosts = false\n"))
            .unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        assert!(emitter.metrics().iter().all(|x| x.name != "kperf.srtt_ms"));
        assert_eq!(dumps.lock().unwrap().len(), 1, "never read");
    }
}

/// The kernel's own dump: a connection this test opens shows up with its `tcp_info`.
#[cfg(target_os = "linux")]
#[test]
fn this_kernel_lists_an_open_connection_with_tcp_info() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    client.write_all(b"ping").unwrap();
    let local = client.local_addr().unwrap();
    let all = match scribe_module_kperf::sockdiag::dump() {
        Ok(all) => all,
        // Kernels built without CONFIG_INET_DIAG (Apple's container VM) have no handler; the
        // module reports that as a health warning. Distribution kernels have it, and the Tests
        // workflow sets SCRIBE_REQUIRE_SOCK_DIAG on Linux so this never skips there.
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os("SCRIBE_REQUIRE_SOCK_DIAG").is_none_or(|v| v.is_empty()) =>
        {
            eprintln!("this kernel has no sock_diag for TCP: {e}");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let mine = all
        .iter()
        .find(|s| s.src == local && s.state == TCP_ESTABLISHED)
        .unwrap_or_else(|| panic!("{local} not in {} sockets", all.len()));
    assert_eq!(mine.dst, listener.local_addr().unwrap());
    assert!(mine.rtt_us.is_some() && mine.total_retrans.is_some());
    assert!(all
        .iter()
        .any(|s| s.state == TCP_LISTEN && s.src == listener.local_addr().unwrap()));
}

#[test]
fn a_kernel_without_sock_diag_is_named_in_the_warning() {
    let mut m = KperfModule::with_readers(
        Box::new(|| Snapshot {
            tcp_out_segs: Some(1_000),
            ..Snapshot::default()
        }),
        Box::new(|| Some(Err(std::io::Error::from_raw_os_error(libc::ENOENT)))),
    );
    m.configure(&ConfigDoc::new("")).unwrap();
    let clock = FakeClock::at_unix(1_800_000_000);
    let (ctx, _emitter) = module_context(&clock);
    m.start(ctx).unwrap();
    assert!(
        matches!(m.health(), ModuleHealth::Degraded(ref w) if w.contains("CONFIG_INET_DIAG")),
        "{:?}",
        m.health()
    );
}

/// Windows: retransmit events from the flow hook, no socket list.
mod events {
    use super::*;
    use scribe_module_api::Retransmit;

    fn key(host: &str) -> (String, Option<String>) {
        (host.into(), None)
    }

    #[test]
    fn events_are_counted_per_connection_and_named_after_the_flow() {
        let mut s = Sockets::default();
        let (a, b) = (addr("192.0.2.2:50000"), addr("192.0.2.2:50001"));
        let remote = addr("198.51.100.7:443");
        s.flow(a, remote, key("api.example.com"));
        for _ in 0..3 {
            s.retransmit(a, remote);
        }
        s.retransmit(b, remote); // flow not seen: its IP
        s.retransmit(addr("127.0.0.1:50002"), addr("127.0.0.1:8080")); // loopback: left out
        let mut r = s.tick_events(60);
        r.sort_by(|x, y| x.key.cmp(&y.key));
        assert_eq!(
            r,
            vec![
                Reading {
                    key: key("198.51.100.7"),
                    srtt_ms: None,
                    retrans: Some(1.0),
                },
                Reading {
                    key: key("api.example.com"),
                    srtt_ms: None,
                    retrans: Some(3.0),
                },
            ]
        );
        assert!(s.tick_events(60).is_empty(), "a new interval");
    }

    #[test]
    fn names_unused_for_keep_ticks_are_forgotten() {
        let mut s = Sockets::default();
        let (local, remote) = (addr("192.0.2.2:50000"), addr("198.51.100.7:443"));
        s.flow(local, remote, key("api.example.com"));
        s.tick_events(2);
        s.retransmit(local, remote); // used: kept on
        assert_eq!(s.tick_events(2)[0].key.0, "api.example.com");
        for _ in 0..3 {
            s.tick_events(2);
        }
        s.retransmit(local, remote);
        assert_eq!(s.tick_events(2)[0].key.0, "198.51.100.7");
    }

    #[test]
    fn the_module_reports_retransmits_without_a_socket_reader() {
        let mut m = KperfModule::with_reader(Box::new(|| Snapshot {
            tcp_out_segs: Some(1_000),
            ..Snapshot::default()
        }));
        m.configure(&ConfigDoc::new("")).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        let mut obs = flow("198.51.100.7:443")
            .tls()
            .host("api.example.com")
            .observe();
        obs.event.src = addr("192.0.2.2:50000");
        let hook = m.flow_hook().unwrap();
        hook.on_flow(&FlowContext::of(&obs));
        let r = Retransmit {
            local: addr("192.0.2.2:50000"),
            remote: addr("198.51.100.7:443"),
        };
        hook.on_retransmit(&r);
        hook.on_retransmit(&r);
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        let s = emitter.metrics();
        let get = |stat: &str| {
            s.iter()
                .find(|x| {
                    x.name == "kperf.retrans"
                        && x.labels.get("host").map(String::as_str) == Some("api.example.com")
                        && x.labels.get("stat").map(String::as_str) == Some(stat)
                })
                .map(|x| x.value)
        };
        assert_eq!((get("count"), get("max")), (Some(1.0), Some(2.0)));
        assert!(
            s.iter().all(|x| x.name != "kperf.srtt_ms"),
            "no RTT from events"
        );
        assert_eq!(m.health(), ModuleHealth::Healthy);
    }

    #[test]
    fn hibernation_drops_the_events_so_far() {
        let mut m = KperfModule::with_reader(Box::new(Snapshot::default));
        m.configure(&ConfigDoc::new("")).unwrap();
        let clock = FakeClock::at_unix(1_800_000_000);
        let (ctx, emitter) = module_context(&clock);
        m.start(ctx).unwrap();
        m.flow_hook().unwrap().on_retransmit(&Retransmit {
            local: addr("192.0.2.2:50000"),
            remote: addr("198.51.100.7:443"),
        });
        m.pause();
        m.resume();
        clock.advance(Duration::from_secs(60));
        m.tick(scribe_core::Clock::now(&clock));
        assert!(emitter.metrics().iter().all(|x| x.name != "kperf.retrans"));
    }
}
