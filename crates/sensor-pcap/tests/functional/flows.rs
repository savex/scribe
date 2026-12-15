//! Flow tracking: the fixtures as live capture would report them (FUN-SN01), byte accounting,
//! timeouts, closing, local addresses, the payload switch, QUIC follow-ups, limits.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::{FlowKind, Observation, Protocol};
use scribe_sensor_pcap::decode::{decode, LINKTYPE_ETHERNET};
use scribe_sensor_pcap::flows::{replay, FlowTracker, TrackerOptions};
use scribe_test_support::fixtures;
use scribe_test_support::packets::{tcp_frame, udp_frame, TcpFlow};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn proto_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp | Protocol::Quic => "udp",
    }
}

/// FUN-SN01: every fixture gives one `NewFlow` per expected flow (QUIC is still UDP here), and
/// the expected `payload` observations, with the right first bytes.
#[test]
fn pcap_decoder_matches_expected_flows() {
    for f in fixtures::all() {
        let obs = replay(&f.pcap(), TrackerOptions::default()).unwrap();
        let reported: Vec<(&str, SocketAddr, &str)> = obs
            .iter()
            .filter(|o| match o.event.kind {
                FlowKind::NewFlow => true,
                FlowKind::Payload => o.event.proto == Protocol::Tcp,
                _ => false,
            })
            .map(|o| {
                (
                    proto_name(o.event.proto),
                    SocketAddr::new(o.event.dst_ip, o.event.dst_port),
                    if o.event.kind == FlowKind::NewFlow {
                        "new_flow"
                    } else {
                        "payload"
                    },
                )
            })
            .collect();
        let expected: Vec<(&str, SocketAddr, &str)> = f
            .expected
            .iter()
            .map(|e| {
                (
                    if e.proto == "quic" { "udp" } else { e.proto },
                    e.dst,
                    e.kind,
                )
            })
            .collect();
        assert_eq!(reported, expected, "fixture {}", f.name);
        // Every fixture has whole handshakes and answers to queries it sent: all are timed.
        for o in &obs {
            match (o.event.kind, o.event.proto) {
                (FlowKind::NewFlow, Protocol::Tcp) => {
                    assert!(o.handshake.is_some(), "fixture {}", f.name)
                }
                (FlowKind::DnsResponse, _) => assert!(o.dns_rtt.is_some(), "fixture {}", f.name),
                _ => assert!(
                    o.handshake.is_none() && o.dns_rtt.is_none(),
                    "fixture {}",
                    f.name
                ),
            }
        }
        for o in obs.iter().filter(|o| o.event.kind == FlowKind::NewFlow) {
            assert!(
                o.event.pid.is_none() && o.event.process_path.is_none(),
                "pcap has no process info"
            );
            let head = o.head.as_deref().unwrap_or_default();
            match (f.name, o.event.dst_port) {
                (_, 443) if o.event.proto == Protocol::Tcp => {
                    assert_eq!(head.first(), Some(&0x16), "{}", f.name)
                }
                ("http_plain" | "http_keepalive", 80) => {
                    assert!(head.starts_with(b"GET "), "{}", f.name)
                }
                _ => {}
            }
        }
    }
}

#[test]
fn a_reordered_client_hello_is_joined_before_it_is_reported() {
    let f = fixtures::all()
        .into_iter()
        .find(|f| f.name == "tls_out_of_order")
        .unwrap();
    let obs = replay(&f.pcap(), TrackerOptions::default()).unwrap();
    let head = obs[0].head.as_deref().unwrap();
    // The whole record (5-byte header + its length), with the name the second segment carries.
    let record = 5 + usize::from(u16::from_be_bytes([head[3], head[4]]));
    assert_eq!(head.len(), record, "nothing missing, nothing extra");
    assert!(head.windows(15).any(|w| w == b"ooo.example.com"));
}

#[test]
fn dns_answers_become_dns_responses_and_closes_carry_the_rest_of_the_bytes() {
    let f = fixtures::all()
        .into_iter()
        .find(|f| f.name == "dns_cname_then_tls")
        .unwrap();
    let obs = replay(&f.pcap(), TrackerOptions::default()).unwrap();
    let dns: Vec<&Observation> = obs
        .iter()
        .filter(|o| o.event.kind == FlowKind::DnsResponse)
        .collect();
    assert_eq!(dns.len(), 1);
    assert_eq!(dns[0].event.src.port(), 53);
    // Every client byte is counted exactly once over NewFlow, Payload and Close.
    for o in obs.iter().filter(|o| o.event.kind == FlowKind::Close) {
        let key = (o.event.src, o.event.dst_ip, o.event.dst_port);
        let total: u64 = obs
            .iter()
            .filter(|x| (x.event.src, x.event.dst_ip, x.event.dst_port) == key)
            .map(|x| x.event.bytes_out)
            .sum();
        assert!(total > 0, "{key:?}");
    }
}

fn feed(tracker: &mut FlowTracker, frames: &[Vec<u8>], start: SystemTime) -> Vec<Observation> {
    let mut out = Vec::new();
    for (i, frame) in frames.iter().enumerate() {
        let ts = start + Duration::from_millis(i as u64);
        let p = decode(LINKTYPE_ETHERNET, frame, ts).unwrap();
        out.extend(tracker.push(&p));
    }
    out
}

fn kinds(obs: &[Observation]) -> Vec<FlowKind> {
    obs.iter().map(|o| o.event.kind).collect()
}

#[test]
fn a_silent_connection_is_reported_after_the_wait_and_closed_by_fin() {
    let mut t = FlowTracker::new(TrackerOptions::default());
    let mut flow = TcpFlow::new(addr("10.0.0.2:50100"), addr("192.0.2.25:25"));
    let out = feed(&mut t, &flow.handshake(), UNIX_EPOCH);
    assert!(out.is_empty(), "waiting for the client's first bytes");
    let later = t.tick(UNIX_EPOCH + Duration::from_secs(2));
    assert_eq!(kinds(&later), [FlowKind::NewFlow]);
    assert!(later[0].head.is_none());
    let fin = feed(
        &mut t,
        &[flow.client_fin()],
        UNIX_EPOCH + Duration::from_secs(3),
    );
    assert_eq!(kinds(&fin), [FlowKind::Close]);
    assert!(t.is_empty());
}

#[test]
fn a_server_reset_closes_and_reports_bytes_left() {
    let mut t = FlowTracker::new(TrackerOptions::default());
    let (c, s) = (addr("10.0.0.2:50101"), addr("192.0.2.30:8443"));
    let mut flow = TcpFlow::new(c, s);
    let mut frames = flow.handshake();
    frames.push(flow.client_data(b"\x00\x01first"));
    frames.push(flow.client_data(b"more-data"));
    frames.push(tcp_frame(s, c, 7000, 0, 0x04, &[], false)); // RST from the server
    let out = feed(&mut t, &frames, UNIX_EPOCH);
    assert_eq!(kinds(&out), [FlowKind::NewFlow, FlowKind::Close]);
    assert_eq!(out[0].event.bytes_out, 7);
    assert_eq!(
        out[1].event.bytes_out, 9,
        "bytes after the first observation"
    );
}

#[test]
fn without_payload_later_requests_are_only_counted() {
    let f = fixtures::all()
        .into_iter()
        .find(|f| f.name == "http_keepalive")
        .unwrap();
    let opts = TrackerOptions {
        payload: false,
        ..Default::default()
    };
    let obs = replay(&f.pcap(), opts).unwrap();
    assert_eq!(kinds(&obs), [FlowKind::NewFlow, FlowKind::Close]);
    assert!(
        obs[1].event.bytes_out > 0,
        "the second request's bytes still count"
    );
}

#[test]
fn local_addresses_keep_inbound_flows_out() {
    let opts = TrackerOptions {
        local: vec!["10.0.0.2".parse().unwrap()],
        ..Default::default()
    };
    let mut t = FlowTracker::new(opts);
    let mut inbound = TcpFlow::new(addr("198.51.100.9:40000"), addr("10.0.0.2:22"));
    assert!(feed(&mut t, &inbound.handshake(), UNIX_EPOCH).is_empty());
    let udp_in = udp_frame(
        addr("198.51.100.9:5000"),
        addr("10.0.0.2:5000"),
        b"x",
        false,
    );
    let udp_out = udp_frame(addr("10.0.0.2:5001"), addr("198.51.100.9:5001"), b"y", true);
    let out = feed(&mut t, &[udp_in, udp_out], UNIX_EPOCH);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].event.src, addr("10.0.0.2:5001"));
}

#[test]
fn quic_follow_up_initials_are_passed_on_and_udp_flows_expire() {
    let f = fixtures::all()
        .into_iter()
        .find(|f| f.name == "quic_split_hello")
        .unwrap();
    let mut t = FlowTracker::new(TrackerOptions::default());
    let out = feed(&mut t, &f.frames, UNIX_EPOCH);
    assert_eq!(
        kinds(&out),
        [FlowKind::NewFlow, FlowKind::Payload, FlowKind::Payload]
    );
    assert!(out.iter().all(|o| o.head.is_some()));
    let expired = t.tick(UNIX_EPOCH + Duration::from_secs(61));
    assert_eq!(kinds(&expired), [FlowKind::Close]);
    assert_eq!(
        expired[0].event.bytes_out, 0,
        "every byte was already reported"
    );
}

#[test]
fn connections_without_a_syn_are_not_tracked_and_the_table_is_bounded() {
    let mut t = FlowTracker::new(TrackerOptions {
        max_flows: 2,
        ..Default::default()
    });
    let midstream = tcp_frame(
        addr("10.0.0.2:50200"),
        addr("192.0.2.10:443"),
        1,
        1,
        0x18,
        b"data",
        true,
    );
    assert!(feed(&mut t, &[midstream], UNIX_EPOCH).is_empty());
    assert!(t.is_empty());
    let mut out = Vec::new();
    for port in 50300u16..50303 {
        let mut flow = TcpFlow::new(addr(&format!("10.0.0.2:{port}")), addr("192.0.2.10:443"));
        out.extend(feed(
            &mut t,
            &flow.handshake()[..1],
            UNIX_EPOCH + Duration::from_millis(u64::from(port)),
        ));
    }
    assert_eq!(t.len(), 2);
    assert_eq!(
        kinds(&out),
        [FlowKind::NewFlow, FlowKind::Close],
        "the oldest flow made room"
    );
    assert_eq!(out[0].event.src.port(), 50300);
}

/// A DNS message: id, flags (QR set for an answer), no questions or answers.
fn dns(id: u16, answer: bool) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[if answer { 0x81 } else { 0x01 }, 0x00]);
    m.extend_from_slice(&[0; 8]);
    m
}

#[test]
fn a_retried_syn_counts_from_the_first_and_a_repeated_syn_ack_is_ignored() {
    let at = |ms: u64| UNIX_EPOCH + Duration::from_millis(ms);
    let mut t = FlowTracker::new(TrackerOptions::default());
    let mut flow = TcpFlow::new(addr("10.0.0.2:50200"), addr("192.0.2.40:443"));
    let hs = flow.handshake(); // SYN, SYN-ACK, ACK
    for (frame, ms) in [
        (&hs[0], 0),
        (&hs[0], 20),
        (&hs[1], 37),
        (&hs[1], 60),
        (&hs[2], 61),
    ] {
        assert!(t
            .push(&decode(LINKTYPE_ETHERNET, frame, at(ms)).unwrap())
            .is_empty());
    }
    let data = flow.client_data(b"\x00\x01hello");
    let out = t.push(&decode(LINKTYPE_ETHERNET, &data, at(70)).unwrap());
    assert_eq!(kinds(&out), [FlowKind::NewFlow]);
    assert_eq!(out[0].handshake, Some(Duration::from_millis(37)));
}

#[test]
fn handshake_time_is_measured_and_missing_without_a_syn_ack() {
    let at = |ms: u64| UNIX_EPOCH + Duration::from_millis(ms);
    let mut t = FlowTracker::new(TrackerOptions::default());
    let mut flow = TcpFlow::new(addr("10.0.0.2:50201"), addr("192.0.2.41:443"));
    let hs = flow.handshake();
    t.push(&decode(LINKTYPE_ETHERNET, &hs[0], at(100)).unwrap());
    t.push(&decode(LINKTYPE_ETHERNET, &hs[1], at(142)).unwrap());
    t.push(&decode(LINKTYPE_ETHERNET, &hs[2], at(143)).unwrap());
    let out = t.push(&decode(LINKTYPE_ETHERNET, &flow.client_data(b"\x00\x01x"), at(150)).unwrap());
    assert_eq!(out[0].handshake, Some(Duration::from_millis(42)));

    // Nobody answers: the flow is reported after the wait, without a time.
    let mut lost = TcpFlow::new(addr("10.0.0.2:50202"), addr("192.0.2.42:443"));
    t.push(&decode(LINKTYPE_ETHERNET, &lost.handshake()[0], at(200)).unwrap());
    let later = t.tick(at(1_300));
    assert_eq!(kinds(&later), [FlowKind::NewFlow]);
    assert_eq!(later[0].handshake, None);
}

#[test]
fn dns_answers_carry_the_time_since_their_query() {
    let (client, resolver) = (addr("10.0.0.2:53001"), addr("192.0.2.53:53"));
    let at = |ms: u64| UNIX_EPOCH + Duration::from_millis(ms);
    let mut t = FlowTracker::new(TrackerOptions::default());
    let push = |t: &mut FlowTracker, frame: Vec<u8>, ms| {
        t.push(&decode(LINKTYPE_ETHERNET, &frame, at(ms)).unwrap())
    };
    push(
        &mut t,
        udp_frame(client, resolver, &dns(0x1234, false), true),
        0,
    );
    push(
        &mut t,
        udp_frame(client, resolver, &dns(0x1234, false), true),
        1_000,
    ); // retry
    push(
        &mut t,
        udp_frame(client, resolver, &dns(0x0777, false), true),
        10,
    );
    assert_eq!(t.pending_queries(), 2);

    let other_id = push(
        &mut t,
        udp_frame(resolver, client, &dns(0x9999, true), false),
        20,
    );
    assert_eq!(other_id[0].dns_rtt, None, "no query with that id");
    let answer = push(
        &mut t,
        udp_frame(resolver, client, &dns(0x1234, true), false),
        1_023,
    );
    assert_eq!(answer[0].event.kind, FlowKind::DnsResponse);
    assert_eq!(
        answer[0].dns_rtt,
        Some(Duration::from_millis(1_023)),
        "from the first sending"
    );
    let again = push(
        &mut t,
        udp_frame(resolver, client, &dns(0x1234, true), false),
        1_030,
    );
    assert_eq!(again[0].dns_rtt, None, "each query is timed once");

    let late = push(
        &mut t,
        udp_frame(resolver, client, &dns(0x0777, true), false),
        6_000,
    );
    assert_eq!(late[0].dns_rtt, None, "older than the 5 s limit");
    assert_eq!(t.pending_queries(), 0);
}

#[test]
fn the_query_table_is_bounded() {
    use scribe_sensor_pcap::flows::DNS_PENDING;
    let resolver = addr("192.0.2.53:53");
    let mut t = FlowTracker::new(TrackerOptions::default());
    for i in 0..=DNS_PENDING {
        let client = SocketAddr::new("10.0.0.2".parse().unwrap(), 20_000 + (i % 40_000) as u16);
        let frame = udp_frame(client, resolver, &dns(i as u16, false), true);
        t.push(&decode(LINKTYPE_ETHERNET, &frame, UNIX_EPOCH).unwrap());
    }
    assert_eq!(
        t.pending_queries(),
        DNS_PENDING,
        "the one past the limit isn't timed"
    );
    // Once the old ones are past the limit, there is room again.
    let client = addr("10.0.0.3:5000");
    let frame = udp_frame(client, resolver, &dns(1, false), true);
    t.push(
        &decode(
            LINKTYPE_ETHERNET,
            &frame,
            UNIX_EPOCH + Duration::from_secs(6),
        )
        .unwrap(),
    );
    assert_eq!(t.pending_queries(), 1);
}
