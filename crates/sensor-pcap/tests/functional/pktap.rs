//! macOS packets with their program (`pktap`): the header, the shifted filter, and flows that wait
//! for the packet that names their program.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::{FlowKind, Observation};
use scribe_sensor_pcap::decode::{decode, supported, LINKTYPE_ETHERNET, TCP_ACK, TCP_SYN};
use scribe_sensor_pcap::flows::{FlowTracker, Programs, TrackerOptions, OWNER_WAIT};
use scribe_sensor_pcap::pktap::{parse, shift_filter, Insn, DLT_PKTAP, HEADER_LEN, LINKTYPE_PKTAP};
use scribe_test_support::packets::{tcp_frame, udp_frame};

const OUT: bool = true;
const IN: bool = false;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn at(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000) + Duration::from_millis(ms)
}

/// `frame` behind a `struct pktap_header`: the process, the effective process, the direction.
fn tapped(
    frame: &[u8],
    process: Option<(i32, &str)>,
    effective: Option<(i32, &str)>,
    outgoing: bool,
) -> Vec<u8> {
    let mut h = vec![0u8; HEADER_LEN];
    let mut put = |i: usize, b: &[u8]| h[i..i + b.len()].copy_from_slice(b);
    put(0, &(HEADER_LEN as u32).to_ne_bytes());
    put(4, &1u32.to_ne_bytes());
    put(8, &(LINKTYPE_ETHERNET as u32).to_ne_bytes());
    put(12, b"en0");
    put(36, &(if outgoing { 2u32 } else { 1 }).to_ne_bytes());
    for (pid_at, name_at, p) in [(52, 56, process), (84, 88, effective)] {
        let (pid, name) = p.unwrap_or((-1, ""));
        put(pid_at, &pid.to_ne_bytes());
        put(name_at, name.as_bytes());
    }
    h.extend_from_slice(frame);
    h
}

/// Every program but `curl` had ended when asked.
fn tracker() -> FlowTracker {
    let paths = |pid, name: &str| (name == "curl").then(|| format!("/opt/{pid}/curl"));
    FlowTracker::new(TrackerOptions {
        programs: Some(Programs(std::sync::Arc::new(paths))),
        local: vec!["192.0.2.10".parse().unwrap()],
        ..TrackerOptions::default()
    })
}

fn push(t: &mut FlowTracker, ms: u64, data: &[u8]) -> Vec<Observation> {
    t.push(&decode(DLT_PKTAP, data, at(ms)).expect("a packet"))
}

/// Kind, pid and name of each observation.
fn seen(obs: &[Observation]) -> Vec<(FlowKind, Option<u32>, Option<&str>)> {
    obs.iter()
        .map(|o| (o.event.kind, o.event.pid, o.event.process_path.as_deref()))
        .collect()
}

/// A DNS message of id 7: a query, or the answer to it.
fn dns(answer: bool) -> Vec<u8> {
    let mut m = vec![0, 7, if answer { 0x80 } else { 0 }, 0, 0, 1];
    m.resize(12, 0);
    m.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

#[test]
fn the_header_names_the_app_behind_a_service_else_the_process() {
    let frame = udp_frame(
        addr("192.0.2.10:5000"),
        addr("198.51.100.53:53"),
        b"x",
        true,
    );
    let both = tapped(
        &frame,
        Some((544, "mDNSResponder")),
        Some((900, "Example")),
        IN,
    );
    let t = parse(&both).unwrap();
    let owner = t.owner.unwrap();
    assert_eq!((owner.pid, owner.name), (900, "Example"));
    assert!(!t.outgoing);
    assert_eq!((t.linktype, t.frame), (LINKTYPE_ETHERNET, &frame[..]));

    let one = tapped(&frame, Some((77, "curl")), None, OUT);
    let t = parse(&one).unwrap();
    assert_eq!(t.owner.map(|o| (o.pid, o.name)), Some((77, "curl")));
    assert!(t.outgoing);
    // The longest name fills its field without a NUL.
    let long = tapped(&frame, Some((78, "seventeen-letters")), None, OUT);
    assert_eq!(
        parse(&long).unwrap().owner.unwrap().name,
        "seventeen-letters"
    );

    for nobody in [None, Some((0, "kernel_task"))] {
        assert_eq!(
            parse(&tapped(&frame, nobody, None, OUT)).unwrap().owner,
            None
        );
    }
}

#[test]
fn short_headers_and_other_records_are_left_out() {
    let frame = udp_frame(
        addr("192.0.2.10:5000"),
        addr("198.51.100.53:53"),
        b"x",
        true,
    );
    let whole = tapped(&frame, Some((77, "curl")), None, OUT);
    for cut in 0..HEADER_LEN {
        assert!(parse(&whole[..cut]).is_none(), "{cut} bytes");
    }
    let changed = |i: usize, v: u32| {
        let mut w = whole.clone();
        w[i..i + 4].copy_from_slice(&v.to_ne_bytes());
        w
    };
    assert!(parse(&changed(0, 8)).is_none(), "header shorter than ours");
    assert!(
        parse(&changed(0, u32::MAX)).is_none(),
        "header past the end"
    );
    assert!(parse(&changed(4, 2)).is_none(), "not a packet");
    let nested = changed(8, DLT_PKTAP as u32);
    assert!(
        decode(DLT_PKTAP, &nested, at(0)).is_none(),
        "pktap in pktap"
    );
    assert!(supported(DLT_PKTAP) && supported(LINKTYPE_PKTAP));
    let p = decode(LINKTYPE_PKTAP, &whole, at(0)).unwrap();
    assert_eq!(p.src, addr("192.0.2.10:5000"));
    assert!(decode(LINKTYPE_ETHERNET, &frame, at(0))
        .unwrap()
        .owner
        .is_none());
}

#[test]
fn a_shifted_filter_moves_packet_offsets_only() {
    let insn = |code, k| Insn {
        code,
        jt: 1,
        jf: 2,
        k,
    };
    // ldh [12] · ldxb 4*([14]&0xf) · ldh [x + 14] · jeq #0x800 · ld #len · ld M[3] · ret #65535
    let before = [
        insn(0x28, 12),
        insn(0xb1, 14),
        insn(0x48, 14),
        insn(0x15, 0x800),
        insn(0x80, 0),
        insn(0x60, 3),
        insn(0x06, 65_535),
    ];
    let mut after = before;
    shift_filter(&mut after, 156);
    let k: Vec<u32> = after.iter().map(|i| i.k).collect();
    assert_eq!(k, [168, 170, 170, 0x800, 0, 3, 65_535]);
    for (a, b) in after.iter().zip(&before) {
        assert_eq!((a.code, a.jt, a.jf), (b.code, b.jt, b.jf));
    }
}

#[test]
fn a_dns_lookup_waits_for_the_answer_that_names_its_program() {
    let (client, server) = (addr("192.0.2.10:5000"), addr("198.51.100.53:53"));
    let mut t = tracker();
    let query = udp_frame(client, server, &dns(false), true);
    assert!(
        push(&mut t, 0, &tapped(&query, None, None, OUT)).is_empty(),
        "held"
    );
    let answer = udp_frame(server, client, &dns(true), false);
    let service = Some((544, "mDNSResponder"));
    let obs = push(
        &mut t,
        30,
        &tapped(&answer, service, Some((900, "Example")), IN),
    );
    assert_eq!(
        seen(&obs),
        [
            (FlowKind::NewFlow, Some(900), Some("Example")),
            (FlowKind::DnsResponse, None, None),
        ],
        "the lookup first, then its answer"
    );
    assert_eq!(obs[0].event.ts, at(0), "the time of the query");
    assert_eq!(obs[1].dns_rtt, Some(Duration::from_millis(30)));
}

#[test]
fn a_udp_flow_nobody_names_goes_out_after_the_wait_in_order() {
    let (client, server) = (addr("192.0.2.10:5000"), addr("203.0.113.9:443"));
    let mut t = tracker();
    let initial = udp_frame(client, server, &[0xc3; 40], true);
    let nameless = tapped(&initial, None, None, OUT);
    assert!(push(&mut t, 0, &nameless).is_empty());
    assert!(
        push(&mut t, 10, &nameless).is_empty(),
        "the next Initial waits too"
    );
    let wait = OWNER_WAIT.as_millis() as u64;
    assert!(t.tick(at(wait - 1)).is_empty());
    assert_eq!(
        seen(&t.tick(at(wait))),
        [
            (FlowKind::NewFlow, None, None),
            (FlowKind::Payload, None, None)
        ]
    );
    // Closed while waiting (capture stops): nothing is lost.
    let other = udp_frame(addr("192.0.2.10:5001"), server, &[0xc3; 40], true);
    assert!(push(&mut t, wait + 1, &tapped(&other, None, None, OUT)).is_empty());
    let kinds: Vec<FlowKind> = t.flush().iter().map(|o| o.event.kind).collect();
    assert_eq!(kinds, [FlowKind::Close, FlowKind::NewFlow, FlowKind::Close]);
}

#[test]
fn a_tcp_flow_gets_the_program_of_its_own_side() {
    let (client, server) = (addr("192.0.2.10:5000"), addr("203.0.113.9:80"));
    let mut t = tracker();
    let syn = tcp_frame(client, server, 1, 0, TCP_SYN, b"", true);
    push(&mut t, 0, &tapped(&syn, None, None, OUT));
    // The same packet seen arriving names the other end's program: not this flow's.
    push(&mut t, 0, &tapped(&syn, Some((5, "server")), None, IN));
    let syn_ack = tcp_frame(server, client, 9, 2, TCP_SYN | TCP_ACK, b"", false);
    push(&mut t, 5, &tapped(&syn_ack, Some((77, "curl")), None, IN));
    let get = |seq| {
        tcp_frame(
            client,
            server,
            seq,
            10,
            TCP_ACK,
            b"GET / HTTP/1.1\r\n\r\n",
            true,
        )
    };
    let obs = push(&mut t, 6, &tapped(&get(2), None, None, OUT));
    assert_eq!(
        seen(&obs),
        [(FlowKind::NewFlow, Some(77), Some("/opt/77/curl"))]
    );
    let obs = push(&mut t, 7, &tapped(&get(20), None, None, OUT));
    assert_eq!(
        seen(&obs),
        [(FlowKind::Payload, Some(77), Some("/opt/77/curl"))]
    );
}

#[test]
fn programs_are_left_out_unless_asked_for() {
    let (client, server) = (addr("192.0.2.10:5000"), addr("198.51.100.53:53"));
    let mut t = FlowTracker::new(TrackerOptions::default());
    let query = udp_frame(client, server, &dns(false), true);
    let obs = push(&mut t, 0, &tapped(&query, Some((77, "dig")), None, OUT));
    assert_eq!(
        seen(&obs),
        [(FlowKind::NewFlow, None, None)],
        "at once, unnamed"
    );
}
