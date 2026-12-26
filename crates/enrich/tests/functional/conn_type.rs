//! Connection types: content first, then the port as a guess, and guesses the content rules out.

use scribe_core::{ConnType, FlowKind, Protocol, Security, TypeLabel};
use scribe_enrich::{classify, Enricher};
use scribe_test_support::packets::dns::{query, TYPE_A};
use scribe_test_support::packets::http::get_request;
use scribe_test_support::packets::tls::{client_hello, ClientHelloOptions};
use scribe_test_support::{flow, FakeClock};

/// The type the enricher gives a new connection to `to` with these first bytes.
fn enriched(to: &str, udp: bool, head: Option<&[u8]>) -> TypeLabel {
    let mut f = flow(to);
    if udp {
        f = f.udp();
    }
    let mut obs = match head {
        Some(head) => f.payload(head).observe(),
        None => f.observe(),
    };
    obs.event.kind = FlowKind::NewFlow;
    obs.event.security = Security::Unknown;
    Enricher::new(std::sync::Arc::new(FakeClock::default()), 10).enrich(&mut obs);
    obs.event.conn_type.expect("a new connection gets a type")
}

fn hello(alpn: &[&str]) -> Vec<u8> {
    client_hello(&ClientHelloOptions {
        sni: Some("api.example.com".into()),
        tls13: true,
        alpn: alpn.iter().map(|a| (*a).into()).collect(),
        ..Default::default()
    })
}

const SURE: fn(ConnType) -> TypeLabel = TypeLabel::sure;
const GUESS: fn(ConnType) -> TypeLabel = TypeLabel::guess;

#[test]
fn content_shows_the_type_on_any_port() {
    let tcp_dns = {
        let q = query(7, "example.com", TYPE_A);
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend(q);
        m
    };
    let cases: [(&str, bool, Vec<u8>, ConnType); 14] = [
        (
            "192.0.2.1:2222",
            false,
            b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(),
            ConnType::Ssh,
        ),
        (
            "192.0.2.1:9000",
            false,
            get_request("example.com", "/a"),
            ConnType::Http,
        ),
        (
            "192.0.2.1:9443",
            false,
            hello(&["h2", "http/1.1"]),
            ConnType::Https,
        ),
        ("192.0.2.1:9443", false, hello(&["dot"]), ConnType::Dns),
        (
            "192.0.2.1:443",
            false,
            hello(&["apns-security-v3"]),
            ConnType::Push,
        ),
        ("192.0.2.1:5300", false, tcp_dns, ConnType::Dns),
        (
            "192.0.2.1:7000",
            false,
            b"GET /info RTSP/1.0\r\n\r\n".to_vec(),
            ConnType::AirPlay,
        ),
        (
            "192.0.2.1:2525",
            false,
            b"EHLO example.com\r\n".to_vec(),
            ConnType::Mail,
        ),
        (
            "192.0.2.1:6000",
            false,
            b"\x13BitTorrent protocol\0\0".to_vec(),
            ConnType::BitTorrent,
        ),
        (
            "192.0.2.1:5400",
            false,
            vec![0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f],
            ConnType::Database,
        ),
        (
            "192.0.2.1:5300",
            true,
            query(7, "example.com", TYPE_A),
            ConnType::Dns,
        ),
        (
            "224.0.0.251:5353",
            true,
            query(0, "_ipp._tcp.local", 12),
            ConnType::Discovery,
        ),
        (
            "192.0.2.1:40000",
            true,
            [&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42][..], &[7; 12]].concat(),
            ConnType::Call,
        ),
        (
            "192.0.2.1:123",
            true,
            [&[0x23][..], &[0; 47]].concat(),
            ConnType::Ntp,
        ),
    ];
    for (to, udp, head, want) in cases {
        assert_eq!(enriched(to, udp, Some(&head)), SURE(want), "{to} {want:?}");
    }
}

#[test]
fn the_port_is_a_guess_when_the_content_says_nothing() {
    for (to, udp, want) in [
        ("192.0.2.1:22", false, ConnType::Ssh),
        ("192.0.2.1:443", false, ConnType::Https),
        ("192.0.2.1:143", false, ConnType::Mail),
        ("192.0.2.1:62078", false, ConnType::AppleDevice),
        ("192.0.2.1:3722", true, ConnType::AppleDevice),
        ("192.0.2.1:53", true, ConnType::Dns),
    ] {
        assert_eq!(enriched(to, udp, None), GUESS(want), "{to}");
    }
    // Encrypted, and the greeting names no protocol: the port's, or nothing better.
    assert_eq!(
        enriched("192.0.2.1:993", false, Some(&hello(&[]))),
        GUESS(ConnType::Mail)
    );
    assert_eq!(
        enriched("192.0.2.1:9443", false, Some(&hello(&[]))),
        SURE(ConnType::Encrypted)
    );
}

#[test]
fn content_that_speaks_against_the_port_drops_the_guess() {
    for to in ["192.0.2.1:443", "192.0.2.1:80", "192.0.2.1:22"] {
        assert_eq!(
            enriched(to, false, Some(b"\x01\x02custom")),
            SURE(ConnType::Other),
            "{to}"
        );
    }
    assert_eq!(
        enriched("192.0.2.1:49999", false, None),
        SURE(ConnType::Other)
    );
}

#[test]
fn stored_flows_without_their_bytes_still_get_a_guess() {
    let mut event = flow("192.0.2.1:22").build();
    event.security = Security::Plaintext;
    assert_eq!(classify(&event, None, &[]), GUESS(ConnType::Ssh));
    event.dst_port = 443;
    assert_eq!(classify(&event, None, &[]), SURE(ConnType::Other));
    event.dst_port = 49152;
    event.process_path = Some("/usr/libexec/remotepairingd".into());
    assert_eq!(classify(&event, None, &[]), GUESS(ConnType::AppleDevice));
    event.proto = Protocol::Quic;
    event.security = Security::Quic;
    event.dst_port = 443;
    assert_eq!(classify(&event, None, &[]), GUESS(ConnType::Https));
}

#[test]
fn ids_and_labels_are_unique_and_read_back() {
    let ids: std::collections::BTreeSet<_> = ConnType::ALL.iter().map(|t| t.id()).collect();
    assert_eq!(ids.len(), ConnType::ALL.len());
    for t in ConnType::ALL {
        assert_eq!(ConnType::from_id(t.id()), Some(t));
    }
    assert_eq!(GUESS(ConnType::Ssh).text(), "SSH?");
}
