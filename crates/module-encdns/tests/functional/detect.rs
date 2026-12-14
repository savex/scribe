//! Which flows count as DNS over TLS, QUIC or HTTPS.

use scribe_core::Observation;
use scribe_module_encdns::{detect, resolvers, Kind, ResolverList};
use scribe_test_support::flow;
use scribe_test_support::packets::quic::client_initials;
use scribe_test_support::packets::tls::{client_hello, ClientHelloOptions};

fn hello(sni: Option<&str>, alpn: &[&str]) -> Vec<u8> {
    client_hello(&ClientHelloOptions {
        sni: sni.map(str::to_owned),
        tls13: true,
        alpn: alpn.iter().map(|a| (*a).to_owned()).collect(),
        ..Default::default()
    })
}

/// A QUIC Initial datagram carrying the whole ClientHello.
fn initial(sni: &str, alpn: &[&str]) -> Vec<u8> {
    client_initials(&[0x61; 8], &hello(Some(sni), alpn)[5..], 1000).remove(0)
}

fn with_head(mut obs: Observation, head: Vec<u8>) -> Observation {
    obs.head = Some(head);
    obs
}

fn kind(obs: &Observation, list: &ResolverList) -> Option<(Kind, String)> {
    detect(&obs.event, obs.head.as_deref(), list).map(|d| (d.kind, d.resolver))
}

#[test]
fn tls_on_port_853_is_dns_over_tls() {
    let obs = flow("198.51.100.53:853")
        .host("dns.example.net")
        .tls()
        .observe();
    assert_eq!(
        kind(&obs, &ResolverList::default()),
        Some((Kind::Dot, "dns.example.net".into()))
    );
}

#[test]
fn alpn_dot_on_another_port_is_dns_over_tls() {
    let obs = with_head(
        flow("198.51.100.53:8853").tls().observe(),
        hello(None, &["dot"]),
    );
    assert_eq!(
        kind(&obs, &ResolverList::default()),
        Some((Kind::Dot, "198.51.100.53".into())),
        "no host name: the resolver is the address"
    );
}

#[test]
fn quic_on_port_853_is_dns_over_quic() {
    let obs = flow("198.51.100.53:853")
        .host("dns.example.net")
        .quic()
        .observe();
    assert_eq!(
        kind(&obs, &ResolverList::default()),
        Some((Kind::Doq, "dns.example.net".into()))
    );
}

#[test]
fn alpn_doq_on_another_port_is_dns_over_quic() {
    let obs = with_head(
        flow("198.51.100.53:8853")
            .host("dns.example.net")
            .quic()
            .observe(),
        initial("dns.example.net", &["doq"]),
    );
    assert_eq!(
        kind(&obs, &ResolverList::default()),
        Some((Kind::Doq, "dns.example.net".into()))
    );
}

#[test]
fn tls_or_quic_to_a_listed_name_is_dns_over_https() {
    let list = ResolverList::new(["doh.example.net"]);
    let tls = flow("198.51.100.53:443")
        .host("doh.example.net")
        .tls()
        .observe();
    assert_eq!(
        kind(&tls, &list),
        Some((Kind::Doh, "doh.example.net".into()))
    );
    let h3 = flow("198.51.100.53:443")
        .host("eu.doh.example.net")
        .quic()
        .observe();
    assert_eq!(
        kind(&h3, &list),
        Some((Kind::Doh, "eu.doh.example.net".into())),
        "an entry covers its subdomains"
    );
}

#[test]
fn ordinary_traffic_is_not_encrypted_dns() {
    let list = ResolverList::new(["doh.example.net"]);
    let cases = [
        // HTTPS to a name off the list, also with ALPN h2.
        with_head(
            flow("192.0.2.10:443")
                .host("api.example.com")
                .tls()
                .observe(),
            hello(Some("api.example.com"), &["h2", "http/1.1"]),
        ),
        // A name that only ends like a listed one.
        flow("192.0.2.11:443")
            .host("notdoh.example.net")
            .tls()
            .observe(),
        // Port 853 without a TLS handshake: never judged by port alone.
        flow("198.51.100.53:853").host("dns.example.net").observe(),
        flow("198.51.100.53:853").plaintext().observe(),
        // Plain DNS.
        flow("198.51.100.53:53").udp().plaintext().observe(),
        // Plaintext HTTP to a listed name.
        flow("198.51.100.53:80")
            .host("doh.example.net")
            .plaintext()
            .observe(),
    ];
    for obs in &cases {
        assert_eq!(kind(obs, &list), None, "{:?}", obs.event);
    }
}

#[test]
fn only_new_flows_count() {
    let list = ResolverList::new(["doh.example.net"]);
    let more = flow("198.51.100.53:443")
        .host("doh.example.net")
        .tls()
        .payload(b"\x17\x03\x03\x00\x05hello")
        .observe();
    assert_eq!(kind(&more, &list), None);
    let close = flow("198.51.100.53:853")
        .host("dns.example.net")
        .tls()
        .close()
        .observe();
    assert_eq!(kind(&close, &list), None);
}

#[test]
fn garbage_heads_do_not_panic() {
    let list = ResolverList::new(resolvers::BUILTIN);
    for head in [
        vec![],
        vec![0x16],
        vec![0x16, 0x03, 0x01, 0xff, 0xff],
        vec![0xc0; 1200],
    ] {
        for obs in [
            with_head(flow("192.0.2.1:443").tls().observe(), head.clone()),
            with_head(flow("192.0.2.1:443").quic().observe(), head.clone()),
        ] {
            assert_eq!(kind(&obs, &list), None);
        }
    }
}
