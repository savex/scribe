//! Source of truth for `testdata/pcap/` and `fuzz/corpus/`.
//!
//! Every fixture is built from code, so the committed files can be regenerated and checked
//! (`tests/fixtures_up_to_date.rs`). Each `<name>.pcap` has a `<name>.json` with the flows
//! a decoder plus enrichment must produce from it.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::packets::dns::{self, Answer};
use crate::packets::tls::{client_hello, client_hello_sni, ClientHelloOptions};
use crate::packets::{http, quic, udp_frame, write_pcap, write_pcap_at, TcpFlow};

pub struct Fixture {
    pub name: &'static str,
    pub description: &'static str,
    pub frames: Vec<Vec<u8>>,
    /// Each frame's time in milliseconds after the capture start; empty: one frame per
    /// millisecond.
    pub times_ms: Vec<u32>,
    pub expected: Vec<ExpectedFlow>,
}

pub struct ExpectedFlow {
    pub proto: &'static str,
    pub dst: SocketAddr,
    pub hostname: Option<&'static str>,
    pub security: &'static str,
    /// `notes.url`: what the URL module attaches with `query = "full"` (the default redacts values).
    pub url: Option<&'static str>,
    pub ech: bool,
    /// `new_flow`, or `payload` for a later request on the same connection.
    pub kind: &'static str,
    /// `notes.encdns.protocol`: what the encrypted DNS module finds with `doh.example.net` on its
    /// resolver list (`dot`, `doq`, `doh`); its `resolver` is the host name, else the address.
    pub encdns: Option<&'static str>,
}

impl ExpectedFlow {
    fn tcp(dst: &str, hostname: Option<&'static str>, security: &'static str) -> Self {
        Self {
            proto: "tcp",
            dst: addr(dst),
            hostname,
            security,
            url: None,
            ech: false,
            kind: "new_flow",
            encdns: None,
        }
    }

    fn quic(dst: &str, hostname: &'static str) -> Self {
        Self {
            proto: "quic",
            dst: addr(dst),
            hostname: Some(hostname),
            security: "quic",
            url: None,
            ech: false,
            kind: "new_flow",
            encdns: None,
        }
    }

    fn dns(dst: &str) -> Self {
        Self {
            proto: "udp",
            dst: addr(dst),
            hostname: None,
            security: "plaintext",
            url: None,
            ech: false,
            kind: "new_flow",
            encdns: None,
        }
    }
}

impl Fixture {
    pub fn pcap(&self) -> Vec<u8> {
        if self.times_ms.is_empty() {
            write_pcap(&self.frames)
        } else {
            write_pcap_at(&self.frames, &self.times_ms)
        }
    }

    pub fn golden_json(&self) -> String {
        let flows: Vec<String> = self
            .expected
            .iter()
            .map(|f| {
                format!(
                    "    {{ \"proto\": \"{}\", \"dst_ip\": \"{}\", \"dst_port\": {}, \"hostname\": {}, \"security\": \"{}\", \"notes\": {}, \"ech\": {}, \"kind\": \"{}\" }}",
                    f.proto,
                    f.dst.ip(),
                    f.dst.port(),
                    json_opt(f.hostname),
                    f.security,
                    notes_json(f),
                    f.ech,
                    f.kind
                )
            })
            .collect();
        let flows = if flows.is_empty() {
            "[]".to_owned()
        } else {
            format!("[\n{}\n  ]", flows.join(",\n"))
        };
        format!(
            "{{\n  \"fixture\": \"{}.pcap\",\n  \"description\": {},\n  \"expected_flows\": {}\n}}\n",
            self.name,
            json_str(self.description),
            flows
        )
    }
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("fixture address")
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The notes the URL and encrypted DNS modules attach: `{ "url": "…" }`,
/// `{ "encdns": { "protocol": "…", "resolver": "…" } }` or `{}`.
fn notes_json(f: &ExpectedFlow) -> String {
    let mut notes = Vec::new();
    if let Some(url) = f.url {
        notes.push(format!("\"url\": {}", json_str(url)));
    }
    if let Some(protocol) = f.encdns {
        let resolver = f
            .hostname
            .map_or_else(|| f.dst.ip().to_string(), str::to_owned);
        notes.push(format!(
            "\"encdns\": {{ \"protocol\": {}, \"resolver\": {} }}",
            json_str(protocol),
            json_str(&resolver)
        ));
    }
    if notes.is_empty() {
        "{}".to_owned()
    } else {
        format!("{{ {} }}", notes.join(", "))
    }
}

fn json_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".to_owned(), json_str)
}

/// One TCP connection: handshake, then each payload as its own segment.
fn tcp_session(client: &str, server: &str, payloads: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut flow = TcpFlow::new(addr(client), addr(server));
    let mut frames = flow.handshake();
    for payload in payloads {
        frames.push(flow.client_data(payload));
    }
    frames
}

fn dns_exchange(
    client: &str,
    server: &str,
    id: u16,
    name: &str,
    qtype: u16,
    answers: &[Answer],
) -> Vec<Vec<u8>> {
    let (c, s) = (addr(client), addr(server));
    vec![
        udp_frame(c, s, &dns::query(id, name, qtype), true),
        udp_frame(s, c, &dns::response(id, name, qtype, answers, 300), false),
    ]
}

/// A ClientHello handshake message for `sni` with ALPN `alpn`, as QUIC carries it (no record
/// header).
fn quic_hello(sni: &str, alpn: &str) -> Vec<u8> {
    client_hello(&ClientHelloOptions {
        sni: Some(sni.into()),
        tls13: true,
        alpn: vec![alpn.into()],
        ..Default::default()
    })[5..]
        .to_vec()
}

/// Client Initials for `sni`, `chunk` CRYPTO bytes per datagram, as UDP frames.
fn quic_session(client: &str, server: &str, dcid: &[u8], sni: &str, chunk: usize) -> Vec<Vec<u8>> {
    quic_session_alpn(client, server, dcid, sni, "h3", chunk)
}

/// [`quic_session`] with another ALPN protocol.
fn quic_session_alpn(
    client: &str,
    server: &str,
    dcid: &[u8],
    sni: &str,
    alpn: &str,
    chunk: usize,
) -> Vec<Vec<u8>> {
    let (c, s) = (addr(client), addr(server));
    quic::client_initials(dcid, &quic_hello(sni, alpn), chunk)
        .iter()
        .map(|p| udp_frame(c, s, p, true))
        .collect()
}

/// The kperf scenario's capture (spec 9): three lookups, then four TLS connections whose
/// handshakes take the times in the fixture's description. Frames and their times in ms.
fn kperf_three_hosts() -> (Vec<Vec<u8>>, Vec<u32>) {
    let mut frames = Vec::new();
    let mut times = Vec::new();
    let mut at = |frame: Vec<u8>, ms: u32| {
        frames.push(frame);
        times.push(ms);
    };
    let lookups = [
        (0x2001, "a.example.com", "192.0.2.61", 0, 8),
        (0x2002, "b.example.com", "192.0.2.62", 10, 30),
        (0x2003, "slow.example.net", "198.51.100.63", 40, 52),
    ];
    for (i, (id, name, ip, asked, answered)) in lookups.into_iter().enumerate() {
        let client = format!("10.0.0.2:{}", 53_101 + i);
        let mut exchange = dns_exchange(
            &client,
            "192.0.2.53:53",
            id,
            name,
            dns::TYPE_A,
            &[Answer::A(name, ip.parse().unwrap())],
        );
        let response = exchange.pop().unwrap();
        at(exchange.pop().unwrap(), asked);
        at(response, answered);
    }
    // (client port, server, name, SYN at, SYN retried at, SYN-ACK at)
    let connections = [
        (50_301, "192.0.2.61:443", "a.example.com", 100, None, 112),
        (50_302, "192.0.2.61:443", "a.example.com", 200, None, 214),
        (50_303, "192.0.2.62:443", "b.example.com", 300, None, 318),
        (
            50_304,
            "198.51.100.63:443",
            "slow.example.net",
            400,
            Some(600),
            650,
        ),
    ];
    for (port, server, name, syn, retry, syn_ack) in connections {
        let mut flow = TcpFlow::new(addr(&format!("10.0.0.2:{port}")), addr(server));
        let mut hs = flow.handshake().into_iter();
        let first = hs.next().unwrap();
        if let Some(retry) = retry {
            at(first.clone(), syn);
            at(first, retry);
        } else {
            at(first, syn);
        }
        at(hs.next().unwrap(), syn_ack);
        at(hs.next().unwrap(), syn_ack + 1);
        at(flow.client_data(&client_hello_sni(name)), syn_ack + 2);
    }
    (frames, times)
}

fn no_sni_hello() -> Vec<u8> {
    client_hello(&ClientHelloOptions {
        sni: None,
        tls13: true,
        ech: false,
        ..Default::default()
    })
}

/// Frames that a decoder must reject without panicking.
fn malformed_frames() -> Vec<Vec<u8>> {
    let valid = TcpFlow::new(addr("10.0.0.2:50012"), addr("192.0.2.99:443"))
        .handshake()
        .remove(0);

    let mut bad_ihl = valid.clone();
    bad_ihl[14] = 0x4f; // IHL 15 words = 60 bytes, longer than the real header

    let mut bad_total_len = valid.clone();
    bad_total_len[16..18].copy_from_slice(&9000u16.to_be_bytes());

    let mut unknown_ethertype = valid.clone();
    unknown_ethertype[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());

    let mut bad_tcp_offset = valid.clone();
    bad_tcp_offset[14 + 20 + 12] = 0x10; // data offset 1 word, below the 5-word minimum

    vec![
        valid[..10].to_vec(),
        valid[..20].to_vec(),
        bad_ihl,
        bad_total_len,
        unknown_ethertype,
        bad_tcp_offset,
    ]
}

pub fn all() -> Vec<Fixture> {
    let fragmented_hello = client_hello_sni("split.example.com");
    let (frag_a, frag_b) = fragmented_hello.split_at(40);

    let ooo_hello = client_hello_sni("ooo.example.com");
    let (ooo_a, ooo_b) = ooo_hello.split_at(40);
    let ooo_frames = {
        let mut flow = TcpFlow::new(addr("10.0.0.2:50010"), addr("192.0.2.31:443"));
        let mut frames = flow.handshake();
        let first = flow.client_data(ooo_a);
        let second = flow.client_data(ooo_b);
        frames.push(second);
        frames.push(first);
        frames
    };

    let truncated_hello = client_hello_sni("truncated.example.com");

    let mut dns_cname = dns_exchange(
        "10.0.0.2:53001",
        "192.0.2.53:53",
        0x1001,
        "cdn.example.com",
        dns::TYPE_A,
        &[
            Answer::Cname("cdn.example.com", "edge.example.net"),
            Answer::A("edge.example.net", "192.0.2.50".parse().unwrap()),
        ],
    );
    dns_cname.extend(tcp_session(
        "10.0.0.2:50006",
        "192.0.2.50:443",
        &[&no_sni_hello()],
    ));

    let mut dns_aaaa = dns_exchange(
        "[fd00::2]:53002",
        "[2001:db8::53]:53",
        0x1002,
        "v6.example.com",
        dns::TYPE_AAAA,
        &[Answer::Aaaa(
            "v6.example.com",
            "2001:db8::50".parse().unwrap(),
        )],
    );
    dns_aaaa.extend(tcp_session(
        "[fd00::2]:50007",
        "[2001:db8::50]:443",
        &[&no_sni_hello()],
    ));

    vec![
        Fixture {
            name: "tls13_sni_ipv4",
            description: "TLS 1.3 ClientHello with SNI over IPv4.",
            frames: tcp_session("10.0.0.2:50001", "192.0.2.10:443", &[&client_hello_sni("api.example.com")]),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("192.0.2.10:443", Some("api.example.com"), "tls")],
        },
        Fixture {
            name: "tls12_sni_ipv6",
            description: "TLS 1.2-only ClientHello with SNI over IPv6.",
            frames: tcp_session(
                "[fd00::2]:50002",
                "[2001:db8::10]:443",
                &[&client_hello(&ClientHelloOptions {
                    sni: Some("legacy.example.com".into()),
                    tls13: false,
                    ech: false,
                    ..Default::default()
                })],
            ),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("[2001:db8::10]:443", Some("legacy.example.com"), "tls")],
        },
        Fixture {
            name: "tls_no_sni",
            description: "ClientHello without SNI and no prior DNS answer: hostname stays unknown.",
            frames: tcp_session("10.0.0.2:50003", "192.0.2.11:443", &[&no_sni_hello()]),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("192.0.2.11:443", None, "tls")],
        },
        Fixture {
            name: "tls_ech",
            description: "ClientHello with encrypted_client_hello: only the outer public name is visible.",
            frames: tcp_session(
                "10.0.0.2:50004",
                "192.0.2.12:443",
                &[&client_hello(&ClientHelloOptions {
                    sni: Some("public.example.com".into()),
                    tls13: true,
                    ech: true,
                    ..Default::default()
                })],
            ),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow {
                ech: true,
                ..ExpectedFlow::tcp("192.0.2.12:443", Some("public.example.com"), "tls")
            }],
        },
        Fixture {
            name: "http_plain",
            description: "Plaintext HTTP/1.1 GET: full URL is visible.",
            frames: tcp_session(
                "10.0.0.2:50005",
                "192.0.2.20:80",
                &[&http::get_request("plain.example.com", "/download?id=42")],
            ),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow {
                url: Some("http://plain.example.com/download?id=42"),
                ..ExpectedFlow::tcp("192.0.2.20:80", Some("plain.example.com"), "plaintext")
            }],
        },
        Fixture {
            name: "http_keepalive",
            description: "Two plaintext HTTP/1.1 GETs on one kept-alive connection: the second arrives as a payload observation with its own URL.",
            frames: tcp_session(
                "10.0.0.2:50014",
                "192.0.2.20:80",
                &[
                    &http::get_request("plain.example.com", "/a?x=1"),
                    &http::get_request("plain.example.com", "/b"),
                ],
            ),
            times_ms: Vec::new(),
            expected: vec![
                ExpectedFlow {
                    url: Some("http://plain.example.com/a?x=1"),
                    ..ExpectedFlow::tcp("192.0.2.20:80", Some("plain.example.com"), "plaintext")
                },
                ExpectedFlow {
                    url: Some("http://plain.example.com/b"),
                    kind: "payload",
                    ..ExpectedFlow::tcp("192.0.2.20:80", Some("plain.example.com"), "plaintext")
                },
            ],
        },
        Fixture {
            name: "dns_cname_then_tls",
            description: "DNS A query answered through a CNAME, then TLS without SNI to the answer IP: hostname is the name that was queried.",
            frames: dns_cname,
            times_ms: Vec::new(),
            expected: vec![
                ExpectedFlow::dns("192.0.2.53:53"),
                ExpectedFlow::tcp("192.0.2.50:443", Some("cdn.example.com"), "tls"),
            ],
        },
        Fixture {
            name: "dns_aaaa_then_tls",
            description: "DNS AAAA over IPv6, then TLS without SNI to the answer IP.",
            frames: dns_aaaa,
            times_ms: Vec::new(),
            expected: vec![
                ExpectedFlow::dns("[2001:db8::53]:53"),
                ExpectedFlow::tcp("[2001:db8::50]:443", Some("v6.example.com"), "tls"),
            ],
        },
        Fixture {
            name: "raw_ip_odd_port",
            description: "Binary plaintext to an IP with no DNS lookup, on an unusual port.",
            frames: tcp_session("10.0.0.2:50008", "198.51.100.7:8443", &[b"\x00\x01SCRIBE-BINARY"]),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("198.51.100.7:8443", None, "plaintext")],
        },
        Fixture {
            name: "tls_fragmented",
            description: "ClientHello split across two in-order TCP segments; SNI spans the split.",
            frames: tcp_session("10.0.0.2:50009", "192.0.2.30:443", &[frag_a, frag_b]),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("192.0.2.30:443", Some("split.example.com"), "tls")],
        },
        Fixture {
            name: "tls_out_of_order",
            description: "ClientHello split across two TCP segments that arrive in reverse order.",
            frames: ooo_frames,
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("192.0.2.31:443", Some("ooo.example.com"), "tls")],
        },
        Fixture {
            name: "tls_truncated",
            description: "ClientHello cut off before the SNI extension: detected as TLS, hostname unknown.",
            frames: tcp_session("10.0.0.2:50011", "192.0.2.32:443", &[&truncated_hello[..60]]),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::tcp("192.0.2.32:443", None, "tls")],
        },
        Fixture {
            name: "malformed",
            description: "Short frames, bad IPv4 header length, bad total length, unknown ethertype, bad TCP data offset: no flows and no panic.",
            frames: malformed_frames(),
            times_ms: Vec::new(),
            expected: vec![],
        },
        Fixture {
            name: "doh",
            description: "TLS to a DNS-over-HTTPS resolver (on the resolver list the test configures); later DNS lookups from this client are invisible.",
            frames: tcp_session(
                "10.0.0.2:50013",
                "198.51.100.53:443",
                &[&client_hello_sni("doh.example.net")],
            ),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow {
                encdns: Some("doh"),
                ..ExpectedFlow::tcp("198.51.100.53:443", Some("doh.example.net"), "tls")
            }],
        },
        Fixture {
            name: "dot",
            description: "DNS over TLS: TLS on TCP port 853 with ALPN dot; the lookups inside are invisible.",
            frames: tcp_session(
                "10.0.0.2:50015",
                "198.51.100.54:853",
                &[&client_hello(&ClientHelloOptions {
                    sni: Some("dns.example.net".into()),
                    tls13: true,
                    alpn: vec!["dot".into()],
                    ..Default::default()
                })],
            ),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow {
                encdns: Some("dot"),
                ..ExpectedFlow::tcp("198.51.100.54:853", Some("dns.example.net"), "tls")
            }],
        },
        Fixture {
            name: "quic_initial",
            description: "QUIC v1 client Initial carrying the whole ClientHello (SNI, ALPN h3) in one 1200-byte datagram.",
            frames: quic_session("10.0.0.2:50020", "192.0.2.40:443", &[0x51; 8], "quic.example.com", 1000),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::quic("192.0.2.40:443", "quic.example.com")],
        },
        Fixture {
            name: "quic_split_hello",
            description: "QUIC v1 ClientHello spread over three Initial datagrams (as large post-quantum key shares do); one flow.",
            frames: quic_session("10.0.0.2:50021", "192.0.2.41:443", &[0x52; 8], "split.quic.example.com", 60),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow::quic("192.0.2.41:443", "split.quic.example.com")],
        },
        Fixture {
            name: "doq",
            description: "DNS over QUIC: a QUIC v1 Initial to UDP port 853 with ALPN doq; the lookups inside are invisible.",
            frames: quic_session_alpn("10.0.0.2:50022", "198.51.100.54:853", &[0x53; 8], "dns.example.net", "doq", 1000),
            times_ms: Vec::new(),
            expected: vec![ExpectedFlow {
                encdns: Some("doq"),
                ..ExpectedFlow::quic("198.51.100.54:853", "dns.example.net")
            }],
        },
        {
            let (frames, times_ms) = kperf_three_hosts();
            Fixture {
                name: "kperf_three_hosts",
                description: "Three hosts looked up and connected to with real gaps (kperf scenario): DNS answers in 8, 20 and 12 ms; a.example.com twice (12 and 14 ms handshakes), b.example.com once (18 ms), slow.example.net once with a retried SYN (250 ms).",
                frames,
                times_ms,
                expected: vec![
                    ExpectedFlow::dns("192.0.2.53:53"),
                    ExpectedFlow::dns("192.0.2.53:53"),
                    ExpectedFlow::dns("192.0.2.53:53"),
                    ExpectedFlow::tcp("192.0.2.61:443", Some("a.example.com"), "tls"),
                    ExpectedFlow::tcp("192.0.2.61:443", Some("a.example.com"), "tls"),
                    ExpectedFlow::tcp("192.0.2.62:443", Some("b.example.com"), "tls"),
                    ExpectedFlow::tcp("198.51.100.63:443", Some("slow.example.net"), "tls"),
                ],
            }
        },
    ]
}

/// Seed inputs for `fuzz/corpus/<target>/<name>`.
pub fn fuzz_seeds() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let hello = client_hello_sni("seed.example.com");
    vec![
        ("tls_client_hello", "tls13_sni", hello.clone()),
        ("tls_client_hello", "tls13_no_sni", no_sni_hello()),
        (
            "tls_client_hello",
            "tls12_sni",
            client_hello(&ClientHelloOptions {
                sni: Some("seed.example.com".into()),
                tls13: false,
                ech: false,
                ..Default::default()
            }),
        ),
        (
            "tls_client_hello",
            "ech",
            client_hello(&ClientHelloOptions {
                sni: Some("public.example.com".into()),
                tls13: true,
                ech: true,
                ..Default::default()
            }),
        ),
        ("tls_client_hello", "truncated", hello[..60].to_vec()),
        ("tls_client_hello", "empty", vec![]),
        (
            "http_request",
            "get",
            http::get_request("seed.example.com", "/"),
        ),
        (
            "http_request",
            "get_query",
            http::get_request("seed.example.com", "/a/b?c=d&e=f"),
        ),
        (
            "http_request",
            "no_host",
            b"GET / HTTP/1.0\r\n\r\n".to_vec(),
        ),
        ("http_request", "binary", b"\x00\x01\x02\xff".to_vec()),
        // Fuzz finding 2026-11-22: an `@` in the query is data, not user info.
        (
            "http_request",
            "at_in_query",
            http::get_request("seed.example.com", "/a/b?c=d&@=f"),
        ),
        (
            "dns_message",
            "a",
            dns::response(
                1,
                "seed.example.com",
                dns::TYPE_A,
                &[Answer::A("seed.example.com", "192.0.2.1".parse().unwrap())],
                300,
            ),
        ),
        ("dns_message", "cname_chain", dns_cname_chain()),
        (
            "dns_message",
            "aaaa",
            dns::response(
                3,
                "v6.example.com",
                dns::TYPE_AAAA,
                &[Answer::Aaaa(
                    "v6.example.com",
                    "2001:db8::1".parse().unwrap(),
                )],
                300,
            ),
        ),
        (
            "dns_message",
            "query",
            dns::query(4, "seed.example.com", dns::TYPE_A),
        ),
        ("dns_message", "pointer_loop", dns_pointer_loop()),
        ("dns_message", "truncated", dns_cname_chain()[..20].to_vec()),
        (
            "quic_initial",
            "rfc9001",
            length_prefixed(&[quic::hex(quic::RFC9001_CLIENT_INITIAL)]),
        ),
        (
            "quic_initial",
            "rfc9369",
            length_prefixed(&[quic::hex(quic::RFC9369_CLIENT_INITIAL)]),
        ),
        (
            "quic_initial",
            "split_hello",
            length_prefixed(&quic::client_initials(
                &[0x53; 8],
                &quic_hello("seed.example.com", "h3"),
                60,
            )),
        ),
        ("quic_initial", "frames", quic::hex(quic::RFC_CRYPTO_FRAME)),
        (
            "quic_initial",
            "short_header",
            length_prefixed(&[b"\x40\x01\x02\x03".to_vec()]),
        ),
    ]
}

fn dns_cname_chain() -> Vec<u8> {
    dns::response(
        2,
        "cdn.example.com",
        dns::TYPE_A,
        &[
            Answer::Cname("cdn.example.com", "edge.example.net"),
            Answer::A("edge.example.net", "192.0.2.2".parse().unwrap()),
        ],
        300,
    )
}

/// A response whose answer name points at itself: the parser must stop, not loop.
fn dns_pointer_loop() -> Vec<u8> {
    let mut msg = dns::response(
        5,
        "loop.example.com",
        dns::TYPE_A,
        &[Answer::A("loop.example.com", "192.0.2.5".parse().unwrap())],
        300,
    );
    let at = 12 + "loop.example.com".len() + 2 + 4; // header + question name + type/class
    msg[at] = 0xc0;
    msg[at + 1] = at as u8;
    msg
}

/// Datagrams joined with a 2-byte length before each (the `quic_initial` fuzz input format).
fn length_prefixed(datagrams: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for d in datagrams {
        out.extend((d.len() as u16).to_be_bytes());
        out.extend(d);
    }
    out
}

/// Every generated file as (path relative to repo root, contents).
pub fn generated_files() -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for fixture in all() {
        let dir = Path::new("testdata/pcap");
        files.push((dir.join(format!("{}.pcap", fixture.name)), fixture.pcap()));
        files.push((
            dir.join(format!("{}.json", fixture.name)),
            fixture.golden_json().into_bytes(),
        ));
    }
    for (target, name, data) in fuzz_seeds() {
        files.push((Path::new("fuzz/corpus").join(target).join(name), data));
    }
    files
}

pub fn write_all(root: &Path) -> io::Result<usize> {
    let files = generated_files();
    for (rel, data) in &files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, data)?;
    }
    Ok(files.len())
}

/// Generated files that are missing or differ on disk.
pub fn stale(root: &Path) -> Vec<PathBuf> {
    generated_files()
        .into_iter()
        .filter(|(rel, data)| fs::read(root.join(rel)).map_or(true, |disk| &disk != data))
        .map(|(rel, _)| rel)
        .collect()
}
