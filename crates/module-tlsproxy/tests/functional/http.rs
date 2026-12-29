//! The request watcher: heads, bodies and what isn't HTTP, whatever way the bytes are cut.

use proptest::prelude::*;
use scribe_module_tlsproxy::http::{Watcher, MAX_HEAD};

fn watch(host: &str, port: u16, chunks: &[&[u8]]) -> Vec<String> {
    let mut w = Watcher::new(host, port);
    chunks
        .iter()
        .flat_map(|c| w.push(c))
        .map(|r| format!("{} {}", r.method, r.url()))
        .collect()
}

/// Requests with every kind of body; the bodies hold what looks like requests.
const TALK: &[u8] = b"GET /a?x=1#top HTTP/1.1\r\nHost: api.example.com\r\n\r\n\
POST /b HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 25\r\n\r\nGET /no HTTP/1.1\r\nHost: x\
PUT /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
14;ext=1\r\nGET /no HTTP/1.1\r\n\r\n\r\n2\r\nhi\r\n0\r\nTrailer: 1\r\n\r\n\
\r\nOPTIONS * HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n\
GET https://api.example.com/d HTTP/1.1\r\nHost: other.example.net\r\n\r\n";
const FOUND: [&str; 5] = [
    "GET https://api.example.com/a?x=1",
    "POST https://api.example.com/b",
    "PUT https://fallback.example.com/c",
    "OPTIONS https://api.example.com:8443/*",
    "GET https://other.example.net/d",
];

#[test]
fn requests_are_followed_over_a_connection() {
    assert_eq!(watch("fallback.example.com", 443, &[TALK]), FOUND);
    let byte_by_byte: Vec<&[u8]> = TALK.chunks(1).collect();
    assert_eq!(watch("fallback.example.com", 443, &byte_by_byte), FOUND);
    // No Host header: the host and port of the connection.
    assert_eq!(
        watch("192.0.2.10", 8443, &[b"GET / HTTP/1.0\r\n\r\n"]),
        ["GET https://192.0.2.10:8443/"]
    );
}

#[test]
fn what_is_not_http_ends_the_watching() {
    let get = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n";
    // A WebSocket's frames after its upgrade, HTTP/2, a TLS hello, a bad chunk size.
    let long = vec![b'A'; MAX_HEAD + 1];
    for junk in [
        &b"\x81\x85abcd"[..],
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"\x16\x03\x01",
        &long,
    ] {
        assert_eq!(
            watch("example.com", 443, &[get, junk, get]),
            ["GET https://example.com/a"],
            "{:?}",
            &junk[..junk.len().min(20)]
        );
    }
    let bad = b"POST /b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n";
    assert_eq!(watch("example.com", 443, &[bad, get]).len(), 1);
}

proptest! {
    #[test]
    fn any_cut_gives_the_same_requests(cuts in prop::collection::vec(1usize..60, 1..40)) {
        let mut chunks = Vec::new();
        let mut rest = TALK;
        for n in cuts.iter().cycle() {
            let (head, tail) = rest.split_at((*n).min(rest.len()));
            chunks.push(head);
            rest = tail;
            if rest.is_empty() {
                break;
            }
        }
        prop_assert_eq!(watch("fallback.example.com", 443, &chunks), FOUND);
    }

    #[test]
    fn random_bytes_never_panic(chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..200), 0..8)) {
        let mut w = Watcher::new("example.com", 443);
        for prefix in [&b""[..], b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"] {
            w.push(prefix);
            for c in &chunks {
                w.push(c);
            }
        }
    }
}
