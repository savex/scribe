//! The proxy against a real TLS server, by programs that check certificates as usual.

use std::io::Read;
use std::sync::Arc;

use scribe_module_api::{ConfigDoc, FlowContext, Module, ModuleHealth, ProcessLookup};
use scribe_module_tlsproxy::{ca, TlsproxyModule};
use scribe_test_support::{flow, tempdir};
use serde_json::json;

use crate::support::{authority, context, text, tls_request, wait_for, Proxy, Server};

const REQUEST: &[u8] = b"GET /v1/users?token=abc HTTP/1.1\r\nHost: localhost\r\n\
Authorization: Bearer hunter2\r\nCookie: id=hunter2\r\n\r\n";

#[test]
fn a_named_host_is_decrypted_and_its_urls_recorded() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let proxy = Proxy::start(dir.path(), server.trusted(), "decrypt = [\"localhost\"]");
    let target = format!("localhost:{}", server.port);
    let (conn, answer) = proxy.connect(&target);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let ca = authority(dir.path());
    let got = tls_request(conn, "localhost", &ca, REQUEST).unwrap();
    assert!(got.starts_with("HTTP/1.1 200 OK"), "{got}");
    assert_eq!(*server.received.lock().unwrap(), REQUEST, "unchanged");

    assert_eq!(
        proxy.urls(1),
        ["https://localhost/v1/users?token=<redacted>"],
        "shortened as [modules.url] query says by default"
    );
    let record = &proxy.emitter.records()[0];
    assert_eq!(
        (record.kind.as_ref(), record.host.as_deref()),
        ("tlsproxy.request", Some("localhost"))
    );
    assert!(
        !record.payload.to_string().contains("hunter2"),
        "no header is stored: {}",
        record.payload
    );
    let details = proxy.details();
    assert_eq!(
        (
            &details["connections"],
            &details["decrypted"],
            &details["requests"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
}

/// The program sees the server's own certificate, and nothing is recorded.
#[test]
fn any_other_host_passes_through_untouched() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    for config in [
        "",
        "decrypt = [\"example.com\"]",
        "decrypt = [\"*\"]\nnever = [\"localhost\"]",
    ] {
        let proxy = Proxy::start(dir.path(), server.trusted(), config);
        let (conn, _) = proxy.connect(&format!("localhost:{}", server.port));
        let got = tls_request(conn, "localhost", &server.cert, REQUEST).unwrap();
        assert!(got.ends_with("ok"), "{got}");
        assert_eq!(proxy.details()["decrypted"], 0, "{config}");
        assert!(proxy.emitter.records().is_empty());
    }
}

#[test]
fn hosts_can_be_named_while_it_runs_and_hibernation_records_nothing() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let mut proxy = Proxy::start(dir.path(), server.trusted(), "");
    let target = format!("127.0.0.1:{}", server.port);
    let ask = |proxy: &Proxy, root| {
        let (conn, _) = proxy.connect(&target);
        tls_request(conn, "127.0.0.1", &root, REQUEST).unwrap()
    };
    ask(&proxy, server.cert.clone());
    let config = text("decrypt = [\"*\"]\n[modules.url]\nquery = \"full\"");
    proxy.module.configure(&ConfigDoc::new(&config)).unwrap();
    ask(&proxy, authority(dir.path()));
    // An address is decrypted as well as a name, and the URL has the Host header's.
    assert_eq!(proxy.urls(1), ["https://localhost/v1/users?token=abc"]);
    proxy.module.pause();
    ask(&proxy, server.cert.clone());
    proxy.module.resume();
    ask(&proxy, authority(dir.path()));
    assert_eq!(proxy.urls(2).len(), 2, "not the one while paused");
}

/// The server's certificate is checked before the program is told that it is connected.
#[test]
fn a_server_with_a_wrong_certificate_is_refused() {
    let dir = tempdir().unwrap();
    let (server, other) = (Server::start(), Server::start());
    let proxy = Proxy::start(dir.path(), other.trusted(), "decrypt = [\"localhost\"]");
    let (mut conn, answer) = proxy.connect(&format!("localhost:{}", server.port));
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    let mut why = String::new();
    conn.read_to_string(&mut why).unwrap();
    assert!(why.contains("certificate"), "{why}");
    assert_eq!(proxy.details()["failed"], 1);
}

#[test]
fn a_program_that_does_not_trust_the_proxy_is_counted() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let proxy = Proxy::start(dir.path(), server.trusted(), "decrypt = [\"localhost\"]");
    let (conn, _) = proxy.connect(&format!("localhost:{}", server.port));
    tls_request(conn, "localhost", &server.cert, REQUEST).unwrap_err();
    wait_for(|| proxy.details().get("certificate_refused").is_some());
    assert_eq!(
        proxy.details()["certificate_refused"],
        json!({ "localhost": 1 })
    );
    assert!(
        server.received.lock().unwrap().is_empty(),
        "nothing was sent"
    );
}

#[test]
fn only_connect_is_taken() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let proxy = Proxy::start(dir.path(), server.trusted(), "");
    for (head, status) in [
        (
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "405",
        ),
        ("CONNECT localhost HTTP/1.1\r\n\r\n", "400"),
        ("CONNECT localhost:443 HTTP/1.1\r\n\r\nmore", "400"),
        ("nonsense\r\n\r\n", "400"),
    ] {
        let (_, answer) = proxy.ask(head);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{head}: {answer}"
        );
    }
    let (_, answer) = proxy.connect(&proxy.addr.to_string());
    assert!(answer.starts_with("HTTP/1.1 508 "), "itself: {answer}");
    // A port nothing listens on.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = free.local_addr().unwrap();
    drop(free);
    let (_, answer) = proxy.connect(&closed.to_string());
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
}

struct Curl;

impl ProcessLookup for Curl {
    fn program(&self, local: std::net::SocketAddr, _: std::net::SocketAddr) -> Option<String> {
        local.ip().is_loopback().then(|| "/usr/bin/curl".into())
    }
}

/// The connection to the server is scribed's own; its record and the flow's note name the program.
#[test]
fn the_program_behind_a_connection_is_named() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let (mut ctx, emitter) = context(dir.path());
    ctx.processes = Some(Arc::new(Curl));
    let proxy = Proxy::with(ctx, emitter, server.trusted(), "decrypt = [\"localhost\"]");
    let (conn, _) = proxy.connect(&format!("localhost:{}", server.port));
    tls_request(conn, "localhost", &authority(dir.path()), REQUEST).unwrap();
    proxy.urls(1);
    assert_eq!(
        proxy.emitter.records()[0].payload["process"],
        "/usr/bin/curl"
    );

    let hook = proxy.module.flow_hook().unwrap();
    let other = flow("127.0.0.1:443").tls().observe();
    assert_eq!(hook.on_flow(&FlowContext::of(&other)).note, None);
    let mut notes = vec![];
    for port in 1024..=u16::MAX {
        let mut obs = flow(&format!("127.0.0.1:{}", server.port)).tls().observe();
        obs.event.src = ([127, 0, 0, 1], port).into();
        notes.extend(hook.on_flow(&FlowContext::of(&obs)).note);
    }
    assert_eq!(
        notes,
        [json!({ "for": "/usr/bin/curl" })],
        "one connection of its own"
    );
}

/// A program trusts the authority once: it stays over restarts, and its key is scribed's only.
#[test]
fn the_authority_is_kept() {
    let dir = tempdir().unwrap();
    let server = Server::start();
    let start = || Proxy::start(dir.path(), server.trusted(), "decrypt = [\"localhost\"]");
    let proxy = start();
    let first = authority(dir.path());
    let state = proxy.emitter.state();
    assert_eq!(state.len(), 1, "{state:?}");
    drop(proxy);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = std::fs::metadata(dir.path().join(ca::KEY_FILE)).unwrap();
        assert_eq!(key.permissions().mode() & 0o777, 0o600);
    }
    let proxy = start();
    assert_eq!(authority(dir.path()), first);
    let (conn, _) = proxy.connect(&format!("localhost:{}", server.port));
    tls_request(conn, "localhost", &first, REQUEST).unwrap();

    // Near its end the health says what to do.
    let (mut ctx, _) = context(dir.path());
    let soon = std::time::SystemTime::now() + std::time::Duration::from_secs(86_400);
    let ms = soon
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    ctx.state.insert(state[0].0.clone(), json!(ms));
    let mut m = TlsproxyModule::default().with_upstream(server.trusted());
    m.configure(&ConfigDoc::new(&text(""))).unwrap();
    m.start(ctx).unwrap();
    assert!(matches!(m.health(), ModuleHealth::Degraded(why) if why.contains(ca::KEY_FILE)));
}
