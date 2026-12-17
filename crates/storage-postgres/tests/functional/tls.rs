//! TLS against a stand-in server on loopback: it answers Postgres' TLS request with `S`, does the
//! handshake with a certificate from a test CA (made here with rcgen) and reports the outcome.
//! Shows what `sslmode`, `ca`, `client_cert` and `client_key` accept and refuse, with no database.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use scribe_storage_api::StorageError;
use scribe_storage_postgres::Settings;

struct Ca {
    pem: String,
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn ca() -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        der: cert.der().clone(),
        issuer: Issuer::new(params, key),
    }
}

/// A certificate for `names` signed by `ca`: (certificate PEM, key PEM, DER, key DER).
fn leaf(
    ca: &Ca,
    names: &[&str],
    client: bool,
) -> (
    String,
    String,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let mut params =
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    params.extended_key_usages = vec![if client {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert.pem(), key.serialize_pem(), cert.der().clone(), key_der)
}

/// What the stand-in server saw: the handshake finished (and whether a client certificate came),
/// or why it failed.
type Outcome = Result<bool, String>;

/// Serves one connection on 127.0.0.1 with `cert`; with `client_ca` a client certificate from
/// that CA is required.
fn server(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    client_ca: Option<CertificateDer<'static>>,
) -> (u16, mpsc::Receiver<Outcome>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca).unwrap();
            builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    .unwrap(),
            )
        }
        None => builder.with_no_client_auth(),
    };
    let config = Arc::new(builder.with_single_cert(vec![cert], key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let Ok((mut tcp, _)) = listener.accept() else {
            return;
        };
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let outcome = (|| {
            // SSLRequest: length 8, code 80877103.
            let mut request = [0u8; 8];
            tcp.read_exact(&mut request).map_err(|e| e.to_string())?;
            if request != [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f] {
                return Err(format!("not an SSLRequest: {request:?}"));
            }
            tcp.write_all(b"S").map_err(|e| e.to_string())?;
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
            }
            Ok(conn.peer_certificates().is_some_and(|c| !c.is_empty()))
        })();
        let _ = tx.send(outcome);
    });
    (port, rx)
}

/// Connects with these options to the server on `port`; returns the server's outcome and the
/// client's error. The server closes after the handshake, so the client never fully connects.
fn connect(port: u16, rx: mpsc::Receiver<Outcome>, extra: &[(&str, &str)]) -> (Outcome, String) {
    let mut options = HashMap::from([(
        "url".to_owned(),
        format!("postgres://scribe@127.0.0.1:{port}/history?connect_timeout=5"),
    )]);
    for (k, v) in extra {
        options.insert((*k).to_owned(), (*v).to_owned());
    }
    let settings = Settings::from_options(&options).expect("settings");
    assert!(settings.uses_tls());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let client_error = match runtime.block_on(settings.connect()) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    let outcome = rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| Err("no connection".into()));
    (outcome, client_error)
}

fn write(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn verify_full_with_a_ca_file_accepts_a_matching_certificate() {
    let ca = ca();
    let dir = scribe_test_support::tempdir().unwrap();
    let ca_file = write(&dir, "ca.pem", &ca.pem);
    let (_, _, der, key) = leaf(&ca, &["127.0.0.1"], false);
    let (port, rx) = server(der, key, None);
    let (outcome, client) = connect(
        port,
        rx,
        &[("sslmode", "verify-full"), ("ca", ca_file.as_str())],
    );
    assert_eq!(outcome, Ok(false), "client: {client}");
}

#[test]
fn verify_full_refuses_a_certificate_for_another_name() {
    let ca = ca();
    let dir = scribe_test_support::tempdir().unwrap();
    let ca_file = write(&dir, "ca.pem", &ca.pem);
    let (_, _, der, key) = leaf(&ca, &["db.example.com"], false);
    let (port, rx) = server(der, key, None);
    let (outcome, client) = connect(
        port,
        rx,
        &[("sslmode", "verify-full"), ("ca", ca_file.as_str())],
    );
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(client.contains("cannot connect"), "{client}");
}

#[test]
fn verify_ca_accepts_any_name_from_the_ca_but_not_another_ca() {
    let ca1 = ca();
    let dir = scribe_test_support::tempdir().unwrap();
    let ca_file = write(&dir, "ca.pem", &ca1.pem);
    let (_, _, der, key) = leaf(&ca1, &["db.example.com"], false);
    let (port, rx) = server(der, key, None);
    let (outcome, client) = connect(
        port,
        rx,
        &[("sslmode", "verify-ca"), ("ca", ca_file.as_str())],
    );
    assert_eq!(outcome, Ok(false), "client: {client}");

    let other = ca();
    let (_, _, der, key) = leaf(&other, &["127.0.0.1"], false);
    let (port, rx) = server(der, key, None);
    let (outcome, _) = connect(
        port,
        rx,
        &[("sslmode", "verify-ca"), ("ca", ca_file.as_str())],
    );
    assert!(
        outcome.is_err(),
        "a certificate from another CA: {outcome:?}"
    );
}

// Without `ca` the system trust store checks the server: the same verifier as webhooks, tested
// in scribe-net (`a_self_signed_certificate_fails_the_system_trust_check`).

#[test]
fn require_on_this_machine_encrypts_without_checking() {
    let ca = ca();
    let (_, _, der, key) = leaf(&ca, &["db.example.com"], false);
    let (port, rx) = server(der, key, None);
    let (outcome, client) = connect(port, rx, &[("sslmode", "require")]);
    assert_eq!(outcome, Ok(false), "client: {client}");
}

#[test]
fn a_client_certificate_is_sent_when_configured() {
    let ca = ca();
    let dir = scribe_test_support::tempdir().unwrap();
    let ca_file = write(&dir, "ca.pem", &ca.pem);
    let (cert_pem, key_pem, _, _) = leaf(&ca, &["laptop.example.com"], true);
    let cert_file = write(&dir, "client.pem", &cert_pem);
    let key_ref = format!("file:{}", dir.path().join("client.key").display());
    scribe_secrets::store(&key_ref.parse().unwrap(), key_pem.as_bytes()).unwrap();

    let (_, _, der, key) = leaf(&ca, &["127.0.0.1"], false);
    let (port, rx) = server(der, key, Some(ca.der.clone()));
    let (outcome, client) = connect(
        port,
        rx,
        &[
            ("sslmode", "verify-full"),
            ("ca", ca_file.as_str()),
            ("client_cert", cert_file.as_str()),
            ("client_key", key_ref.as_str()),
        ],
    );
    assert_eq!(outcome, Ok(true), "client: {client}");

    // The same server refuses a client without a certificate.
    let (_, _, der, key) = leaf(&ca, &["127.0.0.1"], false);
    let (port, rx) = server(der, key, Some(ca.der.clone()));
    let (outcome, _) = connect(
        port,
        rx,
        &[("sslmode", "verify-full"), ("ca", ca_file.as_str())],
    );
    assert!(outcome.is_err(), "{outcome:?}");
}

fn config_error(options: &[(&str, &str)]) -> String {
    let options: HashMap<String, String> = options
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    match Settings::from_options(&options) {
        Err(StorageError::Config(m)) => m,
        Err(other) => panic!("expected a config error, got {other}"),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn bad_tls_options_are_config_errors() {
    let remote = "postgres://scribe@db.example.com/history";
    let dir = scribe_test_support::tempdir().unwrap();
    let not_pem = write(&dir, "notes.txt", "hello");
    let missing = dir
        .path()
        .join("missing.pem")
        .to_string_lossy()
        .into_owned();
    for (options, expected) in [
        (
            vec![("url", remote), ("sslmode", "verify-ca")],
            "needs `ca`",
        ),
        (
            vec![("url", remote), ("sslmode", "sometimes")],
            "sslmode `sometimes`",
        ),
        (
            vec![("url", remote), ("sslmode", "disable")],
            "only allowed for a server on this machine",
        ),
        (
            vec![("url", remote), ("sslmode", "allow")],
            "only allowed for a server on this machine",
        ),
        (
            vec![
                ("url", "postgres://scribe@db.example.com/h?sslmode=require"),
                ("sslmode", "verify-full"),
            ],
            "set it in one place",
        ),
        (
            vec![("url", remote), ("ca", not_pem.as_str())],
            "no certificate",
        ),
        (
            vec![("url", remote), ("ca", missing.as_str())],
            "missing.pem",
        ),
        (
            vec![("url", remote), ("client_cert", not_pem.as_str())],
            "go together",
        ),
        (
            vec![
                ("url", "postgres://scribe@localhost/h"),
                ("sslmode", "disable"),
                ("client_cert", not_pem.as_str()),
                ("client_key", "file:/nonexistent/key"),
            ],
            "client_cert",
        ),
    ] {
        let err = config_error(&options);
        assert!(err.contains(expected), "{options:?}: {err}");
    }
}

#[test]
fn libpq_sslmodes_in_the_url_are_understood() {
    for url in [
        "postgres://scribe@db.example.com/history?sslmode=verify-full",
        "postgres://scribe@db.example.com/history?application_name=scribe&sslmode=verify-full",
    ] {
        let options = HashMap::from([("url".to_owned(), url.to_owned())]);
        assert!(
            Settings::from_options(&options).unwrap().uses_tls(),
            "{url}"
        );
    }
}
