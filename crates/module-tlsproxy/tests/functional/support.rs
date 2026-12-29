//! A TLS server that keeps what it was sent, and a program that goes through the proxy.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
use scribe_module_api::{ConfigDoc, Module, ModuleContext};
use scribe_module_tlsproxy::{ca, TlsproxyModule};
use scribe_test_support::RecordingEmitter;

const WAIT: Duration = Duration::from_secs(10);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Answers `ok` to every request (one per empty line) and keeps all it reads.
pub struct Server {
    pub port: u16,
    pub cert: CertificateDer<'static>,
    pub received: Arc<Mutex<Vec<u8>>>,
}

impl Server {
    pub fn start() -> Self {
        let names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        let made = rcgen::generate_simple_self_signed(names).unwrap();
        let cert = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::<Mutex<Vec<u8>>>::default();
        let kept = received.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let (config, kept) = (config.clone(), kept.clone());
                std::thread::spawn(move || {
                    let conn = conn.unwrap();
                    let _ = conn.set_read_timeout(Some(WAIT));
                    let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), conn);
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = tls.read(&mut buf) {
                        kept.lock().unwrap().extend_from_slice(&buf[..n]);
                        if buf[..n].ends_with(b"\r\n\r\n") {
                            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .unwrap();
                        }
                    }
                });
            }
        });
        Self {
            port,
            cert,
            received,
        }
    }

    /// Trusts this server's certificate only.
    pub fn trusted(&self) -> Arc<ClientConfig> {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.cert);
        let pin: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        scribe_net::tls_config(Some(&pin)).unwrap()
    }
}

/// A running module and what it emitted.
pub struct Proxy {
    pub module: TlsproxyModule,
    pub emitter: Arc<RecordingEmitter>,
    pub addr: SocketAddr,
}

pub fn context(dir: &Path) -> (ModuleContext, Arc<RecordingEmitter>) {
    let clock = scribe_test_support::FakeClock::default();
    let (mut ctx, emitter) = scribe_test_support::module_context(&clock);
    // Real time: the certificates are checked by rustls, which reads the system's clock.
    ctx.clock = Arc::new(scribe_core::SystemClock);
    ctx.data_dir = Some(dir.to_owned());
    (ctx, emitter)
}

impl Proxy {
    /// `config`: the lines of `[modules.tlsproxy]` after `listen`.
    pub fn start(dir: &Path, upstream: Arc<ClientConfig>, config: &str) -> Self {
        let (ctx, emitter) = context(dir);
        Self::with(ctx, emitter, upstream, config)
    }

    pub fn with(
        ctx: ModuleContext,
        emitter: Arc<RecordingEmitter>,
        upstream: Arc<ClientConfig>,
        config: &str,
    ) -> Self {
        let mut module = TlsproxyModule::default().with_upstream(upstream);
        module.configure(&ConfigDoc::new(&text(config))).unwrap();
        module.start(ctx).unwrap();
        let addr = module.addr().unwrap();
        Self {
            module,
            emitter,
            addr,
        }
    }

    pub fn details(&self) -> serde_json::Value {
        self.module.details().unwrap()
    }

    /// Sends `head` to the proxy; the connection and the proxy's answer.
    pub fn ask(&self, head: &str) -> (TcpStream, String) {
        let mut conn = TcpStream::connect(self.addr).unwrap();
        conn.set_read_timeout(Some(WAIT)).unwrap();
        conn.write_all(head.as_bytes()).unwrap();
        let mut answer = Vec::new();
        let mut byte = [0u8];
        while !answer.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap() == 1 {
            answer.push(byte[0]);
        }
        (conn, String::from_utf8(answer).unwrap())
    }

    pub fn connect(&self, target: &str) -> (TcpStream, String) {
        self.ask(&format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        ))
    }

    /// The stored URLs, once there are `n`.
    pub fn urls(&self, n: usize) -> Vec<String> {
        wait_for(|| self.emitter.records().len() >= n);
        self.emitter
            .records()
            .iter()
            .map(|r| r.payload["url"].as_str().unwrap().to_owned())
            .collect()
    }
}

pub fn text(config: &str) -> String {
    // The other section first, so `config` may end in a table of its own.
    format!("[modules.tlsproxy]\nlisten = \"127.0.0.1:0\"\n{config}\n")
}

pub fn wait_for(done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < WAIT, "waited too long");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What a program with the the authority `root` gets for `request` over `conn`.
pub fn tls_request(
    conn: TcpStream,
    host: &str,
    root: &CertificateDer<'static>,
    request: &[u8],
) -> std::io::Result<String> {
    let mut store = RootCertStore::empty();
    store.add(root.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).unwrap();
    let client = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut tls = StreamOwned::new(client, conn);
    tls.write_all(request)?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 1024];
    while !answer.ends_with(b"ok") {
        match tls.read(&mut buf)? {
            0 => break,
            n => answer.extend_from_slice(&buf[..n]),
        }
    }
    Ok(String::from_utf8(answer).unwrap())
}

/// The proxy's own authority, as a program would trust it.
pub fn authority(dir: &Path) -> CertificateDer<'static> {
    CertificateDer::from_pem_file(dir.join(ca::CERT_FILE)).unwrap()
}
