//! The proxy: takes `CONNECT host:port` on a loopback address. A host the user named is decrypted
//! (its real certificate checked first, by the system's rules) and its requests are recorded; any
//! other connection is passed on untouched.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use ring::hmac;
use rustls::pki_types::ServerName;
use scribe_core::ModuleRecord;
use scribe_enrich::http::split_host_port;
use scribe_module_api::ModuleContext;
use scribe_module_url::parse::Request;
use scribe_module_url::{privacy, short_hash, Query};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};

use crate::ca::Ca;
use crate::http::Watcher;
use crate::{ID, REQUEST};

/// HTTP/1.1 is the only protocol offered on both sides, so requests can be followed.
pub const ALPN: &[u8] = b"http/1.1";
/// Connections at a time; one more is answered 503.
const MAX_CONNECTIONS: usize = 512;
/// The client's `CONNECT`, a connection to the server, and each TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// A host's next address is tried when the one before hasn't answered for this long (RFC 8305).
const NEXT_ADDRESS: Duration = Duration::from_millis(250);
/// A connection on which neither side says anything ends after this.
const IDLE: Duration = Duration::from_secs(3600);
const MAX_CONNECT_HEAD: usize = 16 * 1024;
/// Longest URL stored; a longer one is cut.
pub const MAX_URL: usize = 4096;
/// The proxy's own connections are known to the flow hook this long after they opened: the sensor
/// reports them a moment later.
const REMEMBER: Duration = Duration::from_secs(60);
/// Hosts and programs remembered for the status.
const MAX_REFUSED: usize = 50;

/// What the config says, changed while running.
#[derive(Default)]
pub struct Rules {
    /// Hosts to decrypt, with their subdomains; `*` for all.
    pub decrypt: Vec<String>,
    /// Never these, whatever `decrypt` says.
    pub never: Vec<String>,
    pub query: Query,
    pub hash_key: Option<hmac::Key>,
}

fn covers(list: &[String], host: &str) -> bool {
    list.iter().any(|name| {
        name == "*"
            || host
                .strip_suffix(name.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

impl Rules {
    pub fn decrypts(&self, host: &str) -> bool {
        covers(&self.decrypt, host) && !covers(&self.never, host)
    }
}

#[derive(Default)]
pub struct Counters {
    pub connections: AtomicU64,
    pub decrypted: AtomicU64,
    pub requests: AtomicU64,
    /// Servers that couldn't be reached or whose certificate was refused.
    pub failed: AtomicU64,
}

/// What the module and its connections share.
#[derive(Default)]
pub struct Shared {
    pub ctx: Mutex<Option<ModuleContext>>,
    pub rules: Mutex<Rules>,
    pub paused: AtomicBool,
    pub counters: Counters,
    /// Hosts whose client didn't take the proxy's certificate, and how often.
    pub refused: Mutex<BTreeMap<String, u64>>,
    /// The proxy's own connections by local address: when, and for which program.
    outgoing: Mutex<HashMap<SocketAddr, (SystemTime, Option<String>)>>,
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Shared {
    fn context(&self) -> Option<ModuleContext> {
        lock(&self.ctx).clone()
    }

    /// The program behind the proxy's own connection from `local`: `None` when it isn't one,
    /// `Some(None)` when the program isn't known.
    pub fn opened_for(&self, local: SocketAddr) -> Option<Option<String>> {
        lock(&self.outgoing).get(&local).map(|(_, p)| p.clone())
    }

    fn opened(&self, local: SocketAddr, program: Option<String>, now: SystemTime) {
        let mut outgoing = lock(&self.outgoing);
        outgoing.retain(|_, (at, _)| now.duration_since(*at).is_ok_and(|age| age < REMEMBER));
        outgoing.insert(local, (now, program));
    }

    fn record(&self, host: &str, program: Option<&str>, request: &Request) {
        if self.paused.load(Ordering::Relaxed) {
            return;
        }
        let Some(ctx) = self.context() else { return };
        let (query, key) = {
            let rules = lock(&self.rules);
            (rules.query, rules.hash_key.clone())
        };
        let hash = key.map(|key| move |q: &str| short_hash(&key, q));
        let hash = hash.as_ref().map(|h| h as &dyn Fn(&str) -> String);
        let mut url = privacy::apply(request, query, hash);
        if url.len() > MAX_URL {
            let end = (0..=MAX_URL).rev().find(|i| url.is_char_boundary(*i));
            url.truncate(end.unwrap_or(0));
            url.push('…');
        }
        let mut payload = json!({ "method": request.method, "url": url });
        if let Some(program) = program {
            payload["process"] = json!(program);
        }
        self.counters.requests.fetch_add(1, Ordering::Relaxed);
        ctx.emitter.record(ModuleRecord {
            ts: ctx.now(),
            module: ID.into(),
            kind: REQUEST.into(),
            schema: 1,
            host: Some(host.to_owned()),
            payload,
        });
    }
}

/// Serves `listener` until the runtime is dropped.
pub async fn run(
    listener: TcpListener,
    shared: Arc<Shared>,
    ca: Arc<Ca>,
    upstream: Arc<rustls::ClientConfig>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Out of file descriptors, say: others may close in the meantime.
                warn!("tlsproxy: cannot take a connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let slot = slots.clone().try_acquire_owned();
        let (shared, ca, upstream) = (shared.clone(), ca.clone(), upstream.clone());
        tokio::spawn(async move {
            let mut client = client;
            let Ok(_slot) = slot else {
                answer(
                    &mut client,
                    "503 Service Unavailable",
                    "too many connections",
                )
                .await;
                return;
            };
            shared.counters.connections.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = serve(client, peer, &shared, &ca, upstream).await {
                debug!("tlsproxy: {e}");
            }
        });
    }
}

async fn answer(client: &mut TcpStream, status: &str, why: &str) {
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\nscribe: {why}\n",
        why.len() + 9
    );
    let _ = timeout(HANDSHAKE, client.write_all(text.as_bytes())).await;
    let _ = client.shutdown().await;
}

fn late(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("{what} took too long"))
}

async fn within<T>(
    what: &str,
    work: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout(HANDSHAKE, work).await.map_err(|_| late(what))?
}

/// The client's `CONNECT host:port`, or the status and reason to answer with.
async fn target(
    client: &mut TcpStream,
) -> io::Result<Result<(String, u16), (&'static str, &'static str)>> {
    let mut head = Vec::new();
    loop {
        let mut buf = [0u8; 2048];
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_CONNECT_HEAD {
            return Ok(Err((
                "431 Request Header Fields Too Large",
                "too long a request",
            )));
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    let end = match request.parse(&head) {
        Ok(httparse::Status::Complete(end)) => end,
        _ => return Ok(Err(("400 Bad Request", "not an HTTP request"))),
    };
    if request.method != Some("CONNECT") {
        return Ok(Err((
            "405 Method Not Allowed",
            "this proxy takes CONNECT only: use it for https, not for plain http",
        )));
    }
    let target = request.path.and_then(split_host_port);
    let Some((host, Some(port))) = target.filter(|_| end == head.len()) else {
        return Ok(Err((
            "400 Bad Request",
            "CONNECT needs host:port and nothing after it",
        )));
    };
    let host = host.trim_matches(['[', ']']).to_owned();
    Ok(Ok((host, port)))
}

async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = tokio::net::lookup_host((host, port)).await?.collect();
    first_of(by_turns(addrs), TcpStream::connect).await
}

/// IPv6 and IPv4 by turns, otherwise in the system's order.
fn by_turns(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<_>, Vec<_>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut turns = Vec::new();
    loop {
        let pair = [first.next(), second.next()];
        if pair == [None, None] {
            return turns;
        }
        turns.extend(pair.into_iter().flatten());
    }
}

/// The first connection made: a dead address (broken IPv6, say) doesn't hold up the others. The
/// next one starts when one fails or after [`NEXT_ADDRESS`]; those still under way are dropped.
async fn first_of<T, F>(addrs: Vec<SocketAddr>, open: impl Fn(SocketAddr) -> F) -> io::Result<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    let mut addrs = addrs.into_iter();
    let mut tries = tokio::task::JoinSet::new();
    let mut failed = io::Error::new(io::ErrorKind::NotFound, "no address");
    loop {
        if let Some(addr) = addrs.next() {
            tries.spawn(open(addr));
        }
        tokio::select! {
            done = tries.join_next() => match done {
                Some(Ok(Ok(conn))) => return Ok(conn),
                Some(Ok(Err(e))) => failed = e,
                Some(Err(e)) => failed = io::Error::other(e),
                None => return Err(failed),
            },
            () = tokio::time::sleep(NEXT_ADDRESS), if addrs.len() > 0 => {}
        }
    }
}

async fn serve(
    mut client: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
    ca: &Ca,
    upstream: Arc<rustls::ClientConfig>,
) -> io::Result<()> {
    let (host, port) = match within("the request", target(&mut client)).await? {
        Ok(target) => target,
        Err((status, why)) => {
            answer(&mut client, status, why).await;
            return Ok(());
        }
    };
    let _ = client.set_nodelay(true);
    let Some(ctx) = shared.context() else {
        return Ok(());
    };
    // Asked now, while the program's connection is surely open.
    let program = match (ctx.processes.clone(), client.local_addr()) {
        (Some(processes), Ok(local)) => {
            tokio::task::spawn_blocking(move || processes.program(peer, local))
                .await
                .unwrap_or(None)
        }
        _ => None,
    };
    let server = match within("connecting", connect(&host, port)).await {
        // A proxy that connects to itself would go round for ever.
        Ok(server) if server.peer_addr().ok() == client.local_addr().ok() => {
            answer(&mut client, "508 Loop Detected", "that is this proxy").await;
            return Ok(());
        }
        Ok(server) => server,
        Err(e) => {
            shared.counters.failed.fetch_add(1, Ordering::Relaxed);
            let why = format!("cannot reach {host}:{port}: {e}");
            answer(&mut client, "502 Bad Gateway", &why).await;
            return Ok(());
        }
    };
    let _ = server.set_nodelay(true);
    if let Ok(local) = server.local_addr() {
        shared.opened(local, program.clone(), ctx.now());
    }
    let decrypt = !shared.paused.load(Ordering::Relaxed) && lock(&shared.rules).decrypts(&host);
    const READY: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
    if !decrypt {
        client.write_all(READY).await?;
        return relay(client, server, |_| {}).await;
    }

    // The real certificate first: when it is refused, the program hears so before it sends
    // anything.
    let name = ServerName::try_from(host.clone()).map_err(io::Error::other)?;
    let tls = TlsConnector::from(upstream).connect(name, server);
    let server = match within("the TLS handshake", tls).await {
        Ok(server) => server,
        Err(e) => {
            shared.counters.failed.fetch_add(1, Ordering::Relaxed);
            warn!("tlsproxy: TLS with {host}:{port} failed: {e}");
            let why = format!("TLS with {host}:{port} failed: {e}");
            answer(&mut client, "502 Bad Gateway", &why).await;
            return Ok(());
        }
    };
    let config = ca.server(&host, ctx.now()).map_err(io::Error::other)?;
    client.write_all(READY).await?;
    let accept = TlsAcceptor::from(config).accept(client);
    let client = match within("the program's TLS handshake", accept).await {
        Ok(client) => client,
        Err(e) => {
            // Most often: the program doesn't trust the proxy's authority, or knows the server's
            // certificate by heart.
            let mut refused = lock(&shared.refused);
            if refused.len() < MAX_REFUSED || refused.contains_key(&host) {
                *refused.entry(host.clone()).or_default() += 1;
            }
            warn!(
                program = program.as_deref().unwrap_or("unknown"),
                "tlsproxy: a program didn't accept the proxy's certificate for {host}: {e}"
            );
            return Ok(());
        }
    };
    shared.counters.decrypted.fetch_add(1, Ordering::Relaxed);
    let mut watcher = Watcher::new(&host, port);
    relay(client, server, |bytes| {
        for request in watcher.push(bytes) {
            shared.record(&host, program.as_deref(), &request);
        }
    })
    .await
}

/// Passes bytes on both ways, unchanged, until both sides are done; `sent` sees the client's.
async fn relay(
    client: impl AsyncRead + AsyncWrite,
    server: impl AsyncRead + AsyncWrite,
    sent: impl FnMut(&[u8]),
) -> io::Result<()> {
    let (from_client, to_client) = tokio::io::split(client);
    let (from_server, to_server) = tokio::io::split(server);
    let quiet = AtomicU64::new(0);
    let both = async {
        tokio::try_join!(
            pass(from_client, to_server, &quiet, sent),
            pass(from_server, to_client, &quiet, |_| {}),
        )
    };
    // Every minute: nothing passed either way for an hour.
    let idle = async {
        loop {
            tokio::time::sleep(IDLE / 60).await;
            if quiet.fetch_add(1, Ordering::Relaxed) >= 60 {
                return;
            }
        }
    };
    tokio::select! {
        done = both => done.map(|_| ()),
        () = idle => Err(late("the next byte")),
    }
}

async fn pass(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    quiet: &AtomicU64,
    mut see: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(n) => n,
            // Many servers close without TLS's goodbye.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        if n == 0 {
            // The other side may still have something to say.
            let _ = to.shutdown().await;
            return Ok(());
        }
        quiet.store(0, Ordering::Relaxed);
        see(&buf[..n]);
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
    }
}

#[cfg(test)]
mod functional {
    use super::*;

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn block_on<T>(work: impl std::future::Future<Output = T>) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async { timeout(Duration::from_secs(5), work).await.unwrap() })
    }

    #[test]
    fn addresses_are_tried_by_turns() {
        let given = addrs(&[
            "[2001:db8::1]:1",
            "[2001:db8::2]:1",
            "[2001:db8::3]:1",
            "192.0.2.1:1",
        ]);
        let turns = addrs(&[
            "[2001:db8::1]:1",
            "192.0.2.1:1",
            "[2001:db8::2]:1",
            "[2001:db8::3]:1",
        ]);
        assert_eq!(by_turns(given), turns);
        assert!(by_turns(Vec::new()).is_empty());
    }

    #[test]
    fn an_address_that_never_answers_does_not_hold_up_the_next() {
        let list = addrs(&["[2001:db8::1]:1", "192.0.2.1:1"]);
        let got = block_on(first_of(list.clone(), |addr| async move {
            if addr.is_ipv6() {
                std::future::pending::<()>().await;
            }
            Ok(addr)
        }));
        assert_eq!(got.unwrap(), list[1]);
    }

    #[test]
    fn every_address_is_tried_and_the_last_failure_told() {
        let list = addrs(&["[2001:db8::1]:1", "192.0.2.1:1"]);
        let tried = Arc::new(AtomicU64::new(0));
        let count = tried.clone();
        let got = block_on(first_of(list, move |addr| {
            count.fetch_add(1, Ordering::Relaxed);
            async move { Err::<(), _>(io::Error::other(addr.to_string())) }
        }));
        assert_eq!(got.unwrap_err().to_string(), "192.0.2.1:1");
        assert_eq!(tried.load(Ordering::Relaxed), 2);
        let none = block_on(first_of(Vec::new(), |_| async { Ok(()) }));
        assert_eq!(none.unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
