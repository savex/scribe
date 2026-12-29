//! Finds the requests in the client's side of a decrypted connection. It only watches: the bytes
//! are passed on as they came, so a request it can't follow is still delivered, just not recorded.
//! Header values other than `Host` and the ones that frame the body are never looked at or kept.

use scribe_enrich::http::split_host_port;
use scribe_module_url::parse::Request;

/// Longest request head followed; a longer one ends the watching of its connection.
pub const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
/// Longest chunk-size or trailer line.
const MAX_LINE: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    /// Body bytes still to come.
    Body(u64),
    ChunkSize,
    /// Chunk bytes still to come, its line end included.
    Chunk(u64),
    Trailers,
    /// Not HTTP/1 (any more), e.g. a WebSocket after its upgrade.
    Opaque,
}

/// Follows HTTP/1.x requests over a connection to `origin`'s host.
pub struct Watcher {
    /// `example.com` or `example.com:8443`, for requests with no usable `Host`.
    authority: String,
    state: State,
    /// The unfinished head or line.
    held: Vec<u8>,
}

impl Watcher {
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            authority: match port {
                443 => host.to_owned(),
                _ => format!("{host}:{port}"),
            },
            state: State::Head,
            held: Vec::new(),
        }
    }

    /// The next bytes of the client; the requests whose heads they complete.
    pub fn push(&mut self, mut bytes: &[u8]) -> Vec<Request> {
        let mut found = Vec::new();
        while !bytes.is_empty() {
            match self.state {
                State::Opaque => break,
                State::Body(left) | State::Chunk(left) => {
                    let n = usize::try_from(left).map_or(bytes.len(), |l| l.min(bytes.len()));
                    bytes = &bytes[n..];
                    let left = left - n as u64;
                    self.state = match (self.state, left) {
                        (State::Body(_), 0) => State::Head,
                        (State::Body(_), _) => State::Body(left),
                        (_, 0) => State::ChunkSize,
                        _ => State::Chunk(left),
                    };
                }
                State::Head => bytes = self.head(bytes, &mut found),
                State::ChunkSize | State::Trailers => bytes = self.line(bytes),
            }
        }
        found
    }

    fn give_up(&mut self) {
        self.state = State::Opaque;
        self.held = Vec::new();
    }

    fn head<'a>(&mut self, bytes: &'a [u8], found: &mut Vec<Request>) -> &'a [u8] {
        let before = self.held.len();
        let room = MAX_HEAD - before;
        self.held.extend_from_slice(&bytes[..bytes.len().min(room)]);
        // Empty lines before a request are allowed; anything else must look like a method.
        let start = self.held.iter().position(|b| !b"\r\n".contains(b));
        if start.is_some_and(|i| !self.held[i].is_ascii_uppercase()) {
            self.give_up();
            return &[];
        }
        // The end of the head may lie across the old and the new bytes.
        let from = start.unwrap_or(before).max(before.saturating_sub(3));
        let end = self.held[from..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| from + i + 4);
        let Some(end) = end.filter(|_| start.is_some()) else {
            if self.held.len() >= MAX_HEAD {
                self.give_up();
            }
            return &[];
        };
        match parse(&self.held[..end], &self.authority) {
            Some((request, next)) => {
                found.push(request);
                self.state = next;
                self.held.clear();
                &bytes[end - before..]
            }
            None => {
                self.give_up();
                &[]
            }
        }
    }

    /// A chunk-size or trailer line.
    fn line<'a>(&mut self, bytes: &'a [u8]) -> &'a [u8] {
        let Some(i) = bytes.iter().position(|&b| b == b'\n') else {
            self.held.extend_from_slice(bytes);
            if self.held.len() > MAX_LINE {
                self.give_up();
            }
            return &[];
        };
        self.held.extend_from_slice(&bytes[..i]);
        let line = std::mem::take(&mut self.held);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        self.state = if self.state == State::Trailers {
            if line.is_empty() {
                State::Head
            } else {
                State::Trailers
            }
        } else {
            let size = line.split(|&b| b == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(size).unwrap_or_default().trim();
            // Digits only: from_str_radix also takes a sign.
            let digits = size.bytes().all(|b| b.is_ascii_hexdigit());
            match u64::from_str_radix(size, 16).ok().filter(|_| digits) {
                Some(0) => State::Trailers,
                Some(n) if n < u64::MAX - 2 => State::Chunk(n + 2),
                _ => {
                    self.give_up();
                    return &[];
                }
            }
        };
        &bytes[i + 1..]
    }
}

/// The request of a whole head, and what follows it.
fn parse(head: &[u8], authority: &str) -> Option<(Request, State)> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(head).ok()?.is_complete() {
        return None;
    }
    let (method, target) = (request.method?, request.path?);
    let mut host = None;
    let mut length = 0;
    let mut chunked = false;
    for h in request.headers.iter() {
        let value = || std::str::from_utf8(h.value).ok().map(str::trim);
        if h.name.eq_ignore_ascii_case("host") {
            host = host.or_else(|| split_host_port(value()?));
        } else if h.name.eq_ignore_ascii_case("content-length") {
            length = value()?.parse().ok()?;
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value()?.to_ascii_lowercase().ends_with("chunked");
        }
    }
    let next = match (chunked, length) {
        (true, _) => State::ChunkSize,
        (false, 0) => State::Head,
        (false, n) => State::Body(n),
    };
    let authority = match host {
        Some((host, None | Some(443))) => host,
        Some((host, Some(port))) => format!("{host}:{port}"),
        None => authority.to_owned(),
    };
    // `https://host/path` is rare here but allowed; `*` (OPTIONS) has no path.
    let path = match target.strip_prefix("https://") {
        Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => target,
    };
    let path = path.split('#').next().unwrap_or_default();
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (path, None),
    };
    let request = Request {
        method: method.to_owned(),
        origin: format!("https://{authority}"),
        path: match path.strip_prefix('/') {
            Some(rest) => format!("/{rest}"),
            None => format!("/{path}"),
        },
        query,
    };
    Some((request, next))
}
