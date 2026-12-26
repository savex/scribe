use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime};

use crate::{Notes, TypeLabel};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Quic,
}

/// Transport security observed on a flow, detected from handshake bytes, not ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Security {
    Tls,
    Quic,
    Plaintext,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    NewFlow,
    /// More client bytes seen on an existing flow (e.g. the next HTTP request on a kept-alive
    /// connection); the bytes travel in [`Observation::head`].
    Payload,
    Close,
    /// A DNS response the client received: the message travels in [`Observation::head`]. It feeds
    /// the DNS cache only; it is not a flow of its own and is never judged or counted.
    DnsResponse,
    /// One TCP segment the client retransmitted (data or SYN) on the connection `src` → `dst`,
    /// as the OS reported it (Windows Kernel-Network events 14 / 30 and 16 / 32). It reaches the
    /// modules' `on_retransmit` only: never a flow, never judged, counted or stored.
    Retransmit,
}

/// One normalized observation emitted by any sensor.
#[derive(Debug, Clone)]
pub struct FlowEvent {
    pub ts: SystemTime,
    pub pid: Option<u32>,
    pub process_path: Option<String>,
    pub proto: Protocol,
    pub src: SocketAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// From TLS SNI, HTTP Host header or DNS correlation.
    pub hostname: Option<String>,
    /// The ClientHello used Encrypted Client Hello: `hostname` is only the outer public name (FR-5).
    pub ech: bool,
    /// Values attached by modules, keyed by module id (the URL module writes `url`).
    pub notes: Notes,
    pub security: Security,
    /// What the connection is for; set on `NewFlow` by enrichment, `None` before it and in
    /// records older than schema v9.
    pub conn_type: Option<TypeLabel>,
    pub bytes_out: u64,
    pub kind: FlowKind,
}

impl FlowEvent {
    /// The real destination name is unknown: no host name at all, or only an ECH outer name
    /// (FR-7). Such flows are tracked by IP and flagged, never dropped.
    pub fn unresolved(&self) -> bool {
        self.hostname.is_none() || self.ech
    }
}

/// Most client bytes a sensor passes on per observation.
pub const HEAD_MAX: usize = 4096;

/// What a sensor reports: the event plus the first client bytes it saw, for enrichment (SNI,
/// `Host`) and for modules that need payload.
#[derive(Debug, Clone)]
pub struct Observation {
    pub event: FlowEvent,
    /// At most [`HEAD_MAX`] bytes; `None` when the sensor saw no payload.
    pub head: Option<Vec<u8>>,
    /// TCP `NewFlow`: from the client's SYN to the server's SYN-ACK, when the sensor saw both
    /// packets (packet sensors; not ETW without Npcap).
    pub handshake: Option<Duration>,
    /// `DnsResponse`: from the matching query (same addresses and DNS id) to this answer.
    pub dns_rtt: Option<Duration>,
}

impl Observation {
    pub fn new(event: FlowEvent) -> Self {
        Self {
            event,
            head: None,
            handshake: None,
            dns_rtt: None,
        }
    }

    /// Attach `bytes`, cut to [`HEAD_MAX`].
    pub fn with_head(mut self, bytes: &[u8]) -> Self {
        self.head = Some(bytes[..bytes.len().min(HEAD_MAX)].to_vec());
        self
    }
}

impl From<FlowEvent> for Observation {
    fn from(event: FlowEvent) -> Self {
        Self::new(event)
    }
}
