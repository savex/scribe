//! Telling encrypted DNS apart from other traffic, from the flow and its first client bytes.
//!
//! - DNS over TLS (RFC 7858): TLS on TCP port 853, or a ClientHello offering ALPN `dot`.
//! - DNS over QUIC (RFC 9250): QUIC on UDP port 853, or ALPN `doq`.
//! - DNS over HTTPS (RFC 8484): TLS or QUIC to a host on the resolver list (it looks like any
//!   other HTTPS, so only the name gives it away).
//!
//! Port 853 counts only together with a TLS or QUIC handshake: scribe never judges by port alone.

use scribe_core::{FlowEvent, FlowKind, Protocol, Security};
use scribe_enrich::{quic, tls};

use crate::resolvers::ResolverList;

/// The port DNS over TLS and DNS over QUIC use.
pub const PORT: u16 = 853;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dot,
    Doq,
    Doh,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Dot => "dot",
            Kind::Doq => "doq",
            Kind::Doh => "doh",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub kind: Kind,
    /// The flow's host name, or its address when it has none.
    pub resolver: String,
}

/// The encrypted DNS protocol a new flow uses, if any.
pub fn detect(event: &FlowEvent, head: Option<&[u8]>, list: &ResolverList) -> Option<Detection> {
    if event.kind != FlowKind::NewFlow {
        return None;
    }
    let quic = event.proto == Protocol::Quic || event.security == Security::Quic;
    let tls = event.proto == Protocol::Tcp && event.security == Security::Tls;
    if !quic && !tls {
        return None;
    }
    let resolver = || {
        event
            .hostname
            .clone()
            .unwrap_or_else(|| event.dst_ip.to_string())
    };
    // ALPN is read only when the port doesn't settle it already.
    let offers = |proto: &str| {
        head.and_then(|h| {
            if quic {
                quic::client_hello_from_initial(h)
            } else {
                tls::parse_client_hello(h).ok()
            }
        })
        .is_some_and(|hello| hello.alpn.iter().any(|a| a == proto))
    };
    if tls && (event.dst_port == PORT || offers("dot")) {
        return Some(Detection {
            kind: Kind::Dot,
            resolver: resolver(),
        });
    }
    if quic && (event.dst_port == PORT || offers("doq")) {
        return Some(Detection {
            kind: Kind::Doq,
            resolver: resolver(),
        });
    }
    let host = event.hostname.as_deref()?;
    list.matching(host)?;
    Some(Detection {
        kind: Kind::Doh,
        resolver: host.to_owned(),
    })
}
