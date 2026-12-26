//! The type of a connection ([`ConnType`]): from the client's first bytes when they show it,
//! else a guess from the port, else from a few programs that use changing ports.
//!
//! A guess is dropped when the bytes speak against it: an SSH or HTTP client always says so, so
//! readable bytes on port 22 or 80 that are neither are [`ConnType::Other`], not a guess.

use scribe_core::{ConnType, FlowEvent, Protocol, Security, TypeLabel};

/// The type of `event`'s connection. `head` are the client's first bytes, `alpn` the application
/// protocols of its ClientHello.
pub fn classify(event: &FlowEvent, head: Option<&[u8]>, alpn: &[String]) -> TypeLabel {
    let tcp = event.proto == Protocol::Tcp;
    let port = event.dst_port;
    let head = head.unwrap_or_default();
    if matches!(event.security, Security::Tls | Security::Quic) {
        if let Some(t) = alpn.iter().find_map(|name| by_alpn(name)) {
            return TypeLabel::sure(t);
        }
        return match by_port(tcp, port) {
            None | Some(ConnType::Http | ConnType::Ssh) => TypeLabel::sure(ConnType::Encrypted),
            Some(t) => TypeLabel::guess(t),
        };
    }
    let shown = if tcp {
        by_tcp_content(head, port)
    } else {
        by_udp_content(head, port)
    };
    if let Some(t) = shown {
        return TypeLabel::sure(t);
    }
    let readable = event.security == Security::Plaintext;
    match by_port(tcp, port) {
        // Never without encryption, whether the bytes are at hand or not.
        Some(ConnType::Https) if readable => TypeLabel::sure(ConnType::Other),
        Some(ConnType::Http | ConnType::Ssh | ConnType::Dns) if readable && !head.is_empty() => {
            TypeLabel::sure(ConnType::Other)
        }
        Some(t) => TypeLabel::guess(t),
        None => match event.process_path.as_deref().and_then(by_program) {
            Some(t) => TypeLabel::guess(t),
            None => TypeLabel::sure(ConnType::Other),
        },
    }
}

fn by_alpn(name: &str) -> Option<ConnType> {
    Some(match name {
        "h2" | "h3" | "http/1.1" | "http/1.0" => ConnType::Https,
        "dot" | "doq" => ConnType::Dns,
        "imap" | "pop3" | "managesieve" => ConnType::Mail,
        "ntske/1" => ConnType::Ntp,
        "ftp" | "smb" => ConnType::Files,
        "postgresql" | "tds/8.0" => ConnType::Database,
        "webrtc" | "c-webrtc" | "stun.turn" | "stun.nat-discovery" | "sip/2" => ConnType::Call,
        _ if name.starts_with("h3-") => ConnType::Https,
        _ if name.starts_with("apns-") => ConnType::Push,
        _ => return None,
    })
}

fn by_port(tcp: bool, port: u16) -> Option<ConnType> {
    Some(match (tcp, port) {
        (_, 443) | (true, 8443) => ConnType::Https,
        (true, 80 | 8080) => ConnType::Http,
        (_, 53 | 853) => ConnType::Dns,
        (true, 22) => ConnType::Ssh,
        (false, 137 | 138 | 1900 | 3702 | 5350 | 5351 | 5353 | 5355) => ConnType::Discovery,
        (true, 62078) | (false, 3722) => ConnType::AppleDevice,
        (true, 25 | 110 | 143 | 465 | 587 | 993 | 995) => ConnType::Mail,
        (false, 123) => ConnType::Ntp,
        (true, 7000) => ConnType::AirPlay,
        (true, 2197 | 5223 | 5228..=5230) => ConnType::Push,
        (_, 3478..=3481 | 5060 | 5061 | 5349) | (false, 16384..=16403 | 19302) => ConnType::Call,
        (false, 67 | 547) => ConnType::Dhcp,
        (false, 500 | 1194 | 1701 | 4500 | 51820) | (true, 1194 | 1723) => ConnType::Vpn,
        (true, 20 | 21 | 139 | 445 | 548 | 873 | 990 | 2049) => ConnType::Files,
        (_, 3389) | (true, 5900) => ConnType::RemoteDesktop,
        (true, 1433 | 1521 | 3306 | 5432 | 6379 | 27017) => ConnType::Database,
        (true, 6881..=6889) => ConnType::BitTorrent,
        _ => return None,
    })
}

/// Programs whose connections go to changing ports.
fn by_program(path: &str) -> Option<ConnType> {
    matches!(
        path.rsplit('/').next()?,
        "remotepairingd" | "usbmuxd" | "AMPDeviceDiscoveryAgent" | "AMPDevicesAgent"
    )
    .then_some(ConnType::AppleDevice)
}

fn by_tcp_content(head: &[u8], port: u16) -> Option<ConnType> {
    if head.starts_with(b"SSH-") {
        return Some(ConnType::Ssh);
    }
    if head.starts_with(b"\x13BitTorrent protocol") {
        return Some(ConnType::BitTorrent);
    }
    if head.starts_with(b"EHLO ") || head.starts_with(b"HELO ") {
        return Some(ConnType::Mail);
    }
    if head.starts_with(b"RFB 003.") {
        return Some(ConnType::RemoteDesktop);
    }
    if let Some(t) = by_request_line(head, port) {
        return Some(t);
    }
    match head {
        // TPKT with an X.224 connection request.
        [3, 0, _, _, _, 0xe0, ..] => return Some(ConnType::RemoteDesktop),
        [0, _, _, _, 0xfe | 0xff, b'S', b'M', b'B', ..] => return Some(ConnType::Files),
        // PostgreSQL: a length, then protocol 3.0 or the request for TLS.
        [0, 0, _, _, 0, 3, 0, 0, ..] | [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f, ..] => {
            return Some(ConnType::Database)
        }
        _ => {}
    }
    // DNS over TCP: the message after its length.
    let len = usize::from(u16::from_be_bytes([*head.first()?, *head.get(1)?]));
    (head.len() == len + 2 && is_dns_query(&head[2..])).then_some(ConnType::Dns)
}

/// `GET / HTTP/1.1`, `POST /info RTSP/1.0`, `INVITE sip:… SIP/2.0`.
fn by_request_line(head: &[u8], port: u16) -> Option<ConnType> {
    let method = head.iter().take_while(|b| b.is_ascii_uppercase()).count();
    if !(3..=16).contains(&method) || head.get(method) != Some(&b' ') {
        return None;
    }
    let line = head.split(|b| *b == b'\r' || *b == b'\n').next()?;
    // No version: not a request line, unless it was cut within a very long URL.
    let version = line.rsplit(|b| *b == b' ').next()?;
    if version.starts_with(b"HTTP/") {
        Some(ConnType::Http)
    } else if version.starts_with(b"RTSP/") {
        (port == 7000).then_some(ConnType::AirPlay)
    } else if version.starts_with(b"SIP/") {
        Some(ConnType::Call)
    } else {
        let long = line.len() == head.len() && head.len() >= scribe_core::HEAD_MAX;
        (long && matches!(&head[..method], b"GET" | b"POST" | b"HEAD" | b"PUT"))
            .then_some(ConnType::Http)
    }
}

fn by_udp_content(head: &[u8], port: u16) -> Option<ConnType> {
    if head.starts_with(b"M-SEARCH ") || head.starts_with(b"NOTIFY * HTTP/") {
        return Some(ConnType::Discovery);
    }
    if head.starts_with(b"d1:ad2:id20:") {
        return Some(ConnType::BitTorrent);
    }
    if by_request_line(head, port) == Some(ConnType::Call) {
        return Some(ConnType::Call);
    }
    // STUN's magic cookie (RFC 8489).
    if head.len() >= 20 && head[0] & 0xc0 == 0 && head[4..8] == [0x21, 0x12, 0xa4, 0x42] {
        return Some(ConnType::Call);
    }
    // DHCP's magic cookie after the BOOTP fields.
    if head.get(236..240) == Some(&[0x63, 0x82, 0x53, 0x63]) {
        return Some(ConnType::Dhcp);
    }
    // WireGuard's handshake initiation has one length.
    if head.len() == 148 && head[..4] == [1, 0, 0, 0] {
        return Some(ConnType::Vpn);
    }
    if port == 123 && head.len() >= 48 && head[0] & 7 == 3 {
        return Some(ConnType::Ntp);
    }
    // mDNS, LLMNR and NetBIOS names use DNS messages, answers included.
    if matches!(port, 137 | 5353 | 5355) {
        return is_dns_header(head).then_some(ConnType::Discovery);
    }
    is_dns_query(head).then_some(ConnType::Dns)
}

/// A DNS header with a few records and no error.
fn is_dns_header(msg: &[u8]) -> bool {
    if msg.len() < 12 {
        return false;
    }
    let records: u32 = msg[4..12]
        .chunks(2)
        .map(|n| u32::from(u16::from_be_bytes([n[0], n[1]])))
        .sum();
    msg[3] & 0x0f == 0 && (1..=255).contains(&records)
}

/// One question and no answers, with a well-formed name and class IN.
fn is_dns_query(msg: &[u8]) -> bool {
    if !is_dns_header(msg) || msg[2] & 0xf8 != 0 || msg[4..10] != [0, 1, 0, 0, 0, 0] {
        return false;
    }
    let mut at = 12;
    while let Some(&len) = msg.get(at) {
        at += 1 + usize::from(len);
        match len {
            0 => return msg.get(at + 2..at + 4) == Some(&[0, 1]),
            1..=63 => {}
            _ => return false,
        }
    }
    false
}
