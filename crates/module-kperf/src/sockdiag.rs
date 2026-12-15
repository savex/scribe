//! Linux `sock_diag` (`NETLINK_SOCK_DIAG`, `inet_diag`): open TCP sockets with their `tcp_info`,
//! for per-host smoothed RTT and retransmits (spec 2.2, step 3).
//!
//! A dump needs no privileges and lists every socket of the network namespace (as `ss -ti` does
//! for any user). It asks for established and listening sockets of one family at a time with the
//! `INET_DIAG_INFO` extension; listening ones only tell accepted (incoming) connections apart.
//! The messages are encoded and parsed here on every system, so tests run anywhere; only
//! [`dump`] talks to the kernel. Byte order: netlink headers and `tcp_info` are the host's,
//! ports and addresses in the socket id are network order.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_DUMP: u16 = 0x300;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_LISTEN: u8 = 10;
pub const INET_DIAG_INFO: u16 = 2;

const NLMSG_HDR: usize = 16;
/// `inet_diag_req_v2`: family, protocol, ext, pad, states (u32), sockid (48).
const REQ_LEN: usize = 56;
/// `inet_diag_msg`: family, state, timer, retrans, sockid (48), expires, rqueue, wqueue, uid,
/// inode.
const MSG_LEN: usize = 72;
/// `tcp_info` up to and including `tcpi_total_retrans` (Linux 2.6.x on).
const TCP_INFO_MIN: usize = 104;
const TCPI_RTT: usize = 68;
const TCPI_TOTAL_RETRANS: usize = 100;
/// Sockets kept from one dump; a computer with more is cut off there.
pub const MAX_SOCKETS: usize = 65_536;

/// One TCP socket of a dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSocket {
    pub state: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// The kernel's socket cookie: tells a socket from a later one on the same addresses.
    pub cookie: u64,
    /// `tcpi_rtt`, microseconds; `None` without `INET_DIAG_INFO` (listening sockets).
    pub rtt_us: Option<u32>,
    /// `tcpi_total_retrans`: segments retransmitted over the socket's life.
    pub total_retrans: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagError {
    /// The kernel answered with an error (negative errno).
    Kernel(i32),
    Malformed(&'static str),
}

impl std::fmt::Display for DiagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiagError::Kernel(e) => write!(f, "sock_diag error {e}"),
            DiagError::Malformed(what) => write!(f, "malformed sock_diag message: {what}"),
        }
    }
}

/// What one received buffer held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Batch {
    pub sockets: Vec<TcpSocket>,
    /// `NLMSG_DONE` was in it: the dump is complete.
    pub done: bool,
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn u16_ne(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_ne(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn header(len: usize, kind: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&(len as u32).to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes()); // pid: the kernel
    b
}

/// The dump request for one family: established and listening TCP sockets with `tcp_info`.
pub fn request(family: u8, seq: u32) -> Vec<u8> {
    let mut b = header(
        NLMSG_HDR + REQ_LEN,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    b.push(family);
    b.push(IPPROTO_TCP);
    b.push(1 << (INET_DIAG_INFO - 1)); // idiag_ext
    b.push(0);
    let states: u32 = (1 << TCP_ESTABLISHED) | (1 << TCP_LISTEN);
    b.extend_from_slice(&states.to_ne_bytes());
    b.resize(NLMSG_HDR + REQ_LEN, 0); // any socket id
    b
}

fn addr(family: u8, raw: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))),
        AF_INET6 => {
            let octets: [u8; 16] = raw[..16].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn socket(payload: &[u8]) -> Result<Option<TcpSocket>, DiagError> {
    if payload.len() < MSG_LEN {
        return Err(DiagError::Malformed("short inet_diag_msg"));
    }
    let family = payload[0];
    let state = payload[1];
    let id = &payload[4..52];
    let sport = u16::from_be_bytes([id[0], id[1]]);
    let dport = u16::from_be_bytes([id[2], id[3]]);
    let (Some(src), Some(dst)) = (addr(family, &id[4..20]), addr(family, &id[20..36])) else {
        return Ok(None); // a family this module didn't ask for
    };
    let cookie = u64::from(u32_ne(id, 40)) | (u64::from(u32_ne(id, 44)) << 32);
    let mut rtt_us = None;
    let mut total_retrans = None;
    let mut at = align4(MSG_LEN);
    while at + 4 <= payload.len() {
        let len = usize::from(u16_ne(payload, at));
        let kind = u16_ne(payload, at + 2);
        if len < 4 || at + len > payload.len() {
            return Err(DiagError::Malformed("attribute past the message"));
        }
        if kind == INET_DIAG_INFO && len - 4 >= TCP_INFO_MIN {
            let info = &payload[at + 4..at + len];
            rtt_us = Some(u32_ne(info, TCPI_RTT));
            total_retrans = Some(u32_ne(info, TCPI_TOTAL_RETRANS));
        }
        at += align4(len);
    }
    Ok(Some(TcpSocket {
        state,
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        cookie,
        rtt_us,
        total_retrans,
    }))
}

/// Parses one received buffer of netlink messages.
pub fn parse(buf: &[u8]) -> Result<Batch, DiagError> {
    let mut batch = Batch::default();
    let mut at = 0;
    while at + NLMSG_HDR <= buf.len() {
        let len = u32_ne(buf, at) as usize;
        let kind = u16_ne(buf, at + 4);
        if len < NLMSG_HDR || at + len > buf.len() {
            return Err(DiagError::Malformed("message past the buffer"));
        }
        let payload = &buf[at + NLMSG_HDR..at + len];
        match kind {
            NLMSG_DONE => {
                batch.done = true;
                return Ok(batch);
            }
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return Err(DiagError::Malformed("short error message"));
                }
                let errno = u32_ne(payload, 0) as i32;
                if errno != 0 {
                    return Err(DiagError::Kernel(errno));
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if let Some(s) = socket(payload)? {
                    batch.sockets.push(s);
                }
            }
            _ => {}
        }
        at += align4(len);
    }
    Ok(batch)
}

impl TcpSocket {
    /// The kernel's message for this socket (tests build dumps with it). `tcp_info` is written
    /// only when `rtt_us` is set, with the rest of the struct zero.
    pub fn to_message(&self, seq: u32) -> Vec<u8> {
        let family = if self.src.is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        let mut body = vec![family, self.state, 0, 0];
        body.extend_from_slice(&self.src.port().to_be_bytes());
        body.extend_from_slice(&self.dst.port().to_be_bytes());
        for ip in [self.src.ip(), self.dst.ip()] {
            let mut raw = [0u8; 16];
            match ip {
                IpAddr::V4(v4) => raw[..4].copy_from_slice(&v4.octets()),
                IpAddr::V6(v6) => raw.copy_from_slice(&v6.octets()),
            }
            body.extend_from_slice(&raw);
        }
        body.extend_from_slice(&0u32.to_ne_bytes()); // interface
        body.extend_from_slice(&(self.cookie as u32).to_ne_bytes());
        body.extend_from_slice(&((self.cookie >> 32) as u32).to_ne_bytes());
        body.resize(MSG_LEN, 0); // expires, queues, uid, inode
        if let Some(rtt) = self.rtt_us {
            let mut info = vec![0u8; TCP_INFO_MIN + 128]; // newer kernels' longer struct
            info[TCPI_RTT..TCPI_RTT + 4].copy_from_slice(&rtt.to_ne_bytes());
            let total = self.total_retrans.unwrap_or(0);
            info[TCPI_TOTAL_RETRANS..TCPI_TOTAL_RETRANS + 4].copy_from_slice(&total.to_ne_bytes());
            body.extend_from_slice(&((4 + info.len()) as u16).to_ne_bytes());
            body.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
            body.extend_from_slice(&info);
        }
        let mut msg = header(
            NLMSG_HDR + body.len(),
            SOCK_DIAG_BY_FAMILY,
            NLM_F_MULTI,
            seq,
        );
        msg.extend_from_slice(&body);
        msg.resize(align4(msg.len()), 0);
        msg
    }
}

/// The message that ends a dump.
pub fn done_message(seq: u32) -> Vec<u8> {
    let mut msg = header(NLMSG_HDR + 4, NLMSG_DONE, NLM_F_MULTI, seq);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg
}

/// An error answer (`errno` negative, as the kernel sends it).
pub fn error_message(errno: i32, seq: u32) -> Vec<u8> {
    let mut msg = header(NLMSG_HDR + 4 + NLMSG_HDR, NLMSG_ERROR, 0, seq);
    msg.extend_from_slice(&errno.to_ne_bytes());
    msg.extend_from_slice(&header(NLMSG_HDR, SOCK_DIAG_BY_FAMILY, 0, seq));
    msg
}

/// Every established and listening TCP socket of this network namespace, IPv4 and IPv6.
#[cfg(target_os = "linux")]
pub fn dump() -> std::io::Result<Vec<TcpSocket>> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // SAFETY: plain syscalls on a socket this function owns; buffers outlive the calls.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: `timeout` is a valid timeval for the length given.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    for (seq, family) in [(1, AF_INET), (2, AF_INET6)] {
        let req = request(family, seq);
        // SAFETY: a zeroed sockaddr_nl addresses the kernel (pid 0, no groups).
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `req` and `kernel` are valid for the lengths given.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(Error::last_os_error());
        }
        loop {
            // SAFETY: `buf` is valid for its length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(Error::last_os_error());
            }
            let batch = parse(&buf[..n as usize]).map_err(|e| match e {
                DiagError::Kernel(errno) => Error::from_raw_os_error(-errno),
                other => Error::new(ErrorKind::InvalidData, other.to_string()),
            })?;
            let room = MAX_SOCKETS.saturating_sub(out.len());
            out.extend(batch.sockets.into_iter().take(room));
            if batch.done || n == 0 {
                break;
            }
        }
    }
    Ok(out)
}
