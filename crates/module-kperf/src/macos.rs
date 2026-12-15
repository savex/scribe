//! macOS: `sysctl net.inet.tcp.stats` (`struct tcpstat`), `net.inet.udp.stats`
//! (`struct udpstat`), the interface list with 64-bit counters (`NET_RT_IFLIST2`,
//! `struct if_msghdr2` + `if_data64`) and `getloadavg`. No privileges needed.
//!
//! Fields are read at the SDK's offsets (checked on arm64 and x86_64; the structs hold only fixed
//! size integers, so both agree). The parsers take the bytes, so tests run on every system.
//! `tcpstat` counters are 32-bit: a wrap reads as a counter going back, and that interval gives
//! no sample. macOS has no count of resets sent and no output drop count.

use crate::snapshot::{Interface, Snapshot};

// struct tcpstat
const TCPS_CONNATTEMPT: usize = 0;
const TCPS_CONNDROPS: usize = 16;
const TCPS_REXMTTIMEO: usize = 40;
const TCPS_SNDTOTAL: usize = 60;
const TCPS_SNDREXMITPACK: usize = 72;
// struct udpstat
const UDPS_FULLSOCK: usize = 24;
// struct if_msghdr2 and its if_data64 (at IFM_DATA)
const IFM_HEADER: usize = 160;
const IFM_TYPE: usize = 3;
const IFM_FLAGS: usize = 8;
const IFM_INDEX: usize = 12;
const IFM_DATA: usize = 32;
const IFI_IERRORS: usize = 32;
const IFI_OERRORS: usize = 48;
const IFI_IBYTES: usize = 64;
const IFI_OBYTES: usize = 72;
const IFI_IQDROPS: usize = 96;
const RTM_IFINFO2: u8 = 18;
const IFF_UP: i32 = 0x1;
const IFF_LOOPBACK: i32 = 0x8;
const IFF_RUNNING: i32 = 0x40;

fn u32_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(u32::from_ne_bytes(
        b.get(at..at + 4)?.try_into().ok()?,
    )))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// TCP counters from a `struct tcpstat`: (sent, retransmitted, connect drops, timeouts).
///
/// macOS 27 shows these counters only to root: other users get a `tcpstat` of zeros (checked on
/// 27.2.1, where `netstat -s -p tcp` reads 0 packets sent without sudo). A struct whose
/// connection attempts and packets sent are both 0 is therefore read as no counters at all,
/// never as an idle system: a computer that has sent nothing over TCP since boot can't be told
/// apart, and reports nothing until it does.
pub fn parse_tcpstat(b: &[u8]) -> [Option<u64>; 4] {
    if u32_at(b, TCPS_CONNATTEMPT).unwrap_or(0) == 0 && u32_at(b, TCPS_SNDTOTAL).unwrap_or(0) == 0 {
        return [None; 4];
    }
    [
        u32_at(b, TCPS_SNDTOTAL),
        u32_at(b, TCPS_SNDREXMITPACK),
        u32_at(b, TCPS_CONNDROPS),
        u32_at(b, TCPS_REXMTTIMEO),
    ]
}

/// Datagrams dropped because the socket was full, from a `struct udpstat`.
pub fn parse_udpstat(b: &[u8]) -> Option<u64> {
    u32_at(b, UDPS_FULLSOCK)
}

/// Interfaces that are up, running and not loopback from a `NET_RT_IFLIST2` buffer; `name_of`
/// turns an interface index into its name (`if_indextoname`).
pub fn parse_iflist2(buf: &[u8], name_of: impl Fn(u16) -> Option<String>) -> Vec<Interface> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(len) = buf
        .get(at..at + 2)
        .map(|b| usize::from(u16::from_ne_bytes([b[0], b[1]])))
    {
        if len == 0 || at + len > buf.len() {
            break;
        }
        let m = &buf[at..at + len];
        at += len;
        if m.len() < IFM_HEADER || m[IFM_TYPE] != RTM_IFINFO2 {
            continue;
        }
        let flags = i32::from_ne_bytes(m[IFM_FLAGS..IFM_FLAGS + 4].try_into().expect("4 bytes"));
        if flags & IFF_UP == 0 || flags & IFF_RUNNING == 0 || flags & IFF_LOOPBACK != 0 {
            continue;
        }
        let index = u16::from_ne_bytes([m[IFM_INDEX], m[IFM_INDEX + 1]]);
        let Some(name) = name_of(index) else { continue };
        let d = |off| u64_at(m, IFM_DATA + off).unwrap_or(0);
        out.push(Interface {
            name,
            bytes_in: d(IFI_IBYTES),
            bytes_out: d(IFI_OBYTES),
            errors_in: d(IFI_IERRORS),
            errors_out: d(IFI_OERRORS),
            drops_in: d(IFI_IQDROPS),
            drops_out: None,
        });
    }
    out
}

/// A snapshot from the raw sysctl answers (any may be missing) and the load.
pub fn snapshot_from(
    tcpstat: Option<&[u8]>,
    udpstat: Option<&[u8]>,
    interfaces: Vec<Interface>,
    load: Option<f64>,
) -> Snapshot {
    let [sent, resent, drops, timeouts] = tcpstat.map(parse_tcpstat).unwrap_or_default();
    Snapshot {
        tcp_out_segs: sent,
        tcp_retrans_segs: resent,
        tcp_connect_fails: drops,
        tcp_resets_out: None,
        tcp_timeouts: timeouts,
        udp_rcvbuf_errors: udpstat.and_then(parse_udpstat),
        interfaces,
        load,
        cpu_pressure: None,
    }
}

#[cfg(target_os = "macos")]
fn sysctl_name(name: &str) -> Option<Vec<u8>> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: size query with a null buffer, then a read into a buffer of that size.
    unsafe {
        if libc::sysctlbyname(
            c.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        let mut buf = vec![0u8; len];
        if libc::sysctlbyname(
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        buf.truncate(len);
        Some(buf)
    }
}

#[cfg(target_os = "macos")]
fn iflist2() -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
    // The list can grow between the size query and the read: retry a few times.
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: as in sysctl_name, with a MIB of 6 ints.
        unsafe {
            if libc::sysctl(
                mib.as_mut_ptr(),
                6,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            ) != 0
            {
                return None;
            }
            let mut buf = vec![0u8; len + len / 8];
            let mut got = buf.len();
            if libc::sysctl(
                mib.as_mut_ptr(),
                6,
                buf.as_mut_ptr().cast(),
                &mut got,
                std::ptr::null_mut(),
                0,
            ) == 0
            {
                buf.truncate(got);
                return Some(buf);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn if_name(index: u16) -> Option<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer is IF_NAMESIZE long, as if_indextoname requires.
    let p = unsafe { libc::if_indextoname(u32::from(index), name.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: if_indextoname wrote a NUL-terminated name into the buffer.
    Some(
        unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Read this system's counters.
#[cfg(target_os = "macos")]
pub fn read() -> Snapshot {
    let mut load = [0f64; 3];
    // SAFETY: getloadavg writes at most 3 values into the array.
    let load = (unsafe { libc::getloadavg(load.as_mut_ptr(), 1) } == 1).then_some(load[0]);
    let interfaces = iflist2()
        .map(|b| parse_iflist2(&b, if_name))
        .unwrap_or_default();
    snapshot_from(
        sysctl_name("net.inet.tcp.stats").as_deref(),
        sysctl_name("net.inet.udp.stats").as_deref(),
        interfaces,
        load,
    )
}
