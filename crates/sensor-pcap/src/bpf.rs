//! Capture handed over by a privileged process (macOS, plan phase 14, the privilege split).
//!
//! `scribed`'s root helper opens a BPF device read-only and sets it up as
//! [`crate::ffi::Lib::open`] would (filter `tcp or udp`, buffer up to 8 MiB, immediate and
//! non-blocking; `open_for_handover`), and passes it to the unprivileged `scribed`, which reads
//! the kernel's records here. The root side does nothing per packet; every byte of traffic is parsed unprivileged.
//!
//! macOS record layout (`<net/bpf.h>`): `bpf_hdr` = `timeval32` (two `i32`), `bh_caplen`,
//! `bh_datalen` (`u32`), `bh_hdrlen` (`u16`); the frame starts `bh_hdrlen` bytes into the
//! record and the next record at `BPF_WORDALIGN(bh_hdrlen + bh_caplen)`, 4-byte alignment.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BPF_ALIGNMENT: usize = 4;
const HEADER_MIN: usize = 18;

/// One record at the start of `buf`: its time, the frame, and how far the next record is.
/// `None` when `buf` holds no whole record (a malformed header ends the buffer).
pub fn next_record(buf: &[u8]) -> Option<(SystemTime, &[u8], usize)> {
    if buf.len() < HEADER_MIN {
        return None;
    }
    let u32_at = |i: usize| u32::from_ne_bytes(buf[i..i + 4].try_into().expect("4 bytes"));
    let secs = u64::from(u32_at(0));
    let micros = u64::from(u32_at(4)).min(999_999);
    let caplen = u32_at(8) as usize;
    let hdrlen = usize::from(u16::from_ne_bytes([buf[16], buf[17]]));
    if hdrlen < HEADER_MIN || hdrlen.checked_add(caplen)? > buf.len() {
        return None;
    }
    let total = hdrlen + caplen;
    let advance = (total + BPF_ALIGNMENT - 1) & !(BPF_ALIGNMENT - 1);
    let ts = UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_micros(micros);
    Some((ts, &buf[hdrlen..total], advance.min(buf.len())))
}

/// A BPF device opened for this process by someone else.
#[cfg(unix)]
pub struct HandOver {
    pub fd: std::os::fd::OwnedFd,
    /// The device chosen ([`crate::choose_device`]) and the local addresses of every device.
    pub device: String,
    pub local: Vec<std::net::IpAddr>,
    pub linktype: i32,
    /// The device's buffer size: each read must offer at least this much.
    pub buffer_len: usize,
    /// The interface the descriptor reads from when it was made for it; must outlive the capture,
    /// so the process that opened it keeps it.
    pub tap: Option<crate::pktap::Tap>,
}

#[cfg(unix)]
impl std::fmt::Debug for HandOver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandOver")
            .field("device", &self.device)
            .field("linktype", &self.linktype)
            .field("buffer_len", &self.buffer_len)
            .finish()
    }
}

/// Open the capture as [`crate::PcapSensor`] would, for another process (the root side of
/// the macOS privilege split).
///
/// The BPF device is opened here **read-only** and set up by hand (buffer, interface, immediate
/// mode, the `tcp or udp` filter compiled by libpcap on a dead handle, non-blocking): libpcap
/// would open it read-write, and a writable BPF descriptor can send packets. macOS has no
/// `BIOCLOCK`, so the unprivileged side could still replace the filter, which shows it no more
/// than the traffic it already sees.
///
/// On an Ethernet-like device (Wi-Fi included) the packets come through a `pktap` interface,
/// which names each one's program ([`crate::pktap`]); if that fails, or on another kind of
/// device, from the device itself.
#[cfg(target_os = "macos")]
pub fn open_for_handover(interface: Option<&str>) -> Result<HandOver, scribe_core::SensorError> {
    let io = |m: String| scribe_core::SensorError::Io(std::io::Error::other(m));
    let lib = crate::ffi::Lib::load().map_err(io)?;
    let devices = lib.devices().map_err(io)?;
    let (device, local) = crate::choose_device(&devices, interface).map_err(io)?;
    let (mut fd, mut linktype, mut buffer_len) = open_device(&lib, &device, None)?;
    let mut tap = None;
    if linktype == crate::decode::LINKTYPE_ETHERNET {
        let tapped = crate::pktap::Tap::create(&device)
            .map_err(scribe_core::SensorError::Io)
            .and_then(|t| Ok((open_device(&lib, t.name(), Some(linktype))?, t)));
        match tapped {
            Ok((opened, t)) => {
                (fd, linktype, buffer_len) = opened;
                tap = Some(t);
            }
            Err(e) => eprintln!(
                "scribed: {device}: packets come without their programs, the socket table is \
                 used instead: {e}"
            ),
        }
    }
    Ok(HandOver {
        fd,
        device,
        local,
        linktype,
        buffer_len,
        tap,
    })
}

/// A read-only BPF device attached to `device`, its link type and buffer size. `tapping` is the
/// link type of the frames behind the header when `device` is a `pktap` interface.
#[cfg(target_os = "macos")]
fn open_device(
    lib: &crate::ffi::Lib,
    device: &str,
    tapping: Option<i32>,
) -> Result<(std::os::fd::OwnedFd, i32, usize), scribe_core::SensorError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use scribe_core::SensorError;

    use crate::pktap;

    const BIOCSBLEN: libc::c_ulong = 0xc004_4266;
    const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
    const BIOCSETIF: libc::c_ulong = 0x8020_426c;
    const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
    const BIOCGDLT: libc::c_ulong = 0x4004_426a;
    const BIOCSSEESENT: libc::c_ulong = 0x8004_4277;
    /// Without it a `pktap` interface gives bare frames.
    const BIOCSWANTPKTAP: libc::c_ulong = 0xc004_427f;
    const FIONBIO: libc::c_ulong = 0x8004_667e;
    /// What `PcapSensor` asks libpcap for; the kernel's limit (`debug.bpf_maxbufsize`) may be lower.
    const WANTED_BUFFER: libc::c_uint = 8 << 20;

    let io = |m: String| SensorError::Io(std::io::Error::other(m));
    let os = |what: &str| {
        let e = std::io::Error::last_os_error();
        let m = format!("{device}: {what}: {e}");
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            SensorError::Permission(m)
        } else {
            SensorError::Io(std::io::Error::other(m))
        }
    };
    let mut ifr = [0u8; 32];
    if device.is_empty() || device.len() >= 16 || device.contains('\0') {
        return Err(io(format!("{device:?}: not an interface name")));
    }
    ifr[..device.len()].copy_from_slice(device.as_bytes());

    // The first free /dev/bpfN.
    let mut fd = None;
    for n in 0..256 {
        let path = std::ffi::CString::new(format!("/dev/bpf{n}")).expect("no NUL");
        // SAFETY: opening a path we built; the descriptor is owned right away.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if raw >= 0 {
            // SAFETY: a fresh descriptor nothing else owns.
            fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            break;
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EBUSY) => continue,
            _ => return Err(os("cannot open a BPF device")),
        }
    }
    let fd = fd.ok_or_else(|| io(format!("{device}: every BPF device is busy")))?;
    let raw = fd.as_raw_fd();
    // SAFETY (every ioctl below): a valid BPF descriptor and an argument of the type the request
    // takes (u_int, or a 32-byte ifreq for BIOCSETIF).
    unsafe {
        // The buffer must be sized before the interface is attached: halve until it is taken.
        let mut size = WANTED_BUFFER;
        loop {
            let mut want = size;
            if libc::ioctl(raw, BIOCSBLEN, &mut want) == 0 && want >= size.min(32 << 10) {
                break;
            }
            if size <= 32 << 10 {
                break; // keep the default
            }
            size /= 2;
        }
        let mut on: libc::c_uint = 1;
        if tapping.is_some() && libc::ioctl(raw, BIOCSWANTPKTAP, &mut on) != 0 {
            return Err(os("asking for programs"));
        }
        if libc::ioctl(raw, BIOCSETIF, ifr.as_mut_ptr()) != 0 {
            return Err(os("cannot attach to the interface"));
        }
        let mut on: libc::c_uint = 1;
        if libc::ioctl(raw, BIOCIMMEDIATE, &mut on) != 0 {
            return Err(os("immediate mode"));
        }
        let mut on: libc::c_uint = 1;
        if libc::ioctl(raw, BIOCSSEESENT, &mut on) != 0 {
            return Err(os("seeing sent packets"));
        }
        let mut dlt: libc::c_uint = 0;
        if libc::ioctl(raw, BIOCGDLT, &mut dlt) != 0 {
            return Err(os("link type"));
        }
        let linktype = dlt as i32;
        let (filter_for, shift) = match tapping {
            Some(_) if linktype != pktap::DLT_PKTAP => {
                return Err(io(format!("{device}: link type {linktype}, not pktap's")));
            }
            Some(inner) => (inner, pktap::HEADER_LEN as u32),
            None => (linktype, 0),
        };
        lib.set_filter_on(raw, filter_for, "tcp or udp", shift)
            .map_err(|e| io(format!("{device}: filter: {e}")))?;
        let mut on: libc::c_int = 1;
        if libc::ioctl(raw, FIONBIO, &mut on) != 0 {
            return Err(os("non-blocking"));
        }
        let mut blen: libc::c_uint = 0;
        if libc::ioctl(raw, BIOCGBLEN, &mut blen) != 0 {
            return Err(os("buffer size"));
        }
        Ok((fd, linktype, (blen as usize).max(4096)))
    }
}

/// Reads records from a handed-over BPF descriptor (non-blocking, as libpcap set it).
#[cfg(unix)]
pub struct BpfReader {
    fd: std::os::fd::OwnedFd,
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

#[cfg(unix)]
impl BpfReader {
    pub fn new(fd: std::os::fd::OwnedFd, buffer_len: usize) -> Self {
        Self {
            fd,
            buf: vec![0; buffer_len.max(4096)],
            at: 0,
            end: 0,
        }
    }

    /// Wait for a packet, at most `limit`. Under load it returns at most every millisecond, so
    /// packets are read in batches.
    pub fn wait(&self, limit: Duration) {
        use std::os::fd::AsRawFd;

        let raw = self.fd.as_raw_fd();
        if raw as usize >= libc::FD_SETSIZE {
            return std::thread::sleep(limit); // `select` can't watch it
        }
        // `select`, since macOS's `poll` doesn't cover every device.
        // SAFETY: a set on the stack holding one valid descriptor below FD_SETSIZE.
        unsafe {
            let mut set: libc::fd_set = std::mem::zeroed();
            libc::FD_SET(raw, &mut set);
            let mut t = libc::timeval {
                tv_sec: limit.as_secs() as _,
                tv_usec: limit.subsec_micros() as _,
            };
            let null = std::ptr::null_mut();
            if libc::select(raw + 1, &mut set, null, null, &mut t) != 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// The next frame, or `Timeout` at once when none is waiting.
    pub fn read(&mut self) -> crate::ffi::Next<'_> {
        use std::os::fd::AsRawFd;

        use crate::ffi::Next;
        if self.at >= self.end {
            // SAFETY: reading into our own buffer of the given length.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                return match e.kind() {
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => {
                        Next::Timeout
                    }
                    _ => Next::Error(e.to_string()),
                };
            }
            if n == 0 {
                return Next::Timeout;
            }
            self.at = 0;
            self.end = n as usize;
        }
        match next_record(&self.buf[self.at..self.end]) {
            Some((ts, _, advance)) => {
                let start = self.at;
                self.at += advance;
                let (_, data, _) =
                    next_record(&self.buf[start..self.end]).expect("the same record again");
                Next::Packet { ts, data }
            }
            None => {
                // A partial or malformed record: drop the rest of this read.
                self.at = self.end;
                Next::Timeout
            }
        }
    }
}
