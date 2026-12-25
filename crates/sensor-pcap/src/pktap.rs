//! macOS packets with their program: the `pktap` interface puts a header naming the process in
//! front of every frame (what `tcpdump -k` shows). Its layout is Apple's `<net/pktap.h>`
//! (`struct pktap_header`, published with the kernel, not in the SDK).
//!
//! The kernel knows the program of an outgoing TCP packet from its socket, and looks the socket up
//! for every packet that arrives. An outgoing UDP datagram may come without one, so the flow
//! tracker waits a moment for the answer ([`crate::flows::OWNER_WAIT`]).
//!
//! Only root can create the interface: `scribed`'s helper does (`crate::bpf::open_for_handover`).

/// `DLT_PKTAP` on macOS (`DLT_USER2`), and the value in capture files.
pub const DLT_PKTAP: i32 = 149;
pub const LINKTYPE_PKTAP: i32 = 258;
/// `sizeof(struct pktap_header)`.
pub const HEADER_LEN: usize = 156;

const TYPE_NEXT: usize = 4;
const DLT: usize = 8;
const FLAGS: usize = 36;
const PID: usize = 52;
const COMM: usize = 56;
const EPID: usize = 84;
const ECOMM: usize = 88;
const COMM_LEN: usize = 17;
const TYPE_PACKET: u32 = 1;
const FLAG_DIR_OUT: u32 = 2;

/// The process a packet belongs to, as the kernel names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner<'a> {
    pub pid: u32,
    /// The kernel's short process name, at most 16 bytes; empty when it isn't valid text.
    pub name: &'a str,
}

/// A `pktap` header taken apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tapped<'a> {
    /// The program the traffic is for: the app behind a system service that does its networking
    /// (the effective process, e.g. the app whose names mDNSResponder looks up) when the kernel
    /// names one, else the process that has the socket.
    pub owner: Option<Owner<'a>>,
    /// Sent by this machine (else received).
    pub outgoing: bool,
    /// Link type of the frame.
    pub linktype: i32,
    pub frame: &'a [u8],
}

fn owner(data: &[u8], pid: usize, name: usize) -> Option<Owner<'_>> {
    let pid = i32::from_ne_bytes(data.get(pid..pid + 4)?.try_into().ok()?);
    let pid = u32::try_from(pid).ok().filter(|p| *p > 0)?;
    let name = data.get(name..name + COMM_LEN)?;
    let end = name.iter().position(|b| *b == 0).unwrap_or(COMM_LEN);
    Some(Owner {
        pid,
        name: std::str::from_utf8(&name[..end]).unwrap_or(""),
    })
}

/// Take a record of a `pktap` interface apart. `None` for anything but a packet with a whole header.
pub fn parse(data: &[u8]) -> Option<Tapped<'_>> {
    let u32_at = |i: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(i..i + 4)?.try_into().ok()?))
    };
    let len = u32_at(0)? as usize;
    if len < HEADER_LEN || u32_at(TYPE_NEXT)? != TYPE_PACKET {
        return None;
    }
    Some(Tapped {
        owner: owner(data, EPID, ECOMM).or_else(|| owner(data, PID, COMM)),
        outgoing: u32_at(FLAGS)? & FLAG_DIR_OUT != 0,
        linktype: i32::try_from(u32_at(DLT)?).ok()?,
        frame: data.get(len..)?,
    })
}

/// `struct bpf_insn`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Move a filter's packet offsets by `by` bytes. The kernel runs a `pktap` filter over the header
/// and the frame, while libpcap compiles for the frame alone.
pub fn shift_filter(program: &mut [Insn], by: u32) {
    const CLASS: u16 = 0x07;
    const LD: u16 = 0x00;
    const LDX: u16 = 0x01;
    const MODE: u16 = 0xe0;
    const ABS: u16 = 0x20;
    const IND: u16 = 0x40;
    const MSH: u16 = 0xa0;
    for i in program {
        if matches!(
            (i.code & CLASS, i.code & MODE),
            (LD, ABS | IND) | (LDX, MSH)
        ) {
            i.k = i.k.wrapping_add(by);
        }
    }
}

/// A `pktap` interface that passes one device's packets; destroyed when dropped.
#[derive(Debug)]
pub struct Tap {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    name: String,
}

#[cfg(target_os = "macos")]
mod os {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::Tap;

    const SIOCIFCREATE: libc::c_ulong = 0xc020_6978;
    const SIOCIFDESTROY: libc::c_ulong = 0x8020_6979;
    const SIOCSDRVSPEC: libc::c_ulong = 0x8028_697b;
    const SIOCSIFDESC: libc::c_ulong = 0xc094_698f;
    const SIOCGIFDESC: libc::c_ulong = 0xc094_6990;
    const PKTP_CMD_FILTER_SET: libc::c_ulong = 3;
    const FILTER_OP_PASS: u32 = 1;
    const FILTER_PARAM_IF_NAME: u32 = 2;
    const MAX_FILTERS: usize = 8;
    const IF_NAME: usize = 16;
    /// Description of the interfaces made here, followed by the process id.
    const MARK: &str = "scribed.";

    /// `struct pktap_filter`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Filter {
        op: u32,
        param: u32,
        name: [u8; 24],
    }

    /// `struct ifdrv`.
    #[repr(C)]
    struct IfDrv {
        name: [u8; IF_NAME],
        cmd: libc::c_ulong,
        len: usize,
        data: *mut libc::c_void,
    }

    /// `struct if_descreq`.
    #[repr(C)]
    struct IfDesc {
        name: [u8; IF_NAME],
        len: u32,
        text: [u8; 128],
    }

    // The ioctl numbers carry these sizes.
    const _: () = assert!(std::mem::size_of::<Filter>() == 32);
    const _: () = assert!(std::mem::size_of::<IfDrv>() == 40);
    const _: () = assert!(std::mem::size_of::<IfDesc>() == 148);

    fn fixed<const N: usize>(name: &str) -> io::Result<[u8; N]> {
        let mut out = [0u8; N];
        if name.is_empty() || name.len() >= N || name.contains('\0') {
            return Err(io::Error::other(format!("{name:?}: not an interface name")));
        }
        out[..name.len()].copy_from_slice(name.as_bytes());
        Ok(out)
    }

    fn control_socket() -> io::Result<OwnedFd> {
        // SAFETY: a new descriptor, owned right away.
        unsafe {
            let raw = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            Ok(OwnedFd::from_raw_fd(raw))
        }
    }

    fn call<T>(s: &OwnedFd, request: libc::c_ulong, arg: &mut T, what: &str) -> io::Result<()> {
        // SAFETY: every caller passes the plain struct the request's size stands for.
        if unsafe { libc::ioctl(s.as_raw_fd(), request, std::ptr::from_mut(arg)) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        Err(io::Error::new(e.kind(), format!("{what}: {e}")))
    }

    fn destroy(s: &OwnedFd, name: &str) -> io::Result<()> {
        let mut ifr = [0u8; 32];
        ifr[..IF_NAME].copy_from_slice(&fixed::<IF_NAME>(name)?);
        call(s, SIOCIFDESTROY, &mut ifr, "destroy")
    }

    /// Remove the interfaces a killed scribed left behind: ours by their description, with their
    /// process gone.
    fn remove_leftovers(s: &OwnedFd) {
        // SAFETY: the list is walked to its end marker and freed.
        let names: Vec<String> = unsafe {
            let list = libc::if_nameindex();
            if list.is_null() {
                return;
            }
            let mut names = Vec::new();
            let mut at = list;
            while (*at).if_index != 0 {
                let name = std::ffi::CStr::from_ptr((*at).if_name).to_string_lossy();
                if name.starts_with("pktap") {
                    names.push(name.into_owned());
                }
                at = at.add(1);
            }
            libc::if_freenameindex(list);
            names
        };
        for name in names {
            let Ok(fixed_name) = fixed(&name) else {
                continue;
            };
            let mut d = IfDesc {
                name: fixed_name,
                len: 128,
                text: [0; 128],
            };
            if call(s, SIOCGIFDESC, &mut d, "description").is_err() {
                continue;
            }
            let text = &d.text[..(d.len as usize).min(d.text.len())];
            let pid = std::str::from_utf8(text)
                .ok()
                .and_then(|t| t.trim_end_matches('\0').strip_prefix(MARK))
                .and_then(|p| p.parse::<libc::pid_t>().ok())
                .filter(|p| *p > 0);
            // SAFETY: signal 0 only asks whether the process exists.
            let gone = pid.is_some_and(|p| unsafe { libc::kill(p, 0) } != 0)
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if gone {
                let _ = destroy(s, &name);
            }
        }
    }

    impl Tap {
        /// Create an interface for `device`'s packets (needs root).
        pub fn create(device: &str) -> io::Result<Self> {
            let s = control_socket()?;
            remove_leftovers(&s);
            let mut ifr = [0u8; 32];
            ifr[..IF_NAME].copy_from_slice(&fixed::<IF_NAME>("pktap")?);
            call(&s, SIOCIFCREATE, &mut ifr, "create")?;
            let end = ifr[..IF_NAME].iter().position(|b| *b == 0);
            let name = String::from_utf8_lossy(&ifr[..end.unwrap_or(IF_NAME)]).into_owned();
            // From here on a failure destroys it again.
            let tap = Tap { name };
            let mark = format!("{MARK}{}", std::process::id());
            let mut d = IfDesc {
                name: fixed(&tap.name)?,
                len: mark.len() as u32 + 1,
                text: [0; 128],
            };
            d.text[..mark.len()].copy_from_slice(mark.as_bytes());
            call(&s, SIOCSIFDESC, &mut d, "describe")?;
            let mut filters = [Filter::default(); MAX_FILTERS];
            filters[0] = Filter {
                op: FILTER_OP_PASS,
                param: FILTER_PARAM_IF_NAME,
                name: fixed(device)?,
            };
            let mut drv = IfDrv {
                name: fixed(&tap.name)?,
                cmd: PKTP_CMD_FILTER_SET,
                len: std::mem::size_of_val(&filters),
                data: filters.as_mut_ptr().cast(),
            };
            call(&s, SIOCSDRVSPEC, &mut drv, "choose the device")?;
            Ok(tap)
        }

        pub fn name(&self) -> &str {
            &self.name
        }
    }

    impl Drop for Tap {
        fn drop(&mut self) {
            if let Ok(s) = control_socket() {
                let _ = destroy(&s, &self.name);
            }
        }
    }
}
