//! macOS: `sysctl net.inet.tcp.stats` (`struct tcpstat`), `net.inet.udp.stats`
//! (`struct udpstat`), the interface list with 64-bit counters (`NET_RT_IFLIST2`,
//! `struct if_msghdr2` + `if_data64`) and `getloadavg`; CPU time from `host_statistics`
//! (`HOST_CPU_LOAD_INFO`), memory from `host_statistics64` (`HOST_VM_INFO64`) and `hw.memsize`,
//! disks from IOKit (each `IOBlockStorageDriver`'s `Statistics`, named by its media's BSD name).
//! No privileges needed.
//!
//! Fields are read at the SDK's offsets (checked on arm64 and x86_64; the structs hold only fixed
//! size integers, so both agree). The parsers take the bytes, so tests run on every system.
//! `tcpstat` counters are 32-bit: a wrap reads as a counter going back, and that interval gives
//! no sample. macOS has no count of resets sent and no output drop count.

use crate::snapshot::{CpuTimes, Disk, Interface, Memory, Snapshot};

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
/// macOS 27 shows these counters only to root (scribed as `[daemon] user` asks the root helper,
/// probe `tcp_stats`, step 12): other users get a `tcpstat` of zeros (checked on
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

/// Busy and total ticks from `HOST_CPU_LOAD_INFO` (user, system, idle, nice; 32-bit counters, so
/// a wrap skips one interval like the TCP counters).
pub fn cpu_from(ticks: [u32; 4]) -> CpuTimes {
    let [user, system, idle, nice] = ticks.map(u64::from);
    CpuTimes {
        busy: user + system + nice,
        total: user + system + nice + idle,
    }
}

/// The `vm_statistics64` values kperf uses, in pages.
#[derive(Debug, Clone, Copy, Default)]
pub struct VmCounts {
    pub faults: u64,
    pub pageins: u64,
    pub swapins: u64,
    pub swapouts: u64,
    pub internal: u64,
    pub purgeable: u64,
    pub wired: u64,
    pub compressed: u64,
}

/// Memory as Activity Monitor counts it: major faults are page-ins (pages read from files),
/// minor the other faults; available is physical memory less what programs hold (anonymous pages
/// that can't be purged), the wired pages and the compressor's pages.
pub fn memory_from(vm: VmCounts, page_size: u64, memsize: Option<u64>) -> Memory {
    let used = (vm.internal.saturating_sub(vm.purgeable) + vm.wired + vm.compressed) * page_size;
    Memory {
        minor_faults: Some(vm.faults.saturating_sub(vm.pageins)),
        major_faults: Some(vm.pageins),
        swap_in: Some(vm.swapins),
        swap_out: Some(vm.swapouts),
        pressure: None,
        available: memsize.map(|m| m.saturating_sub(used)),
    }
}

/// A disk from an `IOBlockStorageDriver`'s `Statistics` (`get` looks a key up); times are in ns.
pub fn disk_from(name: String, get: impl Fn(&str) -> Option<u64>) -> Option<Disk> {
    let time = get("Total Time (Read)")
        .zip(get("Total Time (Write)"))
        .map(|(r, w)| (r + w) / 1000);
    Some(Disk {
        name,
        reads: get("Operations (Read)")?,
        writes: get("Operations (Write)")?,
        read_bytes: get("Bytes (Read)")?,
        write_bytes: get("Bytes (Write)")?,
        busy_ms: None,
        io_time_us: time,
    })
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
        ..Snapshot::default()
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

#[cfg(target_os = "macos")]
extern "C" {
    // In libc but deprecated there in favour of the mach2 crate.
    fn mach_host_self() -> libc::mach_port_t;
}

#[cfg(target_os = "macos")]
fn host() -> libc::mach_port_t {
    thread_local! {
        // SAFETY: no preconditions; the send right is kept for the thread's life.
        static HOST: libc::mach_port_t = unsafe { mach_host_self() };
    }
    HOST.with(|h| *h)
}

#[cfg(target_os = "macos")]
fn cpu() -> Option<CpuTimes> {
    let mut ticks = [0u32; 4];
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: the buffer holds HOST_CPU_LOAD_INFO_COUNT integers, as the count says.
    let r = unsafe {
        libc::host_statistics(
            host(),
            libc::HOST_CPU_LOAD_INFO,
            ticks.as_mut_ptr().cast(),
            &mut count,
        )
    };
    (r == libc::KERN_SUCCESS).then(|| cpu_from(ticks))
}

#[cfg(target_os = "macos")]
fn memory() -> Memory {
    // SAFETY: plain data, filled by the call up to the count it is given.
    let mut vm: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: as above.
    let r = unsafe {
        libc::host_statistics64(
            host(),
            libc::HOST_VM_INFO64,
            (&mut vm as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    if r != libc::KERN_SUCCESS {
        return Memory::default();
    }
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let memsize = sysctl_name("hw.memsize")
        .and_then(|b| Some(u64::from_ne_bytes(b.get(..8)?.try_into().ok()?)));
    memory_from(
        VmCounts {
            faults: vm.faults,
            pageins: vm.pageins,
            swapins: vm.swapins,
            swapouts: vm.swapouts,
            internal: u64::from(vm.internal_page_count),
            purgeable: u64::from(vm.purgeable_count),
            wired: u64::from(vm.wire_count),
            compressed: u64::from(vm.compressor_page_count),
        },
        u64::try_from(page).unwrap_or(4096),
        memsize,
    )
}

/// IOKit and CoreFoundation, just what reading the disks' statistics takes.
#[cfg(target_os = "macos")]
mod iokit {
    use std::ffi::{c_char, c_void, CStr, CString};

    use crate::snapshot::Disk;

    type CFTypeRef = *const c_void;
    type IoObject = libc::mach_port_t;
    const UTF8: u32 = 0x0800_0100;
    const SINT64: isize = 4;

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingServices(
            main: libc::mach_port_t,
            matching: *mut c_void,
            existing: *mut IoObject,
        ) -> libc::kern_return_t;
        fn IOIteratorNext(iterator: IoObject) -> IoObject;
        fn IOObjectRelease(object: IoObject) -> libc::kern_return_t;
        fn IORegistryEntryGetChildEntry(
            entry: IoObject,
            plane: *const c_char,
            child: *mut IoObject,
        ) -> libc::kern_return_t;
        fn IORegistryEntryCreateCFProperty(
            entry: IoObject,
            key: CFTypeRef,
            allocator: CFTypeRef,
            options: u32,
        ) -> CFTypeRef;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(
            alloc: CFTypeRef,
            s: *const c_char,
            encoding: u32,
        ) -> CFTypeRef;
        fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: isize, encoding: u32) -> u8;
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFNumberGetValue(number: CFTypeRef, kind: isize, out: *mut c_void) -> u8;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFRelease(cf: CFTypeRef);
    }

    /// A CoreFoundation object this code owns (released once).
    struct Owned(CFTypeRef);

    impl Owned {
        fn new(cf: CFTypeRef) -> Option<Self> {
            (!cf.is_null()).then_some(Self(cf))
        }

        fn string(s: &str) -> Option<Self> {
            let c = CString::new(s).ok()?;
            // SAFETY: a NUL-terminated UTF-8 string; the result is owned (Create rule).
            Self::new(unsafe { CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), UTF8) })
        }

        fn is(&self, type_id: usize) -> bool {
            // SAFETY: a valid CF object.
            unsafe { CFGetTypeID(self.0) == type_id }
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: owned, released once.
            unsafe { CFRelease(self.0) }
        }
    }

    /// An IOKit object this code owns.
    struct Object(IoObject);

    impl Drop for Object {
        fn drop(&mut self) {
            // SAFETY: owned, released once.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }

    fn property(entry: IoObject, key: &str) -> Option<Owned> {
        let key = Owned::string(key)?;
        // SAFETY: a valid entry and key; the result is owned (Create rule).
        Owned::new(unsafe { IORegistryEntryCreateCFProperty(entry, key.0, std::ptr::null(), 0) })
    }

    fn number(dict: &Owned, key: &str) -> Option<u64> {
        let key = Owned::string(key)?;
        // SAFETY: dict is a CFDictionary (checked by the caller); the value is borrowed.
        let value = unsafe { CFDictionaryGetValue(dict.0, key.0) };
        // SAFETY: as above.
        if value.is_null() || unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
            return None;
        }
        let mut out = 0i64;
        // SAFETY: a CFNumber read as a 64-bit signed integer into a local.
        let ok = unsafe { CFNumberGetValue(value, SINT64, (&mut out as *mut i64).cast()) };
        (ok != 0).then(|| u64::try_from(out).ok()).flatten()
    }

    fn bsd_name(driver: IoObject) -> Option<String> {
        let mut child: IoObject = 0;
        let plane = c"IOService";
        // SAFETY: a valid entry; the child is owned when the call succeeds.
        if unsafe { IORegistryEntryGetChildEntry(driver, plane.as_ptr(), &mut child) } != 0 {
            return None;
        }
        let child = Object(child);
        let name = property(child.0, "BSD Name")?;
        // SAFETY: CFStringGetTypeID has no preconditions.
        if !name.is(unsafe { CFStringGetTypeID() }) {
            return None;
        }
        let mut buf = [0 as c_char; 64];
        // SAFETY: a CFString copied into a buffer of the size given.
        let ok = unsafe { CFStringGetCString(name.0, buf.as_mut_ptr(), 64, UTF8) };
        // SAFETY: CFStringGetCString wrote a NUL-terminated string when it succeeded.
        (ok != 0).then(|| {
            unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        })
    }

    /// Every block storage driver's statistics.
    pub fn disks() -> Vec<Disk> {
        let mut out = Vec::new();
        let mut iter: IoObject = 0;
        // SAFETY: IOServiceMatching returns a dictionary that IOServiceGetMatchingServices
        // consumes; the iterator is owned when it succeeds.
        let r = unsafe {
            let matching = IOServiceMatching(c"IOBlockStorageDriver".as_ptr());
            if matching.is_null() {
                return out;
            }
            IOServiceGetMatchingServices(0, matching, &mut iter)
        };
        if r != 0 {
            return out;
        }
        let iter = Object(iter);
        loop {
            // SAFETY: a valid iterator; each object returned is owned.
            let driver = unsafe { IOIteratorNext(iter.0) };
            if driver == 0 {
                break;
            }
            let driver = Object(driver);
            let Some(stats) = property(driver.0, "Statistics") else {
                continue;
            };
            // SAFETY: no preconditions.
            if !stats.is(unsafe { CFDictionaryGetTypeID() }) {
                continue;
            }
            let Some(name) = bsd_name(driver.0) else {
                continue;
            };
            if let Some(d) = super::disk_from(name, |key| number(&stats, key)) {
                out.push(d);
            }
        }
        out
    }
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
    let mut snap = snapshot_from(
        sysctl_name("net.inet.tcp.stats").as_deref(),
        sysctl_name("net.inet.udp.stats").as_deref(),
        interfaces,
        load,
    );
    snap.cpu = cpu();
    snap.mem = memory();
    snap.disks = iokit::disks();
    snap
}
