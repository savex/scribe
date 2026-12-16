//! Windows: IP Helper `GetTcpStatisticsEx2` / `GetUdpStatisticsEx2` (IPv4 and IPv6 added),
//! `GetIfTable2` (hardware interfaces that are up, not loopback), CPU time from `GetSystemTimes`,
//! available memory from `GlobalMemoryStatusEx`, and one PDH query for the rest: the load
//! (`\System\Processor Queue Length`), paging (`\Memory\…`) and disks (`\PhysicalDisk(*)\…`). No
//! privileges needed. Windows counts no TCP timeouts.
//!
//! PDH's rate counters are read raw: their first value is the count since boot (a per-second
//! value is the change between two reads), so live views and captures can read between ticks
//! without disturbing an interval. The arithmetic on those values builds on every system, so its
//! tests run anywhere; the calls are Windows only.

use crate::snapshot::{CpuTimes, Disk, Memory};

/// The `\PhysicalDisk(*)` counters read, in this order.
pub const DISK_COUNTERS: [&str; 5] = [
    "Disk Reads/sec",
    "Disk Writes/sec",
    "Disk Read Bytes/sec",
    "Disk Write Bytes/sec",
    "Avg. Disk sec/Transfer",
];

/// One counter's raw values per instance: (instance, first value, second value).
pub type Raw = Vec<(String, i64, i64)>;

/// Disks from the raw `\PhysicalDisk(*)` arrays in [`DISK_COUNTERS`]' order; `_Total` is left
/// out. `Avg. Disk sec/Transfer` is an average timer: its first value adds up the transfers'
/// times in units of `time_base` per second.
pub fn disks_from(counters: &[Raw; 5], time_base: Option<i64>) -> Vec<Disk> {
    let value = |c: &Raw, name: &str| {
        c.iter()
            .find(|(n, _, _)| n == name)
            .and_then(|(_, v, _)| u64::try_from(*v).ok())
    };
    counters[0]
        .iter()
        .filter(|(name, _, _)| name != "_Total")
        .filter_map(|(name, _, _)| {
            let io_time_us = time_base
                .filter(|b| *b > 0)
                .zip(value(&counters[4], name))
                .map(|(base, t)| (u128::from(t) * 1_000_000 / base as u128) as u64);
            Some(Disk {
                name: name.clone(),
                reads: value(&counters[0], name)?,
                writes: value(&counters[1], name)?,
                read_bytes: value(&counters[2], name)?,
                write_bytes: value(&counters[3], name)?,
                busy_ms: None,
                io_time_us,
            })
        })
        .collect()
}

/// Busy and total CPU time from `GetSystemTimes` (100 ns units): kernel time includes idle.
pub fn cpu_from(idle: u64, kernel: u64, user: u64) -> CpuTimes {
    let total = kernel + user;
    CpuTimes {
        busy: total.saturating_sub(idle),
        total,
    }
}

/// Paging from the raw `\Memory` counters (`Page Faults/sec`, `Page Reads/sec`, `Pages
/// Input/sec`, `Pages Output/sec`): reads from disk to resolve a fault are the major faults, the
/// other faults minor; pages in and out count the paging file and mapped files alike.
pub fn memory_from(
    faults: Option<u64>,
    page_reads: Option<u64>,
    pages_in: Option<u64>,
    pages_out: Option<u64>,
    available: Option<u64>,
) -> Memory {
    Memory {
        minor_faults: faults.zip(page_reads).map(|(f, r)| f.saturating_sub(r)),
        major_faults: page_reads,
        swap_in: pages_in,
        swap_out: pages_out,
        pressure: None,
        available,
    }
}

#[cfg(windows)]
pub use sys::{read, Pdh};

#[cfg(windows)]
mod sys {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetTcpStatisticsEx2, GetUdpStatisticsEx2,
        IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_TCPSTATS2, MIB_UDPSTATS2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetCounterTimeBase,
        PdhGetFormattedCounterValue, PdhGetRawCounterArrayW, PdhGetRawCounterValue, PdhOpenQueryW,
        PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA,
        PDH_RAW_COUNTER, PDH_RAW_COUNTER_ITEM_W,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    use super::{cpu_from, disks_from, memory_from, Raw, DISK_COUNTERS};
    use crate::snapshot::{CpuTimes, Interface, Snapshot};

    /// Bit 0 of `InterfaceAndOperStatusFlags`: a hardware interface. Filter and virtual
    /// interfaces repeat a hardware interface's counters, so only hardware ones count.
    const HARDWARE_INTERFACE: u8 = 0x1;

    fn tcp(family: u16) -> Option<MIB_TCPSTATS2> {
        // SAFETY: MIB_TCPSTATS2 is plain data; the call fills it.
        unsafe {
            let mut s: MIB_TCPSTATS2 = std::mem::zeroed();
            (GetTcpStatisticsEx2(&mut s, u32::from(family)) == 0).then_some(s)
        }
    }

    fn udp(family: u16) -> Option<MIB_UDPSTATS2> {
        // SAFETY: as above.
        unsafe {
            let mut s: MIB_UDPSTATS2 = std::mem::zeroed();
            (GetUdpStatisticsEx2(&mut s, u32::from(family)) == 0).then_some(s)
        }
    }

    fn sum<T>(a: Option<T>, b: Option<T>, f: impl Fn(&T) -> u64) -> Option<u64> {
        match (a.as_ref().map(&f), b.as_ref().map(&f)) {
            (None, None) => None,
            (x, y) => Some(x.unwrap_or(0) + y.unwrap_or(0)),
        }
    }

    fn interfaces() -> Vec<Interface> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        // SAFETY: GetIfTable2 allocates the table; it is read within its NumEntries and freed
        // once.
        unsafe {
            if GetIfTable2(&mut table) != 0 || table.is_null() {
                return Vec::new();
            }
            let n = (*table).NumEntries as usize;
            let rows: &[MIB_IF_ROW2] = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            let out = rows
                .iter()
                .filter(|r| {
                    r.OperStatus == IfOperStatusUp
                        && r.Type != IF_TYPE_SOFTWARE_LOOPBACK
                        && r.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0
                })
                .map(|r| {
                    let len = r
                        .Alias
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(r.Alias.len());
                    Interface {
                        name: String::from_utf16_lossy(&r.Alias[..len]),
                        bytes_in: r.InOctets,
                        bytes_out: r.OutOctets,
                        errors_in: r.InErrors,
                        errors_out: r.OutErrors,
                        drops_in: r.InDiscards,
                        drops_out: Some(r.OutDiscards),
                    }
                })
                .collect();
            FreeMibTable(table.cast());
            out
        }
    }

    fn filetime(t: FILETIME) -> u64 {
        u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
    }

    fn cpu() -> Option<CpuTimes> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut idle, mut kernel, mut user) = (zero, zero, zero);
        // SAFETY: three out-pointers to locals.
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } != 0;
        ok.then(|| cpu_from(filetime(idle), filetime(kernel), filetime(user)))
    }

    fn available_memory() -> Option<u64> {
        // SAFETY: plain data with its length set, as the call requires.
        unsafe {
            let mut m: MEMORYSTATUSEX = std::mem::zeroed();
            m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            (GlobalMemoryStatusEx(&mut m) != 0).then_some(m.ullAvailPhys)
        }
    }

    /// The PDH query kept open between ticks; each counter that could be added.
    pub struct Pdh {
        query: PDH_HQUERY,
        load: Option<PDH_HCOUNTER>,
        /// `Page Faults/sec`, `Page Reads/sec`, `Pages Input/sec`, `Pages Output/sec`.
        memory: [Option<PDH_HCOUNTER>; 4],
        disks: [Option<PDH_HCOUNTER>; 5],
    }

    // SAFETY: the PDH handles are only used by the one thread that holds `Pdh` at a time.
    unsafe impl Send for Pdh {}

    impl Pdh {
        pub fn open() -> Option<Self> {
            let mut query: PDH_HQUERY = std::ptr::null_mut();
            // SAFETY: out-pointer to a local.
            if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } != 0 {
                return None;
            }
            let add = |path: &str| -> Option<PDH_HCOUNTER> {
                let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
                let mut counter: PDH_HCOUNTER = std::ptr::null_mut();
                // SAFETY: an open query, a NUL-terminated path and an out-pointer to a local.
                (unsafe { PdhAddEnglishCounterW(query, wide.as_ptr(), 0, &mut counter) } == 0)
                    .then_some(counter)
            };
            let memory = [
                "Page Faults/sec",
                "Page Reads/sec",
                "Pages Input/sec",
                "Pages Output/sec",
            ]
            .map(|c| add(&format!("\\Memory\\{c}")));
            let disks = DISK_COUNTERS.map(|c| add(&format!("\\PhysicalDisk(*)\\{c}")));
            Some(Self {
                query,
                load: add("\\System\\Processor Queue Length"),
                memory,
                disks,
            })
        }

        fn load(&self) -> Option<f64> {
            let counter = self.load?;
            // SAFETY: a valid counter of a collected query; the value is plain data.
            unsafe {
                let mut value: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
                (PdhGetFormattedCounterValue(
                    counter,
                    PDH_FMT_DOUBLE,
                    std::ptr::null_mut(),
                    &mut value,
                ) == 0)
                    .then_some(value.Anonymous.doubleValue)
            }
        }

        fn raw(counter: Option<PDH_HCOUNTER>) -> Option<u64> {
            // SAFETY: a valid counter of a collected query; the value is plain data.
            unsafe {
                let mut value: PDH_RAW_COUNTER = std::mem::zeroed();
                (PdhGetRawCounterValue(counter?, std::ptr::null_mut(), &mut value) == 0
                    && value.CStatus == 0)
                    .then(|| u64::try_from(value.FirstValue).ok())
                    .flatten()
            }
        }

        fn raw_array(counter: Option<PDH_HCOUNTER>) -> Raw {
            let Some(counter) = counter else {
                return Vec::new();
            };
            let (mut size, mut count) = (0u32, 0u32);
            // SAFETY: a size query with a null buffer, then a read into a buffer of that size
            // (in u64s, so the items are aligned); the names point into the same buffer.
            unsafe {
                if PdhGetRawCounterArrayW(counter, &mut size, &mut count, std::ptr::null_mut())
                    != PDH_MORE_DATA
                {
                    return Vec::new();
                }
                let mut buf = vec![0u64; (size as usize).div_ceil(8)];
                let items = buf.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>();
                if PdhGetRawCounterArrayW(counter, &mut size, &mut count, items) != 0 {
                    return Vec::new();
                }
                std::slice::from_raw_parts(items, count as usize)
                    .iter()
                    .filter(|i| i.RawValue.CStatus == 0 && !i.szName.is_null())
                    .map(|i| {
                        let mut len = 0;
                        while *i.szName.add(len) != 0 {
                            len += 1;
                        }
                        let name =
                            String::from_utf16_lossy(std::slice::from_raw_parts(i.szName, len));
                        (name, i.RawValue.FirstValue, i.RawValue.SecondValue)
                    })
                    .collect()
            }
        }

        fn time_base(counter: Option<PDH_HCOUNTER>) -> Option<i64> {
            let mut base = 0i64;
            // SAFETY: a valid counter and an out-pointer to a local.
            (unsafe { PdhGetCounterTimeBase(counter?, &mut base) } == 0).then_some(base)
        }
    }

    impl Drop for Pdh {
        fn drop(&mut self) {
            // SAFETY: closed exactly once.
            unsafe {
                PdhCloseQuery(self.query);
            }
        }
    }

    /// Read this system's counters (load, paging and disks from an open PDH query, when there
    /// is one).
    pub fn read(pdh: Option<&mut Pdh>) -> Snapshot {
        let (t4, t6) = (tcp(AF_INET), tcp(AF_INET6));
        let (u4, u6) = (udp(AF_INET), udp(AF_INET6));
        // SAFETY: a valid open query.
        let pdh = pdh.filter(|p| unsafe { PdhCollectQueryData(p.query) } == 0);
        let [faults, reads, pages_in, pages_out] = match &pdh {
            Some(p) => p.memory.map(Pdh::raw),
            None => [None; 4],
        };
        let disks = match &pdh {
            Some(p) => disks_from(&p.disks.map(Pdh::raw_array), Pdh::time_base(p.disks[4])),
            None => Vec::new(),
        };
        Snapshot {
            tcp_out_segs: sum(t4, t6, |s| s.dw64OutSegs),
            tcp_retrans_segs: sum(t4, t6, |s| u64::from(s.dwRetransSegs)),
            tcp_connect_fails: sum(t4, t6, |s| u64::from(s.dwAttemptFails)),
            tcp_resets_out: sum(t4, t6, |s| u64::from(s.dwOutRsts)),
            tcp_timeouts: None,
            udp_rcvbuf_errors: sum(u4, u6, |s| u64::from(s.dwInErrors)),
            interfaces: interfaces(),
            load: pdh.as_ref().and_then(|p| p.load()),
            cpu_pressure: None,
            cpu: cpu(),
            mem: memory_from(faults, reads, pages_in, pages_out, available_memory()),
            disks,
            file_cache: Default::default(),
        }
    }
}
