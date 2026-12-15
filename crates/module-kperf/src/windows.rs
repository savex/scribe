//! Windows: IP Helper `GetTcpStatisticsEx2` / `GetUdpStatisticsEx2` (IPv4 and IPv6 added),
//! `GetIfTable2` (hardware interfaces that are up, not loopback) and the PDH counter
//! `\System\Processor Queue Length` as the load. No privileges needed. Windows counts no TCP
//! timeouts.

use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetTcpStatisticsEx2, GetUdpStatisticsEx2, IF_TYPE_SOFTWARE_LOOPBACK,
    MIB_IF_ROW2, MIB_IF_TABLE2, MIB_TCPSTATS2, MIB_UDPSTATS2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterValue,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
};

use crate::snapshot::{Interface, Snapshot};

/// Bit 0 of `InterfaceAndOperStatusFlags`: a hardware interface. Filter and virtual interfaces
/// repeat a hardware interface's counters, so only hardware ones count.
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
    // SAFETY: GetIfTable2 allocates the table; it is read within its NumEntries and freed once.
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

/// `\System\Processor Queue Length`, kept open between ticks.
pub struct Load {
    query: PDH_HQUERY,
    counter: PDH_HCOUNTER,
}

// SAFETY: the PDH handles are only used by the one thread that holds `Load` at a time.
unsafe impl Send for Load {}

impl Load {
    pub fn open() -> Option<Self> {
        let path: Vec<u16> = "\\System\\Processor Queue Length\0"
            .encode_utf16()
            .collect();
        let mut query: PDH_HQUERY = std::ptr::null_mut();
        let mut counter: PDH_HCOUNTER = std::ptr::null_mut();
        // SAFETY: plain PDH calls with out-pointers to locals; the query is closed on failure.
        unsafe {
            if PdhOpenQueryW(std::ptr::null(), 0, &mut query) != 0 {
                return None;
            }
            if PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) != 0 {
                PdhCloseQuery(query);
                return None;
            }
        }
        Some(Self { query, counter })
    }

    pub fn read(&mut self) -> Option<f64> {
        // SAFETY: valid open query and counter.
        unsafe {
            if PdhCollectQueryData(self.query) != 0 {
                return None;
            }
            let mut value: PDH_FMT_COUNTERVALUE = std::mem::zeroed();
            if PdhGetFormattedCounterValue(
                self.counter,
                PDH_FMT_DOUBLE,
                std::ptr::null_mut(),
                &mut value,
            ) != 0
            {
                return None;
            }
            Some(value.Anonymous.doubleValue)
        }
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        // SAFETY: closed exactly once.
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// Read this system's counters (`load` from an open PDH query, when there is one).
pub fn read(load: Option<&mut Load>) -> Snapshot {
    let (t4, t6) = (tcp(AF_INET), tcp(AF_INET6));
    let (u4, u6) = (udp(AF_INET), udp(AF_INET6));
    Snapshot {
        tcp_out_segs: sum(t4, t6, |s| s.dw64OutSegs),
        tcp_retrans_segs: sum(t4, t6, |s| u64::from(s.dwRetransSegs)),
        tcp_connect_fails: sum(t4, t6, |s| u64::from(s.dwAttemptFails)),
        tcp_resets_out: sum(t4, t6, |s| u64::from(s.dwOutRsts)),
        tcp_timeouts: None,
        udp_rcvbuf_errors: sum(u4, u6, |s| u64::from(s.dwInErrors)),
        interfaces: interfaces(),
        load: load.and_then(Load::read),
        cpu_pressure: None,
    }
}
