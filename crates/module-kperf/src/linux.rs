//! Linux: `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/dev`, `/proc/loadavg`,
//! `/proc/pressure/cpu`; interface flags from `/sys/class/net/<name>/flags`. Every file is
//! readable by any user. The parsers take the files' text, so tests run on every system.

use std::collections::HashMap;

use crate::snapshot::{Interface, Snapshot};

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;

/// `Prefix.Name → value` from the header / value line pairs of `/proc/net/snmp` and
/// `/proc/net/netstat` (`Tcp: … OutSegs …` then `Tcp: … 1234 …`). Negative values (`MaxConn` is
/// -1) and unreadable ones are left out.
pub fn parse_pairs(text: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let mut lines = text.lines();
    while let (Some(head), Some(values)) = (lines.next(), lines.next()) {
        let (Some((prefix, names)), Some((prefix2, numbers))) =
            (head.split_once(':'), values.split_once(':'))
        else {
            continue;
        };
        if prefix != prefix2 {
            continue; // out of step: a malformed file
        }
        for (name, number) in names.split_whitespace().zip(numbers.split_whitespace()) {
            if let Ok(v) = number.parse::<u64>() {
                out.insert(format!("{prefix}.{name}"), v);
            }
        }
    }
    out
}

/// Interfaces from `/proc/net/dev`, each with `keep(name)` deciding whether it is up and not
/// loopback.
pub fn parse_dev(text: &str, keep: impl Fn(&str) -> bool) -> Vec<Interface> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || name.contains('|') || !keep(name) {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .map(|v| v.parse().unwrap_or(0))
                .collect();
            // receive: bytes packets errs drop fifo frame compressed multicast; transmit: bytes
            // packets errs drop fifo colls carrier compressed
            (f.len() >= 16).then(|| Interface {
                name: name.to_owned(),
                bytes_in: f[0],
                errors_in: f[2],
                drops_in: f[3],
                bytes_out: f[8],
                errors_out: f[10],
                drops_out: Some(f[11]),
            })
        })
        .collect()
}

/// The 1-minute load from `/proc/loadavg`.
pub fn parse_loadavg(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// `some avg10` from `/proc/pressure/cpu`, in percent.
pub fn parse_pressure(text: &str) -> Option<f64> {
    let some = text.lines().find(|l| l.starts_with("some "))?;
    some.split_whitespace()
        .find_map(|kv| kv.strip_prefix("avg10="))?
        .parse()
        .ok()
}

/// Whether `/sys/class/net/<name>/flags` (`0x1003`) says up and not loopback.
pub fn flags_keep(flags: &str) -> bool {
    let hex = flags.trim().trim_start_matches("0x");
    u32::from_str_radix(hex, 16).is_ok_and(|f| f & IFF_UP != 0 && f & IFF_LOOPBACK == 0)
}

/// A snapshot from the texts of the files (any of them may be missing).
pub fn snapshot_from(
    snmp: Option<&str>,
    netstat: Option<&str>,
    dev: Option<&str>,
    keep: impl Fn(&str) -> bool,
    loadavg: Option<&str>,
    pressure: Option<&str>,
) -> Snapshot {
    let mut pairs = snmp.map(parse_pairs).unwrap_or_default();
    pairs.extend(netstat.map(parse_pairs).unwrap_or_default());
    let get = |k: &str| pairs.get(k).copied();
    Snapshot {
        tcp_out_segs: get("Tcp.OutSegs"),
        tcp_retrans_segs: get("Tcp.RetransSegs"),
        tcp_connect_fails: get("Tcp.AttemptFails"),
        tcp_resets_out: get("Tcp.OutRsts"),
        tcp_timeouts: get("TcpExt.TCPTimeouts"),
        udp_rcvbuf_errors: get("Udp.RcvbufErrors"),
        interfaces: dev.map(|d| parse_dev(d, keep)).unwrap_or_default(),
        load: loadavg.and_then(parse_loadavg),
        cpu_pressure: pressure.and_then(parse_pressure),
    }
}

/// Read this system's files.
#[cfg(target_os = "linux")]
pub fn read() -> Snapshot {
    let file = |p: &str| std::fs::read_to_string(p).ok();
    let keep = |name: &str| {
        std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .is_ok_and(|f| flags_keep(&f))
    };
    snapshot_from(
        file("/proc/net/snmp").as_deref(),
        file("/proc/net/netstat").as_deref(),
        file("/proc/net/dev").as_deref(),
        keep,
        file("/proc/loadavg").as_deref(),
        file("/proc/pressure/cpu").as_deref(),
    )
}
