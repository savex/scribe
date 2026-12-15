//! Per-host smoothed RTT and retransmits from open TCP sockets (spec 2.2, step 3), on systems
//! that list them with `tcp_info` (Linux `sock_diag`, [`crate::sockdiag`]).
//!
//! Each tick reads the open sockets once. A socket is reported under the host its flow had when
//! the flow hook saw it start (host name in lower case, else the destination IP, plus the program
//! with `by_process`); a socket whose flow wasn't seen (opened before scribed started) goes under
//! its destination IP. Accepted connections (local port of a listening socket) and loopback are
//! left out: scribe tracks outgoing connections.
//!
//! - `kperf.srtt_ms`: each open connection's `tcpi_rtt` at the tick.
//! - `kperf.retrans`: each open connection's retransmitted segments since the last tick (all of
//!   them for one opened since). The first reading after a start or wake-up is only the baseline.
//!   Retransmits of a connection that closed between two ticks are missed: the eBPF probe of step 4
//!   counts them.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use crate::sockdiag::{TcpSocket, TCP_ESTABLISHED, TCP_LISTEN};

/// Flows remembered for naming sockets; the oldest go when full.
pub const MAX_FLOWS: usize = 65_536;

/// The host and program a connection is reported under.
pub type HostKey = (String, Option<String>);

/// One connection's values for this tick.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub key: HostKey,
    pub srtt_ms: Option<f64>,
    /// `None` on the baseline reading.
    pub retrans: Option<f64>,
}

#[derive(Debug, Default)]
pub struct Sockets {
    /// (local, remote) → key and the tick it was noted in.
    flows: HashMap<(SocketAddr, SocketAddr), (HostKey, u64)>,
    /// Socket cookie → `tcpi_total_retrans` at the last tick.
    retrans: HashMap<u64, u32>,
    /// A reading was taken since the start or wake-up: the next one reports retransmits.
    primed: bool,
    tick: u64,
}

fn local_only(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

impl Sockets {
    /// A TCP flow started (from the flow hook).
    pub fn flow(&mut self, local: SocketAddr, remote: SocketAddr, key: HostKey) {
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&(local, remote)) {
            if let Some(oldest) = self
                .flows
                .iter()
                .min_by_key(|(_, (_, tick))| *tick)
                .map(|(k, _)| *k)
            {
                self.flows.remove(&oldest);
            }
        }
        self.flows.insert((local, remote), (key, self.tick));
    }

    /// Forgets everything: the next reading is a baseline.
    pub fn clear(&mut self) {
        self.flows.clear();
        self.retrans.clear();
        self.primed = false;
    }

    /// Drops the flow names (their key shape changed) but keeps the retransmit baselines.
    pub fn forget_names(&mut self) {
        self.flows.clear();
    }

    /// One tick's readings from a socket dump.
    pub fn read(&mut self, sockets: &[TcpSocket]) -> Vec<Reading> {
        let listening: HashSet<(IpAddr, u16)> = sockets
            .iter()
            .filter(|s| s.state == TCP_LISTEN)
            .map(|s| (s.src.ip(), s.src.port()))
            .collect();
        let accepted = |s: &TcpSocket| {
            let any = if s.src.is_ipv4() {
                IpAddr::from([0, 0, 0, 0])
            } else {
                IpAddr::from([0u16; 8])
            };
            listening.contains(&(s.src.ip(), s.src.port()))
                || listening.contains(&(any, s.src.port()))
        };
        let mut out = Vec::new();
        let mut seen_flows = HashSet::new();
        let mut retrans = HashMap::new();
        for s in sockets {
            if s.state != TCP_ESTABLISHED || local_only(s.dst.ip()) || accepted(s) {
                continue;
            }
            let key = match self.flows.get(&(s.src, s.dst)) {
                Some((key, _)) => {
                    seen_flows.insert((s.src, s.dst));
                    key.clone()
                }
                None => (s.dst.ip().to_string(), None),
            };
            let delta = s.total_retrans.map(|total| {
                retrans.insert(s.cookie, total);
                match self.retrans.get(&s.cookie) {
                    Some(&before) if before <= total => total - before,
                    _ => total, // new since the last tick (or a reused cookie)
                }
            });
            out.push(Reading {
                key,
                srtt_ms: s.rtt_us.map(|us| f64::from(us) / 1_000.0),
                retrans: if self.primed {
                    delta.map(f64::from)
                } else {
                    None
                },
            });
        }
        // Keep names of open sockets and of flows noted this tick (their socket may be gone
        // already, or not dumped yet).
        let tick = self.tick;
        self.flows
            .retain(|k, (_, noted)| seen_flows.contains(k) || *noted == tick);
        self.retrans = retrans;
        self.primed = true;
        self.tick += 1;
        out
    }
}
