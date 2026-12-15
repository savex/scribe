//! Per-host smoothed RTT and retransmits of TCP connections (spec 2.2, step 3), from whichever the
//! system offers:
//!
//! - **Open sockets with `tcp_info`** (Linux `sock_diag`, [`crate::sockdiag`]), read once per
//!   tick: `kperf.srtt_ms` is each open connection's `tcpi_rtt`; `kperf.retrans` each open
//!   connection's growth of `tcpi_total_retrans` since the last tick (all of it for one opened
//!   since). The first reading after a start or wake-up is only the baseline. Retransmits of a
//!   connection that closed between two ticks are missed (the eBPF probe of step 4 counts them).
//!   Accepted connections (local port of a listening socket) and loopback are left out: scribe
//!   tracks outgoing connections.
//! - **Retransmit events** (Windows Kernel-Network through `FlowHook::on_retransmit`, Linux's
//!   `tcp_retransmit` probe): each retransmitted segment, data or SYN, counted per connection over
//!   the interval. No RTT. On Linux, while the probe is open, its events replace the
//!   `tcpi_total_retrans` growth (they also count connections that closed between ticks), and
//!   events of accepted connections are left out as above.
//!
//! `kperf.retrans` has one value per connection that retransmitted in the interval (connections
//! without retransmits give none, on every system), so its `count` is the number of such
//! connections. A connection is reported under the host its flow had when the flow hook saw it
//! start (host name in lower case, else the destination IP, plus the program with `by_process`);
//! one whose flow wasn't seen (opened before scribed started) goes under its destination IP.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use crate::sockdiag::{TcpSocket, TCP_ESTABLISHED, TCP_LISTEN};

/// Flows remembered for naming connections; the least recently used eighth goes when full.
pub const MAX_FLOWS: usize = 65_536;
/// Connections with retransmit events counted per interval; events of further connections are
/// left out (and counted in [`Sockets::dropped`]).
pub const MAX_RETRANSMITTING: usize = 65_536;

/// The host and program a connection is reported under.
pub type HostKey = (String, Option<String>);

type Conn = (SocketAddr, SocketAddr);

/// One connection's values for this tick.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub key: HostKey,
    pub srtt_ms: Option<f64>,
    /// Segments retransmitted in the interval; `None` when none were (or on a baseline reading).
    pub retrans: Option<f64>,
}

#[derive(Debug, Default)]
pub struct Sockets {
    /// (local, remote) → key and the tick it was last noted or used in.
    flows: HashMap<Conn, (HostKey, u64)>,
    /// Socket cookie → `tcpi_total_retrans` at the last tick.
    retrans: HashMap<u64, u32>,
    /// Retransmit events of this interval per connection.
    events: HashMap<Conn, u32>,
    /// Events left out this interval because [`MAX_RETRANSMITTING`] connections were counted.
    dropped: u64,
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
            let mut ticks: Vec<u64> = self.flows.values().map(|(_, t)| *t).collect();
            let cut = ticks.len() / 8;
            let (_, oldest, _) = ticks.select_nth_unstable(cut);
            let oldest = *oldest;
            self.flows.retain(|_, (_, t)| *t > oldest);
        }
        self.flows.insert((local, remote), (key, self.tick));
    }

    /// One retransmitted segment on `local` → `remote` (from the flow hook).
    pub fn retransmit(&mut self, local: SocketAddr, remote: SocketAddr) {
        if local_only(remote.ip()) {
            return;
        }
        let conn = (local, remote);
        if self.events.len() >= MAX_RETRANSMITTING && !self.events.contains_key(&conn) {
            self.dropped += 1;
            return;
        }
        *self.events.entry(conn).or_default() += 1;
    }

    /// Retransmit events left out this interval (see [`MAX_RETRANSMITTING`]).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Forgets everything: the next reading is a baseline.
    pub fn clear(&mut self) {
        self.flows.clear();
        self.retrans.clear();
        self.events.clear();
        self.dropped = 0;
        self.primed = false;
    }

    /// Drops the flow names (their key shape changed) but keeps the retransmit baselines.
    pub fn forget_names(&mut self) {
        self.flows.clear();
    }

    fn key(&mut self, conn: &Conn) -> HostKey {
        let tick = self.tick;
        match self.flows.get_mut(conn) {
            Some((key, used)) => {
                *used = tick;
                key.clone()
            }
            None => (conn.1.ip().to_string(), None),
        }
    }

    /// This interval's retransmit events, one reading per connection (but those `skip` names);
    /// starts the next interval.
    fn drain_events(&mut self, skip: impl Fn(&Conn) -> bool) -> Vec<Reading> {
        let events: Vec<(Conn, u32)> = self.events.drain().filter(|(c, _)| !skip(c)).collect();
        self.dropped = 0;
        events
            .into_iter()
            .map(|(conn, n)| Reading {
                key: self.key(&conn),
                srtt_ms: None,
                retrans: Some(f64::from(n)),
            })
            .collect()
    }

    /// One tick on a system with retransmit events and no socket list: the interval's events.
    /// Names not used for `keep_ticks` ticks are forgotten.
    pub fn tick_events(&mut self, keep_ticks: u64) -> Vec<Reading> {
        let out = self.drain_events(|_| false);
        let tick = self.tick;
        self.flows
            .retain(|_, (_, used)| used.saturating_add(keep_ticks) >= tick);
        self.tick += 1;
        out
    }

    /// One tick's readings from a socket dump and any retransmit events. With `counters`, the
    /// sockets' `tcpi_total_retrans` gives the retransmits; without (a probe gives events), only
    /// the events do.
    pub fn read(&mut self, sockets: &[TcpSocket], counters: bool) -> Vec<Reading> {
        let listening: HashSet<(IpAddr, u16)> = sockets
            .iter()
            .filter(|s| s.state == TCP_LISTEN)
            .map(|s| (s.src.ip(), s.src.port()))
            .collect();
        let accepted = |local: &SocketAddr| {
            let any = if local.is_ipv4() {
                IpAddr::from([0, 0, 0, 0])
            } else {
                IpAddr::from([0u16; 8])
            };
            listening.contains(&(local.ip(), local.port()))
                || listening.contains(&(any, local.port()))
        };
        let mut out = self.drain_events(|(local, _)| accepted(local));
        let mut open = HashSet::new();
        let mut retrans = HashMap::new();
        for s in sockets {
            if s.state != TCP_ESTABLISHED || local_only(s.dst.ip()) || accepted(&s.src) {
                continue;
            }
            open.insert((s.src, s.dst));
            let key = self.key(&(s.src, s.dst));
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
                retrans: delta
                    .filter(|&d| counters && self.primed && d > 0)
                    .map(f64::from),
            });
        }
        // Keep names of open sockets and of flows noted this tick (their socket may be gone
        // already, or not dumped yet).
        let tick = self.tick;
        self.flows
            .retain(|k, (_, used)| open.contains(k) || *used == tick);
        self.retrans = retrans;
        self.primed = true;
        self.tick += 1;
        out
    }
}
