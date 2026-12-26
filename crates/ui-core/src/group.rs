//! Hosts grouped by domain (ui-spec 2.6 item 9, step 5c): `api.example.com` and
//! `docs.example.com` fold under `example.com` with their counters added up.
//!
//! The registrable domain comes from the public suffix list compiled into the `psl` crate, so
//! `a.example.co.uk` folds under `example.co.uk`. Addresses and names the list doesn't know stay
//! as they are, and a domain with one host shows that host rather than a group.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use scribe_api::pb;

use crate::live::{self, SortBy};

/// The domain a host folds under: its registrable domain, else the name itself.
pub fn domain_of(name: &str) -> String {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.parse::<IpAddr>().is_ok() || !name.contains('.') {
        return name;
    }
    match psl::domain_str(&name) {
        Some(domain) => domain.to_owned(),
        None => name,
    }
}

/// What one row of the grouped list is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// A host on its own (its domain has no other host).
    Host,
    /// A domain with its hosts (two or more), open or closed.
    Group {
        domain: String,
        hosts: Vec<String>,
        open: bool,
    },
    /// A host under an open group.
    Member { domain: String },
}

/// The grouped list: a row per domain (or lone host), each open group followed by its hosts,
/// all sorted by the sort switch; `rows[i]` says what `hosts[i]` stands for. A group's host
/// carries the domain as its name and its members' counters added up.
#[derive(Debug, Clone, Default)]
pub struct Folded {
    pub hosts: Vec<pb::Host>,
    pub rows: Vec<Row>,
}

impl Folded {
    /// The hosts behind row `i`: the group's members, or the host itself.
    pub fn hosts_of(&self, i: usize) -> Vec<String> {
        match self.rows.get(i) {
            Some(Row::Group { hosts, .. }) => hosts.clone(),
            Some(_) => self
                .hosts
                .get(i)
                .map(|h| vec![h.name.clone()])
                .unwrap_or_default(),
            None => vec![],
        }
    }

    /// The row of a group or host by its name (a group by its domain).
    pub fn position(&self, name: &str, group: bool) -> Option<usize> {
        self.rows
            .iter()
            .zip(&self.hosts)
            .position(|(row, h)| h.name == name && matches!(row, Row::Group { .. }) == group)
    }
}

/// A group's domain and its hosts.
type Members = (String, Vec<pb::Host>);

/// Folds `hosts` by domain; the groups in `open` list their members after them.
pub fn fold(hosts: Vec<pb::Host>, open: &BTreeSet<String>, by: SortBy, reverse: bool) -> Folded {
    let mut domains: BTreeMap<String, Vec<pb::Host>> = BTreeMap::new();
    for h in hosts {
        domains.entry(domain_of(&h.name)).or_default().push(h);
    }
    let mut tops: Vec<(pb::Host, Option<Members>)> = domains
        .into_iter()
        .map(|(domain, mut members)| {
            if members.len() == 1 {
                (members.remove(0), None)
            } else {
                live::sort_hosts(&mut members, by, reverse);
                (sum(&domain, &members), Some((domain, members)))
            }
        })
        .collect();
    tops.sort_by(|a, b| live::host_order(&a.0, &b.0, by, reverse));
    let mut folded = Folded::default();
    for (top, group) in tops {
        match group {
            None => {
                folded.hosts.push(top);
                folded.rows.push(Row::Host);
            }
            Some((domain, members)) => {
                let is_open = open.contains(&domain);
                folded.hosts.push(top);
                folded.rows.push(Row::Group {
                    domain: domain.clone(),
                    hosts: members.iter().map(|h| h.name.clone()).collect(),
                    open: is_open,
                });
                if is_open {
                    for m in members {
                        folded.hosts.push(m);
                        folded.rows.push(Row::Member {
                            domain: domain.clone(),
                        });
                    }
                }
            }
        }
    }
    folded
}

/// A group's row: the domain as its name, counters added up, the newest last seen and the
/// oldest first seen; on the baseline only when every member is, TLS / plaintext / unresolved
/// when any member is, ECH only when every member has it.
pub fn sum(domain: &str, members: &[pb::Host]) -> pb::Host {
    let mut processes: Vec<String> = members
        .iter()
        .flat_map(|h| h.processes.iter().cloned())
        .collect();
    processes.sort();
    processes.dedup();
    let mut types: Vec<pb::HostType> = Vec::new();
    for t in members.iter().flat_map(|h| &h.types) {
        match types.iter_mut().find(|sum| sum.conn_type == t.conn_type) {
            Some(sum) => {
                sum.conn_count += t.conn_count;
                sum.sure_count += t.sure_count;
            }
            None => types.push(t.clone()),
        }
    }
    types.sort_by_key(|t| std::cmp::Reverse(t.conn_count));
    pb::Host {
        name: domain.to_owned(),
        on_list: members.iter().all(|h| h.on_list),
        first_seen_ms: members.iter().map(|h| h.first_seen_ms).min().unwrap_or(0),
        last_seen_ms: members.iter().map(|h| h.last_seen_ms).max().unwrap_or(0),
        conn_count: members.iter().map(|h| h.conn_count).sum(),
        req_count: members.iter().map(|h| h.req_count).sum(),
        bytes_out: members.iter().map(|h| h.bytes_out).sum(),
        tls_seen: members.iter().any(|h| h.tls_seen),
        plaintext_seen: members.iter().any(|h| h.plaintext_seen),
        processes,
        unresolved: members.iter().any(|h| h.unresolved),
        ech: members.iter().all(|h| h.ech),
        types,
    }
}

/// The key a group's readings are kept under, apart from a host of the same name.
pub fn tracker_key(domain: &str) -> String {
    format!("\u{0}domain {domain}")
}
