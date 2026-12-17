//! Conversions between protocol strings and core types, and the names list calls accept.

use scribe_core::Mode;

use crate::pb;

/// The protocol's name of a mode.
pub fn mode_to_api(mode: Mode) -> String {
    mode.to_string()
}

/// Parses a protocol mode name, with the message a client shows when it's wrong.
pub fn mode_from_api(name: &str) -> Result<Mode, String> {
    name.parse()
}

/// `ListHostsRequest.sort` values; the first is the default (empty).
pub const HOST_SORTS: [&str; 4] = ["name", "last_seen", "connections", "sent"];
/// `ListHostsRequest.filter` values; the first is the default (empty).
pub const HOST_FILTERS: [&str; 5] = ["all", "new", "plaintext", "unresolved", "alerted"];
/// `ListProcessesRequest.sort` values; the first is the default (empty).
pub const PROCESS_SORTS: [&str; 6] = [
    "connections",
    "hosts",
    "sent",
    "new_hosts",
    "last_seen",
    "name",
];

/// `value` if it is one of `allowed` (empty: the first), else the message for INVALID_ARGUMENT.
pub fn choice<'a>(what: &str, value: &'a str, allowed: &[&'a str]) -> Result<&'a str, String> {
    if value.is_empty() {
        return Ok(allowed[0]);
    }
    allowed
        .iter()
        .find(|a| **a == value)
        .copied()
        .ok_or_else(|| format!("{what} \"{value}\" is not one of {}", allowed.join(", ")))
}

/// Sorts `items` by `sort` (a [`PROCESS_SORTS`] name; ties by path) and returns the page at
/// `offset` (`limit` 0: all remaining) with the total.
pub fn process_page(
    mut items: Vec<pb::Process>,
    sort: &str,
    offset: u64,
    limit: u64,
) -> Result<pb::ProcessPage, String> {
    let sort = choice("sort", sort, &PROCESS_SORTS)?;
    items.sort_by(|a, b| {
        let by = match sort {
            "hosts" => b.hosts.cmp(&a.hosts),
            "sent" => b.bytes_out.cmp(&a.bytes_out),
            "new_hosts" => b.new_hosts.cmp(&a.new_hosts),
            "last_seen" => b.last_seen_ms.cmp(&a.last_seen_ms),
            "name" => std::cmp::Ordering::Equal,
            _ => b.conns.cmp(&a.conns),
        };
        by.then_with(|| a.path.cmp(&b.path))
    });
    let total = items.len() as u64;
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(items.len());
    let end = if limit == 0 {
        items.len()
    } else {
        start
            .saturating_add(usize::try_from(limit).unwrap_or(usize::MAX))
            .min(items.len())
    };
    Ok(pb::ProcessPage {
        items: items.drain(start..end).collect(),
        total: Some(total),
    })
}
