//! How `scribe` prints API answers for people. Every function returns the text, so tests can read
//! it; `--json` prints the messages themselves instead.

use std::fmt::Write as _;
use std::time::Duration;

use scribe_api::pb;
use scribe_core::time::{human_duration, rfc3339_ms};

/// Columns padded to their widest cell, two spaces apart; the last column isn't padded.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    let mut line = |cells: Vec<&str>| {
        let last = cells.len().saturating_sub(1);
        let mut text = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i == last {
                text.push_str(cell);
            } else {
                let _ = write!(text, "{cell:<w$}  ", w = widths[i]);
            }
        }
        out.push_str(text.trim_end());
        out.push('\n');
    };
    line(headers.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
    out
}

/// `512 B`, `1.5 KiB`, `7.0 MiB`.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn or_dash(s: Option<&str>) -> String {
    match s {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => "-".to_owned(),
    }
}

/// The `process` row: how many new flows got their process, and for the socket-table lookup
/// (pcap sensor) the reads of that table, e.g. `940 of 1000 new flows (94%); socket table: 52
/// reads, last 3 ms, max 12 ms`. Native sensors read no table: only the share is shown.
pub fn attribution(a: &pb::Attribution) -> String {
    let flows = a.attributed + a.missed;
    let share = if flows == 0 {
        "no new flows yet".to_owned()
    } else {
        format!(
            "{} of {} ({:.0}%)",
            a.attributed,
            plural(flows, "new flow", "new flows"),
            a.attributed as f64 * 100.0 / flows as f64
        )
    };
    if a.scans == 0 {
        return share;
    }
    let ms = |s: f64| format!("{:.0} ms", s * 1000.0);
    let mut out = format!(
        "{share}; socket table: {}, last {}, max {}",
        plural(a.scans, "read", "reads"),
        ms(a.last_scan_s),
        ms(a.max_scan_s)
    );
    if a.slow_scans > 0 {
        out.push_str(&format!(", {} over budget", a.slow_scans));
    }
    out
}

/// `scribe daemon status`: critical metrics first (marked `!`, red on a terminal).
pub fn status(s: &pb::Status, color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "scribed {} (API {}): {}, up {}",
        s.daemon_version,
        s.api_version,
        s.run_state,
        human_duration(Duration::from_secs(s.uptime_s))
    );
    for c in &s.critical {
        if color {
            let _ = writeln!(out, "\x1b[1;31m! {}: {}\x1b[0m", c.kind, c.detail);
        } else {
            let _ = writeln!(out, "! {}: {}", c.kind, c.detail);
        }
    }
    let mut row = |name: &str, value: String| {
        let _ = writeln!(out, "{name:<10} {value}");
    };
    row("mode", format!("{}, profile {}", s.mode, s.profile));
    if let Some(until) = s.learn_until_ms {
        row("learn", format!("ends {}", rfc3339_ms(until)));
    }
    if let Some(since) = s.hibernating_since_ms {
        let until = s
            .hibernating_until_ms
            .map_or_else(|| "someone wakes it up".to_owned(), rfc3339_ms);
        row(
            "hibernate",
            format!(
                "since {} until {until}, by {}",
                rfc3339_ms(since),
                or_dash(Some(&s.hibernated_by))
            ),
        );
    }
    if let Some(sensor) = &s.sensor {
        row(
            "sensor",
            format!(
                "{}, {}, {}",
                sensor.name,
                if sensor.process_info {
                    "process info"
                } else {
                    "no process info"
                },
                sensor.health
            ),
        );
        if let Some(a) = &sensor.attribution {
            row("process", attribution(a));
        }
    }
    row(
        "config",
        format!(
            "{}, loaded {}",
            s.config_path,
            rfc3339_ms(s.config_loaded_ms)
        ),
    );
    if let Some(c) = &s.counters {
        row(
            "counters",
            format!(
                "since {}: {} ({:.1}/s), {:.1} events/s, {}, {}, {} dropped while hibernating, {}",
                rfc3339_ms(s.counters_since_ms),
                plural(c.flows, "flow", "flows"),
                c.flows_per_s,
                c.events_per_s,
                plural(c.alerts, "alert", "alerts"),
                plural(c.new_hosts, "new host", "new hosts"),
                c.dropped_hibernating,
                plural(c.drops, "drop", "drops"),
            ),
        );
    }
    row(
        "pipeline",
        format!(
            "{} QUIC flows held, {} DNS names cached",
            s.held_quic, s.dns_entries
        ),
    );
    if let Some(storage) = &s.storage {
        let target = |t: &pb::StorageTarget, label: String| {
            let detail = if t.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", t.detail)
            };
            format!("{label}: {} {}{detail}", t.kind, t.health)
        };
        let mut lines = Vec::new();
        if let Some(state) = &storage.state {
            lines.push(target(state, "state".into()));
        }
        for sink in &storage.sinks {
            lines.push(target(sink, format!("sink {}", sink.name)));
        }
        for (i, line) in lines.into_iter().enumerate() {
            row(if i == 0 { "storage" } else { "" }, line);
        }
    }
    for (i, m) in s.modules.iter().enumerate() {
        let state = if m.enabled {
            format!("{}, {}", m.state, m.health)
        } else {
            "not enabled".into()
        };
        row(
            if i == 0 { "modules" } else { "" },
            format!("{} {}: {state}", m.id, m.version),
        );
    }
    out
}

pub fn level_name(level: i32) -> &'static str {
    use pb::health_reply::Level;
    match Level::try_from(level) {
        Ok(Level::Healthy) => "healthy",
        Ok(Level::Degraded) => "degraded",
        _ => "unhealthy",
    }
}

/// `healthy`, `degraded: <reasons>` or `unhealthy: <reasons>`.
pub fn health(h: &pb::HealthReply) -> String {
    let level = level_name(h.level);
    if h.reasons.is_empty() {
        level.to_owned()
    } else {
        format!("{level}: {}", h.reasons.join("; "))
    }
}

pub fn health_json(level: &str, reasons: &[String]) -> serde_json::Value {
    serde_json::json!({ "level": level, "reasons": reasons })
}

/// `scribe programs`: one row per program, the busiest first.
pub fn programs(page: &pb::ProcessPage) -> String {
    let rows: Vec<Vec<String>> = page
        .items
        .iter()
        .map(|p| {
            vec![
                p.path.clone(),
                p.hosts.to_string(),
                p.conns.to_string(),
                bytes(p.bytes_out),
                p.new_hosts.to_string(),
                rfc3339_ms(p.last_seen_ms),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "PROGRAM",
            "HOSTS",
            "CONNS",
            "SENT",
            "NEW HOSTS",
            "LAST SEEN",
        ],
        &rows,
    );
    let total = page.total.unwrap_or(page.items.len() as u64);
    let _ = writeln!(out, "{}", plural(total, "program", "programs"));
    out
}

pub fn hosts(page: &pb::HostPage) -> String {
    let rows: Vec<Vec<String>> = page
        .items
        .iter()
        .map(|h| {
            let mut seen = Vec::new();
            if h.tls_seen {
                seen.push("tls");
            }
            if h.plaintext_seen {
                seen.push("plain");
            }
            let mut flags = Vec::new();
            if h.on_list {
                flags.push("listed");
            }
            if h.unresolved {
                flags.push("unresolved");
            }
            if h.ech {
                flags.push("ech");
            }
            vec![
                h.name.clone(),
                h.conn_count.to_string(),
                h.req_count.to_string(),
                bytes(h.bytes_out),
                or_dash(Some(&scribe_api::types_text(&h.types, 3))),
                or_dash(Some(&seen.join(","))),
                rfc3339_ms(h.last_seen_ms),
                or_dash(Some(&flags.join(","))),
                or_dash(Some(&h.processes.join(", "))),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "HOST",
            "CONNS",
            "REQUESTS",
            "SENT",
            "TYPE",
            "SEEN",
            "LAST SEEN",
            "FLAGS",
            "PROCESSES",
        ],
        &rows,
    );
    let total = page.total.unwrap_or(page.items.len() as u64);
    let _ = writeln!(out, "{}", plural(total, "host", "hosts"));
    out
}

/// Alerts with their notes (e.g. the URL) on the lines below.
/// One alert on one line, for `scribe alerts --watch`.
pub fn alert_line(a: &pb::Alert) -> String {
    let mut line = format!(
        "{}  #{}  {}  {}  {}  {}  {}",
        rfc3339_ms(a.ts_ms),
        a.id,
        a.score,
        a.reason,
        a.dst,
        or_dash(a.host.as_deref()),
        or_dash(a.process_path.as_deref()),
    );
    if let Some(url) = a.notes.get("url") {
        line.push_str("  ");
        line.push_str(url);
    }
    line.push('\n');
    line
}

pub fn alerts(page: &pb::AlertPage) -> String {
    if page.items.is_empty() {
        return "no alerts\n".into();
    }
    let rows: Vec<Vec<String>> = page
        .items
        .iter()
        .map(|a| {
            vec![
                a.id.to_string(),
                rfc3339_ms(a.ts_ms),
                a.score.to_string(),
                a.reason.clone(),
                a.dst.clone(),
                or_dash(a.host.as_deref()),
                or_dash(a.process_path.as_deref()),
                match (a.acknowledged, a.muted_until_ms) {
                    (_, Some(_)) => "muted",
                    (true, None) => "yes",
                    (false, None) => "no",
                }
                .into(),
            ]
        })
        .collect();
    let text = table(
        &[
            "ID",
            "TIME",
            "SCORE",
            "REASON",
            "DESTINATION",
            "HOST",
            "PROCESS",
            "ACKED",
        ],
        &rows,
    );
    let mut lines = text.lines();
    let mut out = String::new();
    if let Some(header) = lines.next() {
        out.push_str(header);
        out.push('\n');
    }
    for (line, alert) in lines.zip(&page.items) {
        out.push_str(line);
        out.push('\n');
        let mut notes: Vec<_> = alert.notes.iter().collect();
        notes.sort();
        for (k, v) in notes {
            let _ = writeln!(out, "    {k}: {v}");
        }
    }
    out
}

pub fn baseline(b: &pb::Baseline) -> String {
    let rows: Vec<Vec<String>> = b
        .entries
        .iter()
        .map(|e| vec![e.host.clone(), e.source.clone(), rfc3339_ms(e.added_at_ms)])
        .collect();
    let mut out = format!(
        "profile {}: {}\n",
        b.profile,
        plural(b.entries.len() as u64, "host", "hosts")
    );
    if !rows.is_empty() {
        out.push_str(&table(&["HOST", "SOURCE", "ADDED"], &rows));
    }
    out
}

/// `scribe interfaces`: each adapter, whether automatic capture would take it, whether it is
/// captured now, then what decides.
pub fn interfaces(list: &pb::InterfaceList) -> String {
    if list.interfaces.is_empty() {
        return "this sensor sees every adapter itself; there are none to choose\n".into();
    }
    let rows: Vec<Vec<String>> = list
        .interfaces
        .iter()
        .map(|i| {
            vec![
                if i.captured { "yes" } else { "no" }.into(),
                if i.connected { "yes" } else { "no" }.into(),
                i.description.clone(),
                i.addresses.join(" "),
                i.name.clone(),
            ]
        })
        .collect();
    let mut out = table(
        &["CAPTURED", "CONNECTED", "ADAPTER", "ADDRESSES", "NAME"],
        &rows,
    );
    let chosen = if list.chosen.is_empty() {
        "automatic (every connected adapter)".to_owned()
    } else {
        list.chosen.join(", ")
    };
    let from = match list.source.as_str() {
        "scribed" => "chosen with `scribe interfaces set` or the desktop app (kept until [sensor] interfaces in scribe.toml is edited)",
        "auto" => "[sensor] interfaces in scribe.toml is empty",
        _ => "[sensor] interfaces in scribe.toml",
    };
    let _ = writeln!(out, "capture on: {chosen}; from {from}");
    out
}

/// A number of seconds as `7d`; 0 is `forever`.
fn period(secs: u64) -> String {
    match secs {
        0 => "forever".into(),
        s => scribe_core::HumanDuration::from_secs(s).to_string(),
    }
}

/// `scribe storage status`.
pub fn storage(info: &pb::StorageInfo) -> String {
    let mut out = String::new();
    for s in &info.sinks {
        let _ = writeln!(out, "{} ({})", s.name, s.kind);
        if s.file_bytes > 0 {
            let limit = match s.max_size {
                0 => "no limit".into(),
                m => format!("at most {}", bytes(m)),
            };
            let _ = writeln!(
                out,
                "  size     {} in a file of {}; {limit}",
                bytes(s.bytes),
                bytes(s.file_bytes)
            );
        }
        if !s.records.is_empty() {
            let kinds: Vec<String> = s
                .records
                .iter()
                .map(|r| format!("{} {}", r.kind, r.count))
                .collect();
            let _ = writeln!(out, "  records  {}", kinds.join(", "));
        }
        if let Some(ms) = s.oldest_ms {
            let _ = writeln!(out, "  oldest   {}", scribe_core::time::rfc3339_ms(ms));
        }
        if s.deletes {
            let _ = writeln!(
                out,
                "  kept     connections {}, alerts {}, audit log {}",
                period(s.history_s),
                period(s.alerts_s),
                period(s.audit_s)
            );
        } else {
            out.push_str("  kept     as long as the server keeps it\n");
        }
    }
    out.push_str(&keep_rules(&info.keep));
    out
}

pub fn keep_rules(rules: &[pb::KeepRule]) -> String {
    if rules.is_empty() {
        return "no keep rules\n".into();
    }
    let rows: Vec<Vec<String>> = rules
        .iter()
        .map(|r| {
            vec![
                if r.id == 0 {
                    "scribe.toml".into()
                } else {
                    r.id.to_string()
                },
                period(r.for_s),
                r.text.clone(),
            ]
        })
        .collect();
    table(&["RULE", "KEPT", "WHAT"], &rows)
}

/// What `scribe storage prune` deleted, or `plan`: would delete.
pub fn pruned(reply: &pb::PruneHistoryReply, plan: bool) -> String {
    let mut out = String::new();
    for s in &reply.sinks {
        let n: u64 = s.records.iter().map(|r| r.count).sum();
        let kinds: Vec<String> = s
            .records
            .iter()
            .map(|r| format!("{} {}", r.kind, r.count))
            .collect();
        let _ = write!(
            out,
            "{}: {} {}",
            s.name,
            if plan { "would delete" } else { "deleted" },
            plural(n, "record", "records")
        );
        if n > 0 {
            let _ = write!(out, " ({})", kinds.join(", "));
        }
        if s.kept > 0 {
            let _ = write!(out, "; {} held by keep rules", s.kept);
        }
        if !plan && s.bytes_before > 0 {
            let _ = write!(
                out,
                "; {} → {}",
                bytes(s.bytes_before),
                bytes(s.bytes_after)
            );
        }
        if !s.note.is_empty() {
            let _ = write!(out, "; {}", s.note);
        }
        out.push('\n');
    }
    out
}

pub fn modules(list: &pb::ModuleList) -> String {
    if list.items.is_empty() {
        return "no modules are built into this scribed\n".into();
    }
    let rows: Vec<Vec<String>> = list
        .items
        .iter()
        .map(|m| {
            vec![
                m.id.clone(),
                m.version.to_string(),
                if m.enabled { "yes" } else { "no" }.into(),
                m.state.clone(),
                m.health.clone(),
                m.over_budget.to_string(),
                m.drops.to_string(),
            ]
        })
        .collect();
    table(
        &[
            "MODULE",
            "VERSION",
            "ENABLED",
            "STATE",
            "HEALTH",
            "OVER BUDGET",
            "DROPS",
        ],
        &rows,
    )
}

pub fn edit(reply: &pb::EditBaselineReply) -> String {
    let mut out = String::new();
    for (label, hosts) in [
        ("added", &reply.added),
        ("removed", &reply.removed),
        ("unchanged", &reply.unchanged),
    ] {
        if !hosts.is_empty() {
            let _ = writeln!(out, "{label}: {}", hosts.join(", "));
        }
    }
    out
}

pub fn reset(reply: &pb::ResetReply) -> String {
    let mut out = format!("reset: {}\n", reply.done.join(", "));
    if reply.done.iter().any(|d| d == "config") {
        let applied = if reply.applied.is_empty() {
            "nothing changed".to_owned()
        } else {
            reply.applied.join(", ")
        };
        let _ = writeln!(out, "config applied: {applied}");
    }
    if !reply.needs_restart.is_empty() {
        let _ = writeln!(out, "needs a restart: {}", reply.needs_restart.join(", "));
    }
    out
}

/// After `hibernate` or `wakeup`: the run state and, while hibernating, since and until when.
pub fn run_state(s: &pb::Status) -> String {
    match s.hibernating_since_ms {
        Some(since) => format!(
            "hibernating since {} until {}\n",
            rfc3339_ms(since),
            s.hibernating_until_ms
                .map_or_else(|| "someone wakes it up".to_owned(), rfc3339_ms)
        ),
        None => format!("{}\n", s.run_state),
    }
}

/// `scribe audit verify`: intact, or what is wrong with the chain.
pub fn audit(r: &pb::AuditReport) -> String {
    let mut out = String::new();
    if r.problems.is_empty() {
        let _ = writeln!(
            out,
            "audit chain intact: {}, sequence {} to {} (last sealed {})",
            plural(r.records, "record", "records"),
            r.first_seq,
            r.last_seq,
            r.sealed_seq
        );
    } else {
        let _ = writeln!(
            out,
            "audit chain broken: {} ({} stored, sequence {} to {}, last sealed {})",
            plural(r.problems.len() as u64, "problem", "problems"),
            plural(r.records, "record", "records"),
            r.first_seq,
            r.last_seq,
            r.sealed_seq
        );
        for p in &r.problems {
            let line = match p.kind.as_str() {
                "gap" => format!("gap: records {} to {} are missing", p.seq + 1, p.next - 1),
                "mismatch" => format!(
                    "mismatch: record {} doesn't carry the HMAC of record {} (one of them was changed)",
                    p.seq,
                    p.seq.saturating_sub(1)
                ),
                "unlinked" => "unlinked: a record without a chain link".to_owned(),
                "missing_tail" => format!(
                    "missing tail: records {} to {} were sealed but are not stored",
                    p.seq + 1,
                    p.next
                ),
                other => format!("{other}: {} {}", p.seq, p.next),
            };
            let _ = writeln!(out, "  {line}");
        }
    }
    if r.first_seq > 1 {
        let _ = writeln!(
            out,
            "records before {} are not stored (retention removes old records)",
            r.first_seq
        );
    }
    out
}

/// `scribe hosts --hourly <host>`: one row per hour with traffic, then the totals.
pub fn host_hours(h: &pb::HostHours) -> String {
    if h.items.is_empty() {
        return format!("{}: no traffic counted in this period\n", h.host);
    }
    let rows: Vec<Vec<String>> = h
        .items
        .iter()
        .map(|b| {
            vec![
                rfc3339_ms(b.hour_ms),
                b.conn_count.to_string(),
                b.req_count.to_string(),
                bytes(b.bytes_out),
            ]
        })
        .collect();
    let mut out = format!("{}\n", h.host);
    out.push_str(&table(&["HOUR (UTC)", "CONNS", "REQUESTS", "SENT"], &rows));
    let (c, r, b) = h.items.iter().fold((0, 0, 0), |(c, r, b), x| {
        (c + x.conn_count, r + x.req_count, b + x.bytes_out)
    });
    let _ = writeln!(
        out,
        "{} over {}: {}, {} requests, {} sent",
        h.host,
        plural(h.items.len() as u64, "hour", "hours"),
        plural(c, "connection", "connections"),
        r,
        bytes(b)
    );
    out
}

/// kperf's last hour per host for `scribe hosts --quality`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Quality {
    /// Host → newest smoothed RTT p50 in ms (else handshake p50) and whether it is the handshake.
    pub rtt: std::collections::HashMap<String, (f64, bool)>,
    /// Host → connections that retransmitted, summed over the hour's intervals.
    pub retrans: std::collections::HashMap<String, f64>,
}

impl Quality {
    /// From `QueryMetrics` answers (oldest first): later samples replace earlier ones.
    pub fn from_points(
        srtt: &[pb::MetricPoint],
        handshake: &[pb::MetricPoint],
        retrans: &[pb::MetricPoint],
    ) -> Self {
        let mut q = Quality::default();
        for (points, is_handshake) in [(handshake, true), (srtt, false)] {
            for p in points {
                if let Some(host) = p.labels.get("host") {
                    q.rtt.insert(host.clone(), (p.value, is_handshake));
                }
            }
        }
        for p in retrans {
            if let Some(host) = p.labels.get("host") {
                *q.retrans.entry(host.clone()).or_default() += p.value;
            }
        }
        q
    }

    fn rtt_text(&self, host: &str) -> String {
        match self.rtt.get(host) {
            Some((ms, false)) => format!("{} ms", number(*ms)),
            Some((ms, true)) => format!("{} ms*", number(*ms)),
            None => "-".into(),
        }
    }

    fn retrans_text(&self, host: &str) -> String {
        self.retrans
            .get(host)
            .map_or_else(|| "-".into(), |n| number(*n))
    }
}

/// `scribe hosts --quality`: the host list with RTT and RETRANS columns.
pub fn hosts_with_quality(page: &pb::HostPage, quality: &Quality) -> String {
    let rows: Vec<Vec<String>> = page
        .items
        .iter()
        .map(|h| {
            vec![
                h.name.clone(),
                h.conn_count.to_string(),
                bytes(h.bytes_out),
                quality.rtt_text(&h.name),
                quality.retrans_text(&h.name),
                rfc3339_ms(h.last_seen_ms),
                or_dash(Some(&h.processes.join(", "))),
            ]
        })
        .collect();
    let mut out = table(
        &[
            "HOST",
            "CONNS",
            "SENT",
            "RTT",
            "RETRANS",
            "LAST SEEN",
            "PROCESSES",
        ],
        &rows,
    );
    let total = page.total.unwrap_or(page.items.len() as u64);
    let _ = writeln!(out, "{}", plural(total, "host", "hosts"));
    let _ = writeln!(
        out,
        "RTT: newest smoothed RTT p50 of the last hour (* the handshake time where there is none); \
         RETRANS: connections that retransmitted in the last hour (kperf)"
    );
    out
}

/// `scribe hosts --quality --json`: each host with `rtt_ms`, `rtt_from` and `retrans`.
pub fn hosts_quality_json(page: &pb::HostPage, quality: &Quality) -> serde_json::Value {
    let items: Vec<serde_json::Value> = page
        .items
        .iter()
        .map(|h| {
            let mut v = serde_json::to_value(h).unwrap_or_default();
            if let Some((ms, handshake)) = quality.rtt.get(&h.name) {
                v["rtt_ms"] = (*ms).into();
                v["rtt_from"] = if *handshake { "handshake" } else { "srtt" }.into();
            }
            if let Some(n) = quality.retrans.get(&h.name) {
                v["retrans"] = (*n).into();
            }
            v
        })
        .collect();
    serde_json::json!({ "items": items, "total": page.total })
}

/// A sample value: whole numbers without decimals, others with up to three significant ones.
pub fn number(v: f64) -> String {
    if !v.is_finite() {
        return v.to_string();
    }
    if v.fract() == 0.0 && v.abs() < 1e15 {
        return format!("{v:.0}");
    }
    let digits = if v.abs() >= 100.0 {
        0
    } else if v.abs() >= 10.0 {
        1
    } else if v.abs() >= 1.0 {
        2
    } else {
        3
    };
    format!("{v:.digits$}")
}

/// Labels as `k=v,k=v` (sorted), `-` for none.
pub fn labels(map: &std::collections::HashMap<String, String>) -> String {
    let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
    let text: Vec<String> = sorted.iter().map(|(k, v)| format!("{k}={v}")).collect();
    or_dash(Some(&text.join(",")))
}

/// Up to `width` block characters for `values` scaled between their minimum and maximum; more
/// values than that are averaged in equal runs.
pub fn sparkline(values: &[f64], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() || width == 0 {
        return String::new();
    }
    let points: Vec<f64> = if values.len() <= width {
        values.to_vec()
    } else {
        (0..width)
            .map(|i| {
                let a = i * values.len() / width;
                let b = ((i + 1) * values.len() / width).max(a + 1);
                values[a..b].iter().sum::<f64>() / (b - a) as f64
            })
            .collect()
    };
    let (lo, hi) = points
        .iter()
        .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), v| {
            (lo.min(*v), hi.max(*v))
        });
    points
        .iter()
        .map(|v| {
            if hi > lo {
                BARS[(((v - lo) / (hi - lo)) * 7.0).round() as usize]
            } else {
                BARS[0]
            }
        })
        .collect()
}

/// `scribe metrics list`.
pub fn metric_series(list: &pb::MetricSeriesList) -> String {
    if list.items.is_empty() {
        return "no metric samples stored in that time (is a module that writes them enabled, and \
                does a queryable sink keep metrics?)\n"
            .into();
    }
    let rows: Vec<Vec<String>> = list
        .items
        .iter()
        .map(|s| {
            vec![
                s.name.clone(),
                s.samples.to_string(),
                rfc3339_ms(s.last_ms),
                labels(&s.labels),
            ]
        })
        .collect();
    let mut out = table(&["NAME", "SAMPLES", "LAST", "LABELS"], &rows);
    let _ = writeln!(
        out,
        "{}",
        plural(list.items.len() as u64, "series", "series")
    );
    if list.truncated {
        let _ = writeln!(out, "(the list stops here; use --prefix to narrow it)");
    }
    out
}

/// `scribe metrics show`: one line per label set with count, minimum, maximum, newest value and
/// a sparkline, oldest to newest.
pub fn metric_samples(name: &str, page: &pb::MetricPage) -> String {
    if page.items.is_empty() {
        return format!("no samples of {name} in that time\n");
    }
    let mut series: std::collections::BTreeMap<String, Vec<&pb::MetricPoint>> = Default::default();
    for p in &page.items {
        series.entry(labels(&p.labels)).or_default().push(p);
    }
    let rows: Vec<Vec<String>> = series
        .iter()
        .map(|(key, points)| {
            let values: Vec<f64> = points.iter().map(|p| p.value).collect();
            let (lo, hi) = values
                .iter()
                .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), v| {
                    (lo.min(*v), hi.max(*v))
                });
            vec![
                key.clone(),
                values.len().to_string(),
                number(lo),
                number(hi),
                number(*values.last().expect("not empty")),
                sparkline(&values, 40),
            ]
        })
        .collect();
    let mut out = format!("{name}\n");
    out.push_str(&table(
        &["LABELS", "N", "MIN", "MAX", "LAST", "OVER TIME"],
        &rows,
    ));
    let first = page.items.first().map_or(0, |p| p.ts_ms);
    let last = page.items.last().map_or(0, |p| p.ts_ms);
    let _ = writeln!(
        out,
        "{} from {} to {}",
        plural(page.items.len() as u64, "sample", "samples"),
        rfc3339_ms(first),
        rfc3339_ms(last)
    );
    if page.total > page.items.len() as u64 {
        let _ = writeln!(
            out,
            "(the newest {} of {}; use --since or --label to narrow it)",
            page.items.len(),
            page.total
        );
    }
    out
}

/// `scribe kperf status`, from `GetModule` and its `details_json`.
pub fn kperf_status(
    module: &pb::Module,
    details: &serde_json::Value,
    stored: &Result<pb::MetricSeriesList, String>,
) -> String {
    let text = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "-".into(),
        other => other.to_string(),
    };
    let on_off = |v: &serde_json::Value| {
        if v.as_bool() == Some(true) {
            "on"
        } else {
            "off"
        }
    };
    let mut out = String::new();
    let _ = writeln!(out, "kperf: {}, {}", module.state, module.health);
    if details.is_null() {
        let _ = writeln!(out, "(this scribed reports no details for kperf)");
        return out;
    }
    let _ = writeln!(
        out,
        "interval {}s · hosts {} (top {}) · by process {} · run-queue scope {}",
        text(&details["interval_s"]),
        on_off(&details["hosts"]),
        text(&details["top_hosts"]),
        on_off(&details["by_process"]),
        text(&details["runq_scope"]),
    );
    if let Some(sections) = details["sections"].as_object() {
        let list: Vec<String> = sections
            .iter()
            .map(|(name, mode)| format!("{name} {}", text(mode)))
            .collect();
        let _ = writeln!(out, "sections: {}", list.join(", "));
    }
    let sources = &details["sources"];
    let _ = writeln!(
        out,
        "sources: counters {} · srtt {} · retransmits {}",
        text(&sources["counters"]),
        text(&sources["srtt"]),
        text(&sources["retrans"]),
    );
    let probes = &details["probes"];
    let _ = writeln!(
        out,
        "probes: runqlat {} · tcp_retransmit {}",
        text(&probes["runqlat"]),
        text(&probes["tcp_retransmit"]),
    );
    // `perf = true` (Linux): the counters, whether the hardware ones run, the drop probe.
    if details["perf"].as_bool() == Some(true) {
        let _ = writeln!(
            out,
            "perf: counters {} · PMU {} · drops {}",
            text(&probes["perf"]),
            text(&details["pmu"]),
            text(&probes["skb_drop"]),
        );
    }
    match details["last_tick_ms"].as_i64() {
        Some(ms) => {
            let _ = writeln!(
                out,
                "last interval: {}, {} samples, {} hosts",
                rfc3339_ms(ms),
                text(&details["samples_last_tick"]),
                text(&details["hosts_last_tick"]),
            );
        }
        None => {
            let _ = writeln!(out, "last interval: none yet");
        }
    }
    if module.conditions.is_empty() {
        let _ = writeln!(out, "conditions: none");
    }
    for c in &module.conditions {
        let _ = writeln!(
            out,
            "condition: {} ({}) since {}",
            c.id,
            c.detail,
            rfc3339_ms(c.since_ms)
        );
    }
    match stored {
        Ok(list) => {
            let more = if list.truncated { " or more" } else { "" };
            let _ = writeln!(
                out,
                "stored: {} kperf series{more} in the last day",
                list.items.len()
            );
        }
        Err(why) => {
            let _ = writeln!(out, "stored: unknown ({why})");
        }
    }
    out
}

/// One frame of `scribe kperf live`: the time and step, a row per sample (name without the
/// `kperf.` prefix, labels, value), then the notes.
pub fn kperf_live(frame: &pb::LiveFrame, every: std::time::Duration) -> String {
    let mut out = format!(
        "kperf live, every {} at {}\n",
        step(every),
        rfc3339_ms(frame.ts_ms)
    );
    let mut samples: Vec<&pb::LiveSample> = frame.samples.iter().collect();
    samples.sort_by(|a, b| (&a.name, labels(&a.labels)).cmp(&(&b.name, labels(&b.labels))));
    let rows: Vec<Vec<String>> = samples
        .iter()
        .map(|s| {
            vec![
                s.name.strip_prefix("kperf.").unwrap_or(&s.name).to_owned(),
                labels(&s.labels),
                number(s.value),
            ]
        })
        .collect();
    if rows.is_empty() {
        out.push_str("(no samples yet)\n");
    } else {
        out.push_str(&table(&["METRIC", "LABELS", "VALUE"], &rows));
    }
    for note in &frame.notes {
        let _ = writeln!(out, "note: {note}");
    }
    out
}

/// kperf's summary sections and counters with their labels and units, in order (kperf spec 12.4;
/// the module's `summary::COUNTERS`).
/// A summary counter: its name, label and unit.
type SummaryCounter = (&'static str, &'static str, &'static str);
const SUMMARY: [(&str, [SummaryCounter; 3]); 8] = [
    (
        "cpu",
        [
            ("cpu_pct", "CPU", "%"),
            ("ipc", "IPC", ""),
            ("cache_miss_pct", "cache misses", "%"),
        ],
    ),
    (
        "sched",
        [
            ("runq_p99_ms", "run queue p99", " ms"),
            ("ctx_switches", "switches", "/s"),
            ("execs", "execs", "/s"),
        ],
    ),
    (
        "syscalls",
        [
            ("syscalls", "calls", "/s"),
            ("top_syscall", "top", "/s"),
            ("error_pct", "errors", "%"),
        ],
    ),
    (
        "fs",
        [
            ("opens", "opens", "/s"),
            ("open_errors", "failed opens", "/s"),
            ("dirty_mb", "dirty", " MB"),
        ],
    ),
    (
        "disk",
        [
            ("iops", "IOPS", ""),
            ("mb", "throughput", " MB/s"),
            ("io_p99_ms", "I/O p99", " ms"),
        ],
    ),
    (
        "net",
        [
            ("retrans_pct", "retransmits", "%"),
            ("connect_p50_ms", "connect p50", " ms"),
            ("dns_p90_ms", "DNS p90", " ms"),
        ],
    ),
    (
        "mem",
        [
            ("available_mb", "available", " MB"),
            ("major_faults", "major faults", "/s"),
            ("pressure_pct", "pressure", "%"),
        ],
    ),
    (
        "tracepoints",
        [("top", "", "/s"), ("top", "", "/s"), ("top", "", "/s")],
    ),
];

/// `scribe kperf summary`: a row per section with its three counters; `off` for a section that is
/// off, `—` for a counter with no value (no source on this system, nothing loaded, no rates yet).
pub fn kperf_summary(frame: &pb::LiveFrame) -> String {
    const OFF_NOTE: &str = "sections off: ";
    let off: Vec<&str> = frame
        .notes
        .iter()
        .filter_map(|n| n.strip_prefix(OFF_NOTE))
        .flat_map(|list| list.split(", "))
        .collect();
    let get = |section: &str, counter: &str| -> Vec<(Option<&str>, f64)> {
        let mut found: Vec<(Option<&str>, f64)> = frame
            .samples
            .iter()
            .filter(|s| {
                s.labels.get("section").map(String::as_str) == Some(section)
                    && s.labels.get("counter").map(String::as_str) == Some(counter)
            })
            .map(|s| (s.labels.get("name").map(String::as_str), s.value))
            .collect();
        found.sort_by(|a, b| b.1.total_cmp(&a.1));
        found
    };
    let mut rows = Vec::new();
    for (section, counters) in SUMMARY {
        if off.contains(&section) {
            rows.push(vec![
                section.to_owned(),
                "off".into(),
                String::new(),
                String::new(),
            ]);
            continue;
        }
        let mut cells = vec![section.to_owned()];
        if section == "tracepoints" {
            let top = get(section, "top");
            for i in 0..3 {
                cells.push(match top.get(i) {
                    Some((name, v)) => format!("{} {}/s", name.unwrap_or("?"), number(*v)),
                    None if i == 0 => "—".into(),
                    None => String::new(),
                });
            }
        } else {
            for (counter, label, unit) in counters {
                let value = match get(section, counter).first() {
                    Some((Some(name), v)) => format!("{name} {}{unit}", number(*v)),
                    Some((None, v)) => format!("{}{unit}", number(*v)),
                    None => "—".into(),
                };
                cells.push(format!("{label} {value}"));
            }
        }
        rows.push(cells);
    }
    let mut out = format!("kperf summary at {}\n", rfc3339_ms(frame.ts_ms));
    out.push_str(&table(&["SECTION", "COUNTERS", "", ""], &rows));
    for note in frame.notes.iter().filter(|n| !n.starts_with(OFF_NOTE)) {
        let _ = writeln!(out, "note: {note}");
    }
    out
}

/// A step or window: `250ms`, `1s`, `2.5s`, `10m`, `1h`.
fn step(every: std::time::Duration) -> String {
    let ms = every.as_millis();
    if ms < 1000 {
        format!("{ms}ms")
    } else if !ms.is_multiple_of(1000) {
        format!("{}s", ms as f64 / 1000.0)
    } else if ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms.is_multiple_of(60_000) && ms >= 60_000 {
        format!("{}m", ms / 60_000)
    } else {
        format!("{}s", ms / 1000)
    }
}

fn capture_views(views: &[String]) -> String {
    if views.is_empty() {
        "every section that isn't off".into()
    } else {
        views.join(", ")
    }
}

/// What `scribe kperf capture` is about to store.
pub fn capture_plan(c: &pb::Capture) -> String {
    format!(
        "capture of {} every {} for {}: about {} samples a step, about {} rows\n",
        capture_views(&c.views),
        step(std::time::Duration::from_millis(u64::from(c.every_ms))),
        step(std::time::Duration::from_millis(c.for_ms)),
        c.series,
        c.expected_rows
    )
}

/// A capture that just started.
pub fn capture_started(c: &pb::Capture) -> String {
    let mut out = format!(
        "capture {} started; it ends at {}\n\
         read it back: scribe metrics show <metric> --capture {}\n\
         end it early: scribe kperf capture --stop\n",
        c.id,
        rfc3339_ms(c.started_ms + c.for_ms as i64),
        c.id
    );
    for note in &c.notes {
        let _ = writeln!(out, "note: {note}");
    }
    out
}

/// `scribe kperf captures`.
pub fn captures(list: &pb::CaptureList) -> String {
    if list.items.is_empty() {
        return "no captures in that time\n".into();
    }
    let rows: Vec<Vec<String>> = list
        .items
        .iter()
        .map(|c| {
            let state = match (c.state.as_str(), c.detail.is_empty()) {
                ("running", _) => format!(
                    "running until {}",
                    rfc3339_ms(c.started_ms + c.for_ms as i64)
                ),
                (s, true) => s.to_owned(),
                (s, false) => format!("{s} ({})", c.detail),
            };
            vec![
                c.id.clone(),
                state,
                if c.views.is_empty() {
                    "all".into()
                } else {
                    c.views.join(",")
                },
                step(std::time::Duration::from_millis(u64::from(c.every_ms))),
                step(std::time::Duration::from_millis(c.for_ms)),
                rfc3339_ms(c.started_ms),
                c.rows.to_string(),
            ]
        })
        .collect();
    table(
        &["ID", "STATE", "SECTIONS", "STEP", "FOR", "STARTED", "ROWS"],
        &rows,
    )
}
