//! State store queries. Counters are applied as deltas in one statement (no read-modify-write);
//! `tls_seen` / `plaintext_seen` only turn on.

use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use rusqlite::{params, Connection, OptionalExtension, Row};
use scribe_core::{ConnType, Security};
use scribe_storage_api::codec::{from_millis, to_millis};
use scribe_storage_api::{
    add_types, hour_of, AlertState, Baseline, BaselineEntry, EntrySource, Host, HostDelta,
    HostHour, HostId, HostQuery, HostSort, HoursOf, ModuleState, Page, ProcessHost, TypeCount,
};

/// SQLite integers are signed; counters beyond `i64::MAX` saturate.
fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn uint(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

const HOST_COLUMNS: &str = "id, name, first_seen, last_seen, conn_count, req_count, bytes_out, tls_seen, plaintext_seen, unresolved,
    (SELECT json_group_array(json_array(t.conn_type, t.conn_count, t.sure_count))
     FROM host_types t WHERE t.host = hosts.name)";

fn host(r: &Row<'_>) -> rusqlite::Result<Host> {
    Ok(Host {
        id: r.get(0)?,
        name: r.get(1)?,
        first_seen: from_millis(r.get(2)?),
        last_seen: from_millis(r.get(3)?),
        conn_count: uint(r.get(4)?),
        req_count: uint(r.get(5)?),
        bytes_out: uint(r.get(6)?),
        tls_seen: r.get(7)?,
        plaintext_seen: r.get(8)?,
        unresolved: r.get(9)?,
        types: read_types(&r.get::<_, String>(10)?),
    })
}

/// `[["https",12,12],["dns",3,0]]`; types a newer version stored are left out.
fn read_types(json: &str) -> Vec<TypeCount> {
    let rows: Vec<(String, i64, i64)> = serde_json::from_str(json).unwrap_or_default();
    let mut types = Vec::new();
    for (id, conns, sure) in rows {
        if let Some(conn_type) = ConnType::from_id(&id) {
            let count = TypeCount {
                conn_type,
                conns: uint(conns),
                sure: uint(sure),
            };
            add_types(&mut types, &[count]);
        }
    }
    types
}

/// Host counters, its connections by type, the hour's bucket and, when the delta names a process, its process + host
/// counters and its own bucket.
/// The caller runs it inside a transaction.
pub(crate) fn upsert_host(c: &Connection, d: &HostDelta) -> rusqlite::Result<HostId> {
    let seen = to_millis(d.seen_at);
    let id = c.prepare_cached(
        "INSERT INTO hosts (name, first_seen, last_seen, conn_count, req_count, bytes_out, tls_seen, plaintext_seen, unresolved)
         VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (name) DO UPDATE SET
             first_seen     = min(first_seen, excluded.first_seen),
             last_seen      = max(last_seen, excluded.last_seen),
             conn_count     = conn_count + excluded.conn_count,
             req_count      = req_count + excluded.req_count,
             bytes_out      = bytes_out + excluded.bytes_out,
             tls_seen       = tls_seen OR excluded.tls_seen,
             plaintext_seen = plaintext_seen OR excluded.plaintext_seen,
             unresolved     = unresolved OR excluded.unresolved
         RETURNING id",
    )?
    .query_row(
        params![
            d.name,
            seen,
            int(d.connections),
            int(d.requests),
            int(d.bytes_out),
            d.security == Security::Tls,
            d.security == Security::Plaintext,
            d.unresolved,
        ],
        |r| r.get(0),
    )?;
    for t in &d.types {
        c.prepare_cached(
            "INSERT INTO host_types (host, conn_type, conn_count, sure_count)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (host, conn_type) DO UPDATE SET
                 conn_count = conn_count + excluded.conn_count,
                 sure_count = sure_count + excluded.sure_count",
        )?
        .execute(params![d.name, t.conn_type.id(), int(t.conns), int(t.sure)])?;
    }
    let counted = d.connections + d.requests + d.bytes_out > 0;
    if counted {
        c.prepare_cached(
            "INSERT INTO host_hours (host, hour, conn_count, req_count, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (host, hour) DO UPDATE SET
                 conn_count = conn_count + excluded.conn_count,
                 req_count  = req_count + excluded.req_count,
                 bytes_out  = bytes_out + excluded.bytes_out",
        )?
        .execute(params![
            d.name,
            to_millis(hour_of(d.seen_at)),
            int(d.connections),
            int(d.requests),
            int(d.bytes_out),
        ])?;
    }
    if let Some(process) = d.process.as_ref().filter(|_| counted) {
        c.prepare_cached(
            "INSERT INTO process_hours (process, hour, conn_count, req_count, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (process, hour) DO UPDATE SET
                 conn_count = conn_count + excluded.conn_count,
                 req_count  = req_count + excluded.req_count,
                 bytes_out  = bytes_out + excluded.bytes_out",
        )?
        .execute(params![
            process,
            to_millis(hour_of(d.seen_at)),
            int(d.connections),
            int(d.requests),
            int(d.bytes_out),
        ])?;
    }
    if let Some(process) = &d.process {
        c.prepare_cached(
            "INSERT INTO process_hosts (process, host, first_seen, last_seen, conn_count, req_count, bytes_out)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)
             ON CONFLICT (process, host) DO UPDATE SET
                 first_seen = min(first_seen, excluded.first_seen),
                 last_seen  = max(last_seen, excluded.last_seen),
                 conn_count = conn_count + excluded.conn_count,
                 req_count  = req_count + excluded.req_count,
                 bytes_out  = bytes_out + excluded.bytes_out",
)?
.execute(
            params![
                process,
                d.name,
                seen,
                int(d.connections),
                int(d.requests),
                int(d.bytes_out),
            ],
        )?;
    }
    Ok(id)
}

pub(crate) fn host_hours(
    c: &Connection,
    host: &str,
    since: SystemTime,
) -> rusqlite::Result<Vec<HostHour>> {
    // An empty host: every host's buckets added up per hour.
    let mut stmt = c.prepare(if host.is_empty() {
        "SELECT ?1, hour, SUM(conn_count), SUM(req_count), SUM(bytes_out) FROM host_hours
         WHERE hour >= ?2 GROUP BY hour ORDER BY hour"
    } else {
        "SELECT host, hour, conn_count, req_count, bytes_out FROM host_hours
         WHERE host = ?1 AND hour >= ?2 ORDER BY hour"
    })?;
    let rows = stmt.query_map(params![host, to_millis(hour_of(since))], |r| {
        Ok(HostHour {
            host: r.get(0)?,
            hour: from_millis(r.get(1)?),
            conn_count: r.get::<_, i64>(2)? as u64,
            req_count: r.get::<_, i64>(3)? as u64,
            bytes_out: r.get::<_, i64>(4)? as u64,
        })
    })?;
    rows.collect()
}

pub(crate) fn rows_hours(
    c: &Connection,
    of: HoursOf,
    names: &[String],
    since: SystemTime,
) -> rusqlite::Result<Vec<HostHour>> {
    let mut stmt = c.prepare_cached(match of {
        HoursOf::Hosts => {
            "SELECT host, hour, conn_count, req_count, bytes_out FROM host_hours
             WHERE host IN (SELECT value FROM json_each(?1)) AND hour >= ?2 ORDER BY host, hour"
        }
        HoursOf::Processes => {
            "SELECT process, hour, conn_count, req_count, bytes_out FROM process_hours
             WHERE process IN (SELECT value FROM json_each(?1)) AND hour >= ?2
             ORDER BY process, hour"
        }
    })?;
    let names = serde_json::to_string(names).unwrap_or_else(|_| "[]".into());
    let rows = stmt.query_map(params![names, to_millis(hour_of(since))], |r| {
        Ok(HostHour {
            host: r.get(0)?,
            hour: from_millis(r.get(1)?),
            conn_count: uint(r.get(2)?),
            req_count: uint(r.get(3)?),
            bytes_out: uint(r.get(4)?),
        })
    })?;
    rows.collect()
}

pub(crate) fn prune_host_hours(c: &Connection, before: SystemTime) -> rusqlite::Result<u64> {
    let before = to_millis(hour_of(before));
    let hosts = c.execute("DELETE FROM host_hours WHERE hour < ?1", [before])?;
    let programs = c.execute("DELETE FROM process_hours WHERE hour < ?1", [before])?;
    Ok((hosts + programs) as u64)
}

pub(crate) fn process_hosts(
    c: &Connection,
    process: Option<&str>,
) -> rusqlite::Result<Vec<ProcessHost>> {
    let mut stmt = c.prepare(
        "SELECT process, host, first_seen, last_seen, conn_count, req_count, bytes_out
         FROM process_hosts WHERE ?1 IS NULL OR process = ?1 ORDER BY process, host",
    )?;
    let rows = stmt.query_map([process], |r| {
        Ok(ProcessHost {
            process: r.get(0)?,
            host: r.get(1)?,
            first_seen: from_millis(r.get(2)?),
            last_seen: from_millis(r.get(3)?),
            conn_count: uint(r.get(4)?),
            req_count: uint(r.get(5)?),
            bytes_out: uint(r.get(6)?),
        })
    })?;
    rows.collect()
}

pub(crate) fn get_host(c: &Connection, name: &str) -> rusqlite::Result<Option<Host>> {
    c.query_row(
        &format!("SELECT {HOST_COLUMNS} FROM hosts WHERE name = ?1"),
        [name],
        host,
    )
    .optional()
}

pub(crate) fn link_ip(
    c: &Connection,
    host: HostId,
    ip: IpAddr,
    ttl: Duration,
    now: i64,
) -> rusqlite::Result<()> {
    let expires = now.saturating_add(i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX));
    c.execute(
        "INSERT INTO host_ips (host_id, ip, expires_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (host_id, ip) DO UPDATE SET expires_at = max(expires_at, excluded.expires_at)",
        params![host, ip.to_string(), expires],
    )?;
    Ok(())
}

/// `%` and `_` in the filter match themselves.
fn like_pattern(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// The `WHERE` clause and parameters of a host listing.
fn host_filter(q: &HostQuery) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut clauses = vec!["name LIKE ? ESCAPE '\\'".to_owned()];
    let mut values = vec![Value::Text(like_pattern(
        q.name_contains.as_deref().unwrap_or(""),
    ))];
    if q.plaintext {
        clauses.push("plaintext_seen <> 0".into());
    }
    if q.unresolved {
        clauses.push("unresolved <> 0".into());
    }
    if let Some(profile) = &q.not_in_baseline {
        clauses.push(
            "NOT EXISTS (SELECT 1 FROM baseline_entries b WHERE b.profile = ? AND b.host = hosts.name)"
                .into(),
        );
        values.push(Value::Text(profile.clone()));
    }
    if let Some(process) = &q.process {
        clauses.push(
            "EXISTS (SELECT 1 FROM process_hosts p WHERE p.process = ? AND p.host = hosts.name)"
                .into(),
        );
        values.push(Value::Text(process.clone()));
    }
    if let Some(conn_type) = q.conn_type {
        clauses.push(
            "EXISTS (SELECT 1 FROM host_types t WHERE t.host = hosts.name AND t.conn_type = ?)"
                .into(),
        );
        values.push(Value::Text(conn_type.id().into()));
    }
    if let Some(names) = &q.names {
        clauses.push("name IN (SELECT value FROM json_each(?))".into());
        values.push(Value::Text(
            serde_json::to_string(names).unwrap_or_else(|_| "[]".into()),
        ));
    }
    (clauses.join(" AND "), values)
}

fn host_order(sort: HostSort) -> &'static str {
    match sort {
        HostSort::Name => "name",
        HostSort::LastSeen => "last_seen DESC, name",
        HostSort::Connections => "conn_count DESC, name",
        HostSort::BytesOut => "bytes_out DESC, name",
    }
}

pub(crate) fn list_hosts(c: &Connection, q: &HostQuery) -> rusqlite::Result<Page<Host>> {
    use rusqlite::params_from_iter;
    let (filter, mut values) = host_filter(q);
    let total: i64 = c.query_row(
        &format!("SELECT count(*) FROM hosts WHERE {filter}"),
        params_from_iter(values.iter()),
        |r| r.get(0),
    )?;
    let limit = q.limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX));
    values.push(rusqlite::types::Value::Integer(limit));
    values.push(rusqlite::types::Value::Integer(int(q.offset as u64)));
    let mut stmt = c.prepare(&format!(
        "SELECT {HOST_COLUMNS} FROM hosts WHERE {filter} ORDER BY {} LIMIT ? OFFSET ?",
        host_order(q.sort)
    ))?;
    let items = stmt
        .query_map(params_from_iter(values.iter()), host)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Page {
        items,
        total: Some(uint(total)),
    })
}

pub(crate) fn baseline(c: &Connection, profile: &str) -> rusqlite::Result<Baseline> {
    let mut stmt = c.prepare(
        "SELECT host, source, added_at FROM baseline_entries WHERE profile = ?1 ORDER BY host",
    )?;
    let entries = stmt
        .query_map([profile], |r| {
            let source: String = r.get(1)?;
            Ok(BaselineEntry {
                host: r.get(0)?,
                source: if source == "manual" {
                    EntrySource::Manual
                } else {
                    EntrySource::Learned
                },
                added_at: from_millis(r.get(2)?),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Baseline {
        profile: profile.to_owned(),
        entries,
    })
}

/// Adding a host that is already listed keeps the first entry.
pub(crate) fn add_to_baseline(
    c: &Connection,
    profile: &str,
    e: &BaselineEntry,
) -> rusqlite::Result<()> {
    let source = match e.source {
        EntrySource::Learned => "learned",
        EntrySource::Manual => "manual",
    };
    c.execute(
        "INSERT INTO baseline_entries (profile, host, source, added_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (profile, host) DO NOTHING",
        params![profile, e.host, source, to_millis(e.added_at)],
    )?;
    Ok(())
}

pub(crate) fn remove_from_baseline(
    c: &Connection,
    profile: &str,
    host: &str,
) -> rusqlite::Result<bool> {
    let n = c.execute(
        "DELETE FROM baseline_entries WHERE profile = ?1 AND host = ?2",
        params![profile, host],
    )?;
    Ok(n > 0)
}

pub(crate) fn put_alert_state(c: &Connection, s: &AlertState) -> rusqlite::Result<()> {
    c.prepare_cached(
        "INSERT INTO alert_state (key, last_alerted, acknowledged, muted_until) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (key) DO UPDATE SET
             last_alerted = excluded.last_alerted, acknowledged = excluded.acknowledged,
             muted_until = excluded.muted_until",
    )?
    .execute(params![
        s.key,
        to_millis(s.last_alerted),
        s.acknowledged,
        s.muted_until.map(to_millis)
    ])?;
    Ok(())
}

pub(crate) fn alert_states(c: &Connection) -> rusqlite::Result<Vec<AlertState>> {
    let mut stmt = c.prepare(
        "SELECT key, last_alerted, acknowledged, muted_until FROM alert_state ORDER BY key",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(AlertState {
            key: r.get(0)?,
            last_alerted: from_millis(r.get(1)?),
            acknowledged: r.get(2)?,
            muted_until: r.get::<_, Option<i64>>(3)?.map(from_millis),
        })
    })?;
    rows.collect()
}

pub(crate) fn get_alert_state(c: &Connection, key: &str) -> rusqlite::Result<Option<AlertState>> {
    c.query_row(
        "SELECT key, last_alerted, acknowledged, muted_until FROM alert_state WHERE key = ?1",
        [key],
        |r| {
            Ok(AlertState {
                key: r.get(0)?,
                last_alerted: from_millis(r.get(1)?),
                acknowledged: r.get(2)?,
                muted_until: r.get::<_, Option<i64>>(3)?.map(from_millis),
            })
        },
    )
    .optional()
}

pub(crate) fn module_state(c: &Connection, module: &str) -> rusqlite::Result<ModuleState> {
    let mut stmt = c.prepare("SELECT key, value FROM module_state WHERE module = ?1")?;
    let rows = stmt.query_map([module], |r| {
        let key: String = r.get(0)?;
        let text: String = r.get(1)?;
        Ok((key, text))
    })?;
    let mut state = ModuleState::new();
    for row in rows {
        let (key, text) = row?;
        let value = serde_json::from_str(&text).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?;
        state.insert(key, value);
    }
    Ok(state)
}

pub(crate) fn put_module_state(
    c: &Connection,
    module: &str,
    key: &str,
    value: &serde_json::Value,
    now: i64,
) -> rusqlite::Result<()> {
    c.prepare_cached(
        "INSERT INTO module_state (module, key, value, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (module, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
)?
.execute(
        params![module, key, value.to_string(), now],
    )?;
    Ok(())
}
