//! The Postgres state store's queries (schema v8): hosts, counters, baselines, alert and module
//! state, each row under the computer that keeps it (`machine`), so many computers can share one
//! database. They behave like the SQLite store's (`scribe-storage-sqlite` `state.rs`): counters
//! are added as deltas in one statement, `tls_seen` / `plaintext_seen` / `unresolved` only turn
//! on, the first baseline entry for a host is kept, and `%` / `_` in a name filter match
//! themselves. Lists are ordered by byte value (`COLLATE "C"`), as SQLite orders them. Times are
//! stored at millisecond precision.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::{ConnType, Security};
use scribe_storage_api::codec::{from_millis, to_millis};
use scribe_storage_api::{
    add_types, hour_of, AlertState, Baseline, BaselineEntry, EntrySource, Host, HostDelta,
    HostHour, HostId, HostQuery, HostSort, HoursOf, ModuleState, Page, ProcessHost, Result,
    StorageError, TypeCount,
};
use tokio_postgres::{Client, Row};

use crate::sink::backend;

/// Postgres integers are signed; counters beyond `i64::MAX` saturate.
fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn uint(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// `t` at millisecond precision, as stored.
fn ms(t: SystemTime) -> SystemTime {
    from_millis(to_millis(t))
}

/// Longest IP link kept: far beyond any DNS answer, well within Postgres's time range.
const MAX_TTL: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

const HOST_COLUMNS: &str = "id, name, first_seen, last_seen, conn_count, req_count, bytes_out, tls_seen, plaintext_seen, unresolved,
    ARRAY(SELECT t.conn_type FROM host_types t WHERE t.machine = hosts.machine AND t.host = hosts.name ORDER BY t.conn_type),
    ARRAY(SELECT t.conn_count FROM host_types t WHERE t.machine = hosts.machine AND t.host = hosts.name ORDER BY t.conn_type),
    ARRAY(SELECT t.sure_count FROM host_types t WHERE t.machine = hosts.machine AND t.host = hosts.name ORDER BY t.conn_type)";

fn host(r: &Row) -> Host {
    Host {
        id: r.get(0),
        name: r.get(1),
        first_seen: r.get(2),
        last_seen: r.get(3),
        conn_count: uint(r.get(4)),
        req_count: uint(r.get(5)),
        bytes_out: uint(r.get(6)),
        tls_seen: r.get(7),
        plaintext_seen: r.get(8),
        unresolved: r.get(9),
        types: read_types(
            &r.get::<_, Vec<String>>(10),
            &r.get::<_, Vec<i64>>(11),
            &r.get::<_, Vec<i64>>(12),
        ),
    }
}

/// The three columns of `host_types`, in the same order; types a newer version stored are left out.
fn read_types(ids: &[String], conns: &[i64], sure: &[i64]) -> Vec<TypeCount> {
    let mut types = Vec::new();
    for ((id, conns), sure) in ids.iter().zip(conns).zip(sure) {
        if let Some(conn_type) = ConnType::from_id(id) {
            let count = TypeCount {
                conn_type,
                conns: uint(*conns),
                sure: uint(*sure),
            };
            add_types(&mut types, &[count]);
        }
    }
    types
}

/// Host counters, its connections by type, the hour's bucket and, when the delta names a process, its process + host
/// counters and its own bucket: one statement, so all or nothing is stored.
pub async fn upsert_host(c: Arc<Client>, m: String, d: HostDelta) -> Result<HostId> {
    let seen = ms(d.seen_at);
    let hour = hour_of(d.seen_at);
    let counted = d.connections + d.requests + d.bytes_out > 0;
    // One row per type: the statement can't change a row twice.
    let mut types = Vec::new();
    add_types(&mut types, &d.types);
    let type_ids: Vec<&str> = types.iter().map(|t| t.conn_type.id()).collect();
    let type_conns: Vec<i64> = types.iter().map(|t| int(t.conns)).collect();
    let type_sure: Vec<i64> = types.iter().map(|t| int(t.sure)).collect();
    let row = c
        .query_one(
            "WITH h AS (
                 INSERT INTO hosts (machine, name, first_seen, last_seen, conn_count, req_count,
                                    bytes_out, tls_seen, plaintext_seen, unresolved)
                 VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (machine, name) DO UPDATE SET
                     first_seen     = least(hosts.first_seen, excluded.first_seen),
                     last_seen      = greatest(hosts.last_seen, excluded.last_seen),
                     conn_count     = hosts.conn_count + excluded.conn_count,
                     req_count      = hosts.req_count + excluded.req_count,
                     bytes_out      = hosts.bytes_out + excluded.bytes_out,
                     tls_seen       = hosts.tls_seen OR excluded.tls_seen,
                     plaintext_seen = hosts.plaintext_seen OR excluded.plaintext_seen,
                     unresolved     = hosts.unresolved OR excluded.unresolved
                 RETURNING id
             ), ht AS (
                 INSERT INTO host_types (machine, host, conn_type, conn_count, sure_count)
                 SELECT $1, $2, t.* FROM unnest($13::text[], $14::bigint[], $15::bigint[]) AS t
                 ON CONFLICT (machine, host, conn_type) DO UPDATE SET
                     conn_count = host_types.conn_count + excluded.conn_count,
                     sure_count = host_types.sure_count + excluded.sure_count
             ), hh AS (
                 INSERT INTO host_hours (machine, host, hour, conn_count, req_count, bytes_out)
                 SELECT $1, $2, $10, $4, $5, $6 WHERE $11
                 ON CONFLICT (machine, host, hour) DO UPDATE SET
                     conn_count = host_hours.conn_count + excluded.conn_count,
                     req_count  = host_hours.req_count + excluded.req_count,
                     bytes_out  = host_hours.bytes_out + excluded.bytes_out
             ), pxh AS (
                 INSERT INTO process_hours (machine, process, hour, conn_count, req_count, bytes_out)
                 SELECT $1, $12, $10, $4, $5, $6 WHERE $11 AND $12::text IS NOT NULL
                 ON CONFLICT (machine, process, hour) DO UPDATE SET
                     conn_count = process_hours.conn_count + excluded.conn_count,
                     req_count  = process_hours.req_count + excluded.req_count,
                     bytes_out  = process_hours.bytes_out + excluded.bytes_out
             ), ph AS (
                 INSERT INTO process_hosts (machine, process, host, first_seen, last_seen,
                                            conn_count, req_count, bytes_out)
                 SELECT $1, $12, $2, $3, $3, $4, $5, $6 WHERE $12::text IS NOT NULL
                 ON CONFLICT (machine, process, host) DO UPDATE SET
                     first_seen = least(process_hosts.first_seen, excluded.first_seen),
                     last_seen  = greatest(process_hosts.last_seen, excluded.last_seen),
                     conn_count = process_hosts.conn_count + excluded.conn_count,
                     req_count  = process_hosts.req_count + excluded.req_count,
                     bytes_out  = process_hosts.bytes_out + excluded.bytes_out
             )
             SELECT id FROM h",
            &[
                &m,
                &d.name,
                &seen,
                &int(d.connections),
                &int(d.requests),
                &int(d.bytes_out),
                &(d.security == Security::Tls),
                &(d.security == Security::Plaintext),
                &d.unresolved,
                &hour,
                &counted,
                &d.process,
                &type_ids,
                &type_conns,
                &type_sure,
            ],
        )
        .await
        .map_err(|e| backend("upsert host", e))?;
    Ok(row.get(0))
}

pub async fn get_host(c: Arc<Client>, m: String, name: String) -> Result<Option<Host>> {
    let row = c
        .query_opt(
            &format!("SELECT {HOST_COLUMNS} FROM hosts WHERE machine = $1 AND name = $2"),
            &[&m, &name],
        )
        .await
        .map_err(|e| backend("get host", e))?;
    Ok(row.as_ref().map(host))
}

pub async fn link_ip(
    c: Arc<Client>,
    m: String,
    id: HostId,
    ip: IpAddr,
    ttl: Duration,
    now: SystemTime,
) -> Result<()> {
    let expires = ms(now + ttl.min(MAX_TTL));
    c.execute(
        "INSERT INTO host_ips (machine, host_id, ip, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (host_id, ip) DO UPDATE SET
             expires_at = greatest(host_ips.expires_at, excluded.expires_at)",
        &[&m, &id, &ip, &expires],
    )
    .await
    .map(drop)
    .map_err(|e| backend("link ip", e))
}

/// `%` and `_` in the filter match themselves.
fn like_pattern(text: &str) -> String {
    let escaped = text
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

type Param = Box<dyn tokio_postgres::types::ToSql + Sync + Send>;

fn refs(v: &[Param]) -> Vec<&(dyn tokio_postgres::types::ToSql + Sync)> {
    v.iter()
        .map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
        .collect()
}

/// The `WHERE` clause and parameters of a host listing (`$1` is the machine).
fn host_filter(m: String, q: &HostQuery) -> (String, Vec<Param>) {
    let mut values: Vec<Param> = vec![
        Box::new(m),
        Box::new(like_pattern(q.name_contains.as_deref().unwrap_or(""))),
    ];
    let mut clauses = vec![
        "machine = $1".to_owned(),
        "name LIKE $2 ESCAPE '\\'".to_owned(),
    ];
    if q.plaintext {
        clauses.push("plaintext_seen".into());
    }
    if q.unresolved {
        clauses.push("unresolved".into());
    }
    if let Some(profile) = &q.not_in_baseline {
        values.push(Box::new(profile.clone()));
        clauses.push(format!(
            "NOT EXISTS (SELECT 1 FROM baseline_entries b WHERE b.machine = $1 AND b.profile = ${} AND b.host = hosts.name)",
            values.len()
        ));
    }
    if let Some(process) = &q.process {
        values.push(Box::new(process.clone()));
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM process_hosts p WHERE p.machine = $1 AND p.process = ${} AND p.host = hosts.name)",
            values.len()
        ));
    }
    if let Some(conn_type) = q.conn_type {
        values.push(Box::new(conn_type.id()));
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM host_types t WHERE t.machine = $1 AND t.host = hosts.name AND t.conn_type = ${})",
            values.len()
        ));
    }
    if let Some(names) = &q.names {
        values.push(Box::new(names.clone()));
        clauses.push(format!("name = ANY(${}::text[])", values.len()));
    }
    (clauses.join(" AND "), values)
}

fn host_order(sort: HostSort) -> &'static str {
    match sort {
        HostSort::Name => "name COLLATE \"C\"",
        HostSort::LastSeen => "last_seen DESC, name COLLATE \"C\"",
        HostSort::Connections => "conn_count DESC, name COLLATE \"C\"",
        HostSort::BytesOut => "bytes_out DESC, name COLLATE \"C\"",
    }
}

pub async fn list_hosts(c: Arc<Client>, m: String, q: HostQuery) -> Result<Page<Host>> {
    let (filter, mut values) = host_filter(m, &q);
    let total: i64 = c
        .query_one(
            &format!("SELECT count(*) FROM hosts WHERE {filter}"),
            &refs(&values),
        )
        .await
        .map_err(|e| backend("count hosts", e))?
        .get(0);
    let limit = q.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
    values.push(Box::new(limit));
    values.push(Box::new(int(q.offset as u64)));
    let n = values.len();
    let rows = c
        .query(
            &format!(
                "SELECT {HOST_COLUMNS} FROM hosts WHERE {filter} ORDER BY {} LIMIT ${} OFFSET ${n}",
                host_order(q.sort),
                n - 1
            ),
            &refs(&values),
        )
        .await
        .map_err(|e| backend("list hosts", e))?;
    Ok(Page {
        items: rows.iter().map(host).collect(),
        total: Some(uint(total)),
    })
}

pub async fn process_hosts(
    c: Arc<Client>,
    m: String,
    process: Option<String>,
) -> Result<Vec<ProcessHost>> {
    let rows = c
        .query(
            "SELECT process, host, first_seen, last_seen, conn_count, req_count, bytes_out
             FROM process_hosts WHERE machine = $1 AND ($2::text IS NULL OR process = $2)
             ORDER BY process COLLATE \"C\", host COLLATE \"C\"",
            &[&m, &process],
        )
        .await
        .map_err(|e| backend("process hosts", e))?;
    Ok(rows
        .iter()
        .map(|r| ProcessHost {
            process: r.get(0),
            host: r.get(1),
            first_seen: r.get(2),
            last_seen: r.get(3),
            conn_count: uint(r.get(4)),
            req_count: uint(r.get(5)),
            bytes_out: uint(r.get(6)),
        })
        .collect())
}

pub async fn host_hours(
    c: Arc<Client>,
    m: String,
    host: String,
    since: SystemTime,
) -> Result<Vec<HostHour>> {
    // An empty host: every host's buckets added up per hour (SUM of BIGINT is NUMERIC, so cast
    // back).
    let sql = if host.is_empty() {
        "SELECT $2::TEXT, hour, SUM(conn_count)::BIGINT, SUM(req_count)::BIGINT,
                SUM(bytes_out)::BIGINT
         FROM host_hours WHERE machine = $1 AND hour >= $3 GROUP BY hour ORDER BY hour"
    } else {
        "SELECT host, hour, conn_count, req_count, bytes_out FROM host_hours
         WHERE machine = $1 AND host = $2 AND hour >= $3 ORDER BY hour"
    };
    let rows = c
        .query(sql, &[&m, &host, &hour_of(since)])
        .await
        .map_err(|e| backend("host hours", e))?;
    Ok(rows
        .iter()
        .map(|r| HostHour {
            host: r.get(0),
            hour: r.get(1),
            conn_count: uint(r.get(2)),
            req_count: uint(r.get(3)),
            bytes_out: uint(r.get(4)),
        })
        .collect())
}

pub async fn rows_hours(
    c: Arc<Client>,
    m: String,
    of: HoursOf,
    names: Vec<String>,
    since: SystemTime,
) -> Result<Vec<HostHour>> {
    let sql = match of {
        HoursOf::Hosts => {
            "SELECT host, hour, conn_count, req_count, bytes_out FROM host_hours
             WHERE machine = $1 AND host = ANY($2::text[]) AND hour >= $3
             ORDER BY host COLLATE \"C\", hour"
        }
        HoursOf::Processes => {
            "SELECT process, hour, conn_count, req_count, bytes_out FROM process_hours
             WHERE machine = $1 AND process = ANY($2::text[]) AND hour >= $3
             ORDER BY process COLLATE \"C\", hour"
        }
    };
    let rows = c
        .query(sql, &[&m, &names, &hour_of(since)])
        .await
        .map_err(|e| backend("hours of several rows", e))?;
    Ok(rows
        .iter()
        .map(|r| HostHour {
            host: r.get(0),
            hour: r.get(1),
            conn_count: uint(r.get(2)),
            req_count: uint(r.get(3)),
            bytes_out: uint(r.get(4)),
        })
        .collect())
}

pub async fn prune_host_hours(c: Arc<Client>, m: String, before: SystemTime) -> Result<u64> {
    let row = c
        .query_one(
            "WITH h AS (DELETE FROM host_hours WHERE machine = $1 AND hour < $2 RETURNING 1),
                  p AS (DELETE FROM process_hours WHERE machine = $1 AND hour < $2 RETURNING 1)
             SELECT (SELECT count(*) FROM h) + (SELECT count(*) FROM p)",
            &[&m, &hour_of(before)],
        )
        .await
        .map_err(|e| backend("prune host hours", e))?;
    Ok(uint(row.get(0)))
}

pub async fn baseline(c: Arc<Client>, m: String, profile: String) -> Result<Baseline> {
    let rows = c
        .query(
            "SELECT host, source, added_at FROM baseline_entries
             WHERE machine = $1 AND profile = $2 ORDER BY host COLLATE \"C\"",
            &[&m, &profile],
        )
        .await
        .map_err(|e| backend("baseline", e))?;
    let entries = rows
        .iter()
        .map(|r| BaselineEntry {
            host: r.get(0),
            source: if r.get::<_, &str>(1) == "manual" {
                EntrySource::Manual
            } else {
                EntrySource::Learned
            },
            added_at: r.get(2),
        })
        .collect();
    Ok(Baseline { profile, entries })
}

/// Adding a host that is already listed keeps the first entry.
pub async fn add_to_baseline(
    c: Arc<Client>,
    m: String,
    profile: String,
    e: BaselineEntry,
) -> Result<()> {
    let source = match e.source {
        EntrySource::Learned => "learned",
        EntrySource::Manual => "manual",
    };
    c.execute(
        "INSERT INTO baseline_entries (machine, profile, host, source, added_at)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (machine, profile, host) DO NOTHING",
        &[&m, &profile, &e.host, &source, &ms(e.added_at)],
    )
    .await
    .map(drop)
    .map_err(|e| backend("add to baseline", e))
}

pub async fn remove_from_baseline(
    c: Arc<Client>,
    m: String,
    profile: String,
    host: String,
) -> Result<bool> {
    let n = c
        .execute(
            "DELETE FROM baseline_entries WHERE machine = $1 AND profile = $2 AND host = $3",
            &[&m, &profile, &host],
        )
        .await
        .map_err(|e| backend("remove from baseline", e))?;
    Ok(n > 0)
}

pub async fn put_alert_state(c: Arc<Client>, m: String, s: AlertState) -> Result<()> {
    c.execute(
        "INSERT INTO alert_state (machine, key, last_alerted, acknowledged, muted_until)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (machine, key) DO UPDATE SET
             last_alerted = excluded.last_alerted, acknowledged = excluded.acknowledged,
             muted_until = excluded.muted_until",
        &[
            &m,
            &s.key,
            &ms(s.last_alerted),
            &s.acknowledged,
            &s.muted_until.map(ms),
        ],
    )
    .await
    .map(drop)
    .map_err(|e| backend("put alert state", e))
}

fn alert_state(r: &Row) -> AlertState {
    AlertState {
        key: r.get(0),
        last_alerted: r.get(1),
        acknowledged: r.get(2),
        muted_until: r.get(3),
    }
}

pub async fn get_alert_state(c: Arc<Client>, m: String, key: String) -> Result<Option<AlertState>> {
    let row = c
        .query_opt(
            "SELECT key, last_alerted, acknowledged, muted_until FROM alert_state
             WHERE machine = $1 AND key = $2",
            &[&m, &key],
        )
        .await
        .map_err(|e| backend("get alert state", e))?;
    Ok(row.as_ref().map(alert_state))
}

pub async fn alert_states(c: Arc<Client>, m: String) -> Result<Vec<AlertState>> {
    let rows = c
        .query(
            "SELECT key, last_alerted, acknowledged, muted_until FROM alert_state
             WHERE machine = $1 ORDER BY key COLLATE \"C\"",
            &[&m],
        )
        .await
        .map_err(|e| backend("alert states", e))?;
    Ok(rows.iter().map(alert_state).collect())
}

pub async fn module_state(c: Arc<Client>, m: String, module: String) -> Result<ModuleState> {
    let rows = c
        .query(
            "SELECT key, value FROM module_state WHERE machine = $1 AND module = $2",
            &[&m, &module],
        )
        .await
        .map_err(|e| backend("module state", e))?;
    let mut state = ModuleState::new();
    for r in rows {
        state.insert(r.get(0), r.get(1));
    }
    Ok(state)
}

pub async fn put_module_state(
    c: Arc<Client>,
    m: String,
    module: String,
    key: String,
    value: serde_json::Value,
    now: SystemTime,
) -> Result<()> {
    c.execute(
        "INSERT INTO module_state (machine, module, key, value, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (machine, module, key) DO UPDATE SET
             value = excluded.value, updated_at = excluded.updated_at",
        &[&m, &module, &key, &value, &ms(now)],
    )
    .await
    .map(drop)
    .map_err(|e| backend("put module state", e))
}

/// The error for a state store without a machine name (scribed always passes one).
pub fn no_machine() -> StorageError {
    StorageError::Config(
        "postgres: the state store needs option 'machine' (scribed sets it from [daemon] machine)"
            .into(),
    )
}
