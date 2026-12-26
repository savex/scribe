//! Deleting history ([`scribe_storage_api::prune`]) in SQL, and giving the space back.

use rusqlite::functions::FunctionFlags;
use rusqlite::types::ToSql;
use rusqlite::{params_from_iter, Connection};
use scribe_storage_api::codec::{from_millis, to_millis};
use scribe_storage_api::{IpRange, Prune, Pruned, RecordFilter, SinkUsage};
use std::time::SystemTime;

/// Databases up to this size are rewritten once by themselves so that they can shrink; larger
/// ones only when asked (`scribe storage prune --compact`), since nothing is written meanwhile.
const REWRITE_MAX: u64 = 512 << 20;
/// `PRAGMA auto_vacuum`: free pages go back to the disk when asked.
const INCREMENTAL: i64 = 2;

type Args = Vec<Box<dyn ToSql>>;

/// `scribe_in_range(ip, range)`, for address filters.
pub(crate) fn add_functions(c: &Connection) -> rusqlite::Result<()> {
    c.create_scalar_function(
        "scribe_in_range",
        2,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let ip: Option<String> = ctx.get(0)?;
            let range: String = ctx.get(1)?;
            Ok(match (ip.and_then(|ip| ip.parse().ok()), range.parse()) {
                (Some(ip), Ok(range)) => IpRange::contains(&range, ip),
                _ => false,
            })
        },
    )
}

fn arg(args: &mut Args, value: impl ToSql + 'static) -> String {
    args.push(Box::new(value));
    format!("?{}", args.len())
}

/// `%` and `_` as themselves in a `LIKE … ESCAPE '!'`.
fn like(text: &str) -> String {
    text.replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

const HOST: &str = "lower(coalesce(host, json_extract(payload, '$.dst_ip')))";
const PROGRAM: &str = "json_extract(payload, '$.process_path')";

/// A row of `events` matches `f` (never NULL).
fn matches(f: &RecordFilter, prune: &Prune, args: &mut Args) -> String {
    let mut parts = vec!["kind <> 'audit'".to_owned()];
    if let Some(p) = &f.program {
        let whole = arg(args, p.clone());
        let unix = arg(args, format!("%/{}", like(p)));
        let windows = arg(args, format!("%\\{}", like(p)));
        parts.push(format!(
            "({PROGRAM} = {whole} OR {PROGRAM} LIKE {unix} ESCAPE '!'
              OR {PROGRAM} LIKE {windows} ESCAPE '!')"
        ));
    }
    if let Some(h) = &f.host {
        let whole = arg(args, h.clone());
        let below = arg(args, format!("%.{}", like(h)));
        parts.push(format!(
            "({HOST} = {whole} OR {HOST} LIKE {below} ESCAPE '!')"
        ));
    }
    if let Some(p) = f.port {
        let p = arg(args, p);
        parts.push(format!("json_extract(payload, '$.dst_port') = {p}"));
    }
    if let Some(range) = f.address {
        let range = arg(args, range.to_string());
        parts.push(format!(
            "kind IN ('flow', 'alert')
             AND scribe_in_range(json_extract(payload, '$.dst_ip'), {range})"
        ));
    }
    if let Some(t) = f.conn_type {
        let t = arg(args, t.id());
        parts.push(format!("json_extract(payload, '$.conn_type') = {t}"));
    }
    let list = |hosts: &[String]| serde_json::to_string(hosts).expect("strings");
    if f.alerted {
        let hosts = arg(args, list(&prune.known.alerted));
        parts.push(format!("{HOST} IN (SELECT value FROM json_each({hosts}))"));
    }
    if f.new_host {
        let hosts = arg(args, list(&prune.known.baseline));
        parts.push(format!(
            "{HOST} NOT IN (SELECT value FROM json_each({hosts}))"
        ));
    }
    format!("coalesce({}, 0)", parts.join(" AND "))
}

/// Rows of `events` past their time and picked; with `protect` without those a rule keeps.
fn events_filter(p: &Prune, protect: bool, args: &mut Args) -> String {
    let mut times = Vec::new();
    for (kinds, cutoff) in [
        ("kind = 'alert'", p.alerts),
        ("kind = 'audit'", p.audit),
        ("kind NOT IN ('alert', 'audit')", p.history),
    ] {
        if let Some(t) = cutoff {
            let t = arg(args, to_millis(t));
            times.push(format!("({kinds} AND ts < {t})"));
        }
    }
    let Some(latest) = p.latest() else {
        return "0".into();
    };
    // On its own, so the index on `ts` is used.
    let latest = arg(args, to_millis(latest));
    let mut sql = format!("ts < {latest} AND ({})", times.join(" OR "));
    if let Some(only) = &p.only {
        sql += &format!(" AND {}", matches(only, p, args));
    }
    if protect {
        for (f, since) in &p.keep {
            let mut held = matches(f, p, args);
            if let Some(t) = since {
                let t = arg(args, to_millis(*t));
                held += &format!(" AND ts >= {t}");
            }
            sql += &format!(" AND NOT ({held})");
        }
    }
    sql
}

/// Metric samples past their time; a filter never picks any.
fn metrics_filter(p: &Prune, args: &mut Args) -> String {
    match (p.history, &p.only) {
        (Some(t), None) => format!("ts < {}", arg(args, to_millis(t))),
        _ => "0".into(),
    }
}

pub(crate) fn prune(c: &mut Connection, p: &Prune) -> rusqlite::Result<Pruned> {
    let tx = c.transaction()?;
    let mut out = Pruned::default();
    let count = |n: i64| u64::try_from(n).unwrap_or(0);

    let mut args = Args::new();
    let gone = events_filter(p, true, &mut args);
    {
        let mut stmt = tx.prepare(&format!(
            "SELECT kind, count(*) FROM events WHERE {gone} GROUP BY kind"
        ))?;
        let mut rows = stmt.query(params_from_iter(args.iter()))?;
        while let Some(r) = rows.next()? {
            out.removed.insert(r.get(0)?, count(r.get(1)?));
        }
        let mut stmt = tx.prepare(&format!(
            "SELECT json_extract(payload, '$.seq') FROM events
             WHERE kind IN ('alert', 'audit') AND {gone}"
        ))?;
        let mut rows = stmt.query(params_from_iter(args.iter()))?;
        while let Some(r) = rows.next()? {
            out.chained.extend(r.get::<_, Option<i64>>(0)?.map(count));
        }
    }
    if !p.keep.is_empty() {
        let mut args = Args::new();
        let picked = events_filter(p, false, &mut args);
        let all: i64 = tx.query_row(
            &format!("SELECT count(*) FROM events WHERE {picked}"),
            params_from_iter(args.iter()),
            |r| r.get(0),
        )?;
        out.kept = count(all).saturating_sub(out.total());
    }
    let mut metric_args = Args::new();
    let old_metrics = metrics_filter(p, &mut metric_args);
    let n: i64 = tx.query_row(
        &format!("SELECT count(*) FROM metrics WHERE {old_metrics}"),
        params_from_iter(metric_args.iter()),
        |r| r.get(0),
    )?;
    if n > 0 {
        out.removed.insert("metric".into(), count(n));
    }
    if !p.dry_run {
        tx.execute(
            &format!("DELETE FROM events WHERE {gone}"),
            params_from_iter(args.iter()),
        )?;
        tx.execute(
            &format!("DELETE FROM metrics WHERE {old_metrics}"),
            params_from_iter(metric_args.iter()),
        )?;
    }
    tx.commit()?;
    Ok(out)
}

pub(crate) fn nth_oldest(
    c: &Connection,
    p: &Prune,
    n: u64,
) -> rusqlite::Result<Option<SystemTime>> {
    let mut args = Args::new();
    let events = events_filter(p, true, &mut args);
    let metrics = metrics_filter(p, &mut args);
    let limit = arg(
        &mut args,
        i64::try_from(n).unwrap_or(i64::MAX).saturating_add(1),
    );
    let ts: Option<i64> = c.query_row(
        &format!(
            "SELECT max(ts) FROM (
               SELECT ts FROM events WHERE {events}
               UNION ALL SELECT ts FROM metrics WHERE {metrics}
               ORDER BY ts LIMIT {limit})"
        ),
        params_from_iter(args.iter()),
        |r| r.get(0),
    )?;
    Ok(ts.map(from_millis))
}

fn pragma(c: &Connection, name: &str) -> rusqlite::Result<i64> {
    c.pragma_query_value(None, name, |r| r.get(0))
}

pub(crate) fn usage(c: &Connection) -> rusqlite::Result<SinkUsage> {
    let bytes = |pages: i64, size: i64| u64::try_from(pages * size).unwrap_or(0);
    let (pages, free, size) = (
        pragma(c, "page_count")?,
        pragma(c, "freelist_count")?,
        pragma(c, "page_size")?,
    );
    let mut out = SinkUsage {
        bytes: bytes(pages - free, size),
        file_bytes: bytes(pages, size),
        ..SinkUsage::default()
    };
    let mut stmt = c.prepare(
        "SELECT kind, count(*) FROM events GROUP BY kind
         UNION ALL SELECT 'metric', count(*) FROM metrics",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let n = u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0);
        if n > 0 {
            out.records.insert(r.get(0)?, n);
        }
    }
    let oldest: Option<i64> = c.query_row(
        "SELECT min(ts) FROM (SELECT min(ts) AS ts FROM events
                              UNION ALL SELECT min(ts) FROM metrics)",
        [],
        |r| r.get(0),
    )?;
    out.oldest = oldest.map(from_millis);
    Ok(out)
}

/// Gives free pages back. A database made before scribe did this is rewritten once.
pub(crate) fn compact(c: &Connection, full: bool) -> rusqlite::Result<u64> {
    let size = pragma(c, "page_size")?;
    let before = pragma(c, "page_count")?;
    if pragma(c, "auto_vacuum")? == INCREMENTAL {
        let mut stmt = c.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    } else if full || u64::try_from(before * size).unwrap_or(0) <= REWRITE_MAX {
        c.pragma_update(None, "auto_vacuum", INCREMENTAL)?;
        c.execute_batch("VACUUM")?;
    } else {
        return Ok(0);
    }
    // In WAL mode the file shrinks at the checkpoint; a reader at work only delays it.
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    let after = pragma(c, "page_count")?;
    Ok(u64::try_from((before - after).max(0) * size).unwrap_or(0))
}
