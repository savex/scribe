//! Event sink: rows in `events` (flow, alert, audit, module records) and `metrics`, in the layout of
//! [`scribe_storage_api::codec`]. A batch is one transaction.

use rusqlite::types::ToSql;
use rusqlite::{params, params_from_iter, Connection};
use scribe_storage_api::codec::{decode, encode, from_millis, to_millis, Row};
use std::time::SystemTime;

use scribe_core::MetricSample;
use scribe_storage_api::{
    EventKind, EventQuery, MetricQuery, MetricSeries, Page, StorageError, StoredEvent,
    SCHEMA_VERSION,
};
use serde_json::Value;

/// Delete events and metric samples older than `cutoff` (epoch ms) in one transaction.
pub(crate) fn delete_before(c: &mut Connection, cutoff: i64) -> rusqlite::Result<u64> {
    let tx = c.transaction()?;
    let events = tx.execute("DELETE FROM events WHERE ts < ?1", [cutoff])?;
    let metrics = tx.execute("DELETE FROM metrics WHERE ts < ?1", [cutoff])?;
    tx.commit()?;
    Ok((events + metrics) as u64)
}

/// `machine` goes into every row (schema v5); `None` leaves it NULL.
pub(crate) fn write_batch(
    c: &mut Connection,
    batch: &[StoredEvent],
    machine: Option<&str>,
) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    {
        let mut event = tx.prepare_cached(
            "INSERT INTO events (ts, kind, module, host, schema_version, payload, machine)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        let mut metric = tx.prepare_cached(
            "INSERT INTO metrics (ts, module, name, labels, value, machine)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for e in batch {
            let row = encode(e);
            if let StoredEvent::Metric(m) = e {
                let labels = serde_json::to_string(&m.labels).expect("string map");
                metric.execute(params![
                    to_millis(m.ts),
                    m.module.as_ref(),
                    m.name.as_ref(),
                    labels,
                    m.value,
                    machine
                ])?;
            } else {
                event.execute(params![
                    to_millis(row.ts),
                    row.kind,
                    row.module,
                    row.host,
                    row.schema,
                    row.payload.to_string(),
                    machine
                ])?;
            }
        }
    }
    tx.commit()
}

/// Events and metric samples matching `q`, oldest first (by time, then events before metrics,
/// then insertion order), with the total count.
pub(crate) fn query(c: &Connection, q: &EventQuery) -> Result<Page<StoredEvent>, StorageError> {
    let wants = |k: &EventKind| q.kinds.is_empty() || q.kinds.contains(k);
    let event_kinds: Vec<&str> = q
        .kinds
        .iter()
        .filter(|k| **k != EventKind::Metric)
        .map(EventKind::name)
        .collect();
    let with_events = q.kinds.is_empty() || !event_kinds.is_empty();
    let with_metrics = wants(&EventKind::Metric);

    let mut args: Vec<Box<dyn ToSql>> = Vec::new();
    let time_filter = |args: &mut Vec<Box<dyn ToSql>>| {
        let mut parts = Vec::new();
        if let Some(t) = q.since {
            args.push(Box::new(to_millis(t)));
            parts.push(format!("ts >= ?{}", args.len()));
        }
        if let Some(t) = q.until {
            args.push(Box::new(to_millis(t)));
            parts.push(format!("ts < ?{}", args.len()));
        }
        parts
    };

    let mut selects = Vec::new();
    if with_events {
        let mut filter = time_filter(&mut args);
        if !q.kinds.is_empty() {
            let marks: Vec<String> = event_kinds
                .iter()
                .map(|k| {
                    args.push(Box::new(k.to_string()));
                    format!("?{}", args.len())
                })
                .collect();
            filter.push(format!("kind IN ({})", marks.join(", ")));
        }
        selects.push(format!(
            "SELECT ts, kind, module, host, schema_version, payload, 0 AS src, id FROM events{}",
            where_clause(&filter)
        ));
    }
    if with_metrics {
        let filter = time_filter(&mut args);
        selects.push(format!(
            "SELECT ts, 'metric', module, NULL, {SCHEMA_VERSION},
                    json_object('name', name, 'labels', json(labels), 'value', value), 1 AS src, id
             FROM metrics{}",
            where_clause(&filter)
        ));
    }
    if selects.is_empty() {
        return Ok(Page {
            items: Vec::new(),
            total: Some(0),
        });
    }
    let union = selects.join(" UNION ALL ");

    let backend = StorageError::backend;
    let total: i64 = c
        .query_row(
            &format!("SELECT count(*) FROM ({union})"),
            params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(backend)?;

    let limit = q.limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX));
    let offset = i64::try_from(q.offset).unwrap_or(i64::MAX);
    args.push(Box::new(limit));
    args.push(Box::new(offset));
    let sql = format!(
        "SELECT * FROM ({union}) ORDER BY ts, src, id LIMIT ?{} OFFSET ?{}",
        args.len() - 1,
        args.len()
    );
    let mut stmt = c.prepare(&sql).map_err(backend)?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |r| {
            let payload: String = r.get(5)?;
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, u32>(4)?,
                payload,
            ))
        })
        .map_err(backend)?;
    let mut items = Vec::new();
    for row in rows {
        let (ts, kind, module, host, schema, payload) = row.map_err(backend)?;
        let payload: Value = serde_json::from_str(&payload)
            .map_err(|e| StorageError::Data(format!("{kind} record payload: {e}")))?;
        items.push(decode(Row {
            ts: from_millis(ts),
            kind,
            module,
            host,
            schema,
            payload,
        })?);
    }
    Ok(Page {
        items,
        total: u64::try_from(total).ok(),
    })
}

fn where_clause(parts: &[String]) -> String {
    if parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", parts.join(" AND "))
    }
}

/// A label key as a JSON path (`$."key"`); keys with quotes or backslashes match nothing.
pub(crate) fn label_path(key: &str) -> Option<String> {
    (!key.contains(['"', '\\'])).then(|| format!("$.\"{key}\""))
}

/// Samples of one metric, the newest `limit` oldest first, with the count of all that match.
pub(crate) fn metrics(c: &Connection, q: &MetricQuery) -> Result<Page<MetricSample>, StorageError> {
    let mut args: Vec<Box<dyn ToSql>> = vec![Box::new(q.name.clone())];
    let mut filter = vec!["name = ?1".to_owned()];
    if let Some(t) = q.since {
        args.push(Box::new(to_millis(t)));
        filter.push(format!("ts >= ?{}", args.len()));
    }
    if let Some(t) = q.until {
        args.push(Box::new(to_millis(t)));
        filter.push(format!("ts < ?{}", args.len()));
    }
    for (k, v) in &q.labels {
        let Some(path) = label_path(k) else {
            return Ok(Page {
                items: Vec::new(),
                total: Some(0),
            });
        };
        args.push(Box::new(path));
        args.push(Box::new(v.clone()));
        filter.push(format!(
            "json_extract(labels, ?{}) = ?{}",
            args.len() - 1,
            args.len()
        ));
    }
    let filter = where_clause(&filter);
    let backend = StorageError::backend;
    let total: i64 = c
        .query_row(
            &format!("SELECT count(*) FROM metrics{filter}"),
            params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(backend)?;
    args.push(Box::new(
        q.limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX)),
    ));
    let sql = format!(
        "SELECT ts, module, name, labels, value FROM
           (SELECT id, ts, module, name, labels, value FROM metrics{filter}
            ORDER BY ts DESC, id DESC LIMIT ?{})
         ORDER BY ts, id",
        args.len()
    );
    let mut stmt = c.prepare(&sql).map_err(backend)?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, f64>(4)?,
            ))
        })
        .map_err(backend)?;
    let mut items = Vec::new();
    for row in rows {
        let (ts, module, name, labels, value) = row.map_err(backend)?;
        items.push(MetricSample {
            ts: from_millis(ts),
            module: module.into(),
            name: name.into(),
            labels: serde_json::from_str(&labels)
                .map_err(|e| StorageError::Data(format!("metric labels: {e}")))?,
            value,
        });
    }
    Ok(Page {
        items,
        total: u64::try_from(total).ok(),
    })
}

/// The distinct series with samples from `since` on whose name starts with `prefix`.
pub(crate) fn metric_series(
    c: &Connection,
    prefix: &str,
    since: Option<SystemTime>,
    limit: usize,
) -> Result<Vec<MetricSeries>, StorageError> {
    let backend = StorageError::backend;
    let mut stmt = c
        .prepare(
            "SELECT name, labels, count(*), min(ts), max(ts) FROM metrics
             WHERE substr(name, 1, length(?1)) = ?1 AND (?2 IS NULL OR ts >= ?2)
             GROUP BY name, labels ORDER BY name, labels LIMIT ?3",
        )
        .map_err(backend)?;
    let since = since.map(to_millis);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(params![prefix, since, limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })
        .map_err(backend)?;
    let mut out = Vec::new();
    for row in rows {
        let (name, labels, samples, first, last) = row.map_err(backend)?;
        out.push(MetricSeries {
            name,
            labels: serde_json::from_str(&labels)
                .map_err(|e| StorageError::Data(format!("metric labels: {e}")))?,
            samples: u64::try_from(samples).unwrap_or(0),
            first: from_millis(first),
            last: from_millis(last),
        });
    }
    Ok(out)
}
