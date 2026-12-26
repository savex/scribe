//! Deleting history ([`scribe_storage_api::prune`]) in SQL. One database may hold many computers'
//! history: each deletes its own records, and those from before records named their computer.

use scribe_storage_api::codec::{from_millis, to_millis};
use scribe_storage_api::{Prune, Pruned, RecordFilter};
use std::time::SystemTime;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Error};

type Args = Vec<Box<dyn ToSql + Sync + Send>>;

fn arg(args: &mut Args, value: impl ToSql + Sync + Send + 'static) -> String {
    args.push(Box::new(value));
    format!("${}", args.len())
}

fn time(args: &mut Args, t: SystemTime) -> String {
    format!("{}::timestamptz", arg(args, from_millis(to_millis(t))))
}

/// `%` and `_` as themselves in an `ILIKE … ESCAPE '!'`.
fn like(text: &str) -> String {
    text.replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_")
}

const HOST: &str = "lower(coalesce(host, payload->>'dst_ip'))";
const PROGRAM: &str = "(payload->>'process_path')";

/// A row of `events` matches `f` (never NULL).
fn matches(f: &RecordFilter, prune: &Prune, args: &mut Args) -> String {
    let mut parts = vec!["kind <> 'audit'".to_owned()];
    if let Some(p) = &f.program {
        let whole = arg(args, p.clone());
        let unix = arg(args, format!("%/{}", like(p)));
        let windows = arg(args, format!("%\\{}", like(p)));
        parts.push(format!(
            "({PROGRAM} = {whole}::text OR {PROGRAM} ILIKE {unix}::text ESCAPE '!'
              OR {PROGRAM} ILIKE {windows}::text ESCAPE '!')"
        ));
    }
    if let Some(h) = &f.host {
        let whole = arg(args, h.clone());
        let below = arg(args, format!("%.{}", like(h)));
        parts.push(format!(
            "({HOST} = {whole}::text OR {HOST} LIKE {below}::text ESCAPE '!')"
        ));
    }
    if let Some(p) = f.port {
        let p = arg(args, p.to_string());
        parts.push(format!("payload->>'dst_port' = {p}::text"));
    }
    if let Some(range) = f.address {
        let range = arg(args, range.to_string());
        // Only these kinds are sure to hold an address there: the cast would fail on others.
        parts.push(format!(
            "CASE WHEN kind IN ('flow', 'alert')
                  THEN (payload->>'dst_ip')::inet <<= network({range}::text::inet)
                  ELSE false END"
        ));
    }
    if let Some(t) = f.conn_type {
        let t = arg(args, t.id());
        parts.push(format!("payload->>'conn_type' = {t}::text"));
    }
    if f.alerted {
        let hosts = arg(args, prune.known.alerted.clone());
        parts.push(format!("{HOST} = ANY({hosts}::text[])"));
    }
    if f.new_host {
        let hosts = arg(args, prune.known.baseline.clone());
        parts.push(format!("{HOST} <> ALL({hosts}::text[])"));
    }
    format!("coalesce({}, false)", parts.join(" AND "))
}

fn own(machine: &Option<String>, args: &mut Args) -> String {
    let machine = arg(args, machine.clone());
    format!("(machine IS NULL OR machine = {machine}::text)")
}

fn events_filter(p: &Prune, machine: &Option<String>, protect: bool, args: &mut Args) -> String {
    let mut times = Vec::new();
    for (kinds, cutoff) in [
        ("kind = 'alert'", p.alerts),
        ("kind = 'audit'", p.audit),
        ("kind NOT IN ('alert', 'audit')", p.history),
    ] {
        if let Some(t) = cutoff {
            times.push(format!("({kinds} AND ts < {})", time(args, t)));
        }
    }
    let Some(latest) = p.latest() else {
        return "false".into();
    };
    // On its own, so the index on `ts` is used.
    let mut sql = format!(
        "ts < {} AND ({}) AND {}",
        time(args, latest),
        times.join(" OR "),
        own(machine, args)
    );
    if let Some(only) = &p.only {
        sql += &format!(" AND {}", matches(only, p, args));
    }
    if protect {
        for (f, since) in &p.keep {
            let mut held = matches(f, p, args);
            if let Some(t) = since {
                held += &format!(" AND ts >= {}", time(args, *t));
            }
            sql += &format!(" AND NOT ({held})");
        }
    }
    sql
}

fn refs(args: &Args) -> Vec<&(dyn ToSql + Sync)> {
    args.iter()
        .map(|a| a.as_ref() as &(dyn ToSql + Sync))
        .collect()
}

pub(crate) async fn prune(
    client: &Client,
    p: &Prune,
    machine: Option<String>,
) -> Result<Pruned, Error> {
    let mut out = Pruned::default();
    if p.latest().is_none() {
        return Ok(out);
    }
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    let mut args = Args::new();
    let gone = events_filter(p, &machine, true, &mut args);
    let counted = client
        .query(
            &format!("SELECT kind, count(*) FROM events WHERE {gone} GROUP BY kind"),
            &refs(&args),
        )
        .await?;
    for r in counted {
        out.removed.insert(r.get(0), count(r.get(1)));
    }
    let chained = client
        .query(
            &format!(
                "SELECT (payload->>'seq')::int8 FROM events
                 WHERE kind IN ('alert', 'audit') AND {gone}"
            ),
            &refs(&args),
        )
        .await?;
    out.chained = chained
        .iter()
        .filter_map(|r| r.get::<_, Option<i64>>(0).map(count))
        .collect();
    if !p.keep.is_empty() {
        let mut args = Args::new();
        let picked = events_filter(p, &machine, false, &mut args);
        let all: i64 = client
            .query_one(
                &format!("SELECT count(*) FROM events WHERE {picked}"),
                &refs(&args),
            )
            .await?
            .get(0);
        out.kept = count(all).saturating_sub(out.total());
    }
    // Metric samples past their time; a filter never picks any.
    let mut metric_args = Args::new();
    let old_metrics = match (p.history, &p.only) {
        (Some(t), None) => Some(format!(
            "ts < {} AND {}",
            time(&mut metric_args, t),
            own(&machine, &mut metric_args)
        )),
        _ => None,
    };
    if let Some(old) = &old_metrics {
        let n: i64 = client
            .query_one(
                &format!("SELECT count(*) FROM metrics WHERE {old}"),
                &refs(&metric_args),
            )
            .await?
            .get(0);
        if n > 0 {
            out.removed.insert("metric".into(), count(n));
        }
    }
    if !p.dry_run {
        client
            .execute(&format!("DELETE FROM events WHERE {gone}"), &refs(&args))
            .await?;
        if let Some(old) = &old_metrics {
            client
                .execute(
                    &format!("DELETE FROM metrics WHERE {old}"),
                    &refs(&metric_args),
                )
                .await?;
        }
    }
    Ok(out)
}
