//! The Postgres event sink (plan option 12C): flow, alert, audit, module and metric records for
//! a fleet-wide history (UC-9).
//!
//! A worker thread owns the connection and runs a small tokio runtime of its own, so the sink
//! works under scribed's runtime and under the conformance suite's plain `block_on` alike; the
//! storage manager's writer task, spool and retention sit in front of it as for any sink. A lost
//! connection is opened again on the next request.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime};

use scribe_core::MetricSample;
use scribe_storage_api::codec::{decode, encode, from_millis, to_millis, Row};
use scribe_storage_api::{
    EventKind, EventQuery, Health, MetricQuery, MetricSeries, Page, Result, StorageError,
    StoredEvent, SCHEMA_VERSION,
};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::Client;

use crate::conn::{describe, Settings};
use crate::{KIND, MIGRATIONS};

/// Serialises scribed processes that migrate the same database.
const MIGRATION_LOCK: i64 = 0x7363_7269_6265; // "scribe"
/// Longest wait for the health check.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

enum Request {
    Migrate(oneshot::Sender<Result<()>>),
    Write(Vec<StoredEvent>, oneshot::Sender<Result<()>>),
    Query(EventQuery, oneshot::Sender<Result<Page<StoredEvent>>>),
    DeleteBefore(SystemTime, oneshot::Sender<Result<u64>>),
    Health(oneshot::Sender<Health>),
    /// Any other work on the connection (the state store's queries).
    Call(Job),
}

/// Work run on the worker thread with the open connection, or the error opening it; it sends
/// its own reply.
type Job = Box<dyn FnOnce(Result<Arc<Client>>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

pub(crate) fn backend(context: &str, e: tokio_postgres::Error) -> StorageError {
    StorageError::Backend(format!("{KIND}: {context}: {}", describe(&e)).into())
}

/// What the account may do besides `INSERT`, learnt at `migrate`. A writer role set up with
/// `packaging/postgres/roles.sql` may only insert (specs 12.1.1): then retention is the
/// server's job and history is read from another sink. Until known, both are assumed.
#[derive(Debug)]
pub struct Rights {
    read: AtomicBool,
    delete: AtomicBool,
}

impl Default for Rights {
    fn default() -> Self {
        Self {
            read: AtomicBool::new(true),
            delete: AtomicBool::new(true),
        }
    }
}

impl Rights {
    pub fn read(&self) -> bool {
        self.read.load(Ordering::Relaxed)
    }

    pub fn delete(&self) -> bool {
        self.delete.load(Ordering::Relaxed)
    }
}

/// The worker side: one connection, opened when needed.
struct Worker {
    settings: Settings,
    client: Option<Arc<Client>>,
    rights: Arc<Rights>,
    /// A `migrate` that failed (the database was away at start): run again before the next
    /// write, query or retention, so events spooled meanwhile land in up-to-date tables.
    migrate_pending: bool,
}

impl Worker {
    async fn client(&mut self) -> Result<Arc<Client>> {
        if self.client.as_ref().is_none_or(|c| c.is_closed()) {
            self.client = Some(Arc::new(self.settings.connect().await?));
        }
        Ok(self.client.clone().expect("connected above"))
    }

    async fn handle(&mut self, request: Request) {
        match request {
            Request::Migrate(reply) => {
                let result = self.migrate().await;
                self.migrate_pending = result.is_err();
                let _ = reply.send(result);
            }
            Request::Write(batch, reply) => {
                let result = match self.catch_up().await {
                    Ok(()) => self.write(&batch).await,
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
            }
            Request::Query(q, reply) => {
                let result = match self.catch_up().await {
                    Ok(()) => self.query(&q).await,
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
            }
            Request::DeleteBefore(cutoff, reply) => {
                let result = match self.catch_up().await {
                    Ok(()) => self.delete_before(cutoff).await,
                    Err(e) => Err(e),
                };
                let _ = reply.send(result);
            }
            Request::Call(job) => {
                let client = self.client().await;
                job(client).await;
            }
            Request::Health(reply) => {
                let health = match tokio::time::timeout(HEALTH_TIMEOUT, self.ping()).await {
                    Ok(Ok(())) => Health::Ok,
                    Ok(Err(e)) => Health::Down(e.to_string()),
                    Err(_) => Health::Down(format!(
                        "{KIND} {}: no answer in {}s",
                        self.settings.label,
                        HEALTH_TIMEOUT.as_secs()
                    )),
                };
                let _ = reply.send(health);
            }
        }
    }

    /// The migration that failed earlier, if any.
    async fn catch_up(&mut self) -> Result<()> {
        if self.migrate_pending {
            self.migrate().await?;
            self.migrate_pending = false;
        }
        Ok(())
    }

    async fn ping(&mut self) -> Result<()> {
        self.client()
            .await?
            .simple_query("SELECT 1")
            .await
            .map(drop)
            .map_err(|e| backend("health", e))
    }

    /// Apply the migrations the database lacks, each in its own transaction, under an advisory
    /// lock; a database newer than this scribed is refused.
    async fn migrate(&mut self) -> Result<()> {
        let label = self.settings.label.clone();
        let client = self.client().await?;
        client
            .execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK])
            .await
            .map_err(|e| backend("migration lock", e))?;
        let result = async {
            let exists: Option<String> = client
                .query_one("SELECT to_regclass('schema_migrations')::text", &[])
                .await
                .map_err(|e| backend("schema version", e))?
                .get(0);
            let current: i32 = if exists.is_some() {
                client
                    .query_one("SELECT coalesce(max(version), 0) FROM schema_migrations", &[])
                    .await
                    .map_err(|e| backend("schema version", e))?
                    .get(0)
            } else {
                0
            };
            let latest = MIGRATIONS.len() as i32;
            if current > latest {
                return Err(StorageError::Data(format!(
                    "{KIND} {label} has schema version {current}, newer than this scribed reads ({latest})"
                )));
            }
            for version in current + 1..=latest {
                let sql = MIGRATIONS[(version - 1) as usize];
                client
                    .batch_execute(&format!(
                        "BEGIN;\n{sql}\nINSERT INTO schema_migrations (version) VALUES ({version}) ON CONFLICT DO NOTHING;\nCOMMIT;"
                    ))
                    .await
                    .map_err(|e| {
                        if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) {
                            StorageError::Backend(
                                format!(
                                    "{KIND} {label}: the database has schema version {current} and \
                                     needs {latest}, but this account may not change tables; start \
                                     scribed once with the database owner's account to upgrade it"
                                )
                                .into(),
                            )
                        } else {
                            backend(&format!("migration {version}"), e)
                        }
                    })?;
            }
            let row = client
                .query_one(
                    "SELECT has_table_privilege('events', 'SELECT')
                            AND has_table_privilege('metrics', 'SELECT'),
                            has_table_privilege('events', 'DELETE')
                            AND has_table_privilege('metrics', 'DELETE')",
                    &[],
                )
                .await
                .map_err(|e| backend("account rights", e))?;
            Ok((row.get::<_, bool>(0), row.get::<_, bool>(1)))
        }
        .await;
        if result.is_err() {
            let _ = client.batch_execute("ROLLBACK").await;
        }
        let _ = client
            .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK])
            .await;
        let (read, delete) = result?;
        self.rights.read.store(read, Ordering::Relaxed);
        self.rights.delete.store(delete, Ordering::Relaxed);
        Ok(())
    }

    /// One statement for the whole batch, so it is stored entirely or not at all.
    async fn write(&mut self, batch: &[StoredEvent]) -> Result<()> {
        let (mut ts, mut kind, mut module, mut host, mut schema, mut payload) =
            (vec![], vec![], vec![], vec![], vec![], vec![]);
        let (mut m_ts, mut m_module, mut m_name, mut m_labels, mut m_value) =
            (vec![], vec![], vec![], vec![], vec![]);
        for e in batch {
            if let StoredEvent::Metric(m) = e {
                m_ts.push(from_millis(to_millis(m.ts)));
                m_module.push(m.module.to_string());
                m_name.push(m.name.to_string());
                m_labels.push(serde_json::to_value(&m.labels).expect("string map"));
                m_value.push(m.value);
            } else {
                let row = encode(e);
                // Millisecond times, as SQLite stores them, so both backends read back alike.
                ts.push(from_millis(to_millis(row.ts)));
                kind.push(row.kind);
                module.push(row.module);
                host.push(row.host);
                schema.push(row.schema as i32);
                payload.push(row.payload);
            }
        }
        let machine = self.settings.machine.clone();
        let client = self.client().await?;
        client
            .execute(
                "WITH e AS (
                     INSERT INTO events (ts, kind, module, host, schema_version, payload, machine)
                     SELECT *, $12::text FROM unnest($1::timestamptz[], $2::text[], $3::text[],
                                                     $4::text[], $5::int4[], $6::jsonb[])
                 ), m AS (
                     INSERT INTO metrics (ts, module, name, labels, value, machine)
                     SELECT *, $12::text FROM unnest($7::timestamptz[], $8::text[], $9::text[],
                                                     $10::jsonb[], $11::float8[])
                 )
                 SELECT 1",
                &[
                    &ts, &kind, &module, &host, &schema, &payload, &m_ts, &m_module, &m_name,
                    &m_labels, &m_value, &machine,
                ],
            )
            .await
            .map(drop)
            .map_err(|e| backend("write", e))
    }

    /// Events and metric samples matching `q`, oldest first (by time, then events before
    /// metrics, then insertion order), with the total count, as the SQLite sink returns them.
    async fn query(&mut self, q: &EventQuery) -> Result<Page<StoredEvent>> {
        if !self.rights.read() {
            return Err(StorageError::Unsupported(
                "postgres: this account may only insert; history is read from another sink",
            ));
        }
        let event_kinds: Vec<String> = q
            .kinds
            .iter()
            .filter(|k| **k != EventKind::Metric)
            .map(|k| k.name().to_string())
            .collect();
        let with_events = q.kinds.is_empty() || !event_kinds.is_empty();
        let with_metrics = q.kinds.is_empty() || q.kinds.contains(&EventKind::Metric);
        if !with_events && !with_metrics {
            return Ok(Page {
                items: Vec::new(),
                total: Some(0),
            });
        }
        let since = q.since.map(|t| from_millis(to_millis(t)));
        let until = q.until.map(|t| from_millis(to_millis(t)));
        let mut args: Vec<Box<dyn ToSql + Sync + Send>> = vec![Box::new(since), Box::new(until)];
        let time = "($1::timestamptz IS NULL OR ts >= $1) AND ($2::timestamptz IS NULL OR ts < $2)";
        let mut selects = Vec::new();
        if with_events {
            let mut filter = time.to_owned();
            if !q.kinds.is_empty() {
                args.push(Box::new(event_kinds));
                filter.push_str(&format!(" AND kind = ANY(${}::text[])", args.len()));
            }
            selects.push(format!(
                "SELECT ts, kind, module, host, schema_version, payload, 0 AS src, id
                 FROM events WHERE {filter}"
            ));
        }
        if with_metrics {
            selects.push(format!(
                "SELECT ts, 'metric'::text, module, NULL::text, {SCHEMA_VERSION}::int4,
                        jsonb_build_object('name', name, 'labels', labels, 'value', value), 1, id
                 FROM metrics WHERE {time}"
            ));
        }
        let union = selects.join(" UNION ALL ");
        let client = self.client().await?;
        let params: Vec<&(dyn ToSql + Sync)> = args
            .iter()
            .map(|a| a.as_ref() as &(dyn ToSql + Sync))
            .collect();
        let total: i64 = match client
            .query_one(&format!("SELECT count(*) FROM ({union}) u"), &params)
            .await
        {
            Ok(row) => row.get(0),
            Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => {
                self.rights.read.store(false, Ordering::Relaxed);
                return Err(StorageError::Unsupported(
                    "postgres: this account may only insert; history is read from another sink",
                ));
            }
            Err(e) => return Err(backend("count", e)),
        };
        let limit = q.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
        let offset = i64::try_from(q.offset).unwrap_or(i64::MAX);
        let n = args.len();
        let mut paged = params.clone();
        paged.push(&limit);
        paged.push(&offset);
        let rows = client
            .query(
                &format!(
                    "SELECT * FROM ({union}) u ORDER BY 1, 7, 8 LIMIT ${} OFFSET ${}",
                    n + 1,
                    n + 2
                ),
                &paged,
            )
            .await
            .map_err(|e| backend("query", e))?;
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            let ts: SystemTime = r.get(0);
            let schema: i32 = r.get(4);
            items.push(decode(Row {
                ts,
                kind: r.get(1),
                module: r.get(2),
                host: r.get(3),
                schema: schema as u32,
                payload: r.get::<_, Value>(5),
            })?);
        }
        Ok(Page {
            items,
            total: u64::try_from(total).ok(),
        })
    }

    async fn delete_before(&mut self, cutoff: SystemTime) -> Result<u64> {
        if !self.rights.delete() {
            // An insert-only account: the server deletes old rows (roles.sql).
            return Ok(0);
        }
        let cutoff = from_millis(to_millis(cutoff));
        let client = self.client().await?;
        let removed = client
            .query_one(
                "WITH e AS (DELETE FROM events WHERE ts < $1 RETURNING 1),
                      m AS (DELETE FROM metrics WHERE ts < $1 RETURNING 1)
                 SELECT (SELECT count(*) FROM e) + (SELECT count(*) FROM m)",
                &[&cutoff],
            )
            .await;
        let removed: i64 = match removed {
            Ok(row) => row.get(0),
            // Learnt here when `migrate` couldn't reach the database at start.
            Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => {
                self.rights.delete.store(false, Ordering::Relaxed);
                return Ok(0);
            }
            Err(e) => return Err(backend("retention", e)),
        };
        Ok(removed as u64)
    }
}

/// The caller side: requests go to the worker thread, which is started on first use and ends
/// when the sink is dropped.
pub struct Connection {
    settings: Settings,
    worker: OnceLock<mpsc::UnboundedSender<Request>>,
    rights: Arc<Rights>,
}

impl Connection {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            worker: OnceLock::new(),
            rights: Arc::default(),
        }
    }

    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    fn worker(&self) -> &mpsc::UnboundedSender<Request> {
        self.worker.get_or_init(|| {
            let (tx, mut rx) = mpsc::unbounded_channel::<Request>();
            let settings = self.settings.clone();
            let rights = self.rights.clone();
            thread::Builder::new()
                .name(format!("postgres:{}", settings.label))
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(_) => return,
                    };
                    runtime.block_on(async move {
                        let mut worker = Worker {
                            settings,
                            client: None,
                            rights,
                            migrate_pending: false,
                        };
                        while let Some(request) = rx.recv().await {
                            worker.handle(request).await;
                        }
                    });
                })
                .expect("cannot start the Postgres worker thread");
            tx
        })
    }

    async fn ask<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Request, gone: T) -> T {
        let (tx, rx) = oneshot::channel();
        if self.worker().send(make(tx)).is_err() {
            return gone;
        }
        rx.await.unwrap_or(gone)
    }

    fn stopped() -> StorageError {
        StorageError::Backend(format!("{KIND}: worker thread stopped").into())
    }

    pub async fn migrate(&self) -> Result<()> {
        self.ask(Request::Migrate, Err(Self::stopped())).await
    }

    pub async fn write(&self, batch: Vec<StoredEvent>) -> Result<()> {
        self.ask(|tx| Request::Write(batch, tx), Err(Self::stopped()))
            .await
    }

    pub async fn query(&self, q: EventQuery) -> Result<Page<StoredEvent>> {
        self.ask(|tx| Request::Query(q, tx), Err(Self::stopped()))
            .await
    }

    pub async fn delete_before(&self, cutoff: SystemTime) -> Result<u64> {
        self.ask(|tx| Request::DeleteBefore(cutoff, tx), Err(Self::stopped()))
            .await
    }

    /// Run `f` with the connection on the worker thread.
    pub async fn call<T, F, Fut>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Client>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        self.ask(
            |tx| {
                Request::Call(Box::new(move |client| {
                    Box::pin(async move {
                        let result = match client {
                            Ok(client) => f(client).await,
                            Err(e) => Err(e),
                        };
                        let _ = tx.send(result);
                    })
                }))
            },
            Err(Self::stopped()),
        )
        .await
    }

    pub async fn health(&self) -> Health {
        self.ask(
            Request::Health,
            Health::Down(format!("{KIND}: worker thread stopped")),
        )
        .await
    }
}

/// The refusal for an insert-only account.
fn insert_only() -> StorageError {
    StorageError::Unsupported(
        "postgres: this account may only insert; history is read from another sink",
    )
}

impl Connection {
    /// Samples of one metric (this computer's rows when option `machine` is set), the newest
    /// `limit` oldest first, with the count of all that match.
    pub async fn metrics(&self, q: MetricQuery) -> Result<Page<MetricSample>> {
        if !self.rights().read() {
            return Err(insert_only());
        }
        let machine = self.settings().machine.clone().filter(|m| !m.is_empty());
        self.call(move |client| async move {
            let since = q.since.map(|t| from_millis(to_millis(t)));
            let until = q.until.map(|t| from_millis(to_millis(t)));
            let labels = serde_json::to_value(&q.labels).expect("string map");
            let filter = "name = $1
                AND ($2::timestamptz IS NULL OR ts >= $2) AND ($3::timestamptz IS NULL OR ts < $3)
                AND labels @> $4::jsonb
                AND ($5::text IS NULL OR machine = $5)";
            let params: [&(dyn ToSql + Sync); 5] = [&q.name, &since, &until, &labels, &machine];
            let total: i64 = client
                .query_one(
                    &format!("SELECT count(*) FROM metrics WHERE {filter}"),
                    &params,
                )
                .await
                .map_err(|e| backend("count metrics", e))?
                .get(0);
            let limit = q.limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
            let mut paged = params.to_vec();
            paged.push(&limit);
            let rows = client
                .query(
                    &format!(
                        "SELECT ts, module, name, labels, value FROM
                           (SELECT id, ts, module, name, labels, value FROM metrics
                            WHERE {filter} ORDER BY ts DESC, id DESC LIMIT $6) m
                         ORDER BY ts, id"
                    ),
                    &paged,
                )
                .await
                .map_err(|e| backend("query metrics", e))?;
            let mut items = Vec::with_capacity(rows.len());
            for r in rows {
                items.push(MetricSample {
                    ts: r.get(0),
                    module: r.get::<_, String>(1).into(),
                    name: r.get::<_, String>(2).into(),
                    labels: serde_json::from_value(r.get::<_, Value>(3))
                        .map_err(|e| StorageError::Data(format!("metric labels: {e}")))?,
                    value: r.get(4),
                });
            }
            Ok(Page {
                items,
                total: u64::try_from(total).ok(),
            })
        })
        .await
    }

    /// The distinct series with samples from `since` on whose name starts with `prefix`.
    pub async fn metric_series(
        &self,
        prefix: String,
        since: Option<SystemTime>,
        limit: usize,
    ) -> Result<Vec<MetricSeries>> {
        if !self.rights().read() {
            return Err(insert_only());
        }
        let machine = self.settings().machine.clone().filter(|m| !m.is_empty());
        self.call(move |client| async move {
            let since = since.map(|t| from_millis(to_millis(t)));
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = client
                .query(
                    "SELECT name, labels, count(*), min(ts), max(ts) FROM metrics
                     WHERE left(name, length($1)) = $1
                       AND ($2::timestamptz IS NULL OR ts >= $2)
                       AND ($3::text IS NULL OR machine = $3)
                     GROUP BY name, labels ORDER BY name, labels::text LIMIT $4",
                    &[&prefix, &since, &machine, &limit],
                )
                .await
                .map_err(|e| backend("list metric series", e))?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                out.push(MetricSeries {
                    name: r.get(0),
                    labels: serde_json::from_value(r.get::<_, Value>(1))
                        .map_err(|e| StorageError::Data(format!("metric labels: {e}")))?,
                    samples: u64::try_from(r.get::<_, i64>(2)).unwrap_or(0),
                    first: r.get(3),
                    last: r.get(4),
                });
            }
            Ok(out)
        })
        .await
    }
}
