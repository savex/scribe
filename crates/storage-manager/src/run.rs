//! The running storage: writer tasks per sink behind a non-blocking `publish`.

use std::sync::Arc;
use std::time::Duration;

use scribe_core::{Clock, SystemClock};
use scribe_storage_api::{EventQuery, Health, Page, StateStore, StorageError, StoredEvent};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::batch::{BatchStatus, BatchedState, HostBatch};
use crate::cache::{CacheLimits, CacheStatus, CachedState};
use crate::retention::{BeforeDelete, Retention, RetentionPolicy};
use crate::spool::{Spool, SpoolBudget, SpoolOptions};
use crate::state::{BufferLimits, BufferedState, StateStatus};
use crate::writer::{batch_limit, Command, Inbox, SinkCounters, SinkStatus, Writer};
use crate::{SinkConfig, StorageManager};

/// How the running storage behaves.
#[derive(Clone)]
pub struct RunOptions {
    /// Wall-clock time for retention cutoffs (timers use the runtime's monotonic clock).
    pub clock: Arc<dyn Clock>,
    /// `publish` calls each sink's inbox holds, while its writer is busy, before `publish` drops
    /// (and counts) events for it.
    pub queue_capacity: usize,
    /// How often old history is deleted, for sinks without native retention.
    pub retention_every: Duration,
    /// How long history is kept, how large it may get and what always stays.
    pub retention: RetentionPolicy,
    /// Told which alert and audit records are about to be deleted.
    pub before_delete: Option<BeforeDelete>,
    /// Where failed batches wait for replay; `None` drops them (and counts the drops).
    pub spool: Option<SpoolOptions>,
    /// First retry after a failed write; doubled after each failure up to `retry_max`.
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// The in-memory buffer for state-store outages.
    pub buffer: BufferLimits,
    /// The host and baseline cache.
    pub cache: CacheLimits,
    /// When batched host updates are written (`batch.rs`).
    pub host_batch: HostBatch,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            queue_capacity: 1024,
            retention_every: Duration::from_secs(3600),
            retention: RetentionPolicy::default(),
            before_delete: None,
            spool: None,
            retry_min: Duration::from_secs(1),
            retry_max: Duration::from_secs(60),
            buffer: BufferLimits::default(),
            cache: CacheLimits::default(),
            host_batch: HostBatch::default(),
        }
    }
}

struct SinkHandle {
    config: SinkConfig,
    sink: Arc<dyn scribe_storage_api::EventSink>,
    tx: mpsc::Sender<Command>,
    inbox: Arc<Inbox>,
    counters: Arc<SinkCounters>,
    task: JoinHandle<()>,
}

/// Storage with its writer tasks running. Created by [`StorageManager::start`] inside a Tokio
/// runtime.
pub struct Storage {
    state: Arc<CachedState>,
    batched: Arc<BatchedState>,
    buffered: Arc<BufferedState>,
    sinks: Vec<SinkHandle>,
    replay: JoinHandle<()>,
    batch_timer: JoinHandle<()>,
    retention: Arc<Retention>,
    retention_timer: JoinHandle<()>,
}

impl StorageManager {
    /// Start one writer task per sink on the current Tokio runtime.
    pub fn start(self, options: RunOptions) -> Storage {
        let budget = options.spool.clone().map(SpoolBudget::new);
        let sinks = self
            .sinks
            .into_iter()
            .map(|(config, sink)| {
                let (tx, rx) = mpsc::channel(4);
                let inbox = Arc::new(Inbox::new(
                    options.queue_capacity,
                    batch_limit(&config, sink.as_ref()),
                ));
                let counters = Arc::new(SinkCounters::default());
                let writer = Writer {
                    config: config.clone(),
                    sink: sink.clone(),
                    counters: counters.clone(),
                    spool: budget.as_ref().and_then(|b| {
                        Spool::open(b.clone(), &config.name)
                            .map_err(|e| {
                                tracing::warn!(sink = config.name, "spool unavailable: {e}")
                            })
                            .ok()
                    }),
                    retry_min: options.retry_min,
                    retry_max: options.retry_max,
                    inbox: inbox.clone(),
                };
                let task = tokio::spawn(writer.run(rx));
                SinkHandle {
                    config,
                    sink,
                    tx,
                    inbox,
                    counters,
                    task,
                }
            })
            .collect();
        // cache → host batching → outage buffer → store
        let buffered = Arc::new(BufferedState::new(self.state, options.buffer));
        let batched = Arc::new(BatchedState::new(buffered.clone(), options.host_batch));
        let state = Arc::new(CachedState::new(batched.clone(), options.cache));
        let replay = tokio::spawn(replay_state(
            buffered.clone(),
            options.retry_min,
            options.retry_max,
        ));
        let batch_timer = tokio::spawn(flush_host_batches(batched.clone()));
        let sinks: Vec<SinkHandle> = sinks;
        let retention = Arc::new(Retention::new(
            sinks
                .iter()
                .map(|s| (s.config.clone(), s.sink.clone(), s.counters.clone()))
                .collect(),
            state.clone(),
            options.clock,
            options.retention,
            options.before_delete,
        ));
        let retention_timer = {
            let retention = retention.clone();
            let every = options.retention_every;
            tokio::spawn(async move {
                loop {
                    retention.run().await;
                    tokio::time::sleep(every).await;
                }
            })
        };
        Storage {
            retention,
            retention_timer,
            state,
            batched,
            buffered,
            sinks,
            replay,
            batch_timer,
        }
    }
}

impl Storage {
    /// The state store, with the host cache, host-update batching and the outage buffer in front
    /// of it.
    pub fn state(&self) -> &dyn StateStore {
        self.state.as_ref()
    }

    pub fn state_status(&self) -> StateStatus {
        self.buffered.status()
    }

    pub fn cache_status(&self) -> CacheStatus {
        self.state.status()
    }

    pub fn batch_status(&self) -> BatchStatus {
        self.batched.status()
    }

    /// Empty the host and baseline cache (`scribe daemon reset --caches`).
    pub fn clear_cache(&self) {
        self.state.clear();
    }

    /// Health of the state store and of every sink; the overall result is the worst of them.
    pub async fn health(&self) -> StorageHealth {
        let state = self.state.health().await;
        let mut sinks = Vec::new();
        for handle in &self.sinks {
            let status = handle.counters.snapshot(&handle.config.name);
            let health = if status.spool_events > 0 {
                Health::Degraded(format!(
                    "spooling {} events ({} bytes)",
                    status.spool_events, status.spool_bytes
                ))
            } else {
                match handle.sink.health().await {
                    Health::Ok if status.dropped_queue_full + status.dropped_write_failed > 0 => {
                        Health::Degraded(format!(
                            "{} events dropped",
                            status.dropped_queue_full + status.dropped_write_failed
                        ))
                    }
                    other => other,
                }
            };
            sinks.push((handle.config.name.clone(), health));
        }
        let overall = std::iter::once(&state)
            .chain(sinks.iter().map(|(_, h)| h))
            .fold(Health::Ok, worse);
        StorageHealth {
            overall,
            state,
            sinks,
        }
    }

    /// Queue events for every sink subscribed to their kind. Never waits: when a sink's queue is
    /// full its share is dropped and counted, so a slow sink can't hold up capture (NFR-7).
    pub fn publish(&self, events: &[StoredEvent]) {
        for sink in &self.sinks {
            let selected: Vec<StoredEvent> = events
                .iter()
                .filter(|e| sink.config.accepts(&e.kind()))
                .cloned()
                .collect();
            if selected.is_empty() {
                continue;
            }
            let n = selected.len() as u64;
            match sink.inbox.push(selected) {
                true => {
                    sink.counters
                        .queued
                        .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
                false => {
                    sink.counters
                        .dropped_queue_full
                        .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }

    /// Write the waiting host updates, then wait until every sink has written what was queued
    /// before this call.
    pub async fn flush(&self) {
        self.batched.flush().await;
        let mut waits = Vec::new();
        for sink in &self.sinks {
            let (done, wait) = oneshot::channel();
            if sink.tx.send(Command::Flush(done)).await.is_ok() {
                waits.push(wait);
            }
        }
        for wait in waits {
            let _ = wait.await;
        }
    }

    /// Read stored events back (`scribe alerts`, the API): asks the first sink that supports
    /// queries and is subscribed to every kind in `query` (all sinks when `kinds` is empty).
    pub async fn query(&self, query: &EventQuery) -> scribe_storage_api::Result<Page<StoredEvent>> {
        let sink = self.sinks.iter().find(|s| {
            s.sink.capabilities().queryable && query.kinds.iter().all(|k| s.config.accepts(k))
        });
        match sink {
            Some(s) => s.sink.query(query).await,
            None => Err(StorageError::Unsupported(
                "query: no sink that keeps these events can be queried",
            )),
        }
    }

    /// The first queryable sink that keeps metric samples.
    fn metric_sink(&self) -> scribe_storage_api::Result<&dyn scribe_storage_api::EventSink> {
        self.sinks
            .iter()
            .find(|s| {
                s.sink.capabilities().queryable
                    && s.config.accepts(&scribe_storage_api::EventKind::Metric)
            })
            .map(|s| s.sink.as_ref())
            .ok_or(StorageError::Unsupported(
                "metrics: no sink that keeps metric samples can be queried",
            ))
    }

    /// Samples of one metric (`scribe metrics show`), from the first queryable sink that keeps
    /// metrics.
    pub async fn metrics(
        &self,
        query: &scribe_storage_api::MetricQuery,
    ) -> scribe_storage_api::Result<Page<scribe_core::MetricSample>> {
        self.metric_sink()?.metrics(query).await
    }

    /// Stored series (`scribe metrics list`), from the same sink as [`Self::metrics`].
    pub async fn metric_series(
        &self,
        prefix: &str,
        since: Option<std::time::SystemTime>,
        limit: usize,
    ) -> scribe_storage_api::Result<Vec<scribe_storage_api::MetricSeries>> {
        self.metric_sink()?
            .metric_series(prefix, since, limit)
            .await
    }

    /// The name of the sink [`Self::query`] reads `kinds` from.
    pub fn query_sink(&self, kinds: &[scribe_storage_api::EventKind]) -> Option<&str> {
        self.sinks
            .iter()
            .find(|s| s.sink.capabilities().queryable && kinds.iter().all(|k| s.config.accepts(k)))
            .map(|s| s.config.name.as_str())
    }

    /// Deleting old history: its policy, the keep rules, cleaning up on demand.
    pub fn retention(&self) -> &Retention {
        &self.retention
    }

    pub fn sink_status(&self) -> Vec<SinkStatus> {
        self.sinks
            .iter()
            .map(|s| s.counters.snapshot(&s.config.name))
            .collect()
    }

    /// Write what is queued, stop the writer tasks and flush the sinks. Waiting host updates are
    /// written first; buffered state writes get one last replay; whatever still can't be stored
    /// is lost (and was counted as buffered).
    pub async fn shutdown(self) {
        self.batch_timer.abort();
        self.retention_timer.abort();
        self.batched.flush().await;
        self.replay.abort();
        self.buffered.replay().await;
        let mut tasks = Vec::new();
        for sink in self.sinks {
            drop(sink.tx);
            tasks.push(sink.task);
        }
        for task in tasks {
            let _ = task.await;
        }
    }
}

/// Health of the storage as a whole and of each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageHealth {
    pub overall: Health,
    pub state: Health,
    pub sinks: Vec<(String, Health)>,
}

fn rank(h: &Health) -> u8 {
    match h {
        Health::Ok => 0,
        Health::Degraded(_) => 1,
        Health::Down(_) => 2,
    }
}

fn worse(a: Health, b: &Health) -> Health {
    if rank(b) > rank(&a) {
        b.clone()
    } else {
        a
    }
}

/// Writes waiting host updates once the oldest has waited `max_wait` (checked four times per
/// `max_wait`).
async fn flush_host_batches(batched: Arc<BatchedState>) {
    let every = (batched.limits().max_wait / 4).max(Duration::from_millis(10));
    loop {
        tokio::time::sleep(every).await;
        batched.flush_due().await;
    }
}

/// Replays the state buffer while it holds writes: every `retry_min`, doubling to `retry_max`
/// while the store stays down.
async fn replay_state(state: Arc<BufferedState>, retry_min: Duration, retry_max: Duration) {
    let mut wait = retry_min;
    loop {
        tokio::time::sleep(wait).await;
        if !state.is_buffering() {
            wait = retry_min;
            continue;
        }
        wait = if state.replay().await {
            retry_min
        } else {
            (wait * 2).min(retry_max)
        };
    }
}
