//! Host-update batching (plan phase 14, `workfiles/load-test.md`): `upsert_host` deltas wait in
//! memory, merged, and reach the state store together through `upsert_hosts` (one transaction on
//! SQLite) instead of one transaction per connection.
//!
//! - **Merging** is exact: deltas with the same host, process, hour of `seen_at`, security and
//!   unresolved flag add up. Each merged entry becomes one delta at its latest `seen_at` with the
//!   sums, preceded by a zero-count delta at its earliest `seen_at` when the two differ, so first
//!   and last seen, flags, hourly buckets and process rows end up as if every delta had been
//!   written on its own (the conformance case `batched_deltas_match_single_ones`).
//! - **Flushing:** when `max_hosts` entries wait, when the oldest has waited `max_wait`
//!   ([`BatchedState::flush_due`], called by the storage's timer task), before every read of host
//!   data and before `link_ip` (so readers never see stale counters), on `Storage::flush` (used by
//!   hibernation, `reset --caches` and exports) and at shutdown.
//! - **What a crash loses:** the waiting deltas, at most `max_wait` (1 s) of host counters, the
//!   same window the event sinks' batches already have. Outages are unchanged: a failed batch goes
//!   to the outage buffer below this layer, delta by delta.
//! - A batched `upsert_host` returns host id `0`, as a buffered one does.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::Security;
use scribe_storage_api::{
    add_types, AlertState, Baseline, BaselineEntry, BoxFuture, Health, Host, HostDelta, HostHour,
    HostId, HostQuery, HoursOf, ModuleState, Page, ProcessHost, Result, StateStore, StoreCaps,
    TypeCount,
};
use serde_json::Value;
use tokio::time::Instant;

/// When waiting host updates are written.
#[derive(Debug, Clone, Copy)]
pub struct HostBatch {
    /// Merged entries that make a flush happen at once.
    pub max_hosts: usize,
    /// The longest an update waits.
    pub max_wait: Duration,
}

impl Default for HostBatch {
    /// The same limits as the event sinks' default batches (500 events, 1 s).
    fn default() -> Self {
        Self {
            max_hosts: 500,
            max_wait: Duration::from_secs(1),
        }
    }
}

/// Live counters of the batching layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchStatus {
    /// Merged entries waiting now.
    pub pending: u64,
    /// Deltas taken in since start.
    pub deltas: u64,
    /// Deltas written to the store (after merging) and batches written.
    pub written: u64,
    pub flushes: u64,
    /// Batches the store refused as unstorable data (logged, dropped).
    pub rejected: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: String,
    process: Option<String>,
    hour: u64,
    security: Security,
    unresolved: bool,
}

#[derive(Debug, Clone)]
struct Sums {
    first: SystemTime,
    last: SystemTime,
    connections: u64,
    requests: u64,
    bytes_out: u64,
    types: Vec<TypeCount>,
}

#[derive(Default)]
struct Pending {
    entries: Vec<(Key, Sums)>,
    index: HashMap<Key, usize>,
    since: Option<Instant>,
}

impl Pending {
    fn add(&mut self, d: &HostDelta) {
        let key = Key {
            name: d.name.clone(),
            process: d.process.clone(),
            hour: d
                .seen_at
                .duration_since(UNIX_EPOCH)
                .map_or(0, |t| t.as_secs() / 3600),
            security: d.security,
            unresolved: d.unresolved,
        };
        match self.index.get(&key) {
            Some(&i) => {
                let s = &mut self.entries[i].1;
                s.first = s.first.min(d.seen_at);
                s.last = s.last.max(d.seen_at);
                s.connections += d.connections;
                s.requests += d.requests;
                s.bytes_out += d.bytes_out;
                add_types(&mut s.types, &d.types);
            }
            None => {
                self.index.insert(key.clone(), self.entries.len());
                self.entries.push((
                    key,
                    Sums {
                        first: d.seen_at,
                        last: d.seen_at,
                        connections: d.connections,
                        requests: d.requests,
                        bytes_out: d.bytes_out,
                        types: d.types.clone(),
                    },
                ));
            }
        }
        self.since.get_or_insert_with(Instant::now);
    }

    /// The deltas to write, in the order the entries arrived.
    fn take(&mut self) -> Vec<HostDelta> {
        self.index.clear();
        self.since = None;
        let mut out = Vec::with_capacity(self.entries.len());
        for (k, s) in self.entries.drain(..) {
            let delta = |seen_at, connections, requests, bytes_out, types| HostDelta {
                name: k.name.clone(),
                seen_at,
                connections,
                requests,
                bytes_out,
                security: k.security,
                unresolved: k.unresolved,
                process: k.process.clone(),
                types,
            };
            if s.first < s.last {
                out.push(delta(s.first, 0, 0, 0, vec![]));
            }
            out.push(delta(
                s.last,
                s.connections,
                s.requests,
                s.bytes_out,
                s.types,
            ));
        }
        out
    }
}

/// A [`StateStore`] that batches host updates in front of `inner`.
pub struct BatchedState {
    inner: Arc<dyn StateStore>,
    limits: HostBatch,
    pending: Mutex<Pending>,
    /// One flush at a time, so batches reach the store in order.
    flushing: tokio::sync::Mutex<()>,
    deltas: AtomicU64,
    written: AtomicU64,
    flushes: AtomicU64,
    rejected: AtomicU64,
}

impl BatchedState {
    pub fn new(inner: Arc<dyn StateStore>, limits: HostBatch) -> Self {
        Self {
            inner,
            limits: HostBatch {
                max_hosts: limits.max_hosts.max(1),
                max_wait: limits.max_wait,
            },
            pending: Mutex::new(Pending::default()),
            flushing: tokio::sync::Mutex::new(()),
            deltas: AtomicU64::new(0),
            written: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }

    pub fn status(&self) -> BatchStatus {
        BatchStatus {
            pending: self.pending.lock().unwrap().entries.len() as u64,
            deltas: self.deltas.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
            flushes: self.flushes.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
        }
    }

    pub fn limits(&self) -> HostBatch {
        self.limits
    }

    /// Write everything waiting now. Outages are handled by the store below (the outage
    /// buffer); a batch it refuses as unstorable is logged, counted and dropped.
    pub async fn flush(&self) {
        let _one = self.flushing.lock().await;
        let deltas = self.pending.lock().unwrap().take();
        if deltas.is_empty() {
            return;
        }
        match self.inner.upsert_hosts(&deltas).await {
            Ok(()) => {
                self.written
                    .fetch_add(deltas.len() as u64, Ordering::Relaxed);
                self.flushes.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("{} host updates not stored: {e}", deltas.len());
            }
        }
    }

    /// Flush when the oldest waiting update has waited `max_wait`.
    pub async fn flush_due(&self) {
        let due = self
            .pending
            .lock()
            .unwrap()
            .since
            .is_some_and(|t| t.elapsed() >= self.limits.max_wait);
        if due {
            self.flush().await;
        }
    }
}

impl StateStore for BatchedState {
    fn capabilities(&self) -> StoreCaps {
        self.inner.capabilities()
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        self.inner.migrate()
    }

    fn upsert_host<'a>(&'a self, delta: &'a HostDelta) -> BoxFuture<'a, Result<HostId>> {
        Box::pin(async move {
            let full = {
                let mut p = self.pending.lock().unwrap();
                p.add(delta);
                p.entries.len() >= self.limits.max_hosts
            };
            self.deltas.fetch_add(1, Ordering::Relaxed);
            if full {
                self.flush().await;
            }
            Ok(0)
        })
    }

    fn upsert_hosts<'a>(&'a self, deltas: &'a [HostDelta]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            for d in deltas {
                self.upsert_host(d).await?;
            }
            Ok(())
        })
    }

    fn get_host<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Option<Host>>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.get_host(name).await
        })
    }

    fn link_ip(&self, host: HostId, ip: IpAddr, ttl: Duration) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            // The outage buffer links `link_ip(0, …)` to the last host written: write it first.
            self.flush().await;
            self.inner.link_ip(host, ip, ttl).await
        })
    }

    fn list_hosts<'a>(&'a self, query: &'a HostQuery) -> BoxFuture<'a, Result<Page<Host>>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.list_hosts(query).await
        })
    }

    fn process_hosts<'a>(
        &'a self,
        process: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<ProcessHost>>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.process_hosts(process).await
        })
    }

    fn host_hours<'a>(
        &'a self,
        host: &'a str,
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.host_hours(host, since).await
        })
    }

    fn rows_hours<'a>(
        &'a self,
        of: HoursOf,
        names: &'a [String],
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.rows_hours(of, names, since).await
        })
    }

    fn prune_host_hours(&self, before: SystemTime) -> BoxFuture<'_, Result<u64>> {
        Box::pin(async move {
            self.flush().await;
            self.inner.prune_host_hours(before).await
        })
    }

    fn baseline<'a>(&'a self, profile: &'a str) -> BoxFuture<'a, Result<Baseline>> {
        self.inner.baseline(profile)
    }

    fn add_to_baseline<'a>(
        &'a self,
        profile: &'a str,
        entry: &'a BaselineEntry,
    ) -> BoxFuture<'a, Result<()>> {
        self.inner.add_to_baseline(profile, entry)
    }

    fn remove_from_baseline<'a>(
        &'a self,
        profile: &'a str,
        host: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        self.inner.remove_from_baseline(profile, host)
    }

    fn put_alert_state<'a>(&'a self, state: &'a AlertState) -> BoxFuture<'a, Result<()>> {
        self.inner.put_alert_state(state)
    }

    fn get_alert_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<AlertState>>> {
        self.inner.get_alert_state(key)
    }

    fn alert_states(&self) -> BoxFuture<'_, Result<Vec<AlertState>>> {
        self.inner.alert_states()
    }

    fn module_state<'a>(&'a self, module: &'a str) -> BoxFuture<'a, Result<ModuleState>> {
        self.inner.module_state(module)
    }

    fn put_module_state<'a>(
        &'a self,
        module: &'a str,
        key: &'a str,
        value: &'a Value,
    ) -> BoxFuture<'a, Result<()>> {
        self.inner.put_module_state(module, key, value)
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        self.inner.health()
    }
}
