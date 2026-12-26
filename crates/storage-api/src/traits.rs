use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use crate::{
    AlertState, Baseline, BaselineEntry, EventQuery, Health, Host, HostDelta, HostHour, HostId,
    HostQuery, HoursOf, MetricQuery, MetricSeries, ModuleState, Page, ProcessHost, Prune, Pruned,
    Result, SinkCaps, SinkUsage, StorageError, StoreCaps, StoredEvent,
};
use scribe_core::MetricSample;

/// Boxed future so the traits stay object-safe without extra crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Backend options from one `[storage.*]` config table, as flat key/value pairs.
pub type BackendOptions = HashMap<String, String>;

/// Transactional store for hosts, counters, baselines and alert state.
pub trait StateStore: Send + Sync {
    fn capabilities(&self) -> StoreCaps;
    /// Create or upgrade the schema. Must be idempotent.
    fn migrate(&self) -> BoxFuture<'_, Result<()>>;

    fn upsert_host<'a>(&'a self, delta: &'a HostDelta) -> BoxFuture<'a, Result<HostId>>;
    /// Several deltas with the same result as `upsert_host` for each, in order. Backends that can
    /// should write them in one transaction (all or none); the default writes them one by one.
    fn upsert_hosts<'a>(&'a self, deltas: &'a [HostDelta]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            for d in deltas {
                self.upsert_host(d).await?;
            }
            Ok(())
        })
    }
    fn get_host<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Option<Host>>>;
    fn link_ip(&self, host: HostId, ip: IpAddr, ttl: Duration) -> BoxFuture<'_, Result<()>>;
    fn list_hosts<'a>(&'a self, query: &'a HostQuery) -> BoxFuture<'a, Result<Page<Host>>>;
    /// Per process + host counters, for one process or all, ordered by process then host.
    fn process_hosts<'a>(
        &'a self,
        process: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<ProcessHost>>> {
        let _ = process;
        not_implemented("process_hosts")
    }

    /// `host`'s hourly buckets from the hour holding `since` on, oldest first. Every
    /// `upsert_host` adds its deltas to the bucket of `seen_at`'s hour. An empty `host` adds up
    /// every host's bucket of each hour (the buckets then name no host).
    fn host_hours<'a>(
        &'a self,
        host: &'a str,
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        let _ = (host, since);
        not_implemented("host_hours")
    }
    /// The hourly buckets of several hosts or programs in one read, from the hour holding `since`
    /// on, ordered by name, then hour; `HostHour::host` holds the name asked for. Names without
    /// buckets are left out. Every `upsert_host` that names a process counts for it too.
    fn rows_hours<'a>(
        &'a self,
        of: HoursOf,
        names: &'a [String],
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        let _ = (of, names, since);
        not_implemented("rows_hours")
    }
    /// Delete host and program buckets of hours that started before `before`; returns how many
    /// were removed.
    fn prune_host_hours(&self, before: SystemTime) -> BoxFuture<'_, Result<u64>> {
        let _ = before;
        not_implemented("prune_host_hours")
    }

    fn baseline<'a>(&'a self, profile: &'a str) -> BoxFuture<'a, Result<Baseline>>;
    fn add_to_baseline<'a>(
        &'a self,
        profile: &'a str,
        entry: &'a BaselineEntry,
    ) -> BoxFuture<'a, Result<()>>;
    /// Take `host` off `profile`'s baseline (`scribe baseline rm`); `false` when it wasn't there.
    fn remove_from_baseline<'a>(
        &'a self,
        profile: &'a str,
        host: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let _ = (profile, host);
        not_implemented("remove_from_baseline")
    }

    fn put_alert_state<'a>(&'a self, state: &'a AlertState) -> BoxFuture<'a, Result<()>>;
    fn get_alert_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<AlertState>>>;
    /// Every stored alert state, ordered by key: the daemon restores dedupe and acknowledgements
    /// from it at start.
    fn alert_states(&self) -> BoxFuture<'_, Result<Vec<AlertState>>> {
        not_implemented("alert_states")
    }

    /// Every key a module stored; empty for a module that stored nothing.
    fn module_state<'a>(&'a self, module: &'a str) -> BoxFuture<'a, Result<ModuleState>>;
    /// Insert or replace one key of a module's state.
    fn put_module_state<'a>(
        &'a self,
        module: &'a str,
        key: &'a str,
        value: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<()>>;

    fn health(&self) -> BoxFuture<'_, Health>;
}

/// Append-only destination for flow, alert, audit, metric and module records.
pub trait EventSink: Send + Sync {
    fn name(&self) -> &str;
    fn capabilities(&self) -> SinkCaps;
    /// Create or upgrade the schema. Must be idempotent.
    fn migrate(&self) -> BoxFuture<'_, Result<()>>;
    fn write_batch<'a>(&'a self, batch: &'a [StoredEvent]) -> BoxFuture<'a, Result<()>>;

    /// Write-only sinks keep this default.
    fn query<'a>(&'a self, _query: &'a EventQuery) -> BoxFuture<'a, Result<Page<StoredEvent>>> {
        Box::pin(async { Err(StorageError::Unsupported("query")) })
    }

    /// Samples of one metric matching `query`: the newest `limit`, oldest first, with the number
    /// of all matching samples as the total. Write-only sinks keep this default.
    fn metrics<'a>(&'a self, _query: &'a MetricQuery) -> BoxFuture<'a, Result<Page<MetricSample>>> {
        Box::pin(async { Err(StorageError::Unsupported("metrics")) })
    }

    /// The distinct series (name and labels) with samples from `since` on whose name starts with
    /// `prefix` (all for ""), ordered by name then labels, at most `limit`.
    fn metric_series<'a>(
        &'a self,
        _prefix: &'a str,
        _since: Option<SystemTime>,
        _limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MetricSeries>>> {
        Box::pin(async { Err(StorageError::Unsupported("metric_series")) })
    }

    fn flush(&self) -> BoxFuture<'_, Result<()>>;
    fn health(&self) -> BoxFuture<'_, Health>;

    /// Delete (or, for a dry run, count) what `prune` picks and no keep rule holds. The storage
    /// manager calls it for sinks without native retention (`SinkCaps::native_retention`).
    /// Several computers in one database: only this computer's records, and those without one.
    fn prune<'a>(&'a self, _prune: &'a Prune) -> BoxFuture<'a, Result<Pruned>> {
        Box::pin(async { Err(StorageError::Unsupported("prune")) })
    }

    /// The time of the `n`th oldest (from 0) record `prune` would remove, or of the last one when
    /// there are fewer; `None` when there is none. For size limits.
    fn nth_oldest<'a>(
        &'a self,
        _prune: &'a Prune,
        _n: u64,
    ) -> BoxFuture<'a, Result<Option<SystemTime>>> {
        Box::pin(async { Err(StorageError::Unsupported("nth_oldest")) })
    }

    /// How much is stored, for a database of this computer's own.
    fn usage(&self) -> BoxFuture<'_, Result<SinkUsage>> {
        Box::pin(async { Err(StorageError::Unsupported("usage")) })
    }

    /// Give space freed by deletions back to the disk; returns how many bytes. `full` also does
    /// what takes long on a large database.
    fn compact(&self, _full: bool) -> BoxFuture<'_, Result<u64>> {
        Box::pin(async { Err(StorageError::Unsupported("compact")) })
    }
}

/// Entry point of a storage backend. A backend may provide a state store, a sink, or both.
pub trait StorageFactory: Send + Sync {
    /// Value of `kind = "..."` in config.
    fn kind(&self) -> &'static str;
    /// `None` if this backend cannot act as a state store.
    fn build_state(&self, options: &BackendOptions) -> Option<Result<Box<dyn StateStore>>>;
    /// `None` if this backend cannot act as an event sink.
    fn build_sink(
        &self,
        name: &str,
        options: &BackendOptions,
    ) -> Option<Result<Box<dyn EventSink>>>;
}

/// Placeholder future for backend methods that are not written yet.
pub fn not_implemented<'a, T: Send + 'a>(op: &'static str) -> BoxFuture<'a, Result<T>> {
    Box::pin(async move { Err(StorageError::NotImplemented(op)) })
}

/// Read a required option, or fail with a config error naming the backend.
pub fn required_option<'a>(
    options: &'a BackendOptions,
    backend: &str,
    key: &str,
) -> Result<&'a str> {
    options
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| StorageError::Config(format!("{backend}: missing required option '{key}'")))
}
