//! Owns the configured storage backends.
//!
//! [`StorageManager`] builds the backends from config; [`StorageManager::start`] turns it into a
//! running [`Storage`] with one writer task per sink (batching by size and time, an on-disk spool with ordered replay while a sink is down) and [`Retention`], which deletes old
//! history. The state
//! store sits behind a host and baseline cache and an in-memory outage buffer; `health` sums it
//! all up.

mod batch;
mod cache;
pub mod config;
pub mod registry;
mod retention;
mod run;
mod spool;
mod state;
mod writer;

use std::sync::Arc;

use scribe_storage_api::{EventSink, Result, StateStore, StorageError, StoredEvent};

pub use batch::{BatchStatus, BatchedState, HostBatch};
pub use cache::{CacheLimits, CacheStatus, CachedState};
pub use config::{BackendConfig, SinkConfig, StorageConfig};
pub use registry::Registry;
pub use retention::{
    BeforeDelete, CleanedSink, Cleanup, Periods, Retention, RetentionPolicy, SinkInfo, MAX_RULES,
};
pub use run::{RunOptions, Storage, StorageHealth};
pub use spool::{FreeSpace, SpoolOptions};
pub use state::{BufferLimits, BufferedState, StateStatus};
pub use writer::{SinkCounters, SinkStatus};

pub struct StorageManager {
    state: Arc<dyn StateStore>,
    sinks: Vec<(SinkConfig, Arc<dyn EventSink>)>,
}

impl StorageManager {
    pub fn from_config(registry: &Registry, config: &StorageConfig) -> Result<Self> {
        let state = Arc::from(registry.build_state(&config.state)?);
        let sinks = config
            .sinks
            .iter()
            .map(|cfg| {
                registry
                    .build_sink(cfg)
                    .map(|sink| (cfg.clone(), Arc::from(sink)))
            })
            .collect::<Result<_>>()?;
        Ok(Self { state, sinks })
    }

    pub fn state(&self) -> &dyn StateStore {
        self.state.as_ref()
    }

    pub fn sinks(&self) -> impl Iterator<Item = &dyn EventSink> {
        self.sinks.iter().map(|(_, sink)| sink.as_ref())
    }

    /// Bring every backend's schema up to date. The state store must succeed. A sink that can't
    /// be reached (a backend error: a database away at start) only logs a warning: its events
    /// wait in the spool, and the sink migrates when it is back. Other sink errors (a schema
    /// newer than this version, bad settings) still fail.
    pub async fn migrate(&self) -> Result<()> {
        self.state.migrate().await?;
        for (config, sink) in &self.sinks {
            match sink.migrate().await {
                Ok(()) => {}
                Err(StorageError::Backend(e)) => tracing::warn!(
                    "sink \"{}\" is not reachable at start ({e}); its events wait in the spool \
                     until it is",
                    config.name
                ),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Write events to every sink subscribed to their kind, one sink after another, before
    /// [`StorageManager::start`]. A running [`Storage`] queues them instead.
    pub async fn publish(&self, events: &[StoredEvent]) -> Result<()> {
        for (cfg, sink) in &self.sinks {
            let selected: Vec<StoredEvent> = events
                .iter()
                .filter(|e| cfg.accepts(&e.kind()))
                .cloned()
                .collect();
            if !selected.is_empty() {
                sink.write_batch(&selected).await?;
            }
        }
        Ok(())
    }
}
