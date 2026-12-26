//! PostgreSQL backend (phase 12): an [`EventSink`] for the fleet history of UC-9 (plan option
//! 12C) and a [`StateStore`] that keeps each computer's state apart (schema v6), so computers can
//! share one database.
//!
//! Options: `url` (required) — connection string without password; `credentials` — secret
//! reference holding the password; `schema` — tables in this schema instead of `public`;
//! `sslmode`, `ca`, `client_cert`, `client_key` — TLS (see `conn`); `machine` — the computer's
//! name written into rows (required for the state store). TLS with certificate checks for any server not on this machine.
//! Schema lives in `migrations/`.

mod conn;
mod prune;
mod sink;
mod state;
mod tls;

pub use conn::Settings;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::{Clock, SystemClock};
use scribe_storage_api::{
    required_option, AlertState, BackendOptions, Baseline, BaselineEntry, BoxFuture, EventQuery,
    EventSink, Health, Host, HostDelta, HostHour, HostId, HostQuery, HoursOf, ModuleState, Page,
    ProcessHost, Result, SinkCaps, StateStore, StorageFactory, StoreCaps, StoredEvent,
};

pub const KIND: &str = "postgres";

/// Migration `n` (1-based) brings the schema to version `n`; the list ends at
/// [`scribe_storage_api::SCHEMA_VERSION`].
pub const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_init.sql"),
    include_str!("../migrations/0002_modules.sql"),
    include_str!("../migrations/0003_processes.sql"),
    include_str!("../migrations/0004_hours.sql"),
    include_str!("../migrations/0005_machine.sql"),
    include_str!("../migrations/0006_state_machine.sql"),
    include_str!("../migrations/0007_process_hours.sql"),
    include_str!("../migrations/0008_alert_mute.sql"),
    include_str!("../migrations/0009_host_types.sql"),
];

pub struct PostgresFactory;

impl StorageFactory for PostgresFactory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn build_state(&self, options: &BackendOptions) -> Option<Result<Box<dyn StateStore>>> {
        Some(PostgresStore::from_options(options).map(|s| Box::new(s) as Box<dyn StateStore>))
    }

    fn build_sink(
        &self,
        name: &str,
        options: &BackendOptions,
    ) -> Option<Result<Box<dyn EventSink>>> {
        Some(PostgresSink::from_options(name, options).map(|s| Box::new(s) as Box<dyn EventSink>))
    }
}

/// The state store (schema v6): each computer's hosts, counters, baselines and alert and module
/// state, kept apart by option `machine` (required), so computers can share one database.
pub struct PostgresStore {
    url: String,
    machine: String,
    conn: sink::Connection,
    clock: Arc<dyn Clock>,
}

impl PostgresStore {
    pub fn from_options(options: &BackendOptions) -> Result<Self> {
        let url = required_option(options, KIND, "url")?;
        let settings = Settings::from_options(options)?;
        let machine = settings
            .machine
            .clone()
            .filter(|m| !m.is_empty())
            .ok_or_else(state::no_machine)?;
        Ok(Self {
            url: url.to_owned(),
            machine,
            conn: sink::Connection::new(settings),
            clock: Arc::new(SystemClock),
        })
    }

    /// Use `clock` for stored times (tests).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// The computer whose state this store reads and writes.
    pub fn machine(&self) -> &str {
        &self.machine
    }

    /// Run one state query on the connection's worker thread.
    fn run<'a, T, F, Fut>(&'a self, f: F) -> BoxFuture<'a, Result<T>>
    where
        T: Send + 'static,
        F: FnOnce(Arc<tokio_postgres::Client>, String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        let machine = self.machine.clone();
        Box::pin(self.conn.call(move |c| f(c, machine)))
    }
}

impl StateStore for PostgresStore {
    fn capabilities(&self) -> StoreCaps {
        StoreCaps {
            transactions: true,
            full_text_search: true,
        }
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.conn.migrate())
    }

    fn upsert_host<'a>(&'a self, delta: &'a HostDelta) -> BoxFuture<'a, Result<HostId>> {
        let d = delta.clone();
        self.run(move |c, m| state::upsert_host(c, m, d))
    }

    fn get_host<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Option<Host>>> {
        let name = name.to_owned();
        self.run(move |c, m| state::get_host(c, m, name))
    }

    fn link_ip(&self, host: HostId, ip: IpAddr, ttl: Duration) -> BoxFuture<'_, Result<()>> {
        let now = self.clock.now();
        self.run(move |c, m| state::link_ip(c, m, host, ip, ttl, now))
    }

    fn list_hosts<'a>(&'a self, query: &'a HostQuery) -> BoxFuture<'a, Result<Page<Host>>> {
        let q = query.clone();
        self.run(move |c, m| state::list_hosts(c, m, q))
    }

    fn process_hosts<'a>(
        &'a self,
        process: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<ProcessHost>>> {
        let process = process.map(str::to_owned);
        self.run(move |c, m| state::process_hosts(c, m, process))
    }

    fn host_hours<'a>(
        &'a self,
        host: &'a str,
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        let host = host.to_owned();
        self.run(move |c, m| state::host_hours(c, m, host, since))
    }

    fn rows_hours<'a>(
        &'a self,
        of: HoursOf,
        names: &'a [String],
        since: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        let names = names.to_vec();
        self.run(move |c, m| state::rows_hours(c, m, of, names, since))
    }

    fn prune_host_hours(&self, before: SystemTime) -> BoxFuture<'_, Result<u64>> {
        self.run(move |c, m| state::prune_host_hours(c, m, before))
    }

    fn baseline<'a>(&'a self, profile: &'a str) -> BoxFuture<'a, Result<Baseline>> {
        let profile = profile.to_owned();
        self.run(move |c, m| state::baseline(c, m, profile))
    }

    fn add_to_baseline<'a>(
        &'a self,
        profile: &'a str,
        entry: &'a BaselineEntry,
    ) -> BoxFuture<'a, Result<()>> {
        let (profile, entry) = (profile.to_owned(), entry.clone());
        self.run(move |c, m| state::add_to_baseline(c, m, profile, entry))
    }

    fn remove_from_baseline<'a>(
        &'a self,
        profile: &'a str,
        host: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let (profile, host) = (profile.to_owned(), host.to_owned());
        self.run(move |c, m| state::remove_from_baseline(c, m, profile, host))
    }

    fn put_alert_state<'a>(&'a self, state: &'a AlertState) -> BoxFuture<'a, Result<()>> {
        let s = state.clone();
        self.run(move |c, m| state::put_alert_state(c, m, s))
    }

    fn get_alert_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<AlertState>>> {
        let key = key.to_owned();
        self.run(move |c, m| state::get_alert_state(c, m, key))
    }

    fn alert_states(&self) -> BoxFuture<'_, Result<Vec<AlertState>>> {
        self.run(state::alert_states)
    }

    fn module_state<'a>(&'a self, module: &'a str) -> BoxFuture<'a, Result<ModuleState>> {
        let module = module.to_owned();
        self.run(move |c, m| state::module_state(c, m, module))
    }

    fn put_module_state<'a>(
        &'a self,
        module: &'a str,
        key: &'a str,
        value: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<()>> {
        let (module, key, value) = (module.to_owned(), key.to_owned(), value.clone());
        let now = self.clock.now();
        self.run(move |c, m| state::put_module_state(c, m, module, key, value, now))
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        Box::pin(self.conn.health())
    }
}

pub struct PostgresSink {
    name: String,
    url: String,
    conn: sink::Connection,
}

impl PostgresSink {
    pub fn from_options(name: &str, options: &BackendOptions) -> Result<Self> {
        let url = required_option(options, KIND, "url")?;
        Ok(Self {
            name: name.to_owned(),
            url: url.to_owned(),
            conn: sink::Connection::new(Settings::from_options(options)?),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the connection uses TLS (always for a server on another machine).
    pub fn uses_tls(&self) -> bool {
        self.conn.settings().uses_tls()
    }

    /// Whether the account may read and delete history (known after `migrate`; an
    /// insert-only writer role may do neither).
    pub fn may_read_and_delete(&self) -> (bool, bool) {
        let rights = self.conn.rights();
        (rights.read(), rights.delete())
    }
}

impl EventSink for PostgresSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> SinkCaps {
        // An insert-only account (roles.sql) can't read or delete: the server keeps
        // retention and history is read from another sink. Known after `migrate`.
        let rights = self.conn.rights();
        SinkCaps {
            queryable: rights.read(),
            native_retention: !rights.delete(),
            max_batch: 5000,
        }
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.conn.migrate())
    }

    fn prune<'a>(
        &'a self,
        prune: &'a scribe_storage_api::Prune,
    ) -> BoxFuture<'a, Result<scribe_storage_api::Pruned>> {
        Box::pin(self.conn.prune(prune.clone()))
    }

    fn write_batch<'a>(&'a self, batch: &'a [StoredEvent]) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.conn.write(batch.to_vec()))
    }

    fn query<'a>(&'a self, query: &'a EventQuery) -> BoxFuture<'a, Result<Page<StoredEvent>>> {
        Box::pin(self.conn.query(query.clone()))
    }

    fn metrics<'a>(
        &'a self,
        query: &'a scribe_storage_api::MetricQuery,
    ) -> BoxFuture<'a, Result<Page<scribe_core::MetricSample>>> {
        Box::pin(self.conn.metrics(query.clone()))
    }

    fn metric_series<'a>(
        &'a self,
        prefix: &'a str,
        since: Option<std::time::SystemTime>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<scribe_storage_api::MetricSeries>>> {
        Box::pin(self.conn.metric_series(prefix.to_owned(), since, limit))
    }

    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        // Every write is committed when it returns.
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        Box::pin(self.conn.health())
    }
}
