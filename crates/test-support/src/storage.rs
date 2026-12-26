use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use scribe_core::Security;
use scribe_storage_api::{
    AlertState, Baseline, BaselineEntry, BoxFuture, EventQuery, EventSink, Health, Host, HostDelta,
    HostId, HostQuery, ModuleState, Page, ProcessHost, Prune, Pruned, Result, SinkCaps, SinkUsage,
    StateStore, StorageError, StoreCaps, StoredEvent,
};

/// In-memory reference [`StateStore`]. Also proves the conformance suite itself is correct.
#[derive(Default)]
pub struct MemoryStore {
    hosts: Mutex<Vec<Host>>,
    ips: Mutex<HashMap<IpAddr, HostId>>,
    baselines: Mutex<HashMap<String, Vec<BaselineEntry>>>,
    alerts: Mutex<HashMap<String, AlertState>>,
    modules: Mutex<HashMap<String, ModuleState>>,
    process_hosts: Mutex<Vec<ProcessHost>>,
    hours: Mutex<Vec<scribe_storage_api::HostHour>>,
    process_hours: Mutex<Vec<scribe_storage_api::HostHour>>,
}

impl MemoryStore {
    pub fn hosts(&self) -> Vec<Host> {
        self.hosts.lock().unwrap().clone()
    }

    pub fn host_for_ip(&self, ip: &IpAddr) -> Option<HostId> {
        self.ips.lock().unwrap().get(ip).copied()
    }
}

/// Adds `d` to `name`'s bucket of its hour.
fn count_hour(hours: &mut Vec<scribe_storage_api::HostHour>, name: &str, d: &HostDelta) {
    let hour = scribe_storage_api::hour_of(d.seen_at);
    match hours.iter_mut().find(|b| b.host == name && b.hour == hour) {
        Some(b) => {
            b.conn_count += d.connections;
            b.req_count += d.requests;
            b.bytes_out += d.bytes_out;
        }
        None => hours.push(scribe_storage_api::HostHour {
            host: name.to_owned(),
            hour,
            conn_count: d.connections,
            req_count: d.requests,
            bytes_out: d.bytes_out,
        }),
    }
}

impl StateStore for MemoryStore {
    fn capabilities(&self) -> StoreCaps {
        StoreCaps::default()
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn upsert_host<'a>(&'a self, d: &'a HostDelta) -> BoxFuture<'a, Result<HostId>> {
        Box::pin(async move {
            let mut hosts = self.hosts.lock().unwrap();
            let idx = match hosts.iter().position(|h| h.name == d.name) {
                Some(idx) => idx,
                None => {
                    let id = hosts.len() as HostId + 1;
                    hosts.push(Host {
                        id,
                        name: d.name.clone(),
                        first_seen: d.seen_at,
                        last_seen: d.seen_at,
                        conn_count: 0,
                        req_count: 0,
                        bytes_out: 0,
                        tls_seen: false,
                        plaintext_seen: false,
                        unresolved: false,
                        types: vec![],
                    });
                    hosts.len() - 1
                }
            };
            let h = &mut hosts[idx];
            // As the real backends: the earliest and latest `seen_at`, in any order of arrival.
            h.first_seen = h.first_seen.min(d.seen_at);
            h.last_seen = h.last_seen.max(d.seen_at);
            h.conn_count += d.connections;
            h.req_count += d.requests;
            h.bytes_out += d.bytes_out;
            h.tls_seen |= d.security == Security::Tls;
            h.plaintext_seen |= d.security == Security::Plaintext;
            h.unresolved |= d.unresolved;
            scribe_storage_api::add_types(&mut h.types, &d.types);
            let id = h.id;
            drop(hosts);
            if d.connections + d.requests + d.bytes_out > 0 {
                count_hour(&mut self.hours.lock().unwrap(), &d.name, d);
                if let Some(process) = &d.process {
                    count_hour(&mut self.process_hours.lock().unwrap(), process, d);
                }
            }
            if let Some(process) = &d.process {
                let mut ph = self.process_hosts.lock().unwrap();
                let row = match ph
                    .iter()
                    .position(|r| &r.process == process && r.host == d.name)
                {
                    Some(i) => &mut ph[i],
                    None => {
                        ph.push(ProcessHost {
                            process: process.clone(),
                            host: d.name.clone(),
                            first_seen: d.seen_at,
                            last_seen: d.seen_at,
                            conn_count: 0,
                            req_count: 0,
                            bytes_out: 0,
                        });
                        ph.last_mut().unwrap()
                    }
                };
                row.first_seen = row.first_seen.min(d.seen_at);
                row.last_seen = row.last_seen.max(d.seen_at);
                row.conn_count += d.connections;
                row.req_count += d.requests;
                row.bytes_out += d.bytes_out;
            }
            Ok(id)
        })
    }

    fn host_hours<'a>(
        &'a self,
        host: &'a str,
        since: std::time::SystemTime,
    ) -> BoxFuture<'a, Result<Vec<scribe_storage_api::HostHour>>> {
        Box::pin(async move {
            let from = scribe_storage_api::hour_of(since);
            let mut rows: Vec<scribe_storage_api::HostHour> = Vec::new();
            for b in self.hours.lock().unwrap().iter() {
                if b.hour < from || !(host.is_empty() || b.host == host) {
                    continue;
                }
                if host.is_empty() {
                    // Every host's buckets added up per hour.
                    match rows.iter_mut().find(|r| r.hour == b.hour) {
                        Some(r) => {
                            r.conn_count += b.conn_count;
                            r.req_count += b.req_count;
                            r.bytes_out += b.bytes_out;
                        }
                        None => rows.push(scribe_storage_api::HostHour {
                            host: String::new(),
                            ..b.clone()
                        }),
                    }
                } else {
                    rows.push(b.clone());
                }
            }
            rows.sort_by_key(|b| b.hour);
            Ok(rows)
        })
    }

    fn rows_hours<'a>(
        &'a self,
        of: scribe_storage_api::HoursOf,
        names: &'a [String],
        since: std::time::SystemTime,
    ) -> BoxFuture<'a, Result<Vec<scribe_storage_api::HostHour>>> {
        Box::pin(async move {
            let from = scribe_storage_api::hour_of(since);
            let table = match of {
                scribe_storage_api::HoursOf::Hosts => &self.hours,
                scribe_storage_api::HoursOf::Processes => &self.process_hours,
            };
            let mut rows: Vec<_> = table
                .lock()
                .unwrap()
                .iter()
                .filter(|b| b.hour >= from && names.contains(&b.host))
                .cloned()
                .collect();
            rows.sort_by(|a, b| (&a.host, a.hour).cmp(&(&b.host, b.hour)));
            Ok(rows)
        })
    }

    fn prune_host_hours(&self, before: std::time::SystemTime) -> BoxFuture<'_, Result<u64>> {
        Box::pin(async move {
            let cutoff = scribe_storage_api::hour_of(before);
            let mut removed = 0;
            for table in [&self.hours, &self.process_hours] {
                let mut hours = table.lock().unwrap();
                let n = hours.len();
                hours.retain(|b| b.hour >= cutoff);
                removed += n - hours.len();
            }
            Ok(removed as u64)
        })
    }

    fn process_hosts<'a>(
        &'a self,
        process: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<ProcessHost>>> {
        Box::pin(async move {
            let mut rows: Vec<ProcessHost> = self
                .process_hosts
                .lock()
                .unwrap()
                .iter()
                .filter(|r| process.is_none_or(|p| r.process == p))
                .cloned()
                .collect();
            rows.sort_by(|a, b| (&a.process, &a.host).cmp(&(&b.process, &b.host)));
            Ok(rows)
        })
    }

    fn get_host<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Option<Host>>> {
        Box::pin(async move {
            Ok(self
                .hosts
                .lock()
                .unwrap()
                .iter()
                .find(|h| h.name == name)
                .cloned())
        })
    }

    fn link_ip(&self, host: HostId, ip: IpAddr, _ttl: Duration) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.ips.lock().unwrap().insert(ip, host);
            Ok(())
        })
    }

    fn list_hosts<'a>(&'a self, q: &'a HostQuery) -> BoxFuture<'a, Result<Page<Host>>> {
        Box::pin(async move {
            let listed: Vec<String> = q
                .not_in_baseline
                .as_ref()
                .map(|p| {
                    let b = self.baselines.lock().unwrap();
                    b.get(p)
                        .map(|e| e.iter().map(|e| e.host.clone()).collect())
                        .unwrap_or_default()
                })
                .unwrap_or_default();
            let reached: Option<Vec<String>> = q.process.as_ref().map(|p| {
                self.process_hosts
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.process == *p)
                    .map(|r| r.host.clone())
                    .collect()
            });
            let hosts = self.hosts.lock().unwrap();
            let mut matching: Vec<Host> = hosts
                .iter()
                .filter(|h| {
                    q.matches(h)
                        && !listed.contains(&h.name)
                        && reached.as_ref().is_none_or(|r| r.contains(&h.name))
                })
                .cloned()
                .collect();
            q.sort_hosts(&mut matching);
            let total = matching.len() as u64;
            let items = matching
                .into_iter()
                .skip(q.offset)
                .take(q.limit.unwrap_or(usize::MAX))
                .collect();
            Ok(Page {
                items,
                total: Some(total),
            })
        })
    }

    fn baseline<'a>(&'a self, profile: &'a str) -> BoxFuture<'a, Result<Baseline>> {
        Box::pin(async move {
            let entries = self
                .baselines
                .lock()
                .unwrap()
                .get(profile)
                .cloned()
                .unwrap_or_default();
            Ok(Baseline {
                profile: profile.to_owned(),
                entries,
            })
        })
    }

    fn add_to_baseline<'a>(
        &'a self,
        profile: &'a str,
        entry: &'a BaselineEntry,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut baselines = self.baselines.lock().unwrap();
            let entries = baselines.entry(profile.to_owned()).or_default();
            if !entries.iter().any(|e| e.host == entry.host) {
                entries.push(entry.clone());
            }
            Ok(())
        })
    }

    fn remove_from_baseline<'a>(
        &'a self,
        profile: &'a str,
        host: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let mut baselines = self.baselines.lock().unwrap();
            let Some(entries) = baselines.get_mut(profile) else {
                return Ok(false);
            };
            let before = entries.len();
            entries.retain(|e| e.host != host);
            Ok(entries.len() < before)
        })
    }

    fn put_alert_state<'a>(&'a self, state: &'a AlertState) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.alerts
                .lock()
                .unwrap()
                .insert(state.key.clone(), state.clone());
            Ok(())
        })
    }

    fn get_alert_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<AlertState>>> {
        Box::pin(async move { Ok(self.alerts.lock().unwrap().get(key).cloned()) })
    }

    fn alert_states(&self) -> BoxFuture<'_, Result<Vec<AlertState>>> {
        Box::pin(async move {
            let mut all: Vec<AlertState> = self.alerts.lock().unwrap().values().cloned().collect();
            all.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(all)
        })
    }

    fn module_state<'a>(&'a self, module: &'a str) -> BoxFuture<'a, Result<ModuleState>> {
        Box::pin(async move {
            Ok(self
                .modules
                .lock()
                .unwrap()
                .get(module)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn put_module_state<'a>(
        &'a self,
        module: &'a str,
        key: &'a str,
        value: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.modules
                .lock()
                .unwrap()
                .entry(module.to_owned())
                .or_default()
                .insert(key.to_owned(), value.clone());
            Ok(())
        })
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        Box::pin(async { Health::Ok })
    }
}

/// In-memory reference [`EventSink`] that supports queries.
#[derive(Default)]
pub struct MemorySink {
    events: Mutex<Vec<StoredEvent>>,
}

impl MemorySink {
    /// What [`EventSink::usage`] counts for a record.
    pub const RECORD_BYTES: u64 = 100;

    pub fn events(&self) -> Vec<StoredEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl EventSink for MemorySink {
    fn name(&self) -> &str {
        "memory"
    }

    fn capabilities(&self) -> SinkCaps {
        SinkCaps {
            queryable: true,
            native_retention: false,
            max_batch: usize::MAX,
        }
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn write_batch<'a>(&'a self, batch: &'a [StoredEvent]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.events.lock().unwrap().extend_from_slice(batch);
            Ok(())
        })
    }

    fn query<'a>(&'a self, q: &'a EventQuery) -> BoxFuture<'a, Result<Page<StoredEvent>>> {
        Box::pin(async move {
            let events = self.events.lock().unwrap();
            let items = events
                .iter()
                .filter(|e| q.kinds.is_empty() || q.kinds.contains(&e.kind()))
                .filter(|e| q.since.is_none_or(|t| e.ts() >= t))
                .filter(|e| q.until.is_none_or(|t| e.ts() < t))
                .skip(q.offset)
                .take(q.limit.unwrap_or(usize::MAX))
                .cloned()
                .collect();
            Ok(Page { items, total: None })
        })
    }

    fn metrics<'a>(
        &'a self,
        q: &'a scribe_storage_api::MetricQuery,
    ) -> BoxFuture<'a, Result<Page<scribe_core::MetricSample>>> {
        Box::pin(async move {
            let mut found: Vec<scribe_core::MetricSample> = self
                .events
                .lock()
                .unwrap()
                .iter()
                .filter_map(|e| match e {
                    StoredEvent::Metric(m) => Some(m),
                    _ => None,
                })
                .filter(|m| m.name == q.name)
                .filter(|m| q.since.is_none_or(|t| m.ts >= t))
                .filter(|m| q.until.is_none_or(|t| m.ts < t))
                .filter(|m| q.labels.iter().all(|(k, v)| m.labels.get(k) == Some(v)))
                .cloned()
                .collect();
            found.sort_by_key(|m| m.ts); // stable: insertion order within a time
            let total = found.len();
            let skip = total.saturating_sub(q.limit.unwrap_or(usize::MAX));
            Ok(Page {
                items: found.split_off(skip),
                total: Some(total as u64),
            })
        })
    }

    fn metric_series<'a>(
        &'a self,
        prefix: &'a str,
        since: Option<std::time::SystemTime>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<scribe_storage_api::MetricSeries>>> {
        Box::pin(async move {
            let mut series: std::collections::BTreeMap<
                (String, String),
                scribe_storage_api::MetricSeries,
            > = Default::default();
            for e in self.events.lock().unwrap().iter() {
                let StoredEvent::Metric(m) = e else { continue };
                if !m.name.starts_with(prefix) || since.is_some_and(|t| m.ts < t) {
                    continue;
                }
                // Labels compare as their JSON text, as the SQL backends order them.
                let key = (
                    m.name.to_string(),
                    serde_json::to_string(&m.labels).expect("string map"),
                );
                let s = series
                    .entry(key)
                    .or_insert_with(|| scribe_storage_api::MetricSeries {
                        name: m.name.to_string(),
                        labels: m.labels.clone(),
                        samples: 0,
                        first: m.ts,
                        last: m.ts,
                    });
                s.samples += 1;
                s.first = s.first.min(m.ts);
                s.last = s.last.max(m.ts);
            }
            Ok(series.into_values().take(limit).collect())
        })
    }

    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        Box::pin(async { Health::Ok })
    }

    fn prune<'a>(&'a self, p: &'a Prune) -> BoxFuture<'a, Result<Pruned>> {
        Box::pin(async move {
            let mut out = Pruned::default();
            self.events.lock().unwrap().retain(|e| {
                if !p.picks(e) {
                    return true;
                }
                if p.keeps(e) {
                    out.kept += 1;
                    return true;
                }
                *out.removed.entry(e.kind().name().to_string()).or_default() += 1;
                let link = match e {
                    StoredEvent::Alert(a) => a.link.as_ref(),
                    StoredEvent::Audit(a) => a.link.as_ref(),
                    _ => None,
                };
                out.chained.extend(link.map(|l| l.seq));
                p.dry_run
            });
            Ok(out)
        })
    }

    fn nth_oldest<'a>(
        &'a self,
        p: &'a Prune,
        n: u64,
    ) -> BoxFuture<'a, Result<Option<std::time::SystemTime>>> {
        Box::pin(async move {
            let mut times: Vec<_> = self
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| p.picks(e) && !p.keeps(e))
                .map(StoredEvent::ts)
                .collect();
            times.sort();
            Ok(times.get(n as usize).or(times.last()).copied())
        })
    }

    /// [`MemorySink::RECORD_BYTES`] for each record.
    fn usage(&self) -> BoxFuture<'_, Result<SinkUsage>> {
        Box::pin(async move {
            let events = self.events.lock().unwrap();
            let bytes = events.len() as u64 * Self::RECORD_BYTES;
            let mut out = SinkUsage {
                bytes,
                file_bytes: bytes,
                oldest: events.iter().map(StoredEvent::ts).min(),
                ..SinkUsage::default()
            };
            for e in events.iter() {
                *out.records.entry(e.kind().name().to_string()).or_default() += 1;
            }
            Ok(out)
        })
    }

    fn compact(&self, _full: bool) -> BoxFuture<'_, Result<u64>> {
        Box::pin(async { Ok(0) })
    }
}

/// Wraps a sink and fails (migrations, writes, health) or slows down writes on command, for
/// outage and backpressure tests.
pub struct FaultySink<S> {
    inner: S,
    failing: AtomicBool,
    delay: Mutex<Duration>,
    attempts: AtomicUsize,
}

impl<S: EventSink> FaultySink<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            failing: AtomicBool::new(false),
            delay: Mutex::new(Duration::ZERO),
            attempts: AtomicUsize::new(0),
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// Blocks the calling thread for `delay` on every write.
    pub fn set_delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    /// Number of `write_batch` calls, including failed ones.
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

impl<S: EventSink> EventSink for FaultySink<S> {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn capabilities(&self) -> SinkCaps {
        self.inner.capabilities()
    }

    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        if self.failing.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(StorageError::Backend(Box::new(std::io::Error::other(
                    "injected failure",
                ))))
            });
        }
        self.inner.migrate()
    }

    fn write_batch<'a>(&'a self, batch: &'a [StoredEvent]) -> BoxFuture<'a, Result<()>> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        if self.failing.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(StorageError::Backend(Box::new(std::io::Error::other(
                    "injected failure",
                ))))
            });
        }
        self.inner.write_batch(batch)
    }

    fn query<'a>(&'a self, q: &'a EventQuery) -> BoxFuture<'a, Result<Page<StoredEvent>>> {
        self.inner.query(q)
    }

    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        self.inner.flush()
    }

    fn health(&self) -> BoxFuture<'_, Health> {
        if self.failing.load(Ordering::SeqCst) {
            return Box::pin(async { Health::Down("injected failure".into()) });
        }
        self.inner.health()
    }

    fn prune<'a>(&'a self, p: &'a Prune) -> BoxFuture<'a, Result<Pruned>> {
        self.inner.prune(p)
    }

    fn nth_oldest<'a>(
        &'a self,
        p: &'a Prune,
        n: u64,
    ) -> BoxFuture<'a, Result<Option<std::time::SystemTime>>> {
        self.inner.nth_oldest(p, n)
    }

    fn usage(&self) -> BoxFuture<'_, Result<SinkUsage>> {
        self.inner.usage()
    }

    fn compact(&self, full: bool) -> BoxFuture<'_, Result<u64>> {
        self.inner.compact(full)
    }
}
