//! Host-update batching: merging is exact, and every flush trigger writes what waits.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::Security;
use scribe_storage_api::{
    AlertState, Baseline, BaselineEntry, BoxFuture, Health, Host, HostDelta, HostHour, HostId,
    HostQuery, ModuleState, Page, ProcessHost, Result, StateStore, StoreCaps,
};
use scribe_storage_manager::{BatchedState, HostBatch};
use scribe_test_support::MemoryStore;
use serde_json::Value;

/// A `MemoryStore` that counts the deltas and batches it receives.
#[derive(Default)]
struct Counting {
    inner: MemoryStore,
    singles: AtomicUsize,
    batches: AtomicUsize,
    batched_deltas: AtomicUsize,
}

impl StateStore for Counting {
    fn capabilities(&self) -> StoreCaps {
        self.inner.capabilities()
    }
    fn migrate(&self) -> BoxFuture<'_, Result<()>> {
        self.inner.migrate()
    }
    fn upsert_host<'a>(&'a self, d: &'a HostDelta) -> BoxFuture<'a, Result<HostId>> {
        self.singles.fetch_add(1, Ordering::SeqCst);
        self.inner.upsert_host(d)
    }
    fn upsert_hosts<'a>(&'a self, d: &'a [HostDelta]) -> BoxFuture<'a, Result<()>> {
        self.batches.fetch_add(1, Ordering::SeqCst);
        self.batched_deltas.fetch_add(d.len(), Ordering::SeqCst);
        Box::pin(async move {
            for x in d {
                self.inner.upsert_host(x).await?;
            }
            Ok(())
        })
    }
    fn get_host<'a>(&'a self, n: &'a str) -> BoxFuture<'a, Result<Option<Host>>> {
        self.inner.get_host(n)
    }
    fn link_ip(&self, h: HostId, ip: IpAddr, ttl: Duration) -> BoxFuture<'_, Result<()>> {
        self.inner.link_ip(h, ip, ttl)
    }
    fn list_hosts<'a>(&'a self, q: &'a HostQuery) -> BoxFuture<'a, Result<Page<Host>>> {
        self.inner.list_hosts(q)
    }
    fn process_hosts<'a>(&'a self, p: Option<&'a str>) -> BoxFuture<'a, Result<Vec<ProcessHost>>> {
        self.inner.process_hosts(p)
    }
    fn host_hours<'a>(&'a self, h: &'a str, s: SystemTime) -> BoxFuture<'a, Result<Vec<HostHour>>> {
        self.inner.host_hours(h, s)
    }
    fn prune_host_hours(&self, b: SystemTime) -> BoxFuture<'_, Result<u64>> {
        self.inner.prune_host_hours(b)
    }
    fn baseline<'a>(&'a self, p: &'a str) -> BoxFuture<'a, Result<Baseline>> {
        self.inner.baseline(p)
    }
    fn add_to_baseline<'a>(
        &'a self,
        p: &'a str,
        e: &'a BaselineEntry,
    ) -> BoxFuture<'a, Result<()>> {
        self.inner.add_to_baseline(p, e)
    }
    fn remove_from_baseline<'a>(&'a self, p: &'a str, h: &'a str) -> BoxFuture<'a, Result<bool>> {
        self.inner.remove_from_baseline(p, h)
    }
    fn put_alert_state<'a>(&'a self, s: &'a AlertState) -> BoxFuture<'a, Result<()>> {
        self.inner.put_alert_state(s)
    }
    fn get_alert_state<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<AlertState>>> {
        self.inner.get_alert_state(k)
    }
    fn module_state<'a>(&'a self, m: &'a str) -> BoxFuture<'a, Result<ModuleState>> {
        self.inner.module_state(m)
    }
    fn put_module_state<'a>(
        &'a self,
        m: &'a str,
        k: &'a str,
        v: &'a Value,
    ) -> BoxFuture<'a, Result<()>> {
        self.inner.put_module_state(m, k, v)
    }
    fn health(&self) -> BoxFuture<'_, Health> {
        self.inner.health()
    }
}

const BASE: u64 = 1_700_002_800; // 23:00:00 UTC

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(BASE + secs)
}

fn delta(name: &str, secs: u64, conns: u64, bytes: u64) -> HostDelta {
    HostDelta {
        types: vec![],
        name: name.into(),
        seen_at: at(secs),
        connections: conns,
        requests: 0,
        bytes_out: bytes,
        security: Security::Tls,
        unresolved: false,
        process: Some("/usr/bin/curl".into()),
    }
}

fn batched(limits: HostBatch) -> (Arc<Counting>, BatchedState) {
    let store = Arc::new(Counting::default());
    let layer = BatchedState::new(store.clone(), limits);
    (store, layer)
}

fn big() -> HostBatch {
    HostBatch {
        max_hosts: 1_000,
        max_wait: Duration::from_secs(3600),
    }
}

#[tokio::test]
async fn updates_wait_and_merge_into_one_batch() {
    let (store, layer) = batched(big());
    for (secs, conns, bytes) in [(30, 1, 100), (10, 1, 50), (20, 1, 0)] {
        assert_eq!(
            layer
                .upsert_host(&delta("api.example.com", secs, conns, bytes))
                .await
                .unwrap(),
            0
        );
    }
    assert!(
        store.inner.hosts().is_empty(),
        "nothing written before a flush"
    );
    assert_eq!(layer.status().pending, 1);
    layer.flush().await;
    assert_eq!(store.singles.load(Ordering::SeqCst), 0);
    assert_eq!(store.batches.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.batched_deltas.load(Ordering::SeqCst),
        2,
        "a zero delta at the earliest time, then the sums at the latest"
    );
    let h = &store.inner.hosts()[0];
    assert_eq!((h.first_seen, h.last_seen), (at(10), at(30)));
    assert_eq!((h.conn_count, h.bytes_out), (3, 150));
    let s = layer.status();
    assert_eq!((s.pending, s.deltas, s.written, s.flushes), (0, 3, 2, 1));
    layer.flush().await;
    assert_eq!(
        store.batches.load(Ordering::SeqCst),
        1,
        "an empty flush writes nothing"
    );
}

#[tokio::test]
async fn batching_stores_the_same_as_writing_each_delta() {
    // Hosts, processes, hours, security and unresolved all vary; seeded, so repeatable.
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let mut deltas = Vec::new();
    for _ in 0..2_000 {
        let mut d = delta(
            &format!("h{}.example.com", next(30)),
            next(3 * 3600),
            next(3),
            next(2_000),
        );
        d.requests = next(2);
        d.security = [
            Security::Tls,
            Security::Plaintext,
            Security::Quic,
            Security::Unknown,
        ][next(4) as usize];
        d.unresolved = next(10) == 0;
        d.process = [
            None,
            Some("/usr/bin/curl".into()),
            Some("/usr/bin/wget".into()),
        ][next(3) as usize]
            .clone();
        deltas.push(d);
    }
    let single = MemoryStore::default();
    for d in &deltas {
        single.upsert_host(d).await.unwrap();
    }
    let (store, layer) = batched(HostBatch {
        max_hosts: 64,
        max_wait: Duration::from_secs(3600),
    });
    for d in &deltas {
        layer.upsert_host(d).await.unwrap();
    }
    layer.flush().await;
    assert!(
        store.batches.load(Ordering::SeqCst) > 1,
        "max_hosts flushed on the way"
    );
    assert!(store.batched_deltas.load(Ordering::SeqCst) < deltas.len());
    let sorted = |mut v: Vec<Host>| {
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v.into_iter()
            .map(|h| {
                (
                    h.name,
                    h.first_seen,
                    h.last_seen,
                    h.conn_count,
                    h.req_count,
                    h.bytes_out,
                    h.tls_seen,
                    h.plaintext_seen,
                    h.unresolved,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(sorted(store.inner.hosts()), sorted(single.hosts()));
    assert_eq!(
        store.inner.process_hosts(None).await.unwrap(),
        single.process_hosts(None).await.unwrap()
    );
    for i in 0..30 {
        let name = format!("h{i}.example.com");
        assert_eq!(
            store.inner.host_hours(&name, at(0)).await.unwrap(),
            single.host_hours(&name, at(0)).await.unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_full_batch_is_written_at_once() {
    let (store, layer) = batched(HostBatch {
        max_hosts: 3,
        max_wait: Duration::from_secs(3600),
    });
    for i in 0..2 {
        layer
            .upsert_host(&delta(&format!("h{i}.example.com"), 0, 1, 0))
            .await
            .unwrap();
    }
    assert_eq!(store.batches.load(Ordering::SeqCst), 0);
    layer
        .upsert_host(&delta("h2.example.com", 0, 1, 0))
        .await
        .unwrap();
    assert_eq!(store.batches.load(Ordering::SeqCst), 1);
    assert_eq!(store.inner.hosts().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn the_oldest_update_waits_at_most_max_wait() {
    let (store, layer) = batched(HostBatch {
        max_hosts: 1_000,
        max_wait: Duration::from_secs(1),
    });
    layer
        .upsert_host(&delta("api.example.com", 0, 1, 0))
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(600)).await;
    layer
        .upsert_host(&delta("cdn.example.com", 0, 1, 0))
        .await
        .unwrap();
    layer.flush_due().await;
    assert!(store.inner.hosts().is_empty(), "not due yet");
    tokio::time::advance(Duration::from_millis(400)).await;
    layer.flush_due().await;
    assert_eq!(
        store.inner.hosts().len(),
        2,
        "due by the oldest, written together"
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    layer.flush_due().await;
    assert_eq!(
        store.batches.load(Ordering::SeqCst),
        1,
        "nothing waiting, nothing written"
    );
}

#[tokio::test]
async fn reads_see_waiting_updates() {
    let (_store, layer) = batched(big());
    layer
        .upsert_host(&delta("api.example.com", 0, 2, 10))
        .await
        .unwrap();
    let host = layer.get_host("api.example.com").await.unwrap().unwrap();
    assert_eq!(host.conn_count, 2);
    layer
        .upsert_host(&delta("api.example.com", 1, 1, 0))
        .await
        .unwrap();
    let page = layer.list_hosts(&HostQuery::default()).await.unwrap();
    assert_eq!(page.items[0].conn_count, 3);
    layer
        .upsert_host(&delta("api.example.com", 2, 1, 0))
        .await
        .unwrap();
    assert_eq!(layer.process_hosts(None).await.unwrap()[0].conn_count, 4);
    layer
        .upsert_host(&delta("api.example.com", 3, 1, 0))
        .await
        .unwrap();
    assert_eq!(
        layer.host_hours("api.example.com", at(0)).await.unwrap()[0].conn_count,
        5
    );
    layer
        .upsert_host(&delta("api.example.com", 4, 1, 0))
        .await
        .unwrap();
    layer
        .link_ip(
            0,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert_eq!(
        layer.status().pending,
        0,
        "link_ip writes waiting hosts first"
    );
}
