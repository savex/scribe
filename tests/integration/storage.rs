//! Storage manager → SQLite (direct and running), and released snapshots → migration → codec →
//! readers.

use scribe_storage_api::{
    EventKind, EventQuery, EventSink, Health, HostDelta, StateStore, StoredEvent, SCHEMA_VERSION,
};
use scribe_storage_conformance::block_on;
use scribe_storage_manager::{Registry, RunOptions, SpoolOptions, StorageConfig, StorageManager};
use scribe_test_support::flow;
use scribe_tests::{sqlite_sink, sqlite_snapshot, sqlite_store};

#[test]
fn manager_publishes_through_sqlite() {
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join("scribe.db");
    let config = StorageConfig::sqlite_default(path.to_str().unwrap());
    let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
    block_on(manager.migrate()).unwrap();
    let event = StoredEvent::Flow(flow("192.0.2.10:443").host("api.example.com").tls().build());
    block_on(manager.publish(&[event])).unwrap();
    let sink = manager.sinks().next().unwrap();
    let page = block_on(sink.query(&EventQuery::default())).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].kind(), EventKind::Flow);
}

#[test]
fn released_snapshots_migrate_to_the_latest_schema() {
    for version in 1..=SCHEMA_VERSION {
        let dir = scribe_test_support::tempdir().unwrap();
        let s = sqlite_store(&sqlite_snapshot(version, dir.path()));
        assert_eq!(s.schema_version().unwrap(), version);
        block_on(s.migrate()).unwrap_or_else(|e| panic!("v{version}: {e}"));
        assert_eq!(
            s.schema_version().unwrap(),
            SCHEMA_VERSION,
            "from v{version}"
        );
        let host = block_on(s.get_host("api.example.com")).unwrap();
        assert!(
            host.is_some(),
            "v{version}: seeded host readable after migration"
        );
    }
}

#[test]
fn reads_rows_written_by_schema_1() {
    let dir = scribe_test_support::tempdir().unwrap();
    let s = sqlite_sink("old", &sqlite_snapshot(1, dir.path()));
    block_on(s.migrate()).unwrap();
    let all = block_on(s.query(&EventQuery::default())).unwrap();
    assert_eq!(all.total, Some(4));
    let kinds: Vec<String> = all.items.iter().map(|e| e.kind().to_string()).collect();
    assert_eq!(kinds, ["flow", "flow", "alert", "audit"]);
    let StoredEvent::Alert(alert) = &all.items[2] else {
        panic!()
    };
    assert_eq!(alert.reason, "raw_ip");
    assert_eq!(alert.score, 80);
}

#[test]
fn reads_the_v2_snapshot() {
    let dir = scribe_test_support::tempdir().unwrap();
    let s = sqlite_sink("v2", &sqlite_snapshot(2, dir.path()));
    block_on(s.migrate()).unwrap();
    let all = block_on(s.query(&EventQuery::default())).unwrap();
    assert_eq!(
        all.total,
        Some(7),
        "4 v1 events, a v2 flow, a url.request, a metric"
    );
    let flow = all
        .items
        .iter()
        .find_map(|e| match e {
            StoredEvent::Flow(f) if f.notes.get_str("url").is_some() => Some(f),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        flow.notes.get_str("url"),
        Some("http://plain.example.com/download?id=<redacted>")
    );
    assert_eq!(
        flow.src.port(),
        50005,
        "the v2 row carries its source address"
    );
    assert!(all
        .items
        .iter()
        .any(|e| matches!(e, StoredEvent::Module(r) if r.kind == "url.request")));
    assert!(all
        .items
        .iter()
        .any(|e| matches!(e, StoredEvent::Metric(m) if m.name == "url.requests")));
}

#[tokio::test(flavor = "multi_thread")]
async fn host_updates_reach_sqlite_on_flush_and_shutdown() {
    // Batched host updates in front of real SQLite: written by `flush`, and by `shutdown`.
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join("scribe.db");
    let config = StorageConfig::sqlite_default(path.to_str().unwrap());
    let start = || async {
        let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
        manager.migrate().await.unwrap();
        manager.start(RunOptions::default())
    };
    let delta = |name: &str| HostDelta {
        types: vec![],
        name: name.into(),
        seen_at: std::time::SystemTime::now(),
        connections: 1,
        requests: 0,
        bytes_out: 10,
        security: scribe_core::Security::Tls,
        unresolved: false,
        process: Some("/usr/bin/curl".into()),
    };
    let conns = |name: &str| -> i64 {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT coalesce(sum(conn_count), 0) FROM hosts WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .unwrap()
    };

    let storage = start().await;
    for _ in 0..3 {
        storage
            .state()
            .upsert_host(&delta("api.example.com"))
            .await
            .unwrap();
    }
    assert_eq!(conns("api.example.com"), 0, "waiting in the batch");
    storage.flush().await;
    assert_eq!(conns("api.example.com"), 3);
    assert_eq!(storage.batch_status().flushes, 1);

    storage
        .state()
        .upsert_host(&delta("cdn.example.com"))
        .await
        .unwrap();
    storage.shutdown().await;
    assert_eq!(conns("cdn.example.com"), 1, "shutdown writes what waits");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_running_storage_writes_through_to_sqlite() {
    // Writer tasks, spool, outage buffer and cache in front of real SQLite files.
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join("scribe.db");
    let config = StorageConfig::sqlite_default(path.to_str().unwrap());
    let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
    manager.migrate().await.unwrap();
    let storage = manager.start(RunOptions {
        spool: Some(SpoolOptions::new(dir.path().join("spool"), 1 << 20, 0)),
        ..RunOptions::default()
    });

    // A current timestamp: the default sink keeps 30 days, and retention runs at start.
    let flow = flow("192.0.2.10:443")
        .host("api.example.com")
        .tls()
        .at(std::time::SystemTime::now())
        .build();
    storage.publish(&[StoredEvent::Flow(flow.clone())]);
    storage
        .state()
        .upsert_host(&HostDelta {
            types: vec![],
            name: "api.example.com".into(),
            seen_at: flow.ts,
            connections: 1,
            requests: 0,
            bytes_out: 512,
            security: flow.security,
            unresolved: false,
            process: None,
        })
        .await
        .unwrap();
    storage.flush().await;

    let host = storage
        .state()
        .get_host("api.example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((host.conn_count, host.bytes_out), (1, 512));
    let health = storage.health().await;
    assert_eq!(health.overall, Health::Ok, "{health:?}");
    let status = storage.sink_status()[0].clone();
    assert_eq!((status.written, status.spool_events), (1, 0));
    storage.shutdown().await;

    // Everything is in the file: read it back with a fresh sink.
    let sink = sqlite_sink("check", &path);
    let page = sink.query(&EventQuery::default()).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].kind(), EventKind::Flow);
}

/// INT-15: the running storage writes through to a Postgres event sink (SQLite stays the state
/// store, as UC-9 describes). Needs `SCRIBE_TEST_POSTGRES_URL` (the Tests workflow's Postgres job
/// sets it); returns at once without it.
#[tokio::test(flavor = "multi_thread")]
async fn the_running_storage_writes_through_to_postgres() {
    use scribe_storage_manager::{BackendConfig, SinkConfig};
    let Ok(url) = std::env::var("SCRIBE_TEST_POSTGRES_URL") else {
        return;
    };
    let dir = scribe_test_support::tempdir().unwrap();
    let mut config = StorageConfig::sqlite_default(dir.path().join("state.db").to_str().unwrap());
    let schema = format!("scribe_int15_{}", std::process::id());
    let fleet = BackendConfig {
        kind: "postgres".into(),
        options: [("url".to_owned(), url), ("schema".to_owned(), schema)].into(),
    };
    config.sinks = vec![SinkConfig::new("fleet", fleet)];
    let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
    manager.migrate().await.unwrap();
    let storage = manager.start(RunOptions {
        spool: Some(SpoolOptions::new(dir.path().join("spool"), 1 << 20, 0)),
        ..RunOptions::default()
    });
    let now = std::time::SystemTime::now();
    let events: Vec<StoredEvent> = ["a.example.com", "b.example.com", "c.example.com"]
        .iter()
        .map(|h| StoredEvent::Flow(flow("192.0.2.10:443").host(h).tls().at(now).build()))
        .collect();
    storage.publish(&events);
    storage.flush().await;
    let status = storage.sink_status()[0].clone();
    assert_eq!((status.written, status.spool_events), (3, 0), "{status:?}");
    let health = storage.health().await;
    assert_eq!(health.overall, Health::Ok, "{health:?}");
    let page = storage.query(&EventQuery::default()).await.unwrap();
    assert_eq!(page.total, Some(3));
    storage.shutdown().await;
}

/// A shared Postgres state store through the storage manager (schema v6): the host counters of
/// two computers on one database stay apart. Needs `SCRIBE_TEST_POSTGRES_URL`; returns at once
/// without it.
#[tokio::test(flavor = "multi_thread")]
async fn the_postgres_state_store_keeps_each_computer_apart() {
    use scribe_storage_manager::BackendConfig;
    let Ok(url) = std::env::var("SCRIBE_TEST_POSTGRES_URL") else {
        return;
    };
    let dir = scribe_test_support::tempdir().unwrap();
    let schema = format!("scribe_int15_state_{}", std::process::id());
    let manager = |machine: &str| {
        let mut config =
            StorageConfig::sqlite_default(dir.path().join("events.db").to_str().unwrap());
        config.state = BackendConfig {
            kind: "postgres".into(),
            options: [
                ("url".to_owned(), url.clone()),
                ("schema".to_owned(), schema.clone()),
                ("machine".to_owned(), machine.to_owned()),
            ]
            .into(),
        };
        StorageManager::from_config(&Registry::with_builtin(), &config).unwrap()
    };
    let (a, b) = (manager("a.example.com"), manager("b.example.com"));
    a.migrate().await.unwrap();
    b.migrate().await.unwrap();
    let delta = |connections| HostDelta {
        types: vec![],
        name: "api.example.com".into(),
        seen_at: std::time::SystemTime::now(),
        connections,
        requests: 0,
        bytes_out: 0,
        security: scribe_core::Security::Tls,
        unresolved: false,
        process: None,
    };
    a.state().upsert_host(&delta(2)).await.unwrap();
    b.state().upsert_host(&delta(3)).await.unwrap();
    a.state().upsert_host(&delta(1)).await.unwrap();
    let mut counts = Vec::new();
    for m in [&a, &b] {
        let host = m.state().get_host("api.example.com").await.unwrap();
        counts.push(host.unwrap().conn_count);
    }
    assert_eq!(counts, [3, 3]);
    assert_eq!(a.state().health().await, Health::Ok);
}

/// Connections stored before schema v9 get a guessed type once; those that have one are counted
/// by the pipeline already.
#[test]
fn past_connections_are_labelled_once() {
    use scribe_core::{ConnType, FlowKind, TypeLabel};
    use std::time::Duration;
    let dir = scribe_test_support::tempdir().unwrap();
    let config = StorageConfig::sqlite_default(dir.path().join("scribe.db").to_str().unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
        manager.migrate().await.unwrap();
        let past = |to: &str, kind| {
            let mut f = flow(to).build();
            f.kind = kind;
            f
        };
        let mut labelled = past("192.0.2.9:22", FlowKind::NewFlow);
        labelled.conn_type = Some(TypeLabel::sure(ConnType::Ssh));
        let events: Vec<_> = [
            past("192.0.2.7:22", FlowKind::NewFlow),
            past("192.0.2.7:22", FlowKind::NewFlow),
            past("192.0.2.7:22", FlowKind::Payload),
            labelled,
        ]
        .into_iter()
        .map(StoredEvent::Flow)
        .collect();
        let now = events[0].ts() + Duration::from_secs(60);
        manager.publish(&events).await.unwrap();
        // The clock of the records, or the clean-up at the start takes them for old.
        let secs = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let storage = manager.start(RunOptions {
            clock: std::sync::Arc::new(scribe_test_support::FakeClock::at_unix(secs)),
            ..Default::default()
        });
        for _ in 0..2 {
            scribe_daemon::label_history::run(&storage, now).await;
        }
        let host = storage
            .state()
            .get_host("192.0.2.7")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.types.len(), 1);
        let ssh = host.types[0];
        assert_eq!((ssh.conn_type, ssh.conns, ssh.sure), (ConnType::Ssh, 2, 0));
        assert_eq!(host.conn_count, 0, "only types are added");
        assert!(storage
            .state()
            .get_host("192.0.2.9")
            .await
            .unwrap()
            .is_none());
        storage.shutdown().await;
    });
}
