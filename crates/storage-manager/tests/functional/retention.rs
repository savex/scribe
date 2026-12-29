//! Deleting history: periods per kind, keep rules, the size limit, cleaning up on demand and
//! what the audit chain hears of it. On SQLite, as an installed scribe has it.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use scribe_core::Clock;
use scribe_storage_api::{
    AlertRecord, AlertState, AuditRecord, ChainLink, EventQuery, KeepRule, RecordFilter,
    StoredEvent,
};
use scribe_storage_manager::{
    BackendConfig, Cleanup, Registry, RetentionPolicy, RunOptions, SinkConfig, Storage,
    StorageConfig, StorageManager,
};
use scribe_test_support::{flow, tempdir, FakeClock};

const DAY: Duration = Duration::from_secs(86_400);
const NOW: u64 = 1_800_000_000;

fn at(days_ago: u32) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW) - DAY * days_ago
}

fn conn(to: &str, days_ago: u32) -> StoredEvent {
    let mut f = flow(to).build();
    f.ts = at(days_ago);
    StoredEvent::Flow(f)
}

fn alert(host: &str, days_ago: u32, seq: u64) -> StoredEvent {
    StoredEvent::Alert(AlertRecord {
        ts: at(days_ago),
        host: Some(host.into()),
        dst_ip: "192.0.2.1".parse().unwrap(),
        dst_port: 443,
        process_path: None,
        score: 50,
        reason: "raw_ip".into(),
        notes: Default::default(),
        conn_type: None,
        link: Some(ChainLink {
            seq,
            prev_hmac: String::new(),
        }),
    })
}

fn audit(days_ago: u32, seq: u64) -> StoredEvent {
    StoredEvent::Audit(AuditRecord {
        ts: at(days_ago),
        message: "test".into(),
        link: Some(ChainLink {
            seq,
            prev_hmac: String::new(),
        }),
    })
}

fn port(port: u16) -> RecordFilter {
    RecordFilter {
        port: Some(port),
        ..Default::default()
    }
}

fn rule(filter: RecordFilter, keep: Option<Duration>) -> KeepRule {
    KeepRule {
        id: 0,
        filter,
        keep,
    }
}

/// A storage in `dir` that keeps history for seven days, with `events` in it already.
async fn storage(dir: &Path, events: &[StoredEvent], options: RunOptions) -> Storage {
    let sqlite = |file: &str| BackendConfig {
        kind: "sqlite".into(),
        options: [("path".to_owned(), dir.join(file).display().to_string())].into(),
    };
    let mut sink = SinkConfig::new("local", sqlite("events.db"));
    sink.retention = Some(DAY * 7);
    let config = StorageConfig {
        state: sqlite("state.db"),
        sinks: vec![sink],
    };
    let manager = StorageManager::from_config(&Registry::with_builtin(), &config).unwrap();
    manager.migrate().await.unwrap();
    manager.publish(events).await.unwrap();
    manager.start(RunOptions {
        clock: Arc::new(FakeClock::at_unix(NOW)),
        ..options
    })
}

/// Waits for the run at the start (a rule change takes its turn after it).
async fn after_start(storage: &Storage) {
    tokio::time::sleep(Duration::from_millis(20)).await;
    storage.retention().edit_rules(vec![], &[]).await.unwrap();
}

async fn left(storage: &Storage) -> Vec<(String, u64)> {
    storage
        .query(&EventQuery::default())
        .await
        .unwrap()
        .items
        .iter()
        .map(|e| {
            let days = FakeClock::at_unix(NOW)
                .now()
                .duration_since(e.ts())
                .unwrap();
            (e.kind().name().to_string(), days.as_secs() / 86_400)
        })
        .collect()
}

fn policy(alerts_days: u32, audit_days: u32) -> RetentionPolicy {
    RetentionPolicy {
        alerts: Some(DAY * alerts_days),
        audit: Some(DAY * audit_days),
        ..Default::default()
    }
}

#[tokio::test]
async fn each_kind_has_its_period_and_the_chain_hears_what_goes() {
    let dir = tempdir().unwrap();
    let heard = Arc::new(Mutex::new(Vec::<(String, Vec<u64>)>::new()));
    let log = heard.clone();
    let events = [
        conn("192.0.2.1:443", 8),
        conn("192.0.2.1:443", 6),
        alert("a.example.com", 40, 1),
        alert("a.example.com", 20, 3),
        audit(40, 2),
        audit(100, 0),
    ];
    let s = storage(
        dir.path(),
        &events,
        RunOptions {
            retention: policy(30, 90),
            before_delete: Some(Arc::new(move |sink: &str, seqs: &[u64]| {
                log.lock().unwrap().push((sink.into(), seqs.to_vec()));
                Ok(())
            })),
            ..Default::default()
        },
    )
    .await;
    after_start(&s).await;
    let want = [("audit", 40), ("alert", 20), ("flow", 6)].map(|(k, d)| (k.to_owned(), d));
    assert_eq!(left(&s).await, want);
    let mut heard = heard.lock().unwrap().clone();
    heard[0].1.sort_unstable();
    assert_eq!(heard, [("local".to_owned(), vec![0, 1])]);
    assert_eq!(s.sink_status()[0].retention_deleted, 3);
}

#[tokio::test]
async fn nothing_goes_when_the_chain_cannot_note_it() {
    let dir = tempdir().unwrap();
    let s = storage(
        dir.path(),
        &[alert("a.example.com", 40, 1), conn("192.0.2.1:443", 40)],
        RunOptions {
            before_delete: Some(Arc::new(|_: &str, _: &[u64]| {
                Err(std::io::Error::other("disk full"))
            })),
            ..Default::default()
        },
    )
    .await;
    after_start(&s).await;
    assert_eq!(left(&s).await.len(), 2);
}

#[tokio::test]
async fn rules_of_the_config_and_added_ones_hold_records() {
    let dir = tempdir().unwrap();
    let events = [
        conn("192.0.2.1:22", 300),
        conn("192.0.2.1:25", 20),
        conn("192.0.2.1:25", 40),
        conn("192.0.2.5:443", 40),
        conn("192.0.2.6:443", 40),
    ];
    let mut with_rules = policy(0, 0);
    with_rules.keep = vec![
        rule(port(22), None),
        rule(port(25), Some(DAY * 30)),
        rule(
            RecordFilter {
                alerted: true,
                ..Default::default()
            },
            None,
        ),
    ];
    // Started with nothing to delete, so the alert state is there before the first deletion.
    let s = storage(dir.path(), &[], RunOptions::default()).await;
    s.state()
        .put_alert_state(&AlertState {
            key: "192.0.2.5|/usr/bin/curl".into(),
            last_alerted: at(40),
            acknowledged: true,
            muted_until: None,
        })
        .await
        .unwrap();
    s.shutdown().await;
    let s = storage(
        dir.path(),
        &events,
        RunOptions {
            retention: with_rules,
            ..Default::default()
        },
    )
    .await;
    after_start(&s).await;
    let days: Vec<u64> = left(&s).await.into_iter().map(|(_, d)| d).collect();
    assert_eq!(days, [300, 40, 20], "ssh, the alerted host, port 25");

    // A cleanup respects rules unless told otherwise.
    let rules = s
        .retention()
        .edit_rules(vec![rule(port(25), None)], &[])
        .await
        .unwrap();
    assert_eq!((rules.len(), rules[0].id), (1, 1));
    let all = |include_kept| Cleanup {
        older_than: Some(DAY),
        include_kept,
        dry_run: true,
        ..Default::default()
    };
    let got = &s.retention().clean_up(&all(false)).await.unwrap()[0];
    assert_eq!((got.pruned.total(), got.pruned.kept), (0, 3));
    let got = &s.retention().clean_up(&all(true)).await.unwrap()[0];
    assert_eq!((got.pruned.total(), got.pruned.kept), (3, 0));
    assert_eq!(left(&s).await.len(), 3, "dry runs");
    s.shutdown().await;

    // Added rules are there after a restart, also for the run at the start.
    let s = storage(dir.path(), &[], RunOptions::default()).await;
    after_start(&s).await;
    let days: Vec<u64> = left(&s).await.into_iter().map(|(_, d)| d).collect();
    assert_eq!(days, [20], "only the added rule is left");
}

#[tokio::test]
async fn rules_are_changed_not_doubled_and_ids_not_used_again() {
    let dir = tempdir().unwrap();
    let s = storage(dir.path(), &[], RunOptions::default()).await;
    let r = s.retention();
    r.edit_rules(vec![rule(port(1), None), rule(port(2), None)], &[])
        .await
        .unwrap();
    let rules = r
        .edit_rules(vec![rule(port(1), Some(DAY)), rule(port(3), None)], &[2])
        .await
        .unwrap();
    let short: Vec<_> = rules
        .iter()
        .map(|r| (r.id, r.filter.port, r.keep))
        .collect();
    assert_eq!(short, [(1, Some(1), Some(DAY)), (3, Some(3), None)]);
}

#[tokio::test]
async fn unreadable_rules_stop_every_deletion() {
    let dir = tempdir().unwrap();
    let s = storage(dir.path(), &[], RunOptions::default()).await;
    s.state()
        .put_module_state(
            "scribed",
            "keep_rules",
            &serde_json::json!([{"id": 1, "colour": "red"}]),
        )
        .await
        .unwrap();
    s.shutdown().await;
    let s = storage(
        dir.path(),
        &[conn("192.0.2.1:22", 300)],
        RunOptions::default(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(left(&s).await.len(), 1);
    assert!(s.retention().clean_up(&Cleanup::default()).await.is_err());
}

#[tokio::test]
async fn the_size_limit_takes_the_oldest_and_the_file_shrinks() {
    let dir = tempdir().unwrap();
    let mut events: Vec<StoredEvent> = (0..6_000)
        .map(|i| {
            let mut e = conn("192.0.2.1:443", 3);
            if let StoredEvent::Flow(f) = &mut e {
                f.ts += Duration::from_secs(i);
            }
            e
        })
        .collect();
    events.push(conn("192.0.2.1:22", 6));
    events.push(audit(6, 1));
    let s = storage(dir.path(), &events, RunOptions::default()).await;
    after_start(&s).await;
    let before = s.retention().info().await.remove(0).usage.unwrap();
    s.shutdown().await;

    let max = before.bytes / 2;
    let mut limited = policy(0, 0);
    limited.max_size = Some(max);
    limited.keep = vec![rule(port(22), None)];
    let s = storage(
        dir.path(),
        &[],
        RunOptions {
            retention: limited,
            ..Default::default()
        },
    )
    .await;
    after_start(&s).await;
    let after = s.retention().info().await.remove(0).usage.unwrap();
    assert!(after.bytes <= max, "{} of {max}", after.bytes);
    assert!(after.file_bytes < before.file_bytes, "the file shrinks");
    let flows = after.records["flow"];
    assert!((1_000..3_100).contains(&flows), "{flows}: not far below");
    let left = s.query(&EventQuery::default()).await.unwrap().items;
    assert_eq!(left[0].ts(), at(6), "the rule's connection stays");
    assert!(
        left[2].ts() > at(3) + Duration::from_secs(2_500),
        "the oldest went"
    );
    assert_eq!(after.records["audit"], 1);
}

#[tokio::test]
async fn cleaning_up_by_filter_leaves_alerts_and_the_rest() {
    let dir = tempdir().unwrap();
    let events = [
        conn("192.0.2.1:22", 2),
        conn("192.0.2.1:443", 2),
        alert("a.example.com", 2, 1),
        audit(2, 2),
    ];
    let s = storage(dir.path(), &events, RunOptions::default()).await;
    let done = s
        .retention()
        .clean_up(&Cleanup {
            only: Some(port(443)),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(done[0].pruned.removed, [("flow".to_owned(), 1)].into());
    assert_eq!(left(&s).await.len(), 3);
    let s = s
        .retention()
        .clean_up(&Cleanup {
            older_than: Some(DAY),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(s[0].pruned.total(), 1, "alerts and audit are left alone");
}

#[tokio::test]
async fn cleaning_up_alerts_leaves_the_rest_and_what_rules_hold() {
    let dir = tempdir().unwrap();
    let events = [
        conn("192.0.2.1:22", 5),
        alert("a.example.com", 5, 1),
        alert("b.example.com", 5, 2),
        alert("a.example.com", 2, 3),
        audit(5, 4),
    ];
    let filter = RecordFilter {
        host: Some("b.example.com".into()),
        ..Default::default()
    };
    let options = RunOptions {
        retention: RetentionPolicy {
            keep: vec![rule(filter, None)],
            ..policy(90, 365)
        },
        ..Default::default()
    };
    let s = storage(dir.path(), &events, options).await;
    let what = Cleanup {
        alerts: true,
        older_than: Some(3 * DAY),
        // Not for alerts.
        max_size: Some(1),
        ..Default::default()
    };
    let before = left(&s).await.len();
    let plan = Cleanup {
        dry_run: true,
        ..what.clone()
    };
    let plan = s.retention().clean_up(&plan).await.unwrap().remove(0);
    assert_eq!(plan.pruned.removed, [("alert".to_owned(), 1)].into());
    assert_eq!((plan.pruned.kept, left(&s).await.len()), (1, before));
    let done = s.retention().clean_up(&what).await.unwrap().remove(0);
    assert_eq!(done.pruned.removed, [("alert".to_owned(), 1)].into());
    assert_eq!(done.pruned.chained, [1], "the audit chain is told");
    assert_eq!(left(&s).await.len(), before - 1);
}
