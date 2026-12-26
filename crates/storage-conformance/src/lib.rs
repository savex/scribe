//! Backend-independent test suite for [`StateStore`] and [`EventSink`] implementations.
//!
//! Each backend crate calls these from its own `tests/<backend>_conformance.rs`:
//!
//! ```ignore
//! scribe_storage_conformance::block_on(state_store_suite(&store));
//! ```
//!
//! Suites assume an empty, dedicated database and panic on the first failed check.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, SystemTime};

use scribe_core::{FlowEvent, FlowKind, MetricSample, ModuleRecord, Protocol, Security};
use scribe_storage_api::{
    AlertRecord, AlertState, AuditRecord, BaselineEntry, ChainLink, EntrySource, EventKind,
    EventQuery, EventSink, HostDelta, HostQuery, HostSort, HoursOf, KnownHosts, MetricQuery, Prune,
    Pruned, RecordFilter, StateStore, StoredEvent,
};
use serde_json::json;

/// Minimal executor so the suite does not pull in an async runtime.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    struct ThreadWaker(Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}

pub async fn state_store_suite(store: &dyn StateStore) {
    migrate_is_idempotent(store).await;
    missing_host_is_none(store).await;
    host_counters_are_deltas(store).await;
    security_flags_accumulate(store).await;
    unresolved_flag_is_sticky(store).await;
    process_counters_follow_deltas(store).await;
    connections_count_by_type(store).await;
    hourly_buckets_add_up(store).await;
    hours_of_several_rows(store).await;
    batched_deltas_match_single_ones(store).await;
    list_hosts_paginates(store).await;
    list_hosts_sorts_and_filters(store).await;
    baseline_round_trip(store).await;
    alert_state_round_trip(store).await;
    module_state_round_trip(store).await;
}

pub async fn event_sink_suite(sink: &dyn EventSink) {
    sink.migrate().await.expect("first migrate");
    sink.migrate()
        .await
        .expect("second migrate must be idempotent");

    let batch = vec![
        flow_event("a.example"),
        noted_flow_event("b.example"),
        audit_event("started"),
        metric_event("kperf.tcp_retrans", 3.0),
        module_event("url.request", "http://plain.example.com/download"),
    ];
    sink.write_batch(&batch).await.expect("write_batch");
    sink.flush().await.expect("flush");

    if !sink.capabilities().queryable {
        return;
    }
    let all = sink.query(&EventQuery::default()).await.expect("query all");
    assert_eq!(all.items.len(), 5, "all written events are returned");
    let noted = all
        .items
        .iter()
        .find_map(|e| match e {
            StoredEvent::Flow(f) if !f.notes.is_empty() => Some(f),
            _ => None,
        })
        .expect("flow notes are kept");
    assert_eq!(
        noted.notes.get_str("url"),
        Some("http://plain.example.com/b"),
        "flow notes round-trip"
    );

    let flows = sink
        .query(&EventQuery {
            kinds: vec![EventKind::Flow],
            ..Default::default()
        })
        .await
        .expect("query flows");
    assert_eq!(flows.items.len(), 2, "kind filter");
    assert!(flows.items.iter().all(|e| e.kind() == EventKind::Flow));

    let module = sink
        .query(&EventQuery {
            kinds: vec![EventKind::parse("url.request").unwrap()],
            ..Default::default()
        })
        .await
        .expect("query module records");
    assert_eq!(module.items.len(), 1, "module record kind filter");
    match &module.items[0] {
        StoredEvent::Module(r) => {
            assert_eq!((r.module.as_ref(), r.kind.as_ref()), ("url", "url.request"));
            assert_eq!(r.schema, 1);
            assert_eq!(r.host.as_deref(), Some("plain.example.com"));
            assert_eq!(
                r.payload,
                json!({ "url": "http://plain.example.com/download" }),
                "module payload round-trips"
            );
        }
        other => panic!("expected a module record, got {other:?}"),
    }

    let metrics = sink
        .query(&EventQuery {
            kinds: vec![EventKind::Metric],
            ..Default::default()
        })
        .await
        .expect("query metrics");
    assert_eq!(metrics.items.len(), 1, "metric kind filter");
    match &metrics.items[0] {
        StoredEvent::Metric(m) => {
            assert_eq!(m.name, "kperf.tcp_retrans");
            assert_eq!(m.value, 3.0);
            assert_eq!(m.labels.get("iface").map(String::as_str), Some("eth0"));
        }
        other => panic!("expected a metric sample, got {other:?}"),
    }

    let limited = sink
        .query(&EventQuery {
            limit: Some(1),
            ..Default::default()
        })
        .await
        .expect("query limited");
    assert_eq!(limited.items.len(), 1, "limit");

    metric_queries(sink).await;

    if !sink.capabilities().native_retention {
        retention_removes_old_events(sink).await;
        filters_pick_what_they_say(sink).await;
        keep_rules_hold_records(sink).await;
    }
}

fn sample(at: SystemTime, host: &str, stat: &str, value: f64) -> StoredEvent {
    StoredEvent::Metric(MetricSample {
        ts: at,
        module: "kperf".into(),
        name: "kperf.srtt_ms".into(),
        labels: [
            ("host".to_owned(), host.to_owned()),
            ("stat".to_owned(), stat.to_owned()),
        ]
        .into(),
        value,
    })
}

fn ms(t: SystemTime) -> u128 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// `metrics` filters one metric by labels and time and keeps the newest `limit`, oldest first;
/// `metric_series` lists each name and label set once with its count and time span.
async fn metric_queries(sink: &dyn EventSink) {
    let t = now();
    let ago = |s: u64| t - Duration::from_secs(s);
    let (a, b) = ("a.example.com", "b.example.com");
    sink.write_batch(&[
        sample(ago(180), a, "p50", 10.0),
        sample(ago(120), a, "p50", 20.0),
        sample(ago(60), a, "p50", 30.0),
        sample(ago(120), b, "p50", 40.0),
        sample(ago(60), a, "max", 50.0),
    ])
    .await
    .expect("write samples");
    sink.flush().await.expect("flush");

    let query = |labels: &[(&str, &str)]| MetricQuery {
        name: "kperf.srtt_ms".into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..Default::default()
    };
    let values = |page: &scribe_storage_api::Page<MetricSample>| -> Vec<f64> {
        page.items.iter().map(|m| m.value).collect()
    };
    let a_p50 = query(&[("host", a), ("stat", "p50")]);

    let page = sink.metrics(&a_p50).await.expect("metrics");
    assert_eq!(
        values(&page),
        [10.0, 20.0, 30.0],
        "label filter, oldest first"
    );
    assert_eq!(page.total, Some(3));
    let first = &page.items[0];
    assert_eq!(
        (first.module.as_ref(), ms(first.ts)),
        ("kperf", ms(ago(180)))
    );
    assert_eq!(first.labels.get("host").map(String::as_str), Some(a));

    let newest = MetricQuery {
        limit: Some(2),
        ..a_p50.clone()
    };
    let page = sink.metrics(&newest).await.expect("metrics with limit");
    assert_eq!(values(&page), [20.0, 30.0], "limit keeps the newest");
    assert_eq!(page.total, Some(3), "the total counts all matches");

    let window = MetricQuery {
        since: Some(ago(150)),
        until: Some(ago(90)),
        ..a_p50.clone()
    };
    let page = sink.metrics(&window).await.expect("metrics in a window");
    assert_eq!(values(&page), [20.0], "since is inclusive, until exclusive");

    let page = sink
        .metrics(&query(&[]))
        .await
        .expect("metrics, any labels");
    assert_eq!(page.items.len(), 5, "no label filter");
    let page = sink
        .metrics(&query(&[("stat", "p50")]))
        .await
        .expect("metrics by one label");
    assert_eq!(values(&page).len(), 4, "a subset of the labels");
    let page = sink
        .metrics(&query(&[("host", "c.example.com")]))
        .await
        .expect("metrics, no match");
    assert!(page.items.is_empty() && page.total == Some(0), "no match");
    let page = sink
        .metrics(&MetricQuery {
            name: "kperf.srtt".into(),
            ..Default::default()
        })
        .await
        .expect("metrics by a partial name");
    assert!(page.items.is_empty(), "the name must match whole");

    let series = sink
        .metric_series("kperf.srtt", None, 100)
        .await
        .expect("metric_series");
    let found: Vec<(String, String, u64)> = series
        .iter()
        .map(|s| {
            (
                s.labels["host"].clone(),
                s.labels["stat"].clone(),
                s.samples,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (a.to_owned(), "max".to_owned(), 1),
            (a.to_owned(), "p50".to_owned(), 3),
            (b.to_owned(), "p50".to_owned(), 1),
        ],
        "one entry per label set, ordered"
    );
    let a50 = &series[1];
    assert_eq!(
        (ms(a50.first), ms(a50.last)),
        (ms(ago(180)), ms(ago(60))),
        "time span"
    );
    let all = sink.metric_series("", None, 100).await.expect("all series");
    assert!(
        all.iter().any(|s| s.name == "kperf.tcp_retrans"),
        "empty prefix lists all"
    );
    let recent = sink
        .metric_series("kperf.srtt_ms", Some(ago(150)), 100)
        .await
        .expect("recent series");
    let a50 = recent
        .iter()
        .find(|s| s.labels["host"] == a && s.labels["stat"] == "p50")
        .expect("a p50");
    assert_eq!(a50.samples, 2, "only samples since");
    assert_eq!(
        sink.metric_series("kperf.", None, 1)
            .await
            .expect("limited series")
            .len(),
        1,
        "limit"
    );
}

/// Events and metric samples older than the cutoff go; newer ones stay.
async fn retention_removes_old_events(sink: &dyn EventSink) {
    let old = now() - Duration::from_secs(10 * 86_400);
    let mut stale = vec![
        audit_event("old audit"),
        metric_event("kperf.tcp_retrans", 1.0),
    ];
    for e in &mut stale {
        match e {
            StoredEvent::Audit(a) => a.ts = old,
            StoredEvent::Metric(m) => m.ts = old,
            _ => unreachable!(),
        }
    }
    sink.write_batch(&stale).await.expect("write old events");
    let before = sink
        .query(&EventQuery::default())
        .await
        .expect("query")
        .items
        .len();

    let removed = sink
        .prune(&older_than(now() - Duration::from_secs(86_400)))
        .await
        .expect("prune");
    assert_eq!(removed.total(), 2, "both old records are removed");
    assert_eq!(removed.removed.get("metric"), Some(&1), "by kind");
    let after = sink
        .query(&EventQuery::default())
        .await
        .expect("query")
        .items;
    assert_eq!(after.len(), before - 2, "newer events stay");
    assert!(
        after.iter().all(|e| e.ts() > old),
        "nothing older than the cutoff remains"
    );
}

/// Everything older than `t`, whatever its kind.
fn older_than(t: SystemTime) -> Prune {
    Prune {
        history: Some(t),
        alerts: Some(t),
        audit: Some(t),
        ..Prune::default()
    }
}

/// Records of twenty days ago that differ in what filters look at.
fn records_to_pick() -> Vec<StoredEvent> {
    use scribe_core::{ConnType, FlowKind, TypeLabel};
    let at = now() - Duration::from_secs(20 * 86_400);
    let flow = |host: Option<&str>, ip: &str, port, program: Option<&str>, t: Option<ConnType>| {
        StoredEvent::Flow(FlowEvent {
            ts: at,
            pid: None,
            process_path: program.map(Into::into),
            proto: Protocol::Tcp,
            src: "192.0.2.10:50000".parse().unwrap(),
            dst_ip: ip.parse().unwrap(),
            dst_port: port,
            hostname: host.map(Into::into),
            security: Security::Tls,
            conn_type: t.map(TypeLabel::guess),
            bytes_out: 0,
            ech: false,
            notes: Default::default(),
            kind: FlowKind::NewFlow,
        })
    };
    let curl = Some("/usr/bin/curl");
    let mut out = vec![
        flow(
            Some("pick.example.com"),
            "192.0.2.7",
            443,
            curl,
            Some(ConnType::Https),
        ),
        flow(Some("api.pick.example.com"), "192.0.2.8", 443, curl, None),
        flow(
            Some("notpick.example.com"),
            "198.51.100.7",
            22,
            None,
            Some(ConnType::Ssh),
        ),
        flow(
            None,
            "198.51.100.8",
            22,
            Some("/opt/my_tool/curl"),
            Some(ConnType::Ssh),
        ),
        flow(None, "2001:db8::7", 8443, Some("C:\\Tools\\Curl"), None),
        flow(
            Some("odd.example.net"),
            "203.0.113.9",
            80,
            Some("/opt/myXtool/wget"),
            None,
        ),
    ];
    out.push(StoredEvent::Alert(AlertRecord {
        ts: at,
        host: Some("pick.example.com".into()),
        dst_ip: "192.0.2.7".parse().unwrap(),
        dst_port: 443,
        process_path: curl.map(Into::into),
        score: 50,
        reason: "raw_ip".into(),
        notes: Default::default(),
        conn_type: None,
        link: Some(ChainLink {
            seq: 41,
            prev_hmac: "aa".into(),
        }),
    }));
    out.push(StoredEvent::Module(ModuleRecord {
        ts: at,
        module: "url".into(),
        kind: "url.request".into(),
        schema: 1,
        host: Some("pick.example.com".into()),
        // Not an address: only connections and alerts are asked for theirs.
        payload: serde_json::json!({"dst_ip": "none"}),
    }));
    let mut audit = audit_event("pick.example.com");
    if let StoredEvent::Audit(a) = &mut audit {
        a.ts = at;
        a.link = Some(ChainLink {
            seq: 42,
            prev_hmac: "bb".into(),
        });
    }
    out.push(audit);
    out
}

/// A dry run counts for each filter what [`RecordFilter::matches`] picks, and removes nothing.
async fn filters_pick_what_they_say(sink: &dyn EventSink) {
    let records = records_to_pick();
    sink.write_batch(&records).await.expect("write");
    let program = |p: &str| RecordFilter {
        program: Some(p.into()),
        ..Default::default()
    };
    let host = |h: &str| RecordFilter {
        host: Some(h.into()),
        ..Default::default()
    };
    let address = |a: &str| RecordFilter {
        address: Some(a.parse().expect("range")),
        ..Default::default()
    };
    let filters = [
        (program("/usr/bin/curl"), 3),
        (program("curl"), 5),
        (program("my_tool/curl"), 1),
        (program("%"), 0),
        (host("pick.example.com"), 4),
        (host("example.com"), 5),
        (host("198.51.100.8"), 1),
        (
            RecordFilter {
                port: Some(22),
                ..Default::default()
            },
            2,
        ),
        (address("192.0.2.0/24"), 3),
        (address("2001:db8::/32"), 1),
        (address("198.51.100.7"), 1),
        (
            RecordFilter {
                conn_type: Some(scribe_core::ConnType::Ssh),
                ..Default::default()
            },
            2,
        ),
        (
            RecordFilter {
                alerted: true,
                ..Default::default()
            },
            2,
        ),
        (
            RecordFilter {
                new_host: true,
                ..Default::default()
            },
            5,
        ),
        (
            RecordFilter {
                port: Some(443),
                ..program("curl")
            },
            3,
        ),
    ];
    let known = KnownHosts {
        alerted: vec!["198.51.100.8".into(), "odd.example.net".into()],
        baseline: vec!["pick.example.com".into()],
    };
    for (filter, want) in filters {
        let prune = Prune {
            only: Some(filter.clone()),
            known: known.clone(),
            dry_run: true,
            ..older_than(now() - Duration::from_secs(15 * 86_400))
        };
        let by_reference = records.iter().filter(|e| prune.picks(e)).count() as u64;
        assert_eq!(by_reference, want, "reference: {}", filter.describe());
        let got = sink.prune(&prune).await.expect("dry run");
        assert_eq!(got.total(), want, "{}: {got:?}", filter.describe());
    }
}

/// Follows on [`filters_pick_what_they_say`]: rules hold records for their time, each kind has
/// its own limit, and the oldest can be asked for.
async fn keep_rules_hold_records(sink: &dyn EventSink) {
    let day = Duration::from_secs(86_400);
    let ssh = RecordFilter {
        port: Some(22),
        ..Default::default()
    };
    let curl = RecordFilter {
        program: Some("/usr/bin/curl".into()),
        ..Default::default()
    };
    let mut prune = Prune {
        history: Some(now() - day * 15),
        // For good; and for ten days only, which is over.
        keep: vec![(ssh, None), (curl, Some(now() - day * 10))],
        ..Prune::default()
    };
    if sink.usage().await.is_ok() {
        let oldest = sink.nth_oldest(&prune, 1).await.expect("nth_oldest");
        let age = now().duration_since(oldest.expect("one")).expect("past");
        assert_eq!(age.as_secs() / 86_400, 20);
    }
    prune.dry_run = true;
    let plan = sink.prune(&prune).await.expect("dry run");
    prune.dry_run = false;
    let done = sink.prune(&prune).await.expect("prune");
    assert_eq!(plan, done, "a dry run says what happens");
    assert_eq!(done.removed.get("flow"), Some(&4), "{done:?}");
    assert_eq!(done.removed.get("url.request"), Some(&1), "{done:?}");
    assert_eq!((done.total(), done.kept), (5, 2), "{done:?}");
    assert!(done.chained.is_empty(), "alerts and audit stay");

    let mut rest = sink
        .prune(&older_than(now() - day * 15))
        .await
        .expect("prune the rest");
    rest.chained.sort_unstable();
    assert_eq!(rest.chained, [41, 42]);
    assert_eq!(rest.total(), 4, "{rest:?}");
    let empty = sink.prune(&Prune::default()).await.expect("no limits");
    assert_eq!(empty, Pruned::default(), "without a time nothing goes");
}

async fn migrate_is_idempotent(store: &dyn StateStore) {
    store.migrate().await.expect("first migrate");
    store
        .migrate()
        .await
        .expect("second migrate must be idempotent");
}

async fn missing_host_is_none(store: &dyn StateStore) {
    let host = store.get_host("missing.example").await.expect("get_host");
    assert!(host.is_none());
}

async fn host_counters_are_deltas(store: &dyn StateStore) {
    let id1 = store
        .upsert_host(&delta("count.example", 1, 2, 100))
        .await
        .expect("upsert 1");
    let id2 = store
        .upsert_host(&delta("count.example", 3, 0, 50))
        .await
        .expect("upsert 2");
    assert_eq!(id1, id2, "same host keeps its id");

    let host = store
        .get_host("count.example")
        .await
        .expect("get")
        .expect("host exists");
    assert_eq!(host.conn_count, 4);
    assert_eq!(host.req_count, 2);
    assert_eq!(host.bytes_out, 150);
    assert!(host.first_seen <= host.last_seen);

    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    store
        .link_ip(id1, ip, Duration::from_secs(60))
        .await
        .expect("link_ip");
}

async fn security_flags_accumulate(store: &dyn StateStore) {
    let mut d = delta("mixed.example", 1, 0, 0);
    d.security = Security::Plaintext;
    store.upsert_host(&d).await.expect("plaintext");
    d.security = Security::Tls;
    store.upsert_host(&d).await.expect("tls");

    let host = store
        .get_host("mixed.example")
        .await
        .expect("get")
        .expect("host exists");
    assert!(
        host.tls_seen && host.plaintext_seen,
        "flags are sticky, not overwritten"
    );
}

async fn unresolved_flag_is_sticky(store: &dyn StateStore) {
    let mut d = delta("ech-outer.example", 1, 0, 0);
    d.unresolved = true;
    store.upsert_host(&d).await.expect("ech flow");
    d.unresolved = false;
    store.upsert_host(&d).await.expect("named flow");
    let host = store
        .get_host("ech-outer.example")
        .await
        .expect("get")
        .expect("host exists");
    assert!(host.unresolved, "unresolved only ever turns on");
    let named = delta("named.example", 1, 0, 0);
    store.upsert_host(&named).await.expect("named");
    let host = store
        .get_host("named.example")
        .await
        .expect("get")
        .expect("host");
    assert!(!host.unresolved);
}

async fn process_counters_follow_deltas(store: &dyn StateStore) {
    let mut d = delta("proc.example", 1, 1, 100);
    d.process = Some("/usr/bin/curl".into());
    store.upsert_host(&d).await.expect("curl 1");
    store.upsert_host(&d).await.expect("curl 2");
    d.process = Some("/usr/bin/wget".into());
    d.bytes_out = 7;
    store.upsert_host(&d).await.expect("wget");
    d.process = None;
    store.upsert_host(&d).await.expect("no process");

    let host = store
        .get_host("proc.example")
        .await
        .expect("get")
        .expect("host");
    assert_eq!(host.conn_count, 4, "every delta counts for the host");

    let curl = store
        .process_hosts(Some("/usr/bin/curl"))
        .await
        .expect("process_hosts");
    assert_eq!(curl.len(), 1);
    assert_eq!(
        (
            curl[0].host.as_str(),
            curl[0].conn_count,
            curl[0].req_count,
            curl[0].bytes_out
        ),
        ("proc.example", 2, 2, 200)
    );
    let all = store.process_hosts(None).await.expect("process_hosts");
    let procs: Vec<&str> = all
        .iter()
        .filter(|r| r.host == "proc.example")
        .map(|r| r.process.as_str())
        .collect();
    assert_eq!(
        procs,
        ["/usr/bin/curl", "/usr/bin/wget"],
        "ordered, no row without a process"
    );
}

async fn list_hosts_paginates(store: &dyn StateStore) {
    for i in 0..5 {
        store
            .upsert_host(&delta(&format!("page{i}.list.example"), 1, 0, 0))
            .await
            .expect("upsert");
    }
    let filter = Some("list.example".to_owned());

    let all = store
        .list_hosts(&HostQuery {
            name_contains: filter.clone(),
            ..Default::default()
        })
        .await
        .expect("list all");
    assert_eq!(all.items.len(), 5);

    let page = store
        .list_hosts(&HostQuery {
            name_contains: filter,
            offset: 2,
            limit: Some(2),
            ..Default::default()
        })
        .await
        .expect("list page");
    assert_eq!(page.items.len(), 2);
}

/// Sort orders and filters of `list_hosts` (the UIs' host list, ui-spec 2.5).
async fn list_hosts_sorts_and_filters(store: &dyn StateStore) {
    let at = |secs_ago: u64| now() - Duration::from_secs(secs_ago);
    let hosts = [
        // name, conns, bytes, seen secs ago, security, unresolved, process
        (
            "a.sort.example",
            5,
            100,
            30,
            Security::Tls,
            false,
            "/usr/bin/curl",
        ),
        (
            "b.sort.example",
            1,
            900,
            10,
            Security::Plaintext,
            false,
            "/usr/bin/apt",
        ),
        (
            "c.sort.example",
            9,
            10,
            20,
            Security::Tls,
            true,
            "/usr/bin/curl",
        ),
    ];
    for (name, conns, bytes, ago, security, unresolved, process) in hosts {
        store
            .upsert_host(&HostDelta {
                types: vec![],
                name: name.into(),
                seen_at: at(ago),
                connections: conns,
                requests: 0,
                bytes_out: bytes,
                security,
                unresolved,
                process: Some(process.into()),
            })
            .await
            .expect("upsert");
    }
    store
        .add_to_baseline(
            "sortcase",
            &BaselineEntry {
                host: "a.sort.example".into(),
                source: EntrySource::Manual,
                added_at: now(),
            },
        )
        .await
        .expect("baseline");
    let list = |q: HostQuery| async move {
        let q = HostQuery {
            name_contains: Some("sort.example".into()),
            ..q
        };
        let page = store.list_hosts(&q).await.expect("list hosts");
        let names: Vec<String> = page
            .items
            .iter()
            .map(|h| h.name.trim_end_matches(".sort.example").to_owned())
            .collect();
        (names.join(","), page.total)
    };
    let sorted = |sort| HostQuery {
        sort,
        ..Default::default()
    };
    assert_eq!(list(sorted(HostSort::Name)).await.0, "a,b,c", "by name");
    assert_eq!(
        list(sorted(HostSort::LastSeen)).await.0,
        "b,c,a",
        "newest first"
    );
    assert_eq!(
        list(sorted(HostSort::Connections)).await.0,
        "c,a,b",
        "most connections"
    );
    assert_eq!(
        list(sorted(HostSort::BytesOut)).await.0,
        "b,a,c",
        "most sent"
    );
    let only = |f: fn(&mut HostQuery)| {
        let mut q = HostQuery::default();
        f(&mut q);
        q
    };
    assert_eq!(list(only(|q| q.plaintext = true)).await.0, "b", "plaintext");
    assert_eq!(
        list(only(|q| q.unresolved = true)).await.0,
        "c",
        "unresolved"
    );
    assert_eq!(
        list(only(|q| q.not_in_baseline = Some("sortcase".into())))
            .await
            .0,
        "b,c",
        "not in the baseline"
    );
    assert_eq!(
        list(only(|q| q.process = Some("/usr/bin/curl".into())))
            .await
            .0,
        "a,c",
        "reached by a process"
    );
    assert_eq!(
        list(only(|q| {
            q.names = Some(vec![
                "c.sort.example".into(),
                "b.sort.example".into(),
                "x.example".into(),
            ])
        }))
        .await
        .0,
        "b,c",
        "named"
    );
    let page = list(HostQuery {
        sort: HostSort::Connections,
        process: Some("/usr/bin/curl".into()),
        limit: Some(1),
        ..Default::default()
    })
    .await;
    assert_eq!(page, ("c".to_owned(), Some(2)), "a page counts every match");
    assert_eq!(
        list(only(|q| {
            q.process = Some("/usr/bin/curl".into());
            q.not_in_baseline = Some("sortcase".into());
        }))
        .await
        .0,
        "c",
        "conditions combine"
    );
}

async fn baseline_round_trip(store: &dyn StateStore) {
    let empty = store.baseline("conformance").await.expect("empty baseline");
    assert!(empty.entries.is_empty());

    let entry = BaselineEntry {
        host: "known.example".into(),
        source: EntrySource::Learned,
        added_at: now(),
    };
    store
        .add_to_baseline("conformance", &entry)
        .await
        .expect("add");
    store
        .add_to_baseline("conformance", &entry)
        .await
        .expect("re-adding is a no-op");

    let baseline = store.baseline("conformance").await.expect("baseline");
    assert_eq!(baseline.entries.len(), 1);
    assert!(baseline.contains("known.example"));

    let other = store
        .baseline("other-profile")
        .await
        .expect("other profile");
    assert!(!other.contains("known.example"), "profiles are isolated");

    let kept = BaselineEntry {
        host: "kept.example".into(),
        source: EntrySource::Manual,
        added_at: now(),
    };
    store
        .add_to_baseline("conformance", &kept)
        .await
        .expect("add a second host");
    store
        .add_to_baseline("other-profile", &entry)
        .await
        .expect("add to the other profile");
    assert!(store
        .remove_from_baseline("conformance", "known.example")
        .await
        .expect("remove"));
    assert!(
        !store
            .remove_from_baseline("conformance", "known.example")
            .await
            .expect("remove again"),
        "removing a host that isn't listed reports false"
    );
    let baseline = store.baseline("conformance").await.expect("baseline");
    assert!(!baseline.contains("known.example"));
    assert!(baseline.contains("kept.example"), "other hosts stay");
    let other = store
        .baseline("other-profile")
        .await
        .expect("other profile");
    assert!(other.contains("known.example"), "removal is per profile");
}

async fn alert_state_round_trip(store: &dyn StateStore) {
    assert!(store
        .get_alert_state("k")
        .await
        .expect("get missing")
        .is_none());

    let mut state = AlertState {
        key: "k".into(),
        last_alerted: now(),
        acknowledged: false,
        muted_until: None,
    };
    store.put_alert_state(&state).await.expect("put");
    state.acknowledged = true;
    store.put_alert_state(&state).await.expect("overwrite");

    let got = store
        .get_alert_state("k")
        .await
        .expect("get")
        .expect("exists");
    assert!(got.acknowledged);
    assert_eq!(got.muted_until, None);

    // Muted until a time, then neither.
    // A whole second: backends keep milliseconds.
    let until = std::time::UNIX_EPOCH + Duration::from_secs(1_700_086_400);
    state.acknowledged = false;
    state.muted_until = Some(until);
    store.put_alert_state(&state).await.expect("mute");
    let got = store.get_alert_state("k").await.expect("get").unwrap();
    assert_eq!((got.acknowledged, got.muted_until), (false, Some(until)));
    let all = store.alert_states().await.expect("alert_states");
    assert_eq!(all[0].muted_until, Some(until));
    state.acknowledged = true;
    state.muted_until = None;
    store.put_alert_state(&state).await.expect("unmute");
    let got = store.get_alert_state("k").await.expect("get").unwrap();
    assert_eq!((got.acknowledged, got.muted_until), (true, None));

    let other = AlertState {
        key: "a|/usr/bin/curl".into(),
        last_alerted: now(),
        acknowledged: false,
        muted_until: None,
    };
    store.put_alert_state(&other).await.expect("put another");
    let all = store.alert_states().await.expect("alert_states");
    let keys: Vec<&str> = all.iter().map(|s| s.key.as_str()).collect();
    assert_eq!(
        keys,
        ["a|/usr/bin/curl", "k"],
        "every state, ordered by key"
    );
    assert!(all[1].acknowledged && !all[0].acknowledged);
}

async fn module_state_round_trip(store: &dyn StateStore) {
    let empty = store.module_state("url").await.expect("module_state");
    assert!(empty.is_empty(), "a module with no state gets an empty map");

    store
        .put_module_state("url", "requests", &json!(1))
        .await
        .expect("put");
    store
        .put_module_state("url", "last", &json!({ "host": "plain.example.com" }))
        .await
        .expect("put");
    store
        .put_module_state("url", "requests", &json!(2))
        .await
        .expect("overwrite");
    store
        .put_module_state("kperf", "requests", &json!("other"))
        .await
        .expect("put other module");

    let url = store.module_state("url").await.expect("module_state");
    assert_eq!(url.len(), 2);
    assert_eq!(url["requests"], json!(2), "put replaces the value");
    assert_eq!(url["last"], json!({ "host": "plain.example.com" }));
    let kperf = store.module_state("kperf").await.expect("module_state");
    assert_eq!(
        kperf["requests"],
        json!("other"),
        "modules don't share keys"
    );
}

/// Types add up per host, most connections first, whether single or batched; a host lists under
/// each of its types; types can be added without counting a connection.
async fn connections_count_by_type(store: &dyn StateStore) {
    use scribe_core::{ConnType, TypeLabel};
    use scribe_storage_api::TypeCount;
    let with = |name: &str, conns: u64, types: &[TypeCount]| HostDelta {
        types: types.to_vec(),
        ..delta(name, conns, 0, 0)
    };
    let ssh_guess = TypeCount::one(TypeLabel::guess(ConnType::Ssh));
    let dns = TypeCount::one(TypeLabel::sure(ConnType::Dns));
    let dns_guess = TypeCount::one(TypeLabel::guess(ConnType::Dns));
    store
        .upsert_host(&with("typed.example", 1, &[ssh_guess]))
        .await
        .expect("one");
    store
        .upsert_hosts(&[
            with("typed.example", 1, &[dns]),
            with("typed.example", 0, &[dns_guess]),
            with("untyped.example", 1, &[]),
        ])
        .await
        .expect("batch");
    let host = store
        .get_host("typed.example")
        .await
        .expect("get")
        .expect("host exists");
    let types: Vec<(ConnType, u64, u64)> = host
        .types
        .iter()
        .map(|t| (t.conn_type, t.conns, t.sure))
        .collect();
    assert_eq!(types, [(ConnType::Dns, 2, 1), (ConnType::Ssh, 1, 0)]);
    assert_eq!(host.conn_count, 2, "types don't count connections");
    for (conn_type, want) in [
        (ConnType::Ssh, vec!["typed.example"]),
        (ConnType::Dns, vec!["typed.example"]),
        (ConnType::Mail, vec![]),
    ] {
        let page = store
            .list_hosts(&HostQuery {
                conn_type: Some(conn_type),
                name_contains: Some("typed.example".into()),
                ..Default::default()
            })
            .await
            .expect("list");
        let names: Vec<&str> = page.items.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, want, "{conn_type:?}");
        assert_eq!(page.total, Some(want.len() as u64));
    }
}

async fn hourly_buckets_add_up(store: &dyn StateStore) {
    use std::time::Duration;
    // A fixed day, so the test never straddles an hour boundary by accident.
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_002_800); // 23:00:00 UTC
    let at = |offset_secs: u64, conns: u64, bytes: u64| HostDelta {
        seen_at: base + Duration::from_secs(offset_secs),
        ..delta("hourly.example", conns, 0, bytes)
    };
    for d in [
        at(10, 1, 100),
        at(3599, 2, 50),
        at(3600, 1, 7),
        at(7200 + 5, 0, 0),
    ] {
        store.upsert_host(&d).await.expect("upsert");
    }
    let all = store
        .host_hours("hourly.example", base)
        .await
        .expect("host_hours");
    let rows: Vec<(SystemTime, u64, u64)> = all
        .iter()
        .map(|b| (b.hour, b.conn_count, b.bytes_out))
        .collect();
    assert_eq!(
        rows,
        [(base, 3, 150), (base + Duration::from_secs(3600), 1, 7)],
        "deltas add up per hour; an all-zero delta makes no bucket"
    );
    let later = store
        .host_hours("hourly.example", base + Duration::from_secs(3700))
        .await
        .expect("since");
    assert_eq!(later.len(), 1, "`since` counts from the start of its hour");
    assert!(store
        .host_hours("other.example", base)
        .await
        .expect("other host")
        .is_empty());
    // An empty host adds every host's buckets up per hour (hosts of earlier tests were seen
    // now, years after these hours).
    store
        .upsert_host(&HostDelta {
            seen_at: base + Duration::from_secs(20),
            ..delta("second.example", 4, 0, 1000)
        })
        .await
        .expect("upsert second");
    let summed: Vec<(String, SystemTime, u64, u64)> = store
        .host_hours("", base)
        .await
        .expect("all hosts")
        .into_iter()
        .filter(|b| b.hour <= base + Duration::from_secs(3600))
        .map(|b| (b.host, b.hour, b.conn_count, b.bytes_out))
        .collect();
    assert_eq!(
        summed,
        [
            (String::new(), base, 7, 1150),
            (String::new(), base + Duration::from_secs(3600), 1, 7)
        ],
        "an empty host sums every host per hour"
    );
    let removed = store
        .prune_host_hours(base + Duration::from_secs(3600))
        .await
        .expect("prune");
    assert_eq!(removed, 2, "the hour before goes for both hosts");
    let kept = store
        .host_hours("hourly.example", base)
        .await
        .expect("after prune");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].hour, base + Duration::from_secs(3600));
}

/// `rows_hours` reads several hosts' or programs' buckets at once, by name then hour; a program's
/// buckets add its hosts up and go with `prune_host_hours`.
async fn hours_of_several_rows(store: &dyn StateStore) {
    use std::time::Duration;
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_002_800);
    let hour = Duration::from_secs(3600);
    let at = |host: &str, process: Option<&str>, offset_secs: u64, conns: u64| HostDelta {
        seen_at: base + Duration::from_secs(offset_secs),
        process: process.map(str::to_owned),
        ..delta(host, conns, 0, conns * 10)
    };
    for d in [
        at("b.rows.example", Some("/bin/rows-a"), 5, 2),
        at("a.rows.example", Some("/bin/rows-a"), 10, 3),
        at("a.rows.example", Some("/bin/rows-b"), 3600, 1),
        at("a.rows.example", None, 3601, 4),
        at("a.rows.example", Some("/bin/rows-a"), 7200, 0),
    ] {
        store.upsert_host(&d).await.expect("upsert");
    }
    let read = |of, names: &[&str], since| {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        async move {
            store
                .rows_hours(of, &names, since)
                .await
                .expect("rows_hours")
                .into_iter()
                .map(|b| (b.host, b.hour, b.conn_count, b.bytes_out))
                .collect::<Vec<_>>()
        }
    };
    let row = |name: &str, at, conns: u64| (name.to_owned(), at, conns, conns * 10);
    assert_eq!(
        read(
            HoursOf::Hosts,
            &["b.rows.example", "a.rows.example", "none.example"],
            base
        )
        .await,
        [
            row("a.rows.example", base, 3),
            row("a.rows.example", base + hour, 5),
            row("b.rows.example", base, 2),
        ],
        "by name then hour; names without buckets are left out"
    );
    assert_eq!(
        read(HoursOf::Processes, &["/bin/rows-a", "/bin/rows-b"], base).await,
        [
            row("/bin/rows-a", base, 5),
            row("/bin/rows-b", base + hour, 1)
        ],
        "a program's hosts add up; an all-zero delta makes no bucket"
    );
    assert_eq!(
        read(
            HoursOf::Processes,
            &["/bin/rows-a", "/bin/rows-b"],
            base + hour + Duration::from_secs(9)
        )
        .await,
        [row("/bin/rows-b", base + hour, 1)],
        "`since` counts from the start of its hour"
    );
    assert!(read(HoursOf::Hosts, &[], base).await.is_empty());
    let removed = store.prune_host_hours(base + hour).await.expect("prune");
    assert_eq!(removed, 3, "two hosts' and one program's first hour");
    assert!(read(HoursOf::Processes, &["/bin/rows-a"], base)
        .await
        .is_empty());
}

/// `upsert_hosts` stores the same as `upsert_host` for each delta: counters, flags, first and last
/// seen, hourly buckets and process rows.
async fn batched_deltas_match_single_ones(store: &dyn StateStore) {
    use std::time::Duration;
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_002_800);
    let deltas = |name: &str| {
        let d = |secs: u64, conns: u64, bytes: u64, security: Security, process: Option<&str>| {
            HostDelta {
                seen_at: base + Duration::from_secs(secs),
                security,
                process: process.map(str::to_owned),
                ..delta(
                    name,
                    conns,
                    u64::from(security == Security::Plaintext),
                    bytes,
                )
            }
        };
        vec![
            d(30, 1, 100, Security::Tls, Some("/usr/bin/curl")),
            d(10, 0, 0, Security::Tls, Some("/usr/bin/curl")),
            d(3_700, 2, 5, Security::Plaintext, Some("/usr/bin/wget")),
            d(20, 1, 0, Security::Tls, None),
        ]
    };
    store
        .upsert_hosts(&[])
        .await
        .expect("an empty batch is fine");
    store
        .upsert_hosts(&deltas("batch.example"))
        .await
        .expect("upsert_hosts");
    for d in deltas("single.example") {
        store.upsert_host(&d).await.expect("upsert_host");
    }
    let get = |name: &'static str| async move {
        let h = store.get_host(name).await.expect("get").expect("host");
        let hours: Vec<_> = store
            .host_hours(name, base)
            .await
            .expect("hours")
            .into_iter()
            .map(|b| (b.hour, b.conn_count, b.req_count, b.bytes_out))
            .collect();
        let procs: Vec<_> = store
            .process_hosts(None)
            .await
            .expect("processes")
            .into_iter()
            .filter(|r| r.host == name)
            .map(|r| {
                (
                    r.process,
                    r.conn_count,
                    r.req_count,
                    r.bytes_out,
                    r.first_seen,
                    r.last_seen,
                )
            })
            .collect();
        (
            (
                h.first_seen,
                h.last_seen,
                h.conn_count,
                h.req_count,
                h.bytes_out,
            ),
            (h.tls_seen, h.plaintext_seen, h.unresolved),
            hours,
            procs,
        )
    };
    let batched = get("batch.example").await;
    assert_eq!(batched, get("single.example").await);
    assert_eq!(
        batched.0 .0,
        base + Duration::from_secs(10),
        "earliest seen_at"
    );
    assert_eq!(batched.0 .2, 4);
}

fn now() -> SystemTime {
    SystemTime::now()
}

fn delta(name: &str, connections: u64, requests: u64, bytes_out: u64) -> HostDelta {
    HostDelta {
        types: vec![],
        name: name.into(),
        seen_at: now(),
        connections,
        requests,
        bytes_out,
        security: Security::Tls,
        unresolved: false,
        process: None,
    }
}

fn flow_event(host: &str) -> StoredEvent {
    StoredEvent::Flow(FlowEvent {
        ts: now(),
        pid: Some(42),
        process_path: Some("/usr/bin/curl".into()),
        proto: Protocol::Tcp,
        src: SocketAddr::from(([10, 0, 0, 2], 50000)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_port: 443,
        hostname: Some(host.into()),
        ech: false,
        notes: Default::default(),
        conn_type: None,
        security: Security::Tls,
        bytes_out: 512,
        kind: FlowKind::NewFlow,
    })
}

fn noted_flow_event(host: &str) -> StoredEvent {
    let StoredEvent::Flow(mut flow) = flow_event(host) else {
        unreachable!()
    };
    flow.notes
        .insert("url", json!("http://plain.example.com/b"));
    StoredEvent::Flow(flow)
}

fn metric_event(name: &'static str, value: f64) -> StoredEvent {
    StoredEvent::Metric(MetricSample {
        ts: now(),
        module: name.split('.').next().unwrap().into(),
        name: name.into(),
        labels: [("iface".to_owned(), "eth0".to_owned())].into(),
        value,
    })
}

fn module_event(kind: &'static str, url: &str) -> StoredEvent {
    StoredEvent::Module(ModuleRecord {
        ts: now(),
        module: kind.split('.').next().unwrap().into(),
        kind: kind.into(),
        schema: 1,
        host: Some("plain.example.com".into()),
        payload: json!({ "url": url }),
    })
}

fn audit_event(message: &str) -> StoredEvent {
    StoredEvent::Audit(AuditRecord {
        ts: now(),
        message: message.into(),
        link: None,
    })
}
