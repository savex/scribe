//! The storage conformance suites against a real database: set
//! `SCRIBE_TEST_POSTGRES_URL=postgres://user:password@localhost/scribe_test` (the Tests workflow's
//! Postgres job does). Without it the sink test returns at once. Each run uses its own schema, so
//! earlier runs' rows never count; the database is meant to be thrown away.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

use scribe_storage_conformance::{block_on, event_sink_suite, state_store_suite};
use scribe_storage_postgres::{PostgresSink, PostgresStore};

fn options() -> Option<HashMap<String, String>> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let url = std::env::var("SCRIBE_TEST_POSTGRES_URL").ok()?;
    let schema = format!(
        "scribe_test_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    Some(HashMap::from([
        ("url".to_owned(), url),
        ("schema".to_owned(), schema),
    ]))
}

fn store(opts: &HashMap<String, String>, machine: &str) -> PostgresStore {
    let mut opts = opts.clone();
    opts.insert("machine".to_owned(), machine.to_owned());
    PostgresStore::from_options(&opts).unwrap()
}

#[test]
fn postgres_state_store_conforms() {
    let Some(opts) = options() else { return };
    block_on(state_store_suite(&store(&opts, "laptop.example.com")));
}

#[test]
fn the_state_store_needs_a_machine() {
    let opts = HashMap::from([("url".to_owned(), "postgres://localhost/scribe".to_owned())]);
    let err = PostgresStore::from_options(&opts).err().expect("refused");
    assert!(err.to_string().contains("machine"), "{err}");
}

/// Schema v6: computers sharing one database each see only their own state.
#[test]
fn computers_sharing_a_database_keep_their_state_apart() {
    use scribe_core::Security;
    use scribe_storage_api::{
        AlertState, BaselineEntry, EntrySource, HostDelta, HoursOf, StateStore,
    };
    use serde_json::json;
    use std::time::{Duration, UNIX_EPOCH};
    let Some(opts) = options() else { return };
    let (a, b) = (store(&opts, "a.example.com"), store(&opts, "b.example.com"));
    block_on(a.migrate()).unwrap();
    block_on(b.migrate()).unwrap();
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let delta = |conns| HostDelta {
        types: vec![],
        name: "api.example.com".into(),
        seen_at: at,
        connections: conns,
        requests: 0,
        bytes_out: 10,
        security: Security::Tls,
        unresolved: false,
        process: Some("/usr/bin/curl".into()),
    };
    let id_a = block_on(a.upsert_host(&delta(1))).unwrap();
    let id_b = block_on(b.upsert_host(&delta(5))).unwrap();
    assert_ne!(id_a, id_b, "one host row per computer");
    block_on(a.link_ip(id_a, "192.0.2.10".parse().unwrap(), Duration::from_secs(60))).unwrap();
    let entry = BaselineEntry {
        host: "api.example.com".into(),
        source: EntrySource::Manual,
        added_at: at,
    };
    block_on(a.add_to_baseline("default", &entry)).unwrap();
    block_on(a.put_alert_state(&AlertState {
        key: "api.example.com|/usr/bin/curl".into(),
        last_alerted: at,
        acknowledged: true,
        muted_until: None,
    }))
    .unwrap();
    block_on(a.put_module_state("heartbeat", "seq", &json!(7))).unwrap();

    let host_a = block_on(a.get_host("api.example.com")).unwrap().unwrap();
    let host_b = block_on(b.get_host("api.example.com")).unwrap().unwrap();
    assert_eq!((host_a.conn_count, host_b.conn_count), (1, 5));
    assert_eq!(
        block_on(b.process_hosts(None)).unwrap()[0].conn_count,
        5,
        "process counters per computer"
    );
    assert_eq!(
        block_on(b.host_hours("api.example.com", at)).unwrap()[0].conn_count,
        5
    );
    assert!(block_on(b.baseline("default")).unwrap().entries.is_empty());
    assert!(block_on(b.alert_states()).unwrap().is_empty());
    assert!(block_on(b.module_state("heartbeat")).unwrap().is_empty());
    assert!(!block_on(b.remove_from_baseline("default", "api.example.com")).unwrap());
    assert_eq!(
        block_on(b.prune_host_hours(at + Duration::from_secs(7200))).unwrap(),
        2,
        "the host's bucket and the program's"
    );
    assert_eq!(
        block_on(a.host_hours("api.example.com", at)).unwrap().len(),
        1,
        "pruning one computer's buckets leaves the other's"
    );
    let curl = ["/usr/bin/curl".to_owned()];
    let of_a = block_on(a.rows_hours(HoursOf::Processes, &curl, at)).unwrap();
    assert_eq!(
        (of_a.len(), of_a[0].conn_count),
        (1, 1),
        "nor its programs'"
    );
    assert!(block_on(b.rows_hours(HoursOf::Processes, &curl, at))
        .unwrap()
        .is_empty());
    assert_eq!(block_on(a.baseline("default")).unwrap().entries.len(), 1);
    assert_eq!(
        block_on(a.module_state("heartbeat")).unwrap()["seq"],
        json!(7)
    );
}

#[test]
fn postgres_event_sink_conforms() {
    let Some(opts) = options() else { return };
    let sink = PostgresSink::from_options("test", &opts).unwrap();
    block_on(event_sink_suite(&sink));
    // A second sink on the same schema finds it migrated already.
    let again = PostgresSink::from_options("again", &opts).unwrap();
    block_on(scribe_storage_api::EventSink::migrate(&again)).unwrap();
    assert!(matches!(
        block_on(scribe_storage_api::EventSink::health(&again)),
        scribe_storage_api::Health::Ok
    ));
}

#[test]
fn every_row_names_the_machine_from_the_options() {
    use scribe_core::MetricSample;
    use scribe_storage_api::{AuditRecord, EventSink, StoredEvent};
    let Some(mut opts) = options() else { return };
    opts.insert("machine".to_owned(), "laptop.example.com".to_owned());
    let sink = PostgresSink::from_options("test", &opts).unwrap();
    block_on(sink.migrate()).unwrap();
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    block_on(sink.write_batch(&[
        StoredEvent::Audit(AuditRecord {
            ts,
            message: "started".into(),
            link: None,
        }),
        StoredEvent::Metric(MetricSample {
            ts,
            module: "kperf".into(),
            name: "kperf.tcp_retrans".into(),
            labels: Default::default(),
            value: 1.0,
        }),
    ]))
    .unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let machines = runtime.block_on(async {
        let (client, connection) = tokio_postgres::connect(&opts["url"], tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        let schema = &opts["schema"];
        let mut machines = Vec::new();
        for table in ["events", "metrics"] {
            let rows = client
                .query(&format!("SELECT machine FROM {schema}.{table}"), &[])
                .await
                .unwrap();
            machines.extend(rows.iter().map(|r| r.get::<_, Option<String>>(0)));
        }
        machines
    });
    assert_eq!(
        machines,
        [
            Some("laptop.example.com".to_owned()),
            Some("laptop.example.com".to_owned())
        ]
    );
}

/// `packaging/postgres/roles.sql`: a computer's role may insert only rows naming itself, and may
/// not read or delete history; scribed notices and leaves retention and reads to others.
#[test]
fn an_insert_only_role_writes_its_own_rows_and_nothing_else() {
    use scribe_storage_api::{AuditRecord, EventQuery, EventSink, StorageError, StoredEvent};
    let Some(owner) = options() else { return };
    let schema = owner["schema"].clone();
    let role = format!("scribe_test_w_{schema}");
    let owner_sink = PostgresSink::from_options("owner", &owner).unwrap();
    block_on(owner_sink.migrate()).unwrap();
    assert_eq!(owner_sink.may_read_and_delete(), (true, true));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let connect = |url: String| {
        runtime.block_on(async move {
            let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            client
        })
    };
    let admin = connect(owner["url"].clone());
    runtime
        .block_on(admin.batch_execute(&format!(
            "SET search_path TO {schema};\n{}\nCREATE ROLE {role} LOGIN PASSWORD 'w' IN ROLE scribe_writer;",
            include_str!("../../../../packaging/postgres/roles.sql")
        )))
        .unwrap();

    // The owner's URL with the new role's name and password.
    let url = &owner["url"];
    let (scheme, rest) = url.split_once("://").unwrap();
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let writer_url = format!("{scheme}://{role}:w@{host}");
    let writer = |machine: &str| {
        let mut o = owner.clone();
        o.insert("url".into(), writer_url.clone());
        o.insert("machine".into(), machine.into());
        PostgresSink::from_options("writer", &o).unwrap()
    };
    let event = |message: &str| {
        StoredEvent::Audit(AuditRecord {
            ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            message: message.into(),
            link: None,
        })
    };

    let sink = writer(&role);
    block_on(sink.migrate()).unwrap();
    assert_eq!(sink.may_read_and_delete(), (false, false));
    let caps = sink.capabilities();
    assert!(!caps.queryable && caps.native_retention, "{caps:?}");
    block_on(sink.write_batch(&[event("own")])).unwrap();
    assert_eq!(
        block_on(sink.prune(&scribe_storage_api::Prune {
            audit: Some(std::time::SystemTime::now()),
            ..Default::default()
        }))
        .unwrap()
        .total(),
        0
    );
    assert!(matches!(
        block_on(sink.query(&EventQuery::default())),
        Err(StorageError::Unsupported(_))
    ));
    // Rows under another computer's name are refused.
    let forger = writer("laptop.example.com");
    block_on(forger.migrate()).unwrap();
    assert!(block_on(forger.write_batch(&[event("forged")])).is_err());

    let direct = connect(writer_url.clone());
    for sql in [
        format!("SELECT count(*) FROM {schema}.events"),
        format!("DELETE FROM {schema}.events"),
        format!("UPDATE {schema}.events SET machine = 'x'"),
    ] {
        let err = runtime.block_on(direct.batch_execute(&sql)).unwrap_err();
        let message = err.as_db_error().map(|d| d.message().to_owned());
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("permission denied")),
            "{sql}: {message:?}"
        );
    }

    let rows = runtime
        .block_on(admin.query(
            &format!("SELECT machine, payload->>'message' FROM {schema}.events"),
            &[],
        ))
        .unwrap();
    let seen: Vec<(Option<String>, Option<String>)> =
        rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(seen, [(Some(role.clone()), Some("own".to_owned()))]);
    drop(direct);
    let _ = runtime.block_on(admin.batch_execute(&format!("DROP ROLE {role}")));
}

/// A database away when scribed starts: `migrate` fails, and the first write once it is back
/// creates the tables first (the events spooled meanwhile go into up-to-date tables).
#[test]
fn a_database_away_at_start_is_migrated_when_it_comes_back() {
    use scribe_storage_api::{AuditRecord, EventQuery, EventSink, StoredEvent};
    use std::net::{TcpListener, TcpStream};
    let Some(mut opts) = options() else { return };
    let url = opts["url"].clone();
    let (scheme, rest) = url.split_once("://").unwrap();
    let (user, location) = rest.rsplit_once('@').unwrap();
    let (target, path) = location.split_once('/').unwrap();
    let target = target.to_owned();
    // A free port with nothing listening on it yet.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    opts.insert(
        "url".into(),
        format!("{scheme}://{user}@127.0.0.1:{port}/{path}"),
    );
    let sink = PostgresSink::from_options("away", &opts).unwrap();
    assert!(block_on(sink.migrate()).is_err());

    // The database comes back: forward the port to it.
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(client) = client else { return };
            let Ok(server) = TcpStream::connect(&target) else {
                return;
            };
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    block_on(sink.write_batch(&[StoredEvent::Audit(AuditRecord {
        ts,
        message: "spooled while away".into(),
        link: None,
    })]))
    .expect("migrated, then written");
    let page = block_on(sink.query(&EventQuery::default())).unwrap();
    assert_eq!(page.items.len(), 1);
}

/// `packaging/postgres/roles.sql`: a computer in `scribe_state` reads and changes only state
/// rows under its own name.
#[test]
fn a_state_role_sees_only_its_own_state() {
    use scribe_storage_api::{AlertState, StateStore};
    let Some(owner) = options() else { return };
    let schema = owner["schema"].clone();
    let role = format!("scribe_test_s_{schema}");
    let owner_store = store(&owner, "other.example.com");
    block_on(owner_store.migrate()).unwrap();
    let alert = |key: &str| AlertState {
        key: key.into(),
        last_alerted: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        acknowledged: false,
        muted_until: None,
    };
    block_on(owner_store.put_alert_state(&alert("theirs"))).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (admin, connection) = runtime
        .block_on(tokio_postgres::connect(
            &owner["url"],
            tokio_postgres::NoTls,
        ))
        .unwrap();
    runtime.spawn(connection);
    runtime
        .block_on(admin.batch_execute(&format!(
            "SET search_path TO {schema};\n{}\nCREATE ROLE {role} LOGIN PASSWORD 's' IN ROLE scribe_state;",
            include_str!("../../../../packaging/postgres/roles.sql")
        )))
        .unwrap();

    let url = &owner["url"];
    let (scheme, rest) = url.split_once("://").unwrap();
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let mut mine = owner.clone();
    mine.insert("url".into(), format!("{scheme}://{role}:s@{host}"));
    let own = store(&mine, &role);
    block_on(own.migrate()).unwrap();
    block_on(own.put_alert_state(&alert("mine"))).unwrap();
    let keys: Vec<String> = block_on(own.alert_states())
        .unwrap()
        .into_iter()
        .map(|s| s.key)
        .collect();
    assert_eq!(keys, ["mine"]);
    // Under another computer's name: no rows to see, and writes are refused.
    let forger = store(&mine, "other.example.com");
    assert!(block_on(forger.alert_states()).unwrap().is_empty());
    assert!(block_on(forger.put_alert_state(&alert("forged"))).is_err());
    let theirs = block_on(owner_store.alert_states()).unwrap();
    assert_eq!(theirs.len(), 1, "{theirs:?}");
    drop((own, forger));
    let _ =
        runtime.block_on(admin.batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role}")));
}

#[test]
fn metric_reads_keep_to_this_machine() {
    use scribe_core::MetricSample;
    use scribe_storage_api::{EventSink, MetricQuery, StoredEvent};
    let Some(opts) = options() else { return };
    let sink_of = |machine: &str| {
        let mut opts = opts.clone();
        opts.insert("machine".to_owned(), machine.to_owned());
        PostgresSink::from_options(machine, &opts).unwrap()
    };
    let (laptop, server) = (sink_of("laptop.example.com"), sink_of("server.example.net"));
    block_on(laptop.migrate()).unwrap();
    let sample = |value: f64| {
        StoredEvent::Metric(MetricSample {
            ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            module: "kperf".into(),
            name: "kperf.srtt_ms".into(),
            labels: [("host".to_owned(), "api.example.com".to_owned())].into(),
            value,
        })
    };
    block_on(laptop.write_batch(&[sample(10.0)])).unwrap();
    block_on(server.write_batch(&[sample(90.0), sample(91.0)])).unwrap();
    let query = MetricQuery {
        name: "kperf.srtt_ms".into(),
        ..Default::default()
    };
    let mine = block_on(laptop.metrics(&query)).unwrap();
    assert_eq!(
        mine.items.iter().map(|m| m.value).collect::<Vec<_>>(),
        [10.0]
    );
    let series = block_on(server.metric_series("kperf.", None, 10)).unwrap();
    assert_eq!(series.len(), 1);
    assert_eq!(series[0].samples, 2);
    // Without a machine, the whole fleet's rows.
    let mut fleet = opts.clone();
    fleet.remove("machine");
    let all = PostgresSink::from_options("fleet", &fleet).unwrap();
    assert_eq!(block_on(all.metrics(&query)).unwrap().total, Some(3));
}
