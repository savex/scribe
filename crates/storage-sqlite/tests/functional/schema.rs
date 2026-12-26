//! The migration runner on new files, on the released snapshots and on files from the future.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use scribe_storage_api::{Health, StateStore, StorageError, SCHEMA_VERSION};
use scribe_storage_conformance::block_on;
use scribe_storage_sqlite::SqliteStore;

fn store(path: &Path) -> SqliteStore {
    let options = HashMap::from([("path".to_owned(), path.to_string_lossy().into_owned())]);
    SqliteStore::from_options(&options).unwrap()
}

fn snapshot(version: u32, dir: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../testdata/db/sqlite/v{version}.db"));
    let dst = dir.join(format!("v{version}.db"));
    std::fs::copy(src, &dst).unwrap();
    dst
}

fn rusqlite_open(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

#[test]
fn a_new_file_gets_every_migration() {
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&dir.path().join("state.db"));
    assert_eq!(s.schema_version().unwrap(), 0);
    assert!(matches!(block_on(s.health()), Health::Degraded(_)));
    block_on(s.migrate()).unwrap();
    assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
    block_on(s.migrate()).unwrap();
    assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(block_on(s.health()), Health::Ok);
}

#[test]
fn refuses_a_database_from_a_newer_scribed() {
    let dir = scribe_test_support::tempdir().unwrap();
    let path = snapshot(SCHEMA_VERSION, dir.path());
    let conn = rusqlite_open(&path);
    conn.execute(
        "INSERT INTO schema_migrations (version, applied_at) VALUES (99, 0)",
        [],
    )
    .unwrap();
    drop(conn);
    let err = block_on(store(&path).migrate()).unwrap_err();
    assert!(matches!(err, StorageError::Data(_)), "{err}");
    assert!(
        err.to_string()
            .contains("schema version 99, newer than this scribed reads"),
        "{err}"
    );
}

#[test]
fn an_unopenable_path_is_reported() {
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&dir.path().join("missing-dir").join("state.db"));
    let err = block_on(s.migrate()).unwrap_err();
    assert!(err.to_string().contains("cannot open"), "{err}");
    assert!(matches!(block_on(s.health()), Health::Down(_)));
}

#[test]
fn v2_migrates_to_v3_and_flags_ip_hosts() {
    use scribe_storage_api::StateStore;
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(2, dir.path()));
    block_on(s.migrate()).unwrap();
    let ip = block_on(s.get_host("198.51.100.7")).unwrap().unwrap();
    assert!(
        ip.unresolved,
        "IP hosts stored before v3 count as unresolved"
    );
    let named = block_on(s.get_host("api.example.com")).unwrap().unwrap();
    assert!(!named.unresolved);
    assert!(block_on(s.process_hosts(None)).unwrap().is_empty());
}

#[test]
fn the_v3_snapshot_reads_back() {
    use scribe_storage_api::StateStore;
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(3, dir.path()));
    block_on(s.migrate()).unwrap();
    let ech = block_on(s.get_host("public.example.com")).unwrap().unwrap();
    assert!(ech.unresolved);
    let curl = block_on(s.process_hosts(Some("/usr/bin/curl"))).unwrap();
    let hosts: Vec<_> = curl
        .iter()
        .map(|r| (r.host.as_str(), r.conn_count, r.bytes_out))
        .collect();
    assert_eq!(
        hosts,
        [("plain.example.com", 1, 96), ("public.example.com", 1, 512)]
    );
}

#[test]
fn v3_migrates_to_v4_with_empty_hourly_buckets() {
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(3, dir.path()));
    block_on(s.migrate()).unwrap();
    assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
    let hours = block_on(s.host_hours("api.example.com", std::time::UNIX_EPOCH)).unwrap();
    assert!(hours.is_empty(), "hours before v4 were never counted");
}

#[test]
fn the_v4_snapshot_reads_back() {
    use std::time::{Duration, UNIX_EPOCH};
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(4, dir.path()));
    block_on(s.migrate()).unwrap();
    let hours = block_on(s.host_hours("api.example.com", UNIX_EPOCH)).unwrap();
    let rows: Vec<_> = hours
        .iter()
        .map(|b| (b.hour, b.conn_count, b.bytes_out))
        .collect();
    assert_eq!(
        rows,
        [
            (
                UNIX_EPOCH + Duration::from_millis(1_700_298_000_000),
                3,
                1536
            ),
            (
                UNIX_EPOCH + Duration::from_millis(1_700_301_600_000),
                1,
                512
            )
        ]
    );
}

#[test]
fn the_v8_snapshot_reads_back_and_older_alert_states_are_not_muted() {
    use std::time::{Duration, UNIX_EPOCH};
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(8, dir.path()));
    block_on(s.migrate()).unwrap();
    let muted: Vec<_> = block_on(s.alert_states())
        .unwrap()
        .into_iter()
        .filter_map(|a| Some((a.key, a.muted_until?)))
        .collect();
    let until = UNIX_EPOCH + Duration::from_millis(1_700_786_400_000);
    assert_eq!(
        muted,
        [("muted.example.com|/usr/bin/curl".to_owned(), until)]
    );
    let s = store(&snapshot(7, &{
        let old = dir.path().join("old");
        std::fs::create_dir(&old).unwrap();
        old
    }));
    block_on(s.migrate()).unwrap();
    let old = block_on(s.alert_states()).unwrap();
    assert!(!old.is_empty() && old.iter().all(|a| a.muted_until.is_none()));
}

#[test]
fn v4_migrates_to_v5_and_old_rows_name_no_machine() {
    let dir = scribe_test_support::tempdir().unwrap();
    let path = snapshot(4, dir.path());
    let s = store(&path);
    block_on(s.migrate()).unwrap();
    assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION, "v5 and later");
    let db = rusqlite_open(&path);
    let named: i64 = db
        .query_row(
            "SELECT count(*) FROM events WHERE machine IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(named, 0, "rows from before v5 have no machine");
}

#[test]
fn the_v5_snapshot_reads_back() {
    let dir = scribe_test_support::tempdir().unwrap();
    let path = snapshot(5, dir.path());
    block_on(store(&path).migrate()).unwrap();
    let db = rusqlite_open(&path);
    let rows: Vec<(i64, Option<String>)> = db
        .prepare("SELECT id, machine FROM events ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows.last(),
        Some(&(8, Some("laptop.example.com".to_owned())))
    );
    assert!(rows[..rows.len() - 1].iter().all(|(_, m)| m.is_none()));
    let metric: Option<String> = db
        .query_row("SELECT machine FROM metrics WHERE id = 2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(metric.as_deref(), Some("laptop.example.com"));
}

#[test]
fn the_v9_snapshot_reads_back_and_older_hosts_have_no_types() {
    use scribe_core::ConnType;
    use scribe_storage_api::{Host, HostQuery};
    let dir = scribe_test_support::tempdir().unwrap();
    let s = store(&snapshot(9, dir.path()));
    block_on(s.migrate()).unwrap();
    let counts: Vec<(String, i64)> = rusqlite_open(&dir.path().join("v9.db"))
        .prepare("SELECT conn_type, conn_count FROM host_types WHERE host = 'typed.example.com' ORDER BY 1")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(counts, [("https".to_owned(), 5), ("ssh".to_owned(), 2)]);
    let old = dir.path().join("old");
    std::fs::create_dir(&old).unwrap();
    let s = store(&snapshot(8, &old));
    block_on(s.migrate()).unwrap();
    let hosts: Vec<Host> = block_on(s.list_hosts(&HostQuery::default())).unwrap().items;
    assert!(!hosts.is_empty() && hosts.iter().all(|h| h.types.is_empty()));
    let ssh = HostQuery {
        conn_type: Some(ConnType::Ssh),
        ..Default::default()
    };
    assert!(block_on(s.list_hosts(&ssh)).unwrap().items.is_empty());
}
