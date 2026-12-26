//! The audit / alert chain (NFR-18) and StrictModes start-up checks.

use std::time::{Duration, UNIX_EPOCH};

use scribe_daemon::chain::{verify, Chain, ChainProblem};
use scribe_storage_api::{AlertRecord, AuditRecord, StoredEvent};

fn audit(n: u64, message: &str) -> StoredEvent {
    StoredEvent::Audit(AuditRecord {
        ts: UNIX_EPOCH + Duration::from_secs(1_700_000_000 + n),
        message: message.into(),
        link: None,
    })
}

fn alert(n: u64) -> StoredEvent {
    StoredEvent::Alert(AlertRecord {
        conn_type: None,
        ts: UNIX_EPOCH + Duration::from_secs(1_700_000_000 + n),
        host: Some("docs.example.com".into()),
        dst_ip: "192.0.2.12".parse().unwrap(),
        dst_port: 443,
        process_path: None,
        score: 0,
        reason: "unlisted_host".into(),
        notes: Default::default(),
        link: None,
    })
}

fn sealed(dir: &std::path::Path) -> (Chain, Vec<StoredEvent>) {
    let mut chain = Chain::open(dir).unwrap();
    let mut events = vec![
        audit(0, "scribed started"),
        alert(1),
        audit(2, "hibernate by admin"),
        audit(3, "wakeup by admin"),
    ];
    chain.seal(&mut events).unwrap();
    (chain, events)
}

#[test]
fn sealed_records_verify_and_continue_across_restarts() {
    let dir = scribe_test_support::tempdir().unwrap();
    let (chain, mut events) = sealed(dir.path());
    assert_eq!(chain.seq(), 4);
    assert!(verify(chain.key(), &events).is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(scribe_daemon::chain::KEY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(chain);

    let mut reopened = Chain::open(dir.path()).unwrap();
    assert_eq!(reopened.seq(), 4, "the chain continues after a restart");
    let mut more = vec![audit(4, "scribed started again")];
    reopened.seal(&mut more).unwrap();
    events.extend(more);
    assert!(verify(reopened.key(), &events).is_empty());
}

#[test]
fn deleted_and_edited_records_show_up() {
    let dir = scribe_test_support::tempdir().unwrap();
    let (chain, events) = sealed(dir.path());

    let mut deleted = events.clone();
    deleted.remove(1);
    assert_eq!(
        verify(chain.key(), &deleted),
        [ChainProblem::Gap { after: 1, next: 3 }]
    );

    let mut edited = events.clone();
    if let StoredEvent::Audit(a) = &mut edited[2] {
        a.message = "nothing happened".into();
    }
    assert_eq!(
        verify(chain.key(), &edited),
        [ChainProblem::Mismatch { seq: 4 }]
    );

    let mut unlinked = events;
    unlinked.push(audit(9, "written before the chain"));
    assert_eq!(verify(chain.key(), &unlinked), [ChainProblem::Unlinked]);
}

#[test]
fn flows_are_not_part_of_the_chain() {
    let dir = scribe_test_support::tempdir().unwrap();
    let mut chain = Chain::open(dir.path()).unwrap();
    let mut events = vec![StoredEvent::Flow(
        scribe_test_support::flow("192.0.2.10:443").build(),
    )];
    chain.seal(&mut events).unwrap();
    assert_eq!(chain.seq(), 0);
    assert!(!dir.path().join(scribe_daemon::chain::STATE_FILE).exists());
}

#[test]
fn the_state_file_survives_a_torn_slot_and_reads_the_old_format() {
    use scribe_daemon::chain::STATE_FILE;
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join(STATE_FILE);
    let (mut chain, _) = sealed(dir.path()); // seq 4: both slots written at the first save
    chain.seal(&mut [audit(4, "more")]).unwrap(); // seq 5 into slot 1, in place
    drop(chain);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.len(), 256, "two fixed slots");
    assert_eq!(Chain::open(dir.path()).unwrap().seq(), 5);

    // A torn (or edited) newest slot is ignored: the other slot, one batch older, is used.
    let mut torn = text.clone().into_bytes();
    torn[128 + 10] = if torn[128 + 10] == b'0' { b'1' } else { b'0' };
    std::fs::write(&path, &torn).unwrap();
    assert_eq!(Chain::open(dir.path()).unwrap().seq(), 4);

    // Both slots unreadable: scribed refuses to start rather than restart the sequence.
    std::fs::write(&path, " ".repeat(256)).unwrap();
    assert!(Chain::open(dir.path()).is_err());

    // The one-line format of earlier versions is read and replaced on the next save.
    std::fs::write(&path, format!("7 {}\n", "ab".repeat(32))).unwrap();
    let mut old = Chain::open(dir.path()).unwrap();
    assert_eq!(old.seq(), 7);
    old.seal(&mut [audit(8, "after upgrade")]).unwrap();
    drop(old);
    assert!(std::fs::read_to_string(&path).unwrap().starts_with("v2 8 "));
    assert_eq!(Chain::open(dir.path()).unwrap().seq(), 8);
}

#[test]
fn the_chain_survives_the_storage_codec() {
    let dir = scribe_test_support::tempdir().unwrap();
    let (chain, events) = sealed(dir.path());
    let decoded: Vec<StoredEvent> = events
        .iter()
        .map(|e| scribe_storage_api::codec::decode(scribe_storage_api::codec::encode(e)).unwrap())
        .collect();
    assert!(verify(chain.key(), &decoded).is_empty());
}

#[cfg(unix)]
#[test]
fn strict_modes_refuse_writable_config_and_data_dir() {
    use scribe_core::platform::DefaultPaths;
    use scribe_daemon::config::load_settings;
    use scribe_daemon::security::strict_modes;
    use std::os::unix::fs::PermissionsExt;
    let dir = scribe_test_support::tempdir().unwrap();
    let data = dir.path().join("data");
    scribe_daemon::security::create_dir(&data).unwrap();
    let config = dir.path().join("scribe.toml");
    scribe_test_support::write_private(
        &config,
        format!("data_dir = '{}'\n[log]\nfile = ''\n", data.display()),
    )
    .unwrap();
    let _ = DefaultPaths::current();
    let settings = load_settings(Some(&config), None).unwrap();
    assert!(strict_modes(&settings).is_ok());

    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = strict_modes(&settings).unwrap_err();
    assert!(
        err.contains("config file") && err.contains("mode 666"),
        "{err}"
    );
    assert!(
        err.contains("data_dir") && err.contains("chmod go-w"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn folders_scribed_creates_are_0750_whatever_the_umask() {
    use scribe_daemon::security::create_dir;
    use std::os::unix::fs::PermissionsExt;
    let dir = scribe_test_support::tempdir().unwrap();
    let spool = dir.path().join("data").join("spool");
    create_dir(&spool).unwrap();
    create_dir(&spool).unwrap(); // already there: fine
    for path in [dir.path().join("data"), spool] {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750, "{} mode {mode:o}", path.display());
    }
}

#[test]
fn what_scribed_deleted_itself_is_told_from_tampering() {
    use scribe_daemon::api::audit_report;
    use scribe_daemon::chain::{Removed, REMOVED_FILE};
    let dir = scribe_test_support::tempdir().unwrap();
    let (chain, events) = sealed(dir.path());
    let removed = Removed::open(dir.path(), chain.key().clone());
    removed.note("local", &[3, 1]).unwrap();
    removed.note("local", &[2]).unwrap();
    assert!(removed.explains("local", 1, 3));
    assert!(!removed.explains("local", 1, 4) && !removed.explains("other", 1, 1));

    let problems = |removed: &Removed, kept: &[StoredEvent]| {
        audit_report(chain.key(), kept, chain.seq(), |a, b| {
            removed.explains("local", a, b)
        })
        .problems
        .len()
    };
    assert_eq!(problems(&removed, &events[3..]), 0, "1 to 3 are noted");
    assert_eq!(problems(&removed, &events[..3]), 1, "4 is not");
    let hole = [events[0].clone(), events[3].clone()];
    assert_eq!(problems(&removed, &hole), 0);

    // Kept across restarts; edited by hand it explains nothing.
    let again = Removed::open(dir.path(), chain.key().clone());
    assert_eq!(problems(&again, &hole), 0);
    let path = dir.path().join(REMOVED_FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("[1,3]", "[1,4]")).unwrap();
    let forged = Removed::open(dir.path(), chain.key().clone());
    assert_eq!(problems(&forged, &hole), 1);
}
