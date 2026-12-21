//! The adapters chosen in scribed (`SetInterfaces`) against `[sensor] interfaces` in scribe.toml.

use scribe_daemon::interfaces::{effective, save, FILE};

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn the_choice_wins_until_the_file_changes() {
    let dir = scribe_test_support::tempdir().unwrap();
    let file = names(&[]);
    assert_eq!(
        effective(dir.path(), &file),
        file,
        "nothing chosen: the file"
    );
    save(dir.path(), &names(&["eth1"]), &file).unwrap();
    assert_eq!(effective(dir.path(), &file), names(&["eth1"]));
    // Someone edits scribe.toml: the file wins and the choice is gone.
    let edited = names(&["eth2"]);
    assert_eq!(effective(dir.path(), &edited), edited);
    assert!(!dir.path().join(FILE).exists());
    assert_eq!(effective(dir.path(), &file), file);
}

#[test]
fn choosing_what_the_file_says_forgets_the_choice() {
    let dir = scribe_test_support::tempdir().unwrap();
    let file = names(&["eth0"]);
    save(dir.path(), &names(&[]), &file).unwrap();
    assert_eq!(
        effective(dir.path(), &file),
        names(&[]),
        "automatic over eth0"
    );
    save(dir.path(), &file, &file).unwrap();
    assert!(!dir.path().join(FILE).exists());
    assert_eq!(effective(dir.path(), &file), file);
}
