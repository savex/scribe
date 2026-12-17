#[cfg(unix)]
#[test]
fn tempdir_is_private_whatever_the_umask() {
    use std::os::unix::fs::PermissionsExt;
    // The process umask is global state, so it isn't changed here: `0700` survives every umask, so
    // the mode alone shows the directory stays private under 002 as under 022.
    let dir = scribe_test_support::tempdir().unwrap();
    let mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "mode {mode:o}");
}

#[cfg(unix)]
#[test]
fn write_private_makes_an_owner_only_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join("scribe.toml");
    scribe_test_support::write_private(&path, "mode = 'learn'\n").unwrap();
    scribe_test_support::write_private(&path, "mode = 'alert'\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "mode = 'alert'\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "mode {mode:o}");
}
