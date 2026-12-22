//! Editing `scribe.toml` from a client (ui-spec 2.7): secrets shown as `<set>` and put back,
//! settings a client may not change, the module list, the fingerprint and the check without
//! scribed.

use scribe_api::config_file::{
    changed_paths, fingerprint, is_locked, locked_changes, offline_check, redact, restore,
    set_module, EditError, EDIT_NOTE, REDACTED,
};
use scribe_api::pb;

const FILE: &str = r#"# scribed configuration
mode = "caution"            # learn | caution | alert
data_dir = "/var/lib/scribe"

[modules]
enabled = ["url"]           # modules to start

[[storage.sinks]]
name = "central"
kind = "postgres"
url = "postgres://scribe:hunter2@db.example.net/scribe"
credentials = "keychain:scribe/postgres"

[[alerts.webhooks]]
name = "ops"
url = "https://hooks.example.com/scribe"
secret = "s3cr3t-value"
"#;

#[test]
fn redact_hides_every_secret_and_keeps_comments() {
    let shown = redact(FILE).unwrap();
    for secret in ["hunter2", "keychain:scribe/postgres", "s3cr3t-value"] {
        assert!(!shown.contains(secret), "{secret} shown:\n{shown}");
    }
    assert!(shown.contains(&format!(
        "postgres://scribe:{REDACTED}@db.example.net/scribe"
    )));
    assert!(shown.contains(&format!("credentials = \"{REDACTED}\"")));
    assert!(shown.contains("# learn | caution | alert"), "comments kept");
    assert!(shown.contains("# modules to start"));
}

#[test]
fn restore_puts_the_files_secrets_back_by_key_path() {
    let edited = redact(FILE).unwrap().replace("\"caution\"", "\"learn\"");
    let back = restore(&edited, FILE).unwrap();
    assert!(back.contains("hunter2") && back.contains("keychain:scribe/postgres"));
    assert!(back.contains("s3cr3t-value"));
    assert!(back.contains("mode = \"learn\""));
    assert_eq!(changed_paths(FILE, &back).unwrap(), ["mode"]);
}

#[test]
fn restore_matches_array_entries_by_name_not_place() {
    // The webhook moved above a new one: its secret follows its name.
    let edited = redact(FILE).unwrap().replace(
        "[[alerts.webhooks]]\nname = \"ops\"",
        "[[alerts.webhooks]]\nname = \"new\"\nurl = \"https://hooks.example.net/x\"\nsecret = \"typed\"\n\n[[alerts.webhooks]]\nname = \"ops\"",
    );
    let back = restore(&edited, FILE).unwrap();
    let ops = back.find("name = \"ops\"").unwrap();
    assert!(back[ops..].contains("s3cr3t-value"), "{back}");
    assert!(back.contains("secret = \"typed\""));
}

#[test]
fn set_where_the_file_has_nothing_is_refused() {
    let edited = format!(
        "{}\n[[alerts.webhooks]]\nname = \"new\"\nsecret = \"{REDACTED}\"\n",
        redact(FILE).unwrap()
    );
    let err = restore(&edited, FILE).unwrap_err();
    assert!(
        matches!(err, EditError::NoSavedValue(ref p) if p.contains("secret")),
        "{err}"
    );
}

#[test]
fn locked_settings_are_reported_and_others_are_not() {
    let moved = FILE.replace("/var/lib/scribe", "/tmp/elsewhere");
    assert_eq!(locked_changes(FILE, &moved).unwrap(), ["data_dir"]);
    let redirected = FILE.replace("db.example.net", "db.example.com");
    assert_eq!(
        locked_changes(FILE, &redirected).unwrap(),
        ["storage.sinks.[central].url"]
    );
    let new_secret = FILE.replace("s3cr3t-value", "other");
    assert_eq!(
        locked_changes(FILE, &new_secret).unwrap(),
        ["alerts.webhooks.[ops].secret"]
    );
    let mode = FILE.replace("\"caution\"", "\"alert\"");
    assert!(locked_changes(FILE, &mode).unwrap().is_empty());
    for path in [
        "api.socket",
        "storage.state.kind",
        "log.file",
        "daemon.user",
        "modules.kperf.token",
    ] {
        assert!(is_locked(path), "{path}");
    }
    for path in [
        "mode",
        "modules.enabled",
        "alerts.webhooks.[ops].url",
        "log.level",
        "storage.spool.max",
    ] {
        assert!(!is_locked(path), "{path}");
    }
    assert!(EDIT_NOTE.contains("with scribed stopped"));
}

#[test]
fn set_module_edits_the_list_and_keeps_its_comment() {
    let on = set_module(FILE, &[], "kperf", true).unwrap();
    assert!(on.contains("enabled = [\"url\", \"kperf\"]"), "{on}");
    assert!(on.contains("# modules to start"));
    let off = set_module(&on, &[], "url", false).unwrap();
    assert!(off.contains("enabled = [\"kperf\"]"), "{off}");
    assert_eq!(changed_paths(FILE, &off).unwrap(), ["modules.enabled"]);
    // No list in the file: start from the one scribed runs with.
    let bare = set_module(
        "mode = \"learn\"\n",
        &["url".into(), "heartbeat".into()],
        "encdns",
        true,
    )
    .unwrap();
    assert!(
        bare.contains("enabled = [\"url\", \"heartbeat\", \"encdns\"]"),
        "{bare}"
    );
}

#[test]
fn syntax_errors_say_where() {
    let err = redact("mode = \"learn\"\n[modules\n").unwrap_err();
    let (line, column, message) = err.at();
    assert_eq!((line, column), (2, 9));
    assert!(message.contains("unclosed table"), "{message}");
    assert!(err.to_string().starts_with("line 2, column 9: "));
}

#[test]
fn the_fingerprint_follows_the_bytes() {
    assert_eq!(fingerprint(b"a"), fingerprint(b"a"));
    assert_ne!(fingerprint(b"a"), fingerprint(b"a "));
    assert_eq!(fingerprint(b"").len(), 64);
}

#[test]
fn offline_check_without_scribed() {
    let shown = redact(FILE).unwrap();
    let file = pb::ConfigFile {
        toml: shown.clone(),
        path: "/etc/scribe/scribe.toml".into(),
        fingerprint: fingerprint(FILE.as_bytes()),
        note: EDIT_NOTE.into(),
    };
    let ok = offline_check(
        &file,
        &shown.replace("\"caution\"", "\"learn\""),
        &file.fingerprint,
    );
    assert!(
        ok.ok && ok.applied == ["mode"] && ok.needs_restart.is_empty(),
        "{ok:?}"
    );
    let restart = offline_check(
        &file,
        &shown.replace("[\"url\"]", "[\"url\", \"kperf\"]"),
        &file.fingerprint,
    );
    assert!(
        restart.ok && restart.needs_restart == ["modules.enabled"],
        "{restart:?}"
    );
    let locked = offline_check(
        &file,
        &shown.replace("/var/lib/scribe", "/srv"),
        &file.fingerprint,
    );
    assert!(!locked.ok && locked.locked == ["data_dir"], "{locked:?}");
    let stale = offline_check(&file, &shown, "0000");
    assert!(!stale.ok && stale.stale);
    let broken = offline_check(&file, "[modules\n", &file.fingerprint);
    assert!(!broken.ok && broken.problems[0].line == 1, "{broken:?}");
}
