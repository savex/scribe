//! Control calls through UAC (Windows, phase 16 step 5): the `scribe.exe` command each action
//! becomes, its Windows command line, and the message for each way it can end. The elevated run
//! itself is checked by hand on Windows (a UAC prompt needs a person).

use std::path::Path;

use scribe_ui_core::action::Action;
use scribe_ui_core::uac::{cli_args, command_line, outcome, save_args, Run, CANCELLED, PROMPT};
use scribe_ui_core::Level;

#[test]
fn each_control_action_is_one_cli_command_for_the_same_socket() {
    let socket = Path::new(r"\\.\pipe\scribe");
    let args = |a: Action| cli_args(&a, socket).unwrap()[2..].join(" ");
    assert_eq!(args(Action::Acknowledge { id: 42 }), "alerts ack 42");
    let mute = Action::Mute {
        id: 42,
        for_s: 3600,
    };
    assert_eq!(args(mute), "alerts mute 42 --for 3600s");
    assert_eq!(args(Action::Reopen { id: 42 }), "alerts unack 42");
    assert_eq!(
        args(Action::BaselineAdd {
            hosts: vec!["a.example.com".into(), "-x.example.com".into()]
        }),
        "baseline add -- a.example.com -x.example.com",
        "`--`: a host is never an option"
    );
    assert_eq!(
        args(Action::BaselineRemove {
            hosts: vec!["a.example.com".into()]
        }),
        "baseline rm -- a.example.com"
    );
    assert_eq!(
        args(Action::SetInterfaces {
            names: vec!["Ethernet 2".into(), "-x".into()]
        }),
        "interfaces set -- Ethernet 2 -x",
        "`--`: an adapter is never an option"
    );
    assert_eq!(
        args(Action::SetInterfaces { names: vec![] }),
        "interfaces set --auto"
    );
    assert_eq!(
        args(Action::SetMode {
            mode: "alert".into()
        }),
        "mode alert"
    );
    assert_eq!(
        args(Action::Hibernate { for_s: Some(3600) }),
        "daemon hibernate --for 3600s"
    );
    assert_eq!(args(Action::Hibernate { for_s: None }), "daemon hibernate");
    assert_eq!(args(Action::Wakeup), "daemon wakeup");
    assert_eq!(
        args(Action::Reset {
            counters: true,
            caches: false,
            config: true
        }),
        "daemon reset --counters --config"
    );
    let filter = scribe_api::pb::RecordFilter {
        program: "--yes".into(),
        port: 8443,
        alerted: true,
        ..Default::default()
    };
    let clean = |alerts| {
        args(Action::CleanUp(scribe_ui_core::action::Cleanup {
            alerts,
            request: scribe_api::pb::PruneHistoryRequest {
                older_than_s: Some(86_400),
                filter: Some(filter.clone()),
                include_kept: true,
                ..Default::default()
            },
        }))
    };
    let rest = "--yes --older-than=86400s --program=--yes --port=8443 --alerted --include-kept";
    assert_eq!(clean(false), format!("storage prune {rest}"));
    assert_eq!(clean(true), format!("alerts prune {rest}"));
    let add = Action::KeepRules {
        add: vec![scribe_api::pb::KeepRule {
            filter: Some(filter),
            ..Default::default()
        }],
        remove: vec![],
    };
    assert_eq!(
        args(add),
        "storage keep add --program=--yes --port=8443 --alerted --for=forever"
    );
    let remove = Action::KeepRules {
        add: vec![],
        remove: vec![3],
    };
    assert_eq!(args(remove), "storage keep rm 3");
    let full = cli_args(&Action::Wakeup, socket).unwrap();
    assert_eq!(
        full[..2],
        ["--socket".to_owned(), r"\\.\pipe\scribe".to_owned()]
    );
    let refused = cli_args(&Action::StopCapture, socket).unwrap_err();
    assert!(
        refused.text.contains("elevated terminal"),
        "{}",
        refused.text
    );
}

#[test]
fn command_lines_quote_as_windows_reads_them() {
    let line = command_line(&[
        "--socket".into(),
        r"C:\Program Files\scribe\api".into(),
        "mode".into(),
        "alert".into(),
        r#"say "hi""#.into(),
        r"ends\".into(),
        String::new(),
    ]);
    assert_eq!(
        line,
        r#"--socket "C:\Program Files\scribe\api" mode alert "say \"hi\"" ends\ """#
    );
    assert_eq!(command_line(&[r"a b\".into()]), r#""a b\\""#);
}

#[test]
fn the_exit_decides_the_message_and_what_changes_here() {
    let ack = Action::Acknowledge { id: 3 };
    let done = outcome(&ack, Run::Exited(0));
    assert_eq!(done.message.level, Level::Ok);
    assert_eq!(done.effect.acknowledged, Some(3));
    let failed = outcome(&ack, Run::Exited(2));
    assert_eq!(failed.message.level, Level::Error);
    assert!(failed.message.text.contains("exited with 2"));
    assert_eq!(failed.effect.acknowledged, None);
    let declined = outcome(&ack, Run::NotStarted(CANCELLED));
    assert_eq!(declined.message.level, Level::Warn);
    assert!(declined
        .message
        .text
        .contains("cancelled in the UAC prompt"));
    let add = outcome(
        &Action::BaselineAdd {
            hosts: vec!["a.example.com".into()],
        },
        Run::Exited(0),
    );
    assert_eq!(add.effect.listed, [("a.example.com".to_owned(), true)]);
}

#[test]
fn writing_the_config_is_its_own_command_and_each_exit_says_why() {
    let socket = Path::new("/var/run/scribe/api.sock");
    let args = |a: Action| cli_args(&a, socket).unwrap()[2..].join(" ");
    assert_eq!(
        args(Action::SetModule {
            id: "kperf".into(),
            on: true
        }),
        "modules enable -- kperf"
    );
    assert_eq!(
        args(Action::SetModule {
            id: "-x".into(),
            on: false
        }),
        "modules disable -- -x",
        "`--`: a module id is never an option"
    );
    let save = Action::SaveConfig {
        text: "mode = \"learn\"\n".into(),
        fingerprint: "ab".into(),
    };
    assert!(
        cli_args(&save, socket).is_err(),
        "the edit goes in a file: save_args"
    );
    assert_eq!(
        save_args(Path::new("/tmp/edit.toml"), "ab", socket)[2..].join(" "),
        "daemon config save /tmp/edit.toml --base ab"
    );
    let done = outcome(&save, Run::Exited(0));
    assert!(done.effect.config_saved);
    assert!(done.message.text.contains(PROMPT));
    for (code, says) in [
        (3, "changed since the edit was opened"),
        (4, "nothing was written"),
        (5, "only the file itself may change"),
        (6, "the previous file is back"),
        (7, "didn't give administrator rights"),
        (8, "didn't answer after the restart"),
        (126, "not authorized"),
    ] {
        let failed = outcome(&save, Run::Exited(code));
        assert!(!failed.effect.config_saved);
        assert!(
            failed.message.text.contains(says),
            "{code}: {}",
            failed.message.text
        );
    }
}
