//! Command line parsing, socket choice and what errors say.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use scribe_cli::*;
use scribe_core::Mode;

fn parse(args: &[&str]) -> Command {
    let mut full = vec!["scribe"];
    full.extend_from_slice(args);
    Cli::try_parse_from(full).unwrap().command
}

#[test]
fn parses_every_command() {
    assert_eq!(parse(&["status"]), Command::Status(StatusArgs::default()));
    assert_eq!(
        parse(&["hosts", "--filter", "example", "--json"]),
        Command::Hosts {
            conn_type: None,
            filter: Some("example".into()),
            hourly: None,
            quality: false,
            since: None,
            sort: None,
            only: None,
            process: None,
            json: true
        }
    );
    assert_eq!(
        parse(&["hosts", "--hourly", "api.example.com", "--since", "7d"]),
        Command::Hosts {
            conn_type: None,
            filter: None,
            hourly: Some("api.example.com".into()),
            quality: false,
            since: Some(Duration::from_secs(7 * 86_400)),
            sort: None,
            only: None,
            process: None,
            json: false
        }
    );
    assert_eq!(
        parse(&["hosts", "--quality"]),
        Command::Hosts {
            conn_type: None,
            filter: None,
            hourly: None,
            quality: true,
            since: None,
            sort: None,
            only: None,
            process: None,
            json: false
        }
    );
    assert_eq!(
        parse(&[
            "hosts",
            "--sort",
            "last_seen",
            "--only",
            "new",
            "--process",
            "/usr/bin/curl"
        ]),
        Command::Hosts {
            conn_type: None,
            filter: None,
            hourly: None,
            quality: false,
            since: None,
            sort: Some("last_seen".into()),
            only: Some("new".into()),
            process: Some("/usr/bin/curl".into()),
            json: false
        }
    );
    assert!(Cli::try_parse_from(["scribe", "hosts", "--only", "everything"]).is_err());
    assert_eq!(
        parse(&["programs", "--sort", "hosts", "--json"]),
        Command::Programs {
            sort: Some("hosts".into()),
            json: true
        }
    );
    assert_eq!(
        parse(&["processes"]),
        Command::Programs {
            sort: None,
            json: false
        }
    );
    assert_eq!(
        parse(&["daemon", "config", "--json"]),
        Command::Daemon {
            command: DaemonCommand::Config {
                action: None,
                json: true
            }
        }
    );
    assert_eq!(
        parse(&["metrics", "list", "--prefix", "kperf."]),
        Command::Metrics {
            command: MetricsCommand::List {
                prefix: Some("kperf.".into()),
                since: Duration::from_secs(86_400),
                json: false
            }
        }
    );
    assert_eq!(
        parse(&[
            "metrics",
            "show",
            "kperf.srtt_ms",
            "--host",
            "api.example.com",
            "--label",
            "stat=p50",
            "--since",
            "6h",
            "--json"
        ]),
        Command::Metrics {
            command: MetricsCommand::Show {
                name: "kperf.srtt_ms".into(),
                host: Some("api.example.com".into()),
                labels: vec![("stat".into(), "p50".into())],
                capture: None,
                since: Some(Duration::from_secs(6 * 3600)),
                json: true
            }
        }
    );
    assert_eq!(
        parse(&["kperf", "status"]),
        Command::Kperf {
            command: KperfCommand::Status { json: false }
        }
    );
    assert_eq!(
        parse(&["mode", "ALERT"]),
        Command::Mode { mode: Mode::Alert }
    );
    assert_eq!(
        parse(&["alerts", "ack", "42"]),
        Command::Alerts {
            action: Some(AlertsAction::Ack { id: 42 }),
            json: false,
            watch: false
        }
    );
    assert_eq!(
        parse(&["alerts", "mute", "42", "--for", "1d"]),
        Command::Alerts {
            action: Some(AlertsAction::Mute {
                id: 42,
                for_: Duration::from_secs(86_400)
            }),
            json: false,
            watch: false
        }
    );
    assert_eq!(
        parse(&["alerts", "unack", "42"]),
        Command::Alerts {
            action: Some(AlertsAction::Unack { id: 42 }),
            json: false,
            watch: false
        }
    );
    assert_eq!(
        parse(&["alerts", "--watch", "--json"]),
        Command::Alerts {
            action: None,
            json: true,
            watch: true
        }
    );
    assert_eq!(
        parse(&["notify", "--max-per-minute", "3", "--min-score", "50"]),
        Command::Notify(scribe_cli::NotifyArgs {
            max_per_minute: 3,
            min_score: 50,
            print: false
        })
    );
    assert_eq!(
        parse(&["notify"]),
        Command::Notify(scribe_cli::NotifyArgs {
            max_per_minute: 10,
            min_score: 0,
            print: false
        })
    );
    assert_eq!(
        parse(&["baseline", "--json"]),
        Command::Baseline {
            action: None,
            json: true
        }
    );
    assert_eq!(
        parse(&["baseline", "add", "a.example.com", "b.example.net"]),
        Command::Baseline {
            action: Some(BaselineAction::Add {
                hosts: vec!["a.example.com".into(), "b.example.net".into()]
            }),
            json: false
        }
    );
    assert_eq!(
        parse(&["baseline", "remove", "a.example.com"]),
        Command::Baseline {
            action: Some(BaselineAction::Rm {
                hosts: vec!["a.example.com".into()]
            }),
            json: false
        }
    );
    assert_eq!(
        parse(&["export", "-o", "out.json"]),
        Command::Export {
            output: Some(PathBuf::from("out.json"))
        }
    );
    assert_eq!(
        parse(&["modules"]),
        Command::Modules {
            action: None,
            json: false
        }
    );
    assert_eq!(parse(&["version"]), Command::Version);
}

#[test]
fn parses_the_daemon_commands_and_their_aliases() {
    let daemon = |command| Command::Daemon { command };
    assert_eq!(
        parse(&["daemon", "status", "--json", "--watch", "2s"]),
        daemon(DaemonCommand::Status(StatusArgs {
            json: true,
            watch: Some(Duration::from_secs(2))
        }))
    );
    assert_eq!(
        parse(&["daemon", "health"]),
        daemon(DaemonCommand::Health {
            json: false,
            timeout: Duration::from_secs(2)
        })
    );
    assert_eq!(
        parse(&["daemon", "reset", "--caches"]),
        daemon(DaemonCommand::Reset {
            counters: false,
            caches: true,
            config: false
        })
    );
    let thirty = daemon(DaemonCommand::Hibernate {
        for_: Some(Duration::from_secs(1800)),
    });
    for name in ["hibernate", "hybernate", "sleep"] {
        assert_eq!(parse(&["daemon", name, "--for", "30m"]), thirty, "{name}");
    }
    assert_eq!(
        parse(&["daemon", "hibernate"]),
        daemon(DaemonCommand::Hibernate { for_: None })
    );
    for name in ["wakeup", "wake"] {
        assert_eq!(parse(&["daemon", name]), daemon(DaemonCommand::Wakeup));
    }
}

#[test]
fn rejects_bad_input() {
    let err = Cli::try_parse_from(["scribe", "mode", "paranoid"]).unwrap_err();
    assert!(err.to_string().contains("unknown mode 'paranoid'"), "{err}");
    for args in [
        &["scribe", "alerts", "ack", "x"][..],
        &["scribe", "baseline", "add"],
        &["scribe", "frobnicate"],
        &["scribe", "daemon", "hibernate", "--for", "soon"],
        &["scribe", "daemon", "hibernate", "--for", "0s"],
        &["scribe", "status", "--watch", "2"],
        &["scribe", "hosts", "--since", "1d"],
        &["scribe", "hosts", "--hourly", "a.example", "--filter", "x"],
        &["scribe", "interfaces", "set"],
        &["scribe", "interfaces", "set", "--auto", "en0"],
        &["scribe", "storage", "prune", "--older-than", "forever"],
        &["scribe", "alerts", "prune", "--older-than", "forever"],
        &["scribe", "storage", "prune", "--max-size", "5%"],
        &["scribe", "storage", "prune", "--type", "shh"],
        &["scribe", "storage", "keep", "add", "--port", "0"],
        &["scribe", "storage", "keep", "rm"],
    ] {
        assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
    }
}

#[test]
fn describes_commands_as_typed() {
    for args in [
        vec!["status"],
        vec!["mode", "learn"],
        vec!["alerts", "ack", "7"],
        vec!["baseline", "rm", "x.example"],
        vec!["export"],
        vec!["daemon", "hibernate"],
        vec!["interfaces"],
        vec!["storage", "status"],
        vec!["storage", "prune"],
        vec!["alerts", "prune"],
        vec!["storage", "keep", "rm", "2", "3"],
        vec!["interfaces", "set", "en0", "en1"],
        vec!["interfaces", "set", "--auto"],
    ] {
        assert_eq!(parse(&args).describe(), args.join(" "));
    }
}

#[test]
fn edits_the_config_and_switches_modules() {
    assert_eq!(
        parse(&["daemon", "config", "file"]),
        Command::Daemon {
            command: DaemonCommand::Config {
                action: Some(ConfigAction::File),
                json: false
            }
        }
    );
    assert_eq!(
        parse(&["daemon", "config", "check", "edit.toml"]),
        Command::Daemon {
            command: DaemonCommand::Config {
                action: Some(ConfigAction::Check {
                    file: PathBuf::from("edit.toml"),
                    base: None
                }),
                json: false
            }
        }
    );
    assert_eq!(
        parse(&[
            "daemon",
            "config",
            "save",
            "edit.toml",
            "--base",
            "ab12",
            "--restart"
        ]),
        Command::Daemon {
            command: DaemonCommand::Config {
                action: Some(ConfigAction::Save {
                    file: PathBuf::from("edit.toml"),
                    base: "ab12".into(),
                    restart: true
                }),
                json: false
            }
        }
    );
    assert!(
        Cli::try_parse_from(["scribe", "daemon", "config", "save", "edit.toml"]).is_err(),
        "save needs the fingerprint it was made from"
    );
    assert_eq!(
        parse(&["daemon", "restart"]),
        Command::Daemon {
            command: DaemonCommand::Restart
        }
    );
    assert_eq!(
        parse(&["modules", "enable", "--", "-kperf"]),
        Command::Modules {
            action: Some(ModulesAction::Enable {
                id: "-kperf".into()
            }),
            json: false
        }
    );
    assert_eq!(
        parse(&["modules", "disable", "url"]),
        Command::Modules {
            action: Some(ModulesAction::Disable { id: "url".into() }),
            json: false
        }
    );
}

#[test]
fn interfaces_lists_or_sets_by_name_or_automatically() {
    use scribe_cli::InterfacesAction;
    assert_eq!(
        parse(&["interfaces", "--json"]),
        Command::Interfaces {
            action: None,
            json: true
        }
    );
    // `--` lets a name start with a dash, as the desktop app's UAC call passes them.
    assert_eq!(
        parse(&["interfaces", "set", "--", "Ethernet 2", "-x"]),
        Command::Interfaces {
            action: Some(InterfacesAction::Set {
                names: vec!["Ethernet 2".into(), "-x".into()],
                auto: false
            }),
            json: false
        }
    );
    assert_eq!(
        parse(&["interfaces", "set", "--auto"]),
        Command::Interfaces {
            action: Some(InterfacesAction::Set {
                names: vec![],
                auto: true
            }),
            json: false
        }
    );
}

#[test]
fn the_socket_comes_from_the_flag_then_the_environment() {
    let flag = Some(PathBuf::from("/tmp/flag.sock"));
    let env = Some("/tmp/env.sock".into());
    assert_eq!(
        socket_path(flag.clone(), env.clone()),
        PathBuf::from("/tmp/flag.sock")
    );
    assert_eq!(socket_path(None, env), PathBuf::from("/tmp/env.sock"));
    assert_eq!(
        socket_path(None, Some("".into())),
        PathBuf::from(scribe_api::default_socket())
    );
    assert_eq!(
        socket_path(None, None),
        PathBuf::from(scribe_api::default_socket())
    );
    let cli = Cli::try_parse_from(["scribe", "hosts", "--socket", "/tmp/x.sock"]).unwrap();
    assert_eq!(
        cli.socket,
        Some(PathBuf::from("/tmp/x.sock")),
        "--socket is global"
    );
}

#[test]
fn version_needs_no_daemon() {
    let cli = Cli::try_parse_from(["scribe", "version"]).unwrap();
    assert_eq!(
        run(cli, Some("/nonexistent/api.sock".into())),
        std::process::ExitCode::SUCCESS
    );
}

#[test]
fn kperf_capture_takes_a_step_a_window_or_stop() {
    assert_eq!(
        parse(&["kperf", "capture", "net", "--every", "250ms", "--for", "1m", "--yes"]),
        Command::Kperf {
            command: KperfCommand::Capture {
                sections: vec!["net".into()],
                every: Duration::from_millis(250),
                window: Some(Duration::from_secs(60)),
                yes: true,
                stop: false,
                json: false,
            }
        }
    );
    assert!(matches!(
        parse(&["kperf", "capture", "--stop"]),
        Command::Kperf {
            command: KperfCommand::Capture { stop: true, .. }
        }
    ));
    for args in [
        &["scribe", "kperf", "capture", "net"][..],
        &["scribe", "kperf", "capture", "--stop", "--for", "1m"],
        &["scribe", "kperf", "capture", "--for", "1m", "--every", "2m"],
        &[
            "scribe", "kperf", "capture", "--for", "1m", "--every", "100ms",
        ],
    ] {
        assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
    }
}

#[cfg(feature = "tui")]
#[test]
fn parses_the_tui_flags() {
    assert_eq!(
        parse(&["tui"]),
        Command::Tui(TuiArgs {
            page: None,
            ascii: false,
            no_mouse: false
        })
    );
    assert_eq!(
        parse(&["tui", "--page", "3", "--ascii", "--no-mouse"]),
        Command::Tui(TuiArgs {
            page: Some(3),
            ascii: true,
            no_mouse: true
        })
    );
    assert_eq!(parse(&["tui"]).describe(), "tui");
    for page in ["0", "11", "x"] {
        assert!(Cli::try_parse_from(["scribe", "tui", "--page", page]).is_err());
    }
}
