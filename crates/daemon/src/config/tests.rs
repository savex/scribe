use std::io;
use std::path::{Path, PathBuf};

use scribe_core::platform::{DefaultPaths, Os};
use scribe_core::{HumanDuration, Mode, SizeLimit};
use scribe_storage_api::EventKind;

use super::*;

const SHIPPED: &str = include_str!("../../../../config/scribe.toml");

fn ctx() -> Context {
    Context {
        os: Os::Linux,
        storage_kinds: vec!["sqlite", "postgres"],
        // The URL and kperf modules are dev-dependencies, so these tests don't depend on features.
        modules: vec![
            crate::modules::ModuleSpec {
                id: scribe_module_url::ID,
                make: || Box::new(scribe_module_url::UrlModule::default()),
            },
            crate::modules::ModuleSpec {
                id: scribe_module_kperf::ID,
                make: || Box::new(scribe_module_kperf::KperfModule::default()),
            },
        ],
    }
}

fn file() -> Source {
    Source::File(PathBuf::from("scribe.toml"))
}

fn parse_ok(text: &str) -> Config {
    parse(text, &file(), &ctx()).unwrap_or_else(|e| panic!("{e}"))
}

fn parse_err(text: &str) -> ConfigError {
    parse(text, &file(), &ctx()).expect_err("config should be rejected")
}

/// Fixed host: 16 GiB RAM, 100 GiB volumes.
struct FakeHost;

impl SystemFacts for FakeHost {
    fn total_memory(&self) -> io::Result<u64> {
        Ok(16 << 30)
    }

    fn volume_total(&self, _path: &Path) -> io::Result<u64> {
        Ok(100 << 30)
    }

    fn host_name(&self) -> String {
        "laptop.example.com".into()
    }
}

struct BrokenHost;

impl SystemFacts for BrokenHost {
    fn total_memory(&self) -> io::Result<u64> {
        Err(io::Error::other("no sysctl"))
    }

    fn volume_total(&self, _path: &Path) -> io::Result<u64> {
        Err(io::Error::other("no statvfs"))
    }

    fn host_name(&self) -> String {
        "laptop.example.com".into()
    }
}

/// Linux's default paths, made absolute for the host running the tests (see [`host_path`]).
fn linux_defaults() -> DefaultPaths {
    let mut d = DefaultPaths::for_os(Os::Linux, Path::new("/usr/bin/scribed"));
    for p in [&mut d.config_file, &mut d.data_dir, &mut d.log_file] {
        *p = PathBuf::from(host_path(&p.to_string_lossy()));
    }
    d
}

/// A Unix absolute path as an absolute path on this host: unchanged on Unix, on drive `C:` on
/// Windows (where a path needs a drive to be absolute). Forward slashes, so it fits in TOML strings.
fn host_path(unix: &str) -> String {
    if cfg!(windows) {
        format!("C:{unix}")
    } else {
        unix.to_owned()
    }
}

/// `host_path(root)` joined with `rel` the way this host joins paths.
fn joined(root: &str, rel: &str) -> PathBuf {
    Path::new(&host_path(root)).join(rel)
}

/// How a path is written in the effective TOML: a quoted string with backslashes escaped.
fn in_toml(path: &Path) -> String {
    toml::Value::String(path.display().to_string()).to_string()
}

fn resolve_text(text: &str) -> Settings {
    resolve(parse_ok(text), file(), &linux_defaults(), &FakeHost).unwrap()
}

// ─── Errors with line numbers ───────────────────────────────────────────────

/// (config text, expected message part, expected line)
const BAD: &[(&str, &str, usize)] = &[
    ("mode = \"learn\"\ncolour = \"blue\"\n", "unknown field `colour`", 2),
    ("mode = \"paranoid\"\n", "unknown variant `paranoid`", 1),
    ("version = 2\n", "unsupported config version 2", 1),
    ("data_dir = \"relative/dir\"\n", "data_dir must be an absolute path", 1),
    ("[api]\nsocket = \"run/api.sock\"\n", "api socket must be an absolute path", 2),
    ("[api]\nadmin_group = \" \"\n", "api admin_group must name a group", 2),
    ("[api]\nport = 50051\n", "unknown field `port`", 2),
    ("[policy]\nthen = \"learn\"\n", "unknown variant `learn`", 2),
    ("[policy]\ndedupe_window = \"10x\"\n", "invalid duration \"10x\"", 2),
    ("[policy]\ndedupe_window = \"0s\"\n", "must be greater than zero", 2),
    ("[policy]\nthreshold = 101\n", "must be between 0 and 100", 2),
    ("[policy.scores]\nraw_ip = -5\n", "must be between 0 and 100", 2),
    ("[policy.scores]\nbogus = 5\n", "unknown signal \"bogus\" in [policy.scores]", 2),
    ("[policy.scores]\n\"tag.large_head\" = 60\n", "module \"tag\" is not enabled", 2),
    ("[policy.scores]\n\"url.\" = 60\n", "has no reason after the module id", 2),
    ("[policy.scores]\n\"url.x\" = 101\n", "must be between 0 and 100", 2),
    ("[policy.scores]\n\"url.x\" = \"high\"\n", "must be a whole number", 2),
    ("[policy.usual_ports]\ntcp = [80, 0]\n", "nonzero", 2),
    ("[policy.entropy]\nmin_bits_per_char = 9.0\n", "min_bits_per_char 9 is out of range", 2),
    (
        "[[policy.threat_lists]]\nname = \"x\"\nformat = \"domains\"\n",
        "needs exactly one of `path` or `url`",
        1,
    ),
    (
        "[[policy.threat_lists]]\nname = \"x\"\nurl = \"ftp://x\"\nformat = \"ips\"\n",
        "scheme ftp is not http or https",
        1,
    ),
    (
        "[[policy.threat_lists]]\nname = \"x\"\npath = \"a.txt\"\nformat = \"ips\"\nrefresh = \"1h\"\n",
        "`refresh` only applies to a `url`",
        1,
    ),
    ("[privacy]\nurl_query = \"everything\"\n", "unknown variant `everything`", 2),
    ("[storage.state]\nkind = \"mysql\"\npath = \"x\"\n", "unknown variant `mysql`", 2),
    ("[storage.state]\nkind = \"sqlite\"\n", "sqlite needs `path`", 1),
    (
        "[storage.state]\npath = \"s.db\"\nurl = \"postgres://x\"\n",
        "`url` is not an option of sqlite",
        1,
    ),
    ("[storage.state]\nkind = \"postgres\"\n", "postgres needs `url`", 1),
    (
        "[storage.state]\nkind = \"postgres\"\nurl = \"postgres://u:pw@db/s\"\n",
        "must not contain a password",
        1,
    ),
    (
        "[storage.state]\nkind = \"postgres\"\nurl = \"mysql://db\"\n",
        "url must start with postgres://",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s?sslmode=disable\"\n",
        "sslmode=disable is only allowed for a server on this machine",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nsslmode = \"verify-ca\"\n",
        "sslmode = \"verify-ca\" needs `ca`",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nsslmode = \"sometimes\"\n",
        "sslmode \"sometimes\": use verify-full",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nsslmode = \"allow\"\n",
        "sslmode=allow is only allowed for a server on this machine",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s?sslmode=require\"\nsslmode = \"verify-full\"\n",
        "set it in one place",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nclient_cert = \"laptop.pem\"\n",
        "client_cert and client_key go together",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nclient_cert = \"laptop.pem\"\nclient_key = \"hunter2\"\n",
        "client_key:",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\ncredentials = \"keychain:scribe-postgres\"\n",
        "credentials: malformed secret reference",
        1,
    ),
    (
        "[[storage.sinks]]\nname = \"a\"\npath = \"a.db\"\nca = \"ca.pem\"\n",
        "`ca` is not an option of sqlite",
        1,
    ),
    ("[storage.cache]\nmax_memory = \"32MB\"\n", "use binary units (MiB)", 2),
    ("[storage.spool]\nmax_size = \"150%\"\n", "invalid percentage \"150%\"", 2),
    ("[storage.buffer]\nmax_events = 0\n", "nonzero", 2),
    (
        "[[storage.sinks]]\nname = \"a\"\npath = \"a.db\"\n\n[[storage.sinks]]\nname = \"a\"\npath = \"b.db\"\n",
        "sink name \"a\" is used twice",
        5,
    ),
    ("[[storage.sinks]]\nname = \" \"\npath = \"a.db\"\n", "sink name must not be empty", 1),
    ("[[storage.sinks]]\npath = \"a.db\"\n", "missing field `name`", 1),
    (
        "[[storage.sinks]]\nname = \"a\"\nevents = [\"dns\"]\npath = \"a.db\"\n",
        "unknown event kind \"dns\" in sink \"a\": known kinds are flow, alert, audit, metric, url.request",
        3,
    ),
    (
        "[[storage.sinks]]\nname = \"a\"\npath = \"a.db\"\nevents = [\"flow\", \"url.reqest\"]\n",
        "unknown event kind \"url.reqest\"",
        4,
    ),
    (
        "[modules]\nenabled = [\"url\", \"encdns\"]\n",
        "module \"encdns\" is not built into this scribed (built: url, kperf); rebuild with `--features encdns`",
        2,
    ),
    ("[modules]\nenabled = [\"url\", \"url\"]\n", "listed twice", 2),
    ("[modules]\nenabled = \"url\"\n", "must be a list of module ids", 1),
    ("[modules]\nurl = 3\n", "`modules.url` must be a table", 1),
    ("\n[modules.encdns]\nx = 1\n", "[modules.encdns]: no module \"encdns\"", 2),
    ("[modules.url]\nquery = \"everything\"\n", "module url: unknown variant `everything`", 2),
    ("[modules.url]\n\nqueries = 1\n", "module url: unknown field `queries`", 3),
    (
        "[privacy]\nurl_query = \"full\"\n[modules.url]\nquery = \"strip\"\n",
        "module url: `modules.url.query` (strip) and the deprecated `privacy.url_query` (full) disagree",
        2,
    ),
    ("[log]\nmax_size = \"5%\"\n", "must be an absolute size", 2),
    ("[log]\nlevel = \"loud\"\n", "unknown variant `loud`", 2),
    ("mode = \n", "", 1),
];

mod functional {
    use super::*;

    #[test]
    fn empty_file_equals_built_in_defaults() {
        assert_eq!(parse_ok(""), Config::default());
    }

    #[test]
    fn default_values_match_the_spec() {
        let c = Config::default();
        assert_eq!(c.mode, Mode::Learn);
        assert_eq!(c.policy.threshold, Score(50));
        assert_eq!(c.policy.dedupe_window, HumanDuration::from_secs(600));
        assert_eq!(c.privacy.url_query, None);
        assert_eq!(c.modules.enabled.get_ref(), &["url", "heartbeat", "encdns"]);
        assert_eq!(
            c.modules.sections["url"].get_ref()["query"].as_str(),
            Some("redact_values")
        );
        assert_eq!(c.storage.cache.max_memory, SizeLimit::mib(32));
        assert_eq!(c.storage.spool.min_free_disk, SizeLimit::Percent(5.0));
        assert_eq!(*c.log.output.get_ref(), LogOutput::File);
        assert_eq!(c.storage.sinks.len(), 1);
    }

    #[test]
    fn partial_tables_keep_other_defaults() {
        let c = parse_ok("[policy]\nthreshold = 70\n[storage.cache]\nmax_hosts = 10\n");
        assert_eq!(c.policy.threshold, Score(70));
        assert_eq!(c.policy.scores, Scores::default());
        assert_eq!(c.storage.cache.max_hosts.get(), 10);
        assert_eq!(c.storage.cache.max_memory, SizeLimit::mib(32));
    }

    #[test]
    fn accepts_a_full_custom_config() {
        let c = parse_ok(
            &r#"
        mode = "caution"
        profile = "work"
        data_dir = "/srv/scribe"

        [policy]
        learn_for = "7d"
        then = "alert"

        [[policy.threat_lists]]
        name = "local"
        path = "threats/domains.txt"
        format = "domains"

        [[policy.threat_lists]]
        name = "urlhaus"
        url = "https://urlhaus.abuse.ch/downloads/hostfile/"
        format = "hosts"
        refresh = "24h"

        [privacy]
        url_query = "path_only"

        [storage.state]
        kind = "sqlite"
        path = "state.db"

        [[storage.sinks]]
        name = "local-history"
        path = "events.db"
        retention = ""

        [[storage.sinks]]
        name = "central"
        kind = "postgres"
        url = "postgres://scribe@db.internal/scribe"
        events = ["flow", "alert"]

        [log]
        level = "debug"
        format = "json"
        output = "both"
        file = ""
        rotate = "size"
        max_size = "10MiB"
        keep = 3
        "#
            .replace("/srv/scribe", &host_path("/srv/scribe")),
        );
        assert_eq!(c.mode, Mode::Caution);
        assert_eq!(
            c.policy.learn_for,
            Some(HumanDuration::from_secs(7 * 86_400))
        );
        assert_eq!(Mode::from(c.policy.then), Mode::Alert);
        assert_eq!(c.policy.threat_lists.len(), 2);
        assert_eq!(
            c.privacy.url_query.as_ref().map(|q| *q.get_ref()),
            Some(UrlQuery::PathOnly)
        );
        assert_eq!(c.storage.state.get_ref().kind, StorageKind::Sqlite);
        assert_eq!(c.storage.sinks[1].get_ref().kind, StorageKind::Postgres);
        assert_eq!(c.storage.sinks[0].get_ref().retention, Some(Period(None)));
        let events: Vec<_> = c.storage.sinks[1]
            .get_ref()
            .events
            .iter()
            .map(|e| e.get_ref().as_str())
            .collect();
        assert_eq!(events, ["flow", "alert"]);
        assert_eq!(c.log.level, LogLevel::Debug);
    }

    #[test]
    fn rejects_bad_configs_with_their_line() {
        for (text, message, line) in BAD {
            let err = parse_err(text);
            assert!(
                err.message.contains(message),
                "for {text:?}: expected {message:?} in {:?}",
                err.message
            );
            assert_eq!(err.line, Some(*line), "line for {text:?}: {err}");
            assert!(err.column.is_some());
        }
    }

    #[test]
    fn error_display_names_file_and_position() {
        let err = parse_err("mode = \"learn\"\ncolour = 1\n");
        let shown = err.to_string();
        assert!(
            shown.starts_with("scribe.toml, line 2, column 1: "),
            "{shown}"
        );
    }

    #[test]
    fn storage_kind_must_be_built_in() {
        let only_sqlite = Context {
            os: Os::Linux,
            storage_kinds: vec!["sqlite"],
            modules: vec![],
        };
        let text = "[storage.state]\nkind = \"postgres\"\nurl = \"postgres://db/s\"\n";
        let err = parse(text, &file(), &only_sqlite).unwrap_err();
        assert!(
            err.message
                .contains("not built into this scribed (built: sqlite)"),
            "{err}"
        );
        assert!(err.message.contains("--features postgres"), "{err}");
    }

    #[test]
    fn system_log_is_not_offered_on_windows_yet() {
        let windows = Context {
            os: Os::Windows,
            storage_kinds: vec!["sqlite"],
            modules: vec![],
        };
        for output in ["system", "both"] {
            let text = format!("[log]\noutput = \"{output}\"\n");
            let err = parse(&text, &file(), &windows).unwrap_err();
            assert!(
                err.message.contains("not available on Windows yet"),
                "{err}"
            );
            assert_eq!(err.line, Some(2));
        }
        assert!(parse("[log]\noutput = \"system\"\n", &file(), &ctx()).is_ok());
    }

    #[test]
    fn built_in_errors_have_no_position() {
        let err = ConfigError::at(&Source::BuiltIn, "", 0..0, "oops");
        assert_eq!(err.line, None);
        assert_eq!(err.to_string(), "built-in defaults: oops");
    }

    // ─── Finding the file ───────────────────────────────────────────────────────

    #[test]
    fn discovery_order() {
        let dir = scribe_test_support::tempdir().unwrap();
        let flag = dir.path().join("flag.toml");
        let env = dir.path().join("env.toml");
        let default = dir.path().join("default.toml");
        for p in [&flag, &env, &default] {
            std::fs::write(p, "").unwrap();
        }

        let found = discover(Some(&flag), Some(env.clone().into()), &default).unwrap();
        assert_eq!(found, Source::File(flag.clone()));
        let found = discover(None, Some(env.clone().into()), &default).unwrap();
        assert_eq!(found, Source::File(env.clone()));
        let found = discover(None, Some("".into()), &default).unwrap();
        assert_eq!(
            found,
            Source::File(default.clone()),
            "empty SCRIBE_CONFIG is ignored"
        );
        let found = discover(None, None, &default).unwrap();
        assert_eq!(found, Source::File(default));
        let found = discover(None, None, &dir.path().join("missing.toml")).unwrap();
        assert_eq!(found, Source::BuiltIn);
    }

    #[test]
    fn named_files_must_exist() {
        let missing = Path::new("/nonexistent/scribe.toml");
        let err = discover(Some(missing), None, missing).unwrap_err();
        assert!(err.message.contains("named by --config"), "{err}");
        let err = discover(None, Some(missing.into()), missing).unwrap_err();
        assert!(err.message.contains("named by SCRIBE_CONFIG"), "{err}");
    }

    #[test]
    fn loads_files_and_built_in_defaults() {
        let dir = scribe_test_support::tempdir().unwrap();
        let path = dir.path().join("scribe.toml");
        std::fs::write(&path, "profile = \"home\"\n").unwrap();
        let (config, text) = load(&Source::File(path), &ctx()).unwrap();
        assert_eq!(config.profile, "home");
        assert_eq!(text, "profile = \"home\"\n");

        let (config, text) = load(&Source::BuiltIn, &ctx()).unwrap();
        assert_eq!(config, Config::default());
        assert!(text.is_empty());

        let err = load(&Source::File(dir.path().join("nope.toml")), &ctx()).unwrap_err();
        assert!(err.message.contains("cannot read config file"), "{err}");
    }

    // ─── Resolving ──────────────────────────────────────────────────────────────

    #[test]
    fn resolves_paths_against_data_dir() {
        let s = resolve_text("");
        assert_eq!(s.data_dir, Path::new(&host_path("/var/lib/scribe")));
        assert_eq!(s.storage.state.kind, "sqlite");
        assert_eq!(
            Path::new(&s.storage.state.options["path"]),
            joined("/var/lib/scribe", "state.db")
        );
        assert_eq!(
            Path::new(&s.storage.sinks[0].backend.options["path"]),
            joined("/var/lib/scribe", "events.db")
        );
        assert_eq!(s.limits.spool_dir, joined("/var/lib/scribe", "spool"));
        assert_eq!(
            s.log.file.as_deref(),
            Some(Path::new(&host_path("/var/log/scribe/scribed.log")))
        );

        let s = resolve_text(&format!(
            "data_dir = \"{}\"\n[storage.state]\npath = \"{}\"\n[log]\nfile = \"logs/d.log\"\n",
            host_path("/srv/s"),
            host_path("/abs/state.db")
        ));
        assert_eq!(s.storage.state.options["path"], host_path("/abs/state.db"));
        assert_eq!(
            s.log.file.as_deref(),
            Some(joined("/srv/s", "logs/d.log").as_path())
        );
    }

    #[test]
    fn empty_log_file_means_stderr() {
        assert_eq!(resolve_text("[log]\nfile = \"\"\n").log.file, None);
    }

    #[test]
    fn resolves_limits() {
        let s = resolve_text("");
        assert_eq!(s.limits.cache_hosts, 50_000);
        assert_eq!(s.limits.cache_memory, 32 << 20);
        assert_eq!(s.limits.buffer_memory, 32 << 20);
        assert_eq!(s.limits.spool_max_size, 512 << 20);
        assert_eq!(
            s.limits.spool_min_free,
            (100u64 << 30) / 20,
            "5% of 100 GiB"
        );
        assert_eq!(s.notes.len(), 1, "{:?}", s.notes);
        assert!(s.notes[0].contains("storage.spool.min_free_disk = 5% of a 100 GiB volume"));

        let s = resolve_text(
            "[storage.cache]\nmax_memory = \"1%\"\n[storage.spool]\nmin_free_disk = \"1GiB\"\n",
        );
        assert_eq!(
            s.limits.cache_memory,
            ((16u64 << 30) as f64 * 0.01).round() as u64
        );
        assert_eq!(s.limits.spool_min_free, 1 << 30);
        assert!(s.notes[0].contains("of 16 GiB RAM"), "{:?}", s.notes);
    }

    #[test]
    fn percentages_need_host_facts() {
        let config = parse_ok("[storage.buffer]\nmax_memory = \"2%\"\n");
        let err = resolve(config, file(), &linux_defaults(), &BrokenHost).unwrap_err();
        assert!(err.message.contains("cannot read total memory"), "{err}");

        let err = resolve(Config::default(), file(), &linux_defaults(), &BrokenHost).unwrap_err();
        assert!(
            err.message.contains(&format!(
                "volume holding {}",
                joined("/var/lib/scribe", "spool").display()
            )),
            "{err}"
        );

        let absolute = parse_ok("[storage.spool]\nmin_free_disk = \"1GiB\"\n");
        assert!(resolve(absolute, file(), &linux_defaults(), &BrokenHost).is_ok());
    }

    #[test]
    fn converts_sinks_for_the_storage_manager() {
        let s = resolve_text(
        "[[storage.sinks]]\nname = \"alerts\"\npath = \"alerts.db\"\nevents = [\"alert\"]\nretention = \"\"\nbatch_max_events = 10\nbatch_max_wait = \"5s\"\n",
    );
        let sink = &s.storage.sinks[0];
        assert_eq!(sink.name, "alerts");
        assert_eq!(sink.events, vec![EventKind::Alert]);
        assert_eq!(sink.retention, None);
        assert_eq!(sink.batch_max_events, 10);
        assert_eq!(sink.batch_max_wait.as_secs(), 5);
        assert!(sink.accepts(&EventKind::Alert) && !sink.accepts(&EventKind::Flow));
    }

    #[test]
    fn retention_and_keep_rules_are_read_and_checked() {
        let s = resolve_text(
            "[storage.retention]\ndefault = \"7d\"\nalerts = \"90d\"\naudit = \"1y\"\nmax_size = \"500MiB\"\n\
             [[storage.keep]]\ntype = \"ssh\"\nfor = \"1y\"\n\
             [[storage.keep]]\nprogram = \"/usr/bin/curl\"\nport = 8443\nfor = \"forever\"\n\
             [[storage.keep]]\nalerted = true\nfor = \"90d\"\n\
             [[storage.sinks]]\nname = \"a\"\npath = \"a.db\"\n\
             [[storage.sinks]]\nname = \"b\"\npath = \"b.db\"\nretention = \"forever\"\n\
             [[storage.sinks]]\nname = \"c\"\npath = \"c.db\"\nretention = \"\"\n",
        );
        let day = std::time::Duration::from_secs(86_400);
        let p = super::super::retention_policy(&s.config);
        assert_eq!(p.history["a"], Some(day * 7));
        assert_eq!((p.history["b"], p.history["c"]), (None, None));
        assert_eq!((p.alerts, p.audit), (Some(day * 90), Some(day * 365)));
        assert_eq!(p.max_size, Some(500 << 20));
        let rules: Vec<_> = p
            .keep
            .iter()
            .map(|r| (r.filter.describe(), r.keep))
            .collect();
        assert_eq!(
            rules,
            [
                ("SSH connections".to_owned(), Some(day * 365)),
                ("connections of /usr/bin/curl on port 8443".into(), None),
                (
                    "connections with hosts that raised an alert".into(),
                    Some(day * 90)
                ),
            ]
        );
        // The text scribed shows (`GetConfig`) reads back the same.
        assert!(s.effective_toml().contains("for = \"forever\""));

        let old = super::super::retention_policy(&resolve_text("").config);
        assert!(old.history.values().all(|h| *h == Some(day * 30)));
        assert_eq!(old.max_size, None);

        for (text, part) in [
            ("[storage.retention]\nmax_size = \"5%\"\n", "absolute size"),
            (
                "[storage.retention]\nmax_size = \"1MiB\"\n",
                "at least 10MiB",
            ),
            ("[storage.retention]\ndefault = \"soon\"\n", "forever"),
            ("[[storage.keep]]\nfor = \"1y\"\n", "name at least one"),
            ("[[storage.keep]]\nport = 22\n", "for"),
            ("[[storage.keep]]\ntype = \"shh\"\nfor = \"1y\"\n", "shh"),
            (
                "[[storage.keep]]\naddress = \"192.0.2.0/99\"\nfor = \"1y\"\n",
                "192.0.2.0/99",
            ),
        ] {
            let err = parse(text, &file(), &ctx()).unwrap_err().to_string();
            assert!(err.contains(part), "{text}: {err}");
        }
    }

    #[test]
    fn effective_config_is_absolute_and_reloads() {
        let s = resolve_text(
            "[[policy.threat_lists]]\nname = \"l\"\npath = \"t.txt\"\nformat = \"domains\"\n",
        );
        let toml_text = s.effective_toml();
        assert!(toml_text.starts_with("# Effective scribed configuration (source: scribe.toml)"));
        assert!(
            toml_text.contains(&format!(
                "data_dir = {}",
                in_toml(Path::new(&host_path("/var/lib/scribe")))
            )),
            "{toml_text}"
        );
        assert!(
            toml_text.contains(&in_toml(&joined("/var/lib/scribe", "state.db"))),
            "{toml_text}"
        );
        assert!(
            toml_text.contains(&in_toml(&joined("/var/lib/scribe", "t.txt"))),
            "{toml_text}"
        );
        assert!(
            toml_text.contains("# storage.spool.min_free_disk = 5%"),
            "{toml_text}"
        );

        let reloaded = parse_ok(&toml_text);
        assert_eq!(reloaded, s.effective());
        let again = resolve(reloaded, file(), &linux_defaults(), &FakeHost).unwrap();
        assert_eq!(again.storage.state.options, s.storage.state.options);
        assert_eq!(again.limits, s.limits);
    }

    #[test]
    fn summary_hides_credentials() {
        let s = resolve_text(
        "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db/s\"\ncredentials = \"keychain:scribe/pg\"\n",
    );
        let summary = s.summary().join("\n");
        assert!(
            summary.contains(
                "event sink \"fleet\": postgres credentials=<secret> machine=laptop.example.com url=postgres://scribe@db/s"
            ),
            "{summary}"
        );
        assert!(!summary.contains("keychain:scribe/pg"));
        assert!(summary.contains("mode: learn, profile: default"));
    }

    #[test]
    fn redacted_config_hides_secrets_references_and_url_passwords() {
        let s = resolve_text(
            "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.net/s?sslmode=require\"\ncredentials = \"keychain:scribe/pg\"\nclient_cert = \"/etc/scribe/client.pem\"\nclient_key = \"keychain:scribe/pg-key\"\n\n[[alerts.webhooks]]\nname = \"ops\"\nurl = \"https://hooks.example.com/scribe\"\nsecret = \"keychain:scribe/webhook\"\n",
        );
        let text = s.redacted_toml();
        assert!(text.starts_with("# Effective scribed configuration (source: scribe.toml)"));
        // keychain: references parse on every system; file: paths must be absolute on each.
        for hidden in ["keychain:scribe/pg", "scribe/pg-key", "scribe/webhook"] {
            assert!(!text.contains(hidden), "{hidden} shows:\n{text}");
        }
        assert!(
            text.contains("postgres://scribe@db.example.net/s?sslmode=require"),
            "{text}"
        );
        assert!(text.contains("credentials = \"<set>\""), "{text}");
        assert!(text.contains("client_key = \"<set>\""), "{text}");
        assert!(text.contains("secret = \"<set>\""), "{text}");
        assert!(
            text.contains("client_cert = \"/etc/scribe/client.pem\""),
            "a certificate is public: {text}"
        );
        assert!(
            text.contains("url = \"https://hooks.example.com/scribe\""),
            "{text}"
        );
        // The config refuses passwords in URLs; a module's section could still carry one.
        let mut value: toml::Value = toml::from_str(
            "[modules.x]\nfeed = \"https://user:hunter2@feeds.example.com/list?x=1\"\ntoken = \"\"\n",
        )
        .unwrap();
        crate::config::redact(&mut value);
        assert_eq!(
            value["modules"]["x"]["feed"].as_str(),
            Some("https://user:<set>@feeds.example.com/list?x=1")
        );
        assert_eq!(
            value["modules"]["x"]["token"].as_str(),
            Some(""),
            "empty stays empty"
        );
        // Without secrets nothing is replaced, and the text still reads back as a config.
        let plain = resolve_text("");
        let text = plain.redacted_toml();
        assert!(!text.contains("<set>"), "{text}");
        assert_eq!(parse_ok(&text), plain.effective());
    }

    #[test]
    fn context_lists_built_kinds() {
        let c = context();
        assert_eq!(c.os, Os::current());
        assert!(c.storage_kinds.contains(&"sqlite"));
        assert_eq!(
            c.modules.iter().any(|m| m.id == "url"),
            cfg!(feature = "url")
        );
    }

    // ─── Modules ────────────────────────────────────────────────────────────────

    #[test]
    fn sinks_may_subscribe_to_module_kinds() {
        let s = resolve_text(
        "[[storage.sinks]]\nname = \"urls\"\npath = \"u.db\"\nevents = [\"url.request\", \"metric\"]\n",
    );
        assert_eq!(
            s.storage.sinks[0].events,
            vec![EventKind::parse("url.request").unwrap(), EventKind::Metric]
        );
    }

    #[test]
    fn modules_can_be_switched_off() {
        let c = parse_ok("[modules]\nenabled = []\n");
        assert!(c.modules.enabled.get_ref().is_empty());
        // With the URL module off, its record kind is unknown to sinks.
        let err = parse_err("[modules]\nenabled = []\n[[storage.sinks]]\nname = \"a\"\npath = \"a.db\"\nevents = [\"url.request\"]\n");
        assert!(
            err.message
                .contains("known kinds are flow, alert, audit, metric"),
            "{err}"
        );
        // A section for a built module that is switched off is fine.
        parse_ok("[modules]\nenabled = []\n[modules.url]\nquery = \"strip\"\n");
    }

    #[test]
    fn the_default_module_list_tolerates_builds_without_them() {
        let none = Context {
            os: Os::Linux,
            storage_kinds: vec!["sqlite"],
            modules: vec![],
        };
        let shipped_without_url_section = SHIPPED
            .replace("[modules.url]", "# [modules.url]")
            .replace("query = \"redact_values\"", "# query");
        assert!(parse("", &file(), &none).is_ok());
        let err = parse(&shipped_without_url_section, &file(), &none).unwrap_err();
        assert!(err.message.contains("built: none"), "{err}");
    }

    #[test]
    fn deprecated_url_query_still_works_with_a_warning() {
        let mut s = resolve_text("[privacy]\nurl_query = \"strip\"\n");
        assert_eq!(s.warnings.len(), 1);
        assert!(
            s.warnings[0].contains("write `[modules.url] query = \"strip\"` instead"),
            "{:?}",
            s.warnings
        );
        s.modules = super::resolve::module_settings(
            &s.config,
            "[privacy]\nurl_query = \"strip\"\n",
            &ctx(),
        );
        let text = s.effective_toml();
        assert!(
            text.contains("# warning: privacy.url_query is deprecated"),
            "{text}"
        );
        assert!(text.contains("[modules.url]\nquery = \"strip\""), "{text}");
        assert!(!text.contains("[privacy]"), "{text}");
        assert_eq!(
            parse_ok(&text).modules.sections["url"].get_ref()["query"].as_str(),
            Some("strip")
        );
    }

    #[test]
    fn effective_config_shows_module_defaults() {
        let mut s = resolve_text("[modules]\nenabled = [\"url\"]\n");
        s.modules =
            super::resolve::module_settings(&s.config, "[modules]\nenabled = [\"url\"]\n", &ctx());
        let text = s.effective_toml();
        assert!(text.contains("[modules]\nenabled = [\"url\"]"), "{text}");
        assert!(text.contains("query = \"redact_values\""), "{text}");
        assert!(s.summary().iter().any(|l| l == "modules: url"));
        let off = resolve_text("[modules]\nenabled = []\n");
        assert!(off.summary().iter().any(|l| l == "modules: none"));
    }

    // ─── Policy settings ────────────────────────────────────────────────────────

    #[test]
    fn policy_config_follows_the_policy_section() {
        let s = resolve_text(
        "mode = \"caution\"\n[policy]\nlearn_for = \"7d\"\nthen = \"alert\"\nthreshold = 40\n[policy.scores]\nraw_ip = 0\n\"url.credentials_in_query\" = 45\n[policy.usual_ports]\ntcp = [443]\n",
    );
        let p = s.policy_config();
        assert_eq!(p.mode, scribe_core::Mode::Caution);
        assert_eq!(
            p.learn_for,
            Some(std::time::Duration::from_secs(7 * 86_400))
        );
        assert_eq!(p.then, scribe_core::Mode::Alert);
        assert_eq!(p.threshold, 40);
        assert_eq!(p.scores.raw_ip, 0);
        assert_eq!(p.scores.unusual_port, 30);
        assert_eq!(p.scores.modules.get("url.credentials_in_query"), Some(&45));
        assert_eq!(p.usual_ports.tcp, vec![443]);
        assert_eq!(p.usual_ports.udp, vec![53, 123, 443, 853, 5353]);
        assert_eq!((p.entropy_min_length, p.entropy_min_bits), (10, 3.5));
        assert!(s
            .effective_toml()
            .contains("\"url.credentials_in_query\" = 45"));
    }

    #[test]
    fn default_policy_config_matches_the_engine_defaults() {
        assert_eq!(
            resolve_text("").policy_config(),
            scribe_policy::PolicyConfig::default()
        );
    }

    #[test]
    fn threat_sources_are_files_or_downloads_with_a_cache() {
        use crate::config::{ThreatOrigin, THREAT_CACHE_DIR};
        let s = resolve_text(&format!(
            "data_dir = \"{}\"\n[[policy.threat_lists]]\nname = \"local\"\npath = \"threats/d.txt\"\nformat = \"domains\"\nmax_entries = 10\n[[policy.threat_lists]]\nname = \"remote\"\nurl = \"https://example.com/h\"\nformat = \"hosts\"\n",
            host_path("/var/lib/scribe")
        ));
        let sources = s.threat_sources();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].name, "local");
        assert_eq!(sources[0].max_entries, 10);
        assert_eq!(sources[0].format, scribe_policy::ThreatFormat::Domains);
        assert_eq!(
            sources[0].origin,
            ThreatOrigin::File(joined("/var/lib/scribe", "threats/d.txt"))
        );
        assert_eq!(sources[1].max_entries, 1_000_000);
        match &sources[1].origin {
            ThreatOrigin::Download {
                url,
                refresh,
                cache,
                sha256,
                minisign_key,
            } => {
                assert_eq!(url, "https://example.com/h");
                assert_eq!(*refresh, std::time::Duration::from_secs(24 * 3600));
                assert_eq!(
                    *cache,
                    joined("/var/lib/scribe", THREAT_CACHE_DIR).join("remote.txt")
                );
                assert!(sha256.is_none() && minisign_key.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn threat_list_download_checks_are_validated() {
        let list = |extra: &str| {
            format!("[[policy.threat_lists]]\nname = \"feed\"\nurl = \"https://lists.example.com/d.txt\"\nformat = \"domains\"\n{extra}")
        };
        parse_ok(&list(&format!(
            "sha256 = \"{}\"\nrefresh = \"6h\"\nmax_entries = 500\n",
            "ab".repeat(32)
        )));
        parse_ok(&list(
            "minisign_key = \"RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\"\n",
        ));
        for (text, says) in [
            (list("sha256 = \"abc\"\n"), "sha256 must be 64 hex digits"),
            (list("minisign_key = \"not a key\"\n"), "not a minisign public key"),
            (list("refresh = \"1m\"\n"), "refresh must be at least 5m"),
            (list("max_entries = 0\n"), "max_entries must be at least 1"),
            (
                list("").replace("https://lists", "http://lists"),
                "plain http is allowed only to a loopback host",
            ),
            (list("").replace("https://lists", "ftp://lists"), "is not http or https"),
            (
                list("").replace("\"feed\"", "\"../feed\""),
                "names use letters, digits",
            ),
            (list("") + &list(""), "is listed twice"),
            (
                "[[policy.threat_lists]]\nname = \"l\"\npath = \"t.txt\"\nformat = \"ips\"\nsha256 = \"ab\"\n".to_owned(),
                "they need a `url`",
            ),
        ] {
            let err = parse_err(&text).to_string();
            assert!(err.contains(says), "{text}\n→ {err}");
        }
    }

    #[test]
    fn kperf_warns_about_sinks_that_keep_metrics_long() {
        let kperf = "[modules]\nenabled = [\"kperf\"]\n";
        assert!(
            resolve_text(kperf).warnings.is_empty(),
            "the default sink keeps 30 days"
        );
        let forever = resolve_text(&format!(
            "{kperf}[[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n"
        ));
        assert_eq!(forever.warnings.len(), 1, "{:?}", forever.warnings);
        let w = &forever.warnings[0];
        assert!(
            // 125 samples a minute, and 7 summary counters for cpu, mem and disk on demand.
            w.contains("about 190080 metric rows a day at interval 60s (~11 MB")
                && w.contains("sink 'history' keeps them forever")
                && w.contains("retention = \"7d\""),
            "{w}"
        );
        let slow = resolve_text(&format!(
            "{kperf}[modules.kperf]\ninterval = \"5m\"\nhosts = false\n\
             [[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"90d\"\n"
        ));
        assert!(
            slow.warnings[0].contains("about 8064 metric rows a day at interval 300s")
                && slow.warnings[0].contains("keeps them for 90d"),
            "{:?}",
            slow.warnings
        );
        let apart = resolve_text(&format!(
            "{kperf}[[storage.sinks]]\nname = \"flows\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nevents = [\"flow\"]\nretention = \"\"\n\
             [[storage.sinks]]\nname = \"metrics\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/metrics.db\"\nevents = [\"metric\"]\nretention = \"7d\"\n"
        ));
        assert!(apart.warnings.is_empty(), "{:?}", apart.warnings);
        let with_perf = resolve_text(&format!(
            "{kperf}[modules.kperf]\nperf = true\n\
             [[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n"
        ));
        assert!(
            with_perf.warnings[0].contains("about 221760 metric rows a day"),
            "{:?}",
            with_perf.warnings
        );
        // cpu, mem and disk logged: 1 + 6 + 12 more a minute; on Linux 40 more for the block
        // I/O histograms.
        let sections = resolve_text(&format!(
            "{kperf}[modules.kperf.sections]\ncpu = \"log\"\nmem = \"log\"\ndisk = \"log\"\n\
             [[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n"
        ));
        let rows = if cfg!(target_os = "linux") {
            264_960
        } else {
            207_360
        };
        assert!(
            sections.warnings[0].contains(&format!("about {rows} metric rows a day")),
            "{:?}",
            sections.warnings
        );
        if cfg!(target_os = "linux") {
            // syscalls (19), fs (10) and two tracepoints logged: 125 + 31 a minute, + 7 summary.
            let probes = resolve_text(&format!(
                "{kperf}[modules.kperf.sections]\nsyscalls = \"log\"\nfs = \"log\"\ntracepoints = \"log\"\n\
                 [modules.kperf.tracepoints]\nallow = [\"skb:kfree_skb\", \"sched:sched_switch\"]\n\
                 [[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n"
            ));
            assert!(
                probes.warnings[0].contains("about 234720 metric rows a day"),
                "{:?}",
                probes.warnings
            );
        }
        // summary = "off": the 125 alone.
        let no_summary = resolve_text(&format!(
            "{kperf}[modules.kperf]\nsummary = \"off\"\n\
             [[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n"
        ));
        assert!(
            no_summary.warnings[0].contains("about 180000 metric rows a day"),
            "{:?}",
            no_summary.warnings
        );
        let without = resolve_text(
            "[[storage.sinks]]\nname = \"history\"\nkind = \"sqlite\"\npath = \"/var/lib/scribe/events.db\"\nretention = \"\"\n",
        );
        assert!(without.warnings.is_empty(), "only with kperf enabled");
    }

    #[test]
    fn max_hibernate_defaults_to_four_hours_and_can_be_unlimited() {
        let s = resolve_text("");
        assert_eq!(
            s.config.daemon.max_hibernate.map(|d| d.get()),
            Some(std::time::Duration::from_secs(4 * 3600))
        );
        assert!(s.warnings.is_empty());
        let unlimited = resolve_text("[daemon]\nmax_hibernate = \"\"\n");
        assert_eq!(unlimited.config.daemon.max_hibernate, None);
        assert!(unlimited
            .warnings
            .iter()
            .any(|w| w.contains("max_hibernate is unlimited")));
        let short = resolve_text("[daemon]\nmax_hibernate = \"30m\"\n");
        assert_eq!(
            short.config.daemon.max_hibernate.map(|d| d.get()),
            Some(std::time::Duration::from_secs(1800))
        );
    }

    #[test]
    fn reload_splits_live_and_restart_changes() {
        use crate::config::reload::plan;
        let running = resolve_text("mode = \"learn\"\n[log]\nlevel = \"info\"\n");
        let new = resolve_text(&format!(
            "mode = \"alert\"\nprofile = \"work\"\ndata_dir = \"{}\"\n[policy]\nthreshold = 40\n[modules.url]\nquery = \"strip\"\n[daemon]\nmax_hibernate = \"1h\"\n[log]\nlevel = \"debug\"\nformat = \"json\"\n[storage.cache]\nmax_hosts = 10\n[sensor]\ninterface = \"eth1\"\n[api]\nadmin_group = \"wheel\"\n[alerts]\nmax_per_minute = 5\n",
            host_path("/srv/scribe")
        ));
        let p = plan(&running, new);
        assert_eq!(
            p.applied,
            [
                "mode",
                "profile",
                "policy",
                "modules",
                "daemon",
                "log.level",
                "alerts",
                "sensor.interfaces"
            ]
        );
        assert_eq!(
            p.needs_restart,
            [
                "data_dir",
                "api",
                "storage limits (cache, buffer, spool, hours)",
                "log (file, output, format, rotation)"
            ]
        );
        // Live changes are in the merged settings; restart-only ones keep the running values.
        assert_eq!(p.settings.mode, Mode::Alert);
        assert_eq!(p.settings.profile, "work");
        assert_eq!(p.settings.config.policy.threshold.0, 40);
        assert_eq!(p.settings.log.level, crate::config::LogLevel::Debug);
        assert_eq!(p.settings.data_dir, running.data_dir);
        assert_eq!(p.settings.config.sensor.devices(), ["eth1"]);
        assert_eq!(p.settings.config.log.format, running.config.log.format);
        assert_eq!(
            p.settings.config.storage.cache,
            running.config.storage.cache
        );
        assert_ne!(p.settings.config.modules, running.config.modules);
        assert_eq!(p.settings.config.api, running.config.api);
        assert_eq!(p.settings.config.alerts.max_per_minute, 5);
    }

    #[test]
    fn a_changed_module_list_needs_a_restart_and_keeps_the_running_one() {
        use crate::config::reload::plan;
        let running = resolve_text("[modules]\nenabled = [\"url\"]\n");
        let new = resolve_text("[modules]\nenabled = [\"url\", \"kperf\"]\n");
        let p = plan(&running, new);
        assert_eq!(p.needs_restart, ["modules.enabled"]);
        assert!(!p.applied.contains(&"modules"), "{:?}", p.applied);
        assert_eq!(p.settings.config.modules.enabled.get_ref(), &["url"]);
        // A module's own settings still apply at once.
        let settings =
            resolve_text("[modules]\nenabled = [\"url\"]\n[modules.url]\nquery = \"strip\"\n");
        let p = plan(&running, settings);
        assert_eq!(p.applied, ["modules"]);
        assert!(p.needs_restart.is_empty());
    }

    // ─── Editing from a client (ui-spec 2.7) ────────────────────────────────────

    fn defaults_settings() -> Settings {
        let mut s = resolve_text("");
        s.source = Source::BuiltIn;
        s
    }

    /// A file in a temp dir and scribed's settings loaded from it.
    fn edited_file(text: &str) -> (impl Sized, PathBuf, Settings) {
        let dir = scribe_test_support::tempdir().unwrap();
        let path = dir.path().join("scribe.toml");
        let text = text.replace("DATA", &dir.path().display().to_string().replace('\\', "/"));
        std::fs::write(&path, text).unwrap();
        let running =
            crate::config::load_settings(Some(&path), None).unwrap_or_else(|e| panic!("{e}"));
        (dir, path, running)
    }

    const EDITED: &str = "# mine\nmode = \"caution\" # the mode\ndata_dir = \"DATA\"\n\n[[alerts.webhooks]]\nname = \"ops\"\nurl = \"https://hooks.example.com/scribe\"\nsecret = \"keychain:scribe/ops\"\n";

    #[test]
    fn the_file_view_is_redacted_with_comments_and_a_fingerprint() {
        let (_dir, path, running) = edited_file(EDITED);
        let view = crate::config::edit::file_view(&running).unwrap();
        assert!(view.text.contains("# the mode"));
        assert!(!view.text.contains("keychain:scribe/ops"), "{}", view.text);
        assert!(view.text.contains("secret = \"<set>\""));
        assert_eq!(view.path, path.display().to_string());
        assert_eq!(
            view.fingerprint,
            scribe_api::config_file::fingerprint(&std::fs::read(&path).unwrap())
        );
        let mut defaults = resolve_text("");
        defaults.source = Source::BuiltIn;
        let none = crate::config::edit::file_view(&defaults).unwrap();
        assert!(none.path.is_empty(), "built-in defaults: nothing to edit");
    }

    #[test]
    fn check_says_what_a_save_would_do_and_never_quotes_a_secret() {
        use crate::config::edit::{check, file_view};
        let (_dir, _path, running) = edited_file(EDITED);
        let view = file_view(&running).unwrap();
        let fp = &view.fingerprint;
        let mode = check(&running, &view.text.replace("\"caution\"", "\"alert\""), fp).unwrap();
        assert!(mode.ok(), "{mode:?}");
        assert_eq!(mode.applied, ["mode"]);
        let modules = check(
            &running,
            &format!("{}\n[modules]\nenabled = [\"url\"]\n", view.text),
            fp,
        )
        .unwrap();
        assert!(modules.ok(), "{modules:?}");
        assert_eq!(modules.needs_restart, ["modules.enabled"]);
        let bad = check(&running, &view.text.replace("\"caution\"", "\"panic\""), fp).unwrap();
        assert!(!bad.ok() && bad.problems[0].line == 2, "{bad:?}");
        let locked = check(
            &running,
            &view.text.replace(
                "https://hooks.example.com/scribe\"\nsecret = \"<set>\"",
                "https://hooks.example.com/scribe\"\nsecret = \"keychain:scribe/other\"",
            ),
            fp,
        )
        .unwrap();
        assert_eq!(locked.locked, ["alerts.webhooks.[ops].secret"]);
        assert!(!locked.ok());
        let stale = check(&running, &view.text, "0000").unwrap();
        assert!(stale.stale && !stale.ok());
        for c in [&mode, &modules, &bad, &locked, &stale] {
            assert!(c.problems.iter().all(|p| !p.message.contains("keychain:")));
        }
        assert!(
            check(&defaults_settings(), "", "").is_err(),
            "no file to check against"
        );
        // A malformed secret typed in is reported without its value.
        let typed = check(
            &running,
            &view
                .text
                .replace("secret = \"<set>\"", "secret = \"hunter2-typed\""),
            fp,
        )
        .unwrap();
        assert!(!typed.ok());
        assert!(
            typed
                .problems
                .iter()
                .all(|p| !p.message.contains("hunter2-typed")),
            "{typed:?}"
        );
    }

    #[test]
    fn alerts_section_defaults_and_checks() {
        let s = resolve_text("");
        assert!(s.config.alerts.log);
        assert_eq!(s.config.alerts.max_per_minute, 30);
        let set = resolve_text("[alerts]\nlog = false\nmax_per_minute = 0\n");
        assert!(!set.config.alerts.log);
        assert_eq!(set.config.alerts.max_per_minute, 0);
        for bad in [
            "[alerts]\nmax_per_minute = -1\n",
            "[alerts]\nnotify = true\n",
            "[alerts]\nlog = \"yes\"\n",
        ] {
            parse_err(bad);
        }
    }

    #[test]
    fn webhooks_are_checked_when_the_file_is_read() {
        let hook = |extra: &str| {
            format!(
                "[[alerts.webhooks]]\nname = \"ops\"\nurl = \"https://hooks.example.com/s\"\nsecret = \"keychain:scribe/webhook\"\n{extra}"
            )
        };
        let c = parse_ok(&hook(&format!("pin_sha256 = \"{}\"\n", "ab".repeat(32))));
        let h = c.alerts.webhooks[0].get_ref();
        assert_eq!(h.name, "ops");
        assert_eq!(h.timeout.get(), std::time::Duration::from_secs(10));
        assert!(h.pin_sha256.is_some());
        let key = if cfg!(windows) {
            r"C:\scribe\w.key"
        } else {
            "/etc/scribe/w.key"
        };
        parse_ok(&format!("[[alerts.webhooks]]\nname = \"local\"\nurl = \"http://127.0.0.1:9000/x\"\nsecret = 'file:{key}'\ntimeout = \"3s\"\n"));

        for (text, says) in [
            (
                hook("").replace("https://hooks", "http://hooks"),
                "plain http is allowed only to a loopback host",
            ),
            (
                hook("").replace("keychain:scribe/webhook", "hunter2"),
                "secret: malformed secret reference",
            ),
            (hook("pin_sha256 = \"abc\"\n"), "bad pin_sha256"),
            (hook("timeout = \"0s\"\n"), "must be greater than zero"),
            (
                hook("timeout = \"2m\"\n"),
                "timeout must be between 1s and 60s",
            ),
            (
                hook("").replace("\"ops\"", "\"log\""),
                "already used by another alert output",
            ),
            (hook("") + &hook(""), "already used by another alert output"),
            (
                hook("").replace("\"ops\"", "\" \""),
                "webhook name must not be empty",
            ),
            (hook("retries = 3\n"), "unknown field"),
        ] {
            let err = parse_err(&text).to_string();
            assert!(err.contains(says), "{text}\n→ {err}");
        }
    }

    #[test]
    fn the_api_socket_defaults_per_os_and_can_be_set() {
        let s = resolve_text("");
        assert_eq!(s.api_socket, PathBuf::from(scribe_api::default_socket()));
        assert_eq!(s.config.api.admin_group.get_ref(), "scribe-admin");
        let socket = host_path("/srv/scribe/api.sock");
        let set = resolve_text(&format!("[api]\nsocket = '{socket}'\n"));
        assert_eq!(set.api_socket, PathBuf::from(&socket));
        assert!(
            set.effective_toml().contains(&in_toml(Path::new(&socket))),
            "{}",
            set.effective_toml()
        );
        if cfg!(windows) {
            let pipe = resolve_text("[api]\nsocket = '\\\\.\\pipe\\scribed-test'\n");
            assert_eq!(pipe.api_socket, PathBuf::from(r"\\.\pipe\scribed-test"));
        }
    }

    #[test]
    fn reload_of_the_same_file_changes_nothing() {
        use crate::config::reload::plan;
        let text = "mode = \"caution\"\n[policy]\nthreshold = 40\n";
        let p = plan(&resolve_text(text), resolve_text(text));
        assert!(p.applied.is_empty() && p.needs_restart.is_empty());
    }

    #[test]
    fn daemon_machine_defaults_to_the_host_name_and_reaches_every_sink() {
        let s = resolve_text("");
        assert_eq!(s.machine, "laptop.example.com");
        assert!(s
            .storage
            .sinks
            .iter()
            .all(|k| k.backend.options["machine"] == "laptop.example.com"));
        assert!(
            !s.storage.state.options.contains_key("machine"),
            "a SQLite state store is this computer's alone"
        );

        let named = resolve_text("[daemon]\nmachine = \"build-7\"\n");
        assert_eq!(named.machine, "build-7");
        assert_eq!(named.storage.sinks[0].backend.options["machine"], "build-7");
    }

    #[test]
    fn postgres_tls_options_reach_the_backend_with_paths_in_data_dir() {
        let s = resolve_text(
            "[[storage.sinks]]\nname = \"fleet\"\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\nsslmode = \"verify-ca\"\nca = \"tls/ca.pem\"\nclient_cert = \"tls/laptop.pem\"\nclient_key = \"keychain:scribe/pg-key\"\n",
        );
        let sink = s.storage.sinks.iter().find(|k| k.name == "fleet").unwrap();
        let o = &sink.backend.options;
        assert_eq!(o["sslmode"], "verify-ca");
        let data = &s.data_dir;
        assert_eq!(o["ca"], data.join("tls/ca.pem").to_string_lossy());
        assert_eq!(
            o["client_cert"],
            data.join("tls/laptop.pem").to_string_lossy()
        );
        assert_eq!(o["client_key"], "keychain:scribe/pg-key");
        let summary = s.summary().join("\n");
        assert!(summary.contains("client_key=<secret>"), "{summary}");
        assert!(!summary.contains("scribe/pg-key"), "{summary}");
    }

    #[test]
    fn a_postgres_state_store_gets_the_machine_name() {
        let s = resolve_text(
            "[daemon]\nmachine = \"build-7\"\n[storage.state]\nkind = \"postgres\"\nurl = \"postgres://scribe@db.example.com/s\"\n",
        );
        assert_eq!(s.storage.state.kind, "postgres");
        assert_eq!(s.storage.state.options["machine"], "build-7");
        assert_eq!(
            s.storage.state.options["url"],
            "postgres://scribe@db.example.com/s"
        );
    }

    #[test]
    fn daemon_machine_rejects_odd_names() {
        for bad in [
            "\" laptop\"",
            "\"a\\tb\"",
            &format!("\"{}\"", "x".repeat(256)),
        ] {
            let err = parse_err(&format!("[daemon]\nmachine = {bad}\n"));
            assert!(err.to_string().contains("daemon.machine"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_new_daemon_machine_needs_a_restart() {
        use crate::config::reload::plan;
        let running = resolve_text("");
        let p = plan(&running, resolve_text("[daemon]\nmachine = \"build-7\"\n"));
        assert_eq!(p.needs_restart, ["daemon.machine"]);
        assert!(p.applied.is_empty(), "{:?}", p.applied);
        assert_eq!(p.settings.machine, "laptop.example.com");
        assert_eq!(p.settings.config.daemon.machine, "");
    }

    #[test]
    fn daemon_user_is_unix_only() {
        let text = "[daemon]\nuser = \"scribe\"\n";
        assert_eq!(parse_ok(text).daemon.user, "scribe");
        let windows = Context {
            os: Os::Windows,
            storage_kinds: vec!["sqlite"],
            modules: vec![],
        };
        let err = parse(text, &file(), &windows).unwrap_err();
        assert!(err.to_string().contains("daemon.user is for Unix"), "{err}");
    }
}
