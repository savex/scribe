//! `scribe-ui-core` over the real transport (ui-spec 7): the driver and `Ui` against
//! `MockApiServer` for every mock scenario, control calls changing the mock's state, and the API
//! additions of phase 16 step 1 (`ListProcesses`, `ListHosts` sort / filter / process,
//! `GetConfig`) against a real scribed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use scribe_core::SystemClock;
use scribe_test_support::mock_api::{MockApiServer, Scenario};
use scribe_tests::repo_root;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::Action;
use scribe_ui_core::conn::Backoff;
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::{self, Handle, Options, Request};
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Key, Page, Ui};
use scribe_ui_core::view::{Banner, PageView};
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(15);

/// A socket in `dir`, or a fresh named pipe on Windows.
fn endpoint(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\scribe-ui-int-test-{}-{n}",
            std::process::id()
        ))
    } else {
        dir.join("api.sock")
    }
}

struct Running {
    ui: Ui,
    handle: Handle,
    events: UnboundedReceiver<Event>,
}

impl Running {
    fn start(socket: &Path) -> Self {
        Self::start_as(socket, Access::Allowed)
    }

    /// With `access` as `access::detect` would give it (and its elevation for the driver).
    fn start_as(socket: &Path, access: Access) -> Self {
        let mut options = Options::new(socket.to_owned());
        options.refresh = Duration::from_millis(200);
        options.backoff = Backoff::new(&[Duration::from_millis(50), Duration::from_millis(100)]);
        options.elevation = access.elevation();
        let (handle, events) = driver::spawn(options);
        let mut ui = Ui::new(
            Flavor::Terminal,
            Arc::new(SystemClock),
            ViewSettings::default(),
            access,
        );
        for r in ui.start() {
            handle.send(r);
        }
        Self { ui, handle, events }
    }

    fn send(&self, requests: Vec<Request>) {
        for r in requests {
            assert!(self.handle.send(r), "the driver runs");
        }
    }

    fn key(&mut self, key: Key) {
        let requests = self.ui.key(key);
        self.send(requests);
    }

    /// Feeds driver events to the `Ui` (and its requests back) until `done` holds.
    async fn until(&mut self, what: &str, done: impl Fn(&Ui) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let requests = self.ui.tick();
            self.send(requests);
            if done(&self.ui) {
                return;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!left.is_zero(), "{what}: never happened");
            match tokio::time::timeout(left.min(Duration::from_millis(100)), self.events.recv())
                .await
            {
                Ok(Some(e)) => {
                    let requests = self.ui.event(e);
                    self.send(requests);
                }
                Ok(None) => panic!("{what}: the driver ended"),
                Err(_) => {}
            }
        }
    }
}

fn hosts_page(ui: &Ui) -> Option<scribe_ui_core::view::HostsPage> {
    match ui.screen().page {
        PageView::Hosts(p) => Some(p),
        _ => None,
    }
}

fn message(ui: &Ui) -> Option<String> {
    ui.screen().status_bar.message.map(|m| m.text)
}

fn shown(ui: &Ui) -> bool {
    ui.model.conn.is_connected()
        && ui.model.status().is_some()
        && hosts_page(ui).is_some_and(|p| p.total.is_some() && p.rows.iter().all(Option::is_some))
}

#[tokio::test(flavor = "multi_thread")]
async fn ui_core_shows_every_scenario_over_the_mock_api() {
    for name in [
        "typical",
        "alert-burst",
        "daemon-down",
        "daemon-restart",
        "degraded-drops",
        "empty-first-launch",
        "hibernating",
        "many-hosts",
        "module-failed",
        "version-mismatch",
    ] {
        let dir = scribe_test_support::tempdir().unwrap();
        let socket = endpoint(dir.path());
        let scenario = Scenario::named(&repo_root(), name).unwrap();
        let server = (!scenario.refuses_connections)
            .then(|| MockApiServer::start(scenario.clone(), &socket).unwrap());
        let mut run = Running::start(&socket);
        match name {
            "daemon-down" => {
                run.until(name, |ui| {
                    ui.screen()
                        .banners
                        .iter()
                        .any(|b| matches!(b, Banner::Unreachable { .. }))
                })
                .await
            }
            "version-mismatch" => {
                run.until(name, |ui| {
                    ui.screen()
                        .banners
                        .iter()
                        .any(|b| matches!(b, Banner::VersionMismatch { daemon_api: 99, .. }))
                })
                .await
            }
            _ => {
                run.until(name, shown).await;
                let screen = run.ui.screen();
                let page = hosts_page(&run.ui).unwrap();
                assert_eq!(page.total, Some(scenario.hosts.len() as u64), "{name}");
                let lines = screen.summary.as_ref().unwrap().lines();
                assert!(
                    lines[0].contains(&format!("mode {}", scenario.status.mode)),
                    "{name}: {}",
                    lines[0]
                );
                // Alerts were listed after connecting.
                run.until(name, |ui| {
                    ui.model.alerts_total == scenario.alerts.len() as u64
                })
                .await;
                match name {
                    "many-hosts" => assert!(
                        run.ui.model.hosts.pages_loaded() <= 2,
                        "only the pages on screen and the next"
                    ),
                    "hibernating" => assert!(screen
                        .banners
                        .iter()
                        .any(|b| matches!(b, Banner::Hibernating { .. }))),
                    "module-failed" => assert!(screen
                        .banners
                        .iter()
                        .any(|b| matches!(b, Banner::ModuleFailed { .. }))),
                    "empty-first-launch" => {
                        assert_eq!(page.empty.as_deref(), Some("no hosts recorded yet"))
                    }
                    _ => {}
                }
                // The Programs page reads ListProcesses.
                let reads = run.ui.go(Page::Programs);
                run.send(reads);
                run.until(
                    name,
                    |ui| matches!(ui.screen().page, PageView::Programs(p) if !p.loading),
                )
                .await;
            }
        }
        drop(run);
        if let Some(server) = server {
            server.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ui_core_control_calls_change_the_mock() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = endpoint(dir.path());
    let server =
        MockApiServer::start(Scenario::named(&repo_root(), "typical").unwrap(), &socket).unwrap();
    let mut run = Running::start(&socket);
    run.until("connected", shown).await;

    // m a (the chooser, alert), Enter: SetMode now; the status shows it.
    run.key(Key::Char('m'));
    run.key(Key::Char('a'));
    run.key(Key::Enter);
    run.until("mode alert", |ui| {
        ui.model.status().is_some_and(|s| s.mode == "alert")
    })
    .await;
    assert_eq!(server.scenario().status.mode, "alert");
    run.until("the message", |ui| {
        message(ui).is_some_and(|m| m == "mode: caution → alert (SetMode, audited)")
    })
    .await;

    // Alerts page, a: AckAlert for the open alert.
    run.key(Key::Char('3'));
    run.until("alerts listed", |ui| ui.model.alerts.len() == 2)
        .await;
    run.key(Key::Char('a'));
    run.until("acknowledged", |ui| {
        ui.model.alerts.iter().all(|a| a.acknowledged)
    })
    .await;
    assert!(server.scenario().alerts.iter().all(|a| a.acknowledged));

    // Hosts page, b on docs.example.com: EditBaseline.
    run.key(Key::Char('2'));
    run.until("hosts", shown).await;
    let index = hosts_page(&run.ui)
        .unwrap()
        .rows
        .iter()
        .position(|r| r.as_ref().unwrap().name == "docs.example.com")
        .unwrap();
    for _ in 0..index {
        run.key(Key::Down);
    }
    run.key(Key::Char('b'));
    run.until("listed", |ui| {
        hosts_page(ui).is_some_and(|p| {
            p.rows
                .iter()
                .flatten()
                .any(|r| r.name == "docs.example.com" && !r.new)
        })
    })
    .await;
    assert!(server
        .scenario()
        .baseline
        .entries
        .iter()
        .any(|e| e.host == "docs.example.com"));

    // h, Enter: hibernate for 15 minutes; h again counts down to off (wake up).
    run.key(Key::Char('h'));
    run.key(Key::Enter);
    run.until("hibernating", |ui| {
        ui.model
            .status()
            .is_some_and(|s| s.run_state == "hibernating")
    })
    .await;
    assert_eq!(server.scenario().status.run_state, "hibernating");
    run.key(Key::Char('h'));
    run.key(Key::Enter);
    run.until("awake", |ui| {
        ui.model.status().is_some_and(|s| s.run_state == "running")
    })
    .await;

    // Export is written by the client, as the user.
    let file = dir.path().join("export.json");
    let reads = run.ui.export(file.clone());
    run.send(reads);
    run.until("exported", |ui| {
        message(ui).is_some_and(|m| m.starts_with("exported 5 hosts"))
    })
    .await;
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(doc["hosts"].as_array().unwrap().len(), 5);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A module setting has no call yet: refused up front, nothing sent.
    assert!(run
        .ui
        .act(Action::SetModuleConfig {
            module: "kperf".into(),
            key: "sections".into(),
            value: "log".into()
        })
        .is_empty());
    drop(run);
    server.stop().await;
}

#[cfg(unix)]
mod real {
    use scribe_api::access::{Elevation, Refusal, Verdict};
    use scribe_api::pb;
    use scribe_test_support::flow;

    use super::*;
    use crate::elevation::Fake;

    use crate::api::{eventually, my_admin_group, two_flows, Daemon};

    fn three_flows() -> Vec<scribe_core::Observation> {
        let mut flows = two_flows();
        let mut plain = flow("192.0.2.20:80")
            .process(300, "/usr/bin/apt")
            .http_get("http://plain.example.com/debian/InRelease")
            .observe();
        plain.event.kind = scribe_core::FlowKind::NewFlow;
        flows.push(plain);
        flows
    }

    fn names(page: &pb::HostPage) -> Vec<&str> {
        page.items.iter().map(|h| h.name.as_str()).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn list_processes_and_host_filters_on_a_running_daemon() {
        let daemon = Daemon::start_with("caution", &my_admin_group(), three_flows()).await;
        let mut client = daemon.client().await;
        let programs = eventually(
            || {
                let mut c = client.clone();
                async move {
                    c.list_processes(pb::ListProcessesRequest {
                        sort: "name".into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
                }
            },
            |p| p.items.len() == 3,
        )
        .await;
        let paths: Vec<&str> = programs.items.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/opt/agent/bin/agent", "/usr/bin/apt", "/usr/bin/curl"]
        );
        assert_eq!(programs.total, Some(3));
        let curl = &programs.items[2];
        assert_eq!((curl.hosts, curl.conns, curl.new_hosts), (1, 1, 1));
        assert!(curl.bytes_out >= 512 && curl.last_seen_ms > 0);
        let page = client
            .list_processes(pb::ListProcessesRequest {
                offset: 1,
                limit: 1,
                sort: "name".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (page.items[0].path.as_str(), page.total),
            ("/usr/bin/apt", Some(3))
        );
        let bad = client
            .list_processes(pb::ListProcessesRequest {
                sort: "size".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);

        let reader = client.clone();
        let hosts = move |filter: &str, sort: &str, process: &str| {
            let mut c = reader.clone();
            let r = pb::ListHostsRequest {
                filter: filter.into(),
                sort: sort.into(),
                process: process.into(),
                ..Default::default()
            };
            async move { c.list_hosts(r).await.map(|p| p.into_inner()) }
        };
        let all = hosts("", "", "").await.unwrap();
        assert_eq!(
            names(&all),
            ["198.51.100.7", "api.example.com", "plain.example.com"],
            "by name, as before"
        );
        assert_eq!(
            names(&hosts("", "", "/usr/bin/curl").await.unwrap()),
            ["api.example.com"]
        );
        assert_eq!(
            names(&hosts("unresolved", "", "").await.unwrap()),
            ["198.51.100.7"]
        );
        let plain = hosts("plaintext", "", "").await.unwrap();
        assert!(
            names(&plain).contains(&"plain.example.com"),
            "{:?}",
            names(&plain)
        );
        assert!(!names(&plain).contains(&"api.example.com"));
        let alerted = eventually(
            || hosts("alerted", "", ""),
            |r| r.as_ref().is_ok_and(|p| names(p).contains(&"198.51.100.7")),
        )
        .await
        .unwrap();
        assert!(
            !names(&alerted).contains(&"api.example.com"),
            "{:?}",
            names(&alerted)
        );
        assert_eq!(hosts("new", "", "").await.unwrap().total, Some(3));
        let by_sent = hosts("", "sent", "").await.unwrap();
        assert_eq!(
            by_sent.items[0].name, "api.example.com",
            "512 bytes, the most"
        );
        assert_eq!(
            hosts("everything", "", "").await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            hosts("", "size", "").await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // On the baseline: not new any more, for the host list and the program.
        client
            .edit_baseline(pb::EditBaselineRequest {
                add: vec!["api.example.com".into()],
                remove: vec![],
            })
            .await
            .unwrap();
        let new = hosts("new", "", "").await.unwrap();
        assert_eq!(names(&new), ["198.51.100.7", "plain.example.com"]);
        let programs = client
            .list_processes(pb::ListProcessesRequest::default())
            .await
            .unwrap()
            .into_inner();
        let curl = programs
            .items
            .iter()
            .find(|p| p.path == "/usr/bin/curl")
            .unwrap();
        assert_eq!(curl.new_hosts, 0);
        daemon.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_config_shows_the_running_config_without_secrets() {
        let dir = scribe_test_support::tempdir().unwrap();
        let key = dir.path().join("hook.key");
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key)
                .unwrap();
            f.write_all(b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n")
                .unwrap();
        }
        let extra = format!(
            "[[alerts.webhooks]]\nname = 'ops'\nurl = 'http://127.0.0.1:9/hook'\nsecret = 'file:{}'\n",
            key.display()
        );
        let daemon = Daemon::start_in(dir, "learn", &extra, vec![]).await;
        let mut client = daemon.client().await;
        let config = client
            .get_config(pb::GetConfigRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(config.path.ends_with("scribe.toml"), "{}", config.path);
        assert!(config.loaded_ms > 0);
        assert!(
            config.toml.starts_with("# Effective scribed configuration"),
            "{}",
            config.toml
        );
        assert!(
            config.toml.contains("secret = \"<set>\""),
            "{}",
            config.toml
        );
        assert!(!config.toml.contains("hook.key"), "{}", config.toml);
        assert!(config.toml.contains("mode = \"learn\""), "{}", config.toml);
        daemon.stop().await;
    }

    /// ui-spec 2.4 through the driver: the status bar says it is asking, a "no agent" refusal
    /// points to `pkttyagent` without making the controls read-only, and the next try goes
    /// through.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_elevated_control_action_says_asking_then_what_happened() {
        if crate::api::is_root() {
            return;
        }
        let fake = Fake::new(vec![
            Verdict::Refused(
                Refusal::NoAgent,
                "polkit found no authentication agent to ask for a password".into(),
            ),
            Verdict::Allowed(Elevation::Polkit),
        ]);
        let daemon = Daemon::start_authorised(
            scribe_test_support::tempdir().unwrap(),
            "caution",
            "[api]\nadmin_group = 'scribe-test-no-such-group'",
            Box::new(scribe_test_support::FakeSensor::from_observations(vec![])),
            Some(fake.clone() as Arc<dyn scribe_api::access::Authoriser>),
        )
        .await;
        let mut run = Running::start_as(&daemon.socket, Access::Elevate(Elevation::Polkit));
        run.until("connected", |ui| ui.model.status().is_some())
            .await;

        let requests = run.ui.act(Action::SetMode {
            mode: "alert".into(),
        });
        assert!(
            message(&run.ui).is_some_and(|m| m.starts_with("mode: asking polkit")),
            "{:?}",
            message(&run.ui)
        );
        run.send(requests);
        run.until("the no-agent hint", |ui| {
            message(ui).is_some_and(|m| m.contains("pkttyagent --process"))
        })
        .await;
        assert_eq!(*run.ui.access(), Access::Elevate(Elevation::Polkit));

        let requests = run.ui.act(Action::SetMode {
            mode: "alert".into(),
        });
        run.send(requests);
        run.until("mode changed", |ui| {
            message(ui).is_some_and(|m| m.contains("caution → alert"))
        })
        .await;
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
        daemon.stop().await;
    }
}
