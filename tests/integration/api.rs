//! INT-11: the local API on a running daemon. `serve_full` with a fake sensor and SQLite storage,
//! the API on a socket in a temp dir, and a real client.

use std::path::{Path, PathBuf};
use std::time::Duration;

use scribe_api::pb::scribe_client::ScribeClient;
use scribe_api::pb::{self, health_reply::Level};
use scribe_api::unix::{self, ServerCheck};
use scribe_core::platform::DefaultPaths;
use scribe_core::{FlowKind, Observation, Security, Sensor};
use scribe_daemon::app::{serve_full, Command, ServeOptions};
use scribe_daemon::config::{context, parse, resolve, HostFacts, Settings, Source};
use scribe_test_support::packets::tls::client_hello_sni;
use scribe_test_support::{flow, FakeSensor};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tonic::transport::Channel;

const WAIT: Duration = Duration::from_secs(10);

pub(crate) fn config_text(dir: &Path, mode: &str, extra: &str) -> String {
    format!(
        "mode = '{mode}'\ndata_dir = '{}'\n{extra}\n[log]\nfile = ''\n",
        dir.display()
    )
}

/// Settings from `dir/scribe.toml`, written first, so a reload reads the same file.
pub(crate) fn settings_with(dir: &Path, mode: &str, extra: &str) -> Settings {
    let path = dir.join("scribe.toml");
    let text = config_text(dir, mode, extra);
    scribe_test_support::write_private(&path, &text).unwrap();
    let source = Source::File(path);
    let mut settings = resolve(
        parse(&text, &source, &context()).unwrap(),
        source,
        &DefaultPaths::current().unwrap(),
        &HostFacts,
    )
    .unwrap();
    // As `load_settings`: modules read their sections from the text.
    settings.modules = scribe_daemon::config::module_settings(&settings.config, &text, &context());
    settings.text = text;
    settings
}

pub(crate) fn settings(dir: &Path, mode: &str) -> Settings {
    settings_with(dir, mode, "")
}

/// `[api]` naming a group the test user is in, so control calls are allowed.
pub(crate) fn my_admin_group() -> String {
    // SAFETY: getuid / getgid have no preconditions.
    let me = scribe_api::unix::identify(unsafe { libc::getuid() }, unsafe { libc::getgid() }, None);
    format!("[api]\nadmin_group = '{}'", me.groups[0])
}

pub(crate) fn is_root() -> bool {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() == 0 }
}

/// A TLS flow to a named host and a raw-IP flow (an alert in caution mode).
pub(crate) fn two_flows() -> Vec<Observation> {
    let mut tls = flow("192.0.2.10:443")
        .process(100, "/usr/bin/curl")
        .bytes(512)
        .payload(&client_hello_sni("api.example.com"))
        .observe();
    tls.event.kind = FlowKind::NewFlow;
    tls.event.security = Security::Unknown;
    let mut raw = flow("198.51.100.7:8443")
        .process(200, "/opt/agent/bin/agent")
        .payload(b"\x00\x01bin")
        .observe();
    raw.event.kind = FlowKind::NewFlow;
    vec![tls, raw]
}

pub(crate) struct Daemon {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) socket: PathBuf,
    commands: mpsc::Sender<Command>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Daemon {
    pub(crate) async fn start(mode: &str, observations: Vec<Observation>) -> Self {
        Self::start_with(mode, "", observations).await
    }

    pub(crate) async fn start_with(
        mode: &str,
        extra: &str,
        observations: Vec<Observation>,
    ) -> Self {
        Self::start_in(
            scribe_test_support::tempdir().unwrap(),
            mode,
            extra,
            observations,
        )
        .await
    }

    /// Starts scribed in `dir`, e.g. one a stopped daemon handed back.
    pub(crate) async fn start_in(
        dir: tempfile::TempDir,
        mode: &str,
        extra: &str,
        observations: Vec<Observation>,
    ) -> Self {
        let sensor = Box::new(FakeSensor::from_observations(observations));
        Self::start_sensor(dir, mode, extra, sensor).await
    }

    pub(crate) async fn start_sensor(
        dir: tempfile::TempDir,
        mode: &str,
        extra: &str,
        sensor: Box<dyn Sensor>,
    ) -> Self {
        Self::start_authorised(dir, mode, extra, sensor, None).await
    }

    /// Starts scribed with `authoriser` asked about control calls from outside the admin group.
    pub(crate) async fn start_authorised(
        dir: tempfile::TempDir,
        mode: &str,
        extra: &str,
        sensor: Box<dyn Sensor>,
        authoriser: Option<std::sync::Arc<dyn scribe_api::access::Authoriser>>,
    ) -> Self {
        let socket = dir.path().join("run/api.sock");
        let (commands, rx) = mpsc::channel(8);
        let (stop, stopped) = oneshot::channel::<()>();
        let options = ServeOptions {
            commands: Some(rx),
            api_socket: Some(socket.clone()),
            authoriser,
            ..ServeOptions::default()
        };
        let task = tokio::spawn(serve_full(
            settings_with(dir.path(), mode, extra),
            sensor,
            options,
            async {
                let _ = stopped.await;
            },
        ));
        let deadline = tokio::time::Instant::now() + WAIT;
        while !socket.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the API socket never appeared"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            dir,
            socket,
            commands,
            stop: Some(stop),
            task,
        }
    }

    pub(crate) async fn client(&self) -> ScribeClient<Channel> {
        unix::connect(
            &self.socket,
            ServerCheck::RootOrSelf,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
    }

    async fn hibernate(&self) {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Hibernate {
                for_: Some(Duration::from_secs(600)),
                caller: "test".into(),
                reply,
            })
            .await
            .unwrap();
        answer.await.unwrap();
    }

    /// Stops scribed and hands back its folder (storage stays readable).
    pub(crate) async fn stop(mut self) -> tempfile::TempDir {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("scribed stops")
            .unwrap()
            .unwrap();
        self.dir
    }
}

/// Every audit message stored in `dir`'s event history.
pub(crate) async fn audits(dir: &Path) -> Vec<String> {
    use scribe_storage_api::{EventQuery, EventSink, StoredEvent};
    let sink = scribe_tests::sqlite_sink("local-history", &dir.join("events.db"));
    sink.query(&EventQuery::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .filter_map(|e| match e {
            StoredEvent::Audit(a) => Some(a.message),
            _ => None,
        })
        .collect()
}

pub(crate) fn has(audits: &[String], part: &str) -> bool {
    audits.iter().any(|m| m.contains(part))
}

/// Polls `get` until `done` holds for its value.
pub(crate) async fn eventually<T, F, Fut>(mut get: F, done: impl Fn(&T) -> bool) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let value = get().await;
        if done(&value) {
            return value;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition never held"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn read_calls_report_status_hosts_alerts_baseline_and_modules() {
    let daemon = Daemon::start("caution", two_flows()).await;
    let mut client = daemon.client().await;

    let status = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| s.counters.as_ref().is_some_and(|c| c.flows == 2),
    )
    .await;
    assert_eq!(status.api_version, scribe_api::API_VERSION);
    assert_eq!(status.daemon_version, scribe_core::VERSION);
    assert_eq!(status.run_state, "running");
    assert_eq!(
        (status.mode.as_str(), status.profile.as_str()),
        ("caution", "default")
    );
    assert!(
        status.config_path.ends_with("scribe.toml"),
        "{}",
        status.config_path
    );
    let sensor = status.sensor.unwrap();
    assert_eq!((sensor.health.as_str(), sensor.process_info), ("ok", true));
    let storage = status.storage.unwrap();
    assert_eq!(storage.state.unwrap().kind, "sqlite");
    assert!(storage
        .sinks
        .iter()
        .any(|s| s.name == "local-history" && s.health == "ok"));
    assert_eq!(status.counters.unwrap().alerts, 1);
    assert!(status.critical.is_empty(), "{:?}", status.critical);

    let health = client
        .health(pb::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.level, Level::Healthy as i32, "{:?}", health.reasons);

    let hosts = client
        .list_hosts(pb::ListHostsRequest::default())
        .await
        .unwrap()
        .into_inner();
    let api = hosts
        .items
        .iter()
        .find(|h| h.name == "api.example.com")
        .unwrap();
    assert!(api.tls_seen && !api.unresolved && !api.on_list);
    assert_eq!((api.conn_count, api.bytes_out), (1, 512));
    assert_eq!(api.processes, ["/usr/bin/curl"]);
    let raw = hosts
        .items
        .iter()
        .find(|h| h.name == "198.51.100.7")
        .unwrap();
    assert!(raw.unresolved);
    let filtered = client
        .list_hosts(pb::ListHostsRequest {
            name_contains: "example".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(filtered.items.len(), 1);

    let alerts = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.list_alerts(pb::ListAlertsRequest::default())
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |page| !page.items.is_empty(),
    )
    .await;
    let alert = &alerts.items[0];
    assert_eq!(alert.reason, "raw_ip");
    assert_eq!(alert.dst, "198.51.100.7:8443");
    assert_eq!(alert.process_path.as_deref(), Some("/opt/agent/bin/agent"));
    assert!(alert.id > 0, "sealed alerts carry their chain sequence");
    assert!(!alert.acknowledged);

    let baseline = client
        .get_baseline(pb::GetBaselineRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(baseline.profile, "default");
    assert!(baseline.entries.is_empty(), "caution mode learns nothing");

    let exported: Vec<pb::ExportItem> = client
        .export(pb::ExportRequest {})
        .await
        .unwrap()
        .into_inner()
        .map(Result::unwrap)
        .collect()
        .await;
    let names: Vec<&str> = exported
        .iter()
        .filter_map(|i| match &i.item {
            Some(pb::export_item::Item::Host(h)) => Some(h.name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");

    let modules = client
        .list_modules(pb::ListModulesRequest {})
        .await
        .unwrap()
        .into_inner();
    let url = modules.items.iter().find(|m| m.id == "url").unwrap();
    assert!(url.enabled);
    assert_eq!((url.state.as_str(), url.health.as_str()), ("running", "ok"));
    let missing = client
        .get_module(pb::GetModuleRequest {
            id: "nosuchmodule".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::NotFound);

    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn learn_mode_baseline_is_listed_and_exported() {
    let daemon = Daemon::start("learn", two_flows()).await;
    let mut client = daemon.client().await;
    let baseline = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_baseline(pb::GetBaselineRequest::default())
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |b| b.entries.len() == 2,
    )
    .await;
    assert!(baseline.entries.iter().all(|e| e.source == "learned"));
    let hosts = client
        .list_hosts(pb::ListHostsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(hosts.items.iter().all(|h| h.on_list), "{:?}", hosts.items);
    let exported: Vec<pb::ExportItem> = client
        .export(pb::ExportRequest {})
        .await
        .unwrap()
        .into_inner()
        .map(Result::unwrap)
        .collect()
        .await;
    let entries = exported
        .iter()
        .filter(|i| matches!(i.item, Some(pb::export_item::Item::BaselineEntry(_))))
        .count();
    assert_eq!(entries, 2);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hibernation_shows_in_status_health_and_the_alert_stream() {
    let daemon = Daemon::start("caution", vec![]).await;
    let mut client = daemon.client().await;
    let mut alerts = client
        .watch_alerts(pb::WatchAlertsRequest {})
        .await
        .unwrap()
        .into_inner();
    daemon.hibernate().await;

    let alert = tokio::time::timeout(WAIT, alerts.next())
        .await
        .expect("the hibernated alert arrives")
        .unwrap()
        .unwrap();
    assert_eq!(alert.reason, "hibernated");
    assert_eq!(alert.dst, "0.0.0.0:0");

    let status = client
        .get_status(pb::StatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.run_state, "hibernating");
    assert_eq!(status.hibernated_by, "test");
    assert!(status.hibernating_until_ms.unwrap() > status.hibernating_since_ms.unwrap());
    assert_eq!(status.sensor.unwrap().health, "detached");
    let kinds: Vec<&str> = status.critical.iter().map(|c| c.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["hibernating"],
        "a detached sensor is expected while hibernating"
    );

    let health = client
        .health(pb::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.level, Level::Degraded as i32);
    assert!(
        health.reasons[0].contains("hibernating since"),
        "{:?}",
        health.reasons
    );

    let socket = daemon.socket.clone();
    daemon.stop().await;
    let end = tokio::time::timeout(WAIT, alerts.next())
        .await
        .expect("the stream ends");
    assert!(
        !matches!(end, Some(Ok(_))),
        "no more alerts after shutdown: {end:?}"
    );
    assert!(!socket.exists(), "the socket is removed at shutdown");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_standard_health_service_answers() {
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use tonic_health::pb::HealthCheckRequest;

    let daemon = Daemon::start("caution", vec![]).await;
    let channel = unix::channel(
        &daemon.socket,
        ServerCheck::RootOrSelf,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let health = HealthClient::new(channel);
    for service in ["", "scribe.v1.Scribe"] {
        let reply = eventually(
            || {
                let mut h = health.clone();
                let service = service.to_owned();
                async move { h.check(HealthCheckRequest { service }).await }
            },
            |r| {
                r.as_ref()
                    .is_ok_and(|r| r.get_ref().status == ServingStatus::Serving as i32)
            },
        )
        .await;
        assert!(reply.is_ok());
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn control_calls_change_mode_baseline_and_acknowledge_alerts() {
    let daemon = Daemon::start_with("caution", &my_admin_group(), two_flows()).await;
    let mut client = daemon.client().await;
    let alerts = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.list_alerts(pb::ListAlertsRequest::default())
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |page| !page.items.is_empty(),
    )
    .await;
    let id = alerts.items[0].id;

    let mode = client
        .set_mode(pb::SetModeRequest {
            mode: "alert".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (mode.previous.as_str(), mode.mode.as_str()),
        ("caution", "alert")
    );
    let status = client
        .get_status(pb::StatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.mode, "alert");
    let bad = client
        .set_mode(pb::SetModeRequest {
            mode: "paranoid".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);

    let edit = client
        .edit_baseline(pb::EditBaselineRequest {
            add: vec!["API.Example.com.".into(), "new.example.net".into()],
            remove: vec!["absent.example".into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(edit.added, ["api.example.com", "new.example.net"]);
    assert_eq!(edit.unchanged, ["absent.example"]);
    let edit = client
        .edit_baseline(pb::EditBaselineRequest {
            add: vec!["api.example.com".into()],
            remove: vec!["new.example.net".into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (edit.removed, edit.unchanged),
        (
            vec!["new.example.net".to_owned()],
            vec!["api.example.com".to_owned()]
        )
    );
    let baseline = client
        .get_baseline(pb::GetBaselineRequest::default())
        .await
        .unwrap()
        .into_inner();
    let hosts: Vec<(&str, &str)> = baseline
        .entries
        .iter()
        .map(|e| (e.host.as_str(), e.source.as_str()))
        .collect();
    assert_eq!(hosts, [("api.example.com", "manual")]);
    let listed = client
        .list_hosts(pb::ListHostsRequest {
            name_contains: "api.example".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(listed.items[0].on_list);
    for name in ["a b", "", "evil.example/path"] {
        let err = client
            .edit_baseline(pb::EditBaselineRequest {
                add: vec![name.into()],
                remove: vec![],
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{name:?}");
    }

    let ack = client
        .ack_alert(pb::AckAlertRequest { id })
        .await
        .unwrap()
        .into_inner();
    assert!(ack.changed);
    let again = client
        .ack_alert(pb::AckAlertRequest { id })
        .await
        .unwrap()
        .into_inner();
    assert!(!again.changed, "acknowledging twice changes nothing");
    let listed = client
        .list_alerts(pb::ListAlertsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(
        listed
            .items
            .iter()
            .find(|a| a.id == id)
            .unwrap()
            .acknowledged
    );
    // Taken back, then muted for an hour: listed as silent with its end.
    let mut undone = Vec::new();
    for _ in 0..2 {
        let reply = client.unack_alert(pb::UnackAlertRequest { id }).await;
        undone.push(reply.unwrap().into_inner().changed);
    }
    assert_eq!(undone, [true, false]);
    let find = |page: pb::AlertPage| page.items.into_iter().find(|a| a.id == id).unwrap();
    let list = pb::ListAlertsRequest::default;
    let open = find(client.list_alerts(list()).await.unwrap().into_inner());
    assert!(!open.acknowledged && open.muted_until_ms.is_none());
    let too_long = client
        .mute_alert(pb::MuteAlertRequest { id, for_s: 1 << 40 })
        .await
        .unwrap_err();
    assert_eq!(too_long.code(), tonic::Code::InvalidArgument);
    let muted = client
        .mute_alert(pb::MuteAlertRequest { id, for_s: 3600 })
        .await
        .unwrap()
        .into_inner();
    let listed = find(client.list_alerts(list()).await.unwrap().into_inner());
    assert!(listed.acknowledged);
    assert_eq!(listed.muted_until_ms, Some(muted.muted_until_ms));

    let missing = client
        .ack_alert(pb::AckAlertRequest { id: 999_999 })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), tonic::Code::NotFound);

    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    assert!(
        has(&audits, "mode set to alert (was caution) by "),
        "{audits:#?}"
    );
    assert!(has(&audits, "uid "), "callers carry their ids: {audits:#?}");
    assert!(
        has(&audits, "added [api.example.com, new.example.net]"),
        "{audits:#?}"
    );
    assert!(has(&audits, "removed [new.example.net]"), "{audits:#?}");
    assert!(
        has(
            &audits,
            &format!("alert {id} (raw_ip to 198.51.100.7) acknowledged by")
        ),
        "{audits:#?}"
    );
    assert!(has(&audits, "(already acknowledged)"), "{audits:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn capture_adapters_are_listed_chosen_and_kept_across_a_restart() {
    let adapters: &[(&str, bool)] = &[("eth0", true), ("eth1", true), ("wlan0", false)];
    let sensor = Box::new(FakeSensor::new(vec![]).with_adapters(adapters));
    let daemon = Daemon::start_sensor(
        scribe_test_support::tempdir().unwrap(),
        "learn",
        &my_admin_group(),
        sensor,
    )
    .await;
    let mut client = daemon.client().await;
    let list = client
        .list_interfaces(pb::ListInterfacesRequest {})
        .await
        .unwrap()
        .into_inner();
    let captured: Vec<&str> = list
        .interfaces
        .iter()
        .filter(|i| i.captured)
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(
        captured,
        ["eth0", "eth1"],
        "automatic: every connected adapter"
    );
    assert!(list.chosen.is_empty());
    assert_eq!(list.source, "config");

    let set = client
        .set_interfaces(pb::SetInterfacesRequest {
            names: vec!["eth1".into(), "wlan0".into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(set.chosen, ["eth1", "wlan0"]);
    assert_eq!(set.source, "scribed");
    let captured: Vec<&str> = set
        .interfaces
        .iter()
        .filter(|i| i.captured)
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(
        captured,
        ["eth1", "wlan0"],
        "capture restarted on the chosen ones"
    );
    let bad = client
        .set_interfaces(pb::SetInterfacesRequest {
            names: vec!["eth9".into()],
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);
    assert!(bad.message().contains("eth9"), "{}", bad.message());
    let dir = daemon.stop().await;
    assert!(has(
        &audits(dir.path()).await,
        "capture adapters set to eth1, wlan0 (were automatic)"
    ));
    assert!(dir.path().join(scribe_daemon::interfaces::FILE).exists());

    // A restart keeps the choice (scribe.toml didn't change).
    let sensor = Box::new(FakeSensor::new(vec![]).with_adapters(adapters));
    let daemon = Daemon::start_sensor(dir, "learn", &my_admin_group(), sensor).await;
    let mut client = daemon.client().await;
    let list = client
        .list_interfaces(pb::ListInterfacesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.chosen, ["eth1", "wlan0"]);
    assert_eq!(list.source, "scribed");
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sensor_without_adapters_has_none_to_choose() {
    let daemon = Daemon::start_with("learn", &my_admin_group(), vec![]).await;
    let mut client = daemon.client().await;
    let list = client
        .list_interfaces(pb::ListInterfacesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.interfaces.is_empty());
    let refused = client
        .set_interfaces(pb::SetInterfacesRequest {
            names: vec!["eth0".into()],
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn control_calls_outside_the_admin_group_are_refused_and_audited() {
    let daemon = Daemon::start_with(
        "caution",
        "[api]\nadmin_group = 'scribe-test-no-such-group'",
        vec![],
    )
    .await;
    let mut client = daemon.client().await;
    let mode = client
        .set_mode(pb::SetModeRequest {
            mode: "alert".into(),
        })
        .await;
    let hibernate = client
        .hibernate(pb::HibernateRequest { for_s: Some(60) })
        .await;
    let reset = client.reset(pb::ResetRequest::default()).await;
    // Read calls stay open.
    let status = client
        .get_status(pb::StatusRequest {})
        .await
        .unwrap()
        .into_inner();
    if is_root() {
        mode.unwrap();
        hibernate.unwrap();
        reset.unwrap();
        daemon.stop().await;
        return;
    }
    for err in [
        mode.unwrap_err(),
        hibernate.unwrap_err(),
        reset.unwrap_err(),
    ] {
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
        assert!(err.message().contains("scribe-test-no-such-group"), "{err}");
    }
    assert_eq!(
        (status.mode.as_str(), status.run_state.as_str()),
        ("caution", "running")
    );
    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    for call in ["SetMode", "Hibernate", "Reset"] {
        assert!(
            has(&audits, &format!("refused {call} from ")),
            "{call}: {audits:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_reload_hibernate_and_wakeup_through_the_api() {
    let extra = my_admin_group();
    let daemon = Daemon::start_with("caution", &extra, two_flows()).await;
    let mut client = daemon.client().await;
    eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| s.counters.as_ref().is_some_and(|c| c.flows == 2),
    )
    .await;

    let reset = client
        .reset(pb::ResetRequest {
            counters: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reset.done, ["counters"]);
    assert_eq!(reset.status.unwrap().counters.unwrap().flows, 0);

    // A changed file: mode and the capture adapters apply live, process lookup needs a restart.
    let path = daemon.dir.path().join("scribe.toml");
    let changed = config_text(
        daemon.dir.path(),
        "alert",
        &format!("{extra}\n[sensor]\ninterface = 'eth9'\nprocess_lookup = false"),
    );
    std::fs::write(&path, changed).unwrap();
    let reload = client
        .reset(pb::ResetRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reload.done, ["config", "counters", "caches"]);
    assert_eq!(reload.applied, ["mode", "sensor.interfaces"]);
    assert_eq!(reload.needs_restart, ["sensor.process_lookup"]);
    assert_eq!(reload.status.unwrap().mode, "alert");

    std::fs::write(&path, "mode = 'paranoid'\n").unwrap();
    let err = client
        .reset(pb::ResetRequest {
            config: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert!(err.message().contains("running config stays"), "{err}");
    assert!(err.message().contains("line 1"), "{err}");

    let zero = client
        .hibernate(pb::HibernateRequest { for_s: Some(0) })
        .await
        .unwrap_err();
    assert_eq!(zero.code(), tonic::Code::InvalidArgument);
    let status = client
        .hibernate(pb::HibernateRequest { for_s: Some(600) })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.run_state, "hibernating");
    assert!(
        status.hibernated_by.contains("uid "),
        "{}",
        status.hibernated_by
    );
    let first_until = status.hibernating_until_ms.unwrap();
    let status = client
        .hibernate(pb::HibernateRequest { for_s: Some(60) })
        .await
        .unwrap()
        .into_inner();
    assert!(
        status.hibernating_until_ms.unwrap() < first_until,
        "a second hibernate sets a new end"
    );
    let status = client
        .wakeup(pb::WakeupRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.run_state, "running");
    let status = client
        .wakeup(pb::WakeupRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        status.run_state, "running",
        "waking a running daemon is fine"
    );

    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    assert!(has(&audits, "runtime reset by "), "{audits:#?}");
    assert!(has(&audits, "config reloaded by "), "{audits:#?}");
    assert!(has(&audits, "hibernate by "), "{audits:#?}");
    assert!(has(&audits, "wakeup by "), "{audits:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_daemon_on_the_same_socket_runs_without_the_api() {
    let first = Daemon::start("caution", vec![]).await;
    let dir = scribe_test_support::tempdir().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let second = tokio::spawn(serve_full(
        settings(dir.path(), "caution"),
        Box::new(FakeSensor::new(vec![])),
        ServeOptions {
            commands: None,
            api_socket: Some(first.socket.clone()),
            ..ServeOptions::default()
        },
        async {
            let _ = stopped.await;
        },
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = stop.send(());
    tokio::time::timeout(WAIT, second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // The first daemon's socket survives the second one's start and stop.
    first
        .client()
        .await
        .get_status(pb::StatusRequest {})
        .await
        .unwrap();
    first.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alert_dedupe_and_acknowledgements_survive_a_restart() {
    let flows = two_flows;
    let daemon = Daemon::start_with("caution", &my_admin_group(), flows()).await;
    let client = daemon.client().await;
    let first = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.list_alerts(pb::ListAlertsRequest::default())
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |page| page.items.len() == 1,
    )
    .await;
    let id = first.items[0].id;
    let dir = daemon.stop().await;

    // Restarted inside the dedupe window: the same flows raise nothing new.
    let daemon = Daemon::start_in(dir, "caution", &my_admin_group(), flows()).await;
    let mut client = daemon.client().await;
    let status = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| s.counters.as_ref().is_some_and(|c| c.flows == 2),
    )
    .await;
    assert_eq!(
        status.counters.unwrap().alerts,
        0,
        "deduplicated across the restart"
    );
    client.ack_alert(pb::AckAlertRequest { id }).await.unwrap();
    let dir = daemon.stop().await;

    let daemon = Daemon::start_in(dir, "caution", &my_admin_group(), vec![]).await;
    let alerts = daemon
        .client()
        .await
        .list_alerts(pb::ListAlertsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(alerts.items.len(), 1);
    assert!(
        alerts.items[0].acknowledged,
        "the acknowledgement is stored"
    );
    let dir = daemon.stop().await;
    assert!(has(&audits(dir.path()).await, "acknowledged by"));
}

#[tokio::test(flavor = "multi_thread")]
async fn hours_of_several_hosts_and_programs() {
    // The flows are from 2023: keep their hourly buckets.
    let daemon = Daemon::start_with("learn", "[storage.hours]\nkeep = ''", two_flows()).await;
    let client = daemon.client().await;
    let ask = |kind: &str, names: &[&str]| {
        let (mut c, r) = (
            client.clone(),
            pb::ListRowHoursRequest {
                kind: kind.into(),
                names: names.iter().map(|n| (*n).to_owned()).collect(),
                since_ms: Some(0),
            },
        );
        async move { c.list_row_hours(r).await.map(|r| r.into_inner().items) }
    };
    let conns = |items: &[pb::HostHours]| -> Vec<(String, u64)> {
        items
            .iter()
            .map(|h| (h.host.clone(), h.items.iter().map(|b| b.conn_count).sum()))
            .collect()
    };
    let hosts = eventually(
        || {
            let asked = ask("", &["api.example.com", "198.51.100.7", "none.example.net"]);
            async move { asked.await.unwrap() }
        },
        |items| items.len() == 2,
    )
    .await;
    assert_eq!(
        conns(&hosts),
        [("198.51.100.7".into(), 1), ("api.example.com".into(), 1)],
        "by name; a host without traffic is left out"
    );
    let programs = ask("programs", &["/usr/bin/curl", "/opt/agent/bin/agent"])
        .await
        .unwrap();
    assert_eq!(
        conns(&programs),
        [
            ("/opt/agent/bin/agent".into(), 1),
            ("/usr/bin/curl".into(), 1)
        ]
    );
    let bad = ask("ports", &[]).await.unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);
    let many = vec!["a.example.com"; 2_001];
    let bad = ask("hosts", &many).await.unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument, "{bad}");
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn old_hourly_buckets_are_pruned() {
    // The flows are from 2023, far beyond the default 90 days.
    let daemon = Daemon::start("caution", two_flows()).await;
    let mut client = daemon.client().await;
    eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| s.counters.as_ref().is_some_and(|c| c.flows == 2),
    )
    .await;
    let hours = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.list_host_hours(pb::ListHostHoursRequest {
                    host: "api.example.com".into(),
                    since_ms: Some(0),
                })
                .await
                .unwrap()
                .into_inner()
            }
        },
        |h| h.items.is_empty(),
    )
    .await;
    assert_eq!(hours.host, "api.example.com");
    // An empty host asks for every host's hours added up: accepted, and pruned as well.
    let all = client
        .list_host_hours(pb::ListHostHoursRequest {
            host: String::new(),
            since_ms: Some(0),
        })
        .await
        .expect("an empty host is every host")
        .into_inner();
    assert_eq!((all.host.as_str(), all.items.len()), ("", 0));
    let hosts = client
        .list_hosts(pb::ListHostsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(hosts.items.len(), 2, "host totals are never pruned");
    daemon.stop().await;
}

/// A socket table that knows the first `known` of the flows from `attribution_flows`.
struct KnownSockets {
    known: u16,
}

impl scribe_process::SocketTable for KnownSockets {
    fn snapshot(&mut self) -> std::io::Result<Vec<scribe_process::SocketEntry>> {
        Ok((0..self.known)
            .map(|i| scribe_process::SocketEntry {
                transport: scribe_process::Transport::Tcp,
                local: format!("192.0.2.10:{}", 40_000 + i).parse().unwrap(),
                remote: Some("203.0.113.9:443".parse().unwrap()),
                pid: 300,
            })
            .collect())
    }
    fn process_path(&self, _pid: u32) -> Option<String> {
        Some("/opt/agent/bin/agent".into())
    }
}

/// `n` new TCP flows from 192.0.2.10:40000… to 203.0.113.9:443, without a process.
fn attribution_flows(n: u16) -> Vec<Observation> {
    (0..n)
        .map(|i| {
            let mut o = flow("203.0.113.9:443").observe();
            o.event.kind = FlowKind::NewFlow;
            o.event.src = format!("192.0.2.10:{}", 40_000 + i).parse().unwrap();
            o
        })
        .collect()
}

fn attributed_daemon_sensor(flows: u16, known: u16) -> Box<dyn Sensor> {
    let inner = FakeSensor::from_observations(attribution_flows(flows)).without_process_info();
    let resolver = scribe_process::Resolver::new(
        Box::new(KnownSockets { known }),
        std::sync::Arc::new(scribe_core::SystemClock),
    );
    Box::new(scribe_process::Attributed::new(Box::new(inner), resolver))
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_health_report_the_process_attribution_hit_rate() {
    // 30 of 120 new flows (25%) get a process: below half, a critical metric.
    let daemon = Daemon::start_sensor(
        scribe_test_support::tempdir().unwrap(),
        "learn",
        "",
        attributed_daemon_sensor(120, 30),
    )
    .await;
    let mut client = daemon.client().await;
    let status = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| {
            s.sensor
                .as_ref()
                .and_then(|s| s.attribution.as_ref())
                .is_some_and(|a| a.attributed + a.missed == 120)
        },
    )
    .await;
    let sensor = status.sensor.unwrap();
    assert_eq!(sensor.name, "fake");
    assert!(sensor.process_info);
    let a = sensor.attribution.unwrap();
    assert_eq!((a.attributed, a.missed), (30, 90));
    assert!(a.scans >= 1, "{a:?}");
    assert_eq!(a.slow_scans, 0);
    let low: Vec<&pb::Critical> = status
        .critical
        .iter()
        .filter(|c| c.kind == "attribution_low")
        .collect();
    assert_eq!(low.len(), 1, "{:?}", status.critical);
    assert!(
        low[0].detail.contains("only 30 of 120 new flows (25%)"),
        "{}",
        low[0].detail
    );
    let health = client
        .health(pb::HealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.level, Level::Degraded as i32, "{:?}", health.reasons);
    daemon.stop().await;

    // 90 of 120 (75%): reported, but not critical.
    let daemon = Daemon::start_sensor(
        scribe_test_support::tempdir().unwrap(),
        "learn",
        "",
        attributed_daemon_sensor(120, 90),
    )
    .await;
    let client = daemon.client().await;
    let status = eventually(
        || {
            let mut c = client.clone();
            async move {
                c.get_status(pb::StatusRequest {})
                    .await
                    .unwrap()
                    .into_inner()
            }
        },
        |s| {
            s.sensor
                .as_ref()
                .and_then(|s| s.attribution.as_ref())
                .is_some_and(|a| a.attributed + a.missed == 120)
        },
    )
    .await;
    let a = status.sensor.unwrap().attribution.unwrap();
    assert_eq!((a.attributed, a.missed), (90, 30));
    assert!(
        status.critical.iter().all(|c| c.kind != "attribution_low"),
        "{:?}",
        status.critical
    );
    daemon.stop().await;
}

/// The heartbeat module beats at start; its numbers continue after a restart (module state).
#[tokio::test(flavor = "multi_thread")]
async fn heartbeats_are_stored_and_numbered_across_restarts() {
    use scribe_storage_api::{EventQuery, EventSink, StoredEvent};
    let config = "[modules]\nenabled = [\"heartbeat\"]";
    let daemon = Daemon::start_with("learn", config, vec![]).await;
    let dir = daemon.stop().await;
    let daemon = Daemon::start_in(dir, "learn", config, vec![]).await;
    let dir = daemon.stop().await;

    let sink = scribe_tests::sqlite_sink("local-history", &dir.path().join("events.db"));
    let beats: Vec<(u64, bool)> = sink
        .query(&EventQuery::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .filter_map(|e| match e {
            StoredEvent::Module(r) if r.kind == "heartbeat.beat" => Some((
                r.payload["seq"].as_u64().unwrap(),
                r.payload["first"].as_bool().unwrap(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(beats, [(1, true), (2, true)]);
}

/// `QueryMetrics` and `ListMetricSeries` read the samples back from the event history; a module
/// without details has an empty `details_json`.
#[tokio::test(flavor = "multi_thread")]
async fn metric_samples_are_read_back_through_the_api() {
    use scribe_core::MetricSample;
    use scribe_storage_api::{EventSink, StoredEvent};
    let config = "[modules]\nenabled = [\"heartbeat\"]";
    let daemon = Daemon::start_with("learn", config, vec![]).await;
    let dir = daemon.stop().await;
    let now = std::time::SystemTime::now();
    let sample = |ago: u64, host: &str, value: f64| {
        StoredEvent::Metric(MetricSample {
            ts: now - Duration::from_secs(ago),
            module: "kperf".into(),
            name: "kperf.srtt_ms".into(),
            labels: [
                ("host".to_owned(), host.to_owned()),
                ("stat".to_owned(), "p50".to_owned()),
            ]
            .into(),
            value,
        })
    };
    let sink = scribe_tests::sqlite_sink("local-history", &dir.path().join("events.db"));
    sink.write_batch(&[
        sample(7_200, "api.example.com", 50.0), // older than the default hour
        sample(120, "api.example.com", 41.0),
        sample(60, "api.example.com", 38.5),
        sample(60, "docs.example.com", 12.0),
    ])
    .await
    .unwrap();
    drop(sink);

    let daemon = Daemon::start_in(dir, "learn", config, vec![]).await;
    let mut client = daemon.client().await;
    let page = client
        .query_metrics(pb::QueryMetricsRequest {
            name: "kperf.srtt_ms".into(),
            labels: [("host".to_owned(), "api.example.com".to_owned())].into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let values: Vec<f64> = page.items.iter().map(|p| p.value).collect();
    assert_eq!(values, [41.0, 38.5], "the last hour, oldest first");
    assert_eq!(page.total, 2);

    let newest = client
        .query_metrics(pb::QueryMetricsRequest {
            name: "kperf.srtt_ms".into(),
            since_ms: Some(0),
            limit: 1,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(newest.items.len(), 1);
    assert_eq!(newest.total, 4);

    let series = client
        .list_metric_series(pb::ListMetricSeriesRequest {
            prefix: "kperf.".into(),
            since_ms: None,
        })
        .await
        .unwrap()
        .into_inner();
    let found: Vec<(String, u64)> = series
        .items
        .iter()
        .map(|s| (s.labels["host"].clone(), s.samples))
        .collect();
    assert_eq!(
        found,
        [
            ("api.example.com".into(), 3),
            ("docs.example.com".into(), 1)
        ]
    );
    assert!(!series.truncated);

    let refused = client
        .query_metrics(pb::QueryMetricsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);

    let heartbeat = client
        .get_module(pb::GetModuleRequest {
            id: "heartbeat".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(heartbeat.details_json, "");
    daemon.stop().await;
}

/// `WatchModule` (kperf spec 12.2): kperf's live view sends a frame every step and tells kperf
/// when the viewer leaves; a refused section, a module without a live view, an unknown module
/// and a step out of range are the call's status.
#[tokio::test(flavor = "multi_thread")]
async fn kperf_live_view_streams_frames_and_refuses_bad_requests() {
    let config = "[modules]\nenabled = [\"heartbeat\", \"kperf\"]\n\
                  [modules.kperf.sections]\nsched = \"demand\"\nfs = \"off\"\n";
    let daemon = Daemon::start_with("learn", config, vec![]).await;
    let mut client = daemon.client().await;
    let watch = |module: &str, views: &[&str], every_ms: u32| pb::WatchModuleRequest {
        module: module.into(),
        views: views.iter().map(|v| (*v).to_owned()).collect(),
        every_ms,
    };

    let mut stream = client
        .watch_module(watch("kperf", &["net", "sched"], 250))
        .await
        .unwrap()
        .into_inner();
    let first = stream.next().await.unwrap().unwrap();
    assert!(first.ts_ms > 0);
    assert!(
        first.notes.iter().any(|n| n.contains("first frame")),
        "{first:?}"
    );
    let second = stream.next().await.unwrap().unwrap();
    assert!(
        second.ts_ms >= first.ts_ms + 200,
        "a step of 250 ms: {} → {}",
        first.ts_ms,
        second.ts_ms
    );
    assert!(!second.notes.iter().any(|n| n.contains("first frame")));
    let viewers = |details: &str| -> u64 {
        serde_json::from_str::<serde_json::Value>(details).unwrap()["live"]["viewers"]
            .as_u64()
            .unwrap()
    };
    let kperf = || pb::GetModuleRequest { id: "kperf".into() };
    let module = client.get_module(kperf()).await.unwrap().into_inner();
    assert_eq!(viewers(&module.details_json), 1);

    drop(stream);
    let mut left = false;
    for _ in 0..40 {
        let module = client.get_module(kperf()).await.unwrap().into_inner();
        if viewers(&module.details_json) == 0 {
            left = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(left, "kperf was told the viewer left");

    let status = client
        .watch_module(watch("kperf", &["fs"], 0))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(
        status.message().contains("fs is off"),
        "{}",
        status.message()
    );
    let status = client
        .watch_module(watch("heartbeat", &[], 0))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unimplemented);
    let status = client
        .watch_module(watch("nope", &[], 0))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::NotFound);
    let status = client
        .watch_module(watch("kperf", &[], 100))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    daemon.stop().await;
}

/// `StartCapture`, `ListCaptures`, `StopCapture` (kperf spec 12.2): a capture stores kperf's
/// samples labelled with its id every step for its window, then a summary; its rows match the
/// samples stored; one runs at a time.
#[tokio::test(flavor = "multi_thread")]
async fn a_kperf_capture_is_stored_and_listed() {
    let config = format!(
        "{}\n[modules]\nenabled = [\"kperf\"]\n[modules.kperf]\ncapture_max = \"1m\"\n\
         [modules.kperf.sections]\nsched = \"demand\"\n",
        my_admin_group()
    );
    let daemon = Daemon::start_with("learn", &config, vec![]).await;
    let mut client = daemon.client().await;
    let start = |dry_run: bool, for_ms: u64| pb::StartCaptureRequest {
        module: "kperf".into(),
        views: vec!["net".into(), "sched".into()],
        every_ms: 250,
        for_ms,
        dry_run,
    };
    let plan = client
        .start_capture(start(true, 1_000))
        .await
        .unwrap()
        .into_inner();
    assert!(plan.id.is_empty());
    assert!(plan.series >= 9, "net and sched: {plan:?}");
    assert_eq!(plan.expected_rows, plan.series * 4);
    let too_long = client
        .start_capture(start(true, 120_000))
        .await
        .unwrap_err();
    assert_eq!(too_long.code(), tonic::Code::InvalidArgument);

    let c = client
        .start_capture(start(false, 1_000))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(c.state, "running");
    let busy = client.start_capture(start(false, 1_000)).await.unwrap_err();
    assert_eq!(busy.code(), tonic::Code::AlreadyExists);
    assert!(busy.message().contains(&c.id), "{}", busy.message());

    let list = |since_ms| pb::ListCapturesRequest {
        module: "kperf".into(),
        since_ms,
    };
    let mut done = None;
    for _ in 0..60 {
        let items = client
            .list_captures(list(None))
            .await
            .unwrap()
            .into_inner()
            .items;
        if items[0].state != "running" {
            done = Some(items[0].clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let done = done.expect("the capture ended by itself");
    assert_eq!(done.id, c.id);
    assert_eq!(done.state, "done");
    assert!(done.ended_ms >= done.started_ms + 1_000, "{done:?}");

    // The samples and the summary reach storage at the next drain (each second).
    let mut stored = 0;
    let mut from_storage = false;
    for _ in 0..40 {
        let series = client
            .list_metric_series(pb::ListMetricSeriesRequest {
                prefix: "kperf.".into(),
                since_ms: Some(0),
            })
            .await
            .unwrap()
            .into_inner();
        stored = series
            .items
            .iter()
            .filter(|s| s.name != "kperf.capture" && s.labels.get("capture") == Some(&c.id))
            .map(|s| s.samples)
            .sum::<u64>();
        from_storage = series.items.iter().any(|s| s.name == "kperf.capture");
        if from_storage && stored == done.rows {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(from_storage, "the summary is stored");
    assert_eq!(stored, done.rows, "rows counts the samples stored");

    let none = client
        .stop_capture(pb::StopCaptureRequest {})
        .await
        .unwrap_err();
    assert_eq!(none.code(), tonic::Code::NotFound);
    let long = client
        .start_capture(start(false, 60_000))
        .await
        .unwrap()
        .into_inner();
    let stopped = client
        .stop_capture(pb::StopCaptureRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stopped.id, long.id);
    assert_eq!(stopped.state, "stopped");
    let items = client
        .list_captures(list(Some(0)))
        .await
        .unwrap()
        .into_inner()
        .items;
    let ids: Vec<&str> = items.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert!(ids.contains(&c.id.as_str()) && ids.contains(&long.id.as_str()));
    daemon.stop().await;
}

/// scribed can be up before the network: capture that couldn't start is tried again.
#[tokio::test(flavor = "multi_thread")]
async fn capture_that_could_not_start_starts_once_an_adapter_is_up() {
    let sensor = Box::new(
        FakeSensor::from_observations(two_flows())
            .with_adapters(&[("eth0", true)])
            .failing_starts(1),
    );
    let daemon =
        Daemon::start_sensor(scribe_test_support::tempdir().unwrap(), "learn", "", sensor).await;
    let mut client = daemon.client().await;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let status = client
            .get_status(pb::StatusRequest {})
            .await
            .unwrap()
            .into_inner();
        let detached = status.critical.iter().any(|c| c.kind == "sensor_detached");
        if !detached && status.counters.as_ref().is_some_and(|c| c.flows == 2) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "capture never started: {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    daemon.stop().await;
}
