//! View models from every mock scenario (`ui/tests/mocks/api-scenarios/`): the events a driver
//! would report for the scenario go into a `Ui`, and every page's view model is checked and
//! serialised (the desktop app gets them as JSON).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use scribe_api::pb;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::conn::{ConnState, OpenError};
use scribe_ui_core::data::{Event, HostCounts};
use scribe_ui_core::driver::Request;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Page, Ui};
use scribe_ui_core::view::{Banner, PageView, Screen, Tone};

use crate::repo;

pub const SCENARIOS: [&str; 10] = [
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
];

/// The time the scenarios' last host was seen (2023-11-15T09:00:00Z).
pub const SCENARIO_NOW: u64 = 1_700_038_800;

/// A page of `scenario`'s hosts for `r`, sorted as scribed sorts (filters: none).
fn answer(scenario: &Scenario, r: &pb::ListHostsRequest) -> pb::HostPage {
    let mut hosts = scenario.hosts.clone();
    hosts.sort_by(|a, b| {
        let by = match r.sort.as_str() {
            "last_seen" => b.last_seen_ms.cmp(&a.last_seen_ms),
            "connections" => b.conn_count.cmp(&a.conn_count),
            "sent" => b.bytes_out.cmp(&a.bytes_out),
            _ => std::cmp::Ordering::Equal,
        };
        by.then_with(|| a.name.cmp(&b.name))
    });
    let total = hosts.len() as u64;
    pb::HostPage {
        items: hosts
            .into_iter()
            .skip(r.offset as usize)
            .take(r.limit as usize)
            .collect(),
        total: Some(total),
    }
}

/// Answers the reads `requests` asks for from `scenario`, as a driver would.
pub fn serve(ui: &mut Ui, scenario: &Scenario, mut requests: Vec<Request>) {
    while let Some(r) = requests.pop() {
        let more = match r {
            Request::Hosts(r) => {
                let page = answer(scenario, &r);
                ui.event(Event::Hosts(r, page))
            }
            Request::Processes(_) => ui.event(Event::Processes(pb::ProcessPage {
                total: Some(scenario.processes.as_ref().map_or(0, |p| p.len() as u64)),
                items: scenario.processes.clone().unwrap_or_default(),
            })),
            Request::HostHours(r) => ui.event(Event::HostHours(pb::HostHours {
                host: r.host,
                items: (0..24)
                    .map(|h| pb::HostHour {
                        hour_ms: (SCENARIO_NOW as i64 - h * 3600) * 1000,
                        conn_count: h as u64,
                        ..Default::default()
                    })
                    .collect(),
            })),
            Request::Config => ui.event(Event::Config(scenario.config.clone())),
            _ => vec![],
        };
        requests.extend(more);
    }
}

/// A `Ui` that took in what a driver reports for `name`.
pub fn ui_for(name: &str, clock: &FakeClock) -> (Ui, Scenario) {
    let scenario = Scenario::named(&repo(), name).unwrap();
    let mut ui = Ui::new(
        Flavor::Desktop,
        Arc::new(clock.clone()),
        ViewSettings::default(),
        Access::Allowed,
    );
    let socket = Path::new("/tmp/scribe-test.sock");
    if scenario.refuses_connections {
        ui.event(Event::Conn(
            OpenError::Unreachable("connection refused".into())
                .state(socket, Duration::from_secs(2)),
        ));
        return (ui, scenario);
    }
    if scenario.status.api_version != scribe_api::API_VERSION {
        ui.event(Event::Conn(
            OpenError::VersionMismatch {
                daemon_version: scenario.status.daemon_version.clone(),
                daemon_api: scenario.status.api_version,
            }
            .state(socket, Duration::from_secs(5)),
        ));
        return (ui, scenario);
    }
    let reads = ui.start();
    serve(&mut ui, &scenario, reads);
    let reads = ui.event(Event::Conn(ConnState::Connected {
        socket: socket.display().to_string(),
    }));
    serve(&mut ui, &scenario, reads);
    let reads = ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock_now(clock),
    ));
    serve(&mut ui, &scenario, reads);
    ui.event(Event::Alerts(pb::AlertPage {
        total: Some(scenario.alerts.len() as u64),
        items: scenario.alerts.clone(),
    }));
    let hosts = &scenario.hosts;
    ui.event(Event::HostCounts(HostCounts {
        total: hosts.len() as u64,
        new: hosts.iter().filter(|h| !h.on_list).count() as u64,
        plaintext: hosts.iter().filter(|h| h.plaintext_seen).count() as u64,
        unresolved: hosts.iter().filter(|h| h.unresolved).count() as u64,
    }));
    (ui, scenario)
}

fn clock_now(clock: &FakeClock) -> std::time::SystemTime {
    use scribe_core::Clock;
    clock.now()
}

/// Every page of `ui`, each serialised to JSON.
fn every_page(ui: &mut Ui, scenario: &Scenario) -> Vec<(Page, Screen)> {
    let mut out = Vec::new();
    for page in ui.pages() {
        let reads = ui.go(page.clone());
        serve(ui, scenario, reads);
        let screen = ui.screen();
        let json = serde_json::to_value(&screen).unwrap();
        assert!(json["page"]["page"].is_string(), "{page:?}: {json}");
        out.push((page, screen));
    }
    out
}

#[test]
fn every_scenario_gives_every_page() {
    for name in SCENARIOS {
        let clock = FakeClock::at_unix(SCENARIO_NOW);
        let (mut ui, scenario) = ui_for(name, &clock);
        let pages = every_page(&mut ui, &scenario);
        assert!(pages.len() >= 5, "{name}: {} pages", pages.len());
        for (page, screen) in &pages {
            let tag = matches!(
                (&screen.page, page),
                (PageView::Keys(_), Page::Keys)
                    | (PageView::Hosts(_), Page::Hosts)
                    | (PageView::Alerts(_), Page::Alerts)
                    | (PageView::Programs(_), Page::Programs)
                    | (PageView::Module(_), Page::Module(_))
                    | (PageView::Settings(_), Page::Settings)
            );
            assert!(tag, "{name}: {page:?} shows another page");
            assert_eq!(screen.tabs.iter().filter(|t| t.active).count(), 1);
            assert!(!screen.key_line.items.is_empty());
        }
    }
}

#[test]
fn typical_summary_pages_and_status_bar() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    let screen = ui.screen();
    let lines = screen.summary.as_ref().unwrap().lines();
    assert!(
        lines[0].starts_with("scribe 0.1.0 - 09:00:00 up 1d 0:00, running, mode caution"),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("18,342 total, 2.4 new/s"), "{}", lines[1]);
    assert!(
        lines[2].contains("5 total, 3 new, 2 plaintext, 1 unresolved, 1 alerts open, 1 acked"),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].starts_with("Sensor: linux-ebpf ok"),
        "{}",
        lines[3]
    );
    assert!(
        lines[4].contains("central postgres degraded (spooling: 1,204 events)"),
        "{}",
        lines[4]
    );
    assert!(lines[4].ends_with("Mods: url"), "{}", lines[4]);
    let store = &screen.summary.as_ref().unwrap().store;
    assert!(store
        .sinks
        .iter()
        .any(|s| s.name == "central" && s.critical));
    // Critical metrics first in the status bar.
    assert_eq!(screen.status_bar.tone, Tone::Critical);
    assert!(
        screen.status_bar.text.contains("sink_spooling"),
        "{}",
        screen.status_bar.text
    );
    assert!(screen.status_bar.connection.starts_with("connected · "));
    assert!(screen.banners.is_empty(), "{:?}", screen.banners);
    assert_eq!(
        screen
            .tabs
            .iter()
            .map(|t| t.label.as_str())
            .collect::<Vec<_>>(),
        ["Keys", "Hosts", "Alerts", "Programs", "Url", "Settings"]
    );

    let PageView::Hosts(hosts) = &screen.page else {
        panic!("starts on Hosts")
    };
    assert_eq!(hosts.total, Some(5));
    let rows: Vec<_> = hosts.rows.iter().map(|r| r.as_ref().unwrap()).collect();
    assert_eq!(rows[0].name, "api.example.com", "newest first");
    assert!(rows[0].selected && !rows[0].new);
    assert_eq!(
        (rows[0].conns.as_str(), rows[0].sent.as_str()),
        ("1,532", "7.0M")
    );
    let raw = rows.iter().find(|r| r.name == "198.51.100.7").unwrap();
    assert_eq!(raw.flags, ["new", "unres", "alert"]);
    assert_eq!(raw.security, "plain");
    let plain = rows.iter().find(|r| r.name == "plain.example.com").unwrap();
    assert_eq!(plain.security, "tls·plain");
    assert!(plain.alerted, "alerts name it");

    let reads = ui.go(Page::Alerts);
    serve(&mut ui, &scenario, reads);
    let PageView::Alerts(alerts) = ui.screen().page else {
        panic!()
    };
    assert_eq!((alerts.open, alerts.acknowledged, alerts.total), (1, 1, 2));
    assert_eq!(alerts.rows[0].id, 2, "newest first");
    assert_eq!(alerts.rows[0].host, "198.51.100.7", "named by its address");
    assert_eq!(alerts.rows[0].when, "2m");
    assert_eq!(
        alerts.rows[1].note.as_deref(),
        Some("http://plain.example.com/debian/dists/stable/InRelease?id=<redacted>")
    );

    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    let PageView::Programs(programs) = ui.screen().page else {
        panic!()
    };
    assert_eq!(programs.total, Some(5));
    assert_eq!(programs.rows[0].name, "curl");
    assert_eq!(
        (
            programs.rows[1].name.as_str(),
            programs.rows[1].new_hosts.as_str()
        ),
        ("firefox", "1")
    );
    assert_eq!(programs.rows[4].name, "example.exe");

    let reads = ui.go(Page::Settings);
    serve(&mut ui, &scenario, reads);
    let PageView::Settings(settings) = ui.screen().page else {
        panic!()
    };
    assert!(settings.available);
    assert!(
        settings.toml.contains("secret = \"<set>\""),
        "{}",
        settings.toml
    );
    assert!(!settings.toml.contains("password"), "{}", settings.toml);

    let reads = ui.go(Page::Module("url".into()));
    serve(&mut ui, &scenario, reads);
    let PageView::Module(url) = ui.screen().page else {
        panic!()
    };
    assert!(url.found && !url.failed);
    assert_eq!(url.state, "running");
}

#[test]
fn state_scenarios_show_their_banners() {
    let banners = |name: &str| {
        let clock = FakeClock::at_unix(SCENARIO_NOW);
        let (ui, _) = ui_for(name, &clock);
        ui.screen()
    };
    let down = banners("daemon-down");
    assert!(
        matches!(&down.banners[..], [Banner::Unreachable { retry_in, .. }] if retry_in == "2s")
    );
    assert!(down.summary.is_none());
    assert!(!down.status_bar.connected);
    assert!(down.status_bar.connection.contains("can't reach scribed"));

    let mismatch = banners("version-mismatch");
    match &mismatch.banners[..] {
        [Banner::VersionMismatch {
            daemon_api,
            our_api,
            text,
            ..
        }] => {
            assert_eq!((*daemon_api, *our_api), (99, 1));
            assert!(text.contains("scribed 9.0.0"), "{text}");
        }
        other => panic!("{other:?}"),
    }

    let hibernating = banners("hibernating");
    assert!(hibernating.banners.iter().any(|b| matches!(b, Banner::Hibernating { until: Some(u), by } if u == "10:00:00 UTC" && by == "root")));
    let summary = hibernating.summary.unwrap();
    assert_eq!(
        (
            summary.header.run_state.as_str(),
            summary.header.run_detail.as_str()
        ),
        ("hibernating", "1h left")
    );
    assert!(hibernating.status_bar.text.contains("hibernating"));

    let empty = banners("empty-first-launch");
    assert!(empty
        .banners
        .iter()
        .any(|b| matches!(b, Banner::FirstLaunch { text } if text.contains("learning"))));
    assert_eq!(
        empty.summary.as_ref().unwrap().header.learn_left.as_deref(),
        Some("6d")
    );
    let PageView::Hosts(hosts) = &empty.page else {
        panic!()
    };
    assert_eq!(hosts.empty.as_deref(), Some("no hosts recorded yet"));
    assert_eq!(empty.status_bar.text, "ready");

    let failed = banners("module-failed");
    assert!(failed.banners.iter().any(
        |b| matches!(b, Banner::ModuleFailed { modules, .. } if modules == &["url".to_owned()])
    ));
    let chip = &failed.summary.as_ref().unwrap().store.modules[0];
    assert!(chip.critical && chip.state == "failed");

    let degraded = banners("degraded-drops");
    let s = degraded.summary.unwrap();
    assert!(s.flows.dropped_critical && s.sensor.critical);
    assert_eq!(s.flows.dropped, "1,532");
    assert!(
        degraded.status_bar.text.starts_with("! drops: "),
        "{}",
        degraded.status_bar.text
    );
}

#[test]
fn a_failed_module_page_says_why() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("module-failed", &clock);
    let reads = ui.go(Page::Module("url".into()));
    serve(&mut ui, &scenario, reads);
    let PageView::Module(m) = ui.screen().page else {
        panic!()
    };
    assert!(m.failed);
    assert_eq!(m.health, "flow hook panicked: index out of bounds");
}

#[test]
fn many_hosts_are_read_a_page_at_a_time() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("many-hosts", &clock);
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.total, Some(10_000));
    assert_eq!(page.rows.len(), 17, "the rows that fit");
    // On screen plus one page: two pages of 200, not 10,000 hosts.
    assert_eq!(ui.model.hosts.pages_loaded(), 2);
    // End jumps to the last host: only the pages around it are read.
    let reads = ui.key(scribe_ui_core::ui::Key::End);
    assert!(!reads.is_empty());
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.selected, 9_999);
    assert_eq!(page.first, 10_000 - 17);
    assert!(page.rows.iter().all(Option::is_some));
    assert!(page.rows.last().unwrap().as_ref().unwrap().selected);
    assert!(
        ui.model.hosts.pages_loaded() <= 2,
        "{}",
        ui.model.hosts.pages_loaded()
    );
}
