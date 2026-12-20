//! The view-model fixtures the front end's Vitest checks draw (`ui/tests/mocks/view-models/`):
//! desktop `Screen`s of the mock scenarios made by `scribe-ui-core`, so the fixtures can't drift
//! from the Rust view models. Written with `SCRIBE_WRITE_VIEW_MODELS=1`, checked otherwise.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::replay::Daemon;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Page, Ui};

use crate::repo;

/// The time the scenarios' last host was seen (2023-11-15T09:00:00Z).
const SCENARIO_NOW: u64 = 1_700_038_800;

/// Each fixture: its file, its scenario, and what is done after connecting.
#[allow(clippy::type_complexity)]
const FIXTURES: [(&str, &str, fn(&mut Ui, &Daemon)); 10] = [
    // The screen the app starts on.
    ("typical", "typical", |_, _| {}),
    ("hosts", "typical", |ui, d| go(ui, d, Page::Hosts)),
    ("host-drawer", "typical", |ui, d| {
        go(ui, d, Page::Hosts);
        let reads = ui.open_host("api.example.com");
        d.serve(ui, reads, now());
    }),
    ("alerts", "typical", |ui, d| go(ui, d, Page::Alerts)),
    ("programs", "typical", |ui, d| go(ui, d, Page::Programs)),
    ("settings", "typical", |ui, d| go(ui, d, Page::Settings)),
    ("module-url", "typical", |ui, d| {
        go(ui, d, Page::Module("url".into()))
    }),
    ("daemon-down", "daemon-down", |_, _| {}),
    ("hibernating", "hibernating", |_, _| {}),
    ("first-launch", "empty-first-launch", |_, _| {}),
];

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(SCENARIO_NOW)
}

fn go(ui: &mut Ui, daemon: &Daemon, page: Page) {
    let reads = ui.go(page);
    daemon.serve(ui, reads, now());
}

fn screen(scenario: &str, then: fn(&mut Ui, &Daemon)) -> String {
    let scenario = Scenario::named(&repo(), scenario).unwrap();
    let daemon = Daemon {
        status: scenario.status.clone(),
        hosts: scenario.hosts.clone(),
        alerts: scenario.alerts.clone(),
        processes: scenario.processes.clone().unwrap_or_default(),
        config: scenario.config.clone(),
        host_hours: scenario.host_hours.clone(),
        reachable: !scenario.refuses_connections,
    };
    let clock = FakeClock::at(now());
    let mut ui = Ui::new(
        Flavor::Desktop,
        Arc::new(clock.clone()),
        ViewSettings::default(),
        Access::Allowed,
    );
    daemon.connect(&mut ui, clock.now());
    then(&mut ui, &daemon);
    serde_json::to_string_pretty(&ui.screen()).unwrap() + "\n"
}

#[test]
fn the_front_end_fixtures_are_the_desktop_screens_of_the_scenarios() {
    let dir = repo().join("ui/tests/mocks/view-models");
    let write = std::env::var_os("SCRIBE_WRITE_VIEW_MODELS").is_some();
    let mut stale = Vec::new();
    for (file, scenario, then) in FIXTURES {
        let path = dir.join(format!("{file}.json"));
        let made = screen(scenario, then);
        if write {
            std::fs::write(&path, &made).unwrap();
            continue;
        }
        let kept = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        if kept != made {
            stale.push(file);
        }
    }
    assert!(
        stale.is_empty(),
        "{stale:?} in {} are out of date: run SCRIBE_WRITE_VIEW_MODELS=1 cargo nextest run -p scribe-ui-desktop fixture",
        dir.display()
    );
    // Nothing else is kept there, so a fixture no test makes can't linger.
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    let mut expected: Vec<String> = FIXTURES.iter().map(|f| format!("{}.json", f.0)).collect();
    expected.sort();
    assert_eq!(files, expected);
}
