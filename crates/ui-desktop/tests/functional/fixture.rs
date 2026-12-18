//! The view-model fixture the front end's Vitest check draws
//! (`ui/tests/mocks/view-models/typical.json`): the desktop `Screen` of the `typical` scenario
//! made by `scribe-ui-core`, so the fixture can't drift from the Rust view models. Written with
//! `SCRIBE_WRITE_VIEW_MODELS=1`, checked otherwise. Phase 16 step 7 generates one per scenario.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::replay::Daemon;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Ui};

use crate::repo;

/// The time the scenarios' last host was seen (2023-11-15T09:00:00Z).
const SCENARIO_NOW: u64 = 1_700_038_800;

fn typical_screen() -> String {
    let scenario = Scenario::named(&repo(), "typical").unwrap();
    let daemon = Daemon {
        status: scenario.status.clone(),
        hosts: scenario.hosts.clone(),
        alerts: scenario.alerts.clone(),
        processes: scenario.processes.clone().unwrap_or_default(),
        config: scenario.config.clone(),
        reachable: true,
    };
    let clock = FakeClock::at(SystemTime::UNIX_EPOCH + Duration::from_secs(SCENARIO_NOW));
    let mut ui = Ui::new(
        Flavor::Desktop,
        Arc::new(clock.clone()),
        ViewSettings::default(),
        Access::Allowed,
    );
    daemon.connect(&mut ui, clock.now());
    serde_json::to_string_pretty(&ui.screen()).unwrap() + "\n"
}

#[test]
fn the_front_end_fixture_is_the_typical_desktop_screen() {
    let path = repo().join("ui/tests/mocks/view-models/typical.json");
    let made = typical_screen();
    if std::env::var_os("SCRIBE_WRITE_VIEW_MODELS").is_some() {
        std::fs::write(&path, &made).unwrap();
        return;
    }
    let kept = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        kept == made,
        "{} is out of date: run SCRIBE_WRITE_VIEW_MODELS=1 cargo nextest run -p scribe-ui-desktop fixture",
        path.display()
    );
}
