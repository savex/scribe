//! What only the desktop app has (phase 16 step 5): the Overview it starts on, the tray popover,
//! `scribe://` links, the Settings / tray buttons and the host drawer beside the list.

use std::time::Duration;

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::Action;
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::ui::{Control, Page};
use scribe_ui_core::view::PageView;

use crate::scenarios::{serve, started, SCENARIO_NOW};

fn overview(ui: &scribe_ui_core::ui::Ui) -> scribe_ui_core::view::OverviewPage {
    match ui.screen().page {
        PageView::Overview(o) => o,
        other => panic!("not the Overview: {other:?}"),
    }
}

#[test]
fn the_desktop_starts_on_the_overview_with_figures_chart_hosts_alerts_and_daemon() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (ui, _) = started("typical", &clock, Access::Allowed);
    assert_eq!(ui.page(), &Page::Overview);
    let o = overview(&ui);
    let kpis: Vec<(&str, &str, &str)> = o
        .kpis
        .iter()
        .map(|k| (k.label.as_str(), k.value.as_str(), k.tone.as_str()))
        .collect();
    assert_eq!(
        kpis,
        [
            ("Connections", "18,342", ""),
            ("Per second", "2.4", ""),
            ("Hosts", "5", ""),
            ("New hosts", "3", "warn"),
            ("Open alerts", "1", "error"),
        ]
    );
    // Every host's hours added up: the scenario's 1,550 connections over the last 12 hours.
    let chart = o.chart.expect("the chart");
    assert_eq!((chart.window.as_str(), chart.values.len()), ("24h", 24));
    assert_eq!(chart.total, "1,550");
    assert_eq!(chart.values[23], 327, "this hour: api.example.com only");
    assert_eq!(
        chart.values[22],
        337 + 7 + 1 + 4 + 1,
        "an hour ago: the others too"
    );
    assert_eq!(chart.values[21], 260 + 5, "two hours ago");
    assert_eq!(chart.values[..12], [0; 12], "nothing before 22:00");
    let busiest: Vec<&str> = o.busiest.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(busiest[..2], ["api.example.com", "plain.example.com"]);
    assert_eq!(o.busiest.len(), 5);
    assert_eq!(o.latest_alerts.len(), 2);
    assert!(o
        .daemon
        .iter()
        .any(|r| r.label == "central (postgres)" && r.value == "degraded" && r.tone == "warn"));
    assert!(o
        .daemon
        .iter()
        .any(|r| r.label == "Up" && r.value == "1d 0:00"));
    assert!(o.first_launch.is_none());
}

#[test]
fn the_overview_reads_its_chart_again_at_most_every_30_seconds() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let all_hours = |reads: &[Request]| {
        reads
            .iter()
            .any(|r| matches!(r, Request::HostHours(h) if h.host.is_empty()))
    };
    clock.advance(Duration::from_secs(5));
    let reads = ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock.now(),
    ));
    assert!(!all_hours(&reads), "5 s later: {reads:?}");
    clock.advance(Duration::from_secs(26));
    let reads = ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock.now(),
    ));
    assert!(
        all_hours(&reads) && reads.contains(&Request::Busiest),
        "{reads:?}"
    );
}

#[test]
fn a_busiest_host_opens_in_a_drawer_beside_the_host_list() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.click_row(1);
    assert!(
        reads
            .iter()
            .any(|r| matches!(r, Request::HostHours(h) if h.host == "plain.example.com")),
        "{reads:?}"
    );
    serve(&mut ui, &scenario, reads);
    assert_eq!(ui.page(), &Page::Hosts);
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    let drawer = page.detail.expect("the drawer");
    assert_eq!(drawer.name, "plain.example.com");
    assert!(drawer.found && drawer.chart.is_some());
    assert!(
        page.rows.iter().flatten().count() >= 5,
        "the list beside it"
    );
    // Another row of the list opens that host instead.
    let index = page
        .rows
        .iter()
        .flatten()
        .find(|r| r.name == "docs.example.com")
        .unwrap()
        .index;
    let reads = ui.click_row(index);
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.detail.unwrap().name, "docs.example.com");
}

#[test]
fn the_first_launch_overview_says_what_learn_mode_does() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (ui, _) = started("empty-first-launch", &clock, Access::Allowed);
    let o = overview(&ui);
    let text = o.first_launch.expect("first launch");
    assert!(text.contains("learn mode"), "{text}");
    assert!(o.busiest.is_empty());
}

#[test]
fn the_tray_says_recording_degraded_hibernating_or_not_running() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let tray = |name: &str| started(name, &clock, Access::Allowed).0.screen().tray;
    let typical = tray("typical");
    assert_eq!(
        (typical.state.as_str(), typical.mode.as_str()),
        ("degraded", "caution"),
        "a critical metric (spooling) makes the icon degraded"
    );
    assert_eq!(typical.connections, "18,342");
    assert_eq!(typical.open_alerts, 1);
    assert_eq!(
        typical.latest,
        Some(("198.51.100.7".into(), "raw_ip".into()))
    );
    let hibernating = tray("hibernating");
    assert!(hibernating.hibernating && hibernating.state == "hibernating");
    let down = tray("daemon-down");
    assert_eq!(
        (down.state.as_str(), down.label.as_str()),
        ("unreachable", "not running")
    );
    assert_eq!(down.detail.as_deref(), Some("can't reach scribed"));
    let clean = tray("empty-first-launch");
    assert_eq!(clean.state, "recording");
}

#[test]
fn an_alert_link_opens_the_alert_even_before_it_is_listed() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    ui.open_alert(1);
    assert_eq!(ui.page(), &Page::Alerts);
    let PageView::Alerts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.rows[page.selected.unwrap()].id, 1);

    ui.open_alert(7);
    let text = ui.screen().status_bar.text;
    assert!(text.contains("alert 7 is not among"), "{text}");
    let mut alert = scenario.alerts[0].clone();
    alert.id = 7;
    alert.acknowledged = false;
    ui.event(Event::Alert(Box::new(alert)));
    let PageView::Alerts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(
        page.rows[page.selected.unwrap()].id,
        7,
        "selected on arrival"
    );
}

#[test]
fn settings_and_tray_buttons_are_control_calls_refused_up_front_when_read_only() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = started("typical", &clock, Access::Allowed);
    let acts = |reads: Vec<Request>| -> Vec<Action> {
        reads
            .into_iter()
            .filter_map(|r| match r {
                Request::Act(a) => Some(a),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        acts(ui.control(Control::PauseHour)),
        [Action::Hibernate { for_s: Some(3600) }]
    );
    assert_eq!(
        acts(ui.control(Control::ResetCounters)),
        [Action::Reset {
            counters: true,
            caches: false,
            config: false
        }]
    );
    assert_eq!(
        Control::from_name("reload_config"),
        Some(Control::ReloadConfig)
    );
    assert_eq!(Control::from_name("rm -rf"), None);

    let (mut reader, _) = started("typical", &clock, Access::Refused("not an admin".into()));
    assert!(acts(reader.control(Control::PauseHour)).is_empty());
    let text = reader.screen().status_bar.text;
    assert!(text.contains("not allowed — not an admin"), "{text}");
}

#[test]
fn the_overview_chart_is_missing_until_scribed_adds_hosts_up() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = started("typical", &clock, Access::Allowed);
    // As an older scribed: the all-hosts read failed, so no answer came.
    ui.model.overview_hours = None;
    assert!(overview(&ui).chart.is_none());
    // A named host's hours don't stand in for every host's.
    ui.event(Event::HostHours(pb::HostHours {
        host: "api.example.com".into(),
        items: vec![],
    }));
    assert!(overview(&ui).chart.is_none());
}
