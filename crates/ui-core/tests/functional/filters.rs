//! The filter buttons above the lists (`hosts:new`, `alerts:open`, `programs:active`, …), `f` on
//! Alerts, the "Loading …" notice of a page just opened, and the Settings choice of capture
//! adapters.

use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::Action;
use scribe_ui_core::driver::Request;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::{FilterButton, PageView, Tone};

use crate::scenarios::{serve, started, ui_for, SCENARIO_NOW};

fn on(filters: &[FilterButton]) -> Vec<&str> {
    filters
        .iter()
        .filter(|f| f.on)
        .map(|f| f.label.as_str())
        .collect()
}

fn host_filters(ui: &Ui) -> Vec<FilterButton> {
    match ui.screen().page {
        PageView::Hosts(p) => p.filters,
        other => panic!("not the host list: {other:?}"),
    }
}

fn alert_ids(ui: &Ui) -> (Vec<u64>, Vec<FilterButton>, Option<String>) {
    match ui.screen().page {
        PageView::Alerts(p) => (p.rows.iter().map(|r| r.id).collect(), p.filters, p.empty),
        other => panic!("not the alerts: {other:?}"),
    }
}

#[test]
fn host_and_program_filters_apply_at_once() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    assert_eq!(on(&host_filters(&ui)), ["All"]);

    let reads = ui.filter("hosts:new");
    assert!(
        reads
            .iter()
            .any(|r| matches!(r, Request::Hosts(h) if h.filter == "new")),
        "{reads:?}"
    );
    serve(&mut ui, &scenario, reads);
    assert_eq!(ui.settings().filter, "new");
    assert_eq!(on(&host_filters(&ui)), ["New"]);

    ui.filter("hosts:flagged");
    assert_eq!(ui.settings().filter, "alerted");
    ui.filter("hosts:active");
    assert_eq!(
        (ui.settings().filter.as_str(), ui.settings().active_only()),
        ("all", true)
    );
    assert_eq!(on(&host_filters(&ui)), ["Active"]);
    // A countdown of the same switch gives way to the button.
    ui.key(Key::Char('f'));
    ui.filter("hosts:all");
    assert!(ui.screen().status_bar.pending.is_empty());
    assert_eq!(on(&host_filters(&ui)), ["All"]);
    // Programs share the active switch.
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    ui.filter("programs:active");
    match ui.screen().page {
        PageView::Programs(p) => assert_eq!(on(&p.filters), ["Active"]),
        other => panic!("{other:?}"),
    }
    // An unknown id changes nothing.
    assert!(ui.filter("hosts:everything").is_empty());
    assert!(ui.settings().active_only());
}

#[test]
fn alerts_list_open_acknowledged_or_all() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_for("typical", &clock);
    ui.go(Page::Alerts);
    let (ids, filters, _) = alert_ids(&ui);
    assert_eq!((ids, on(&filters)), (vec![2, 1], vec!["All"]));

    // f steps through open, acknowledged, all, at once.
    ui.key(Key::Char('f'));
    assert_eq!(alert_ids(&ui).0, [2]);
    assert_eq!(ui.screen().status_bar.text, "alerts: open (f for the next)");
    ui.key(Key::Char('f'));
    assert_eq!(alert_ids(&ui).0, [1]);
    ui.key(Key::Char('f'));
    assert_eq!(alert_ids(&ui).0, [2, 1]);

    // The buttons; acknowledging the only open alert leaves an empty list that says so.
    ui.filter("alerts:open");
    let requests = ui.key(Key::Char('a'));
    assert!(requests
        .iter()
        .any(|r| matches!(r, Request::Act(Action::Acknowledge { id: 2 }))));
    ui.filter("alerts:acknowledged");
    let (ids, filters, _) = alert_ids(&ui);
    assert_eq!((ids, on(&filters)), (vec![1], vec!["Acknowledged"]));
    // Selection stays on the list: a click past its end selects nothing new.
    ui.click_row(1);
    match ui.screen().page {
        PageView::Alerts(p) => assert_eq!(p.selected, Some(0)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_page_just_opened_says_loading_until_its_first_answer() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Programs);
    let screen = ui.screen();
    assert_eq!(screen.loading.as_deref(), Some("Loading programs…"));
    assert_eq!(
        (screen.status_bar.text.as_str(), screen.status_bar.tone),
        ("Loading programs…", Tone::Info)
    );
    serve(&mut ui, &scenario, reads);
    let screen = ui.screen();
    assert_eq!(screen.loading, None);
    assert_ne!(screen.status_bar.text, "Loading programs…");
    // Settings waits for its config and adapters.
    let reads = ui.go(Page::Settings);
    assert_eq!(ui.screen().loading.as_deref(), Some("Loading settings…"));
    serve(&mut ui, &scenario, reads);
    assert_eq!(ui.screen().loading, None);
    // A page with nothing to read (Alerts are streamed) says nothing.
    ui.go(Page::Alerts);
    assert_eq!(ui.screen().loading, None);
}

#[test]
fn settings_lists_the_capture_adapters_and_sends_a_choice() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    let reads = ui.go(Page::Settings);
    serve(&mut ui, &scenario, reads);
    let PageView::Settings(page) = ui.screen().page else {
        panic!("not Settings")
    };
    let rows: Vec<(&str, &str, bool, bool)> = page
        .interfaces
        .iter()
        .map(|a| (a.name.as_str(), a.label.as_str(), a.connected, a.captured))
        .collect();
    assert_eq!(
        rows,
        [
            ("en0", "Ethernet", true, true),
            ("en1", "Wi-Fi", true, true),
            ("bridge0", "bridge0", false, false)
        ]
    );
    assert_eq!(page.interfaces[0].addresses, "192.0.2.10, 2001:db8::10");
    assert_eq!(
        (page.chosen.len(), page.interfaces_source.as_str()),
        (0, "auto")
    );

    let acts = |requests: Vec<Request>| -> Vec<Action> {
        requests
            .into_iter()
            .filter_map(|r| match r {
                Request::Act(a) => Some(a),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        acts(ui.set_interfaces(vec!["en0".into()])),
        [Action::SetInterfaces {
            names: vec!["en0".into()]
        }]
    );
    assert!(acts(ui.set_interfaces(vec!["eth9".into()])).is_empty());
    assert_eq!(
        ui.screen().status_bar.text,
        "capture adapters: no adapter eth9"
    );
    // Already every connected adapter.
    assert!(acts(ui.set_interfaces(vec![])).is_empty());
    assert_eq!(
        ui.screen().status_bar.text,
        "capture adapters: nothing to change"
    );
}
