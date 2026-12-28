//! The filter buttons above the lists (`hosts:new`, `alerts:open`, `programs:active`, …), `f` on
//! Alerts, the "Loading …" notice of a page just opened, and the Settings choice of capture
//! adapters.

use scribe_api::pb;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::Action;
use scribe_ui_core::data::Event;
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

/// Every filter that is on has its button with a way off, whatever keys turned it on, and the way
/// off takes away that filter only.
#[test]
fn every_filter_that_is_on_can_be_taken_away_by_itself() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_for("typical", &clock);
    let clear = |ui: &Ui, label: &str| {
        let all = host_filters(ui);
        all.into_iter().find(|f| f.label == label).unwrap().clear
    };
    // f to each value, with x on as well.
    ui.key(Key::Char('x'));
    ui.key(Key::Enter);
    for label in ["New", "Plaintext", "Unresolved", "Flagged"] {
        ui.key(Key::Char('f'));
        ui.key(Key::Enter);
        assert_eq!(on(&host_filters(&ui)), ["Active", label]);
    }
    ui.filter(&clear(&ui, "Flagged").unwrap());
    assert_eq!(on(&host_filters(&ui)), ["Active"]);
    ui.filter("hosts:type:dns");
    ui.filter(&clear(&ui, "Active").unwrap());
    assert_eq!(on(&host_filters(&ui)), ["All"]);
    assert_eq!(clear(&ui, "All"), None, "filters nothing");
    let types = |ui: &Ui| match ui.screen().page {
        PageView::Hosts(p) => p.types,
        other => panic!("{other:?}"),
    };
    let dns = types(&ui).into_iter().find(|t| t.on).unwrap();
    ui.filter(&dns.clear.unwrap());
    assert_eq!(on(&types(&ui)), ["Any type"]);

    ui.go(Page::Alerts);
    for id in ["alerts:open", "alerts:acknowledged"] {
        ui.filter(id);
        let shown = alert_ids(&ui).1.into_iter().find(|f| f.on).unwrap();
        ui.filter(&shown.clear.unwrap());
        assert_eq!(on(&alert_ids(&ui).1), ["All"]);
    }
}

/// Settings says whether the mode is scribe.toml's or one that is remembered.
#[test]
fn settings_tells_a_picked_mode_from_the_configs() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    for (now, picked) in [("caution", false), ("alert", true)] {
        let (mut ui, mut scenario) = started("typical", &clock, Access::Allowed);
        let mut status = scenario.status.clone();
        status.mode = now.into();
        scenario.status = status.clone();
        ui.event(Event::Status(
            Box::new(status),
            scribe_core::Clock::now(&clock),
        ));
        let reads = ui.go(Page::Settings);
        serve(&mut ui, &scenario, reads);
        let PageView::Settings(p) = ui.screen().page else {
            panic!("not Settings")
        };
        assert_eq!(
            (p.mode.as_str(), p.mode_file.as_str(), p.mode_picked),
            (now, "caution", picked)
        );
    }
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

/// The desktop's history card, cleanup dialog, keep-rule editor and *Keep history* button.
#[test]
fn the_desktop_cleans_up_only_what_it_counted_and_edits_keep_rules() {
    use scribe_ui_core::action::{Effect, Outcome};
    use scribe_ui_core::Message;
    let act = |requests: Vec<Request>| match requests.as_slice() {
        [Request::Act(a)] => a.clone(),
        other => panic!("{other:?}"),
    };
    let done = |effect: Effect| {
        Event::Done(Box::new(Outcome {
            message: Message::ok("done"),
            effect,
        }))
    };
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = started("typical", &clock, Access::Allowed);
    assert!(
        ui.preview_cleanup(86_400, false).is_empty(),
        "an older scribed"
    );
    ui.event(Event::Storage(Box::new(pb::StorageInfo {
        sinks: vec![pb::HistorySink {
            name: "local".into(),
            deletes: true,
            bytes: 1 << 20,
            file_bytes: 2 << 20,
            history_s: 604_800,
            ..Default::default()
        }],
        keep: vec![],
    })));
    assert!(ui.clean_up().is_empty(), "nothing counted yet");
    let Action::PreviewCleanup { request: first } = act(ui.preview_cleanup(86_400, false)) else {
        panic!("a preview")
    };
    let Action::PreviewCleanup { request: second } = act(ui.preview_cleanup(172_800, true)) else {
        panic!("a preview")
    };
    let reply = |n| pb::PruneHistoryReply {
        sinks: vec![pb::PrunedSink {
            records: vec![pb::KindCount {
                kind: "flow".into(),
                count: n,
            }],
            ..Default::default()
        }],
    };
    // The answer to the choice before doesn't count for the one shown.
    ui.event(done(Effect {
        preview: Some((first, reply(5))),
        ..Default::default()
    }));
    assert!(ui.clean_up().is_empty());
    ui.event(done(Effect {
        preview: Some((second.clone(), reply(9))),
        ..Default::default()
    }));
    assert_eq!(act(ui.clean_up()), Action::CleanUp { request: second });
    let reads = ui.event(done(Effect {
        storage_changed: true,
        ..Default::default()
    }));
    assert!(reads.contains(&Request::Storage));
    assert!(ui.clean_up().is_empty(), "once");

    // *Keep history* of the open host: a rule for good, then its removal.
    ui.open_host("api.example.com");
    let Action::KeepRules { add, .. } = act(ui.keep_history()) else {
        panic!("a rule")
    };
    let filter = add[0].filter.clone().unwrap();
    assert_eq!((filter.host.as_str(), add[0].for_s), ("api.example.com", 0));
    let with = |id| {
        Event::Storage(Box::new(pb::StorageInfo {
            sinks: vec![],
            keep: vec![pb::KeepRule {
                id,
                filter: Some(filter.clone()),
                ..Default::default()
            }],
        }))
    };
    ui.event(with(7));
    assert_eq!(
        act(ui.keep_history()),
        Action::KeepRules {
            add: vec![],
            remove: vec![7]
        }
    );
    ui.event(with(0));
    assert!(ui.keep_history().is_empty(), "scribe.toml's own rule");
}
