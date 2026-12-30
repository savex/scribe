//! The filter buttons above the lists (`hosts:new`, `alerts:open`, `programs:active`, …), `f` on
//! Alerts, the "Loading …" notice of a page just opened, and the Settings choice of capture
//! adapters.

use scribe_api::pb;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::{Action, Effect, Outcome};
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::{FilterButton, PageView, Tone};
use scribe_ui_core::Message;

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
    ui.filter("hosts:all");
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
    for label in ["New", "Plaintext", "Unresolved", "Flagged"] {
        ui.key(Key::Char('f'));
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
/// `X` and the terminal's clicks: all filters of the list at once, or the one clicked.
#[test]
fn all_filters_go_at_once() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, s) = ui_for("typical", &clock);
    let press = |ui: &mut Ui, key| {
        let reads = ui.key(key);
        serve(ui, &s, reads);
    };
    press(&mut ui, Key::Char('X'));
    assert_eq!(ui.screen().status_bar.text, "no filter is on");
    for c in "fxt/d".chars() {
        press(&mut ui, Key::Char(c));
    }
    press(&mut ui, Key::Enter);
    let labels = |ui: &Ui| -> Vec<String> {
        let all = scribe_ui_core::view::narrowed(&ui.screen().page);
        all.into_iter().map(|n| n.label).collect()
    };
    assert_eq!(labels(&ui), ["Active", "New", "HTTPS", "\"d\""]);
    let reads = ui.click("search");
    serve(&mut ui, &s, reads);
    assert_eq!(labels(&ui), ["Active", "New", "HTTPS"]);
    press(&mut ui, Key::Char('X'));
    assert_eq!(labels(&ui), Vec::<String>::new());
    // Alerts and Programs have their own.
    press(&mut ui, Key::Char('g'));
    let reads = ui.go(Page::Alerts);
    serve(&mut ui, &s, reads);
    press(&mut ui, Key::Char('f'));
    assert_eq!(labels(&ui), ["Open"]);
    press(&mut ui, Key::Char('X'));
    assert_eq!(labels(&ui), Vec::<String>::new());
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &s, reads);
    assert_eq!(labels(&ui), ["by domain"], "X leaves the grouping");
}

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
        ui.preview_cleanup(false, 86_400, false).is_empty(),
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
    let Action::PreviewCleanup(first) = act(ui.preview_cleanup(false, 86_400, false)) else {
        panic!("a preview")
    };
    let Action::PreviewCleanup(second) = act(ui.preview_cleanup(false, 172_800, true)) else {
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
    assert_eq!(act(ui.clean_up()), Action::CleanUp(second));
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

/// `s` sorts at once, like `<`, `>` and a click on a header, and the re-read list is drawn when it
/// comes, not at the next refresh.
#[test]
fn the_sort_key_sorts_at_once() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    ui.go(Page::Hosts);
    ui.drawn();
    let reads = ui.key(Key::Char('s'));
    assert_eq!(ui.settings().sort, "connections");
    assert!(ui.screen().status_bar.text.starts_with("sort: connections"));
    assert!(reads
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.sort == "connections")));
    ui.drawn();
    serve(&mut ui, &scenario, reads);
    assert!(ui.redraw_due(), "no time went by");

    // Programs: the list itself is sorted here, an open tree is read again.
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::Right);
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::Char('s'));
    assert_eq!(ui.settings().sort, "sent");
    ui.drawn();
    serve(&mut ui, &scenario, reads);
    assert!(ui.redraw_due(), "the tree came");
}

/// Filters and grouping apply at once as well: no countdown, and the list is drawn when it comes.
#[test]
fn filters_and_grouping_apply_at_once() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    ui.go(Page::Hosts);
    for (key, now) in [
        ('f', "filter: all → new"),
        ('t', "type: all → https"),
        ('x', "show: all → active"),
        ('g', "group: hosts → domains"),
    ] {
        ui.drawn();
        let reads = ui.key(Key::Char(key));
        let bar = ui.screen().status_bar;
        assert!(bar.pending.is_empty(), "{key} counts down");
        assert_eq!(bar.text, now);
        ui.drawn();
        serve(&mut ui, &scenario, reads);
        assert!(ui.redraw_due(), "{key}: no time went by");
    }
    let settings = ui.settings();
    assert_eq!(
        (settings.host_filter(), settings.host_type()),
        ("new", "https")
    );
    assert!(settings.active_only() && settings.domains());
    // n was the names switch, which only renamed a column.
    ui.drawn();
    assert!(ui.key(Key::Char('n')).is_empty());
}

/// `/` on Programs lists the programs whose path contains the text, whatever the case.
#[test]
fn programs_can_be_searched() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = ui_for("typical", &clock);
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    let page = |ui: &Ui| match ui.screen().page {
        PageView::Programs(p) => p,
        other => panic!("{other:?}"),
    };
    let all = page(&ui).rows.len();
    let search = |ui: &mut Ui, text: &str| {
        ui.key(Key::Char('/'));
        text.chars().for_each(|c| {
            ui.key(Key::Char(c));
        });
        assert!(page(ui).editing.is_some());
        ui.key(Key::Enter);
    };
    search(&mut ui, "CURL");
    let found = page(&ui);
    assert!((1..all).contains(&found.rows.len()), "{found:?}");
    assert!(found.rows.iter().all(|r| r.path.contains("curl")));
    assert_eq!(found.total, Some(found.rows.len() as u64));
    assert_eq!(
        (found.search.as_deref(), found.selected),
        (Some("CURL"), Some(0))
    );
    // It stays when the page is left, a host search is another one, and the ✕ ends it.
    ui.go(Page::Hosts);
    let PageView::Hosts(hosts) = ui.screen().page else {
        panic!("not Hosts")
    };
    assert_eq!(hosts.search, None);
    ui.go(Page::Programs);
    assert_eq!(page(&ui).rows.len(), found.rows.len());
    ui.clear_search();
    assert_eq!(page(&ui).rows.len(), all);
    // Nothing found says so; Esc shows all.
    search(&mut ui, "nowhere");
    ui.key(Key::Char('/'));
    ui.key(Key::Esc);
    assert!(page(&ui)
        .empty
        .unwrap()
        .contains("no program matches \"nowhere"));
    ui.key(Key::Esc);
    assert_eq!((page(&ui).rows.len(), page(&ui).search), (all, None));
}

/// Alerts has a cleanup of its own: counted first, then deleted by its own call, the list read
/// again; a scribed that refuses it closes the dialog.
#[test]
fn old_alerts_are_counted_then_deleted() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_for("typical", &clock);
    ui.go(Page::Alerts);
    let view = |ui: &Ui| match ui.screen().page {
        PageView::Alerts(p) => p,
        other => panic!("{other:?}"),
    };
    assert!(view(&ui).can_clean_up);
    let ask = |ui: &mut Ui| match ui.preview_cleanup(true, 3 * 86_400, false).pop() {
        Some(Request::Act(Action::PreviewCleanup(c))) => c,
        other => panic!("{other:?}"),
    };
    let done = |message, effect| Event::Done(Box::new(Outcome { message, effect }));
    ask(&mut ui);
    assert_eq!(view(&ui).cleanup.unwrap().text, "counting…");
    ui.event(done(Message::warn("x"), Effect::default()));
    assert!(view(&ui).cleanup.is_none(), "refused");

    let asked = ask(&mut ui);
    assert!(asked.alerts && asked.request.older_than_s == Some(259_200));
    let reply = pb::PruneHistoryReply {
        sinks: vec![pb::PrunedSink {
            records: vec![pb::KindCount {
                kind: "alert".into(),
                count: 2,
            }],
            ..Default::default()
        }],
    };
    ui.event(done(
        Message::info("x"),
        Effect {
            preview: Some((asked.clone(), reply)),
            ..Default::default()
        },
    ));
    assert_eq!(view(&ui).cleanup.unwrap().text, "Deletes 2 alerts for good");
    assert_eq!(ui.clean_up(), [Request::Act(Action::CleanUp(asked))]);
    // Marks go with the alerts they were on.
    ui.key(Key::Char(' '));
    assert_eq!(view(&ui).marked, 1);
    let reads = ui.event(done(
        Message::ok("x"),
        Effect {
            storage_changed: true,
            alerts_deleted: true,
            ..Default::default()
        },
    ));
    assert!(reads.contains(&Request::Alerts));
    assert!(view(&ui).cleanup.is_none());
    ui.drawn();
    ui.event(Event::Alerts(pb::AlertPage::default()));
    assert!(ui.redraw_due(), "at once");
    assert_eq!((view(&ui).marked, view(&ui).total), (0, 0));
}
