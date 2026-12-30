//! Every key on every page, with details, groups, trees and sections open too: it does its work
//! there or says where it works, and nothing changes out of sight.

use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::driver::Request;
use scribe_ui_core::switch::SwitchKind;
use scribe_ui_core::ui::{Key, Page, Ui};

use crate::scenarios::{serve, started, SCENARIO_NOW};

fn press(ui: &mut Ui, s: &Scenario, key: Key) -> Vec<Request> {
    let r = ui.key(key);
    serve(ui, s, r.clone());
    r
}

fn module(id: &str) -> Page {
    Page::Module(id.into())
}

const PLACES: &[(&str, &str)] = &[
    ("Keys", "typical"),
    ("Overview", "typical"),
    ("Hosts", "typical"),
    ("Hosts/details", "typical"),
    ("Hosts/domains", "typical"),
    ("Alerts", "typical"),
    ("Alerts/details", "typical"),
    ("Programs", "typical"),
    ("Programs/host", "typical"),
    ("url", "typical"),
    ("encdns", "typical"),
    ("beat", "typical"),
    ("kperf", "kperf"),
    ("kperf/section", "kperf"),
    ("Settings", "typical"),
    ("Doctor", "typical"),
];

fn at(place: &str, scenario: &str) -> (Ui, Scenario) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, s) = started(scenario, &clock, Access::Allowed);
    ui.set_rows(20);
    let page = match place.split('/').next().unwrap() {
        "Keys" => Page::Keys,
        "Overview" => Page::Overview,
        "Hosts" => Page::Hosts,
        "Alerts" => Page::Alerts,
        "Programs" => Page::Programs,
        "Settings" => Page::Settings,
        "Doctor" => Page::Doctor,
        "beat" => ui
            .pages()
            .into_iter()
            .find(|p| matches!(p, Page::Module(m) if m.contains("beat")))
            .unwrap(),
        m => module(m),
    };
    let r = ui.go(page);
    serve(&mut ui, &s, r);
    let keys: &[Key] = match place {
        "Hosts" | "Programs" => &[Key::Down],
        "Hosts/details" => &[Key::Down, Key::Enter],
        "Hosts/domains" => &[Key::Char('g'), Key::Home],
        "Alerts/details" => &[Key::Char('D')],
        "Programs/host" => &[Key::Right, Key::Right],
        "kperf/section" => &[Key::Down, Key::Down],
        _ => &[],
    };
    for k in keys {
        press(&mut ui, &s, *k);
    }
    clock.advance(std::time::Duration::from_secs(20));
    ui.tick();
    (ui, s)
}

/// The page as JSON; its rows' ages and the like don't move while the clock stands.
fn page(ui: &Ui) -> serde_json::Value {
    serde_json::to_value(ui.screen().page).unwrap()
}

/// What `key` did on a fresh `place`: `None` when nothing at all could be seen.
fn effect(place: &str, scenario: &str, key: Key) -> Option<String> {
    let (mut ui, s) = at(place, scenario);
    let (before, said) = (page(&ui), ui.screen().status_bar.text);
    let requests = press(&mut ui, &s, key);
    let text = ui.screen().status_bar.text;
    let pending = ui.screen().status_bar.pending;
    if pending.iter().any(|p| p.key.kind() == SwitchKind::View) {
        let line = ui.screen().summary.map(|s| s.lines().join("\n"));
        press(&mut ui, &s, Key::Enter);
        // A view switch that counts down changes something on this very page (the refresh
        // interval and freezing show in the summary).
        assert!(
            page(&ui) != before || ui.screen().summary.map(|s| s.lines().join("\n")) != line,
            "{key:?} on {place} changed something out of sight: {text}"
        );
    }
    let acted = requests.iter().any(|r| matches!(r, Request::Act(_)));
    (acted || text != said || page(&ui) != before).then_some(text)
}

/// Every letter key does something wherever it is pressed: its work, or a line that says where
/// it works. A key that is silent looks broken.
#[test]
fn every_key_works_or_says_where_it_does() {
    let keys = " abuMDApBUFXe/<>rmhiwsftzdxgvoc".chars().map(Key::Char);
    let keys: Vec<Key> = keys.chain("lca".chars().map(Key::Alt)).collect();
    let mut silent = Vec::new();
    for (place, scenario) in PLACES {
        for key in &keys {
            if effect(place, scenario, *key).is_none() {
                silent.push(format!("{key:?} on {place}"));
            }
        }
    }
    assert!(silent.is_empty(), "silent: {silent:#?}");
}

#[test]
fn moving_keys_move_wherever_there_is_a_list() {
    for (place, scenario) in PLACES {
        let list = ["Hosts", "Alerts", "Programs", "kperf"]
            .iter()
            .any(|p| place.starts_with(p));
        if !list {
            continue;
        }
        for (there, back) in [
            (Key::Down, Key::Up),
            (Key::Char('j'), Key::Char('k')),
            (Key::End, Key::Home),
            (Key::PageDown, Key::PageUp),
        ] {
            let (mut ui, s) = at(place, scenario);
            press(&mut ui, &s, back);
            let start = page(&ui);
            press(&mut ui, &s, there);
            let moved = page(&ui);
            assert_ne!(moved["selected"], start["selected"], "{there:?} on {place}");
            press(&mut ui, &s, back);
            assert_eq!(
                page(&ui)["selected"],
                start["selected"],
                "{back:?} on {place}"
            );
        }
    }
}

#[test]
fn the_arrows_take_the_open_details_to_the_next_host() {
    let (mut ui, s) = at("Hosts/details", "typical");
    let name = |ui: &Ui| page(ui)["detail"]["name"].as_str().map(str::to_owned);
    let first = name(&ui).unwrap();
    press(&mut ui, &s, Key::Down);
    let second = name(&ui).unwrap();
    assert_ne!(first, second);
    press(&mut ui, &s, Key::Up);
    assert_eq!(name(&ui), Some(first));
    press(&mut ui, &s, Key::Esc);
    assert_eq!(name(&ui), None);
}

#[test]
fn a_switch_of_another_page_changes_nothing_unseen() {
    let (mut ui, s) = at("Overview", "typical");
    press(&mut ui, &s, Key::Char('g'));
    let bar = ui.screen().status_bar;
    assert!(bar.pending.is_empty());
    assert_eq!(bar.text, "g: group works on Hosts");
    press(&mut ui, &s, Key::Enter);
    assert!(!ui.settings().domains());
    press(&mut ui, &s, Key::Char('r'));
    assert!(!ui.settings().reverse);
}

/// `C` is the terminal's: the desktop has buttons for it.
#[test]
fn the_terminal_cleans_up_what_it_counted() {
    use scribe_api::pb;
    use scribe_ui_core::action::{Action, Effect, Outcome};
    use scribe_ui_core::data::Event;
    use scribe_ui_core::settings::ViewSettings;
    use scribe_ui_core::ui::Flavor;
    use scribe_ui_core::view::PageView;

    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let s = crate::scenarios::ui_for("typical", &clock).1;
    let mut ui = Ui::new(
        Flavor::Terminal,
        std::sync::Arc::new(clock.clone()),
        ViewSettings::default(),
        Access::Allowed,
    );
    crate::scenarios::daemon(&s).connect(&mut ui, scribe_core::Clock::now(&clock));
    press(&mut ui, &s, Key::Char('3'));
    let preview = |r: &[Request]| match r {
        [Request::Act(Action::PreviewCleanup(c)), ..] => c.clone(),
        other => panic!("{other:?}"),
    };
    // Alerts on Alerts, 3 days first; → and ← change the age, k the kept ones.
    let first = preview(&press(&mut ui, &s, Key::Char('C')));
    assert!(first.alerts);
    assert_eq!(first.request.older_than_s, Some(3 * 86_400));
    let longer = preview(&press(&mut ui, &s, Key::Right));
    assert_eq!(longer.request.older_than_s, Some(7 * 86_400));
    let asked = preview(&press(&mut ui, &s, Key::Char('k')));
    assert!(asked.request.include_kept);
    // Nothing is deleted before it was counted.
    assert!(press(&mut ui, &s, Key::Enter).is_empty());
    ui.event(Event::Done(Box::new(Outcome {
        message: scribe_ui_core::Message::info("counted"),
        effect: Effect {
            preview: Some((
                asked.clone(),
                pb::PruneHistoryReply {
                    sinks: vec![pb::PrunedSink {
                        records: vec![pb::KindCount {
                            kind: "alert".into(),
                            count: 2,
                        }],
                        ..Default::default()
                    }],
                },
            )),
            ..Default::default()
        },
    })));
    assert_eq!(
        press(&mut ui, &s, Key::Enter),
        [Request::Act(Action::CleanUp(asked))]
    );
    // Esc goes back to the list; elsewhere C is about the history. Another key closes the panel
    // and does its own work, so Enter there never deletes.
    press(&mut ui, &s, Key::Esc);
    assert!(matches!(ui.screen().page, PageView::Alerts(_)));
    press(&mut ui, &s, Key::Char('2'));
    assert!(!preview(&press(&mut ui, &s, Key::Char('C'))).alerts);
    assert!(matches!(ui.screen().page, PageView::Cleanup(_)));
    press(&mut ui, &s, Key::Char('4'));
    assert!(matches!(ui.screen().page, PageView::Programs(_)));
    let r = press(&mut ui, &s, Key::Enter);
    assert!(!r.iter().any(|r| matches!(r, Request::Act(_))), "{r:?}");
}

/// The *By domain* button of the desktop's Hosts page.
#[test]
fn grouping_is_turned_on_and_off_at_once() {
    let (mut ui, s) = at("Hosts", "typical");
    let domain_key = |ui: &Ui| {
        let items = ui.screen().key_line.items;
        items.iter().find(|k| k.key == "g").map(|k| k.active)
    };
    assert_eq!(domain_key(&ui), Some(false));
    for (id, on) in [("hosts:domains", true), ("hosts:hosts", false)] {
        let reads = ui.filter(id);
        serve(&mut ui, &s, reads);
        assert_eq!(page(&ui)["domains"], on);
        assert_eq!(domain_key(&ui), Some(on));
    }
}
