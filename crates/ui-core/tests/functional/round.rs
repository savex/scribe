//! The desktop round of 2026-12-21 (ui-spec 2.7, 2.8): Doctor, the config editor, the module
//! switch, pages past the tenth, and removing the search and program filters.

use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::{Action, Effect, Outcome};
use scribe_ui_core::data::Event;
use scribe_ui_core::doctor::{LocalFacts, Os, Tone};
use scribe_ui_core::driver::Request;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::PageView;
use scribe_ui_core::Message;

use crate::scenarios::{serve, started, SCENARIO_NOW};

fn doctor(
    ui: &mut Ui,
    scenario: &scribe_test_support::mock_api::Scenario,
) -> scribe_ui_core::doctor::DoctorPage {
    let reads = ui.go(Page::Doctor);
    serve(ui, scenario, reads);
    match ui.screen().page {
        PageView::Doctor(p) => p,
        other => panic!("not Doctor: {other:?}"),
    }
}

fn acts(requests: &[Request]) -> Vec<Action> {
    requests
        .iter()
        .filter_map(|r| match r {
            Request::Act(a) => Some(a.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn doctor_lists_problems_first_with_what_to_do() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let page = doctor(&mut ui, &scenario);
    let tones: Vec<Tone> = page.items.iter().map(|i| i.tone).collect();
    let mut sorted = tones.clone();
    sorted.sort();
    assert_eq!(tones, sorted, "errors, warnings, notes, then what is fine");
    assert!(page
        .items
        .iter()
        .any(|i| i.title == "Event sink central is degraded"));
    let off = page
        .items
        .iter()
        .find(|i| i.title == "Kperf is built in but off")
        .unwrap();
    assert!(
        off.fix.contains("`scribe modules enable kperf` with sudo"),
        "{}",
        off.fix
    );
    assert_eq!(
        page.problems,
        tones.iter().filter(|t| **t <= Tone::Warn).count()
    );
}

#[test]
fn doctor_uses_what_the_app_read_on_this_computer() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    ui.set_local(LocalFacts {
        app_version: "9.9.9".into(),
        npcap: Some(false),
        os: Os::Windows,
    });
    let page = doctor(&mut ui, &scenario);
    assert_eq!(page.items[0].title, "Npcap is not installed");
    assert!(page
        .items
        .iter()
        .any(|i| i.title == "scribed and this app are different versions"
            && i.detail.contains("9.9.9")));
    let off = page
        .items
        .iter()
        .find(|i| i.title.ends_with("built in but off"))
        .unwrap();
    assert!(off.fix.contains("in an elevated terminal"), "{}", off.fix);
}

#[test]
fn doctor_works_when_scribed_is_down() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("daemon-down", &clock, Access::Allowed);
    ui.set_local(LocalFacts {
        os: Os::Macos,
        ..LocalFacts::default()
    });
    let page = doctor(&mut ui, &scenario);
    assert_eq!(page.items[0].tone, Tone::Error);
    assert!(
        page.items[0].fix.contains("launchctl kickstart"),
        "{:?}",
        page.items[0]
    );
    assert_eq!(page.problems, 1);
}

#[test]
fn the_config_editor_checks_then_saves_through_the_elevated_scribe() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Settings);
    serve(&mut ui, &scenario, reads);
    let PageView::Settings(page) = ui.screen().page else {
        panic!()
    };
    assert!(page.editable && page.edit_note.contains("with scribed stopped"));
    assert!(ui.edit_config().is_empty());
    let editor = ui.config_editor().unwrap();
    assert_eq!(editor.summary, "no changes yet");
    assert!(
        acts(&ui.save_config()).is_empty(),
        "nothing checked, nothing saved"
    );
    let text = editor
        .text
        .replace("mode = \"caution\"", "mode = \"learn\"");
    let reads = ui.config_text(text.clone());
    assert!(matches!(&reads[..], [Request::CheckConfig { toml, .. }] if *toml == text));
    serve(&mut ui, &scenario, reads);
    let editor = ui.config_editor().unwrap();
    assert!(editor.ok, "{editor:?}");
    let saved = acts(&ui.save_config());
    assert!(
        matches!(&saved[..], [Action::SaveConfig { text: t, fingerprint }] if *t == text && *fingerprint == scenario.config_file.fingerprint),
        "{saved:?}"
    );
    // The elevated run ended well: the editor closes and the file is read again.
    let reads = ui.event(Event::Done(Box::new(Outcome {
        message: Message::ok("save config: done"),
        effect: Effect {
            config_saved: true,
            ..Effect::default()
        },
    })));
    assert!(ui.config_editor().is_none());
    assert!(reads.contains(&Request::ConfigFile), "{reads:?}");
}

#[test]
fn a_locked_change_is_not_saved() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Settings);
    serve(&mut ui, &scenario, reads);
    ui.edit_config();
    let text = ui
        .config_editor()
        .unwrap()
        .text
        .replace("db.example.net", "db.example.com");
    let reads = ui.config_text(text);
    serve(&mut ui, &scenario, reads);
    let editor = ui.config_editor().unwrap();
    assert!(!editor.ok);
    assert_eq!(editor.locked, ["storage.sinks.[central].url"]);
    assert!(acts(&ui.save_config()).is_empty());
    ui.cancel_config_edit();
    assert!(ui.config_editor().is_none());
}

#[test]
fn the_module_switch_asks_the_elevated_scribe_on_the_desktop() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Module("encdns".into()));
    serve(&mut ui, &scenario, reads);
    let requested = acts(&ui.key(Key::Char('e')));
    assert_eq!(
        requested,
        [Action::SetModule {
            id: "encdns".into(),
            on: true
        }]
    );
    assert!(Action::SetModule {
        id: "x".into(),
        on: true
    }
    .needs_root());
}

#[test]
fn pages_past_the_tenth_open_by_place_and_filters_clear() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let tabs = ui.screen().tabs;
    assert_eq!(tabs.last().unwrap().label, "Doctor");
    assert_eq!(tabs.last().unwrap().key, "");
    let reads = ui.open_tab(tabs.len() - 1);
    serve(&mut ui, &scenario, reads);
    assert_eq!(ui.page(), &Page::Doctor);
    assert!(ui.open_tab(99).is_empty(), "out of range: nothing");
    // Hosts from Programs: the program filter, cleared by its close icon.
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(hosts) = ui.screen().page else {
        panic!()
    };
    let program = hosts.process.clone().expect("filtered by the program");
    let reads = ui.clear_process();
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(hosts) = ui.screen().page else {
        panic!()
    };
    assert_eq!(hosts.process, None, "{program} cleared");
}

#[test]
fn backspace_goes_from_a_programs_hosts_back_to_programs_as_it_was() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let programs = |ui: &Ui| match ui.screen().page {
        PageView::Programs(p) => p,
        other => panic!("not Programs: {other:?}"),
    };
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    // The first program's hosts open, the last program selected.
    let reads = ui.key(Key::Right);
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::End);
    serve(&mut ui, &scenario, reads);
    let before = programs(&ui);
    let selected = |p: &scribe_ui_core::view::ProgramsPage| {
        let row = p.rows.iter().find(|r| r.selected);
        row.expect("a program is selected").path.clone()
    };
    let path = selected(&before);
    assert!(before.rows[0].open && path != before.rows[0].path);

    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(hosts) = ui.screen().page else {
        panic!("Enter shows the program's hosts")
    };
    assert_eq!(hosts.process.as_deref(), Some(path.as_str()));

    let reads = ui.key(Key::Backspace);
    // Before the list is read again, and after.
    assert_eq!(selected(&programs(&ui)), path);
    serve(&mut ui, &scenario, reads);
    let after = programs(&ui);
    assert_eq!(selected(&after), path);
    assert!(after.rows[0].open, "its hosts are still open");

    // The filter went with it; without one Backspace does nothing on Hosts.
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &scenario, reads);
    ui.key(Key::Backspace);
    let PageView::Hosts(hosts) = ui.screen().page else {
        panic!("still Hosts")
    };
    assert_eq!(hosts.process, None);
    assert!(!hosts.back);
}

#[test]
fn backspace_goes_from_a_host_opened_in_a_programs_tree_back_to_it() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let selected = |ui: &Ui| match ui.screen().page {
        PageView::Programs(p) => p
            .rows
            .iter()
            .flat_map(|r| r.tree.iter().map(move |h| (r, h)))
            .find(|(_, h)| h.selected)
            .map(|(r, h)| (r.path.clone(), h.name.clone())),
        other => panic!("not Programs: {other:?}"),
    };
    let hosts = |ui: &Ui| match ui.screen().page {
        PageView::Hosts(h) => h,
        other => panic!("not Hosts: {other:?}"),
    };
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    // Open the first program's hosts, step into them, open one.
    for key in [Key::Right, Key::Right] {
        let reads = ui.key(key);
        serve(&mut ui, &scenario, reads);
    }
    let before = selected(&ui).expect("a host in the tree is selected");
    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let page = hosts(&ui);
    assert!(page.back, "there is a way back");
    assert_eq!(page.process, None);
    assert_eq!(page.detail.unwrap().name, before.1);
    // Closing the details keeps it.
    let reads = ui.key(Key::Esc);
    serve(&mut ui, &scenario, reads);
    assert!(hosts(&ui).back);

    let reads = ui.key(Key::Backspace);
    assert_eq!(selected(&ui).as_ref(), Some(&before));
    serve(&mut ui, &scenario, reads);
    let after = selected(&ui);
    assert_eq!(after, Some(before), "also when the list was read again");
    // Hosts opened by itself has none.
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &scenario, reads);
    assert!(!hosts(&ui).back);
}
