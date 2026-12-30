//! The view-model fixtures the front end's Vitest checks draw (`ui/tests/mocks/view-models/`):
//! desktop `Screen`s of the mock scenarios made by `scribe-ui-core`, so the fixtures can't drift
//! from the Rust view models. Written with `SCRIBE_WRITE_VIEW_MODELS=1`, checked otherwise.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::{Action, Effect, Outcome};
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::replay::Daemon;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Key, Page, Ui};
use scribe_ui_core::view::PageView;
use scribe_ui_core::Message;

use crate::repo;

/// The time the scenarios' last host was seen (2023-11-15T09:00:00Z).
const SCENARIO_NOW: u64 = 1_700_038_800;

/// The cleanup dialog with its count.
fn counted(ui: &mut Ui, alerts: bool, kind: &str, count: u64, kept: u64) {
    for request in ui.preview_cleanup(alerts, 3 * 86_400, false) {
        let Request::Act(Action::PreviewCleanup(cleanup)) = request else {
            panic!("{request:?}");
        };
        let reply = pb::PruneHistoryReply {
            sinks: vec![pb::PrunedSink {
                name: "local".into(),
                records: vec![pb::KindCount {
                    kind: kind.into(),
                    count,
                }],
                kept,
                ..Default::default()
            }],
        };
        ui.event(Event::Done(Box::new(Outcome {
            message: Message::info("clean up: counted"),
            effect: Effect {
                preview: Some((cleanup, reply)),
                ..Default::default()
            },
        })));
    }
}

/// Each fixture: its file, its scenario, and what is done after connecting.
#[allow(clippy::type_complexity)]
const FIXTURES: [(&str, &str, fn(&mut Ui, &Daemon, &FakeClock)); 46] = [
    // What the readme and docs/desktop.md show (scripts/gen-readme-screenshots.sh).
    ("readme-overview", "showcase", |_, _, _| {}),
    ("readme-hosts", "showcase", |ui, d, _| {
        go(ui, d, Page::Hosts)
    }),
    ("readme-programs", "showcase", |ui, d, clock| {
        go(ui, d, Page::Programs);
        keys(ui, d, clock, &[Key::Down, Key::Right]);
    }),
    ("readme-alerts", "showcase", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        keys(ui, d, clock, &[Key::Down, Key::Char('D')]);
    }),
    ("readme-kperf", "showcase", |ui, d, _| {
        go(ui, d, Page::Module("kperf".into()))
    }),
    // The screen the app starts on.
    ("typical", "typical", |_, _, _| {}),
    ("hosts", "typical", |ui, d, _| go(ui, d, Page::Hosts)),
    ("host-drawer", "typical", |ui, d, _| {
        go(ui, d, Page::Hosts);
        let reads = ui.open_host("api.example.com");
        d.serve(ui, reads, now());
    }),
    ("alerts", "typical", |ui, d, _| go(ui, d, Page::Alerts)),
    ("programs", "typical", |ui, d, _| go(ui, d, Page::Programs)),
    ("settings", "typical", |ui, d, _| go(ui, d, Page::Settings)),
    // The cleanup dialog with its count.
    ("settings-cleanup", "typical", |ui, d, _| {
        go(ui, d, Page::Settings);
        counted(ui, false, "flow", 86_503, 12);
    }),
    // The same for alerts, on their page.
    ("alerts-cleanup", "typical", |ui, d, _| {
        go(ui, d, Page::Alerts);
        counted(ui, true, "alert", 140, 0);
    }),
    // Programs with a search on, and one being typed.
    ("programs-search", "typical", |ui, d, clock| {
        go(ui, d, Page::Programs);
        keys(
            ui,
            d,
            clock,
            &[Key::Char('/'), Key::Char('C'), Key::Char('u'), Key::Enter],
        );
        keys(ui, d, clock, &[Key::Char('/'), Key::Char('r')]);
    }),
    ("module-url", "typical", |ui, d, _| {
        go(ui, d, Page::Module("url".into()))
    }),
    // A module built in but off: its description and switch.
    ("module-off", "typical", |ui, d, _| {
        go(ui, d, Page::Module("encdns".into()))
    }),
    // Doctor with scribed running, and with it unreachable.
    ("doctor", "typical", |ui, d, _| go(ui, d, Page::Doctor)),
    ("doctor-down", "daemon-down", |ui, d, _| {
        go(ui, d, Page::Doctor)
    }),
    // Settings' config editor: opened, a valid change checked, a broken one checked.
    ("settings-edit", "typical", |ui, d, _| {
        go(ui, d, Page::Settings);
        let reads = ui.edit_config();
        d.serve(ui, reads, now());
    }),
    ("settings-edit-ok", "typical", |ui, d, _| {
        edit(ui, d, |text| {
            text.replace("mode = \"caution\"", "mode = \"learn\"")
        })
    }),
    ("settings-edit-bad", "typical", |ui, d, _| {
        edit(ui, d, |text| text.replace("[modules]", "[modules"))
    }),
    // Hosts opened from Programs: the program filter shown by the title.
    ("hosts-program", "typical", |ui, d, clock| {
        go(ui, d, Page::Programs);
        keys(ui, d, clock, &[Key::Enter]);
    }),
    ("daemon-down", "daemon-down", |_, _, _| {}),
    ("hibernating", "hibernating", |_, _, _| {}),
    ("first-launch", "empty-first-launch", |_, _, _| {}),
    // The live view (ui-spec 2.6 tier A): rates and trend lines after a few refreshes, sorted
    // by connections, a host followed and one marked.
    ("hosts-live", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        let d = traffic(ui, d, clock, 6);
        for key in ['d', '\n', '>', 'j', 'F', ' '] {
            let reads = ui.key(if key == '\n' {
                Key::Enter
            } else {
                Key::Char(key)
            });
            d.serve(ui, reads, clock.now());
        }
    }),
    ("hosts-active", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        let d = traffic(ui, d, clock, 3);
        let reads = ui.key(Key::Char('x'));
        d.serve(ui, reads, clock.now());
    }),
    ("programs-live", "typical", |ui, d, clock| {
        go(ui, d, Page::Programs);
        traffic(ui, d, clock, 6);
        let reads = ui.sort_by("sent");
        d.serve(ui, reads, clock.now());
    }),
    // Two alerts marked, `a` asking its one confirmation.
    ("alerts-marked", "typical", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        for key in [' ', ' ', 'a'] {
            let reads = ui.key(Key::Char(key));
            d.serve(ui, reads, clock.now());
        }
    }),
    // Tier B (2.6 items 8–9): firefox's hosts open under it, the cursor on the first; hosts
    // folded by domain with example.com open.
    ("programs-tree", "typical", |ui, d, clock| {
        go(ui, d, Page::Programs);
        while !matches!(ui.screen().page, PageView::Programs(ref p)
            if p.rows.iter().any(|r| r.selected && r.path == "/usr/lib/firefox/firefox"))
        {
            let reads = ui.key(Key::Down);
            d.serve(ui, reads, clock.now());
        }
        for key in [Key::Right, Key::Right] {
            let reads = ui.key(key);
            d.serve(ui, reads, clock.now());
        }
    }),
    ("hosts-domains", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        for key in [Key::Char('g'), Key::Home] {
            let reads = ui.key(key);
            d.serve(ui, reads, clock.now());
        }
        while !matches!(ui.screen().page, PageView::Hosts(ref p)
            if p.rows.iter().flatten().any(|r| r.selected && r.group.is_some()))
        {
            let reads = ui.key(Key::Down);
            d.serve(ui, reads, clock.now());
        }
        let reads = ui.key(Key::Right);
        d.serve(ui, reads, clock.now());
    }),
    // kperf's page (phase 16 step 6): the summary, then the Network section's live view.
    ("kperf", "kperf", |ui, d, _| {
        go(ui, d, Page::Module("kperf".into()))
    }),
    ("kperf-net", "kperf", |ui, d, clock| {
        go(ui, d, Page::Module("kperf".into()));
        for _ in 0..6 {
            let reads = ui.key(Key::Down);
            d.serve(ui, reads, clock.now());
        }
    }),
    // Network just opened: every row is there, the values still to come.
    ("kperf-loading", "kperf", |ui, d, _| {
        go(ui, d, Page::Module("kperf".into()));
        for _ in 0..6 {
            ui.key(Key::Down);
        }
    }),
    // The column sets (`v`, 2.6 item 10): security on Hosts, quality on Programs with
    // firefox's hosts open.
    ("hosts-security", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        for key in [Key::Char('v'), Key::Enter] {
            let reads = ui.key(key);
            d.serve(ui, reads, clock.now());
        }
    }),
    ("programs-quality", "kperf", |ui, d, clock| {
        go(ui, d, Page::Programs);
        for key in [Key::Char('v'), Key::Char('v'), Key::Enter] {
            let reads = ui.key(key);
            d.serve(ui, reads, clock.now());
        }
        while !matches!(ui.screen().page, PageView::Programs(ref p)
            if p.rows.iter().any(|r| r.selected && r.path == "/usr/lib/firefox/firefox"))
        {
            let reads = ui.key(Key::Down);
            d.serve(ui, reads, clock.now());
        }
        let reads = ui.key(Key::Right);
        d.serve(ui, reads, clock.now());
    }),
    // The Playwright flows (phase 16 step 7): each state a flow passes through. `m a` (the
    // mode chooser, alert) counting down on Hosts; a search being typed, then applied; the `new` filter applied; the first
    // alert acknowledged (the driver's answer to `AckAlert` given as it would come).
    ("hosts-countdown", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        keys(ui, d, clock, &[Key::Char('m'), Key::Char('a')]);
    }),
    ("hosts-search", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        keys(
            ui,
            d,
            clock,
            &[Key::Char('/'), Key::Char('d'), Key::Char('o')],
        );
    }),
    ("hosts-searched", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        keys(
            ui,
            d,
            clock,
            &[Key::Char('/'), Key::Char('d'), Key::Char('o'), Key::Enter],
        );
    }),
    ("hosts-filter-new", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        keys(ui, d, clock, &[Key::Char('f')]);
    }),
    // Several filters at once: each has its way off.
    ("hosts-filtered", "typical", |ui, d, clock| {
        go(ui, d, Page::Hosts);
        let f = |n: usize| [Key::Char('f')].repeat(n);
        keys(ui, d, clock, &f(2));
        keys(ui, d, clock, &[Key::Char('F'), Key::Char(' ')]);
        keys(ui, d, clock, &[Key::Char('/'), Key::Char('e'), Key::Enter]);
        let reads = ui.filter("hosts:type:http");
        d.serve(ui, reads, now());
    }),
    // A mode picked while scribed runs, remembered across restarts.
    ("settings-mode-picked", "typical", |ui, d, clock| {
        let mut status = d.status.clone();
        status.mode = "alert".into();
        ui.event(Event::Status(Box::new(status), clock.now()));
        go(ui, d, Page::Settings);
    }),
    ("alerts-acked", "typical", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        let asked = ui.key(Key::Char('a'));
        let id = asked
            .iter()
            .find_map(|r| match r {
                Request::Act(Action::Acknowledge { id }) => Some(*id),
                _ => None,
            })
            .expect("a asks AckAlert");
        let reads = ui.event(Event::Done(Box::new(Outcome {
            message: Message::ok(format!("acknowledged alert {id} (AckAlert, audited)")),
            effect: Effect {
                acknowledged: Some(id),
                ..Default::default()
            },
        })));
        d.serve(ui, reads, clock.now());
    }),
    ("alerts-detail", "typical", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        keys(ui, d, clock, &[Key::Char('D')]);
    }),
    // `M` asked how long; then the alert muted for a day, in the list of silent ones.
    ("alerts-muting", "typical", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        keys(ui, d, clock, &[Key::Char('M')]);
    }),
    ("alerts-muted", "typical", |ui, d, clock| {
        go(ui, d, Page::Alerts);
        keys(ui, d, clock, &[Key::Char('M'), Key::Char('2')]);
        let reads = ui.event(Event::Done(Box::new(Outcome {
            message: Message::ok("muted alert 2 for 1d (MuteAlert, audited)"),
            effect: Effect {
                muted: Some((2, 86_400)),
                ..Default::default()
            },
        })));
        d.serve(ui, reads, clock.now());
    }),
];

/// Opens Settings' config editor and types `change` of the file into it.
fn edit(ui: &mut Ui, d: &Daemon, change: fn(&str) -> String) {
    go(ui, d, Page::Settings);
    let reads = ui.edit_config();
    d.serve(ui, reads, now());
    let text = change(&ui.config_editor().expect("the editor is open").text);
    let reads = ui.config_text(text);
    d.serve(ui, reads, now());
}

/// Presses `keys` in turn, answering the reads each asks for.
fn keys(ui: &mut Ui, d: &Daemon, clock: &FakeClock, keys: &[Key]) {
    for key in keys {
        let reads = ui.key(*key);
        d.serve(ui, reads, clock.now());
    }
}

/// `steps` refreshes two seconds apart with made-up traffic (`Scenario::step`); returns the
/// daemon as it ends.
fn traffic(ui: &mut Ui, d: &Daemon, clock: &FakeClock, steps: u64) -> Daemon {
    let mut scenario = Scenario {
        status: d.status.clone(),
        hosts: d.hosts.clone(),
        processes: Some(d.processes.clone()),
        ..Default::default()
    };
    let mut d = d.clone();
    for step in 1..=steps {
        clock.advance(Duration::from_secs(2));
        let now_ms = clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        scenario.step(step, now_ms);
        d.status = scenario.status.clone();
        d.hosts = scenario.hosts.clone();
        d.processes = scenario.processes.clone().unwrap_or_default();
        let reads = ui.event(Event::Status(Box::new(d.status.clone()), clock.now()));
        d.serve(ui, reads, clock.now());
    }
    d
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(SCENARIO_NOW)
}

fn go(ui: &mut Ui, daemon: &Daemon, page: Page) {
    let reads = ui.go(page);
    daemon.serve(ui, reads, now());
}

fn screen(scenario: &str, then: fn(&mut Ui, &Daemon, &FakeClock)) -> String {
    let scenario = Scenario::named(&repo(), scenario).unwrap();
    let daemon = Daemon {
        status: scenario.status.clone(),
        hosts: scenario.hosts.clone(),
        alerts: scenario.alerts.clone(),
        processes: scenario.processes.clone().unwrap_or_default(),
        config: scenario.config.clone(),
        config_file: scenario.config_file.clone(),
        interfaces: scenario.interfaces.clone(),
        storage: scenario.storage.clone(),
        host_hours: scenario.host_hours.clone(),
        process_hours: scenario.process_hours.clone(),
        live: scenario.live.clone(),
        metrics: scenario.metrics.clone(),
        captures: scenario.captures.clone(),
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
    then(&mut ui, &daemon, &clock);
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
