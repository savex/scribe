//! `Ui`: keys, switches applied through it, actions refused up front, burst coalescing.

use std::sync::Arc;
use std::time::Duration;

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::{self, Action};
use scribe_ui_core::data::{Event, RedrawGate};
use scribe_ui_core::driver::Request;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Key, Page, Ui};
use scribe_ui_core::view::{PageView, Tone};
use scribe_ui_core::Level;

use crate::scenarios::{serve, ui_for, SCENARIO_NOW};

fn typical() -> (Ui, scribe_test_support::mock_api::Scenario, FakeClock) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (ui, scenario) = ui_for("typical", &clock);
    (ui, scenario, clock)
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
fn the_mode_switch_counts_down_then_asks_for_set_mode() {
    let (mut ui, _, clock) = typical();
    // m opens the chooser; a letter picks the mode.
    assert!(ui.key(Key::Char('m')).is_empty());
    let bar = ui.screen().status_bar;
    assert_eq!(bar.tone, Tone::Countdown);
    assert_eq!(
        bar.text,
        "mode (now caution): l learn · c caution · a alert · Esc keep"
    );
    assert!(
        ui.key(Key::Char('a')).is_empty(),
        "nothing before the countdown ends"
    );
    let bar = ui.screen().status_bar;
    assert_eq!(bar.tone, Tone::Countdown);
    assert!(
        bar.text.starts_with("mode caution → alert in 3 ▮▮▮"),
        "{}",
        bar.text
    );
    clock.advance(Duration::from_secs(2));
    assert!(ui.tick().is_empty());
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        acts(&ui.tick()),
        [Action::SetMode {
            mode: "alert".into()
        }]
    );
}

#[test]
fn the_mode_chooser_picks_keeps_or_steps_aside() {
    let (mut ui, _, clock) = typical();
    // Esc keeps the mode; so does m again.
    ui.key(Key::Char('m'));
    assert!(ui.key(Key::Esc).is_empty());
    assert_eq!(ui.screen().status_bar.text, "mode: unchanged");
    // Picking the current mode changes nothing.
    ui.key(Key::Char('m'));
    ui.key(Key::Char('c'));
    assert_eq!(
        ui.screen().status_bar.text,
        "mode: already caution — nothing to change"
    );
    // Another key closes the chooser and does what it does: s cycles the sort.
    ui.key(Key::Char('m'));
    ui.key(Key::Char('s'));
    let text = ui.screen().status_bar.text;
    assert!(text.starts_with("sort "), "{text}");
    ui.key(Key::Esc);
    // Alt+A picks alert at once, with the same countdown; Alt+L then replaces it.
    ui.key(Key::Alt('a'));
    assert!(ui
        .screen()
        .status_bar
        .text
        .starts_with("mode caution → alert"));
    ui.key(Key::Alt('l'));
    assert!(ui
        .screen()
        .status_bar
        .text
        .starts_with("mode caution → learn"));
    clock.advance(Duration::from_secs(3));
    assert_eq!(
        acts(&ui.tick()),
        [Action::SetMode {
            mode: "learn".into()
        }]
    );
    // The desktop's Settings choice does the same.
    ui.choose_mode("alert");
    assert!(ui
        .screen()
        .status_bar
        .text
        .starts_with("mode caution → alert"));
}

#[test]
fn enter_applies_switches_now_and_esc_cancels() {
    let (mut ui, _, _) = typical();
    ui.key(Key::Alt('l'));
    ui.key(Key::Char('s'));
    let bar = ui.screen().status_bar;
    assert!(
        bar.text.contains("mode → learn") && bar.text.contains("sort → connections"),
        "{}",
        bar.text
    );
    let requests = ui.key(Key::Enter);
    assert_eq!(
        acts(&requests),
        [Action::SetMode {
            mode: "learn".into()
        }]
    );
    // The new sort reads the host list again, sorted by connections.
    assert!(requests
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.sort == "connections")));
    assert_eq!(ui.settings().sort, "connections");

    ui.key(Key::Char('f'));
    ui.key(Key::Char('i'));
    assert!(ui.key(Key::Esc).is_empty());
    let bar = ui.screen().status_bar;
    assert_eq!(
        (bar.text.as_str(), bar.tone),
        ("2 switches cancelled", Tone::Warn)
    );
    assert_eq!(ui.settings().filter, "all");
}

#[test]
fn view_switches_change_only_the_view() {
    let (mut ui, scenario, clock) = typical();
    ui.key(Key::Char('f'));
    clock.advance(Duration::from_secs(3));
    let requests = ui.tick();
    assert!(acts(&requests).is_empty());
    assert!(requests
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.filter == "new")));
    serve(&mut ui, &scenario, requests);
    let bar = ui.screen().status_bar;
    assert_eq!(bar.tone, Tone::Ok);
    assert_eq!(bar.text, "filter: all → new (host filter)");

    ui.key(Key::Char('i'));
    clock.advance(Duration::from_secs(3));
    assert_eq!(ui.tick(), [Request::SetRefresh(Duration::from_secs(5))]);

    ui.key(Key::Char('z'));
    ui.key(Key::Enter);
    assert!(ui.settings().frozen());
    let reads = ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock.now(),
    ));
    assert!(reads.is_empty(), "frozen: nothing read again");
    assert!(!ui.redraw_due(), "frozen: no redraw");
}

#[test]
fn control_is_refused_up_front_for_a_reader() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_for("typical", &clock);
    ui.event(Event::Done(Box::new(action::Outcome {
        message: scribe_ui_core::Message::warn("mode: permission denied: alice is not root"),
        effect: action::Effect {
            refused: Some("alice is not root and not in the scribe-admin group".into()),
            ..Default::default()
        },
    })));
    assert!(matches!(ui.access(), Access::Refused(_)));
    assert!(ui.key(Key::Char('h')).is_empty());
    let bar = ui.screen().status_bar;
    assert_eq!(bar.tone, Tone::Warn);
    assert!(
        bar.text.starts_with("hibernate: not allowed — alice"),
        "{}",
        bar.text
    );
    assert!(
        ui.screen().status_bar.pending.is_empty(),
        "no countdown starts"
    );
    // A view switch still works.
    ui.key(Key::Char('w'));
    assert_eq!(ui.screen().status_bar.pending.len(), 1);
    // So does export (not a control call).
    let path = std::env::temp_dir().join("never-written.json");
    assert_eq!(acts(&ui.export(path.clone())), [Action::Export { path }]);
}

#[test]
fn actions_that_would_change_nothing_are_refused_with_the_reason() {
    let (ui, _, _) = typical();
    let allowed = Access::Allowed;
    let check = |a: Action| action::check(&a, &ui.model, &allowed);
    let m = check(Action::Acknowledge { id: 1 }).unwrap_err();
    assert_eq!(
        (m.level, m.text.as_str()),
        (Level::Info, "alert 1 is already acknowledged")
    );
    assert_eq!(
        check(Action::Acknowledge { id: 77 }).unwrap_err().text,
        "no alert 77"
    );
    assert!(check(Action::Acknowledge { id: 2 }).is_ok());
    assert_eq!(
        check(Action::BaselineAdd {
            hosts: vec!["api.example.com".into()]
        })
        .unwrap_err()
        .text,
        "api.example.com is already on the baseline"
    );
    assert!(check(Action::BaselineAdd {
        hosts: vec!["docs.example.com".into()]
    })
    .is_ok());
    assert_eq!(
        check(Action::BaselineRemove {
            hosts: vec!["docs.example.com".into()]
        })
        .unwrap_err()
        .text,
        "docs.example.com is not on the baseline"
    );
    assert_eq!(
        check(Action::SetMode {
            mode: "caution".into()
        })
        .unwrap_err()
        .text,
        "mode: already caution"
    );
    assert_eq!(
        check(Action::SetMode {
            mode: "panic".into()
        })
        .unwrap_err()
        .text,
        "mode: no mode panic"
    );
    assert!(check(Action::Wakeup)
        .unwrap_err()
        .text
        .contains("not hibernating"));
    assert!(check(Action::Hibernate { for_s: Some(0) }).is_err());
    assert!(check(Action::StartCapture {
        module: "kperf".into(),
        views: vec![],
        every_ms: 1000,
        for_ms: 10_000
    })
    .unwrap_err()
    .text
    .contains("kperf is not enabled"));
    assert!(check(Action::SetModule {
        id: "url".into(),
        on: true
    })
    .unwrap_err()
    .text
    .contains("url is already on"));
    assert!(check(Action::SetModule {
        id: "nope".into(),
        on: true
    })
    .unwrap_err()
    .text
    .contains("not built into this scribed"));
    assert!(check(Action::SetModuleConfig {
        module: "kperf".into(),
        key: "sections".into(),
        value: "log".into()
    })
    .unwrap_err()
    .text
    .contains("SetModuleConfig"));
    let refused = Access::Refused("bob is not root".into());
    let m = action::check(
        &Action::Reset {
            counters: true,
            caches: false,
            config: false,
        },
        &ui.model,
        &refused,
    )
    .unwrap_err();
    assert_eq!(m.text, "reset: not allowed — bob is not root");
}

#[test]
fn nothing_is_sent_while_not_connected() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_for("daemon-down", &clock);
    assert!(ui.key(Key::Char('m')).is_empty());
    assert!(ui.screen().status_bar.text.contains("not connected"));
    assert!(
        ui.go(Page::Programs).is_empty(),
        "no reads without a connection"
    );
}

#[test]
fn alerts_keys_acknowledge_and_add_the_host() {
    let (mut ui, _, _) = typical();
    ui.go(Page::Alerts);
    assert_eq!(
        acts(&ui.key(Key::Char('a'))),
        [Action::Acknowledge { id: 2 }]
    );
    assert_eq!(
        acts(&ui.key(Key::Char('b'))),
        [Action::BaselineAdd {
            hosts: vec!["198.51.100.7".into()]
        }]
    );
    ui.key(Key::Char('j'));
    assert!(
        acts(&ui.key(Key::Char('a'))).is_empty(),
        "alert 1 is acknowledged already"
    );
    assert_eq!(
        ui.screen().status_bar.text,
        "alert 1 is already acknowledged"
    );
    // The outcome of the acknowledgement marks it here at once.
    ui.event(Event::Done(Box::new(action::Outcome {
        message: scribe_ui_core::Message::ok("acknowledged alert 2 (AckAlert, audited)"),
        effect: action::Effect {
            acknowledged: Some(2),
            ..Default::default()
        },
    })));
    ui.tick();
    let PageView::Alerts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.open, 0);
    assert_eq!(
        ui.screen().status_bar.text,
        "acknowledged alert 2 (AckAlert, audited)"
    );
}

#[test]
fn programs_enter_shows_the_hosts_of_a_program_and_esc_all_hosts() {
    let (mut ui, scenario, _) = typical();
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    // Sorted by last seen: curl, agent, example.exe, firefox, apt.
    for _ in 0..3 {
        ui.key(Key::Char('j'));
    }
    let reads = ui.key(Key::Enter);
    assert!(
        reads
            .iter()
            .any(|r| matches!(r, Request::Hosts(h) if h.process == "/usr/lib/firefox/firefox")),
        "{reads:?}"
    );
    assert_eq!(ui.page(), &Page::Hosts);
    serve(&mut ui, &scenario, reads);
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.process.as_deref(), Some("/usr/lib/firefox/firefox"));
    let reads = ui.key(Key::Esc);
    assert!(reads
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.process.is_empty())));
}

#[test]
fn host_details_search_and_baseline_keys() {
    let (mut ui, scenario, _) = typical();
    let reads = ui.key(Key::Enter);
    assert!(matches!(&reads[..], [Request::HostHours(h)] if h.host == "api.example.com"));
    serve(&mut ui, &scenario, reads);
    // The desktop draws the details as a drawer beside the list.
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert!(!page.rows.is_empty(), "the list stays beside the drawer");
    let d = page.detail.expect("the drawer");
    assert!(d.found && d.on_list);
    assert_eq!(d.programs, ["/usr/bin/curl", "/usr/lib/firefox/firefox"]);
    let chart = d.chart.unwrap();
    assert_eq!((chart.window.as_str(), chart.values.len()), ("24h", 24));
    assert_eq!(chart.values[23], 0, "this hour");
    assert_eq!(chart.values[0], 23, "23 hours ago");
    assert_eq!(chart.sparkline.chars().count(), 24);
    assert!(acts(&ui.key(Key::Char('b'))).is_empty(), "already listed");
    assert_eq!(
        acts(&ui.key(Key::Char('B'))),
        [Action::BaselineRemove {
            hosts: vec!["api.example.com".into()]
        }]
    );
    ui.key(Key::Esc);
    assert!(matches!(ui.screen().page, PageView::Hosts(p) if p.detail.is_none()));

    ui.key(Key::Char('/'));
    for c in "docs".chars() {
        assert!(
            ui.key(Key::Char(c)).is_empty(),
            "typing goes into the search"
        );
    }
    let PageView::Hosts(page) = ui.screen().page else {
        panic!()
    };
    assert_eq!(page.editing.as_deref(), Some("docs"));
    let reads = ui.key(Key::Enter);
    assert!(
        matches!(&reads[..], [Request::Hosts(h)] if h.name_contains == "docs"),
        "{reads:?}"
    );
    assert_eq!(ui.settings().filter, "all", "search keys are not switches");
}

#[test]
fn pages_by_number_keys_and_quit() {
    let (mut ui, _, _) = typical();
    ui.key(Key::Char('2'));
    assert_eq!(ui.page(), &Page::Overview, "the desktop's second page");
    ui.key(Key::Char('4'));
    assert_eq!(ui.page(), &Page::Alerts);
    ui.key(Key::Char('6'));
    assert_eq!(ui.page(), &Page::Module("url".into()));
    ui.key(Key::F1);
    assert_eq!(ui.page(), &Page::Keys);
    let PageView::Keys(keys) = ui.screen().page else {
        panic!()
    };
    assert_eq!(keys.switches.len(), 14);
    assert_eq!(keys.switches[0].current, "caution");
    assert!(
        !keys.keys.iter().any(|(k, _)| k == "q"),
        "the desktop's Keys page has no quit"
    );
    ui.key(Key::Char('9'));
    assert_eq!(
        ui.page(),
        &Page::Module("kperf".into()),
        "kperf, off, is listed"
    );
    ui.key(Key::Char('0'));
    assert_eq!(ui.page(), &Page::Settings);
    ui.open_tab(10);
    assert_eq!(ui.page(), &Page::Doctor, "past the tenth: no key, a click");
    ui.key(Key::F1);
    ui.key(Key::Char('q'));
    assert!(!ui.quit_requested(), "the desktop app doesn't quit on q");
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let mut terminal = Ui::new(
        Flavor::Terminal,
        Arc::new(clock),
        ViewSettings::default(),
        Access::Unknown,
    );
    assert_eq!(
        terminal.page(),
        &Page::Hosts,
        "the terminal starts on the hosts"
    );
    let PageView::Keys(keys) = ({
        terminal.go(Page::Keys);
        terminal.screen().page
    }) else {
        panic!()
    };
    assert!(keys.keys.iter().any(|(k, _)| k == "q"));
    terminal.key(Key::Char('q'));
    assert!(terminal.quit_requested());
    assert!(!terminal.pages().contains(&Page::Settings));
    assert!(!terminal.pages().contains(&Page::Overview));
}

#[test]
fn kperf_switches_work_only_on_the_kperf_page() {
    let (mut ui, _, _) = typical();
    assert!(ui.key(Key::Char('o')).is_empty());
    assert_eq!(ui.screen().status_bar.text, "o: works on the kperf page");
    assert!(ui.screen().status_bar.pending.is_empty());
}

#[test]
fn an_alert_burst_costs_one_redraw_per_interval() {
    let (mut ui, _, clock) = typical();
    assert!(ui.redraw_due(), "the first screen");
    let mut redraws = 0;
    // 100 alerts a second for 10 s, at 2 s refresh.
    for n in 0..1000u64 {
        clock.advance(Duration::from_millis(10));
        ui.event(Event::Alert(Box::new(pb::Alert {
            id: 100 + n,
            ts_ms: 1_700_038_800_000,
            host: Some(format!("burst-{n}.example.net")),
            dst: "192.0.2.77:443".into(),
            score: 70,
            reason: "unlisted_host".into(),
            ..Default::default()
        })));
        if ui.redraw_due() {
            redraws += 1;
        }
    }
    assert_eq!(redraws, 5, "10 s at one redraw per 2 s");
    assert_eq!(ui.model.alerts.len(), 1000, "only the newest are kept");
    assert_eq!(ui.model.alerts[0].id, 1099);
    assert_eq!(ui.model.alerts_total, 1002);
}

#[test]
fn a_result_message_redraws_at_once_and_again_when_it_ends() {
    let (mut ui, _, clock) = typical();
    ui.key(Key::Char('i')); // refresh 2 s → 5 s
    clock.advance(Duration::from_secs(3));
    ui.tick();
    ui.key(Key::Char('i')); // → 10 s
    clock.advance(Duration::from_secs(3));
    ui.tick();
    clock.advance(Duration::from_secs(6)); // the switch message is gone
    ui.drawn();
    assert!(!ui.redraw_due(), "nothing new");
    // An action's result right after a key's redraw: shown now, not after the 10 s interval
    // (it would have ended by then).
    ui.event(Event::Done(Box::new(action::Outcome {
        message: scribe_ui_core::Message::ok("exported 5 hosts and 3 baseline entries"),
        effect: Default::default(),
    })));
    assert!(ui.redraw_due(), "the message redraws at once");
    assert_eq!(
        ui.screen().status_bar.text,
        "exported 5 hosts and 3 baseline entries"
    );
    assert!(!ui.redraw_due(), "once");
    clock.advance(Duration::from_secs(5));
    assert!(ui.redraw_due(), "the message ended: the bar clears now");
    assert!(!ui.redraw_due());
}

#[test]
fn the_redraw_gate_waits_for_the_interval() {
    let clock = FakeClock::default();
    let mut gate = RedrawGate::default();
    let every = Duration::from_secs(2);
    assert!(gate.due(true, every, false, clock.now()));
    assert!(
        !gate.due(false, every, false, clock.now()),
        "nothing changed"
    );
    clock.advance(Duration::from_secs(1));
    assert!(!gate.due(true, every, false, clock.now()));
    clock.advance(Duration::from_secs(1));
    assert!(!gate.due(true, every, true, clock.now()), "frozen");
    assert!(gate.due(true, every, false, clock.now()));
}

#[test]
fn view_settings_read_back_checked() {
    let s: ViewSettings =
        serde_json::from_str(r#"{"refresh":"7s","sort":"name","window":"7d"}"#).unwrap();
    let s = s.checked();
    assert_eq!(
        (s.refresh.as_str(), s.sort.as_str(), s.window.as_str()),
        ("2s", "name", "7d")
    );
    assert_eq!(s.host_sort(), "name");
    assert_eq!(s.window_span(), Duration::from_secs(7 * 86_400));
    assert_eq!(s.freeze, "live");
}
