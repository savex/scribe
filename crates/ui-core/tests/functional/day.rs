//! The last 24 hours on the host and program lists: a strip per row in fixed shades, the chart
//! above the list with the selected row's part, which hours are read and when.

use std::time::Duration;

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::{Action, Effect, Outcome};
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::format;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::{AlertsPage, HostRow, HostsPage, PageView, ProgramsPage};
use scribe_ui_core::Message;

use crate::scenarios::{serve, started, SCENARIO_NOW};

fn on(page: Page) -> (Ui, Scenario, FakeClock) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(page);
    serve(&mut ui, &scenario, reads);
    (ui, scenario, clock)
}

fn hosts(ui: &Ui) -> HostsPage {
    match ui.screen().page {
        PageView::Hosts(p) => p,
        other => panic!("not the host list: {other:?}"),
    }
}

fn programs(ui: &Ui) -> ProgramsPage {
    match ui.screen().page {
        PageView::Programs(p) => p,
        other => panic!("not the program list: {other:?}"),
    }
}

fn row(p: &HostsPage, name: &str) -> HostRow {
    p.rows
        .iter()
        .flatten()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("{name} is listed"))
        .clone()
}

/// A status poll and the reads that follow it; the hours asked for on the way.
fn poll(ui: &mut Ui, scenario: &Scenario, clock: &FakeClock) -> Vec<pb::ListRowHoursRequest> {
    let status = scenario.status.clone();
    let mut requests = ui.event(Event::Status(Box::new(status), clock.now()));
    // The list's answer is what asks for the hours of rows new on the screen.
    if let Some(Request::Hosts(r)) = requests
        .iter()
        .find(|r| matches!(r, Request::Hosts(_)))
        .cloned()
    {
        let page = pb::HostPage {
            items: scenario.hosts.clone(),
            total: Some(scenario.hosts.len() as u64),
        };
        requests.extend(ui.event(Event::Hosts(r, page)));
    }
    requests
        .into_iter()
        .filter_map(|r| match r {
            Request::RowHours(r) => Some(r),
            _ => None,
        })
        .collect()
}

#[test]
fn each_host_has_its_24_hours_and_the_chart_the_selected_ones_part() {
    let (mut ui, scenario, _) = on(Page::Hosts);
    let p = hosts(&ui);
    assert!(p.day);
    let head = p.columns.iter().find(|c| c.id == "trend").unwrap();
    assert_eq!(head.label, "last 24 h");
    let api = row(&p, "api.example.com");
    assert_eq!((api.day.len(), api.day_values.len()), (24, 24));
    assert_eq!(api.day_values.iter().sum::<u64>(), 1_532);
    let shades: Vec<u8> = api.day_values.iter().map(|n| format::shade(*n)).collect();
    assert_eq!(api.day, shades);
    assert_eq!(api.day.iter().max(), Some(&6), "300 an hour and more");
    // A shade means the same on every row: a host with a few connections stays light.
    let few = row(&p, "198.51.100.7");
    assert_eq!(few.day_values.iter().sum::<u64>(), 4);
    assert!(few.day.iter().all(|l| *l <= 2), "{:?}", few.day);

    let chart = p.chart.expect("the chart above the list");
    assert_eq!(chart.values.len(), 24);
    assert_eq!(
        (chart.total.as_str(), chart.row_total.as_str()),
        ("1,550", "1,532")
    );
    assert_eq!(chart.name, "api.example.com");
    assert!(chart
        .values
        .iter()
        .zip(&chart.row_values)
        .all(|(all, mine)| all >= mine));

    // Another row: its part, the same whole.
    let reads = ui.key(Key::Down);
    serve(&mut ui, &scenario, reads);
    let chart = hosts(&ui).chart.unwrap();
    assert_ne!(chart.name, "api.example.com");
    assert_eq!(chart.total, "1,550");
}

#[test]
fn hours_are_read_again_every_30_s_and_a_domain_adds_up_its_hosts() {
    let (mut ui, scenario, clock) = on(Page::Hosts);
    clock.advance(Duration::from_secs(10));
    assert!(poll(&mut ui, &scenario, &clock).is_empty(), "read already");
    clock.advance(Duration::from_secs(21));
    let asked = poll(&mut ui, &scenario, &clock);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].kind, "hosts");
    assert_eq!(asked[0].names.len(), scenario.hosts.len());
    let since = asked[0].since_ms.unwrap();
    let now_ms = SCENARIO_NOW as i64 * 1000 + 31_000;
    assert_eq!(since, now_ms - 23 * 3_600_000);

    let reads = ui.key(Key::Char('g'));
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let reads = ui.tick();
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert!(p.domains, "folded by domain");
    let domain = p
        .rows
        .iter()
        .flatten()
        .find(|r| r.group.is_some())
        .expect("a domain with several hosts");
    let hours: u64 = domain.day_values.iter().sum();
    assert!(hours > 1_532, "every host of {}: {hours}", domain.name);
}

#[test]
fn rates_go_with_the_live_trend_instead() {
    let (mut ui, scenario, _) = on(Page::Hosts);
    ui.key(Key::Char('d'));
    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert!(p.per_second && !p.day && p.chart.is_none());
    assert!(row(&p, "api.example.com").day.is_empty());
    let head = p.columns.iter().find(|c| c.id == "trend").unwrap();
    assert_eq!(head.label, "trend");
}

#[test]
fn an_older_scribed_keeps_the_live_trend_without_a_message() {
    let (mut ui, scenario, clock) = on(Page::Hosts);
    let before = ui.screen().status_bar.text;
    ui.event(Event::RowHours(pb::ListRowHoursRequest::default(), None));
    let p = hosts(&ui);
    assert!(!p.day && p.chart.is_none());
    assert_eq!(ui.screen().status_bar.text, before);
    clock.advance(Duration::from_secs(60));
    assert!(
        poll(&mut ui, &scenario, &clock).is_empty(),
        "not asked again"
    );
}

#[test]
fn programs_have_their_hours_and_so_have_the_hosts_under_them() {
    let (mut ui, scenario, _) = on(Page::Programs);
    let p = programs(&ui);
    assert!(p.day);
    let curl = p.rows.iter().find(|r| r.path == "/usr/bin/curl").unwrap();
    assert_eq!(curl.day_values.iter().sum::<u64>(), 1_400);
    let reads = ui.key(Key::Right);
    serve(&mut ui, &scenario, reads);
    let p = programs(&ui);
    let open = p.rows.iter().find(|r| r.open).expect("an open program");
    assert!(!open.tree.is_empty());
    assert!(open.tree.iter().all(|h| h.day.len() == 24), "{open:?}");
    let chart = p.chart.unwrap();
    assert_eq!(chart.name, open.name);
}

#[test]
fn shades_start_at_fixed_counts() {
    let levels: Vec<u8> = [0, 1, 2, 3, 9, 10, 29, 30, 99, 100, 299, 300, 1_000_000]
        .into_iter()
        .map(format::shade)
        .collect();
    assert_eq!(levels, [0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6]);
    assert_eq!(format::shades(&[0, 1, 2, 3, 4, 5, 6]), "·░░▒▒▓█");
}

/// 1,000 hosts, ten rows on screen.
fn long_list() -> (Ui, Scenario, FakeClock) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, mut scenario) = started("typical", &clock, Access::Allowed);
    let host = scenario.hosts[0].clone();
    scenario.hosts = (0..1000)
        .map(|i| pb::Host {
            name: format!("h{i:03}.example.com"),
            ..host.clone()
        })
        .collect();
    let mut reads = ui.set_rows(10);
    reads.extend(ui.go(Page::Hosts));
    serve(&mut ui, &scenario, reads);
    (ui, scenario, clock)
}

#[test]
fn a_scrolled_host_list_stays_there_until_the_selection_moves() {
    let (mut ui, scenario, clock) = long_list();
    let reads = ui.scroll_hosts(40);
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert_eq!((p.first, p.selected), (40, 0));
    assert!(p.rows.iter().all(Option::is_some));

    // A refresh and another window height leave it there.
    let reads = ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock.now(),
    ));
    serve(&mut ui, &scenario, reads);
    let reads = ui.set_rows(12);
    serve(&mut ui, &scenario, reads);
    assert_eq!(hosts(&ui).first, 40);

    // A key moves the selection, and the list goes back to it.
    let reads = ui.key(Key::Down);
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert_eq!((p.first, p.selected), (1, 1));

    // No further than the last row; a new order starts at the top.
    let reads = ui.scroll_hosts(5_000);
    serve(&mut ui, &scenario, reads);
    assert_eq!(hosts(&ui).first, 988);
    let reads = ui.sort_by("name");
    serve(&mut ui, &scenario, reads);
    assert_eq!(hosts(&ui).first, 0);
}

#[test]
fn rows_scrolled_to_are_drawn_when_they_arrive_also_while_frozen() {
    for frozen in [false, true] {
        let (mut ui, scenario, _clock) = long_list();
        if frozen {
            ui.key(Key::Char('z'));
            let reads = ui.key(Key::Enter);
            serve(&mut ui, &scenario, reads);
            assert!(ui.settings().frozen(), "z freezes the screen");
        }
        while ui.redraw_due() {}
        let reads = ui.scroll_hosts(700);
        assert!(hosts(&ui).rows.iter().all(Option::is_none), "not read yet");
        serve(&mut ui, &scenario, reads);
        assert!(ui.redraw_due(), "frozen: {frozen}");
        assert!(hosts(&ui).rows.iter().all(Option::is_some));
    }
}

#[test]
fn an_alert_is_marked_by_its_id_and_the_selection_follows_its_alert() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Alerts);
    serve(&mut ui, &scenario, reads);
    let alerts = |ui: &Ui| match ui.screen().page {
        PageView::Alerts(p) => p,
        other => panic!("not the alerts: {other:?}"),
    };
    let selected = |ui: &Ui| alerts(ui).rows.iter().find(|r| r.selected).unwrap().id;
    let before = selected(&ui);
    let other = alerts(&ui).rows.last().unwrap().id;
    assert_ne!(before, other);

    ui.mark_alert(other);
    let p = alerts(&ui);
    assert_eq!(p.marked, 1);
    assert!(p.rows.iter().all(|r| r.marked == (r.id == other)));
    assert_eq!(selected(&ui), before, "a mark leaves the selection");
    ui.mark_alert(other);
    ui.mark_alert(9_999); // not listed
    assert_eq!(alerts(&ui).marked, 0);

    // A new alert goes on top; the chosen one stays chosen.
    let mut new = scenario.alerts[0].clone();
    new.id = 77;
    new.ts_ms = SCENARIO_NOW as i64 * 1_000;
    ui.event(Event::Alert(Box::new(new)));
    assert_eq!(alerts(&ui).rows[0].id, 77);
    assert_eq!(selected(&ui), before);
}

/// Alerts of "typical" as scribed answers: every call works.
fn answer(ui: &mut Ui, scenario: &Scenario, requests: Vec<Request>) -> Vec<Action> {
    let acts: Vec<Action> = requests
        .iter()
        .filter_map(|r| match r {
            Request::Act(a) => Some(a.clone()),
            _ => None,
        })
        .collect();
    serve(ui, scenario, requests);
    for a in &acts {
        let mut effect = Effect::default();
        match a {
            Action::Acknowledge { id } => effect.acknowledged = Some(*id),
            Action::Mute { id, for_s } => effect.muted = Some((*id, *for_s)),
            Action::Reopen { id } => effect.reopened = Some(*id),
            other => panic!("{other:?}"),
        }
        let message = Message::ok("done");
        ui.event(Event::Done(Box::new(Outcome { message, effect })));
    }
    acts
}

fn on_alerts() -> (Ui, Scenario, FakeClock) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Alerts);
    serve(&mut ui, &scenario, reads);
    (ui, scenario, clock)
}

fn alerts(ui: &Ui) -> AlertsPage {
    match ui.screen().page {
        PageView::Alerts(p) => p,
        other => panic!("not the alerts: {other:?}"),
    }
}

#[test]
fn an_alert_is_muted_for_a_chosen_time_and_opens_again_after_it() {
    let (mut ui, scenario, clock) = on_alerts();
    let open = alerts(&ui).open;
    let id = alerts(&ui).rows[0].id;
    assert!(ui.key(Key::Char('M')).is_empty());
    let labels: Vec<_> = alerts(&ui).muting.into_iter().map(|c| c.label).collect();
    assert_eq!(labels, ["1 hour", "1 day", "1 week"]);
    let text = ui.screen().status_bar.text;
    assert!(text.starts_with("mute 1 alert for: 1 1 hour"), "{text}");
    assert!(ui.screen().status_bar.choice, "no Yes button for it");
    // Esc and Enter: nothing done; another key closes the question.
    for key in [Key::Esc, Key::Enter] {
        assert!(ui.key(key).is_empty());
        assert!(alerts(&ui).muting.is_empty());
        ui.key(Key::Char('M'));
    }
    ui.key(Key::Esc);
    ui.key(Key::Char('M'));
    ui.key(Key::Down);
    assert!(alerts(&ui).muting.is_empty());
    ui.key(Key::Home);

    ui.key(Key::Char('M'));
    let requests = ui.key(Key::Char('1'));
    let acts = answer(&mut ui, &scenario, requests);
    assert_eq!(acts, [Action::Mute { id, for_s: 3_600 }]);
    ui.filter("alerts:all");
    let p = alerts(&ui);
    let row = p.rows.iter().find(|r| r.id == id).unwrap();
    assert!(row.acknowledged && row.muted.is_some(), "{row:?}");
    assert!(p.open < open);

    clock.advance(Duration::from_secs(3_601));
    ui.event(Event::Status(
        Box::new(scenario.status.clone()),
        clock.now(),
    ));
    let p = alerts(&ui);
    let row = p.rows.iter().find(|r| r.id == id).unwrap();
    assert!(!row.acknowledged && row.muted.is_none(), "the mute is over");
    assert_eq!(p.open, open);
}

#[test]
fn u_takes_the_last_acknowledgement_or_mute_back() {
    let (mut ui, scenario, _clock) = on_alerts();
    ui.filter("alerts:open");
    let id = alerts(&ui).rows[0].id;
    assert!(ui.key(Key::Char('u')).is_empty());
    assert_eq!(ui.screen().status_bar.text, "nothing to undo");
    for keys in [&['a'][..], &['M', '2'][..]] {
        for k in keys {
            let requests = ui.key(Key::Char(*k));
            answer(&mut ui, &scenario, requests);
        }
        assert!(alerts(&ui).rows.iter().all(|r| r.id != id), "off the list");
        let requests = ui.key(Key::Char('u'));
        let acts = answer(&mut ui, &scenario, requests);
        assert_eq!(acts, [Action::Reopen { id }]);
        assert_eq!(alerts(&ui).rows[0].id, id, "back on the list");
    }

    // A silent alert that is selected is opened again, whoever acknowledged it.
    ui.filter("alerts:acknowledged");
    let old = alerts(&ui).rows[0].id;
    let requests = ui.key(Key::Char('u'));
    assert_eq!(
        answer(&mut ui, &scenario, requests),
        [Action::Reopen { id: old }]
    );
}

#[test]
fn an_alerts_host_and_program_open_with_a_way_back() {
    let (mut ui, scenario, _clock) = on_alerts();
    let row = alerts(&ui).rows.pop().unwrap();
    ui.key(Key::End);
    let reads = ui.key(Key::Enter);
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert_eq!(p.detail.unwrap().name, row.host);
    assert_eq!((p.back, p.back_to.as_str()), (true, "Alerts"));
    let reads = ui.key(Key::Backspace);
    serve(&mut ui, &scenario, reads);
    assert!(alerts(&ui)
        .rows
        .iter()
        .any(|r| r.selected && r.id == row.id));

    // The program, also when only active ones were listed, with its hosts open.
    let reads = ui.filter("programs:active");
    serve(&mut ui, &scenario, reads);
    let reads = ui.key(Key::Char('p'));
    serve(&mut ui, &scenario, reads);
    let p = programs(&ui);
    let shown = p.rows.iter().find(|r| r.selected).unwrap();
    assert!(
        p.back && shown.path == row.process && shown.open,
        "{shown:?}"
    );
    let reads = ui.key(Key::Backspace);
    serve(&mut ui, &scenario, reads);
    alerts(&ui);
}

#[test]
fn mark_all_marks_the_alerts_shown_and_takes_the_marks_away() {
    let (mut ui, _scenario, _clock) = on_alerts();
    ui.filter("alerts:all");
    let n = alerts(&ui).rows.len() as u64;
    assert!(n > 1);
    ui.mark_alert(alerts(&ui).rows[0].id);
    ui.key(Key::Char('A'));
    assert_eq!(alerts(&ui).marked, n);
    ui.key(Key::Char('A'));
    assert_eq!(alerts(&ui).marked, 0);
}

#[test]
fn an_alerts_details_follow_the_selection_until_closed() {
    let (mut ui, _scenario, _clock) = on_alerts();
    ui.filter("alerts:all");
    assert!(alerts(&ui).detail.is_none());
    ui.key(Key::Char('D'));
    for key in [Key::Home, Key::End] {
        ui.key(key);
        let p = alerts(&ui);
        let row = p.rows.iter().find(|r| r.selected).unwrap();
        assert_eq!(p.detail.unwrap().id, row.id);
    }
    ui.key(Key::Esc);
    assert!(alerts(&ui).detail.is_none());
    ui.key(Key::Char('D'));
    ui.key(Key::Char('D'));
    assert!(alerts(&ui).detail.is_none());
}

#[test]
fn an_alerts_details_hold_every_field_and_note() {
    use scribe_api::pb;
    use scribe_ui_core::view::alert_detail;
    let at = SCENARIO_NOW as i64 * 1_000;
    let alert = pb::Alert {
        conn_type: Some("https".into()),
        type_guessed: true,
        id: 7,
        ts_ms: at - 7_200_000,
        host: Some("api.example.com".into()),
        dst: "[2001:db8::7]:8443".into(),
        process_path: Some("/usr/bin/curl".into()),
        score: 80,
        reason: "unusual_port".into(),
        acknowledged: true,
        muted_until_ms: Some(at + 60_000),
        notes: [
            ("url", r#""https://api.example.com/x""#),
            ("encdns", r#"{"kind":"doh","port":443,"none":null}"#),
            ("plain", "not json"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into(),
    };
    let older = pb::Alert {
        ts_ms: at - 86_400_000,
        ..alert.clone()
    };
    let d = alert_detail(&alert, &[&alert, &older], Some(false), at);
    let text: Vec<String> = d
        .facts
        .iter()
        .filter(|f| f.ts_ms.is_none())
        .map(|f| format!("{}={}", f.label, f.value))
        .collect();
    assert_eq!(
        text,
        [
            "Age=2h",
            "Score=80 of 100",
            "Host=api.example.com",
            "Address=2001:db8::7",
            "Port=8443",
            "Type=HTTPS? (a guess from the port)",
            "On the baseline=no",
            "Program=/usr/bin/curl",
            "Same host and program=2 alerts listed, the first 1d ago",
            "encdns: kind=doh",
            "encdns: port=443",
            "plain=not json",
            "url=https://api.example.com/x",
            "Alert number=7",
        ]
    );
    let times: Vec<_> = d.facts.iter().filter(|f| f.ts_ms.is_some()).collect();
    assert_eq!(
        (times[0].label.as_str(), times[0].ts_ms),
        ("Raised", Some(alert.ts_ms))
    );
    assert!(times[0].value.ends_with(" UTC") && times[1].label == "Muted until");
    assert_eq!(
        (d.state.as_str(), d.reason_title.as_str()),
        ("muted", "Unusual port")
    );

    // scribed's own alert names no host, port or program.
    let own = pb::Alert {
        host: None,
        dst: "0.0.0.0:0".into(),
        process_path: None,
        reason: "hibernated".into(),
        notes: [("daemon".to_owned(), r#"{"caller":"alice"}"#.to_owned())].into(),
        ..alert
    };
    let d = alert_detail(&own, &[&own], None, at);
    assert_eq!(d.title, "scribed");
    assert!(d
        .facts
        .iter()
        .all(|f| f.label != "Port" && f.label != "Program"));
    assert!(d
        .facts
        .iter()
        .any(|f| f.label == "daemon: caller" && f.value == "alice"));
}

#[test]
fn hosts_show_their_types_and_the_picker_lists_only_one() {
    let (mut ui, scenario, _) = on(Page::Hosts);
    let types = |ui: &Ui| -> Vec<(String, String)> {
        hosts(ui)
            .rows
            .into_iter()
            .flatten()
            .map(|r| (r.name, r.types))
            .collect()
    };
    let all = types(&ui);
    let of = |name: &str| all.iter().find(|(n, _)| n == name).map(|(_, t)| t.as_str());
    assert_eq!(of("plain.example.com"), Some("HTTP, HTTPS"));
    assert!(all.iter().any(|(_, t)| t == "HTTPS?"), "a guess is marked");

    let reads = ui.filter("hosts:type:http");
    serve(&mut ui, &scenario, reads);
    let shown = types(&ui);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].0, "plain.example.com");
    let page = hosts(&ui);
    assert!(page.types.iter().any(|t| t.on && t.label == "HTTP"));
    assert!(page.footer.contains("only HTTP (t)"), "{}", page.footer);

    let reads = ui.filter("hosts:type:mail");
    serve(&mut ui, &scenario, reads);
    assert!(hosts(&ui).empty.unwrap().contains("Mail"));
    assert!(ui.filter("hosts:type:nonsense").is_empty());
    let reads = ui.filter("hosts:type:all");
    serve(&mut ui, &scenario, reads);
    assert_eq!(types(&ui).len(), all.len());
}
