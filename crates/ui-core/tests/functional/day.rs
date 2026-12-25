//! The last 24 hours on the host and program lists: a strip per row in fixed shades, the chart
//! above the list with the selected row's part, which hours are read and when.

use std::time::Duration;

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::format;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::{HostRow, HostsPage, PageView, ProgramsPage};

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
