//! The kperf page (ui-spec 2.6, phase 16 step 6) and the `v` column sets of Hosts and Programs:
//! the live view followed per selected section, captures, the `c` and `o` switches, the quality
//! columns from kperf's stored connection times.

use std::time::Duration;

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::action::Action;
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::Request;
use scribe_ui_core::kperf::{KperfGroup, KperfItem, KperfPage};
use scribe_ui_core::settings::ColumnSet;
use scribe_ui_core::ui::{Key, Page, Ui};
use scribe_ui_core::view::{HostsPage, PageView, ProgramsPage};

use crate::scenarios::{serve, started, SCENARIO_NOW};

fn kperf_page() -> Page {
    Page::Module("kperf".into())
}

/// A `Ui` on the kperf scenario's kperf page, its first reads answered.
fn on_kperf() -> (Ui, Scenario, FakeClock) {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("kperf", &clock, Access::Allowed);
    let reads = ui.go(kperf_page());
    serve(&mut ui, &scenario, reads);
    (ui, scenario, clock)
}

fn page(ui: &Ui) -> KperfPage {
    match ui.screen().page {
        PageView::Kperf(p) => p,
        other => panic!("not the kperf page: {other:?}"),
    }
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

fn group<'a>(p: &'a KperfPage, id: &str) -> &'a KperfGroup {
    p.panel
        .groups
        .iter()
        .find(|g| g.id == id)
        .unwrap_or_else(|| panic!("a group {id}: {:?}", p.panel.groups))
}

fn item<'a>(p: &'a KperfPage, id: &str, label: &str) -> &'a KperfItem {
    let g = group(p, id);
    g.items
        .iter()
        .find(|i| i.label == label)
        .unwrap_or_else(|| panic!("{label} in {id}: {g:?}"))
}

/// A sample's metric, labels and value.
type Sample<'a> = (&'a str, &'a [(&'a str, &'a str)], f64);

/// A frame of the view being followed with these samples.
fn frame(ui: &mut Ui, samples: &[Sample]) {
    ui.event(Event::Frame(Box::new(pb::LiveFrame {
        ts_ms: (SCENARIO_NOW * 1000) as i64,
        samples: samples
            .iter()
            .map(|(name, labels, value)| pb::LiveSample {
                name: (*name).into(),
                labels: labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                value: *value,
            })
            .collect(),
        ..Default::default()
    })));
}

fn watches(requests: &[Request]) -> Vec<Option<pb::WatchModuleRequest>> {
    requests
        .iter()
        .filter_map(|r| match r {
            Request::Watch(w) => Some(w.clone()),
            _ => None,
        })
        .collect()
}

fn watched_views(requests: &[Request]) -> Vec<Option<Vec<String>>> {
    watches(requests)
        .into_iter()
        .map(|w| w.map(|w| w.views))
        .collect()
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

/// What the next status poll asks for (the driver polls at the refresh step).
fn poll(ui: &mut Ui, scenario: &Scenario, clock: &FakeClock) -> Vec<Request> {
    let status = scenario.status.clone();
    ui.event(Event::Status(Box::new(status), clock.now()))
}

/// Moves the selection down `n` rows, answering the reads each move asks for.
fn down(ui: &mut Ui, scenario: &Scenario, n: usize) -> Vec<Request> {
    let mut all = Vec::new();
    for _ in 0..n {
        let reads = ui.key(Key::Down);
        all.extend(reads.iter().cloned());
        serve(ui, scenario, reads);
    }
    all
}

#[test]
fn the_page_follows_the_summary_and_lists_captures() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("kperf", &clock, Access::Allowed);
    let reads = ui.go(kperf_page());
    assert_eq!(
        watches(&reads),
        [Some(pb::WatchModuleRequest {
            module: "kperf".into(),
            views: vec!["summary".into()],
            every_ms: 2_000,
        })]
    );
    assert!(reads.contains(&Request::Captures("kperf".into())));
    serve(&mut ui, &scenario, reads);

    let p = page(&ui);
    assert!(p.found);
    assert_eq!(p.state, "running");
    assert_eq!(p.selected, 0);
    assert_eq!(p.sections.len(), 9);
    assert!(p.panel.summary);
    let cpu = &p.sections[1];
    assert_eq!((cpu.id.as_str(), cpu.tag.as_str()), ("cpu", "live"));
    // The values by the question they answer, sections that are off left out.
    let ids: Vec<&str> = p.panel.groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(ids, ["full", "slow", "busy", "failing", "facts"]);
    let cpu = item(&p, "full", "CPU used");
    assert_eq!((cpu.value.as_str(), cpu.at), ("22.4%", Some(224)));
    let pressure = item(&p, "full", "CPU pressure");
    assert_eq!(
        pressure.limit_at,
        Some(400),
        "40 % in [modules.kperf.health]"
    );
    assert!(!pressure.over);
    // One logarithmic scale for the times: 1 ms at the start, 1,000 ms at the end.
    let connect = item(&p, "slow", "Connect p50").at.unwrap();
    let dns = item(&p, "slow", "DNS p90").at.unwrap();
    assert!(connect < dns && dns < 500, "18 ms, 21 ms: {connect} {dns}");
    assert_eq!(item(&p, "slow", "DNS p90").limit, "limit 500 ms");
    assert_eq!(item(&p, "busy", "Switches").trend_values.len(), 3);
    assert_eq!(item(&p, "busy", "Network in").value, "892K/s");
    // An error's bar is the share of its limit: 0.4 % of 5 %.
    assert_eq!(item(&p, "failing", "Retransmits").at, Some(80));
    assert!(!p
        .panel
        .groups
        .iter()
        .flat_map(|g| &g.items)
        .any(|i| i.label == "System calls"));
    let syscalls = &p.sections[3];
    assert_eq!(
        (syscalls.mode.as_str(), syscalls.tag.as_str()),
        ("off", "off")
    );
    assert_eq!(p.sections[6].tag, "log", "net is logged");
    assert!(p.facts.contains("interval 1m"), "{}", p.facts);
    assert_eq!(p.captures.len(), 2);
    assert_eq!(p.captures[0].id, "20231115-083000");
    assert!(!p.captures.iter().any(|c| c.running));
    assert!(p.capture.is_none());
    serde_json::to_value(&p).unwrap();
}

#[test]
fn selecting_a_section_replaces_the_live_view_and_keeps_trends() {
    let (mut ui, scenario, _) = on_kperf();
    let reads = down(&mut ui, &scenario, 6);
    let views = watched_views(&reads);
    assert_eq!(views[0], Some(vec!["cpu".to_string()]));
    assert_eq!(
        views[1],
        Some(vec!["sched".to_string(), "interval".to_string()])
    );
    assert_eq!(views[2], None, "syscalls is off: the view is closed");
    assert_eq!(
        views.last().unwrap(),
        &Some(vec!["net".to_string(), "interval".to_string()])
    );

    let p = page(&ui);
    assert_eq!(p.selected, 6);
    assert!(!p.panel.summary);
    assert!(p.panel.title.contains("Network"), "{}", p.panel.title);
    let ids: Vec<&str> = p.panel.groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "traffic",
            "errors",
            "connect",
            "dns",
            "srtt",
            "retrans",
            "segments",
            "if_errors",
            "drops"
        ]
    );
    let eth0 = item(&p, "traffic", "eth0");
    assert_eq!(eth0.cells, ["892K/s", "134K/s"]);
    // The replayed daemon sends all three frames of the net view: three points per trend.
    assert_eq!(eth0.trend_values.len(), 3);
    let connect = group(&p, "connect");
    assert_eq!(connect.columns, ["host", "p50", "p90", "max", "count"]);
    let hosts: Vec<&str> = connect.items.iter().map(|i| i.label.as_str()).collect();
    assert_eq!(
        hosts,
        ["api.example.com", "docs.example.com"],
        "slowest first"
    );
    let api = &connect.items[0];
    assert_eq!(api.cells, ["18 ms", "42 ms", "130 ms", "42"]);
    assert!(api.from < api.at && api.at < api.end, "{api:?}");
    assert_eq!(item(&p, "dns", "192.0.2.53").limit, "limit 500 ms");
    assert!(!p.panel.at.is_empty());
}

#[test]
fn a_value_past_its_limit_says_so() {
    let (mut ui, scenario, _) = on_kperf();
    let summary = |section, counter| [("section", section), ("counter", counter)];
    frame(
        &mut ui,
        &[
            ("kperf.summary", &summary("sched", "pressure_pct"), 63.0),
            ("kperf.summary", &summary("sched", "runq_p99_ms"), 0.2),
            ("kperf.summary", &summary("net", "retrans_pct"), 9.0),
        ],
    );
    let p = page(&ui);
    assert!(item(&p, "full", "CPU pressure").over);
    assert!(!item(&p, "slow", "Run queue p99").over);
    assert_eq!(item(&p, "slow", "Run queue p99").at, Some(0), "under 1 ms");
    let retrans = item(&p, "failing", "Retransmits");
    assert!(retrans.over);
    assert_eq!(retrans.at, Some(1000), "the bar stops at the limit");
    assert!(
        item(&p, "full", "CPU used").missing,
        "no value in the frame"
    );
    down(&mut ui, &scenario, 1);
}

#[test]
fn an_older_kperf_shows_the_counters_it_has() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("kperf", &clock, Access::Allowed);
    // Its details don't say which metrics it has.
    details(&mut ui, &scenario, |d| {
        d.remove("metrics");
    });
    ui.go(kperf_page());
    assert!(page(&ui).panel.empty.is_some(), "nothing to list yet");
    frame(
        &mut ui,
        &[(
            "kperf.summary",
            &[("section", "cpu"), ("counter", "cpu_pct")],
            22.4,
        )],
    );
    let p = page(&ui);
    let labels: Vec<&str> = p
        .panel
        .groups
        .iter()
        .flat_map(|g| &g.items)
        .map(|i| i.label.as_str())
        .collect();
    assert!(labels.contains(&"CPU used") && labels.contains(&"Retransmits"));
    for added in ["CPU pressure", "Disk busy", "Network in", "Timeouts"] {
        assert!(!labels.contains(&added), "{added} in {labels:?}");
    }
}

/// The status again, with kperf's details changed.
fn details(
    ui: &mut Ui,
    scenario: &Scenario,
    change: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) {
    let mut status = scenario.status.clone();
    let m = status.modules.iter_mut().find(|m| m.id == "kperf").unwrap();
    let mut d: serde_json::Value = serde_json::from_str(&m.details_json).unwrap();
    change(d.as_object_mut().unwrap());
    m.details_json = d.to_string();
    let now = FakeClock::at_unix(SCENARIO_NOW).now();
    ui.event(Event::Status(Box::new(status), now));
}

fn labels(p: &KperfPage) -> Vec<String> {
    let items = p.panel.groups.iter().flat_map(|g| &g.items);
    items.map(|i| i.label.clone()).collect()
}

#[test]
fn every_value_is_listed_before_the_first_frame_and_the_ring_counts_them() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("kperf", &clock, Access::Allowed);
    details(&mut ui, &scenario, |d| {
        d.insert("interval_done".into(), false.into());
    });
    ui.go(kperf_page());
    let p = page(&ui);
    assert!(p.panel.empty.is_none(), "{:?}", p.panel.empty);
    let before = labels(&p);
    for label in ["CPU used", "Memory pressure", "DNS p90", "Timeouts"] {
        assert!(before.iter().any(|l| l == label), "{label}: {before:?}");
    }
    let items = || p.panel.groups.iter().flat_map(|g| &g.items);
    assert!(items().all(|i| i.missing && i.value == "—"));
    assert!(items().all(|i| !i.about.is_empty()), "each says what it is");
    assert_eq!(p.panel.loading.as_ref().unwrap().percent, 0);

    let cpu = [("section", "cpu"), ("counter", "cpu_pct")];
    for _ in 0..2 {
        frame(&mut ui, &[("kperf.summary", &cpu, 22.4)]);
    }
    let p = page(&ui);
    assert_eq!(labels(&p), before, "the same rows in the same order");
    assert_eq!(item(&p, "full", "CPU used").value, "22.4%");
    let loading = p
        .panel
        .loading
        .expect("the per-interval values are awaited");
    assert!(loading.percent > 0, "{loading:?}");
    assert!(loading.text.contains("every 1m"), "{}", loading.text);

    // Once an interval passed there is nothing left to wait for.
    details(&mut ui, &scenario, |_| {});
    let p = page(&ui);
    assert!(p.panel.loading.is_none());
    assert_eq!(labels(&p), before);
}

#[test]
fn a_sections_rows_stay_when_a_frame_lacks_them_and_when_it_is_opened_again() {
    let (mut ui, scenario, _) = on_kperf();
    for _ in 0..6 {
        ui.key(Key::Down);
    }
    let p = page(&ui);
    let ids: Vec<&str> = p.panel.groups.iter().map(|g| g.id.as_str()).collect();
    for id in ["traffic", "errors", "connect", "dns", "segments"] {
        assert!(ids.contains(&id), "{id} before any frame: {ids:?}");
    }
    assert!(group(&p, "connect").items[0].missing, "a place for hosts");
    assert!(p.panel.loading.is_some());

    let host = |stat| [("host", "api.example.com"), ("stat", stat)];
    let rtt = "kperf.connect_rtt_ms";
    let eth0 = [("iface", "eth0")];
    let full = [
        ("kperf.if_bytes_in", &eth0[..], 1_000.0),
        (rtt, &host("p50")[..], 18.0),
        (rtt, &host("p90")[..], 42.0),
    ];
    frame(&mut ui, &full);
    frame(&mut ui, &full);
    assert_eq!(
        item(&page(&ui), "connect", "api.example.com").cells[0],
        "18 ms"
    );
    frame(&mut ui, &[("kperf.tcp_retrans_ratio", &[], 1.0)]);
    let p = page(&ui);
    assert!(item(&p, "connect", "api.example.com").missing);
    assert!(item(&p, "traffic", "eth0").missing);

    // Another section and back: the rows are there before a new frame.
    ui.key(Key::Down);
    ui.key(Key::Up);
    let p = page(&ui);
    item(&p, "connect", "api.example.com");
    item(&p, "traffic", "eth0");
    down(&mut ui, &scenario, 1);
}

#[test]
fn every_section_groups_its_series_and_loses_none() {
    let (mut ui, scenario, _) = on_kperf();
    // Disk: a row per disk with both ways, the times per operation, how they spread.
    down(&mut ui, &scenario, 5);
    let ms = "kperf.io_latency_ms";
    frame(
        &mut ui,
        &[
            ("kperf.disk_iops", &[("disk", "sda"), ("dir", "read")], 40.0),
            (
                "kperf.disk_iops",
                &[("disk", "sda"), ("dir", "write")],
                90.0,
            ),
            ("kperf.disk_mb", &[("disk", "sda"), ("dir", "read")], 1.5),
            ("kperf.disk_util", &[("disk", "sda")], 9.0),
            (ms, &[("stat", "p50")], 0.4),
            (ms, &[("stat", "p99")], 4.8),
            (ms, &[("disk", "sda"), ("stat", "avg")], 0.9),
            ("kperf.io_latency_us", &[("le", "256")], 30.0),
            ("kperf.io_latency_us", &[("le", "512")], 40.0),
            ("kperf.something_new", &[("disk", "sda")], 7.0),
        ],
    );
    let p = page(&ui);
    let sda = item(&p, "disks", "sda");
    assert_eq!(sda.cells, ["40/s", "90/s", "1.50 MB/s", "—", "9%"]);
    let labels: Vec<&str> = group(&p, "latency")
        .items
        .iter()
        .map(|i| i.label.as_str())
        .collect();
    assert_eq!(labels, ["all", "sda"]);
    assert_eq!(item(&p, "spread", "up to 256 µs").value, "75%");
    assert_eq!(item(&p, "spread", "up to 512 µs").value, "25%");
    // A series this program doesn't know is still shown.
    assert_eq!(item(&p, "other", "something_new disk=sda").value, "7");
}

#[test]
fn an_off_section_says_so_and_esc_goes_back_to_the_summary() {
    let (mut ui, scenario, _) = on_kperf();
    down(&mut ui, &scenario, 3);
    let p = page(&ui);
    assert_eq!(p.sections[p.selected].id, "syscalls");
    let empty = p.panel.empty.expect("an off section says why it is empty");
    assert!(empty.contains("off"), "{empty}");

    let reads = ui.key(Key::Esc);
    assert_eq!(watched_views(&reads), [Some(vec!["summary".to_string()])]);
    serve(&mut ui, &scenario, reads);
    assert_eq!(page(&ui).selected, 0);
}

#[test]
fn leaving_the_page_stops_the_live_view() {
    let (mut ui, scenario, _) = on_kperf();
    let reads = ui.go(Page::Hosts);
    assert_eq!(watches(&reads), [None]);
    serve(&mut ui, &scenario, reads);
    // Coming back follows the summary again and reads the captures again.
    let reads = ui.go(kperf_page());
    assert_eq!(watched_views(&reads), [Some(vec!["summary".to_string()])]);
    assert!(reads.contains(&Request::Captures("kperf".into())));
}

#[test]
fn a_failed_live_view_shows_why_and_is_followed_again() {
    let (mut ui, scenario, clock) = on_kperf();
    down(&mut ui, &scenario, 1);
    ui.event(Event::WatchEnded(Some(
        "kperf: section cpu needs perf events".into(),
    )));
    let p = page(&ui);
    let empty = p.panel.empty.unwrap_or_default();
    assert!(empty.contains("needs perf events"), "{empty}");

    clock.advance(Duration::from_secs(2));
    let reads = poll(&mut ui, &scenario, &clock);
    assert_eq!(watched_views(&reads), [Some(vec!["cpu".to_string()])]);
}

#[test]
fn c_captures_the_selected_section_every_second() {
    let (mut ui, scenario, clock) = on_kperf();
    down(&mut ui, &scenario, 6);
    assert!(ui.key(Key::Char('c')).is_empty(), "a countdown first");
    clock.advance(Duration::from_secs(3));
    let acts = acts(&ui.tick());
    assert_eq!(acts.len(), 1, "{acts:?}");
    match &acts[0] {
        Action::StartCapture {
            module,
            views,
            every_ms,
            for_ms,
        } => {
            assert_eq!(module, "kperf");
            assert_eq!(views, &["net".to_string()]);
            assert_eq!(*every_ms, 1_000);
            assert!(*for_ms > 0 && *for_ms <= 600_000, "{for_ms}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn c_is_refused_for_an_off_section() {
    let (mut ui, scenario, clock) = on_kperf();
    down(&mut ui, &scenario, 3);
    assert!(ui.key(Key::Char('c')).is_empty());
    let bar = ui.screen().status_bar;
    assert!(bar.pending.is_empty(), "no countdown starts");
    assert!(bar.text.contains("syscalls is off"), "{}", bar.text);
    clock.advance(Duration::from_secs(3));
    assert!(acts(&ui.tick()).is_empty());
}

#[test]
fn o_is_refused_up_front_with_the_config_line() {
    let (mut ui, scenario, clock) = on_kperf();
    assert!(ui.key(Key::Char('o')).is_empty());
    let bar = ui.screen().status_bar.text;
    assert!(bar.contains("select a section first"), "{bar}");

    down(&mut ui, &scenario, 1);
    assert!(ui.key(Key::Char('o')).is_empty());
    let bar = ui.screen().status_bar;
    assert!(bar.pending.is_empty(), "no countdown starts");
    assert!(
        bar.text.contains("[modules.kperf.sections] cpu = \"log\""),
        "{}",
        bar.text
    );
    clock.advance(Duration::from_secs(3));
    assert!(
        acts(&ui.tick()).is_empty(),
        "no API call sets a section's mode"
    );
}

#[test]
fn a_running_capture_is_shown_and_read_again_on_refresh() {
    let (mut ui, mut scenario, clock) = on_kperf();
    let started_ms = (SCENARIO_NOW * 1000 - 20_000) as i64;
    let mut running = scenario.captures[0].clone();
    running.id = "20231115-085940".into();
    running.state = "running".into();
    running.started_ms = started_ms;
    running.ended_ms = 0;
    running.for_ms = 60_000;
    running.rows = 180;
    scenario.captures.insert(0, running);
    ui.event(Event::Captures(pb::CaptureList {
        items: scenario.captures.clone(),
    }));
    let p = page(&ui);
    assert!(p.captures[0].running);
    let capture = p.capture.expect("the running capture in words");
    assert!(capture.contains("net"), "{capture}");

    clock.advance(Duration::from_secs(2));
    let reads = poll(&mut ui, &scenario, &clock);
    assert!(
        reads.contains(&Request::Captures("kperf".into())),
        "read every refresh while one runs: {reads:?}"
    );
}

#[test]
fn a_scenario_with_kperf_off_shows_no_watch() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = started("typical", &clock, Access::Allowed);
    // Listed (it can be turned on from its page), but off: nothing is followed.
    assert!(
        ui.pages().contains(&kperf_page()),
        "typical builds kperf in"
    );
    let reads = ui.go(kperf_page());
    assert!(watches(&reads).is_empty(), "{reads:?}");
    let reads = ui.go(Page::Hosts);
    assert!(watches(&reads).is_empty());
}

// ----------------------------------------------------------------------------- column sets

/// Presses `v` `n` times and applies it.
fn columns(ui: &mut Ui, scenario: &Scenario, n: usize) {
    for _ in 0..n {
        ui.key(Key::Char('v'));
    }
    let reads = ui.key(Key::Enter);
    serve(ui, scenario, reads);
}

#[test]
fn the_security_columns_show_score_and_flags() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &scenario, reads);
    columns(&mut ui, &scenario, 1);
    assert_eq!(ui.settings().column_set(), ColumnSet::Security);
    let p = hosts(&ui);
    assert_eq!(p.column_set, ColumnSet::Security);
    let ids: Vec<&str> = p.columns.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        ["name", "type", "security", "ech", "score", "flags", "last"]
    );
    let plain = p
        .rows
        .iter()
        .flatten()
        .find(|r| r.name == "198.51.100.7")
        .unwrap();
    // The cells follow the name column.
    assert_eq!(plain.cells.len(), ids.len() - 1);
    assert_eq!(plain.cells[..2], ["Other", "plain"]);
    assert_eq!(plain.cells[3], "80", "the alert held for the host");
    assert!(plain.cells[4].contains("alert"), "{:?}", plain.cells);
    assert!(p.footer.contains("security columns"), "{}", p.footer);
}

#[test]
fn the_quality_columns_read_kperfs_times_every_30s() {
    let (mut ui, scenario, clock) = on_kperf();
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &scenario, reads);
    for _ in 0..2 {
        ui.key(Key::Char('v'));
    }
    let reads = ui.key(Key::Enter);
    assert!(reads.contains(&Request::Quality), "{reads:?}");
    serve(&mut ui, &scenario, reads);

    let p = hosts(&ui);
    let ids: Vec<&str> = p.columns.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        ["name", "conns", "handshake", "rtt", "retrans", "last"]
    );
    let api = p
        .rows
        .iter()
        .flatten()
        .find(|r| r.name == "api.example.com")
        .unwrap();
    assert_eq!(api.cells[1], "21 ms");
    assert_eq!(api.cells[2], "18.2 ms", "the median of the programs' p50s");
    let unknown = p
        .rows
        .iter()
        .flatten()
        .find(|r| r.name.starts_with("an-extremely"))
        .unwrap();
    assert_eq!(unknown.cells[1], "—");
    assert!(p.footer.contains("last hour, p50"), "{}", p.footer);

    clock.advance(Duration::from_secs(10));
    assert!(!poll(&mut ui, &scenario, &clock).contains(&Request::Quality));
    clock.advance(Duration::from_secs(20));
    assert!(poll(&mut ui, &scenario, &clock).contains(&Request::Quality));
}

#[test]
fn the_quality_columns_on_programs_use_the_program_label() {
    let (mut ui, scenario, _) = on_kperf();
    let reads = ui.go(Page::Programs);
    serve(&mut ui, &scenario, reads);
    columns(&mut ui, &scenario, 2);
    let p = programs(&ui);
    let ids: Vec<&str> = p.columns.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        ["program", "hosts", "handshake", "rtt", "retrans", "last"]
    );
    let curl = p.rows.iter().find(|r| r.path == "/usr/bin/curl").unwrap();
    assert_eq!(curl.cells[1], "21 ms");
    assert_eq!(curl.cells[2], "19 ms");
}

#[test]
fn the_quality_columns_say_when_kperf_does_not_run() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, scenario) = started("typical", &clock, Access::Allowed);
    let reads = ui.go(Page::Hosts);
    serve(&mut ui, &scenario, reads);
    for _ in 0..2 {
        ui.key(Key::Char('v'));
    }
    let reads = ui.key(Key::Enter);
    assert!(!reads.contains(&Request::Quality));
    serve(&mut ui, &scenario, reads);
    let p = hosts(&ui);
    assert!(p.footer.contains("kperf is not running"), "{}", p.footer);
    let row = p.rows.iter().flatten().next().unwrap();
    assert_eq!(row.cells[1], "—");
}
