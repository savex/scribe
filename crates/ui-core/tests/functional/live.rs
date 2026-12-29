//! The live view (ui-spec 2.6 tier A): rates between polls with a `FakeClock`, active only,
//! follow, the sort header with `<` `>` `r` and header clicks, limit states in the summary, trend
//! lines and marks with their one confirmation.

use std::time::{Duration, SystemTime};

use scribe_api::pb;
use scribe_core::Clock;
use scribe_test_support::FakeClock;
use scribe_ui_core::action::Action;
use scribe_ui_core::data::{Event, ACTIVE_LIMIT, PAGE_SIZE};
use scribe_ui_core::driver::Request;
use scribe_ui_core::format::{self, Severity};
use scribe_ui_core::live::{self, SortBy, Tracker, TREND_POLLS};
use scribe_ui_core::replay::Daemon;
use scribe_ui_core::ui::{Key, Page, Ui, CONFIRM_FOR};
use scribe_ui_core::view::{AlertsPage, HostsPage, PageView, ProgramsPage, Summary, Tone};

use crate::scenarios::{daemon, ui_for, SCENARIO_NOW};

/// A desktop `Ui` on the Hosts page over a replayed daemon whose counters the test moves.
pub(crate) struct Live {
    pub(crate) ui: Ui,
    pub(crate) daemon: Daemon,
    pub(crate) clock: FakeClock,
}

impl Live {
    pub(crate) fn new(name: &str) -> Self {
        let clock = FakeClock::at_unix(SCENARIO_NOW);
        let (ui, scenario) = ui_for(name, &clock);
        Self {
            ui,
            daemon: daemon(&scenario),
            clock,
        }
    }

    pub(crate) fn now_ms(&self) -> i64 {
        epoch_ms(self.clock.now())
    }

    pub(crate) fn serve(&mut self, requests: Vec<Request>) -> Vec<Request> {
        let now = self.clock.now();
        self.daemon.serve(&mut self.ui, requests.clone(), now);
        requests
    }

    pub(crate) fn key(&mut self, key: Key) -> Vec<Request> {
        let requests = self.ui.key(key);
        self.serve(requests)
    }

    pub(crate) fn go(&mut self, page: Page) {
        let requests = self.ui.go(page);
        self.serve(requests);
    }

    /// A view switch pressed `times`, then Enter when it counts down.
    pub(crate) fn switch(&mut self, key: char, times: usize) {
        for _ in 0..times {
            self.key(Key::Char(key));
        }
        if !self.ui.screen().status_bar.pending.is_empty() {
            self.key(Key::Enter);
        }
    }

    /// The refresh after `secs`: a status, then the page read again, as the driver does.
    pub(crate) fn poll(&mut self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
        let status = self.daemon.status.clone();
        let requests = self
            .ui
            .event(Event::Status(Box::new(status), self.clock.now()));
        self.serve(requests);
    }

    /// Host `name` made `conns` more connections and sent `bytes` more, just now.
    pub(crate) fn bump(&mut self, name: &str, conns: u64, bytes: u64) {
        let now = self.now_ms();
        let h = self
            .daemon
            .hosts
            .iter_mut()
            .find(|h| h.name == name)
            .unwrap_or_else(|| panic!("no host {name}"));
        h.conn_count += conns;
        h.bytes_out += bytes;
        h.last_seen_ms = now;
    }

    pub(crate) fn bump_program(&mut self, path: &str, conns: u64, bytes: u64) {
        let now = self.now_ms();
        let p = self
            .daemon
            .processes
            .iter_mut()
            .find(|p| p.path == path)
            .unwrap();
        p.conns += conns;
        p.bytes_out += bytes;
        p.last_seen_ms = now;
    }

    pub(crate) fn hosts(&self) -> HostsPage {
        match self.ui.screen().page {
            PageView::Hosts(p) => p,
            other => panic!("not the host list: {other:?}"),
        }
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.hosts()
            .rows
            .into_iter()
            .flatten()
            .map(|r| r.name)
            .collect()
    }

    pub(crate) fn selected(&self) -> String {
        let page = self.hosts();
        page.rows
            .into_iter()
            .flatten()
            .find(|r| r.selected)
            .map(|r| r.name)
            .unwrap_or_default()
    }

    pub(crate) fn programs(&self) -> ProgramsPage {
        match self.ui.screen().page {
            PageView::Programs(p) => p,
            other => panic!("not the program list: {other:?}"),
        }
    }

    pub(crate) fn alerts(&self) -> AlertsPage {
        match self.ui.screen().page {
            PageView::Alerts(p) => p,
            other => panic!("not the alert list: {other:?}"),
        }
    }

    pub(crate) fn summary(&self) -> Summary {
        self.ui.screen().summary.unwrap()
    }
}

fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub(crate) fn acts(requests: &[Request]) -> Vec<Action> {
    requests
        .iter()
        .filter_map(|r| match r {
            Request::Act(a) => Some(a.clone()),
            _ => None,
        })
        .collect()
}

// ----------------------------------------------------------------------------- rates (item 1)

#[test]
fn a_rate_is_the_difference_of_two_readings_over_the_time_between_them() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let mut t = Tracker::default();
    t.record("a", clock.now(), 10, 1_000);
    assert_eq!(t.rate("a"), None, "one reading gives no rate");
    assert!(t.trend("a").is_empty());
    clock.advance(Duration::from_secs(2));
    t.record("a", clock.now(), 14, 3_048);
    let r = t.rate("a").unwrap();
    assert_eq!((r.conns_per_s, r.bytes_per_s), (2.0, 1_024.0));
    assert!(t.rose("a"));
    assert_eq!(t.trend("a"), [4]);

    // A second reading within half a second replaces the one before.
    clock.advance(Duration::from_millis(100));
    t.record("a", clock.now(), 15, 3_048);
    assert_eq!(t.trend("a"), [5]);
    let r = t.rate("a").unwrap();
    assert!((r.conns_per_s - 5.0 / 2.1).abs() < 1e-9, "{r:?}");

    // Nothing new: rate 0, not risen.
    clock.advance(Duration::from_secs(2));
    t.record("a", clock.now(), 15, 3_048);
    assert_eq!(t.rate("a").unwrap().conns_per_s, 0.0);
    assert!(!t.rose("a"));

    // Counters reset, or a minute without a reading: the row starts over.
    clock.advance(Duration::from_secs(2));
    t.record("a", clock.now(), 2, 100);
    assert_eq!(t.rate("a"), None);
    clock.advance(Duration::from_secs(61));
    t.record("a", clock.now(), 9, 200);
    assert_eq!(t.rate("a"), None);
}

#[test]
fn trends_keep_the_last_thirty_polls_and_rows_are_capped() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let mut t = Tracker::default();
    for i in 0..50u64 {
        t.record("a", clock.now(), i * i, 0);
        clock.advance(Duration::from_secs(1));
    }
    let trend = t.trend("a");
    assert_eq!(trend.len(), TREND_POLLS);
    assert_eq!(trend.last(), Some(&(49 * 49 - 48 * 48)));

    let mut capped = Tracker::with_cap(100);
    for i in 0..250 {
        capped.record(&format!("h{i}"), clock.now(), 1, 1);
    }
    assert!(capped.len() <= 100, "{}", capped.len());
    assert!(capped.trend("h249").is_empty() && capped.rate("h249").is_none());
    capped.record("h249", clock.now() + Duration::from_secs(1), 3, 1);
    assert_eq!(capped.trend("h249"), [2], "the newest rows are kept");
}

#[test]
fn host_and_program_rows_show_rates_once_read_twice_and_d_switches_to_them() {
    let mut s = Live::new("typical");
    let row = s.hosts().rows[0].clone().unwrap();
    assert_eq!(row.name, "api.example.com");
    assert_eq!(
        (row.conns_rate.as_str(), row.sent_rate.as_str()),
        ("—", "—")
    );

    s.bump("api.example.com", 10, 4096);
    s.poll(2);
    let page = s.hosts();
    let row = page.rows[0].clone().unwrap();
    assert_eq!(row.conns, "1,542");
    assert_eq!(
        (row.conns_rate.as_str(), row.sent_rate.as_str()),
        ("5.0", "2K/s")
    );
    assert!(!page.per_second);
    assert_eq!(page.columns[2].label, "conns");

    s.switch('d', 1);
    let page = s.hosts();
    assert!(page.per_second);
    assert_eq!(s.ui.settings().rates, "per second");
    assert_eq!(page.columns[2].label, "conns/s");
    assert_eq!(page.columns[3].label, "sent/s");

    s.go(Page::Programs);
    s.bump_program("/usr/bin/curl", 6, 0);
    s.poll(2);
    s.poll(2);
    let curl = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.name == "curl")
        .unwrap();
    assert_eq!(curl.conns_rate, "0.0", "nothing in the last two seconds");
    assert_eq!(curl.trend_values, [6, 0]);
    assert!(s.programs().per_second);
}

// ------------------------------------------------------------------------ active only (item 2)

#[test]
fn active_only_reads_the_most_recently_seen_hosts_and_keeps_those_with_something_new() {
    let mut s = Live::new("typical");
    let requests = s.key(Key::Char('x'));
    let read = requests
        .iter()
        .find_map(|r| match r {
            Request::Hosts(h) => Some(h.clone()),
            _ => None,
        })
        .expect("the host list is read again");
    assert_eq!(
        (read.sort.as_str(), read.offset, read.limit),
        ("last_seen", 0, ACTIVE_LIMIT)
    );
    // At the scenario's time only api.example.com was seen within the 2 s refresh.
    assert_eq!(s.names(), ["api.example.com"]);
    let page = s.hosts();
    assert!(page.active_only);
    assert_eq!(page.total, Some(1));
    assert!(
        page.footer.starts_with("active since the last refresh (x)"),
        "{}",
        page.footer
    );

    // Two hosts get traffic; api.example.com has nothing new any more.
    s.clock.advance(Duration::from_secs(3));
    s.bump("docs.example.com", 1, 517);
    s.bump("plain.example.com", 3, 900);
    s.poll(0);
    assert_eq!(
        s.names(),
        ["docs.example.com", "plain.example.com"],
        "sorted by last seen, then name"
    );

    // Sorted by the switch on the client: by connections, most first; reversed with r.
    s.key(Key::Char('>'));
    assert_eq!(s.names(), ["plain.example.com", "docs.example.com"]);
    s.key(Key::Char('r'));
    assert_eq!(s.names(), ["docs.example.com", "plain.example.com"]);

    // Nothing at all: the list says so.
    s.poll(5);
    assert!(s.names().is_empty());
    assert_eq!(
        s.hosts().empty.as_deref(),
        Some("no host active since the last refresh (x to show all)")
    );
}

#[test]
fn active_only_hides_programs_with_nothing_since_the_last_refresh() {
    let mut s = Live::new("typical");
    s.go(Page::Programs);
    s.switch('x', 1);
    let names: Vec<String> = s.programs().rows.into_iter().map(|r| r.name).collect();
    assert_eq!(names, ["curl"], "seen at the scenario's time");
    s.clock.advance(Duration::from_secs(5));
    s.bump_program("/usr/bin/apt", 2, 10);
    s.poll(0);
    s.poll(1);
    let page = s.programs();
    assert!(page.active_only);
    let names: Vec<String> = page.rows.iter().map(|r| r.name.clone()).collect();
    assert_eq!(
        names,
        ["apt"],
        "it rose between the last two readings, or was seen within 2 s"
    );
    s.poll(5);
    assert_eq!(
        s.programs().empty.as_deref(),
        Some("no program active since the last refresh (x to show all)")
    );
}

// ---------------------------------------------------------------------------- follow (item 3)

#[test]
fn f_keeps_the_cursor_on_its_host_when_the_live_sort_moves_it() {
    let mut s = Live::new("typical");
    s.key(Key::Char('>')); // by connections: api, plain, 198.51.100.7, an-extremely…, docs
    s.key(Key::Down);
    assert_eq!(s.selected(), "plain.example.com");

    // Without follow the cursor stays on its row while the hosts move under it.
    s.bump("198.51.100.7", 100, 0);
    s.poll(2);
    assert_eq!(s.names()[1], "198.51.100.7");
    assert_eq!(s.selected(), "198.51.100.7");

    s.key(Key::Down);
    assert_eq!(s.selected(), "plain.example.com");
    s.key(Key::Char('F'));
    assert_eq!(s.hosts().following.as_deref(), Some("plain.example.com"));
    assert!(s
        .ui
        .screen()
        .key_line
        .items
        .iter()
        .any(|k| k.key == "F" && k.active));
    s.bump("plain.example.com", 1000, 0);
    s.poll(2);
    assert_eq!(s.names()[1], "plain.example.com");
    assert_eq!(s.selected(), "plain.example.com", "followed to its new row");
    s.bump("docs.example.com", 5000, 0);
    s.poll(2);
    assert_eq!(s.selected(), "plain.example.com");
    assert_eq!(s.hosts().selected, 2);
    assert!(s
        .hosts()
        .footer
        .starts_with("following plain.example.com (F)"));

    // Moving the cursor follows the row it lands on; F again stops.
    s.key(Key::Up);
    assert_eq!(s.hosts().following.as_deref(), Some("api.example.com"));
    s.key(Key::Char('F'));
    assert_eq!(s.hosts().following, None);
}

#[test]
fn f_follows_a_program_too() {
    let mut s = Live::new("typical");
    s.go(Page::Programs);
    s.key(Key::Char('>')); // by connections: curl, firefox, apt, agent, example.exe
    s.key(Key::Down);
    s.key(Key::Down);
    s.key(Key::Char('F'));
    assert_eq!(s.programs().following.as_deref(), Some("/usr/bin/apt"));
    s.bump_program("/usr/bin/apt", 10_000, 0);
    s.poll(2);
    let page = s.programs();
    assert_eq!(page.rows[0].name, "apt");
    assert_eq!(page.selected, Some(0));
}

// ------------------------------------------------------------------------ sort header (item 4)

#[test]
fn the_sorted_column_has_an_arrow_and_angle_brackets_step_the_sort() {
    let mut s = Live::new("typical");
    let label = |s: &Live, id: &str| s.hosts().columns.into_iter().find(|c| c.id == id).unwrap();
    assert_eq!(label(&s, "last").label, "last▼");
    assert_eq!(label(&s, "last").sorted.as_deref(), Some("desc"));
    assert_eq!(label(&s, "conns").sorted, None);
    assert_eq!(label(&s, "security").sort, None, "not sortable");

    let requests = s.key(Key::Char('>'));
    assert!(requests
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.sort == "connections")));
    assert_eq!(s.ui.settings().sort, "connections");
    assert_eq!(label(&s, "conns").label, "conns▼");
    assert!(s
        .ui
        .screen()
        .status_bar
        .text
        .starts_with("sort: connections ▼"));
    s.key(Key::Char('>'));
    s.key(Key::Char('>'));
    assert_eq!(s.ui.settings().sort, "name");
    assert_eq!(label(&s, "name").label, "host▲", "names run A to Z");
    s.key(Key::Char('>'));
    assert_eq!(s.ui.settings().sort, "last seen", "round again");
    s.key(Key::Char('<'));
    assert_eq!(s.ui.settings().sort, "name");

    s.key(Key::Char('r'));
    assert!(s.ui.settings().reverse);
    assert_eq!(label(&s, "name").label, "host▼");
    assert_eq!(
        s.names().first().map(String::as_str),
        Some("plain.example.com")
    );
}

#[test]
fn a_header_click_sorts_by_its_column_and_again_reverses() {
    let mut s = Live::new("typical");
    let requests = s.ui.sort_by("sent");
    s.serve(requests);
    assert_eq!(
        (s.ui.settings().sort.as_str(), s.ui.settings().reverse),
        ("sent", false)
    );
    assert_eq!(s.names()[0], "api.example.com");
    let requests = s.ui.sort_by("sent");
    s.serve(requests);
    assert!(s.ui.settings().reverse);
    assert_eq!(s.names()[0], "198.51.100.7", "fewest bytes first");
    assert_eq!(s.hosts().columns[3].label, "sent▲");
    let requests = s.ui.sort_by("sideways");
    assert!(requests.is_empty(), "not a sort value");
    assert!(s.ui.settings().reverse);
}

#[test]
fn a_resorted_list_is_drawn_when_its_page_comes_back_not_at_the_next_refresh() {
    let mut s = Live::new("typical");
    s.poll(5);
    while s.ui.redraw_due() {}
    s.ui.drawn();
    // The click answers with the empty list; its page comes back a moment later.
    let requests = s.ui.sort_by("sent");
    s.ui.drawn();
    s.clock.advance(Duration::from_millis(100));
    assert!(!s.ui.redraw_due(), "nothing new before the page");
    s.serve(requests);
    assert!(s.ui.redraw_due(), "the re-sorted page at once");
    assert!(!s.ui.redraw_due(), "once");
    // An ordinary refresh's pages still wait for the refresh interval.
    let requests = s.ui.event(Event::Status(
        Box::new(s.daemon.status.clone()),
        s.clock.now(),
    ));
    s.serve(requests);
    assert!(
        !s.ui.redraw_due(),
        "a refresh's data is coalesced as before"
    );
}

#[test]
fn reversed_the_host_window_reads_its_pages_from_the_end_of_the_list() {
    let mut s = Live::new("many-hosts");
    s.key(Key::Char('>'));
    let total = s.hosts().total.unwrap();
    assert_eq!(total, 10_000);
    let most: Vec<String> = s.names();
    let mut by_conns = s.daemon.hosts.clone();
    live::sort_hosts(&mut by_conns, SortBy::Connections, false);
    assert_eq!(most[0], by_conns[0].name);

    let requests = s.key(Key::Char('r'));
    // First the list's first page (for the total), then the pages at its end.
    assert!(requests
        .iter()
        .any(|r| matches!(r, Request::Hosts(h) if h.offset == 0)));
    let names = s.names();
    let last = &by_conns[by_conns.len() - names.len()..];
    let expected: Vec<String> = last.iter().rev().map(|h| h.name.clone()).collect();
    assert_eq!(names, expected, "the fewest connections first");
    assert_eq!(
        s.ui.model.hosts.pages_loaded(),
        2,
        "the rows on screen and the page after them, from the end"
    );

    // Paging on through the reversed list crosses into the page before.
    for _ in 0..PAGE_SIZE {
        s.key(Key::Down);
    }
    let selected = s.selected();
    assert_eq!(
        selected,
        by_conns[by_conns.len() - 1 - PAGE_SIZE as usize].name
    );
}

// --------------------------------------------------------------------- limit colours (item 5)

#[test]
fn limits_give_each_summary_item_its_state() {
    assert_eq!(format::dropped_severity(0, false), Severity::Normal);
    assert_eq!(format::dropped_severity(1, false), Severity::Error);
    assert_eq!(format::dropped_severity(0, true), Severity::Error);
    assert_eq!(format::rising_severity(3, Some(3)), Severity::Normal);
    assert_eq!(format::rising_severity(4, Some(3)), Severity::Warning);
    assert_eq!(
        format::rising_severity(4, None),
        Severity::Normal,
        "nothing to compare with"
    );
    assert_eq!(format::health_severity("ok"), Severity::Normal);
    assert_eq!(format::health_severity("degraded"), Severity::Warning);
    assert_eq!(format::health_severity("fallback"), Severity::Warning);
    assert_eq!(format::health_severity("down"), Severity::Error);
    assert_eq!(format::health_severity("detached"), Severity::Error);
    assert_eq!(format::spool_events("spooling: 1,204 events"), Some(1204));
    assert_eq!(
        format::spool_events("spooling 7 events (12 bytes)"),
        Some(7)
    );
    assert_eq!(format::spool_events("connected"), None);
    assert_eq!(format::spool_severity(Some(5), Some(5)), Severity::Warning);
    assert_eq!(format::spool_severity(Some(6), Some(5)), Severity::Error);
    assert_eq!(format::spool_severity(None, Some(5)), Severity::Normal);
}

#[test]
fn the_summary_turns_items_warning_or_error_past_their_limits() {
    let mut s = Live::new("typical");
    let f = s.summary();
    assert_eq!(f.flows.dropped_tone, Severity::Normal);
    assert_eq!(f.flows.quic_tone, Severity::Normal);
    assert_eq!(f.sensor.tone, Severity::Normal);
    let central = f.store.sinks.iter().find(|t| t.name == "central").unwrap();
    assert_eq!(central.tone, Severity::Warning, "degraded and spooling");
    assert_eq!(central.spooled.as_deref(), Some("1,204"));

    // The next poll: drops, more QUIC flows held, the spool growing, the sensor on fallback,
    // the local history down.
    let st = &mut s.daemon.status;
    st.counters.as_mut().unwrap().drops = 3;
    st.held_quic += 2;
    st.sensor.as_mut().unwrap().health = "fallback".into();
    let storage = st.storage.as_mut().unwrap();
    storage.sinks[1].detail = "spooling: 1,300 events".into();
    storage.sinks[0].health = "down".into();
    s.poll(2);
    let f = s.summary();
    assert_eq!(f.flows.dropped_tone, Severity::Error);
    assert_eq!(f.flows.quic_tone, Severity::Warning);
    assert_eq!(f.sensor.tone, Severity::Warning);
    assert_eq!(f.store.sinks[0].tone, Severity::Error, "down");
    assert_eq!(f.store.sinks[1].tone, Severity::Error, "the spool grew");

    // Level again: the rising items go back.
    s.poll(2);
    let f = s.summary();
    assert_eq!(f.flows.quic_tone, Severity::Normal);
    assert_eq!(f.store.sinks[1].tone, Severity::Warning);
    let json = serde_json::to_value(&f).unwrap();
    assert_eq!(json["flows"]["dropped_tone"], "error");
    assert_eq!(json["store"]["sinks"][1]["tone"], "warning");
}

// ------------------------------------------------------------------------ trend lines (item 6)

#[test]
fn trend_lines_follow_new_per_second_in_the_summary_and_connections_per_row() {
    let mut s = Live::new("typical");
    assert_eq!(s.summary().flows.new_trend, "", "one status: no line yet");
    for (i, per_s) in [1.0, 4.0, 0.0, 2.0].into_iter().enumerate() {
        s.daemon.status.counters.as_mut().unwrap().flows_per_s = per_s;
        s.bump("docs.example.com", i as u64 + 1, 0);
        s.poll(2);
    }
    let flows = s.summary().flows;
    assert_eq!(flows.new_trend_values, [24, 10, 40, 0, 20]);
    assert_eq!(flows.new_trend, format::sparkline(&[24, 10, 40, 0, 20]));
    let docs = s
        .hosts()
        .rows
        .into_iter()
        .flatten()
        .find(|r| r.name == "docs.example.com")
        .unwrap();
    assert_eq!(docs.trend_values, [1, 2, 3, 4]);
    assert_eq!(docs.trend, format::sparkline(&[1, 2, 3, 4]));

    // Hibernating records zero.
    s.daemon.status.run_state = "hibernating".into();
    s.poll(2);
    assert_eq!(s.summary().flows.new_trend_values.last(), Some(&0));
    for _ in 0..40 {
        s.poll(2);
    }
    assert_eq!(s.summary().flows.new_trend_values.len(), TREND_POLLS);
}

// ------------------------------------------------------------------------------ marks (item 7)

#[test]
fn space_marks_and_b_acts_on_every_marked_host_after_one_confirmation() {
    let mut s = Live::new("typical");
    s.key(Key::Char(' '));
    s.key(Key::Char(' '));
    let page = s.hosts();
    assert_eq!(page.marked, 2);
    assert_eq!(page.selected, 2, "Space moves on");
    let marked: Vec<String> = page
        .rows
        .iter()
        .flatten()
        .filter(|r| r.marked)
        .map(|r| r.name.clone())
        .collect();
    assert_eq!(marked, ["api.example.com", "198.51.100.7"]);
    assert!(
        page.footer.starts_with("2 marked: b add to the baseline"),
        "{}",
        page.footer
    );

    // b asks once; Esc says no.
    assert!(s.key(Key::Char('b')).is_empty());
    let bar = s.ui.screen().status_bar;
    assert_eq!(bar.tone, Tone::Countdown);
    assert!(
        bar.text
            .starts_with("add to the baseline 2 hosts marked? (one audited call)  b or Enter: yes"),
        "{}",
        bar.text
    );
    assert!(bar.confirm.is_some());
    assert!(s.key(Key::Esc).is_empty());
    assert_eq!(s.ui.screen().status_bar.text, "cancelled: nothing done");
    assert_eq!(s.hosts().marked, 2, "the marks stay");

    // b, then b again: one EditBaseline call with both hosts; the marks go.
    s.key(Key::Char('b'));
    let requests = s.key(Key::Char('b'));
    assert_eq!(
        acts(&requests),
        [Action::BaselineAdd {
            hosts: vec!["198.51.100.7".into(), "api.example.com".into()]
        }]
    );
    assert_eq!(s.hosts().marked, 0);
    assert!(s.ui.screen().status_bar.text.starts_with("sent: 1 call"));

    // B removes (api.example.com is on the baseline); Enter confirms too. A host that isn't
    // there is refused up front, without a question. Unanswered, the question goes after five
    // seconds.
    s.key(Key::Char(' '));
    assert!(s.key(Key::Char('B')).is_empty());
    assert_eq!(
        s.ui.screen().status_bar.text,
        "an-extremely-long-subdomain-name-that-tests-truncation.region-1.service.example.net is not on the baseline"
    );
    s.key(Key::Char('U'));
    s.key(Key::Home);
    s.key(Key::Char(' '));
    s.key(Key::Char('B'));
    assert_eq!(
        acts(&s.key(Key::Enter)),
        [Action::BaselineRemove {
            hosts: vec!["api.example.com".into()]
        }]
    );
    s.key(Key::Char(' '));
    s.key(Key::Char('b'));
    s.clock.advance(CONFIRM_FOR);
    assert!(acts(&s.ui.tick()).is_empty());
    assert_eq!(s.ui.screen().status_bar.text, "not confirmed: nothing done");
    assert!(s.ui.screen().status_bar.confirm.is_none());
    // U unmarks all.
    s.key(Key::Char('U'));
    assert_eq!(s.hosts().marked, 0);
    assert_eq!(s.ui.screen().status_bar.text, "1 mark cleared");
}

#[test]
fn marked_alerts_are_acknowledged_one_audited_call_each() {
    let mut s = Live::new("typical");
    s.go(Page::Alerts);
    let page = s.alerts();
    let open: Vec<u64> = page
        .rows
        .iter()
        .filter(|r| !r.acknowledged)
        .map(|r| r.id)
        .collect();
    let all: Vec<u64> = page.rows.iter().map(|r| r.id).collect();
    for _ in &all {
        s.key(Key::Char(' '));
    }
    assert_eq!(s.alerts().marked, all.len() as u64);
    assert!(s.alerts().rows.iter().all(|r| r.marked));
    s.key(Key::Char('a'));
    assert!(s.ui.screen().status_bar.text.starts_with(&format!(
        "acknowledge {} marked? ({} audited call",
        if open.len() == 1 {
            "1 alert".to_owned()
        } else {
            format!("{} alerts", open.len())
        },
        open.len()
    )));
    let requests = s.key(Key::Enter);
    let expected: Vec<Action> = open
        .iter()
        .map(|id| Action::Acknowledge { id: *id })
        .collect();
    assert_eq!(acts(&requests), expected, "acknowledged ones are left out");
    assert_eq!(s.alerts().marked, 0);

    // b adds the hosts of the marked alerts, each once.
    s.key(Key::Home);
    s.key(Key::Char(' '));
    s.key(Key::Char('b'));
    let requests = s.key(Key::Char('b'));
    assert!(
        matches!(acts(&requests).as_slice(), [Action::BaselineAdd { hosts }] if !hosts.is_empty())
    );
}

#[test]
fn marks_follow_their_rows_through_a_resort_and_programs_have_none() {
    let mut s = Live::new("typical");
    s.key(Key::Char(' ')); // api.example.com
    s.key(Key::Char('>'));
    s.key(Key::Char('r')); // fewest connections first: api.example.com is last
    let rows = s.hosts().rows;
    let last = rows.iter().flatten().last().unwrap();
    assert_eq!((last.name.as_str(), last.marked), ("api.example.com", true));
    s.go(Page::Programs);
    s.key(Key::Char(' '));
    assert_eq!(
        s.ui.screen().status_bar.text,
        "Space: works on Hosts and Alerts"
    );
}

// --------------------------------------------------------------------------------- keys

#[test]
fn the_new_keys_are_on_the_key_line_and_the_keys_page() {
    let mut s = Live::new("typical");
    let keys: Vec<String> =
        s.ui.screen()
            .key_line
            .items
            .into_iter()
            .map(|k| k.key)
            .collect();
    for k in ["d", "x", "F"] {
        assert!(keys.iter().any(|x| x == k), "{k} in {keys:?}");
    }
    s.switch('d', 1);
    let line = s.ui.screen().key_line;
    assert!(line.items.iter().any(|k| k.key == "d" && k.active));
    s.go(Page::Keys);
    let PageView::Keys(page) = s.ui.screen().page else {
        panic!()
    };
    let switches: Vec<&str> = page.switches.iter().map(|r| r.key.as_str()).collect();
    assert!(switches.contains(&"d") && switches.contains(&"x"));
    let d = page.switches.iter().find(|r| r.key == "d").unwrap();
    assert_eq!(d.current, "per second");
    for k in ["Space / U", "F", "< > / r"] {
        assert!(page.keys.iter().any(|(key, _)| key == k), "{k}");
    }
    let _ = pb::Host::default();
}
