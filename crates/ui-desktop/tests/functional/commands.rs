//! The command layer against `MockApiServer` on a temp socket: the screen out, keys and clicks
//! in, switches counting down and applied, screens pushed for data and the alert stream.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scribe_api::pb;
use scribe_test_support::mock_api::{MockApiServer, Scenario};
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::conn::Backoff;
use scribe_ui_core::driver::Options;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::view::{PageView, Screen, Section, Tone};
use scribe_ui_desktop::{Desktop, Push};

use crate::repo;

/// Under nextest's 6 s limit, so a screen that never comes fails with what was pushed.
const WAIT: Duration = Duration::from_secs(4);

/// A socket in `dir`, or a fresh named pipe on Windows.
fn endpoint(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\scribe-ui-desktop-test-{}-{n}",
            std::process::id()
        ))
    } else {
        dir.join("api.sock")
    }
}

/// Screens the pump pushed, newest last.
#[derive(Clone, Default)]
struct Pushed(Arc<Mutex<Vec<Screen>>>);

impl Pushed {
    fn push(&self) -> Push {
        let screens = self.0.clone();
        Arc::new(move |s| screens.lock().unwrap().push(s))
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// Waits for a screen pushed after the first `after` that `ok` accepts; `clock`, when
    /// given, moves on half a second each turn, so data redraws (coalesced to the refresh
    /// interval of the fake time) come.
    async fn wait(
        &self,
        after: usize,
        clock: Option<&FakeClock>,
        ok: impl Fn(&Screen) -> bool,
    ) -> Screen {
        tokio::time::timeout(WAIT, async {
            loop {
                if let Some(s) = self.0.lock().unwrap().iter().skip(after).find(|s| ok(s)) {
                    return s.clone();
                }
                if let Some(c) = clock {
                    c.advance(Duration::from_millis(500));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let screens = self.0.lock().unwrap();
            let messages: Vec<&str> = screens
                .iter()
                .filter_map(|s| s.status_bar.message.as_ref().map(|m| m.text.as_str()))
                .collect();
            panic!(
                "no such screen pushed: {} screens, messages {messages:?}",
                screens.len()
            )
        })
    }

    /// A screen pushed after the first `after`, without moving the clock.
    async fn until(&self, after: usize, ok: impl Fn(&Screen) -> bool) -> Screen {
        self.wait(after, None, ok).await
    }
}

struct Session {
    desktop: Desktop,
    server: MockApiServer,
    pushed: Pushed,
    clock: FakeClock,
    _dir: tempfile::TempDir,
}

/// The desktop session against the `typical` scenario, connected, on the Hosts page (it starts
/// on the Overview) with its host rows read.
async fn typical() -> Session {
    session("typical").await
}

/// [`typical`] with another mock scenario.
async fn session(name: &str) -> Session {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = endpoint(dir.path());
    let scenario = Scenario::named(&repo(), name).unwrap();
    let server = MockApiServer::start(scenario, &socket).unwrap();
    let clock = FakeClock::at_unix(1_700_038_800);
    let mut options = Options::new(socket);
    options.refresh = Duration::from_millis(100);
    options.backoff = Backoff::new(&[Duration::from_millis(50)]);
    options.clock = Arc::new(clock.clone());
    let pushed = Pushed::default();
    let desktop = Desktop::start(
        options,
        ViewSettings::default(),
        Access::Allowed,
        pushed.push(),
    );
    let started = pushed
        .wait(0, Some(&clock), |s| {
            s.status_bar.connected
                && s.summary.is_some()
                && matches!(&s.page, PageView::Overview(o) if !o.busiest.is_empty() && o.chart.is_some())
        })
        .await;
    assert!(started
        .tabs
        .iter()
        .any(|t| t.active && t.label == "Overview"));
    let after = pushed.count();
    desktop.key("3");
    pushed
        .wait(after, Some(&clock), |s| {
            matches!(&s.page, PageView::Hosts(h) if h.rows.iter().all(Option::is_some) && !h.rows.is_empty())
        })
        .await;
    Session {
        desktop,
        server,
        pushed,
        clock,
        _dir: dir,
    }
}

fn hosts(s: &Screen) -> &scribe_ui_core::view::HostsPage {
    match &s.page {
        PageView::Hosts(h) => h,
        other => panic!("not the host list: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_screen_has_the_summary_navigation_status_bar_and_key_line() {
    let s = typical().await;
    let screen = s.desktop.screen();
    let summary = screen.summary.as_ref().expect("summary");
    assert_eq!(summary.header.mode, "caution");
    assert_eq!(summary.lines().len(), 5);
    assert!(screen.status_bar.connected);
    assert!(
        screen.status_bar.connection.starts_with("connected · "),
        "{}",
        screen.status_bar.connection
    );

    // Navigation: the main pages, a Modules section, then Keys and Settings (desktop only).
    let in_section = |section: Section| -> Vec<&str> {
        screen
            .tabs
            .iter()
            .filter(|t| t.section == section)
            .map(|t| t.label.as_str())
            .collect()
    };
    assert_eq!(
        in_section(Section::Main),
        ["Overview", "Hosts", "Alerts", "Programs"]
    );
    assert!(!in_section(Section::Modules).is_empty());
    assert_eq!(in_section(Section::More), ["Keys", "Settings", "Doctor"]);
    assert_eq!(screen.tabs.iter().filter(|t| t.active).count(), 1);

    // The key line: pages and the main switches; the desktop doesn't quit on q.
    let keys: Vec<&str> = screen
        .key_line
        .items
        .iter()
        .map(|k| k.key.as_str())
        .collect();
    assert!(keys.contains(&"m") && keys.contains(&"h") && keys.contains(&"i"));
    assert!(!keys.contains(&"q"));

    // View models out as JSON, as the Tauri command returns them.
    let json = serde_json::to_value(&screen).unwrap();
    assert_eq!(json["page"]["page"], "hosts");
    assert_eq!(json["tabs"][1]["section"], "main");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_view_switch_counts_down_and_enter_applies_it_now() {
    let s = typical().await;
    let screen = s.desktop.key("i");
    assert_eq!(screen.status_bar.tone, Tone::Countdown);
    assert_eq!(screen.status_bar.pending.len(), 1);
    assert_eq!(screen.status_bar.pending[0].to, "5s");
    assert!(
        screen.status_bar.text.contains("Enter now · Esc cancel"),
        "{}",
        screen.status_bar.text
    );
    // Pressed again: the next value, the countdown starts over.
    let screen = s.desktop.key("i");
    assert_eq!(screen.status_bar.pending[0].to, "10s");
    let screen = s.desktop.key("Enter");
    assert!(screen.status_bar.pending.is_empty());
    assert_eq!(screen.summary.unwrap().header.refresh, "10s");
    assert_eq!(s.desktop.settings().refresh, "10s");
}

#[tokio::test(flavor = "multi_thread")]
async fn escape_cancels_and_a_countdown_ends_by_itself_after_three_seconds() {
    let s = typical().await;
    s.desktop.key("s");
    let screen = s.desktop.key("Escape");
    assert!(screen.status_bar.pending.is_empty());
    assert_eq!(screen.status_bar.tone, Tone::Warn);
    assert_eq!(screen.status_bar.text, "switch cancelled");
    assert_eq!(s.desktop.settings().sort, "last seen");

    // Two switches together; the pump applies both when the clock passes 3 s.
    s.desktop.key("s");
    let screen = s.desktop.key("n");
    assert_eq!(screen.status_bar.pending.len(), 2);
    let before = s.pushed.count();
    s.clock.advance(Duration::from_secs(3));
    let screen = s
        .pushed
        .until(before, |sc| sc.status_bar.pending.is_empty())
        .await;
    assert_eq!(s.desktop.settings().sort, "connections");
    assert_eq!(s.desktop.settings().names, "addresses");
    assert!(
        screen
            .status_bar
            .message
            .as_ref()
            .is_some_and(|m| m.text.contains(scribe_ui_core::JOIN)),
        "applied together, said together: {:?}",
        screen.status_bar.message
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mode_switch_reaches_the_daemon() {
    let s = typical().await;
    // The chooser, then Option/Alt+A as keys.ts names it.
    s.desktop.key("m");
    s.desktop.key("Alt+a");
    s.desktop.key("Enter");
    let screen = s
        .pushed
        .wait(0, Some(&s.clock), |sc| {
            sc.status_bar
                .message
                .as_ref()
                .is_some_and(|m| m.text.contains("SetMode"))
        })
        .await;
    assert_eq!(
        screen.status_bar.message.unwrap().text,
        "mode: caution → alert (SetMode, audited)"
    );
    assert_eq!(s.server.scenario().status.mode, "alert");
    s.pushed
        .wait(0, Some(&s.clock), |sc| {
            sc.summary
                .as_ref()
                .is_some_and(|m| m.header.mode == "alert")
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn page_keys_rows_and_clicks_drive_the_page() {
    let s = typical().await;
    let screen = s.desktop.set_rows(3);
    assert_eq!(hosts(&screen).rows.len(), 3);
    let screen = s.desktop.click_row(1);
    assert_eq!(hosts(&screen).selected, 1);
    let screen = s.desktop.key("ArrowDown");
    assert_eq!(hosts(&screen).selected, 2);
    // A click on the selected row opens it, as Enter does: a drawer beside the list.
    let screen = s.desktop.click_row(2);
    assert!(hosts(&screen).detail.is_some(), "{:?}", screen.page);
    let screen = s.desktop.key("Escape");
    assert!(hosts(&screen).detail.is_none());

    // Scrolled: another row on top, the selection stays; no further than the last row.
    let total = hosts(&screen).total.unwrap();
    let screen = s.desktop.scroll_hosts(1);
    assert_eq!((hosts(&screen).first, hosts(&screen).selected), (1, 2));
    let screen = s.desktop.scroll_hosts(u64::MAX);
    assert_eq!(hosts(&screen).first, total - 3);

    // Digits open pages (1 Keys, 2 Overview, 3 Hosts, 4 Alerts); ? the keys; unknown keys
    // change nothing.
    let screen = s.desktop.key("4");
    assert!(matches!(screen.page, PageView::Alerts(_)));
    let screen = s.desktop.key("?");
    assert!(matches!(screen.page, PageView::Keys(_)));
    let settings_key = screen
        .tabs
        .iter()
        .find(|t| t.label == "Settings")
        .unwrap()
        .key
        .clone();
    let screen = s.desktop.key(&settings_key);
    assert!(matches!(screen.page, PageView::Settings(_)));
    let screen = s.desktop.key("Shift");
    assert!(matches!(screen.page, PageView::Settings(_)));
    let screen = s.desktop.key("q");
    assert!(
        matches!(screen.page, PageView::Settings(_)),
        "q doesn't quit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_streamed_alert_is_pushed() {
    let s = typical().await;
    s.desktop.key("4");
    tokio::time::timeout(WAIT, async {
        while s.server.watchers() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let before = s.pushed.count();
    s.server.raise(pb::Alert {
        id: 3,
        dst: "203.0.113.5:443".into(),
        host: Some("new.example.net".into()),
        reason: "unlisted_host".into(),
        ..Default::default()
    });
    let screen = s
        .pushed
        .wait(before, Some(&s.clock), |sc| match &sc.page {
            PageView::Alerts(a) => a.rows.iter().any(|r| r.id == 3),
            _ => false,
        })
        .await;
    match screen.page {
        PageView::Alerts(a) => assert_eq!(a.rows[0].host, "new.example.net"),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn export_is_written_by_the_app_to_the_chosen_path() {
    let s = typical().await;
    let path = s._dir.path().join("export.json");
    s.desktop.export(path.clone());
    let screen = s
        .pushed
        .wait(0, Some(&s.clock), |sc| {
            sc.status_bar
                .message
                .as_ref()
                .is_some_and(|m| m.text.contains("export"))
        })
        .await;
    let text = std::fs::read_to_string(&path).expect("written");
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(json["hosts"].is_array(), "{json}");
    assert!(screen.status_bar.message.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn links_open_an_alert_or_a_host_and_anything_else_changes_nothing() {
    let s = typical().await;
    let screen = s.desktop.open_link("scribe://alert/1");
    let PageView::Alerts(page) = &screen.page else {
        panic!("{:?}", screen.page)
    };
    assert_eq!(page.rows[page.selected.unwrap()].id, 1);
    let after = s.pushed.count();
    let screen = s.desktop.open_link("scribe://host/PLAIN.example.com/");
    let page = hosts(&screen);
    assert_eq!(
        page.detail.as_ref().map(|d| d.name.as_str()),
        Some("plain.example.com")
    );
    let selected = page.rows.iter().flatten().find(|r| r.selected);
    assert_eq!(
        selected.map(|r| r.name.as_str()),
        Some("plain.example.com"),
        "the list selects the linked host"
    );
    // The drawer's chart comes after the link: wait for it, so nothing changes under the checks.
    s.pushed
        .wait(after, Some(&s.clock), |sc| {
            matches!(&sc.page, PageView::Hosts(p) if p.detail.as_ref().is_some_and(|d| d.chart.is_some()))
        })
        .await;
    let before = serde_json::to_value(s.desktop.screen().page).unwrap();
    for bad in [
        "https://example.com/",
        "scribe://alert/1?x=2",
        "scribe://settings/reset",
        "scribe://host/a%2Fb",
    ] {
        let screen = s.desktop.open_link(bad);
        assert_eq!(
            serde_json::to_value(&screen.page).unwrap(),
            before,
            "{bad} changed the page"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tray_pause_button_hibernates_scribed_for_an_hour() {
    let s = typical().await;
    let after = s.pushed.count();
    s.desktop.control("pause_hour");
    let screen = s
        .pushed
        .wait(after, Some(&s.clock), |sc| sc.tray.hibernating)
        .await;
    assert_eq!(screen.tray.state, "hibernating");
    assert_eq!(
        s.server.scenario().status.run_state,
        "hibernating",
        "the mock was asked to hibernate"
    );
    // An unknown button name does nothing.
    let screen = s.desktop.control("format_disk");
    assert!(screen.tray.hibernating);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_live_view_shows_the_mocks_traffic_and_a_header_click_sorts() {
    let s = typical().await;
    // `d` per second; the mock moves its counters on while the session polls it.
    s.desktop.key("d");
    let screen = s.desktop.key("Enter");
    assert!(hosts(&screen).per_second);
    let after = s.pushed.count();
    let live = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            s.server.step();
            matches!(&screen.page, PageView::Hosts(h) if h.rows.iter().flatten().any(|r| {
                r.conns_rate != "—" && r.conns_rate != "0.0" && !r.trend_values.is_empty()
            }))
        })
        .await;
    let summary = live.summary.as_ref().unwrap();
    assert!(summary.flows.new_trend_values.len() > 1);
    assert_eq!(hosts(&live).columns[2].label, "conns/s");

    // A click on the conns header sorts by connections, most first; again, fewest first.
    let screen = s.desktop.sort("connections");
    let conns = &hosts(&screen).columns[2];
    assert_eq!(
        (conns.label.as_str(), conns.sorted.as_deref()),
        ("conns/s▼", Some("desc"))
    );
    let screen = s.desktop.sort("connections");
    assert_eq!(hosts(&screen).columns[2].sorted.as_deref(), Some("asc"));
    assert!(s.desktop.settings().reverse);
    let screen = s.desktop.sort("security");
    assert_eq!(
        hosts(&screen).columns[2].sorted.as_deref(),
        Some("asc"),
        "not a sort value: nothing changes"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_programs_hosts_open_under_it_and_hosts_fold_by_domain_over_the_mock() {
    let s = typical().await;
    // Programs: firefox's hosts come from the mock's ListHosts(process).
    let screen = s.desktop.key("5");
    let after = s.pushed.count();
    let firefox = "/usr/lib/firefox/firefox";
    let mut screen = if matches!(&screen.page, PageView::Programs(p) if !p.rows.is_empty()) {
        screen
    } else {
        s.pushed
            .wait(
                after,
                Some(&s.clock),
                |screen| matches!(&screen.page, PageView::Programs(p) if !p.rows.is_empty()),
            )
            .await
    };
    for _ in 0..10 {
        let PageView::Programs(p) = &screen.page else {
            panic!("not Programs")
        };
        if p.rows.iter().any(|r| r.selected && r.path == firefox) {
            break;
        }
        screen = s.desktop.key("ArrowDown");
    }
    s.desktop.key("ArrowRight");
    let after = s.pushed.count();
    let opened = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            matches!(&screen.page, PageView::Programs(p)
                if p.rows.iter().any(|r| r.path == firefox && r.tree.len() == 2))
        })
        .await;
    let PageView::Programs(p) = &opened.page else {
        panic!()
    };
    let row = p.rows.iter().find(|r| r.path == firefox).unwrap();
    assert!(row.open && !row.tree_loading);
    let screen = s.desktop.key("ArrowLeft");
    let PageView::Programs(p) = &screen.page else {
        panic!()
    };
    assert!(p.rows.iter().all(|r| !r.open));

    // Hosts by domain: one read, example.com's three hosts folded.
    s.desktop.key("3");
    s.desktop.key("g");
    s.desktop.key("Enter");
    let after = s.pushed.count();
    let folded = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            matches!(&screen.page, PageView::Hosts(h)
                if h.domains && h.rows.iter().flatten().any(|r| r.group == Some(3)))
        })
        .await;
    assert!(hosts(&folded)
        .footer
        .contains("by domain (g: back to single hosts)"));
}

fn kperf(s: &Screen) -> &scribe_ui_core::kperf::KperfPage {
    match &s.page {
        PageView::Kperf(k) => k,
        other => panic!("not the kperf page: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_kperf_page_follows_the_mocks_live_view_and_lists_its_captures() {
    let s = session("kperf").await;
    let tab = s
        .desktop
        .screen()
        .tabs
        .iter()
        .find(|t| t.label.eq_ignore_ascii_case("kperf"))
        .map(|t| t.key.clone())
        .expect("a kperf tab");
    let after = s.pushed.count();
    s.desktop.key(&tab);
    // The summary frame comes over WatchModule, the captures over ListCaptures.
    let screen = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            matches!(&screen.page, PageView::Kperf(k)
                if !k.panel.groups.is_empty() && !k.captures.is_empty())
        })
        .await;
    let page = kperf(&screen);
    assert_eq!(page.captures.len(), 2);
    assert!(page.panel.summary);

    // A click on Network follows its view instead: its series come with trend lines as the mock
    // sends frame after frame.
    let net = page.sections.iter().find(|r| r.id == "net").unwrap().index;
    let after = s.pushed.count();
    s.desktop.click_row(net);
    let screen = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            matches!(&screen.page, PageView::Kperf(k) if k.panel.groups.iter().any(|g| {
                g.id == "traffic" && g.items.iter().any(|i| i.trend_values.len() > 1)
            }))
        })
        .await;
    assert!(kperf(&screen).panel.title.contains("Network"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_quality_columns_come_from_the_mocks_stored_times() {
    let s = session("kperf").await;
    s.desktop.key("v");
    s.desktop.key("v");
    s.desktop.key("Enter");
    let after = s.pushed.count();
    let screen = s
        .pushed
        .wait(after, Some(&s.clock), |screen| {
            matches!(&screen.page, PageView::Hosts(h) if h.rows.iter().flatten().any(|r| {
                r.name == "api.example.com" && r.cells.get(1).is_some_and(|c| c == "21 ms")
            }))
        })
        .await;
    assert_eq!(hosts(&screen).columns[2].id, "handshake");
}
