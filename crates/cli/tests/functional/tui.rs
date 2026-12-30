//! `scribe tui` drawn on ratatui's `TestBackend` (ui-spec 7): every page of every mock scenario
//! compared with the expected screens in `testdata/ui/tui/`, small and ASCII terminals, colours
//! and `NO_COLOR`, keys and clicks, the remembered view settings.
//!
//! The expected screens are generated: `scripts/gen-tui-screens.sh` (this test with
//! `SCRIBE_WRITE_SCREENS=1`) writes them; never edit them by hand.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use ratatui::Terminal;
use scribe_cli::tui::draw::{self, Areas, Click, Look};
use scribe_cli::tui::input::{self, Input};
use scribe_cli::tui::prefs;
use scribe_core::Clock;
use scribe_test_support::mock_api::Scenario;
use scribe_test_support::FakeClock;
use scribe_ui_core::access::Access;
use scribe_ui_core::replay::Daemon;
use scribe_ui_core::settings::ViewSettings;
use scribe_ui_core::ui::{Flavor, Key, Page, Ui};

const SCENARIOS: [&str; 10] = [
    "typical",
    "alert-burst",
    "daemon-down",
    "daemon-restart",
    "degraded-drops",
    "empty-first-launch",
    "hibernating",
    "many-hosts",
    "module-failed",
    "version-mismatch",
];

/// The time the scenarios' last host was seen (2023-11-15T09:00:00Z).
const SCENARIO_NOW: u64 = 1_700_038_800;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn screens_dir() -> PathBuf {
    repo().join("testdata/ui/tui")
}

fn daemon(scenario: &Scenario) -> Daemon {
    Daemon {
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
    }
}

/// A terminal `Ui` for scenario `name` at the scenarios' time.
struct Shot {
    ui: Ui,
    daemon: Daemon,
    clock: FakeClock,
    width: u16,
    height: u16,
    look: Look,
}

impl Shot {
    fn new(name: &str) -> Self {
        Self::sized(name, 100, 30)
    }

    fn sized(name: &str, width: u16, height: u16) -> Self {
        let scenario = Scenario::named(&repo(), name).unwrap();
        let clock = FakeClock::at_unix(SCENARIO_NOW);
        let mut ui = Ui::new(
            Flavor::Terminal,
            Arc::new(clock.clone()),
            ViewSettings::default(),
            Access::Allowed,
        );
        let daemon = daemon(&scenario);
        daemon.connect(&mut ui, clock.now());
        let mut shot = Self {
            ui,
            daemon,
            clock,
            width,
            height,
            look: Look::default(),
        };
        // The first draw says how many rows fit; their hosts are read, then drawn.
        let (_, areas) = shot.draw();
        let reads = shot.ui.set_rows(areas.list_rows.max(1));
        shot.serve(reads);
        shot
    }

    fn now(&self) -> SystemTime {
        self.clock.now()
    }

    fn serve(&mut self, reads: Vec<scribe_ui_core::driver::Request>) {
        let now = self.now();
        self.daemon.serve(&mut self.ui, reads, now);
    }

    fn key(&mut self, key: Key) {
        let reads = self.ui.key(key);
        self.serve(reads);
    }

    /// scribed's answer to the cleanup asked for: `count` records of `kind`, `kept` held by rules.
    fn counted(&mut self, kind: &str, count: u64, kept: u64) {
        use scribe_api::pb;
        use scribe_ui_core::action::{Effect, Outcome};
        let (cleanup, _) = self.ui.model.cleanup.clone().expect("a cleanup is open");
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
        let reads = self
            .ui
            .event(scribe_ui_core::data::Event::Done(Box::new(Outcome {
                message: scribe_ui_core::Message::info("clean up: counted"),
                effect: Effect {
                    preview: Some((cleanup, reply)),
                    ..Default::default()
                },
            })));
        self.serve(reads);
    }

    /// Moves the Programs cursor onto `path`.
    fn select_program(&mut self, path: &str) {
        self.key(Key::Home);
        for _ in 0..20 {
            if let scribe_ui_core::view::PageView::Programs(p) = self.ui.screen().page {
                if p.rows.iter().any(|r| r.selected && r.path == path) {
                    return;
                }
            }
            self.key(Key::Down);
        }
        panic!("no program {path}");
    }

    /// Moves the Hosts cursor onto the row whose name (as drawn) holds `text`.
    fn select_row_containing(&mut self, text: &str) {
        self.key(Key::Home);
        for _ in 0..20 {
            if let scribe_ui_core::view::PageView::Hosts(p) = self.ui.screen().page {
                let on = p.rows.iter().flatten().any(|r| {
                    r.selected && format!("{} ({})", r.name, r.group.unwrap_or(0)).contains(text)
                });
                if on {
                    return;
                }
            }
            self.key(Key::Down);
        }
        panic!("no row {text}");
    }

    fn go(&mut self, page: Page) {
        let reads = self.ui.go(page);
        self.serve(reads);
    }

    fn draw(&mut self) -> (Buffer, Areas) {
        let mut terminal = Terminal::new(TestBackend::new(self.width, self.height)).unwrap();
        let view = self.ui.screen();
        let mut areas = Areas::default();
        terminal
            .draw(|f| areas = draw::draw(f, &view, self.look))
            .unwrap();
        (terminal.backend().buffer().clone(), areas)
    }

    fn text(&mut self) -> String {
        text_of(&self.draw().0)
    }

    /// The refresh after `secs`: a status, then the page read again, as the driver does.
    fn poll(&mut self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
        let status = self.daemon.status.clone();
        let reads = self.ui.event(scribe_ui_core::data::Event::Status(
            Box::new(status),
            self.now(),
        ));
        self.serve(reads);
    }

    /// Made-up traffic: hosts and programs get connections and bytes, new/s moves; `steps`
    /// refreshes of two seconds each (ui-spec 2.6, the live view).
    fn traffic(&mut self, steps: u64) {
        for step in 1..=steps {
            self.clock.advance(Duration::from_secs(2));
            let now_ms = self
                .now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            for (i, h) in self.daemon.hosts.iter_mut().enumerate() {
                let i = i as u64;
                if (step + i).is_multiple_of(2) {
                    h.conn_count += 1 + (step * (i + 1)) % 5;
                    h.bytes_out += 700 * (i + 1) * step;
                    h.last_seen_ms = now_ms;
                }
            }
            for (i, p) in self.daemon.processes.iter_mut().enumerate() {
                if !(step + i as u64).is_multiple_of(3) {
                    p.conns += 1 + step % 3;
                    p.bytes_out += 1000 * step;
                    p.last_seen_ms = now_ms;
                }
            }
            if let Some(c) = self.daemon.status.counters.as_mut() {
                c.flows_per_s = (step % 4) as f64 + 0.5;
                c.flows += 10;
            }
            self.poll(0);
        }
    }
}

/// The buffer as lines of text, trailing spaces dropped.
fn text_of(buffer: &Buffer) -> String {
    let area = buffer.area;
    let mut out = String::new();
    for y in 0..area.height {
        let mut line = String::new();
        for x in 0..area.width {
            line.push_str(buffer[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Every expected screen: (file name, text).
fn every_screen() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in SCENARIOS {
        let mut shot = Shot::new(name);
        for (i, page) in shot.ui.pages().into_iter().enumerate() {
            shot.go(page.clone());
            let label = match &page {
                Page::Module(id) => id.clone(),
                other => format!("{other:?}").to_lowercase(),
            };
            out.push((format!("{name}-{}-{label}.txt", i + 1), shot.text()));
        }
    }
    // Sizes and looks (ui-spec 3).
    out.push((
        "typical-narrow-72x30.txt".into(),
        Shot::sized("typical", 72, 30).text(),
    ));
    out.push((
        "typical-short-100x20.txt".into(),
        Shot::sized("typical", 100, 20).text(),
    ));
    let mut ascii = Shot::new("typical");
    ascii.look.ascii = true;
    ascii.key(Key::Enter);
    out.push(("typical-ascii-detail.txt".into(), ascii.text()));
    let mut detail = Shot::new("typical");
    detail.key(Key::Down);
    detail.key(Key::Enter);
    out.push(("typical-host-detail.txt".into(), detail.text()));
    let mut countdown = Shot::new("typical");
    countdown.key(Key::Char('m'));
    countdown.key(Key::Char('a'));
    countdown.key(Key::Char('i'));
    out.push(("typical-countdown.txt".into(), countdown.text()));
    let mut chooser = Shot::new("typical");
    chooser.key(Key::Char('m'));
    out.push(("typical-mode-chooser.txt".into(), chooser.text()));
    let mut search = Shot::new("many-hosts");
    search.key(Key::Char('/'));
    for c in "cdn".chars() {
        search.key(Key::Char(c));
    }
    out.push(("many-hosts-search-typing.txt".into(), search.text()));
    out.extend(narrowed_screens());
    out.extend(showcase_shots().into_iter().map(|(name, mut shot)| {
        let text = shot.text();
        (format!("showcase-{name}.txt"), text)
    }));
    // The live view (ui-spec 2.6 tier A).
    out.extend(live_screens());
    // The kperf page and the column sets (phase 16 step 6).
    out.extend(kperf_screens());
    out
}

/// `scribe tui` on the showcase scenario, as the readme and docs/tui.md show it
/// (scripts/gen-readme-screenshots.sh).
fn showcase_shots() -> Vec<(&'static str, Shot)> {
    let new = || Shot::sized("showcase", 120, 34);
    let hosts = new();
    let mut filtered = new();
    filtered.key(Key::Char('f'));
    filtered.key(Key::Char('t'));
    filtered.key(Key::Char('g'));
    let mut programs = new();
    programs.go(Page::Programs);
    programs.select_program("/usr/lib/firefox/firefox");
    programs.key(Key::Right);
    let mut alert = new();
    alert.go(Page::Alerts);
    alert.key(Key::Down);
    alert.key(Key::Char('D'));
    let mut cleanup = new();
    cleanup.key(Key::Char('C'));
    cleanup.counted("flow", 48_210, 1_904);
    let mut kperf = new();
    kperf.go(Page::Module("kperf".into()));
    vec![
        ("hosts", hosts),
        ("filtered", filtered),
        ("programs", programs),
        ("alert", alert),
        ("cleanup", cleanup),
        ("kperf", kperf),
    ]
}

/// The line of filters above the lists and the cleanup panels, small terminals too.
fn narrowed_screens() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (file, width, ascii) in [
        ("typical-filters.txt", 100, false),
        ("typical-filters-narrow-40x30.txt", 40, false),
        ("typical-filters-ascii.txt", 100, true),
    ] {
        let mut shot = Shot::sized("typical", width, 30);
        shot.look.ascii = ascii;
        shot.key(Key::Char('f'));
        shot.key(Key::Char('t'));
        shot.key(Key::Char('/'));
        shot.key(Key::Char('d'));
        shot.key(Key::Enter);
        out.push((file.into(), shot.text()));
    }
    for (file, page, kind, count, width, height) in [
        (
            "typical-cleanup-history.txt",
            Page::Hosts,
            "flow",
            86_503,
            100,
            30,
        ),
        (
            "typical-cleanup-alerts.txt",
            Page::Alerts,
            "alert",
            140,
            100,
            30,
        ),
        (
            "typical-cleanup-narrow-72x20.txt",
            Page::Hosts,
            "flow",
            0,
            72,
            20,
        ),
    ] {
        let mut shot = Shot::sized("typical", width, height);
        shot.go(page);
        shot.key(Key::Char('C'));
        shot.counted(kind, count, 12);
        out.push((file.into(), shot.text()));
    }
    let mut picked = Shot::new("typical");
    picked.daemon.status.mode = "alert".into();
    picked.poll(2);
    picked.key(Key::Char('m'));
    out.push(("typical-mode-picked.txt".into(), picked.text()));
    out
}

/// The kperf page: the summary, a section live, a section that is off, small and ASCII
/// terminals; the security and quality column sets of the host and program lists (`v`).
fn kperf_screens() -> Vec<(String, String)> {
    let kperf = || Page::Module("kperf".into());
    let mut out = Vec::new();
    for (file, width, height, ascii) in [
        ("kperf-summary.txt", 100, 30, false),
        ("kperf-summary-narrow-72x30.txt", 72, 30, false),
        ("kperf-summary-ascii.txt", 100, 30, true),
    ] {
        let mut shot = Shot::sized("kperf", width, height);
        shot.look.ascii = ascii;
        shot.go(kperf());
        out.push((file.into(), shot.text()));
    }
    for (file, width, height, downs) in [
        ("kperf-net.txt", 100, 30, 6),
        ("kperf-net-short-100x20.txt", 100, 20, 6),
        ("kperf-net-narrow-72x30.txt", 72, 30, 6),
        ("kperf-off.txt", 100, 30, 3),
    ] {
        let mut shot = Shot::sized("kperf", width, height);
        shot.go(kperf());
        for _ in 0..downs {
            shot.key(Key::Down);
        }
        out.push((file.into(), shot.text()));
    }
    for (file, scenario, page, presses, width) in [
        (
            "typical-columns-security.txt",
            "typical",
            Page::Hosts,
            1,
            100,
        ),
        (
            "typical-programs-security.txt",
            "typical",
            Page::Programs,
            1,
            100,
        ),
        ("kperf-hosts-quality.txt", "kperf", Page::Hosts, 2, 100),
        (
            "kperf-hosts-quality-narrow-72x30.txt",
            "kperf",
            Page::Hosts,
            2,
            72,
        ),
        (
            "kperf-programs-quality.txt",
            "kperf",
            Page::Programs,
            2,
            100,
        ),
    ] {
        let mut shot = Shot::sized(scenario, width, 30);
        shot.go(page.clone());
        for _ in 0..presses {
            shot.key(Key::Char('v'));
        }
        shot.key(Key::Enter);
        if page == Page::Programs {
            shot.select_program("/usr/lib/firefox/firefox");
            shot.key(Key::Right);
        }
        out.push((file.into(), shot.text()));
    }
    out
}

/// Live view screens: totals with trend lines, per-second rates, active only, a reversed sort,
/// followed and marked rows with the confirmation, the program list, small and ASCII terminals.
fn live_screens() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut totals = Shot::new("typical");
    totals.traffic(8);
    out.push(("typical-live-totals.txt".into(), totals.text()));
    totals.key(Key::Char('d'));
    totals.key(Key::Enter);
    out.push(("typical-live-per-second.txt".into(), totals.text()));
    totals.key(Key::Char('x'));
    out.push(("typical-live-active.txt".into(), totals.text()));
    // Programs are read on their page only: their rates and trends start there.
    totals.go(Page::Programs);
    totals.traffic(3);
    out.push(("typical-live-programs.txt".into(), totals.text()));

    let mut sorted = Shot::new("typical");
    sorted.key(Key::Char('>'));
    sorted.key(Key::Char('r'));
    out.push(("typical-sort-reversed.txt".into(), sorted.text()));

    let mut marks = Shot::new("typical");
    marks.key(Key::Char(' '));
    marks.key(Key::Char(' '));
    marks.key(Key::Char('b'));
    out.push(("typical-marks-confirm.txt".into(), marks.text()));

    let mut narrow = Shot::sized("typical", 72, 30);
    narrow.traffic(4);
    narrow.key(Key::Char('d'));
    narrow.key(Key::Enter);
    out.push(("typical-live-narrow-72x30.txt".into(), narrow.text()));
    let mut short = Shot::sized("typical", 100, 20);
    short.traffic(4);
    out.push(("typical-live-short-100x20.txt".into(), short.text()));
    let mut ascii = Shot::new("typical");
    ascii.look.ascii = true;
    ascii.traffic(6);
    ascii.key(Key::Char('>'));
    out.push(("typical-live-ascii.txt".into(), ascii.text()));
    out.extend(tree_screens());
    out
}

/// Live view tier B (step 5c): a program's hosts in place, hosts folded by domain.
fn tree_screens() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (file, width, height, ascii) in [
        ("typical-tree.txt", 100, 30, false),
        ("typical-tree-narrow-72x30.txt", 72, 30, false),
        ("typical-tree-ascii.txt", 100, 30, true),
    ] {
        let mut tree = Shot::sized("typical", width, height);
        tree.look.ascii = ascii;
        tree.go(Page::Programs);
        tree.select_program("/usr/lib/firefox/firefox");
        tree.key(Key::Right);
        tree.key(Key::Right);
        out.push((file.into(), tree.text()));
    }
    // An alert's details; a long path wraps in a narrow terminal.
    for (file, width) in [
        ("typical-alert-detail.txt", 100),
        ("typical-alert-detail-narrow-40x30.txt", 40),
    ] {
        let mut detail = Shot::sized("typical", width, 30);
        detail.key(Key::Char('3'));
        detail.key(Key::Char('D'));
        out.push((file.into(), detail.text()));
    }
    for (file, width, height, ascii) in [
        ("typical-domains.txt", 100, 30, false),
        ("typical-domains-narrow-72x30.txt", 72, 30, false),
        ("typical-domains-ascii.txt", 100, 30, true),
    ] {
        let mut domains = Shot::sized("typical", width, height);
        domains.look.ascii = ascii;
        domains.key(Key::Char('g'));
        domains.select_row_containing("example.com (3)");
        domains.key(Key::Right);
        out.push((file.into(), domains.text()));
    }
    out
}

#[test]
fn every_screen_matches_the_expected_one() {
    let dir = screens_dir();
    let screens = every_screen();
    if std::env::var_os("SCRIBE_WRITE_SCREENS").is_some_and(|v| v == "1") {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in &screens {
            std::fs::write(dir.join(file), text).unwrap();
        }
        return;
    }
    let mut wrong = Vec::new();
    for (file, text) in &screens {
        let expected = std::fs::read_to_string(dir.join(file)).unwrap_or_default();
        if expected.replace("\r\n", "\n") != *text {
            wrong.push(format!("{file}:\n{text}"));
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    on_disk.retain(|f| !screens.iter().any(|(s, _)| s == f));
    assert!(
        wrong.is_empty() && on_disk.is_empty(),
        "{} screens differ from testdata/ui/tui/ and {:?} are left over; run \
         scripts/gen-tui-screens.sh if the change is intended.\n\n{}",
        wrong.len(),
        on_disk,
        wrong.join("\n")
    );
}

#[test]
fn the_typical_screen_has_its_parts_where_the_mockup_has_them() {
    let mut shot = Shot::new("typical");
    let text = shot.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 30);
    assert!(
        lines[0].starts_with("scribe 0.1.0 - 09:00:00 up 1d 0:00, ● running, mode caution"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("Flows:  18,342 total"), "{}", lines[1]);
    assert!(
        lines[5].starts_with(" 1 Keys  2 Hosts  3 Alerts  4 Programs  5 Url"),
        "{}",
        lines[5]
    );
    assert!(lines[6].starts_with("────"));
    // The chart above the list: the selected row's part of the last 24 hours.
    assert!(
        lines[7].contains("api.example.com  1,532 of 1,550 connections in 24 h"),
        "{}",
        lines[7]
    );
    assert!(lines[11].starts_with(" 24 h ago"), "{}", lines[11]);
    assert!(lines[11].contains("█ 300+"), "legend: {}", lines[11]);
    assert!(lines[12].starts_with(" host"), "{}", lines[12]);
    assert!(lines[12].contains("last 24 h"), "{}", lines[12]);
    assert!(
        lines[13].starts_with(" api.example.com") && lines[13].contains("······▒▒▒▓▓█"),
        "{}",
        lines[13]
    );
    assert!(lines[27].starts_with("────"));
    assert!(
        lines[28].starts_with(" ! sink_spooling"),
        "critical first: {}",
        lines[28]
    );
    assert!(
        lines[28].ends_with("connected · /var/run/scribe/api.sock"),
        "{}",
        lines[28]
    );
    assert!(
        lines[29].starts_with("1Keys   2Hosts  3Alerts"),
        "{}",
        lines[29]
    );
    assert!(lines[29].contains("qQuit"), "{}", lines[29]);
    assert!(
        lines[26].contains("5 hosts · sorted by last seen (s < > r)"),
        "{}",
        lines[26]
    );
}

#[test]
fn small_terminals_drop_columns_and_shrink_the_summary() {
    let mut narrow = Shot::sized("typical", 72, 30);
    let text = narrow.text();
    assert!(!text.contains("flags"), "{text}");
    assert!(text.lines().all(|l| l.chars().count() <= 72));
    let mut short = Shot::sized("typical", 100, 20);
    let text = short.text();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[1].starts_with("Flows:  18,342 total, 2.4 new/s  Hosts: 5 total"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with(" 1 Keys"),
        "two summary lines: {}",
        lines[2]
    );
    // Rows that fit follow the height.
    let (_, tall) = Shot::sized("many-hosts", 100, 40).draw();
    let (_, low) = Shot::sized("many-hosts", 100, 20).draw();
    // The tall one has the 24-hour chart above its list, the low one doesn't.
    assert_eq!(tall.list_rows, 40 - 5 - 2 - 3 - 3 - 5);
    assert_eq!(low.list_rows, 20 - 2 - 2 - 3 - 3);
    // Tiny terminals draw what fits without panicking.
    for (w, h) in [(1, 1), (10, 3), (20, 8), (40, 12)] {
        Shot::sized("typical", w, h).draw();
    }
}

#[test]
fn ascii_leaves_only_ascii() {
    let mut shot = Shot::new("typical");
    shot.look.ascii = true;
    shot.key(Key::Char('m'));
    for page in shot.ui.pages() {
        shot.go(page);
        let text = shot.text();
        assert!(text.is_ascii(), "{text}");
    }
    shot.go(Page::Hosts);
    shot.key(Key::Enter);
    let text = shot.text();
    assert!(text.is_ascii(), "{text}");
}

fn colours(buffer: &Buffer) -> Vec<Color> {
    buffer
        .content
        .iter()
        .flat_map(|c| [c.fg, c.bg])
        .filter(|c| *c != Color::Reset)
        .collect()
}

#[test]
fn no_color_draws_without_colours_and_critical_items_are_red() {
    let mut shot = Shot::new("degraded-drops");
    let (buffer, _) = shot.draw();
    let text = text_of(&buffer);
    let status_y = 28;
    assert!(
        text.lines().nth(status_y).unwrap().contains("! drops"),
        "{text}"
    );
    assert_eq!(buffer[(2, status_y as u16)].fg, Color::Red);
    let dropped = text.lines().nth(1).unwrap().find("1,532").unwrap();
    assert_eq!(buffer[(dropped as u16, 1)].fg, Color::Red);

    shot.look = Look::from_env(Some(std::ffi::OsStr::new("1")), false);
    let (buffer, _) = shot.draw();
    assert!(colours(&buffer).is_empty(), "{:?}", colours(&buffer));
    assert_eq!(text_of(&buffer), text, "the same text without colours");
    assert!(Look::from_env(Some(std::ffi::OsStr::new("")), false).color);
    assert!(Look::from_env(None, false).color);
}

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

#[test]
fn terminal_keys_become_ui_keys() {
    let areas = Areas::default();
    assert_eq!(
        input::read(&key(KeyCode::Char('m')), &areas),
        Some(Input::Key(Key::Char('m')))
    );
    assert_eq!(
        input::read(&key(KeyCode::Enter), &areas),
        Some(Input::Key(Key::Enter))
    );
    assert_eq!(
        input::read(&key(KeyCode::F(1)), &areas),
        Some(Input::Key(Key::F1))
    );
    assert_eq!(
        input::read(&key(KeyCode::PageDown), &areas),
        Some(Input::Key(Key::PageDown))
    );
    assert_eq!(
        input::read(&key(KeyCode::Right), &areas),
        Some(Input::Key(Key::Right))
    );
    assert_eq!(
        input::read(&key(KeyCode::Left), &areas),
        Some(Input::Key(Key::Left))
    );
    assert_eq!(input::read(&key(KeyCode::F(5)), &areas), None);
    let alt = |c| Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::ALT));
    assert_eq!(
        input::read(&alt('a'), &areas),
        Some(Input::Key(Key::Alt('a')))
    );
    assert_eq!(
        input::read(&alt('L'), &areas),
        Some(Input::Key(Key::Alt('l')))
    );
    assert_eq!(input::read(&alt('1'), &areas), None);
    let ctrl_c = Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert_eq!(input::read(&ctrl_c, &areas), Some(Input::Quit));
    let mut release = KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE);
    release.kind = KeyEventKind::Release;
    assert_eq!(
        input::read(&Event::Key(release), &areas),
        None,
        "Windows sends releases"
    );
    assert_eq!(
        input::read(&Event::Resize(80, 24), &areas),
        Some(Input::Redraw)
    );
}

fn click(x: u16, y: u16) -> Event {
    Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: x,
        row: y,
        modifiers: KeyModifiers::NONE,
    })
}

#[test]
fn clicks_on_tabs_keys_and_rows() {
    let mut shot = Shot::new("typical");
    let (buffer, areas) = shot.draw();
    let text = text_of(&buffer);
    let lines: Vec<&str> = text.lines().collect();
    // Tab "3 Alerts" on line 5.
    let x = lines[5].find("3 Alerts").unwrap() as u16;
    assert_eq!(areas.hit(x, 5), Some(Click::Key('3')));
    assert_eq!(
        input::read(&click(x, 5), &areas),
        Some(Input::Key(Key::Char('3')))
    );
    // "qQuit" on the key line.
    let q = lines[29].find("qQuit").unwrap() as u16;
    assert_eq!(areas.hit(q + 2, 29), Some(Click::Key('q')));
    // Host rows: the third row is index 2; a click selects, a second click opens.
    assert_eq!(areas.hit(10, 15), Some(Click::Row(2)));
    let reads = shot.ui.click_row(2);
    shot.serve(reads);
    let reads = shot.ui.click_row(2);
    shot.serve(reads);
    let text = shot.text();
    assert!(text.contains("Esc back"), "details open: {text}");
    assert_eq!(areas.hit(10, 2), None, "the summary is not clickable");
    let wheel = Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 0,
        row: 0,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(input::read(&wheel, &areas), Some(Input::Key(Key::Down)));
}

#[test]
fn the_key_line_cuts_no_module_name() {
    let mut shot = Shot::sized("typical", 200, 30);
    let mut module = shot.daemon.status.modules[0].clone();
    shot.daemon.status.modules = ["url", "encdns", "tlsproxy", "heartbeat", "kperf"]
        .iter()
        .map(|id| {
            module.id = (*id).into();
            module.clone()
        })
        .collect();
    shot.poll(2);
    let text = shot.text();
    let keys = text.lines().last().unwrap();
    assert!(keys.contains("7Proxy ") && !keys.contains('…'), "{keys}");
    assert!(text.contains("7 TLS proxy"), "the tab has the whole name");
}

#[test]
fn a_click_takes_one_filter_away_and_x_takes_all() {
    let mut shot = Shot::new("typical");
    shot.key(Key::Char('f'));
    shot.key(Key::Char('t'));
    let (buffer, areas) = shot.draw();
    let text = text_of(&buffer);
    let y = text.lines().position(|l| l.contains(" New ✕ ")).unwrap();
    let line = text.lines().nth(y).unwrap();
    assert!(
        line.contains("HTTPS ✕") && line.ends_with("X shows all"),
        "{line}"
    );
    let x = line.find("New").unwrap() as u16;
    let id = match input::read(&click(x, y as u16), &areas) {
        Some(Input::Id(id)) => id,
        other => panic!("{other:?}"),
    };
    let reads = shot.ui.click(&id);
    shot.serve(reads);
    assert_eq!(
        (
            shot.ui.settings().filter.as_str(),
            shot.ui.settings().conn_type.as_str()
        ),
        ("all", "https")
    );
    shot.key(Key::Char('X'));
    let text = shot.text();
    assert!(!text.contains('✕'), "the line goes with them: {text}");
    // The rows below it are still where a click finds them.
    shot.key(Key::Char('f'));
    let (buffer, areas) = shot.draw();
    let text = text_of(&buffer);
    let y = text
        .lines()
        .position(|l| l.starts_with(" docs.example.com"))
        .unwrap();
    assert!(matches!(areas.hit(3, y as u16), Some(Click::Row(_))));
}

/// The buffer as a page of HTML, for the readme's screenshots.
fn html_of(buffer: &Buffer) -> String {
    use ratatui::style::Modifier;
    use std::fmt::Write;
    let css = |c: Color, other: &str| match c {
        Color::Red => "#ff7b72".into(),
        Color::Green => "#7ee787".into(),
        Color::Yellow => "#e3b341".into(),
        Color::Cyan => "#56d4dd".into(),
        Color::Black => "#0d1117".into(),
        _ => other.to_owned(),
    };
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            let c = &buffer[(x, y)];
            let (mut fg, mut bg) = (css(c.fg, "#d5dae0"), css(c.bg, "transparent"));
            if c.modifier.contains(Modifier::REVERSED) {
                (fg, bg) = ("#0d1117".into(), css(c.fg, "#c9d1d9"));
            } else if c.modifier.contains(Modifier::DIM) {
                fg = "#8b949e".into();
            }
            let bold = if c.modifier.contains(Modifier::BOLD) {
                ";font-weight:700"
            } else {
                ""
            };
            let line = if c.modifier.contains(Modifier::UNDERLINED) {
                ";text-decoration:underline"
            } else {
                ""
            };
            let symbol = match c.symbol() {
                "&" => "&amp;",
                "<" => "&lt;",
                ">" => "&gt;",
                s => s,
            };
            write!(
                out,
                "<i style=\"left:{x}ch;top:calc({y}*var(--h));color:{fg};background:{bg}{bold}{line}\">{symbol}</i>"
            )
            .unwrap();
        }
    }
    format!(
        "<!doctype html><meta charset=utf-8><style>:root{{--h:18px}}body{{margin:0;background:#0d1117;\
         font:14px/18px Menlo,'DejaVu Sans Mono',monospace}}main{{position:relative;margin:14px;\
         width:{}ch;height:calc({}*var(--h))}}i{{position:absolute;width:1ch;height:var(--h);\
         font-style:normal;white-space:pre;overflow:hidden}}</style><main>{out}</main>",
        buffer.area.width, buffer.area.height
    )
}

/// What the readme's terminal screenshots show; `SCRIBE_README_HTML=<dir>` writes them as HTML
/// for scripts/gen-readme-screenshots.sh.
#[test]
fn the_showcase_shows_what_the_readme_says() {
    let dir = std::env::var_os("SCRIBE_README_HTML").map(PathBuf::from);
    let says = [
        ("hosts", "sync.example.net"),
        ("filtered", "New ✕"),
        ("programs", "└ www.example.com"),
        ("alert", "k3x9q7vz1p.example.net"),
        ("cleanup", "Deletes 48,210 records for good"),
        ("kperf", "How full?"),
    ];
    for ((name, mut shot), (said, part)) in showcase_shots().into_iter().zip(says) {
        assert_eq!(name, said);
        let (buffer, _) = shot.draw();
        let text = text_of(&buffer);
        assert!(text.contains(part), "{name}: {text}");
        let html = html_of(&buffer);
        assert!(html.contains("<i style="));
        if let Some(dir) = &dir {
            std::fs::write(dir.join(format!("{name}.html")), html).unwrap();
        }
    }
}

#[test]
fn view_settings_are_remembered_in_the_users_config_folder() {
    let p = prefs::path(
        Some("/x/cfg".into()),
        Some("/home/u".into()),
        Some("C:\\a".into()),
    );
    let q = prefs::path(None, Some("/home/u".into()), None);
    if cfg!(windows) {
        assert_eq!(
            p,
            Some(PathBuf::from("C:\\a").join("scribe").join("tui.toml"))
        );
        assert_eq!(q, None);
    } else {
        assert_eq!(p, Some(PathBuf::from("/x/cfg/scribe/tui.toml")));
        assert_eq!(q, Some(PathBuf::from("/home/u/.config/scribe/tui.toml")));
        assert_eq!(prefs::path(Some("".into()), None, None), None);
    }

    let dir = scribe_test_support::tempdir().unwrap();
    let file = dir.path().join("cfg/scribe/tui.toml");
    assert_eq!(
        prefs::load(Some(&file)),
        ViewSettings::default(),
        "no file yet"
    );
    let mut settings = ViewSettings {
        sort: "sent".into(),
        filter: "new".into(),
        refresh: "5s".into(),
        ..Default::default()
    };
    settings.freeze = "frozen".into();
    prefs::save(&file, &settings).unwrap();
    let back = prefs::load(Some(&file));
    assert_eq!(
        (
            back.sort.as_str(),
            back.filter.as_str(),
            back.refresh.as_str()
        ),
        ("sent", "new", "5s")
    );
    assert_eq!(back.freeze, "live", "a UI always starts live");
    std::fs::write(&file, "sort = 'sideways'\nrefresh = 3\n").unwrap();
    assert_eq!(
        prefs::load(Some(&file)),
        ViewSettings::default(),
        "bad values read as defaults"
    );
}

#[test]
fn a_page_switch_and_its_countdown_show_in_the_status_bar() {
    let mut shot = Shot::new("typical");
    shot.key(Key::Char('d'));
    let text = shot.text();
    let status = text.lines().nth(28).unwrap();
    assert!(
        status.contains("counters totals → per second in 3 ▮▮▮"),
        "{status}"
    );
    shot.clock.advance(Duration::from_millis(3100));
    let reads = shot.ui.tick();
    shot.serve(reads);
    let text = shot.text();
    assert!(
        text.lines()
            .nth(28)
            .unwrap()
            .contains("counters: totals → per second"),
        "{text}"
    );
}

#[test]
fn live_view_screens_fit_and_stay_ascii_with_ascii() {
    let screens = live_screens();
    for (file, text) in &screens {
        let width = if file.contains("72x") { 72 } else { 100 };
        assert!(
            text.lines().all(|l| l.chars().count() <= width),
            "{file}:\n{text}"
        );
    }
    let (_, ascii) = screens
        .iter()
        .find(|(f, _)| f == "typical-live-ascii.txt")
        .unwrap();
    assert!(ascii.is_ascii(), "{ascii}");
    assert!(
        ascii.contains("connsv"),
        "the sorted column's arrow as v: {ascii}"
    );
    let (_, narrow) = screens
        .iter()
        .find(|(f, _)| f == "typical-live-narrow-72x30.txt")
        .unwrap();
    assert!(
        !narrow.contains("trend") && narrow.contains("conns/s"),
        "{narrow}"
    );
    let (_, marks) = screens
        .iter()
        .find(|(f, _)| f == "typical-marks-confirm.txt")
        .unwrap();
    let lines: Vec<&str> = marks.lines().collect();
    assert_eq!(lines[12], "  2 marked ✕");
    assert!(lines[14].starts_with("*api.example.com"), "{}", lines[14]);
    assert!(
        lines[28].contains("add to the baseline 2 hosts marked?"),
        "{}",
        lines[28]
    );
}

#[test]
fn items_past_their_limit_are_coloured_and_marked_without_colour() {
    let mut shot = Shot::new("typical");
    shot.daemon.status.held_quic += 3;
    shot.poll(2);
    let (buffer, _) = shot.draw();
    let text = text_of(&buffer);
    let flows = text.lines().nth(1).unwrap();
    // Columns count characters: the trend line's blocks take several bytes each.
    let quic = flows[..flows.find(" quic held").unwrap()].chars().count() - 1;
    let cell = &buffer[(quic as u16, 1)];
    assert_eq!(cell.fg, Color::Yellow, "{flows}");
    assert!(cell.modifier.contains(ratatui::style::Modifier::UNDERLINED));
    let store = text.lines().nth(4).unwrap();
    let degraded = store.find("degraded").unwrap() as u16;
    assert_eq!(buffer[(degraded, 4)].fg, Color::Yellow, "{store}");

    shot.look = Look::from_env(Some(std::ffi::OsStr::new("1")), false);
    let (buffer, _) = shot.draw();
    assert!(colours(&buffer).is_empty());
    let cell = &buffer[(quic as u16, 1)];
    assert!(
        cell.modifier.contains(ratatui::style::Modifier::UNDERLINED),
        "a warning is still underlined with NO_COLOR"
    );

    // An error is bold: drops.
    let mut drops = Shot::new("degraded-drops");
    drops.look = Look::from_env(Some(std::ffi::OsStr::new("1")), false);
    let (buffer, _) = drops.draw();
    let text = text_of(&buffer);
    let at = text.lines().nth(1).unwrap().find("1,532").unwrap() as u16;
    assert!(buffer[(at, 1)]
        .modifier
        .contains(ratatui::style::Modifier::BOLD));
}
