//! Draws a [`Screen`] (ui-spec 2.1, the mockup `workfiles/ui_mockup/tui.html`): the summary, the
//! tab row, banners, the page, the status bar and the key line. Everything shown comes from the
//! view model; this only lays it out, colours it and records where the clickable parts are.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use scribe_ui_core::doctor::{DoctorPage, Tone as DoctorTone};
use scribe_ui_core::format::{self, Severity};
use scribe_ui_core::kperf::{GroupKind, KperfGroup, KperfItem, KperfPage};
use scribe_ui_core::settings::ColumnSet;
use scribe_ui_core::view::{
    narrowed, AlertDetail, AlertRow, AlertsPage, Banner, CleanupPage, Column, HostDetail, HostRow,
    HostsPage, KeysPage, ListChart, ModulePage, Narrowing, OverviewPage, PageView, ProgramRow,
    ProgramsPage, Screen, SettingsPage, StatusBar, Summary, Tone,
};

/// Terminals narrower than this lose the flags column (ui-spec 3).
pub const NARROW: u16 = 80;
/// Terminals shorter than this get a 2-line summary.
pub const SHORT: u16 = 24;
/// Polls the trend lines show: the summary's after `new/s` and the lists' trend column.
pub const TREND_CELLS: usize = 10;

/// How to draw: colours (off for `NO_COLOR`) and block characters (off for `--ascii`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    pub color: bool,
    pub ascii: bool,
}

impl Default for Look {
    fn default() -> Self {
        Self {
            color: true,
            ascii: false,
        }
    }
}

impl Look {
    /// `NO_COLOR` set to anything non-empty turns colours off (no-color.org).
    pub fn from_env(no_color: Option<&std::ffi::OsStr>, ascii: bool) -> Self {
        Self {
            color: no_color.is_none_or(|v| v.is_empty()),
            ascii,
        }
    }

    fn fg(self, color: Color) -> Style {
        if self.color {
            Style::default().fg(color)
        } else {
            Style::default()
        }
    }

    fn ok(self) -> Style {
        self.fg(Color::Green)
    }
    fn warn(self) -> Style {
        self.fg(Color::Yellow)
    }
    fn error(self) -> Style {
        self.fg(Color::Red)
    }
    fn accent(self) -> Style {
        self.fg(Color::Cyan)
    }
    fn dim(self) -> Style {
        Style::default().add_modifier(Modifier::DIM)
    }
    fn bold(self) -> Style {
        Style::default().add_modifier(Modifier::BOLD)
    }
    fn selected(self) -> Style {
        Style::default().add_modifier(Modifier::REVERSED)
    }

    /// A summary item past its limit (ui-spec 2.6 item 5): yellow and underlined for a warning,
    /// red and bold for an error, so it still shows with `NO_COLOR`; `normal` otherwise.
    fn tone(self, severity: Severity, normal: Style) -> Style {
        match severity {
            Severity::Normal => normal,
            Severity::Warning => self.warn().add_modifier(Modifier::UNDERLINED),
            Severity::Error => self.error().add_modifier(Modifier::BOLD),
        }
    }

    /// Text as this terminal can show it: block and line characters become ASCII with `--ascii`.
    pub fn text(self, s: &str) -> String {
        if !self.ascii {
            return s.to_owned();
        }
        s.chars()
            .map(|c| match c {
                '▁' => '_',
                '▂' => '.',
                '▃' => ':',
                '▄' => '-',
                '▅' => '=',
                '▆' => '+',
                '▇' => '*',
                '█' | '▮' => '#',
                '▯' => '.',
                '░' => ':',
                '▒' => '+',
                '▓' => '%',
                '─' | '—' | '–' => '-',
                '│' => '|',
                '·' => '.',
                '…' => '~',
                '→' => '>',
                '←' => '<',
                '▼' => 'v',
                '▲' => '^',
                '↑' => '^',
                '↓' => 'v',
                '✓' => '+',
                '✕' => 'x',
                '●' | '◐' => '*',
                '▸' => '>',
                '▾' => 'v',
                '└' => '`',
                '▏' => '_',
                c if c.is_ascii() => c,
                _ => '?',
            })
            .collect()
    }

    fn span(self, s: impl AsRef<str>, style: Style) -> Span<'static> {
        Span::styled(self.text(s.as_ref()), style)
    }
}

/// Where the clickable parts were drawn, and how many list rows fit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Areas {
    /// Tabs and key-line blocks: the area and the key a click presses.
    pub keys: Vec<(Rect, char)>,
    /// Other clickable parts: the area and the id `Ui::click` takes.
    pub ids: Vec<(Rect, String)>,
    /// List rows on screen: the row's line and its index in the whole list.
    pub rows: Vec<(u16, u64)>,
    /// List rows that fit on the page (for `Ui::set_rows`).
    pub list_rows: u64,
}

impl Areas {
    /// What a click at (`x`, `y`) means.
    pub fn hit(&self, x: u16, y: u16) -> Option<Click> {
        if let Some((_, key)) = self.keys.iter().find(|(r, _)| contains(*r, x, y)) {
            return Some(Click::Key(*key));
        }
        if let Some((_, id)) = self.ids.iter().find(|(r, _)| contains(*r, x, y)) {
            return Some(Click::Id(id.clone()));
        }
        self.rows
            .iter()
            .find(|(row, _)| *row == y)
            .map(|(_, index)| Click::Row(*index))
    }
}

/// A mouse click's meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Click {
    Key(char),
    Id(String),
    Row(u64),
}

fn contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height
}

/// `s` cut or padded to `width` columns.
fn pad(s: &str, width: usize) -> String {
    let cut = format::truncate(s, width);
    let n = cut.chars().count();
    format!("{cut}{}", " ".repeat(width.saturating_sub(n)))
}

/// `s` right-aligned in `width` columns.
fn lpad(s: &str, width: usize) -> String {
    let cut = format::truncate(s, width);
    let n = cut.chars().count();
    format!("{}{cut}", " ".repeat(width.saturating_sub(n)))
}

/// Draws `screen` over the whole frame.
pub fn draw(frame: &mut Frame, screen: &Screen, look: Look) -> Areas {
    let area = frame.area();
    let (w, h) = (area.width, area.height);
    let mut areas = Areas::default();
    let mut y = area.y;
    let put = |frame: &mut Frame, y: &mut u16, lines: Vec<Line<'static>>| {
        let n = (lines.len() as u16).min(area.y + h - *y);
        if n > 0 {
            frame.render_widget(Paragraph::new(lines), Rect::new(area.x, *y, w, n));
        }
        *y += n;
    };

    // The status bar and key line; a rule above them ends the body.
    let bottom = 2.min(h);
    let summary_rows = match &screen.summary {
        Some(_) if h >= SHORT => 5,
        Some(_) => 2,
        None => 0,
    };
    if let Some(summary) = &screen.summary {
        let lines = summary_lines(summary, look, summary_rows == 2);
        put(frame, &mut y, lines);
    }
    // Tabs.
    if y < area.y + h - bottom {
        let mut spans = Vec::new();
        let mut x = area.x;
        // The host list's program filter and search show on its tab (Esc clears them).
        let host_filter = match &screen.page {
            PageView::Hosts(p) => match (&p.process, &p.search) {
                (Some(path), _) => Some(format!("program {} (Esc)", format::program_name(path))),
                (None, Some(text)) => Some(format!("“{text}” (Esc)")),
                _ => None,
            },
            _ => None,
        };
        for tab in &screen.tabs {
            let label = match (&host_filter, tab.active) {
                (Some(filter), true) => format!("{}: {filter}", tab.label),
                _ if tab.off => format!("{}·off", tab.label),
                _ => tab.label.clone(),
            };
            let text = if tab.key.is_empty() {
                format!(" {label} ")
            } else {
                format!(" {} {label} ", tab.key)
            };
            let width = text.chars().count() as u16;
            let style = if tab.active {
                look.selected().add_modifier(Modifier::BOLD)
            } else if tab.off {
                look.dim()
            } else {
                Style::default()
            };
            if let Some(key) = tab.key.chars().next() {
                areas.keys.push((Rect::new(x, y, width, 1), key));
            }
            spans.push(look.span(text, style));
            x += width;
        }
        put(frame, &mut y, vec![Line::from(spans)]);
    }
    if y < area.y + h - bottom {
        put(
            frame,
            &mut y,
            vec![Line::from(look.span("─".repeat(w as usize), look.dim()))],
        );
    }
    for banner in &screen.banners {
        if y >= area.y + h - bottom {
            break;
        }
        put(frame, &mut y, vec![banner_line(banner, look)]);
    }
    // The page.
    let body_end = (area.y + h).saturating_sub(bottom + 1);
    if body_end > y {
        let body = Rect::new(area.x, y, w, body_end - y);
        draw_page(frame, &screen.page, body, look, &mut areas);
        y = body_end;
    }
    if y < area.y + h - bottom {
        put(
            frame,
            &mut y,
            vec![Line::from(look.span("─".repeat(w as usize), look.dim()))],
        );
    }
    let status = status_line(&screen.status_bar, look, w as usize);
    put(frame, &mut y, vec![status]);
    // Key line.
    let mut spans = Vec::new();
    let mut x = area.x;
    for item in &screen.key_line.items {
        let label = pad(short_label(&item.label), 6);
        let style = match (look.color, item.active) {
            (true, true) => Style::default().fg(Color::Black).bg(Color::Yellow),
            (true, false) => Style::default().fg(Color::Black).bg(Color::Cyan),
            (false, true) => look.selected().add_modifier(Modifier::BOLD),
            (false, false) => look.selected(),
        };
        let width = (item.key.chars().count() + 6) as u16;
        if x + width > area.x + w {
            break;
        }
        if let Some(key) = item.key.chars().next() {
            areas.keys.push((Rect::new(x, y, width, 1), key));
        }
        spans.push(look.span(&item.key, Style::default()));
        spans.push(look.span(label, style));
        spans.push(Span::raw(" "));
        x += width + 1;
    }
    put(frame, &mut y, vec![Line::from(spans)]);
    areas
}

/// Key-line labels are six columns wide.
fn short_label(label: &str) -> &str {
    match label {
        "Programs" => "Procs",
        "Settings" => "Setup",
        "TLS proxy" => "Proxy",
        other => other,
    }
}

/// The last [`TREND_CELLS`] of a trend's values as a sparkline (scaled to what is shown).
fn trend_cells(values: &[u64], look: Look) -> String {
    let tail = &values[values.len().saturating_sub(TREND_CELLS)..];
    if tail.is_empty() {
        return String::new();
    }
    if look.ascii {
        format::sparkline_with(tail, &format::ASCII_BARS)
    } else {
        format::sparkline(tail)
    }
}

/// A row's trend cell: the 24-hour strip in `cells` characters (each the busiest of its hours,
/// so a shade keeps its meaning), or the trend of the last polls when the list shows that.
fn row_trend(day: bool, levels: &[u8], polls: &[u64], cells: usize, look: Look) -> String {
    if !day {
        return trend_cells(polls, look);
    }
    let per = levels.len().div_ceil(cells.max(1)).max(1);
    let busiest: Vec<u8> = levels
        .chunks(per)
        .map(|hours| hours.iter().copied().max().unwrap_or(0))
        .collect();
    format::shades(&busiest)
}

/// The width of the trend column's strip: an hour a cell where `width` has room for it.
fn trend_width(day: bool, width: usize) -> usize {
    match (day, width >= WIDE) {
        (false, _) => TREND_CELLS,
        (true, true) => 24,
        (true, false) => 12,
    }
}

/// Terminals at least this wide give a 24-hour strip an hour a cell.
const WIDE: usize = 104;
/// Lines the chart above a list takes, and the page height from which it is drawn.
const CHART_LINES: usize = 5;
const CHART_FROM: usize = 18;

/// The chart above the host and program lists: connections per hour over the last 24 hours, the
/// selected row's part in colour (without colours, solid on a light shade), and the strips'
/// legend. Nothing on a page too short for it or without rows (`shown`).
fn list_chart(
    chart: Option<&ListChart>,
    shown: bool,
    look: Look,
    width: usize,
    height: usize,
) -> Vec<Line<'static>> {
    if !shown || height < CHART_FROM {
        return vec![];
    }
    let Some(c) = chart else {
        // Its lines are kept free, so the list doesn't move when the hours arrive.
        let mut lines = vec![Line::from(
            look.span(" reading the last 24 hours…", look.dim()),
        )];
        lines.resize(CHART_LINES, Line::default());
        return lines;
    };
    let caption = if c.name.is_empty() {
        vec![look.span(
            format!(" {} connections in 24 h", c.total),
            Style::default(),
        )]
    } else {
        let rest = format!("  {} of {} connections in 24 h", c.row_total, c.total);
        let room = width.saturating_sub(rest.chars().count() + 3).max(8);
        vec![
            look.span(" █ ", look.accent()),
            look.span(format::truncate(&c.name, room), look.bold()),
            look.span(rest, Style::default()),
        ]
    };
    let mut lines = vec![Line::from(caption)];
    let bars = CHART_LINES - 2;
    // Bars and the gaps between them, so the legend still fits beside the axis.
    let legend = format!("   {}", format::SHADE_LEGEND);
    let legend_w = legend.chars().count();
    let (bar_w, gap) = [(2, 1), (1, 1)]
        .into_iter()
        .find(|(b, g)| 1 + 24 * (b + g) + legend_w <= width)
        .unwrap_or((1, 0));
    let max = c.values.iter().copied().max().unwrap_or(0).max(1);
    let steps = (bars * 8) as u64;
    let height_of = |v: u64| match v {
        0 => 0,
        v => (v * steps).div_ceil(max),
    };
    const EIGHTHS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    for row in (0..bars as u64).rev() {
        let within = |v: u64| height_of(v).saturating_sub(row * 8).min(8) as usize;
        let mut spans = vec![Span::raw(" ")];
        for (i, &total) in c.values.iter().enumerate() {
            let all = within(total);
            let mine = within(c.row_values.get(i).copied().unwrap_or(0));
            let (ch, style) = if look.color && !look.ascii {
                if mine > 0 {
                    let style = look.accent();
                    (
                        EIGHTHS[mine],
                        // The rest of the hour shows behind the row's part where it fills the cell.
                        if mine < 8 && all == 8 {
                            style.bg(Color::DarkGray)
                        } else {
                            style
                        },
                    )
                } else {
                    (EIGHTHS[all], look.fg(Color::DarkGray))
                }
            } else if mine >= 4 || (row == 0 && mine > 0) {
                ('█', Style::default())
            } else if all >= 4 || (row == 0 && all > 0) {
                ('░', Style::default())
            } else {
                (' ', Style::default())
            };
            spans.push(look.span(ch.to_string().repeat(bar_w), style));
            spans.push(Span::raw(" ".repeat(gap)));
        }
        lines.push(Line::from(spans));
    }
    let axis_w = 24 * (bar_w + gap) - gap;
    let axis = format!(" {}{}", pad("24 h ago", axis_w - 3), "now");
    let mut axis_line = vec![look.span(&axis, look.dim())];
    if axis.chars().count() + legend_w <= width {
        axis_line.push(look.span(legend, look.dim()));
    }
    lines.push(Line::from(axis_line));
    lines
}

fn summary_lines(s: &Summary, look: Look, short: bool) -> Vec<Line<'static>> {
    let h = &s.header;
    let mode_style = match h.mode.as_str() {
        "learn" => look.ok(),
        "caution" => look.warn(),
        _ => look.error(),
    }
    .add_modifier(Modifier::BOLD);
    let state_style = match h.run_state.as_str() {
        "running" => look.ok(),
        "hibernating" => look.accent(),
        _ => look.error(),
    };
    let mut state = format!("● {}", h.run_state);
    if !h.run_detail.is_empty() {
        state = format!("{state} {}", h.run_detail);
    }
    let mut first = vec![
        look.span(format!("scribe {}", h.version), look.bold()),
        look.span(
            format!(" - {} up {}, ", h.clock, h.uptime),
            Style::default(),
        ),
        look.span(state, state_style),
        look.span(", mode ", Style::default()),
        look.span(&h.mode, mode_style),
    ];
    if let Some(left) = &h.learn_left {
        first.push(look.span(format!(" ({left} left)"), Style::default()));
    }
    let profile = if h.profile.is_empty() {
        "—"
    } else {
        &h.profile
    };
    first.push(look.span(", profile ", Style::default()));
    first.push(look.span(profile, look.bold()));
    first.push(look.span(format!(", refresh {}", h.refresh), Style::default()));
    if h.frozen {
        first.push(look.span(" FROZEN", look.warn()));
    }
    let label = |t: &str| look.span(pad(t, 8), look.bold());
    let plain = |t: String| look.span(t, Style::default());
    let f = &s.flows;
    let o = &s.hosts;
    let count = |n: &str, style: Style| {
        if n == "0" {
            look.span(n, look.dim())
        } else {
            look.span(n, style)
        }
    };
    if short {
        return vec![
            Line::from(first),
            Line::from(vec![
                label("Flows:"),
                plain(format!("{} total, {} new/s  ", f.total, f.new_per_s)),
                look.span("Hosts: ", look.bold()),
                plain(format!("{} total, ", o.total)),
                count(&o.new, look.warn()),
                plain(" new, ".into()),
                count(
                    &o.alerts_open,
                    if o.alerts_critical {
                        look.error().add_modifier(Modifier::BOLD)
                    } else {
                        look.ok()
                    },
                ),
                plain(" alerts open".into()),
            ]),
        ];
    }
    let mut flows = vec![
        label("Flows:"),
        plain(format!("{} total, {} new/s", f.total, f.new_per_s)),
    ];
    if f.new_trend_values.len() > 1 {
        flows.push(Span::raw(" "));
        flows.push(look.span(trend_cells(&f.new_trend_values, look), look.accent()));
    }
    flows.extend([
        plain(format!(
            ", {} payload/s, {} dns/s, ",
            f.payloads_per_s, f.dns_per_s
        )),
        look.span(&f.dropped, look.tone(f.dropped_tone, look.ok())),
        plain(" dropped, ".into()),
        look.span(&f.quic_held, look.tone(f.quic_tone, Style::default())),
        plain(" quic held".into()),
    ]);
    let flows = Line::from(flows);
    let hosts = Line::from(vec![
        label("Hosts:"),
        plain(format!("{} total, ", o.total)),
        count(&o.new, look.warn()),
        plain(" new, ".into()),
        count(&o.plaintext, look.error()),
        plain(format!(" plaintext, {} unresolved, ", o.unresolved)),
        look.span(
            &o.alerts_open,
            if o.alerts_critical {
                look.error().add_modifier(Modifier::BOLD)
            } else {
                look.ok()
            },
        ),
        plain(format!(" alerts open, {} acked", o.alerts_acked)),
    ]);
    let sensor = &s.sensor;
    let mut sensor_line = vec![
        label("Sensor:"),
        plain(format!("{} ", sensor.name)),
        look.span(&sensor.health, look.tone(sensor.tone, look.ok())),
    ];
    if let Some(a) = &sensor.attribution {
        sensor_line.push(plain(format!(", {a} attributed")));
    }
    let store = &s.store;
    sensor_line.push(look.span("  Mods: ", look.bold()));
    if store.modules.is_empty() {
        sensor_line.push(look.span("none", look.dim()));
    }
    for (i, m) in store.modules.iter().enumerate() {
        if i > 0 {
            sensor_line.push(Span::raw(" "));
        }
        if m.state == "running" {
            sensor_line.push(plain(m.id.clone()));
        } else {
            sensor_line.push(look.span(
                format!("{} {}", m.id, m.state),
                look.tone(m.tone, look.dim()),
            ));
        }
    }
    let mut store_line = vec![label("Store:")];
    for (i, sink) in std::iter::once(&store.state)
        .chain(store.sinks.iter())
        .enumerate()
    {
        if i > 0 {
            store_line.push(look.span(" · ", look.dim()));
        }
        let name = if sink.name.is_empty() {
            "state"
        } else {
            &sink.name
        };
        store_line.push(plain(format!("{name} {} ", sink.kind)));
        let style = look.tone(sink.tone, look.ok());
        let mut health = sink.health.clone();
        if !sink.detail.is_empty() {
            health = format!("{health} ({})", sink.detail);
        }
        store_line.push(look.span(health, style));
    }
    vec![
        Line::from(first),
        flows,
        hosts,
        Line::from(sensor_line),
        Line::from(store_line),
    ]
}

fn banner_line(banner: &Banner, look: Look) -> Line<'static> {
    let (text, style) = match banner {
        Banner::Connecting { socket } => (
            format!(" connecting to scribed at {socket}…"),
            look.accent(),
        ),
        Banner::Unreachable {
            socket,
            error,
            retry_in,
        } => (
            format!(" ! can't reach scribed at {socket}: {error} · retrying in {retry_in}"),
            look.error(),
        ),
        Banner::Refused { socket, error } => (
            format!(" ! {socket} refused the connection: {error}"),
            look.error(),
        ),
        Banner::VersionMismatch { text, .. } => (format!(" ! {text}"), look.error()),
        Banner::Hibernating { until, by } => (
            format!(
                " ◐ hibernating{}{} · capture paused, nothing recorded · h to wake up",
                until
                    .as_ref()
                    .map(|u| format!(" until {u}"))
                    .unwrap_or_default(),
                if by.is_empty() {
                    String::new()
                } else {
                    format!(" (by {by})")
                }
            ),
            look.accent(),
        ),
        Banner::FirstLaunch { text } => (format!(" {text}"), look.accent()),
        Banner::ModuleFailed { text, .. } => (format!(" ! {text}"), look.error()),
    };
    Line::from(look.span(text, style.add_modifier(Modifier::BOLD)))
}

fn status_line(bar: &StatusBar, look: Look, width: usize) -> Line<'static> {
    // A long socket path gives way to the message: only the state is kept.
    let mut right = format!("{} ", bar.connection);
    if right.chars().count() > width * 2 / 5 {
        let state = bar.connection.split(" · ").next().unwrap_or_default();
        right = format!("{state} ");
    }
    let right_style = if bar.connected {
        look.dim()
    } else {
        look.error()
    };
    let room = width.saturating_sub(right.chars().count() + 2);
    let style = match bar.tone {
        Tone::Countdown => look.selected(),
        Tone::Ok => look.ok(),
        Tone::Info => look.accent(),
        Tone::Warn => look.warn(),
        Tone::Error => look.error().add_modifier(Modifier::BOLD),
        Tone::Critical => look.error(),
        Tone::Quiet => look.dim(),
    };
    Line::from(vec![
        Span::raw(" "),
        look.span(pad(&bar.text, room), style),
        Span::raw(" "),
        look.span(right, right_style),
    ])
}

/// Rows a page needs before the line of filters goes above its list.
const NARROWED_FROM: usize = 6;

/// What narrows the list, each with a ✕ to click (`X` takes all of the filters away); nothing
/// when the list is whole or there is little room.
fn narrowed_line(
    page: &PageView,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    let all = narrowed(page);
    if all.is_empty() || height < NARROWED_FROM {
        return vec![];
    }
    let mut spans = vec![Span::raw(" ")];
    let mut x = 1;
    for n in &all {
        let text = format!(" {} ✕ ", format::truncate(&n.label, 28));
        let w = text.chars().count();
        if x + w > width {
            break;
        }
        areas
            .ids
            .push((Rect::new(x as u16, top, w as u16, 1), n.clear.clone()));
        spans.push(look.span(text, look.accent().add_modifier(Modifier::BOLD)));
        spans.push(Span::raw(" "));
        x += w + 1;
    }
    // `X` takes the filters away, not the grouping, the marks or following.
    let filters = |n: &Narrowing| !matches!(n.clear.as_str(), "marks" | "follow" | "hosts:hosts");
    let hint = " X shows all";
    if x + hint.len() <= width && all.iter().any(filters) {
        spans.push(look.span(hint, look.dim()));
    }
    vec![Line::from(spans)]
}

/// The cleanup panel (`C`): the age, what scribed counted, and for the history its size, periods
/// and keep rules.
fn cleanup_page(
    p: &CleanupPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    const LABEL: usize = 14;
    let c = &p.cleanup;
    let mut lines = vec![
        Line::from(vec![
            look.span(
                if c.alerts {
                    " Clean up alerts"
                } else {
                    " Clean up history"
                },
                look.accent().add_modifier(Modifier::BOLD),
            ),
            look.span("   Esc back, nothing deleted", look.dim()),
        ]),
        Line::default(),
    ];
    let mut ages = vec![look.span(format!(" {}", pad("Older than", LABEL)), look.dim())];
    let mut x = 1 + LABEL;
    for (label, on) in &p.ages {
        let text = format!(" {label} ");
        let w = text.chars().count();
        areas.ids.push((
            Rect::new(x as u16, top + lines.len() as u16, w as u16, 1),
            format!("older:{label}"),
        ));
        let style = if *on {
            look.selected().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        ages.push(look.span(text, style));
        ages.push(Span::raw(" "));
        x += w + 1;
    }
    ages.push(look.span(" ← →", look.dim()));
    lines.push(Line::from(ages));
    lines.push(Line::from(vec![
        look.span(format!(" {}", pad("Keep rules", LABEL)), look.dim()),
        look.span(
            if c.include_kept {
                " what they hold goes too"
            } else {
                " what they hold stays"
            },
            if c.include_kept {
                look.warn()
            } else {
                Style::default()
            },
        ),
        look.span("  k changes", look.dim()),
    ]));
    lines.push(Line::default());
    let style = if c.any {
        look.warn().add_modifier(Modifier::BOLD)
    } else {
        look.dim()
    };
    for line in wrap(&c.text, width.saturating_sub(2)) {
        lines.push(Line::from(look.span(format!(" {line}"), style)));
    }
    let note = if c.alerts {
        "Open alerts go too. What you acknowledged or muted stays silent."
    } else {
        "Host and program totals, alerts (C on Alerts) and the audit log are not touched."
    };
    for line in wrap(note, width.saturating_sub(2)) {
        lines.push(Line::from(look.span(format!(" {line}"), look.dim())));
    }
    if !p.rows.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(look.span(" History now", look.bold())));
    }
    for r in &p.rows {
        lines.push(Line::from(vec![
            look.span(format!("  {}", pad(&r.label, LABEL)), look.dim()),
            look.span(
                format::truncate(&r.value, width.saturating_sub(LABEL + 2)),
                Style::default(),
            ),
        ]));
    }
    if !p.rules.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            look.span(" Kept longer", look.bold()),
            look.span("  scribe storage keep add | rm", look.dim()),
        ]));
    }
    for r in &p.rules {
        lines.push(Line::from(vec![
            look.span(format!("  {}", pad(&r.time, LABEL)), look.dim()),
            look.span(
                format::truncate(&r.text, width.saturating_sub(LABEL + 2)),
                Style::default(),
            ),
        ]));
    }
    let footer = if c.any {
        "Enter delete · ← → older than · k keep rules · Esc back"
    } else {
        "← → older than · k keep rules · Esc back"
    };
    with_footer(lines, footer_line(footer, width, look), height)
}

fn draw_page(frame: &mut Frame, page: &PageView, body: Rect, look: Look, areas: &mut Areas) {
    let width = body.width as usize;
    let height = body.height as usize;
    let lines = match page {
        PageView::Keys(p) => keys_page(p, look, width, height),
        PageView::Hosts(p) => {
            let mut lines = {
                let shown = p.day && !p.rows.is_empty();
                list_chart(p.chart.as_ref(), shown, look, width, height)
            };
            let (n, top) = (lines.len(), body.y + lines.len() as u16);
            lines.extend(narrowed_line(page, look, width, height - n, top, areas));
            let (n, top) = (lines.len(), body.y + lines.len() as u16);
            lines.extend(hosts_page(p, look, width, height - n, top, areas));
            lines
        }
        PageView::HostDetail(p) => host_detail(p, look, width),
        PageView::Cleanup(p) => cleanup_page(p, look, width, height, body.y, areas),
        PageView::Alerts(p) => {
            let mut lines = match p.detail {
                Some(_) => vec![],
                None => narrowed_line(page, look, width, height, body.y, areas),
            };
            let (n, top) = (lines.len(), body.y + lines.len() as u16);
            lines.extend(alerts_page(p, look, width, height - n, top, areas));
            lines
        }
        PageView::Programs(p) => {
            let mut lines = {
                let shown = p.day && !p.rows.is_empty();
                list_chart(p.chart.as_ref(), shown, look, width, height)
            };
            let (n, top) = (lines.len(), body.y + lines.len() as u16);
            lines.extend(narrowed_line(page, look, width, height - n, top, areas));
            let (n, top) = (lines.len(), body.y + lines.len() as u16);
            lines.extend(programs_page(p, look, width, height - n, top, areas));
            lines
        }
        PageView::Module(p) => module_page(p, look, width),
        PageView::Kperf(p) => kperf_page(p, look, width, height, body.y, areas),
        PageView::Settings(p) => settings_page(p, look),
        PageView::Overview(p) => overview_page(p, look),
        PageView::Doctor(p) => doctor_page(p, look, width),
    };
    frame.render_widget(Paragraph::new(lines), body);
}

/// A list page's rows that fit: the body less its header and the blank line and footer.
fn list_room(height: usize) -> usize {
    height.saturating_sub(3).max(1)
}

/// `lines` followed by blank lines down to the footer on the body's last line.
fn with_footer(
    mut lines: Vec<Line<'static>>,
    footer: Line<'static>,
    height: usize,
) -> Vec<Line<'static>> {
    let room = height.saturating_sub(1);
    lines.truncate(room);
    while lines.len() < room {
        lines.push(Line::default());
    }
    lines.push(footer);
    lines
}

/// A page's last line, cut to the width with an ellipsis.
fn footer_line(text: &str, width: usize, look: Look) -> Line<'static> {
    Line::from(look.span(
        format!(" {}", format::truncate(text, width.saturating_sub(1))),
        look.dim(),
    ))
}

fn keys_page(p: &KeysPage, look: Look, width: usize, height: usize) -> Vec<Line<'static>> {
    let mut pages = vec![look.span(" Pages ", look.bold())];
    for (key, label) in &p.pages {
        pages.push(look.span(format!(" {key}"), look.accent()));
        pages.push(look.span(format!(" {label} "), Style::default()));
    }
    // Two columns of keys when they fit, so every switch shows at the design size.
    let columns = if width >= 90 { 2 } else { 1 };
    let column_w = width / columns;
    let key_rows = p.keys.len().div_ceil(columns);
    let needed = 1 + 1 + key_rows + 1 + p.switches.len();
    let blank = height > needed + 1;
    let mut lines = vec![Line::from(pages)];
    if blank {
        lines.push(Line::default());
    }
    lines.push(Line::from(look.span(" Keys", look.bold())));
    for row in 0..key_rows {
        let mut spans = Vec::new();
        for column in 0..columns {
            let Some((key, text)) = p.keys.get(row + column * key_rows) else {
                continue;
            };
            spans.push(Span::raw("  "));
            spans.push(look.span(pad(key, 10), look.accent()));
            let text_w = column_w.saturating_sub(12);
            let text = if column + 1 < columns {
                pad(text, text_w)
            } else {
                format::truncate(text, text_w)
            };
            spans.push(look.span(text, Style::default()));
        }
        lines.push(Line::from(spans));
    }
    if blank {
        lines.push(Line::default());
    }
    lines.push(Line::from(vec![
        look.span(" Switches", look.bold()),
        look.span(
            "  s f t x g at once, others after 3 s · again: next value · Enter now · Esc cancel",
            look.dim(),
        ),
    ]));
    let values_w = p
        .switches
        .iter()
        .map(|r| {
            r.values
                .iter()
                .map(|v| v.chars().count() + 3)
                .sum::<usize>()
        })
        .max()
        .unwrap_or(0);
    // Rows that don't fit are named on one last line (the desktop's Keys page lists them all).
    let room = height.saturating_sub(lines.len());
    let (shown, cut) = if p.switches.len() > room {
        p.switches.split_at(room.saturating_sub(1))
    } else {
        (&p.switches[..], &[][..])
    };
    for row in shown {
        let mut spans = vec![
            Span::raw("  "),
            look.span(pad(&row.key, 3), look.accent()),
            look.span(pad(&row.label, 15), Style::default()),
        ];
        let mut used = 0;
        for (i, value) in row.values.iter().enumerate() {
            if i > 0 {
                spans.push(look.span(" / ", look.dim()));
                used += 3;
            }
            let style = if *value == row.current {
                look.bold().add_modifier(Modifier::UNDERLINED)
            } else {
                Style::default()
            };
            spans.push(look.span(value, style));
            used += value.chars().count();
        }
        spans.push(Span::raw(" ".repeat(values_w.saturating_sub(used))));
        let call_w = width.saturating_sub(2 + 3 + 15 + used.max(values_w));
        spans.push(look.span(format::truncate(&row.call, call_w), look.dim()));
        lines.push(Line::from(spans));
    }
    if !cut.is_empty() {
        let names: Vec<String> = cut
            .iter()
            .map(|r| format!("{} {} ({})", r.key, r.label, r.current))
            .collect();
        lines.push(Line::from(look.span(
            format::truncate(
                &format!("  +{} more: {}", cut.len(), names.join(" · ")),
                width,
            ),
            look.dim(),
        )));
    }
    lines
}

/// The type column's width, and the terminal width it needs beside the traffic columns.
const TYPE_W: usize = 17;
const TYPE_FROM: usize = 80;

/// Host list columns: name, type (from [`TYPE_FROM`] columns), conns, sent, last, security, then trend and flags on terminals of
/// [`NARROW`] columns or more (ui-spec 3). Returns the name's width and whether the wide columns
/// fit.
fn host_columns(width: usize, trend_w: usize) -> (usize, bool) {
    let wide = width >= NARROW as usize;
    let type_w = if width >= TYPE_FROM { TYPE_W } else { 0 };
    let fixed = 1 + type_w + 9 + 9 + 2 + 6 + 10 + if wide { trend_w + 1 + 16 } else { 0 };
    (width.saturating_sub(fixed).clamp(12, 50), wide)
}

/// A column's header text from the view model (the sorted one carries its arrow).
fn label<'a>(columns: &'a [Column], id: &str) -> &'a str {
    columns
        .iter()
        .find(|c| c.id == id)
        .map_or("", |c| c.label.as_str())
}

/// The first cell of a list row: `*` when marked (ui-spec 2.6 item 7).
fn mark(marked: bool) -> &'static str {
    if marked {
        "*"
    } else {
        " "
    }
}

fn hosts_page(
    p: &HostsPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    if p.column_set != ColumnSet::Traffic {
        return hosts_set_page(p, look, width, height, top, areas);
    }
    let trend_w = trend_width(p.day, width);
    let (name_w, wide) = host_columns(width, trend_w);
    let type_w = if width >= TYPE_FROM { TYPE_W } else { 0 };
    // A space on both sides, so long names and types never touch.
    let type_cell = |text: &str| match type_w {
        0 => String::new(),
        w => format!(" {} ", pad(text, w - 2)),
    };
    areas.list_rows = list_room(height) as u64;
    let col = |id: &str| label(&p.columns, id).to_owned();
    let mut header = format!(
        " {}{}{}{}  {}{}",
        pad(&col("name"), name_w),
        type_cell(&col("type")),
        lpad(&col("conns"), 9),
        lpad(&col("sent"), 9),
        pad(&col("last"), 6),
        pad(&col("security"), 10),
    );
    if wide {
        header.push_str(&pad(&col("trend"), trend_w + 1));
        header.push_str(&col("flags"));
    }
    let mut lines = vec![Line::from(look.span(header, look.dim()))];
    if let Some(empty) = &p.empty {
        lines.push(Line::from(look.span(format!("  {empty}"), look.dim())));
    } else if p.total.is_none() {
        lines.push(Line::from(look.span("  loading…", look.dim())));
    }
    for (i, row) in p.rows.iter().enumerate() {
        let index = p.first + i as u64;
        let line_y = top + lines.len() as u16;
        let Some(r) = row else {
            if p.total.is_some() {
                lines.push(Line::from(look.span("  …", look.dim())));
            }
            continue;
        };
        areas.rows.push((line_y, index));
        let (conns, sent) = if p.per_second {
            (&r.conns_rate, &r.sent_rate)
        } else {
            (&r.conns, &r.sent)
        };
        let text = format!(
            "{}{}{}{}  {}",
            pad(&tree_name(r), name_w),
            type_cell(&r.types),
            lpad(conns, 9),
            lpad(sent, 9),
            pad(&r.last, 6)
        );
        let security = pad(&r.security, 10);
        let trend = pad(
            &row_trend(p.day, &r.day, &r.trend_values, trend_w, look),
            trend_w + 1,
        );
        let flag_text = pad(&r.flags.join(" "), 16);
        if r.selected {
            let mut all = format!("{}{text}{security}", mark(r.marked));
            if wide {
                all.push_str(&trend);
                all.push_str(&flag_text);
            }
            lines.push(Line::from(look.span(pad(&all, width), look.selected())));
            continue;
        }
        let mut spans = vec![
            look.span(mark(r.marked), look.accent().add_modifier(Modifier::BOLD)),
            look.span(
                text,
                if r.marked {
                    look.accent()
                } else {
                    Style::default()
                },
            ),
            look.span(
                security,
                if r.plaintext {
                    look.error()
                } else {
                    Style::default()
                },
            ),
        ];
        if wide {
            spans.push(look.span(trend, look.accent()));
            let style = if r.alerted {
                look.error()
            } else if r.new {
                look.warn()
            } else {
                look.dim()
            };
            spans.push(look.span(flag_text, style));
        }
        lines.push(Line::from(spans));
    }
    with_footer(lines, hosts_footer(p, look, width), height)
}

/// The search being typed, in a list's last line.
fn search_line(text: &str, look: Look) -> Line<'static> {
    Line::from(vec![
        look.span(" search: ", look.accent()),
        look.span(format!("{text}▏"), look.bold()),
        look.span("  Enter apply · Esc cancel", look.dim()),
    ])
}

/// The host list's last line: the search being typed, or the counts and the page's footer.
fn hosts_footer(p: &HostsPage, look: Look, width: usize) -> Line<'static> {
    match &p.editing {
        Some(text) => search_line(text, look),
        None => {
            let mut parts = Vec::new();
            if let Some(total) = p.total {
                let what = if p.domains { "rows" } else { "hosts" };
                parts.push(format!("{} {what}", format::number(total)));
            }
            if let Some(process) = &p.process {
                parts.push(format!("of {process} (Backspace: Programs · Esc: all)"));
            }
            if let Some(search) = &p.search {
                parts.push(format!("matching \"{search}\" (Esc: all)"));
            }
            parts.push(p.footer.clone());
            footer_line(&parts.join(" · "), width, look)
        }
    }
}

/// A column of the *security* and *quality* sets (2.6 item 10): its width and whether it is
/// a number (right-aligned).
fn set_column(id: &str) -> (usize, bool) {
    match id {
        "type" => (TYPE_W, false),
        "security" => (10, false),
        "ech" => (5, false),
        "score" => (6, true),
        "flags" => (16, false),
        "last" => (6, false),
        "conns" => (9, true),
        "handshake" => (11, true),
        "rtt" => (10, true),
        "retrans" => (9, true),
        "hosts" => (6, true),
        "new" => (11, false),
        "alerts" => (7, true),
        _ => (8, false),
    }
}

/// The cells after the first column, each in its width with a space after numbers.
fn set_cells(columns: &[Column], cells: &[String]) -> String {
    columns
        .iter()
        .skip(1)
        .zip(
            cells
                .iter()
                .map(String::as_str)
                .chain(std::iter::repeat("")),
        )
        .map(|(c, text)| {
            let (w, numeric) = set_column(&c.id);
            if numeric {
                format!("{}  ", lpad(text, w))
            } else {
                pad(text, w)
            }
        })
        .collect()
}

/// The width of the cells after the first column.
fn set_width(columns: &[Column]) -> usize {
    columns
        .iter()
        .skip(1)
        .map(|c| {
            let (w, numeric) = set_column(&c.id);
            w + if numeric { 2 } else { 0 }
        })
        .sum()
}

/// The header of a set: the first column's label in `first_w`, then the others.
fn set_header(columns: &[Column], first_w: usize) -> String {
    let labels: Vec<String> = columns.iter().map(|c| c.label.clone()).collect();
    format!(
        " {} {}",
        pad(
            labels.first().map_or("", String::as_str),
            first_w.saturating_sub(1)
        ),
        set_cells(columns, &labels[1.min(labels.len())..])
    )
}

/// The host list in the *security* or *quality* column set.
fn hosts_set_page(
    p: &HostsPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    areas.list_rows = list_room(height) as u64;
    let name_w = width
        .saturating_sub(1 + set_width(&p.columns))
        .clamp(12, 50);
    let mut lines = vec![Line::from(
        look.span(set_header(&p.columns, name_w), look.dim()),
    )];
    if let Some(empty) = &p.empty {
        lines.push(Line::from(look.span(format!("  {empty}"), look.dim())));
    } else if p.total.is_none() {
        lines.push(Line::from(look.span("  loading…", look.dim())));
    }
    for (i, row) in p.rows.iter().enumerate() {
        let index = p.first + i as u64;
        let line_y = top + lines.len() as u16;
        let Some(r) = row else {
            if p.total.is_some() {
                lines.push(Line::from(look.span("  …", look.dim())));
            }
            continue;
        };
        areas.rows.push((line_y, index));
        let name = format!("{} ", pad(&tree_name(r), name_w.saturating_sub(1)));
        let cells = set_cells(&p.columns, &r.cells);
        if r.selected {
            let all = format!("{}{name}{cells}", mark(r.marked));
            lines.push(Line::from(look.span(pad(&all, width), look.selected())));
            continue;
        }
        let style = if r.alerted {
            look.error()
        } else if r.plaintext && p.column_set == ColumnSet::Security {
            look.warn()
        } else {
            Style::default()
        };
        lines.push(Line::from(vec![
            look.span(mark(r.marked), look.accent().add_modifier(Modifier::BOLD)),
            look.span(
                name,
                if r.marked {
                    look.accent()
                } else {
                    Style::default()
                },
            ),
            look.span(cells, style),
        ]));
    }
    with_footer(lines, hosts_footer(p, look, width), height)
}

/// A host row's name as the list shows it: a domain with its host count and `▸` / `▾`, a host
/// under an open domain or program indented with `└`.
fn tree_name(r: &HostRow) -> String {
    match r.group {
        Some(n) => format!("{} {} ({n})", if r.open { "▾" } else { "▸" }, r.name),
        None if r.depth > 0 => format!("  └ {}", r.name),
        None => r.name.clone(),
    }
}

fn host_detail(p: &HostDetail, look: Look, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        look.span(
            format!(" {}", p.name),
            look.accent().add_modifier(Modifier::BOLD),
        ),
        look.span("   Esc back", look.dim()),
    ])];
    lines.push(Line::default());
    if !p.found {
        lines.push(Line::from(look.span(
            "  not in the list any more (filter or sort changed)",
            look.dim(),
        )));
        return lines;
    }
    let field = |name: &str| look.span(format!("{name} "), look.dim());
    let mut facts = vec![
        Span::raw(" "),
        field("connections"),
        look.span(format!("{}   ", p.conns), Style::default()),
        field("requests"),
        look.span(format!("{}   ", p.requests), Style::default()),
        field("sent"),
        look.span(format!("{}   ", p.sent), Style::default()),
        field("security"),
        look.span(format!("{}   ", p.security), Style::default()),
        field("baseline"),
    ];
    facts.push(if p.on_list {
        look.span("yes", look.ok())
    } else {
        look.span("no (b to add)", look.warn())
    });
    if p.unresolved {
        facts.push(look.span("   unresolved", look.warn()));
    }
    lines.push(Line::from(facts));
    lines.push(Line::from(vec![
        Span::raw(" "),
        field("first seen"),
        look.span(format!("{}   ", p.first_seen), Style::default()),
        field("last seen"),
        look.span(&p.last_seen, Style::default()),
    ]));
    if !p.types.is_empty() {
        let text = p.types.join(" · ");
        lines.push(Line::from(vec![
            Span::raw(" "),
            field("types"),
            look.span(
                format::truncate(&text, width.saturating_sub(8)),
                Style::default(),
            ),
        ]));
    }
    lines.push(Line::default());
    lines.push(Line::from(look.span(" programs", look.dim())));
    if p.programs.is_empty() {
        lines.push(Line::from(look.span("   none recorded", look.dim())));
    }
    for program in &p.programs {
        lines.push(Line::from(look.span(
            format!("   {}", format::truncate(program, width.saturating_sub(4))),
            Style::default(),
        )));
    }
    lines.push(Line::default());
    match &p.chart {
        Some(chart) => {
            lines.push(Line::from(look.span(
                format!(" connections, last {} (w): {}", chart.window, chart.total),
                look.dim(),
            )));
            let spark = if look.ascii {
                format::sparkline_with(&chart.values, &format::ASCII_BARS)
            } else {
                chart.sparkline.clone()
            };
            lines.push(Line::from(vec![
                Span::raw("   "),
                look.span(spark, look.accent()),
            ]));
        }
        None => lines.push(Line::from(look.span(" connections: loading…", look.dim()))),
    }
    if !p.alerts.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(look.span(" alerts", look.dim())));
        for a in &p.alerts {
            lines.push(alert_line(a, look, width, false));
        }
    }
    lines.push(Line::default());
    lines.push(Line::from(look.span(format!(" {}", p.hint), look.dim())));
    lines
}

fn alert_text(a: &AlertRow, width: usize) -> String {
    let text = format!(
        "{}{} {}{}{}{}{}{}",
        mark(a.marked),
        match (&a.muted, a.acknowledged) {
            (Some(_), _) => "m",
            (None, true) => "✓",
            (None, false) => "!",
        },
        pad(&a.id.to_string(), 6),
        pad(&a.when, 6),
        pad(&a.host, 26),
        pad(&a.reason, 14),
        pad(&a.score, 8),
        a.process
    );
    pad(&text, width)
}

fn alert_line(a: &AlertRow, look: Look, width: usize, selected: bool) -> Line<'static> {
    let style = if selected {
        look.selected()
    } else if a.marked {
        look.accent().add_modifier(Modifier::BOLD)
    } else if a.acknowledged {
        look.dim()
    } else {
        look.error()
    };
    Line::from(look.span(alert_text(a, width), style))
}

/// The first row to show so `selected` stays on screen with `room` rows.
fn scroll(selected: usize, room: usize) -> usize {
    (selected + 1).saturating_sub(room)
}

/// `text` in pieces of at most `width` characters.
fn wrapped(text: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(width.max(1))
        .map(|c| c.iter().collect())
        .collect()
}

fn alert_detail(d: &AlertDetail, look: Look, width: usize) -> Vec<Line<'static>> {
    const LABEL: usize = 24;
    let state = match d.state.as_str() {
        "open" => look.error(),
        _ => look.dim(),
    };
    let mut lines = vec![
        Line::from(vec![
            look.span(
                format!(" {}  ", d.title),
                look.accent().add_modifier(Modifier::BOLD),
            ),
            look.span(d.state.clone(), state),
            look.span("   Esc back · j k other alerts", look.dim()),
        ]),
        Line::default(),
        Line::from(look.span(
            format!(" {} ({})", d.reason_title, d.reason),
            Style::default(),
        )),
        Line::from(look.span(format!(" {}", d.reason_text), look.dim())),
        Line::default(),
    ];
    for f in &d.facts {
        for (i, part) in wrapped(&f.value, width.saturating_sub(LABEL + 2))
            .into_iter()
            .enumerate()
        {
            let label = if i == 0 { f.label.as_str() } else { "" };
            lines.push(Line::from(vec![
                look.span(format!(" {}", pad(label, LABEL)), look.dim()),
                look.span(part, Style::default()),
            ]));
        }
    }
    lines
}

fn alerts_page(
    p: &AlertsPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    if let Some(d) = &p.detail {
        let footer = footer_line(&p.footer, width, look);
        return with_footer(alert_detail(d, look, width), footer, height);
    }
    let header = format!(
        "   {}{}{}{}{}process",
        pad("id", 6),
        pad("when", 6),
        pad("host", 26),
        pad("reason", 14),
        pad("score", 8)
    );
    let mut lines = vec![Line::from(look.span(header, look.dim()))];
    if let Some(empty) = &p.empty {
        lines.push(Line::from(look.span(format!("  {empty}"), look.dim())));
    }
    // One line is kept for the selected alert's note.
    let room = list_room(height).saturating_sub(1).max(1);
    let selected = p.selected.unwrap_or(0);
    let first = scroll(selected, room);
    for (i, a) in p.rows.iter().enumerate().skip(first).take(room) {
        areas.rows.push((top + lines.len() as u16, i as u64));
        lines.push(alert_line(a, look, width, a.selected));
        if a.selected {
            if let Some(note) = &a.note {
                lines.push(Line::from(look.span(
                    format!(
                        "        {}",
                        format::truncate(note, width.saturating_sub(9))
                    ),
                    look.dim(),
                )));
            }
        }
    }
    let footer = footer_line(
        &format!(
            "{} open · {} acknowledged · {} stored · {}",
            p.open,
            p.acknowledged,
            format::number(p.total),
            p.footer
        ),
        width,
        look,
    );
    with_footer(lines, footer, height)
}

fn programs_page(
    p: &ProgramsPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    if p.column_set != ColumnSet::Traffic {
        return programs_set_page(p, look, width, height, top, areas);
    }
    let wide = width >= NARROW as usize;
    let trend_w = trend_width(p.day, width);
    let fixed = 1 + 6 + 9 + 9 + 2 + 11 + 6 + if wide { trend_w + 1 } else { 0 };
    let path_w = width.saturating_sub(fixed).clamp(16, 60);
    let col = |id: &str| label(&p.columns, id).to_owned();
    let mut header = format!(
        " {}{}{}{}  {}{}",
        pad(&col("program"), path_w),
        lpad(&col("hosts"), 6),
        lpad(&col("conns"), 9),
        lpad(&col("sent"), 9),
        pad(&col("new"), 11),
        pad(&col("last"), 6)
    );
    if wide {
        header.push_str(&col("trend"));
    }
    let mut lines = vec![Line::from(look.span(header, look.dim()))];
    if p.loading {
        lines.push(Line::from(look.span("  loading…", look.dim())));
    } else if let Some(empty) = &p.empty {
        lines.push(Line::from(look.span(format!("  {empty}"), look.dim())));
    }
    // Each program, then its open tree's hosts (2.6 item 8), as one list of rows.
    let mut items: Vec<ProgramLine> = Vec::new();
    for r in &p.rows {
        items.push(ProgramLine::Program(r));
        if r.open && r.tree_loading {
            items.push(ProgramLine::Note("  └ loading…".into()));
        }
        items.extend(r.tree.iter().map(ProgramLine::Host));
        if let Some(more) = &r.tree_more {
            items.push(ProgramLine::Note(format!("  └ {more}")));
        }
    }
    let room = list_room(height);
    let selected_line = items
        .iter()
        .position(|l| match l {
            ProgramLine::Program(r) => r.selected,
            ProgramLine::Host(h) => h.selected,
            ProgramLine::Note(_) => false,
        })
        .unwrap_or(0);
    let first = scroll(selected_line, room);
    let mut row_index = items[..first.min(items.len())]
        .iter()
        .filter(|l| !matches!(l, ProgramLine::Note(_)))
        .count() as u64;
    for item in items.iter().skip(first).take(room) {
        let (cells, selected, has_new, new_text, trend_values, day) = match item {
            ProgramLine::Note(text) => {
                lines.push(Line::from(look.span(format!(" {text}"), look.dim())));
                continue;
            }
            ProgramLine::Program(r) => {
                let (conns, sent) = if p.per_second {
                    (&r.conns_rate, &r.sent_rate)
                } else {
                    (&r.conns, &r.sent)
                };
                let name = format!("{} {}", if r.open { "▾" } else { "▸" }, r.path);
                (
                    format!(
                        " {}{}{}{}  ",
                        pad(&name, path_w),
                        lpad(&r.hosts, 6),
                        lpad(conns, 9),
                        lpad(sent, 9)
                    ),
                    r.selected,
                    r.has_new,
                    r.new_hosts.clone(),
                    &r.trend_values,
                    &r.day,
                )
            }
            ProgramLine::Host(h) => {
                let (conns, sent) = if p.per_second {
                    (&h.conns_rate, &h.sent_rate)
                } else {
                    (&h.conns, &h.sent)
                };
                (
                    format!(
                        " {}{}{}{}  ",
                        pad(&tree_name(h), path_w),
                        lpad("", 6),
                        lpad(conns, 9),
                        lpad(sent, 9)
                    ),
                    h.selected,
                    !h.flags.is_empty(),
                    h.flags.join(" "),
                    &h.trend_values,
                    &h.day,
                )
            }
        };
        areas.rows.push((top + lines.len() as u16, row_index));
        row_index += 1;
        let last = match item {
            ProgramLine::Program(r) => &r.last,
            ProgramLine::Host(h) => &h.last,
            ProgramLine::Note(_) => unreachable!(),
        };
        let new = pad(if has_new { &new_text } else { "" }, 11);
        let last = pad(last, 6);
        let trend = if wide {
            row_trend(p.day, day, trend_values, trend_w, look)
        } else {
            String::new()
        };
        if selected {
            lines.push(Line::from(look.span(
                pad(&format!("{cells}{new}{last}{trend}"), width),
                look.selected(),
            )));
            continue;
        }
        let new_style = match item {
            ProgramLine::Host(h) if h.alerted => look.error(),
            _ => look.warn(),
        };
        lines.push(Line::from(vec![
            look.span(cells, Style::default()),
            look.span(new, new_style),
            look.span(last, Style::default()),
            look.span(trend, look.accent()),
        ]));
    }
    with_footer(lines, programs_footer(p, look, width), height)
}

fn programs_footer(p: &ProgramsPage, look: Look, width: usize) -> Line<'static> {
    if let Some(text) = &p.editing {
        return search_line(text, look);
    }
    let mut footer = String::new();
    if let Some(total) = p.total {
        footer.push_str(&format!("{} programs · ", format::number(total)));
    }
    if let Some(search) = &p.search {
        footer.push_str(&format!("matching \"{search}\" (Esc: all) · "));
    }
    if let Some(path) = &p.following {
        footer.push_str(&format!("following {} (F) · ", format::program_name(path)));
    }
    footer.push_str(&p.footer);
    footer_line(&footer, width, look)
}

/// Each program, then its open tree's hosts and notes, as one list of lines.
fn program_lines(p: &ProgramsPage) -> Vec<ProgramLine<'_>> {
    let mut items = Vec::new();
    for r in &p.rows {
        items.push(ProgramLine::Program(r));
        if r.open && r.tree_loading {
            items.push(ProgramLine::Note("  └ loading…".into()));
        }
        items.extend(r.tree.iter().map(ProgramLine::Host));
        if let Some(more) = &r.tree_more {
            items.push(ProgramLine::Note(format!("  └ {more}")));
        }
    }
    items
}

/// The program list in the *security* or *quality* column set.
fn programs_set_page(
    p: &ProgramsPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    let path_w = width
        .saturating_sub(1 + set_width(&p.columns))
        .clamp(16, 60);
    let mut lines = vec![Line::from(
        look.span(set_header(&p.columns, path_w), look.dim()),
    )];
    if p.loading {
        lines.push(Line::from(look.span("  loading…", look.dim())));
    } else if let Some(empty) = &p.empty {
        lines.push(Line::from(look.span(format!("  {empty}"), look.dim())));
    }
    let items = program_lines(p);
    let room = list_room(height);
    let selected_line = items
        .iter()
        .position(|l| match l {
            ProgramLine::Program(r) => r.selected,
            ProgramLine::Host(h) => h.selected,
            ProgramLine::Note(_) => false,
        })
        .unwrap_or(0);
    let first = scroll(selected_line, room);
    let mut row_index = items[..first.min(items.len())]
        .iter()
        .filter(|l| !matches!(l, ProgramLine::Note(_)))
        .count() as u64;
    for item in items.iter().skip(first).take(room) {
        let (name, cells, selected, alerted) = match item {
            ProgramLine::Note(text) => {
                lines.push(Line::from(look.span(format!(" {text}"), look.dim())));
                continue;
            }
            ProgramLine::Program(r) => (
                format!("{} {}", if r.open { "▾" } else { "▸" }, r.path),
                &r.cells,
                r.selected,
                false,
            ),
            ProgramLine::Host(h) => (tree_name(h), &h.cells, h.selected, h.alerted),
        };
        areas.rows.push((top + lines.len() as u16, row_index));
        row_index += 1;
        let text = format!(
            " {} {}",
            pad(&name, path_w.saturating_sub(1)),
            set_cells(&p.columns, cells)
        );
        if selected {
            lines.push(Line::from(look.span(pad(&text, width), look.selected())));
            continue;
        }
        lines.push(Line::from(look.span(
            text,
            if alerted {
                look.error()
            } else {
                Style::default()
            },
        )));
    }
    with_footer(lines, programs_footer(p, look, width), height)
}

/// The kperf page (ui-spec 5, phase 16 step 6; the mockup's kperf page): the module's line,
/// the summary and sections on the left, the selected one beside them, then the captures.
fn kperf_page(
    p: &KperfPage,
    look: Look,
    width: usize,
    height: usize,
    top: u16,
    areas: &mut Areas,
) -> Vec<Line<'static>> {
    let state_style = if p.failed {
        look.error().add_modifier(Modifier::BOLD)
    } else if p.state == "running" {
        look.ok()
    } else {
        look.dim()
    };
    let mut lines = vec![Line::from(vec![
        look.span(" kperf", look.bold()),
        look.span(format!("  v{}  ", p.version), look.dim()),
        look.span(format!("● {}", p.state), state_style),
        look.span(
            format!("  {}", p.health),
            if p.failed { look.error() } else { look.dim() },
        ),
    ])];
    if !p.found {
        lines.push(Line::default());
        for line in wrap(&p.description, width.saturating_sub(2)) {
            lines.push(Line::from(look.span(format!(" {line}"), Style::default())));
        }
        lines.push(Line::from(look.span(
            format!(" {}", format::truncate(&p.hint, width.saturating_sub(2))),
            look.dim(),
        )));
        return lines;
    }
    lines.push(Line::from(look.span(
        format!(" {}", format::truncate(&p.facts, width.saturating_sub(2))),
        look.dim(),
    )));
    if let Some(capture) = &p.capture {
        lines.push(Line::from(look.span(
            format!(" ● {}", format::truncate(capture, width.saturating_sub(4))),
            look.accent(),
        )));
    }
    for c in &p.conditions {
        lines.push(Line::from(look.span(
            format::truncate(
                &format!(" ! {}: {} (since {})", c.id, c.detail, c.since),
                width,
            ),
            look.warn(),
        )));
    }
    lines.push(Line::from(look.span(
        format!(" {}", "·".repeat(width.saturating_sub(2))),
        look.dim(),
    )));

    // Below the list: the captures (a header and up to three) and the footer.
    const LEFT: usize = 22;
    let right_w = width.saturating_sub(LEFT + 2);
    let free = height.saturating_sub(lines.len() + 1);
    let whole = kperf_panel(p, look, right_w, usize::MAX / 2).len();
    // A panel that needs the lines gets them: one capture then, and no blank line before it.
    let roomy = whole + 2 + p.captures.len().min(3) <= free;
    let shown = if roomy { 3 } else { 1 };
    let capture_lines = 1 + usize::from(roomy) + p.captures.len().min(shown);
    let room = free.saturating_sub(capture_lines).max(p.sections.len());
    let panel = kperf_panel(p, look, right_w, room);
    for i in 0..room {
        let mut spans = Vec::new();
        match p.sections.get(i) {
            Some(s) => {
                areas.rows.push((top + lines.len() as u16, s.index));
                let marker = if s.selected { " ▸ " } else { "   " };
                let tag_style = match s.tag.as_str() {
                    "log" => look.ok(),
                    "live" => look.accent(),
                    _ => look.dim(),
                };
                if s.selected {
                    spans.push(look.span(
                        format!("{marker}{}{}", pad(&s.label, 13), pad(&s.tag, 6)),
                        look.selected(),
                    ));
                } else {
                    spans.push(
                        look.span(format!("{marker}{}", pad(&s.label, 13)), Style::default()),
                    );
                    spans.push(look.span(pad(&s.tag, 6), tag_style));
                }
            }
            None => spans.push(Span::raw(" ".repeat(LEFT))),
        }
        spans.push(look.span("│ ", look.dim()));
        if let Some(line) = panel.get(i) {
            spans.extend(line.spans.iter().cloned());
        }
        lines.push(Line::from(spans));
    }
    if roomy {
        lines.push(Line::default());
    }
    let mut captures = vec![look.span(" captures", look.bold())];
    if p.captures.is_empty() {
        captures.push(look.span("  none yet · c starts one", look.dim()));
    }
    lines.push(Line::from(captures));
    for c in p.captures.iter().take(shown) {
        let text = format!(
            "   {}  {}  {} every {} for {}  {} rows  {} ago",
            c.id, c.state, c.sections, c.step, c.window, c.rows, c.started
        );
        lines.push(Line::from(look.span(
            format::truncate(&text, width),
            if c.running {
                look.accent()
            } else {
                Style::default()
            },
        )));
    }
    with_footer(lines, footer_line(&p.hint, width, look), height)
}

/// The panel beside kperf's section list: the summary's or a section's values in groups.
fn kperf_panel(p: &KperfPage, look: Look, width: usize, room: usize) -> Vec<Line<'static>> {
    let panel = &p.panel;
    let mut title = vec![
        look.span(panel.title.clone(), look.bold()),
        look.span(format!("  {}", panel.how), look.dim()),
    ];
    if !panel.at.is_empty() {
        title.push(look.span(format!("  {}", panel.at), look.dim()));
    }
    if let Some(l) = &panel.loading {
        let ring = ["○", "◔", "◑", "◕"][(l.percent as usize / 25).min(3)];
        title.push(look.span(format!("  {ring} {}", l.text), look.accent()));
    }
    let mut out = vec![Line::from(title)];
    let fit = room.saturating_sub(out.len() + panel.notes.len().min(2));
    out.extend(if panel.summary {
        kperf_summary(&panel.groups, look, width, fit)
    } else {
        cut_lines(
            panel
                .groups
                .iter()
                .flat_map(|g| group_lines(g, look, width))
                .collect(),
            fit,
            look,
        )
    });
    if let Some(empty) = &panel.empty {
        out.push(Line::from(
            look.span(format::truncate(empty, width), look.dim()),
        ));
    }
    for note in panel.notes.iter().take(2) {
        out.push(Line::from(look.span(
            format::truncate(&format!("note: {note}"), width),
            look.warn(),
        )));
    }
    out
}

/// `lines`, or as many as fit with the number left out on the last.
fn cut_lines(mut lines: Vec<Line<'static>>, fit: usize, look: Look) -> Vec<Line<'static>> {
    if lines.len() > fit {
        let left = lines.len() + 1 - fit.max(1);
        lines.truncate(fit.saturating_sub(1));
        lines.push(Line::from(
            look.span(format!("+{left} more lines"), look.dim()),
        ));
    }
    lines
}

/// The summary's groups: two columns where the width allows, one where the height does, else
/// each group's values as running text.
fn kperf_summary(
    groups: &[KperfGroup],
    look: Look,
    width: usize,
    fit: usize,
) -> Vec<Line<'static>> {
    const COLUMN: usize = 36;
    const GAP: usize = 3;
    let height = |g: &KperfGroup| 1 + g.items.len();
    // Values without a scale go on one line below.
    let (facts, asked): (Vec<&KperfGroup>, Vec<&KperfGroup>) =
        groups.iter().partition(|g| g.kind == GroupKind::Facts);
    if width >= 2 * COLUMN + GAP {
        let column = (width - GAP) / 2;
        // Each group goes under the shorter column.
        let mut sides: [Vec<Line<'static>>; 2] = [vec![], vec![]];
        for g in &asked {
            let side = usize::from(sides[1].len() < sides[0].len());
            sides[side].extend(group_lines(g, look, column));
        }
        let room = fit.saturating_sub(facts.len());
        let [left, right] = sides.map(|s| cut_lines(s, room, look));
        let mut lines = Vec::new();
        for i in 0..left.len().max(right.len()) {
            let mut spans = left.get(i).map(|l| l.spans.clone()).unwrap_or_default();
            let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
            spans.push(Span::raw(" ".repeat((column + GAP).saturating_sub(used))));
            spans.extend(right.get(i).map(|l| l.spans.clone()).unwrap_or_default());
            lines.push(Line::from(spans));
        }
        for g in facts {
            lines.extend(running_lines(g, look, width).into_iter().take(1));
        }
        return lines;
    }
    if asked.iter().map(|g| height(g)).sum::<usize>() <= fit {
        return asked
            .iter()
            .flat_map(|g| group_lines(g, look, width))
            .collect();
    }
    cut_lines(
        groups
            .iter()
            .flat_map(|g| running_lines(g, look, width))
            .collect(),
        fit,
        look,
    )
}

/// A group as running text: its question, then `name value` after `name value`.
fn running_lines(g: &KperfGroup, look: Look, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut spans = vec![look.span(format!("{}  ", g.title), look.bold())];
    let mut used = g.title.chars().count() + 2;
    for item in &g.items {
        let text = format!(
            "{} {}{}  ",
            item.label,
            item.value,
            if item.over { "!" } else { "" }
        );
        let n = text.chars().count();
        if used + n > width + 2 && used > 2 {
            lines.push(Line::from(std::mem::take(&mut spans)));
            spans.push(Span::raw("  "));
            used = 2;
        }
        used += n;
        spans.push(look.span(text, item_style(item, look)));
    }
    lines.push(Line::from(spans));
    lines
}

fn item_style(item: &KperfItem, look: Look) -> Style {
    if item.over {
        look.error().add_modifier(Modifier::BOLD)
    } else if item.missing {
        look.dim()
    } else {
        Style::default()
    }
}

/// A position in thousandths as one of `width` cells.
fn cell_of(at: u32, width: usize) -> usize {
    ((at as usize * width) / 1000).min(width.saturating_sub(1))
}

/// An item's scale in `width` cells: a bar, a point or a span, and `│` at the limit.
fn scale_cells(item: &KperfItem, kind: GroupKind, width: usize) -> String {
    let Some(at) = item.at else {
        return " ".repeat(width);
    };
    let mut cells = vec!['·'; width];
    match kind {
        GroupKind::Times => cells[cell_of(at, width)] = '●',
        GroupKind::Spans => {
            let from = cell_of(item.from.unwrap_or(at), width);
            let to = cell_of(at, width);
            if let Some(end) = item.end {
                cells[to..=cell_of(end, width).max(to)].fill('─');
            }
            cells[from..=to.max(from)].fill('█');
        }
        // A bar; something small still shows.
        _ => {
            let filled = (at as usize * width).div_ceil(1000);
            cells[..filled.min(width)].fill('█');
        }
    }
    if let Some(limit) = item.limit_at.filter(|_| kind != GroupKind::Errors) {
        cells[cell_of(limit, width)] = '│';
    }
    cells.into_iter().collect()
}

/// A group: its title and scale, a header for tables and spans, then a line per item.
fn group_lines(g: &KperfGroup, look: Look, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if g.columns.is_empty() {
        let mut title = vec![look.span(g.title.clone(), look.bold())];
        if !g.note.is_empty() {
            let room = width.saturating_sub(g.title.chars().count() + 2);
            let note = format!("  {}", format::truncate(&g.note, room));
            title.push(look.span(note, look.dim()));
        }
        lines.push(Line::from(title));
        const VALUE: usize = 11;
        const LABEL: usize = 16;
        // On a wide panel the names get the space first, then the scales.
        let label_w = (width.saturating_sub(VALUE + 10)).clamp(LABEL, 30);
        let scale_w = width.saturating_sub(label_w + VALUE + 1).min(24);
        for item in &g.items {
            let limit = if g.kind == GroupKind::Errors && !item.limit.is_empty() {
                format!(" {}", item.limit)
            } else {
                String::new()
            };
            let scale = if scale_w < 6 {
                String::new()
            } else if matches!(g.kind, GroupKind::Rates | GroupKind::Facts) {
                item.trend.clone()
            } else {
                scale_cells(item, g.kind, scale_w)
            };
            let used = label_w + VALUE + 1 + scale_w;
            let mut spans = vec![
                look.span(pad(&item.label, label_w), look.dim()),
                look.span(
                    lpad(
                        &format!("{}{}", item.value, if item.over { "!" } else { "" }),
                        VALUE,
                    ),
                    item_style(item, look),
                ),
                look.span(
                    format!(" {}", pad(&scale, scale_w)),
                    if item.over {
                        look.error()
                    } else {
                        look.accent()
                    },
                ),
            ];
            if used + limit.chars().count() <= width {
                spans.push(look.span(limit, look.dim()));
            }
            lines.push(Line::from(spans));
        }
        return lines;
    }
    // A row per interface, disk, host or resolver: its name, the cells that fit, then the scale.
    // The title stands over the names, which it tells.
    let cell_w = 10;
    let shown = (g.columns.len() - 1).min(width.saturating_sub(12) / cell_w);
    let cells_w = shown * cell_w;
    let label_w = width.saturating_sub(cells_w + 12).clamp(12, 30);
    let scale_w = width.saturating_sub(label_w + cells_w + 2).min(24);
    let mut header = String::new();
    for c in &g.columns[1..=shown] {
        header.push_str(&lpad(c, cell_w));
    }
    if scale_w >= 6 {
        header.push_str(&format!("  {}", format::truncate(&g.note, scale_w)));
    }
    lines.push(Line::from(vec![
        look.span(pad(&g.title, label_w), look.bold()),
        look.span(header, look.dim()),
    ]));
    for item in &g.items {
        let mut spans = vec![look.span(pad(&item.label, label_w), Style::default())];
        for (i, c) in item.cells.iter().take(shown).enumerate() {
            // The limit is on the p90 or p99, the second time of a span.
            let over = item.over && i == 1;
            spans.push(look.span(
                lpad(&format!("{c}{}", if over { "!" } else { "" }), cell_w),
                if over {
                    item_style(item, look)
                } else {
                    Style::default()
                },
            ));
        }
        if scale_w >= 6 {
            let scale = if g.kind == GroupKind::Spans {
                scale_cells(item, g.kind, scale_w)
            } else {
                item.trend.clone()
            };
            spans.push(look.span(format!("  {scale}"), look.accent()));
        }
        lines.push(Line::from(spans));
    }
    lines
}

/// One line of the Programs page: a program, a host of its open tree, or a note under it.
enum ProgramLine<'a> {
    Program(&'a ProgramRow),
    Host(&'a HostRow),
    Note(String),
}

fn module_page(p: &ModulePage, look: Look, width: usize) -> Vec<Line<'static>> {
    if !p.found {
        return vec![Line::from(
            look.span(format!(" {}: not reported by scribed", p.id), look.dim()),
        )];
    }
    let state_style = if p.failed {
        look.error().add_modifier(Modifier::BOLD)
    } else if p.state == "running" {
        look.ok()
    } else {
        look.dim()
    };
    let mut lines = vec![Line::from(vec![
        look.span(format!(" {}", p.id), look.bold()),
        look.span(format!("  v{}  ", p.version), look.dim()),
        look.span(format!("● {}", p.state), state_style),
        look.span(
            format!("  {}", p.health),
            if p.failed { look.error() } else { look.dim() },
        ),
    ])];
    lines.push(Line::from(look.span(
        format!(" {}", "·".repeat(width.saturating_sub(2))),
        look.dim(),
    )));
    let mut facts = vec![format!("drops {}", p.drops)];
    if !p.over_budget.is_empty() && p.over_budget != "0" {
        facts.push(format!("over budget {}", p.over_budget));
    }
    facts.push(if p.enabled { "on" } else { "off" }.into());
    lines.push(Line::from(
        look.span(format!(" {}", facts.join(" · ")), Style::default()),
    ));
    if !p.description.is_empty() {
        for line in wrap(&p.description, width.saturating_sub(2)) {
            lines.push(Line::from(look.span(format!(" {line}"), look.dim())));
        }
    }
    if !p.details.is_empty() {
        lines.push(Line::default());
        let key_w = p
            .details
            .iter()
            .map(|(k, _)| k.chars().count())
            .max()
            .unwrap_or(0)
            .min(28)
            + 2;
        for (key, value) in &p.details {
            lines.push(Line::from(vec![
                look.span(format!(" {}", pad(key, key_w)), look.dim()),
                look.span(
                    format::truncate(value, width.saturating_sub(key_w + 2)),
                    Style::default(),
                ),
            ]));
        }
    }
    if !p.conditions.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(look.span(" conditions", look.dim())));
        for c in &p.conditions {
            lines.push(Line::from(look.span(
                format!("   ! {}: {} (since {})", c.id, c.detail, c.since),
                look.warn(),
            )));
        }
    }
    lines.push(Line::default());
    lines.push(Line::from(look.span(format!(" {}", p.hint), look.dim())));
    lines
}

/// The desktop's Overview as plain lines (the terminal has no Overview page of its own: its
/// summary says the same).
fn overview_page(p: &OverviewPage, look: Look) -> Vec<Line<'static>> {
    let plain = |text: String| Line::from(look.span(text, Style::default()));
    let mut lines = vec![plain(format!(
        " {}",
        p.kpis
            .iter()
            .map(|k| format!("{} {}", k.label, k.value))
            .collect::<Vec<_>>()
            .join(" · ")
    ))];
    if let Some(chart) = &p.chart {
        lines.push(plain(format!(
            " per hour {} ({})",
            chart.sparkline, chart.total
        )));
    }
    lines.extend(
        p.busiest
            .iter()
            .map(|h| plain(format!(" {:>8}  {}", h.conns, h.name))),
    );
    if let Some(text) = &p.first_launch {
        lines.push(Line::from(look.span(format!(" {text}"), look.dim())));
    }
    lines
}

/// `text` in lines of at most `width` characters, broken at spaces.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(20);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Doctor: each finding with what to do, errors first.
fn doctor_page(p: &DoctorPage, look: Look, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        look.span(" Doctor", look.bold()),
        if p.problems > 0 {
            look.span(format!("  {} to look at", p.problems), look.error())
        } else {
            look.span("  all good", look.ok())
        },
    ])];
    for item in &p.items {
        lines.push(Line::default());
        let (tag, style) = match item.tone {
            DoctorTone::Error => ("✗", look.error().add_modifier(Modifier::BOLD)),
            DoctorTone::Warn => ("!", look.warn()),
            DoctorTone::Info => ("i", look.accent()),
            DoctorTone::Ok => ("✓", look.ok()),
        };
        lines.push(Line::from(vec![
            look.span(format!(" {tag} "), style),
            look.span(item.title.clone(), look.bold()),
        ]));
        for line in wrap(&item.detail, width.saturating_sub(4)) {
            lines.push(Line::from(look.span(format!("   {line}"), look.dim())));
        }
        for line in wrap(&item.fix, width.saturating_sub(4)) {
            lines.push(Line::from(
                look.span(format!("   {line}"), Style::default()),
            ));
        }
    }
    lines
}

fn settings_page(p: &SettingsPage, look: Look) -> Vec<Line<'static>> {
    if !p.available {
        return vec![Line::from(
            look.span(" the config is not available", look.dim()),
        )];
    }
    let mut lines = vec![Line::from(
        look.span(format!(" {} · loaded {}", p.path, p.loaded), look.dim()),
    )];
    lines.extend(
        p.toml
            .lines()
            .map(|l| Line::from(look.span(format!(" {l}"), Style::default()))),
    );
    lines
}
