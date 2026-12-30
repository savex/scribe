//! View models (ui-spec 2.3): one plain struct per page and for the summary, status bar and key
//! line, built from the [`Model`] and serialisable, so the TUI draws them and the desktop app gets
//! them as JSON. Strings are already formatted ([`crate::format`]); flags say what to colour.

use std::time::SystemTime;

use scribe_api::pb;
use scribe_core::ConnType;
use serde::Serialize;

use crate::access::Access;
use crate::conn::ConnState;
use crate::data::{alert_host, Model, Rates};
use crate::format::{self, age_ms, Severity};
use crate::live::{RowRate, SortBy};
use crate::settings::{ColumnSet, ViewSettings};
use crate::switch::{PendingView, SwitchKey, SwitchKind};
use crate::Message;

/// Shown where a value isn't known (yet).
pub const UNKNOWN: &str = "—";

/// Everything on screen.
#[derive(Debug, Clone, Serialize)]
pub struct Screen {
    /// `None` until the first status was read.
    pub summary: Option<Summary>,
    pub tabs: Vec<Tab>,
    pub page: PageView,
    /// States that change the whole screen (not reachable, version mismatch, hibernating, …).
    pub banners: Vec<Banner>,
    pub status_bar: StatusBar,
    pub key_line: KeyLine,
    /// The tray / menu-bar popover (desktop; the TUI ignores it).
    pub tray: Tray,
    /// `Loading programs…` while the page just opened waits for scribed's first answer (the
    /// status bar says it too when it has nothing else to say).
    pub loading: Option<String>,
}

// ------------------------------------------------------------------------------------- summary

/// The five summary lines (`top` style).
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub header: Header,
    pub flows: Flows,
    pub hosts: Hosts,
    pub sensor: SensorLine,
    pub store: Store,
    /// Critical metrics (specs 6.2.1), as scribed lists them.
    pub critical: Vec<Critical>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Header {
    pub version: String,
    /// UTC time of the last status.
    pub clock: String,
    pub uptime: String,
    /// `running` or `hibernating`.
    pub run_state: String,
    /// e.g. `15m left` while hibernating.
    pub run_detail: String,
    pub mode: String,
    pub profile: String,
    pub refresh: String,
    pub frozen: bool,
    /// Learn mode ends in … (`learn_until_ms`).
    pub learn_left: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Flows {
    pub total: String,
    pub new_per_s: String,
    /// New flows per second over the last polls as a sparkline (ui-spec 2.6 item 6), and its
    /// values in tenths, oldest first.
    pub new_trend: String,
    pub new_trend_values: Vec<u64>,
    pub payloads_per_s: String,
    pub dns_per_s: String,
    pub dropped: String,
    pub dropped_critical: bool,
    /// Past its limit (2.6 item 5): any drop is an error.
    pub dropped_tone: Severity,
    pub quic_held: String,
    /// Rising since the last poll: a warning.
    pub quic_tone: Severity,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hosts {
    pub total: String,
    pub new: String,
    pub plaintext: String,
    pub unresolved: String,
    pub alerts_open: String,
    pub alerts_acked: String,
    /// Open alerts: shown in red.
    pub alerts_critical: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SensorLine {
    pub name: String,
    /// `ok`, `fallback` or `detached`.
    pub health: String,
    /// Share of new flows with a process, when the sensor reports it.
    pub attribution: Option<String>,
    pub critical: bool,
    /// `fallback` or a low attribution: warning; `detached`: error.
    pub tone: Severity,
}

#[derive(Debug, Clone, Serialize)]
pub struct Sink {
    pub name: String,
    pub kind: String,
    pub health: String,
    pub detail: String,
    pub critical: bool,
    /// Not `ok` or spooling: warning; `down` or a spool growing since the last poll: error.
    pub tone: Severity,
    /// Events held in its spool, when it is spooling.
    pub spooled: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleChip {
    pub id: String,
    pub state: String,
    pub critical: bool,
    pub tone: Severity,
}

#[derive(Debug, Clone, Serialize)]
pub struct Store {
    pub state: Sink,
    pub sinks: Vec<Sink>,
    pub modules: Vec<ModuleChip>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Critical {
    pub kind: String,
    pub detail: String,
}

/// Critical kinds that colour the sensor field.
const SENSOR_KINDS: [&str; 3] = ["sensor_detached", "fallback_sensor", "attribution_low"];
/// … the drops field.
const DROP_KINDS: [&str; 1] = ["drops"];

impl Summary {
    pub fn build(model: &Model, settings: &ViewSettings) -> Option<Self> {
        let s = model.status()?;
        let now_ms = model.status_at().map_or(0, epoch_ms);
        let kinds: Vec<&str> = s.critical.iter().map(|c| c.kind.as_str()).collect();
        let has = |set: &[&str]| kinds.iter().any(|k| set.contains(k));
        let counters = s.counters.unwrap_or_default();
        let before = model.previous_status();
        let before_sink = |name: &str| {
            before
                .and_then(|b| b.storage.as_ref())
                .and_then(|st| {
                    st.state
                        .iter()
                        .chain(st.sinks.iter())
                        .find(|t| t.name == name)
                })
                .and_then(|t| format::spool_events(&t.detail))
        };
        let trend = model.new_per_s_trend();
        let Rates {
            payloads_per_s,
            dns_per_s,
        } = model.rates();
        let hibernating = s.run_state == "hibernating";
        let run_detail = match (hibernating, s.hibernating_until_ms) {
            (true, Some(until)) => format!(
                "{} left",
                format::age((until.saturating_sub(now_ms).max(0) / 1000) as u64)
            ),
            _ => String::new(),
        };
        let counts = model.host_counts;
        let show = |n: Option<u64>| n.map_or(UNKNOWN.to_owned(), format::number);
        let open = model.alerts.iter().filter(|a| !a.acknowledged).count() as u64;
        let acked = model.alerts.len() as u64 - open;
        let storage = s.storage.clone().unwrap_or_default();
        let sink = |t: &pb::StorageTarget| {
            let spool = format::spool_events(&t.detail);
            Sink {
                name: t.name.clone(),
                kind: t.kind.clone(),
                health: t.health.clone(),
                detail: t.detail.clone(),
                critical: t.health != "ok",
                tone: format::health_severity(&t.health)
                    .max(format::spool_severity(spool, before_sink(&t.name))),
                spooled: spool.map(format::number),
            }
        };
        let sensor = s.sensor.clone().unwrap_or_default();
        Some(Self {
            header: Header {
                version: s.daemon_version.clone(),
                clock: format::clock_utc(now_ms),
                uptime: format::uptime(s.uptime_s),
                run_state: s.run_state.clone(),
                run_detail,
                mode: s.mode.clone(),
                profile: s.profile.clone(),
                refresh: settings.refresh.clone(),
                frozen: settings.frozen(),
                learn_left: s
                    .learn_until_ms
                    .filter(|_| s.mode == "learn")
                    .map(|until| format::age_ms(until, now_ms)),
            },
            flows: Flows {
                total: format::number(counters.flows),
                new_per_s: format::rate(counters.flows_per_s),
                new_trend: if trend.len() > 1 {
                    format::sparkline(&trend)
                } else {
                    String::new()
                },
                new_trend_values: trend,
                payloads_per_s: format::rate(payloads_per_s),
                dns_per_s: format::rate(dns_per_s),
                dropped: format::number(counters.drops),
                dropped_critical: counters.drops > 0 || has(&DROP_KINDS),
                dropped_tone: format::dropped_severity(counters.drops, has(&DROP_KINDS)),
                quic_held: format::number(s.held_quic),
                quic_tone: format::rising_severity(s.held_quic, before.map(|b| b.held_quic)),
            },
            hosts: Hosts {
                total: show(counts.map(|c| c.total)),
                new: show(counts.map(|c| c.new)),
                plaintext: show(counts.map(|c| c.plaintext)),
                unresolved: show(counts.map(|c| c.unresolved)),
                alerts_open: format::number(open),
                alerts_acked: format::number(acked),
                alerts_critical: open > 0,
            },
            sensor: SensorLine {
                name: sensor.name.clone(),
                health: sensor.health.clone(),
                attribution: sensor.attribution.as_ref().and_then(|a| {
                    let all = a.attributed + a.missed;
                    (all > 0).then(|| format::percent(a.attributed as f64 / all as f64))
                }),
                critical: sensor.health != "ok" || has(&SENSOR_KINDS),
                tone: format::health_severity(&sensor.health).max(if has(&SENSOR_KINDS) {
                    Severity::Warning
                } else {
                    Severity::Normal
                }),
            },
            store: Store {
                state: storage.state.as_ref().map(sink).unwrap_or(Sink {
                    name: "state".into(),
                    kind: UNKNOWN.into(),
                    health: UNKNOWN.into(),
                    detail: String::new(),
                    critical: false,
                    tone: Severity::Normal,
                    spooled: None,
                }),
                sinks: storage.sinks.iter().map(sink).collect(),
                modules: s
                    .modules
                    .iter()
                    .filter(|m| m.enabled)
                    .map(|m| ModuleChip {
                        id: m.id.clone(),
                        state: m.state.clone(),
                        critical: m.state == "failed",
                        tone: format::health_severity(&m.state),
                    })
                    .collect(),
            },
            critical: s
                .critical
                .iter()
                .map(|c| Critical {
                    kind: c.kind.clone(),
                    detail: c.detail.clone(),
                })
                .collect(),
        })
    }

    /// The five lines as plain text (for logs, tests and terminals without colour).
    pub fn lines(&self) -> [String; 5] {
        let h = &self.header;
        let mut state = h.run_state.clone();
        if !h.run_detail.is_empty() {
            state = format!("{state} {}", h.run_detail);
        }
        let learn = h
            .learn_left
            .as_ref()
            .map(|l| format!(" ({l} left)"))
            .unwrap_or_default();
        let line1 = format!(
            "scribe {} - {} up {}, {state}, mode {}{learn}, profile {}, refresh {}{}",
            h.version,
            h.clock,
            h.uptime,
            h.mode,
            if h.profile.is_empty() {
                UNKNOWN
            } else {
                &h.profile
            },
            h.refresh,
            if h.frozen { " FROZEN" } else { "" }
        );
        let f = &self.flows;
        let line2 = format!(
            "Flows:  {} total, {} new/s, {} payload/s, {} dns/s, {} dropped, {} quic held",
            f.total, f.new_per_s, f.payloads_per_s, f.dns_per_s, f.dropped, f.quic_held
        );
        let o = &self.hosts;
        let line3 = format!(
            "Hosts:  {} total, {} new, {} plaintext, {} unresolved, {} alerts open, {} acked",
            o.total, o.new, o.plaintext, o.unresolved, o.alerts_open, o.alerts_acked
        );
        let s = &self.sensor;
        let line4 = format!(
            "Sensor: {} {}{}",
            s.name,
            s.health,
            s.attribution
                .as_ref()
                .map(|a| format!(", {a} attributed"))
                .unwrap_or_default()
        );
        let t = &self.store;
        let target = |s: &Sink| {
            let mut out = format!("{} {} {}", s.name, s.kind, s.health);
            if !s.detail.is_empty() {
                out.push_str(&format!(" ({})", s.detail));
            }
            out
        };
        let mut parts = vec![target(&t.state)];
        parts.extend(t.sinks.iter().map(target));
        let modules = if t.modules.is_empty() {
            "none".to_owned()
        } else {
            t.modules
                .iter()
                .map(|m| {
                    if m.state == "running" {
                        m.id.clone()
                    } else {
                        format!("{} {}", m.id, m.state)
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        let line5 = format!("Store:  {}  Mods: {modules}", parts.join(" · "));
        [line1, line2, line3, line4, line5]
    }
}

fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

// ------------------------------------------------------------------------------------- banners

/// A state that changes the whole screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "banner", rename_all = "snake_case")]
pub enum Banner {
    Connecting {
        socket: String,
    },
    /// "Can't reach scribed".
    Unreachable {
        socket: String,
        error: String,
        retry_in: String,
    },
    /// Permission denied or not the real scribed.
    Refused {
        socket: String,
        error: String,
    },
    VersionMismatch {
        daemon_version: String,
        daemon_api: u32,
        our_api: u32,
        text: String,
    },
    Hibernating {
        until: Option<String>,
        by: String,
    },
    /// Nothing recorded yet (first launch, learn mode).
    FirstLaunch {
        text: String,
    },
    ModuleFailed {
        modules: Vec<String>,
        text: String,
    },
}

pub fn banners(model: &Model) -> Vec<Banner> {
    let mut out = Vec::new();
    match &model.conn {
        ConnState::Connecting { socket } if model.status().is_none() => {
            out.push(Banner::Connecting {
                socket: socket.clone(),
            })
        }
        ConnState::Unreachable {
            socket,
            error,
            retry_in_ms,
        } => out.push(Banner::Unreachable {
            socket: socket.clone(),
            error: error.clone(),
            retry_in: format::age(retry_in_ms.div_ceil(1000)),
        }),
        ConnState::Refused { socket, error, .. } => out.push(Banner::Refused {
            socket: socket.clone(),
            error: error.clone(),
        }),
        ConnState::VersionMismatch {
            daemon_version,
            daemon_api,
            our_api,
            ..
        } => out.push(Banner::VersionMismatch {
            daemon_version: daemon_version.clone(),
            daemon_api: *daemon_api,
            our_api: *our_api,
            text: format!(
                "scribed {daemon_version} speaks API version {daemon_api}, this program {our_api}: \
                 install matching versions"
            ),
        }),
        _ => {}
    }
    if !model.conn.is_connected() {
        return out;
    }
    let Some(s) = model.status() else {
        return out;
    };
    if s.run_state == "hibernating" {
        out.push(Banner::Hibernating {
            until: s
                .hibernating_until_ms
                .map(|ms| format!("{} UTC", format::clock_utc(ms))),
            by: s.hibernated_by.clone(),
        });
    }
    let flows = s.counters.as_ref().map_or(0, |c| c.flows);
    if flows == 0 && model.host_counts.is_none_or(|c| c.total == 0) {
        out.push(Banner::FirstLaunch {
            text: if s.mode == "learn" {
                "nothing recorded yet: scribed is learning which hosts are normal".into()
            } else {
                "nothing recorded yet".into()
            },
        });
    }
    let failed: Vec<String> = s
        .modules
        .iter()
        .filter(|m| m.state == "failed")
        .map(|m| m.id.clone())
        .collect();
    if !failed.is_empty() {
        let reasons: Vec<String> = s
            .modules
            .iter()
            .filter(|m| m.state == "failed")
            .map(|m| format!("{}: {}", m.id, m.health))
            .collect();
        out.push(Banner::ModuleFailed {
            modules: failed,
            text: format!("module failed — {}", reasons.join("; ")),
        });
    }
    out
}

// ---------------------------------------------------------------------------------- status bar

/// The line under the page.
#[derive(Debug, Clone, Serialize)]
pub struct StatusBar {
    /// Switches counting down.
    pub pending: Vec<PendingView>,
    /// An action on marked rows waiting for its one confirmation (ui-spec 2.6 item 7).
    pub confirm: Option<String>,
    /// The question wants one of its own keys (a mode, how long to mute): Enter is no answer.
    pub choice: bool,
    pub message: Option<Message>,
    /// Critical metrics first: `kind: detail`.
    pub critical: Vec<String>,
    /// Connection state, right-aligned: `connected · /var/run/scribe/api.sock`.
    pub connection: String,
    pub connected: bool,
    /// The left part as one line: countdowns, else the message, else critical metrics, else
    /// `ready`.
    pub text: String,
    /// How to colour `text`: countdown (inverted), a message's level, or critical.
    pub tone: Tone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Countdown,
    Ok,
    Info,
    Warn,
    Error,
    Critical,
    Quiet,
}

impl StatusBar {
    pub fn build(
        model: &Model,
        pending: Vec<PendingView>,
        confirm: Option<&str>,
        message: Option<&Message>,
    ) -> Self {
        let critical: Vec<String> = model
            .status()
            .filter(|_| model.conn.is_connected())
            .map(|s| {
                s.critical
                    .iter()
                    .map(|c| format!("{}: {}", c.kind, c.detail))
                    .collect()
            })
            .unwrap_or_default();
        let (connection, connected) = match &model.conn {
            ConnState::Connected { socket } => (format!("connected · {socket}"), true),
            ConnState::Connecting { socket } => (format!("connecting · {socket}"), false),
            ConnState::Unreachable { retry_in_ms, .. } => (
                format!(
                    "can't reach scribed · retry in {}",
                    format::age(retry_in_ms.div_ceil(1000))
                ),
                false,
            ),
            ConnState::Refused { .. } => ("refused by the socket".into(), false),
            ConnState::VersionMismatch { .. } => ("API version mismatch".into(), false),
        };
        let (text, tone) = if let Some(question) = confirm {
            (question.to_owned(), Tone::Countdown)
        } else if !pending.is_empty() {
            let several = pending.len() > 1;
            let parts: Vec<String> = pending
                .iter()
                .map(|p| {
                    let left = format::countdown(p.ms_left, 3);
                    if several {
                        format!("{} → {} {left}", p.label, p.to)
                    } else {
                        format!("{} {} → {} in {left}", p.label, p.from, p.to)
                    }
                })
                .collect();
            let mut text = parts.join(crate::JOIN);
            if pending.len() <= 2 {
                text.push_str("  Enter now · Esc cancel");
            }
            (text, Tone::Countdown)
        } else if let Some(m) = message {
            let tone = match m.level {
                crate::Level::Ok => Tone::Ok,
                crate::Level::Info => Tone::Info,
                crate::Level::Warn => Tone::Warn,
                crate::Level::Error => Tone::Error,
            };
            (m.text.clone(), tone)
        } else if !critical.is_empty() {
            (format!("! {}", critical.join(" · ")), Tone::Critical)
        } else if model
            .status()
            .is_some_and(|s| s.run_state == "hibernating" && model.conn.is_connected())
        {
            (
                "hibernating: capture paused, nothing recorded · h to wake up".into(),
                Tone::Quiet,
            )
        } else {
            ("ready".into(), Tone::Quiet)
        };
        Self {
            pending,
            confirm: confirm.map(str::to_owned),
            choice: false,
            message: message.cloned(),
            critical,
            connection,
            connected,
            text,
            tone,
        }
    }
}

// ------------------------------------------------------------------------------- tabs and keys

/// A page on the tab row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tab {
    /// `1` … `9`, `0`.
    pub key: String,
    pub label: String,
    pub active: bool,
    /// A module that is off: listed dimmed, its page can turn it on.
    pub off: bool,
    /// Where the desktop's navigation lists it (the TUI's tab row ignores it).
    pub section: Section,
}

/// A navigation section of the desktop window (ui-spec 4: a Modules section).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// Hosts, Alerts, Programs.
    Main,
    /// One page per module built in.
    Modules,
    /// Keys, Settings and Doctor.
    More,
}

/// The HIEW-style key line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyLine {
    pub items: Vec<KeyItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyItem {
    pub key: String,
    pub label: String,
    pub active: bool,
}

// ------------------------------------------------------------------------------------- pages

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "page", rename_all = "snake_case")]
pub enum PageView {
    Keys(KeysPage),
    Overview(OverviewPage),
    Doctor(crate::doctor::DoctorPage),
    Hosts(HostsPage),
    HostDetail(HostDetail),
    /// The terminal's cleanup panel (`C`), over the list it was opened from.
    Cleanup(CleanupPage),
    Alerts(AlertsPage),
    Programs(ProgramsPage),
    Module(ModulePage),
    /// kperf's own page (ui-spec 5, phase 16 step 6).
    Kperf(crate::kperf::KperfPage),
    Settings(SettingsPage),
}

#[derive(Debug, Clone, Serialize)]
pub struct KeysPage {
    pub pages: Vec<(String, String)>,
    pub keys: Vec<(String, String)>,
    pub switches: Vec<SwitchRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchRow {
    pub key: String,
    pub label: String,
    pub values: Vec<String>,
    pub current: String,
    pub kind: SwitchKind,
    pub call: String,
}

/// The fixed key help of the Keys page.
pub fn keys_page(
    tabs: &[Tab],
    current: &dyn Fn(SwitchKey) -> String,
    access: &Access,
    quits: bool,
) -> KeysPage {
    let mut keys = vec![
        ("j k ↑ ↓".into(), "move · PgUp PgDn Home End".into()),
        (
            "Enter".into(),
            "open (host details, hosts of a program) · applies switches now".into(),
        ),
        ("Esc".into(), "back · cancels switches".into()),
        (
            "Alt+L C A".into(),
            "mode learn / caution / alert, after the countdown (Option on a Mac)".into(),
        ),
        (
            "a / M / u".into(),
            "on Alerts: acknowledge / mute for a while / undo either (also Ctrl+Z, Cmd+Z in the desktop app)".into(),
        ),
        (
            "D Enter p A".into(),
            "on Alerts: details / show the host / the program / mark all shown".into(),
        ),
        (
            "b / B".into(),
            "add the host to the baseline / remove it".into(),
        ),
        ("/".into(), "search hosts or programs by name".into()),
        (
            "X".into(),
            "clear every filter and the search".into(),
        ),
        (
            "f Alerts".into(),
            "list open, acknowledged or all alerts, at once".into(),
        ),
        (
            "Space / U".into(),
            "mark the row and move on (hosts, alerts) / unmark all · then b B a act on every marked row"
                .into(),
        ),
        (
            "F".into(),
            "follow the selected host or program when the live sort moves it".into(),
        ),
        (
            "< > / r".into(),
            "sort by the column before / after · reverse the order".into(),
        ),
        (
            "→ / ←".into(),
            "open / close a program's hosts (Programs) or a domain's hosts (Hosts by domain) in place"
                .into(),
        ),
        (
            "Backspace".into(),
            "back to the alert or program a page was opened from".into(),
        ),
        ("e".into(), "on a module's page: turn it on or off".into()),
        ("? F1".into(), "this page".into()),
    ];
    if quits {
        keys.push(("C".into(), "delete old alerts or connections".into()));
        keys.push(("q".into(), "quit".into()));
    }
    if let Some(why) = access.refusal() {
        keys.push(("control".into(), format!("read only: {why}")));
    } else if let Some(by) = access.elevation() {
        keys.push((
            "control".into(),
            format!("after an administrator's password ({by}), asked at each switch or action"),
        ));
    }
    KeysPage {
        pages: tabs
            .iter()
            .map(|t| (t.key.clone(), t.label.clone()))
            .collect(),
        keys,
        switches: SwitchKey::ALL
            .into_iter()
            .map(|k| SwitchRow {
                key: k.key().to_string(),
                label: k.label().into(),
                values: k.values().iter().map(|v| (*v).to_owned()).collect(),
                current: current(k),
                kind: k.kind(),
                call: k.call().into(),
            })
            .collect(),
    }
}

/// What the live view adds to a row (ui-spec 2.6 tier A), worked out by the [`crate::ui::Ui`].
#[derive(Debug, Clone, Default)]
pub struct RowLive {
    /// Since the reading before; `None` until the row was read twice.
    pub rate: Option<RowRate>,
    /// New connections per poll, oldest first.
    pub trend: Vec<u64>,
    /// Connections in each of the last 24 hours, oldest first; empty until read, or when the
    /// list shows the polls' trend instead.
    pub day: Vec<u64>,
    /// Something since the last refresh.
    pub active: bool,
    pub marked: bool,
}

/// A list column's header (ui-spec 2.6 item 4): the sorted one carries an arrow, and a click on
/// a sortable one (desktop) sorts by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Column {
    /// `name`, `type`, `conns`, `sent`, `last`, `security`, `trend`, `flags` (hosts); `program`,
    /// `hosts`, `conns`, `sent`, `new`, `last`, `trend` (programs).
    pub id: String,
    /// The header text, with `▼` / `▲` on the sorted column.
    pub label: String,
    /// The sort switch's value a click on it sets; `None`: not sortable.
    pub sort: Option<String>,
    /// `desc` or `asc` when the list is sorted by it.
    pub sorted: Option<String>,
    /// Right-aligned numbers.
    pub numeric: bool,
}

/// The columns of a list: `(id, label, sort value, numeric)`, the sorted one marked from the
/// sort switch's `sort` and `reverse`.
pub fn columns(
    spec: &[(&str, &str, Option<&str>, bool)],
    sort: &str,
    reverse: bool,
) -> Vec<Column> {
    let by = SortBy::from_setting(sort);
    spec.iter()
        .map(|(id, label, value, numeric)| {
            let sorted = value.is_some_and(|v| v == sort);
            let arrow = crate::live::arrow(by, reverse);
            Column {
                id: (*id).into(),
                label: if sorted {
                    format!("{label}{arrow}")
                } else {
                    (*label).into()
                },
                sort: value.map(str::to_owned),
                sorted: sorted.then(|| if arrow == "▲" { "asc" } else { "desc" }.into()),
                numeric: *numeric,
            }
        })
        .collect()
}

/// The host list's columns for the column set (`v`, ui-spec 2.6 item 10); `day`: the trend column
/// holds the 24-hour strips.
pub fn host_columns(settings: &ViewSettings, day: bool) -> Vec<Column> {
    let per_s = settings.per_second();
    let trend = if day { "last 24 h" } else { "trend" };
    let name = ("name", "host", Some("name"), false);
    let conns = (
        "conns",
        if per_s { "conns/s" } else { "conns" },
        Some("connections"),
        true,
    );
    let last = ("last", "last", Some("last seen"), false);
    let conn_type = ("type", "type", None, false);
    let spec: Vec<(&str, &str, Option<&str>, bool)> = match settings.column_set() {
        ColumnSet::Traffic => vec![
            name,
            conn_type,
            conns,
            (
                "sent",
                if per_s { "sent/s" } else { "sent" },
                Some("sent"),
                true,
            ),
            last,
            ("security", "security", None, false),
            ("trend", trend, None, false),
            ("flags", "flags", None, false),
        ],
        ColumnSet::Security => vec![
            name,
            conn_type,
            ("security", "security", None, false),
            ("ech", "ech", None, false),
            ("score", "score", None, true),
            ("flags", "flags", None, false),
            last,
        ],
        ColumnSet::Quality => vec![
            name,
            conns,
            ("handshake", "handshake", None, true),
            ("rtt", "rtt", None, true),
            ("retrans", "retrans", None, true),
            last,
        ],
    };
    columns(&spec, &settings.sort, settings.reverse)
}

/// The program list's columns for the column set.
pub fn program_columns(settings: &ViewSettings, day: bool) -> Vec<Column> {
    let per_s = settings.per_second();
    let trend = if day { "last 24 h" } else { "trend" };
    let program = ("program", "program", Some("name"), false);
    let hosts = ("hosts", "hosts", None, true);
    let last = ("last", "last", Some("last seen"), false);
    let spec: Vec<(&str, &str, Option<&str>, bool)> = match settings.column_set() {
        ColumnSet::Traffic => vec![
            program,
            hosts,
            (
                "conns",
                if per_s { "conns/s" } else { "conns" },
                Some("connections"),
                true,
            ),
            (
                "sent",
                if per_s { "sent/s" } else { "sent" },
                Some("sent"),
                true,
            ),
            ("new", "new hosts", None, false),
            last,
            ("trend", trend, None, false),
        ],
        ColumnSet::Security => vec![
            program,
            hosts,
            ("new", "new hosts", None, false),
            ("alerts", "alerts", None, true),
            ("score", "score", None, true),
            last,
        ],
        ColumnSet::Quality => vec![
            program,
            hosts,
            ("handshake", "handshake", None, true),
            ("rtt", "rtt", None, true),
            ("retrans", "retrans", None, true),
            last,
        ],
    };
    columns(&spec, &settings.sort, settings.reverse)
}

/// The highest score of the alerts held about any of `hosts`.
fn hosts_score(model: &Model, hosts: &[String]) -> Option<u32> {
    model
        .alerts
        .iter()
        .filter(|a| hosts.iter().any(|h| h == alert_host(a)))
        .map(|a| a.score)
        .filter(|s| *s > 0)
        .max()
}

fn score_text(score: Option<u32>) -> String {
    score.map_or(UNKNOWN.into(), |s| s.to_string())
}

/// The cells after the name of a host row in a column set other than *traffic* (2.6 item 10),
/// one per column of `columns` but the first; `members` are a domain's hosts (or the host).
pub fn host_cells(
    columns: &[Column],
    model: &Model,
    h: &pb::Host,
    row: &HostRow,
    members: &[String],
    per_second: bool,
) -> Vec<String> {
    let times = || {
        model
            .quality
            .as_ref()
            .map(|q| q.hosts(members))
            .unwrap_or_default()
    };
    columns
        .iter()
        .skip(1)
        .map(|c| match c.id.as_str() {
            "type" => row.types.clone(),
            "security" => row.security.clone(),
            "ech" => if h.ech { "ech" } else { UNKNOWN }.into(),
            "score" => score_text(hosts_score(model, members)),
            "flags" => row.flags.join(" "),
            "last" => row.last.clone(),
            "conns" if per_second => row.conns_rate.clone(),
            "conns" => row.conns.clone(),
            "handshake" => times().handshake_text(),
            "rtt" => times().rtt_text(),
            "retrans" => times().retrans_text(),
            _ => String::new(),
        })
        .collect()
}

/// The cells after the name of a program row in a column set other than *traffic*.
pub fn program_cells(
    columns: &[Column],
    model: &Model,
    p: &pb::Process,
    row: &ProgramRow,
) -> Vec<String> {
    let mine = || {
        model
            .alerts
            .iter()
            .filter(|a| a.process_path.as_deref() == Some(p.path.as_str()))
    };
    let times = || {
        model
            .quality
            .as_ref()
            .map(|q| q.program(&p.path))
            .unwrap_or_default()
    };
    columns
        .iter()
        .skip(1)
        .map(|c| match c.id.as_str() {
            "hosts" => row.hosts.clone(),
            "new" => row.new_hosts.clone(),
            "alerts" => format::number(mine().filter(|a| !a.acknowledged).count() as u64),
            "score" => score_text(mine().map(|a| a.score).filter(|s| *s > 0).max()),
            "last" => row.last.clone(),
            "handshake" => times().handshake_text(),
            "rtt" => times().rtt_text(),
            "retrans" => times().retrans_text(),
            _ => String::new(),
        })
        .collect()
}

/// The cells of a host listed under program `path` (Programs, `→`) in the program columns of
/// a set other than *traffic*: its flags as the new column, its own alerts and times.
pub fn tree_host_cells(
    columns: &[Column],
    model: &Model,
    path: &str,
    row: &HostRow,
) -> Vec<String> {
    let times = || {
        model
            .quality
            .as_ref()
            .map(|q| q.pair(&row.name, path))
            .unwrap_or_default()
    };
    let name = std::slice::from_ref(&row.name);
    columns
        .iter()
        .skip(1)
        .map(|c| match c.id.as_str() {
            "new" => row.flags.join(" "),
            "alerts" => format::number(
                model
                    .alerts
                    .iter()
                    .filter(|a| alert_host(a) == row.name && !a.acknowledged)
                    .count() as u64,
            ),
            "score" => score_text(hosts_score(model, name)),
            "last" => row.last.clone(),
            "handshake" => times().handshake_text(),
            "rtt" => times().rtt_text(),
            "retrans" => times().retrans_text(),
            _ => String::new(),
        })
        .collect()
}

/// A rate column's text: `—` until the row was read twice.
fn conns_rate(rate: Option<RowRate>) -> String {
    rate.map_or(UNKNOWN.into(), |r| format::rate(r.conns_per_s))
}

fn sent_rate(rate: Option<RowRate>) -> String {
    rate.map_or(UNKNOWN.into(), |r| format::bytes_rate(r.bytes_per_s))
}

fn trend_line(values: &[u64]) -> String {
    if values.is_empty() {
        String::new()
    } else {
        format::sparkline(values)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRow {
    pub index: u64,
    /// The name (a host known only by its address is named by it).
    pub name: String,
    pub conns: String,
    /// Connections per second since the last refresh (ui-spec 2.6 item 1); `—` until read twice.
    pub conns_rate: String,
    pub requests: String,
    pub sent: String,
    /// Bytes sent per second since the last refresh.
    pub sent_rate: String,
    /// New connections per poll over the last polls (2.6 item 6), and its values.
    pub trend: String,
    pub trend_values: Vec<u64>,
    /// Connections in each of the last 24 hours, oldest first, and their shades (0–6,
    /// [`format::SHADE_STEPS`]); empty when the trend above is shown instead.
    pub day_values: Vec<u64>,
    pub day: Vec<u8>,
    /// Something since the last refresh (2.6 item 2).
    pub active: bool,
    /// Marked (Space) for `b` / `B` (2.6 item 7).
    pub marked: bool,
    pub last: String,
    /// Its connections' types, most first: `DNS, HTTP? +1` (`?`: a guess), or `—`.
    pub types: String,
    /// `tls`, `plain`, `tls·plain`, `tls·ech`, or `—`.
    pub security: String,
    /// `new`, `unres`, `alert` as they apply.
    pub flags: Vec<String>,
    pub plaintext: bool,
    pub new: bool,
    pub alerted: bool,
    pub selected: bool,
    /// 0 for a row of the list, 1 for a host under an open domain or program (2.6 items 8–9).
    pub depth: u8,
    /// A domain's row (`g`): its hosts, counters added up; `None` for a host.
    pub group: Option<u64>,
    /// A domain whose hosts are listed under it.
    pub open: bool,
    /// In a column set other than *traffic*: the cells after the name, one per column.
    pub cells: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostsPage {
    /// The filter buttons above the list: active, new, flagged, all.
    pub filters: Vec<FilterButton>,
    /// The type picker beside them: `hosts:type:all`, then one per type.
    pub types: Vec<FilterButton>,
    /// The header (2.6 item 4).
    pub columns: Vec<Column>,
    /// Rate columns instead of totals (`d`).
    pub per_second: bool,
    /// Only active hosts (`x`).
    pub active_only: bool,
    /// Folded by domain (`g`, 2.6 item 9).
    pub domains: bool,
    /// The columns shown (`v`, 2.6 item 10); other than *traffic*, rows carry `cells`.
    pub column_set: ColumnSet,
    /// Marked hosts, on screen or not.
    pub marked: u64,
    /// The host the cursor follows (`F`).
    pub following: Option<String>,
    /// Rows on screen; `None` while their page loads.
    pub rows: Vec<Option<HostRow>>,
    pub first: u64,
    pub selected: u64,
    pub total: Option<u64>,
    pub sort: String,
    pub filter: String,
    pub process: Option<String>,
    /// Opened from a program, one of its hosts or an alert: Backspace goes back to `back_to`.
    pub back: bool,
    pub back_to: String,
    pub search: Option<String>,
    /// The search being typed (`/`), shown instead of the footer.
    pub editing: Option<String>,
    /// What an empty list says.
    /// The trend column holds 24-hour strips (totals shown), not the polls' trend (rates, `d`).
    pub day: bool,
    /// Connections per hour above the list, with the selected row's part of them.
    pub chart: Option<ListChart>,
    pub empty: Option<String>,
    pub footer: String,
    /// The open host's details (desktop: a drawer beside the list; the TUI shows
    /// [`PageView::HostDetail`] instead).
    pub detail: Option<Box<HostDetail>>,
}

/// A host's types, at most `max` by name.
pub fn types(h: &pb::Host, max: usize) -> String {
    if h.types.is_empty() {
        UNKNOWN.into()
    } else {
        scribe_api::types_text(&h.types, max)
    }
}

pub fn security(h: &pb::Host) -> String {
    let mut parts = Vec::new();
    if h.tls_seen {
        parts.push("tls");
    }
    if h.plaintext_seen {
        parts.push("plain");
    }
    if h.ech {
        parts.push("ech");
    }
    if parts.is_empty() {
        UNKNOWN.into()
    } else {
        parts.join("·")
    }
}

pub fn host_row(
    model: &Model,
    h: &pb::Host,
    index: u64,
    selected: bool,
    now_ms: i64,
    live: &RowLive,
) -> HostRow {
    let alerted = model.alerted(&h.name);
    let mut flags = Vec::new();
    if !h.on_list {
        flags.push("new".to_owned());
    }
    if h.unresolved {
        flags.push("unres".into());
    }
    if alerted {
        flags.push("alert".into());
    }
    HostRow {
        index,
        name: h.name.clone(),
        conns: format::number(h.conn_count),
        conns_rate: conns_rate(live.rate),
        requests: format::number(h.req_count),
        sent: format::bytes(h.bytes_out),
        sent_rate: sent_rate(live.rate),
        trend: trend_line(&live.trend),
        trend_values: live.trend.clone(),
        day_values: live.day.clone(),
        day: live.day.iter().map(|&n| format::shade(n)).collect(),
        active: live.active,
        marked: live.marked,
        last: age_ms(now_ms, h.last_seen_ms),
        types: types(h, 2),
        security: security(h),
        flags,
        plaintext: h.plaintext_seen,
        new: !h.on_list,
        alerted,
        selected,
        depth: 0,
        group: None,
        open: false,
        cells: Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Chart {
    /// `1h`, `24h`, `7d`.
    pub window: String,
    pub sparkline: String,
    /// Connections per bucket, oldest first.
    pub values: Vec<u64>,
    pub total: String,
}

/// The chart above the host and program lists: every connection per hour over the last 24 hours,
/// and the selected row's share of each hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListChart {
    /// Connections per hour, oldest first; never less than the row's.
    pub values: Vec<u64>,
    pub total: String,
    /// The selected row; empty until its hours are read.
    pub name: String,
    pub row_values: Vec<u64>,
    pub row_total: String,
}

/// Hours the strips and the lists' chart cover.
pub const DAY_HOURS: u64 = 24;

/// The lists' chart from every host's hours and the selected row's (`name`, connections per
/// hour). The two are read a moment apart, so an hour's total is at least the row's.
pub fn list_chart(all: &pb::HostHours, row: Option<(&str, &[u64])>, now_ms: i64) -> ListChart {
    let mut values = hourly(all, DAY_HOURS, now_ms);
    let (name, row_values) = row.map_or((String::new(), vec![]), |(n, v)| (n.into(), v.to_vec()));
    for (all, mine) in values.iter_mut().zip(&row_values) {
        *all = (*all).max(*mine);
    }
    ListChart {
        total: format::number(values.iter().sum()),
        values,
        name,
        row_total: format::number(row_values.iter().sum()),
        row_values,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostDetail {
    pub name: String,
    pub found: bool,
    pub conns: String,
    pub requests: String,
    pub sent: String,
    /// Every type with its connections: `DNS 1,204`, `HTTP? 3`.
    pub types: Vec<String>,
    pub security: String,
    pub on_list: bool,
    pub unresolved: bool,
    pub first_seen: String,
    pub last_seen: String,
    pub programs: Vec<String>,
    /// `None` while the hourly counters load.
    pub chart: Option<Chart>,
    pub alerts: Vec<AlertRow>,
    pub hint: String,
    /// This scribed has keep rules (the desktop's *Keep history* button).
    pub can_keep: bool,
    /// The rule that keeps exactly this host.
    pub kept: Option<Kept>,
}

/// What a keep rule picks, as the desktop's rule editor sends it.
pub use pb::RecordFilter;

/// A keep rule for one host or program.
#[derive(Debug, Clone, Serialize)]
pub struct Kept {
    /// 0: it stands in scribe.toml.
    pub id: u64,
    /// `forever`, `365d`.
    pub time: String,
}

pub fn host_filter(name: &str) -> pb::RecordFilter {
    pb::RecordFilter {
        host: name.to_ascii_lowercase(),
        ..Default::default()
    }
}

pub fn program_filter(path: &str) -> pb::RecordFilter {
    pb::RecordFilter {
        program: path.to_owned(),
        ..Default::default()
    }
}

/// The rule with just this filter.
pub fn kept(model: &Model, filter: &pb::RecordFilter) -> Option<Kept> {
    let rules = &model.storage.as_ref()?.keep;
    let rule = rules.iter().find(|r| r.filter.as_ref() == Some(filter))?;
    Some(Kept {
        id: rule.id,
        time: period(rule.for_s),
    })
}

/// Seconds as `7 days`; 0 is `forever`.
pub fn period(secs: u64) -> String {
    match (secs, secs / 86_400) {
        (0, _) => "forever".into(),
        (s, 365) if s % 86_400 == 0 => "1 year".into(),
        (s, 1) if s % 86_400 == 0 => "1 day".into(),
        (s, d) if d > 0 && s % 86_400 == 0 => format!("{d} days"),
        (s, _) => scribe_core::HumanDuration::from_secs(s).to_string(),
    }
}

/// Hourly connection counts over `window_hours` ending at the hour of `now_ms`, oldest first.
pub fn hourly(hours: &pb::HostHours, window_hours: u64, now_ms: i64) -> Vec<u64> {
    const HOUR: i64 = 3_600_000;
    let end = now_ms - now_ms.rem_euclid(HOUR);
    let start = end - (window_hours.max(1) as i64 - 1) * HOUR;
    let mut buckets = vec![0u64; window_hours.max(1) as usize];
    for h in &hours.items {
        if h.hour_ms >= start && h.hour_ms <= end {
            buckets[((h.hour_ms - start) / HOUR) as usize] += h.conn_count;
        }
    }
    buckets
}

/// At most this many chart columns; a week of hours is added up in fours.
pub const CHART_WIDTH: usize = 48;

/// `values` added up into at most [`CHART_WIDTH`] columns.
pub fn squeeze(values: &[u64]) -> Vec<u64> {
    if values.len() <= CHART_WIDTH {
        return values.to_vec();
    }
    let per = values.len().div_ceil(CHART_WIDTH);
    values.chunks(per).map(|c| c.iter().sum()).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRow {
    pub id: u64,
    pub acknowledged: bool,
    pub when: String,
    pub host: String,
    pub reason: String,
    pub score: String,
    pub process: String,
    /// The URL note, else the first note as `key: value`.
    pub note: Option<String>,
    pub selected: bool,
    /// Marked (Space) for `a` / `b` / `M` (2.6 item 7).
    pub marked: bool,
    /// Muted: how much longer (`23h`).
    pub muted: Option<String>,
}

pub fn alert_row(a: &pb::Alert, now_ms: i64, selected: bool) -> AlertRow {
    let note = a.notes.get("url").cloned().or_else(|| {
        let mut notes: Vec<_> = a.notes.iter().collect();
        notes.sort();
        notes.first().map(|(k, v)| format!("{k}: {v}"))
    });
    AlertRow {
        id: a.id,
        acknowledged: a.acknowledged,
        when: age_ms(now_ms, a.ts_ms),
        host: alert_host(a).to_owned(),
        reason: a.reason.clone(),
        score: if a.score == 0 {
            UNKNOWN.into()
        } else {
            a.score.to_string()
        },
        process: a.process_path.clone().unwrap_or_else(|| UNKNOWN.into()),
        note,
        selected,
        marked: false,
        muted: a
            .muted_until_ms
            .map(|until| crate::format::age((until - now_ms).max(0) as u64 / 1_000)),
    }
}

/// A filter button above a list (the desktop): a click sends its `id` (`hosts:new`); `keys`
/// names the terminal's keys for the same view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilterButton {
    pub id: String,
    pub label: String,
    /// The list shows it now.
    pub on: bool,
    pub keys: String,
    /// While it is on: the id that turns it off again (its ✕). `None` for *All* and *Any type*,
    /// which filter nothing.
    pub clear: Option<String>,
}

impl FilterButton {
    fn new(id: &str, label: &str, on: bool, keys: &str) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            on,
            keys: keys.into(),
            clear: None,
        }
    }

    fn cleared_by(mut self, id: &str) -> Self {
        self.clear = self.on.then(|| id.to_owned());
        self
    }
}

/// The host list's buttons from the `x` (active) and `f` (filter) switches: every filter that is
/// on has its button, those of the keys only (plaintext, unresolved) while they are on.
pub fn host_filters(active: bool, filter: &str) -> Vec<FilterButton> {
    let by_filter = |id: &str, label: &str, value: &str| {
        FilterButton::new(id, label, filter == value, "f").cleared_by("hosts:any")
    };
    let mut buttons = vec![
        FilterButton::new("hosts:active", "Active", active, "x").cleared_by("hosts:idle-too"),
        by_filter("hosts:new", "New", "new"),
        by_filter("hosts:flagged", "Flagged", "alerted"),
        by_filter("hosts:plaintext", "Plaintext", "plaintext"),
        by_filter("hosts:unresolved", "Unresolved", "unresolved"),
        FilterButton::new("hosts:all", "All", !active && filter == "all", "x f"),
    ];
    buttons.retain(|b| b.on || !matches!(b.label.as_str(), "Plaintext" | "Unresolved"));
    buttons
}

/// The host list's type picker from the `t` switch (`all` or a type's id).
pub fn host_types(current: &str) -> Vec<FilterButton> {
    let one = |id: &str, label: &str| {
        let button = FilterButton::new(&format!("hosts:type:{id}"), label, id == current, "t");
        match id {
            "all" => button,
            _ => button.cleared_by("hosts:type:all"),
        }
    };
    std::iter::once(one("all", "Any type"))
        .chain(ConnType::ALL.iter().map(|t| one(t.id(), t.label())))
        .collect()
}

/// The program list's buttons from the `x` switch.
pub fn program_filters(active: bool) -> Vec<FilterButton> {
    vec![
        FilterButton::new("programs:active", "Active", active, "x").cleared_by("programs:all"),
        FilterButton::new("programs:all", "All", !active, "x"),
    ]
}

/// Which alerts the Alerts page lists (`f` on it, or its buttons).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertShow {
    Open,
    Acknowledged,
    #[default]
    All,
}

impl AlertShow {
    /// `f` on Alerts: open → acknowledged → all → open.
    pub fn next(self) -> Self {
        match self {
            Self::Open => Self::Acknowledged,
            Self::Acknowledged => Self::All,
            Self::All => Self::Open,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::All => "all",
        }
    }

    pub fn shows(self, acknowledged: bool) -> bool {
        match self {
            Self::Open => !acknowledged,
            Self::Acknowledged => acknowledged,
            Self::All => true,
        }
    }
}

pub fn alert_filters(show: AlertShow) -> Vec<FilterButton> {
    vec![
        FilterButton::new("alerts:open", "Open", show == AlertShow::Open, "f")
            .cleared_by("alerts:all"),
        FilterButton::new(
            "alerts:acknowledged",
            "Acknowledged",
            show == AlertShow::Acknowledged,
            "f",
        )
        .cleared_by("alerts:all"),
        FilterButton::new("alerts:all", "All", show == AlertShow::All, "f"),
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertsPage {
    /// The filter buttons above the list: open, acknowledged, all.
    pub filters: Vec<FilterButton>,
    pub rows: Vec<AlertRow>,
    pub selected: Option<usize>,
    pub open: u64,
    pub acknowledged: u64,
    pub total: u64,
    /// Marked alerts.
    pub marked: u64,
    pub empty: Option<String>,
    pub footer: String,
    /// `M` was pressed: for how long to mute, by key; empty otherwise.
    pub muting: Vec<MuteChoice>,
    /// scribed can delete old alerts.
    pub can_clean_up: bool,
    /// The cleanup of alerts being prepared.
    pub cleanup: Option<CleanupView>,
    /// The selected alert's details, while they are open (`D`).
    pub detail: Option<Box<AlertDetail>>,
}

/// Everything known about one alert (`D` on Alerts), as labelled facts in reading order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertDetail {
    pub id: u64,
    /// The host or address; `scribed` for its own alerts.
    pub title: String,
    pub reason: String,
    /// The reason in words, and what it means.
    pub reason_title: String,
    pub reason_text: String,
    /// `open`, `acknowledged` or `muted`.
    pub state: String,
    pub facts: Vec<AlertFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertFact {
    pub label: String,
    /// Times are in UTC here; a front end that knows the time zone can show `ts_ms`.
    pub value: String,
    pub ts_ms: Option<i64>,
    /// A path, an address or a URL: fixed-width, wrapped anywhere.
    pub code: bool,
}

/// A reason in words, and what it means. A module's own reasons keep their name.
pub fn alert_reason(reason: &str) -> (String, String) {
    let (title, text) = match reason {
        "unlisted_host" => ("New host", "This host is not on the baseline."),
        "plaintext" => (
            "Unencrypted connection",
            "Anyone on the way can read what was sent.",
        ),
        "raw_ip" => (
            "Connection to a bare IP address",
            "No host name was seen for this address.",
        ),
        "unusual_port" => (
            "Unusual port",
            "The port is not one of the usual ones (usual_ports in the config).",
        ),
        "high_entropy" => (
            "Random-looking host name",
            "The name looks made up by a program, not chosen by a person.",
        ),
        "new_tld" => (
            "New top-level domain",
            "No host with this ending was seen before.",
        ),
        "new_process" => (
            "New program",
            "This program had not made network connections before.",
        ),
        "threat_list" => (
            "Host on a threat list",
            "The host or its address is in one of the configured threat lists.",
        ),
        "hibernated" => (
            "scribed was paused",
            "While it hibernates, nothing is recorded.",
        ),
        other => return (other.to_owned(), "Reported by a module.".into()),
    };
    (title.into(), text.into())
}

/// `2026-12-22 18:04:58 UTC`.
fn utc(ms: i64) -> String {
    let text = scribe_core::time::rfc3339_ms(ms);
    let seconds = text.get(..19).unwrap_or(&text);
    format!("{} UTC", seconds.replace('T', " "))
}

/// The details of `a`. `same` are the alerts loaded for the same host and program, itself
/// included; `on_list` is whether its host is on the baseline, where known.
pub fn alert_detail(
    a: &pb::Alert,
    same: &[&pb::Alert],
    on_list: Option<bool>,
    now_ms: i64,
) -> AlertDetail {
    let fact = |label: &str, value: String| AlertFact {
        label: label.into(),
        value,
        ts_ms: None,
        code: false,
    };
    let code = |label: &str, value: String| AlertFact {
        code: true,
        ..fact(label, value)
    };
    let time = |label: &str, ms: i64| AlertFact {
        ts_ms: Some(ms),
        ..fact(label, utc(ms))
    };
    let mut facts = vec![
        time("Raised", a.ts_ms),
        fact("Age", age_ms(now_ms, a.ts_ms)),
    ];
    if let Some(until) = a.muted_until_ms {
        facts.push(time("Muted until", until));
    }
    facts.push(fact("Score", format!("{} of 100", a.score)));
    // scribed's own alerts are about no connection: destination 0.0.0.0:0.
    let (ip, port) = a.dst.rsplit_once(':').unwrap_or((a.dst.as_str(), "0"));
    let own = port == "0" && a.host.is_none();
    if !own {
        facts.push(match &a.host {
            Some(host) => code("Host", host.clone()),
            None => fact("Host", "no name seen".into()),
        });
        let ip = ip.trim_start_matches('[').trim_end_matches(']');
        facts.push(code("Address", ip.to_owned()));
        facts.push(fact("Port", port.to_owned()));
        if let Some(id) = &a.conn_type {
            let mut text = scribe_api::type_text(id, a.type_guessed);
            if a.type_guessed {
                text.push_str(" (a guess from the port)");
            }
            facts.push(fact("Type", text));
        }
        if let Some(on_list) = on_list {
            let text = if on_list { "yes" } else { "no" };
            facts.push(fact("On the baseline", text.into()));
        }
        facts.push(match &a.process_path {
            Some(path) => code("Program", path.clone()),
            None => fact("Program", "not known".into()),
        });
        if let (Some(first), true) = (same.iter().map(|s| s.ts_ms).min(), same.len() > 1) {
            facts.push(fact(
                "Same host and program",
                format!(
                    "{} alerts listed, the first {} ago",
                    same.len(),
                    age_ms(now_ms, first)
                ),
            ));
        }
    }
    let mut notes: Vec<_> = a.notes.iter().collect();
    notes.sort();
    for (module, note) in notes {
        // Notes are JSON where a module has more to say than one text.
        match serde_json::from_str::<serde_json::Value>(note) {
            Ok(serde_json::Value::Object(fields)) => {
                for (name, value) in fields {
                    if !value.is_null() {
                        let value = value.as_str().map_or(value.to_string(), str::to_owned);
                        facts.push(code(&format!("{module}: {name}"), value));
                    }
                }
            }
            Ok(serde_json::Value::String(text)) => facts.push(code(module, text)),
            _ => facts.push(code(module, note.clone())),
        }
    }
    facts.push(fact("Alert number", a.id.to_string()));
    let (reason_title, reason_text) = alert_reason(&a.reason);
    AlertDetail {
        id: a.id,
        title: if own {
            "scribed".into()
        } else {
            alert_host(a).to_owned()
        },
        reason: a.reason.clone(),
        reason_title,
        reason_text,
        state: match (a.acknowledged, a.muted_until_ms) {
            (_, Some(_)) => "muted",
            (true, None) => "acknowledged",
            (false, None) => "open",
        }
        .into(),
        facts,
    }
}

/// One answer to "mute for how long?".
#[derive(Debug, Clone, Serialize)]
pub struct MuteChoice {
    pub key: String,
    pub label: String,
}

/// How long `M` mutes: the key, its name and the seconds. Digits, since the letters are switches
/// (`h` hibernates) and a late press must do no harm.
pub const MUTES: [(char, &str, u64); 3] = [
    ('1', "1 hour", 3_600),
    ('2', "1 day", 86_400),
    ('3', "1 week", 7 * 86_400),
];

#[derive(Debug, Clone, Serialize)]
pub struct ProgramRow {
    /// Its row on the page (programs and their open trees' hosts counted together): what a
    /// click sends.
    pub index: u64,
    pub path: String,
    /// The path's last part.
    pub name: String,
    pub hosts: String,
    pub conns: String,
    pub conns_rate: String,
    pub sent: String,
    pub sent_rate: String,
    pub trend: String,
    pub trend_values: Vec<u64>,
    /// Connections in each of the last 24 hours, oldest first, and their shades (0–6,
    /// [`format::SHADE_STEPS`]); empty when the trend above is shown instead.
    pub day_values: Vec<u64>,
    pub day: Vec<u8>,
    pub active: bool,
    pub new_hosts: String,
    pub has_new: bool,
    pub last: String,
    pub selected: bool,
    /// Its hosts are listed under it (`→`, 2.6 item 8).
    pub open: bool,
    /// Those hosts, `depth` 1, with each host's totals over every program (the API filters
    /// hosts by program but doesn't split their counters); `index` is the row on the page.
    pub tree: Vec<HostRow>,
    /// The tree is being read.
    pub tree_loading: bool,
    /// More hosts than the tree lists: `+12 more · Enter: all of them`.
    pub tree_more: Option<String>,
    /// In a column set other than *traffic*: the cells after the name, one per column.
    pub cells: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramsPage {
    /// Opened from an alert: Backspace goes back to Alerts.
    pub back: bool,
    /// The filter buttons above the list: active, all.
    pub filters: Vec<FilterButton>,
    pub columns: Vec<Column>,
    /// The columns shown (`v`, 2.6 item 10); other than *traffic*, rows carry `cells`.
    pub column_set: ColumnSet,
    pub per_second: bool,
    pub active_only: bool,
    /// The program the cursor follows (`F`).
    pub following: Option<String>,
    pub search: Option<String>,
    /// The search being typed (`/`).
    pub editing: Option<String>,
    /// As [`HostDetail`]'s, for the selected program.
    pub can_keep: bool,
    pub kept: Option<Kept>,
    pub rows: Vec<ProgramRow>,
    pub selected: Option<usize>,
    pub total: Option<u64>,
    /// The trend column holds 24-hour strips (totals shown), not the polls' trend (rates, `d`).
    pub day: bool,
    /// Connections per hour above the list, with the selected row's part of them.
    pub chart: Option<ListChart>,
    pub loading: bool,
    pub empty: Option<String>,
    pub footer: String,
}

pub fn program_row(p: &pb::Process, now_ms: i64, selected: bool, live: &RowLive) -> ProgramRow {
    ProgramRow {
        index: 0,
        path: p.path.clone(),
        name: format::program_name(&p.path).to_owned(),
        hosts: format::number(p.hosts),
        conns: format::number(p.conns),
        conns_rate: conns_rate(live.rate),
        sent: format::bytes(p.bytes_out),
        sent_rate: sent_rate(live.rate),
        trend: trend_line(&live.trend),
        trend_values: live.trend.clone(),
        day_values: live.day.clone(),
        day: live.day.iter().map(|&n| format::shade(n)).collect(),
        active: live.active,
        new_hosts: if p.new_hosts == 0 {
            String::new()
        } else {
            format::number(p.new_hosts)
        },
        has_new: p.new_hosts > 0,
        last: age_ms(now_ms, p.last_seen_ms),
        selected,
        open: false,
        tree: Vec::new(),
        tree_loading: false,
        tree_more: None,
        cells: Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Condition {
    pub id: String,
    pub detail: String,
    pub since: String,
}

/// One module's page (url, encdns, heartbeat): its state and the details it reports.
#[derive(Debug, Clone, Serialize)]
pub struct ModulePage {
    pub id: String,
    pub found: bool,
    pub version: u32,
    pub enabled: bool,
    pub state: String,
    pub health: String,
    pub failed: bool,
    pub over_budget: String,
    pub drops: String,
    /// `Module.details_json` flattened to `key` → value (nested keys joined with `.`).
    pub details: Vec<(String, String)>,
    pub conditions: Vec<Condition>,
    pub hint: String,
    /// What the module is for (its manifest).
    pub description: String,
}

pub fn module_page(model: &Model, id: &str, now_ms: i64) -> ModulePage {
    let Some(m) = model.modules.iter().find(|m| m.id == id) else {
        return ModulePage {
            id: id.to_owned(),
            found: false,
            version: 0,
            enabled: false,
            state: UNKNOWN.into(),
            health: UNKNOWN.into(),
            failed: false,
            over_budget: UNKNOWN.into(),
            drops: UNKNOWN.into(),
            details: vec![],
            conditions: vec![],
            hint: format!("module {id} is not built into this scribed"),
            description: String::new(),
        };
    };
    let mut details = Vec::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&m.details_json) {
        flatten("", &value, &mut details);
    }
    ModulePage {
        id: m.id.clone(),
        found: true,
        version: m.version,
        enabled: m.enabled,
        state: m.state.clone(),
        health: m.health.clone(),
        failed: m.state == "failed",
        over_budget: format::number(m.over_budget),
        drops: format::number(m.drops),
        details,
        conditions: m
            .conditions
            .iter()
            .map(|c| Condition {
                id: c.id.clone(),
                detail: c.detail.clone(),
                since: age_ms(now_ms, c.since_ms),
            })
            .collect(),
        description: m.description.clone(),
        hint: match m.id.as_str() {
            _ if !m.enabled => "off: e or the switch turns it on (scribed restarts)",
            "url" => "scribe url list --host H · TLS hides URLs: only plaintext requests appear",
            "encdns" => "scribe encdns list [--resolver R] [--since 7d]",
            "tlsproxy" => {
                "scribe tlsproxy list --host H · scribe tlsproxy ca prints its certificate"
            }
            "heartbeat" => "none are sent while hibernating",
            "kperf" => "scribe kperf summary | live | capture",
            _ => "",
        }
        .into(),
    }
}

fn flatten(prefix: &str, value: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, v, out);
            }
        }
        serde_json::Value::String(s) => out.push((prefix.to_owned(), s.clone())),
        serde_json::Value::Number(n) => out.push((
            prefix.to_owned(),
            n.as_u64().map_or_else(|| n.to_string(), format::number),
        )),
        other => out.push((prefix.to_owned(), other.to_string())),
    }
}

/// The desktop app's read-only Settings page.
#[derive(Debug, Clone, Serialize)]
pub struct SettingsPage {
    /// False when this scribed has no `GetConfig` (older) or it wasn't read yet.
    pub available: bool,
    pub path: String,
    pub loaded: String,
    /// The config as TOML, secrets as `<set>`.
    pub toml: String,
    pub mode: String,
    /// The mode in scribe.toml; empty until the config is read.
    pub mode_file: String,
    /// The mode was picked while scribed ran: it stays after a restart until scribe.toml's changes.
    pub mode_picked: bool,
    pub run_state: String,
    pub daemon_version: String,
    pub api_version: u32,
    /// Why controls are refused, if they are.
    pub control: Option<String>,
    /// The capture adapters (ListInterfaces); empty when this scribed or sensor has none.
    pub interfaces: Vec<AdapterRow>,
    /// The adapters chosen; empty: every connected one.
    pub chosen: Vec<String>,
    /// Where the choice comes from: `config`, `scribed` (Settings, `scribe interfaces set`) or
    /// `auto`; empty when unknown.
    pub interfaces_source: String,
    /// scribe.toml can be edited here: scribed gave its file (not built-in defaults, not older).
    pub editable: bool,
    /// What may be changed here and what only in the file with scribed stopped.
    pub edit_note: String,
    /// The editor while it is open.
    pub editor: Option<ConfigEditor>,
    /// The history card; `None` until read, or with a scribed that has no `GetStorage`.
    pub history: Option<HistoryCard>,
}

/// Settings' history card: sizes, periods, the cleanup dialog and the keep-rule editor.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryCard {
    pub rows: Vec<CardRow>,
    pub rules: Vec<RuleRow>,
    /// The types a rule can name: id and label.
    pub types: Vec<(String, String)>,
    pub cleanup: Option<CleanupView>,
}

/// A keep rule in the editor.
#[derive(Debug, Clone, Serialize)]
pub struct RuleRow {
    /// 0: it stands in scribe.toml and is changed there.
    pub id: u64,
    pub text: String,
    pub time: String,
}

/// A cleanup before its second yes.
#[derive(Debug, Clone, Serialize)]
pub struct CleanupView {
    /// Of alerts, not of the history.
    pub alerts: bool,
    pub older_than_s: u64,
    pub include_kept: bool,
    /// Counted.
    pub ready: bool,
    /// There is something to delete.
    pub any: bool,
    pub text: String,
}

/// The cleanup being prepared, if it is one of alerts (`alerts`) or of the history.
pub fn cleanup_view(model: &Model, alerts: bool) -> Option<CleanupView> {
    let (cleanup, reply) = model.cleanup.as_ref().filter(|(c, _)| c.alerts == alerts)?;
    let r = &cleanup.request;
    let total = reply.as_ref().map_or(0, crate::action::pruned_total);
    let held: u64 = reply.iter().flat_map(|r| &r.sinks).map(|s| s.kept).sum();
    let mut text = match reply {
        None => "counting…".to_owned(),
        Some(_) if total == 0 => "Nothing to delete".to_owned(),
        Some(_) => format!(
            "Deletes {} {} for good",
            format::number(total),
            match (alerts, total) {
                (false, 1) => "record",
                (false, _) => "records",
                (true, 1) => "alert",
                (true, _) => "alerts",
            }
        ),
    };
    if held > 0 {
        text += &format!("; keep rules hold {}", format::number(held));
    }
    for note in reply.iter().flat_map(|r| &r.sinks).map(|s| &s.note) {
        if !note.is_empty() {
            text += &format!("; {note}");
        }
    }
    Some(CleanupView {
        alerts,
        older_than_s: r.older_than_s.unwrap_or(0),
        include_kept: r.include_kept,
        ready: reply.is_some(),
        any: total > 0,
        text,
    })
}

/// How old a cleanup's records are: the label and the seconds, 3 days unless changed.
pub const CLEANUP_AGES: [(&str, u64); 5] = [
    ("1 day", 86_400),
    ("3 days", 3 * 86_400),
    ("7 days", 7 * 86_400),
    ("30 days", 30 * 86_400),
    ("90 days", 90 * 86_400),
];

/// The terminal's cleanup panel.
#[derive(Debug, Clone, Serialize)]
pub struct CleanupPage {
    pub cleanup: CleanupView,
    /// The ages to choose from (`← →` or a click) and whether each is the chosen one.
    pub ages: Vec<(String, bool)>,
    /// Of the history: its size and periods, and the keep rules.
    pub rows: Vec<CardRow>,
    pub rules: Vec<RuleRow>,
}

pub fn cleanup_page(model: &Model) -> Option<CleanupPage> {
    let cleanup = cleanup_view(model, true).or_else(|| cleanup_view(model, false))?;
    let card = history_card(model).filter(|_| !cleanup.alerts);
    let (rows, rules) = card.map_or_else(Default::default, |c| (c.rows, c.rules));
    Some(CleanupPage {
        ages: CLEANUP_AGES
            .iter()
            .map(|(label, s)| ((*label).to_owned(), *s == cleanup.older_than_s))
            .collect(),
        cleanup,
        rows,
        rules,
    })
}

/// Something that narrows or marks the list shown, and the id a click on its ✕ sends
/// (`Ui::click`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Narrowing {
    pub label: String,
    pub clear: String,
}

/// Everything that narrows the list of `page` now, as the desktop's buttons with a ✕.
pub fn narrowed(page: &PageView) -> Vec<Narrowing> {
    let one = |label: String, clear: &str| Narrowing {
        label,
        clear: clear.to_owned(),
    };
    let on = |buttons: &[FilterButton]| -> Vec<Narrowing> {
        buttons
            .iter()
            .filter_map(|b| Some(one(b.label.clone(), b.clear.as_deref()?)))
            .collect()
    };
    let search = |s: &Option<String>| s.as_ref().map(|s| one(format!("\"{s}\""), "search"));
    let follow = |s: &Option<String>| {
        let name = format::program_name(s.as_deref()?);
        Some(one(format!("following {name}"), "follow"))
    };
    let marks = |n: u64| (n > 0).then(|| one(format!("{n} marked"), "marks"));
    let mut all = Vec::new();
    match page {
        PageView::Hosts(p) => {
            all.extend(on(&p.filters));
            all.extend(on(&p.types));
            all.extend(
                p.process
                    .as_ref()
                    .map(|path| one(format!("program {}", format::program_name(path)), "process")),
            );
            all.extend(search(&p.search));
            all.extend(p.domains.then(|| one("by domain".into(), "hosts:hosts")));
            all.extend(follow(&p.following));
            all.extend(marks(p.marked));
        }
        PageView::Alerts(p) => {
            all.extend(on(&p.filters));
            all.extend(marks(p.marked));
        }
        PageView::Programs(p) => {
            all.extend(on(&p.filters));
            all.extend(search(&p.search));
            all.extend(follow(&p.following));
        }
        _ => {}
    }
    all
}

fn history_card(model: &Model) -> Option<HistoryCard> {
    let info = model.storage.as_ref()?;
    let row = |label: &str, value: String| CardRow {
        label: label.into(),
        value,
        tone: String::new(),
    };
    let several = info.sinks.len() > 1;
    let mut rows = Vec::new();
    for s in &info.sinks {
        let named = |label: &str| {
            if several {
                format!("{label} ({})", s.name)
            } else {
                label.to_owned()
            }
        };
        if s.file_bytes > 0 {
            let limit = match s.max_size {
                0 => "no limit".into(),
                m => format!("of {} at most", format::bytes(m)),
            };
            rows.push(row(
                &named("Size"),
                format!("{} · {limit}", format::bytes(s.bytes)),
            ));
        }
        if !s.records.is_empty() {
            let flows = s.records.iter().find(|r| r.kind == "flow");
            let total: u64 = s.records.iter().map(|r| r.count).sum();
            rows.push(row(
                &named("Records"),
                format!(
                    "{} · {} connections",
                    format::number(total),
                    format::number(flows.map_or(0, |r| r.count))
                ),
            ));
        }
        rows.push(row(
            &named("Kept"),
            if s.deletes {
                format!(
                    "{} · alerts {} · audit log {}",
                    period(s.history_s),
                    period(s.alerts_s),
                    period(s.audit_s)
                )
            } else {
                "as long as the server keeps it".into()
            },
        ));
    }
    Some(HistoryCard {
        rows,
        rules: info
            .keep
            .iter()
            .map(|r| RuleRow {
                id: r.id,
                text: r.text.clone(),
                time: period(r.for_s),
            })
            .collect(),
        types: scribe_core::ConnType::ALL
            .iter()
            .map(|t| (t.id().to_owned(), t.label().to_owned()))
            .collect(),
        cleanup: cleanup_view(model, false),
    })
}

/// Settings' config editor (ui-spec 2.7).
#[derive(Debug, Clone, Serialize)]
pub struct ConfigEditor {
    /// The text so far (secrets as `<set>`).
    pub text: String,
    /// scribed's check of this text came back.
    pub checked: bool,
    /// Checked, and it may be saved.
    pub ok: bool,
    pub problems: Vec<ConfigProblem>,
    /// Settings changed that only the file itself may change.
    pub locked: Vec<String>,
    /// The file changed since the edit was opened.
    pub stale: bool,
    /// What a save would do, in a line: what applies on reload and what restarts scribed.
    pub summary: String,
}

/// A problem in the edited text; `line` from 1, 0 when it has no position.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigProblem {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

impl ConfigEditor {
    /// `unchanged`: the text is still the file's, so there is nothing to check or save.
    pub fn build(text: &str, unchanged: bool, check: Option<&pb::ConfigCheck>) -> Self {
        let Some(c) = check.filter(|_| !unchanged) else {
            return Self {
                text: text.to_owned(),
                checked: false,
                ok: false,
                problems: vec![],
                locked: vec![],
                stale: false,
                summary: if unchanged {
                    "no changes yet"
                } else {
                    "checking…"
                }
                .into(),
            };
        };
        let summary = if c.stale {
            "scribe.toml changed since this edit was opened: cancel and edit again".to_owned()
        } else if !c.problems.is_empty() {
            format!(
                "{} to fix before saving",
                plural(c.problems.len(), "problem")
            )
        } else if !c.locked.is_empty() {
            format!(
                "only the file itself may change {} (with scribed stopped)",
                c.locked.join(", ")
            )
        } else if c.applied.is_empty() && c.needs_restart.is_empty() {
            "no change".to_owned()
        } else {
            let mut parts = Vec::new();
            if !c.applied.is_empty() {
                parts.push(format!("applies at once: {}", c.applied.join(", ")));
            }
            if !c.needs_restart.is_empty() {
                parts.push(format!(
                    "restarts scribed for: {}",
                    c.needs_restart.join(", ")
                ));
            }
            format!("ok — {}", parts.join("; "))
        };
        Self {
            text: text.to_owned(),
            checked: true,
            ok: c.ok,
            problems: c
                .problems
                .iter()
                .map(|p| ConfigProblem {
                    line: p.line,
                    column: p.column,
                    message: p.message.clone(),
                })
                .collect(),
            locked: c.locked.clone(),
            stale: c.stale,
            summary,
        }
    }
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// A capture adapter on the Settings page.
#[derive(Debug, Clone, Serialize)]
pub struct AdapterRow {
    pub name: String,
    /// The OS's name for it (`Intel(R) Ethernet Controller I226-V`), else the name.
    pub label: String,
    pub addresses: String,
    pub connected: bool,
    pub captured: bool,
}

/// `mode` of the config scribed runs with (a key before the first table); empty when absent.
fn file_mode(toml: &str) -> &str {
    toml.lines()
        .map(str::trim)
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| l.strip_prefix("mode")?.trim_start().strip_prefix('='))
        .and_then(|v| v.split('"').nth(1))
        .unwrap_or_default()
}

/// The mode in scribe.toml when scribed runs in another one: a picked mode, which stays after a
/// restart. `None` too until the config is read.
pub fn picked_over(model: &Model) -> Option<&str> {
    let file = file_mode(&model.config.as_ref()?.toml);
    let mode = &model.status()?.mode;
    (!mode.is_empty() && !file.is_empty() && mode != file).then_some(file)
}

pub fn settings_page(model: &Model, access: &Access, now_ms: i64) -> SettingsPage {
    let status = model.status();
    let config = model.config.as_ref();
    let mode = status.map(|s| s.mode.clone()).unwrap_or_default();
    let mode_file = config
        .map(|c| file_mode(&c.toml).to_owned())
        .unwrap_or_default();
    SettingsPage {
        mode_picked: picked_over(model).is_some(),
        mode_file,
        mode,
        available: config.is_some(),
        path: config.map(|c| c.path.clone()).unwrap_or_default(),
        loaded: config.map_or(String::new(), |c| age_ms(now_ms, c.loaded_ms)),
        toml: config.map(|c| c.toml.clone()).unwrap_or_default(),
        run_state: status.map(|s| s.run_state.clone()).unwrap_or_default(),
        daemon_version: status.map(|s| s.daemon_version.clone()).unwrap_or_default(),
        api_version: status.map_or(0, |s| s.api_version),
        control: access.refusal().map(str::to_owned),
        interfaces: model
            .interfaces
            .iter()
            .flat_map(|l| &l.interfaces)
            .map(|i| AdapterRow {
                name: i.name.clone(),
                label: if i.description.is_empty() {
                    i.name.clone()
                } else {
                    i.description.clone()
                },
                addresses: i.addresses.join(", "),
                connected: i.connected,
                captured: i.captured,
            })
            .collect(),
        chosen: model
            .interfaces
            .as_ref()
            .map(|l| l.chosen.clone())
            .unwrap_or_default(),
        interfaces_source: model
            .interfaces
            .as_ref()
            .map(|l| l.source.clone())
            .unwrap_or_default(),
        editable: model
            .config_file
            .as_ref()
            .is_some_and(|f| !f.path.is_empty())
            && model.conn.is_connected(),
        edit_note: model
            .config_file
            .as_ref()
            .map(|f| f.note.clone())
            .unwrap_or_default(),
        editor: None,
        history: history_card(model),
    }
}

// ------------------------------------------------------------------------------------ overview

/// A figure of the Overview's top row.
#[derive(Debug, Clone, Serialize)]
pub struct Kpi {
    pub label: String,
    pub value: String,
    /// How to colour the value: `ok`, `warn`, `error` or empty.
    pub tone: String,
}

/// A line of the Overview's daemon card.
#[derive(Debug, Clone, Serialize)]
pub struct CardRow {
    pub label: String,
    pub value: String,
    /// `ok`, `warn`, `error`, `accent` or empty.
    pub tone: String,
}

/// The desktop's Overview (ui-spec 5): figures, connections per hour, busiest hosts, latest
/// alerts and the daemon card.
#[derive(Debug, Clone, Serialize)]
pub struct OverviewPage {
    pub kpis: Vec<Kpi>,
    /// Every host's connections per hour over the last 24 hours; `None` while it loads or when
    /// this scribed can't add hosts up (older than the desktop app).
    pub chart: Option<Chart>,
    /// Most connections first; a click opens the host (row index into this list).
    pub busiest: Vec<HostRow>,
    pub latest_alerts: Vec<AlertRow>,
    pub daemon: Vec<CardRow>,
    /// Nothing recorded yet: what to say instead of empty cards.
    pub first_launch: Option<String>,
}

/// Alerts the Overview lists.
pub const LATEST_ALERTS: usize = 4;

pub fn overview_page(model: &Model, now_ms: i64) -> OverviewPage {
    let status = model.status();
    let counters = status.and_then(|s| s.counters).unwrap_or_default();
    let hibernating = status.is_some_and(|s| s.run_state == "hibernating");
    let open = model.alerts.iter().filter(|a| !a.acknowledged).count() as u64;
    let counts = model.host_counts;
    let show = |n: Option<u64>| n.map_or(UNKNOWN.to_owned(), format::number);
    let kpi = |label: &str, value: String, tone: &str| Kpi {
        label: label.into(),
        value,
        tone: tone.into(),
    };
    let kpis = vec![
        kpi(
            "Connections",
            status.map_or(UNKNOWN.into(), |_| format::number(counters.flows)),
            "",
        ),
        kpi(
            "Per second",
            if hibernating {
                "0".into()
            } else {
                format::rate(counters.flows_per_s)
            },
            "",
        ),
        kpi("Hosts", show(counts.map(|c| c.total)), ""),
        kpi(
            "New hosts",
            show(counts.map(|c| c.new)),
            if counts.is_some_and(|c| c.new > 0) {
                "warn"
            } else {
                ""
            },
        ),
        kpi(
            "Open alerts",
            format::number(open),
            if open > 0 { "error" } else { "ok" },
        ),
    ];
    let chart = model.overview_hours.as_ref().map(|h| {
        let values = hourly(h, 24, now_ms);
        let total: u64 = values.iter().sum();
        Chart {
            window: "24h".into(),
            sparkline: format::sparkline(&values),
            values,
            total: format::number(total),
        }
    });
    let busiest = model
        .busiest
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(i, h)| host_row(model, h, i as u64, false, now_ms, &RowLive::default()))
        .collect();
    let latest_alerts = model
        .alerts
        .iter()
        .take(LATEST_ALERTS)
        .map(|a| alert_row(a, now_ms, false))
        .collect();
    let mut daemon = Vec::new();
    let row = |label: &str, value: String, tone: &str| CardRow {
        label: label.into(),
        value,
        tone: tone.into(),
    };
    if let Some(s) = status {
        daemon.push(row(
            "State",
            s.run_state.clone(),
            if hibernating { "accent" } else { "ok" },
        ));
        daemon.push(row("Mode", s.mode.clone(), ""));
        let sensor = s.sensor.clone().unwrap_or_default();
        let attribution = sensor.attribution.as_ref().and_then(|a| {
            let all = a.attributed + a.missed;
            (all > 0).then(|| format::percent(a.attributed as f64 / all as f64))
        });
        daemon.push(row(
            "Sensor",
            match attribution {
                Some(a) => format!("{} · {a} attributed", sensor.name),
                None => sensor.name.clone(),
            },
            if sensor.health == "ok" { "" } else { "warn" },
        ));
        let storage = s.storage.clone().unwrap_or_default();
        for t in storage.state.iter().chain(storage.sinks.iter()) {
            let name = if t.name.is_empty() { "state" } else { &t.name };
            daemon.push(row(
                &format!("{name} ({})", t.kind),
                t.health.clone(),
                if t.health == "ok" { "ok" } else { "warn" },
            ));
        }
        daemon.push(row("Up", format::uptime(s.uptime_s), ""));
        daemon.push(row("Version", s.daemon_version.clone(), ""));
    }
    let nothing = counters.flows == 0 && counts.is_none_or(|c| c.total == 0);
    let first_launch = (status.is_some() && nothing).then(|| {
        if status.is_some_and(|s| s.mode == "learn") {
            "scribe is learning this computer's traffic: hosts appear as programs connect, and in \
             learn mode every new host joins the baseline without an alert. Switch to caution \
             (m) when the list looks complete."
                .to_owned()
        } else {
            "nothing recorded yet: hosts appear here as programs connect".to_owned()
        }
    });
    OverviewPage {
        kpis,
        chart,
        busiest,
        latest_alerts,
        daemon,
        first_launch,
    }
}

// ---------------------------------------------------------------------------------------- tray

/// The tray / menu-bar popover and icon (ui-spec 4 *Tray*).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tray {
    /// The icon: `recording`, `hibernating`, `degraded` or `unreachable`.
    pub state: String,
    /// The pill's text, e.g. `recording` or `not running`.
    pub label: String,
    pub mode: String,
    /// Connections since scribed started (`counters.flows`), formatted.
    pub connections: String,
    pub open_alerts: u64,
    /// The newest unacknowledged alert: host and reason.
    pub latest: Option<(String, String)>,
    pub hibernating: bool,
    /// One line when scribed can't be reached.
    pub detail: Option<String>,
}

pub fn tray(model: &Model) -> Tray {
    let connected = model.conn.is_connected();
    let status = model.status().filter(|_| connected);
    let Some(s) = status else {
        let detail = match &model.conn {
            ConnState::VersionMismatch { .. } => {
                "scribed and this app speak different API versions"
            }
            ConnState::Refused { .. } => {
                "scribed refused this user: join the scribe group, then sign out and in"
            }
            ConnState::Connecting { .. } => "connecting to scribed…",
            _ => "can't reach scribed",
        };
        return Tray {
            state: "unreachable".into(),
            label: "not running".into(),
            mode: UNKNOWN.into(),
            connections: UNKNOWN.into(),
            open_alerts: 0,
            latest: None,
            hibernating: false,
            detail: Some(detail.into()),
        };
    };
    let hibernating = s.run_state == "hibernating";
    let degraded = !s.critical.is_empty();
    let (state, label) = if hibernating {
        ("hibernating", "hibernating")
    } else if degraded {
        ("degraded", "degraded")
    } else {
        ("recording", "recording")
    };
    let open: Vec<&pb::Alert> = model.alerts.iter().filter(|a| !a.acknowledged).collect();
    Tray {
        state: state.into(),
        label: label.into(),
        mode: s.mode.clone(),
        connections: format::number(s.counters.map_or(0, |c| c.flows)),
        open_alerts: open.len() as u64,
        latest: open
            .first()
            .map(|a| (alert_host(a).to_owned(), a.reason.clone())),
        hibernating,
        detail: None,
    }
}
