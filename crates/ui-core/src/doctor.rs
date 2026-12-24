//! The Doctor page (ui-spec 2.8): why scribe might not be working, each item with what is wrong
//! and what to do. Built from what is already known (the connection, the status, module health
//! and conditions, the capture adapters) and from a few facts the app reads on this computer, so
//! it works when scribed can't be reached.

use scribe_api::pb;
use serde::Serialize;

use crate::access::Access;
use crate::conn::{ConnState, REFUSED_HINT};
use crate::data::Model;
use crate::format;

/// This app's version, made as scribed's is (with the commits since the tag on local builds).
pub const APP_VERSION: &str = scribe_core::VERSION;

/// The OS whose commands the Doctor quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    Linux,
    Macos,
    Windows,
}

impl Os {
    /// The OS this build runs on.
    pub fn current() -> Self {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Macos
        } else {
            Os::Linux
        }
    }
}

/// What the app reads on this computer for the Doctor (the shells read it at start with
/// [`LocalFacts::probe`]). The default knows nothing of the computer: no app version (so no
/// version comparison) and Linux commands, the same on every OS, which keeps the expected screens
/// fixed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalFacts {
    /// This app's version; empty when not known.
    pub app_version: String,
    /// Windows: whether Npcap's `wpcap.dll` is installed; `None` elsewhere or unknown.
    pub npcap: Option<bool>,
    pub os: Os,
}

impl Default for LocalFacts {
    fn default() -> Self {
        Self {
            app_version: String::new(),
            npcap: None,
            os: Os::Linux,
        }
    }
}

impl LocalFacts {
    /// Reads them on this computer.
    pub fn probe() -> Self {
        Self {
            app_version: APP_VERSION.into(),
            npcap: npcap_installed(),
            os: Os::current(),
        }
    }
}

#[cfg(windows)]
fn npcap_installed() -> Option<bool> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Some(
        std::path::Path::new(&root)
            .join("System32")
            .join("Npcap")
            .join("wpcap.dll")
            .is_file(),
    )
}

#[cfg(not(windows))]
fn npcap_installed() -> Option<bool> {
    None
}

/// How much an item matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    /// scribe isn't recording, or can't be reached.
    Error,
    /// Recording, but something is off.
    Warn,
    /// Worth knowing.
    Info,
    Ok,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
    /// What to do; empty when nothing is needed.
    pub fix: String,
}

/// The page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorPage {
    /// Errors first, then warnings, notes and what is fine.
    pub items: Vec<Item>,
    /// How many need attention (errors and warnings).
    pub problems: usize,
}

fn item(
    tone: Tone,
    title: impl Into<String>,
    detail: impl Into<String>,
    fix: impl Into<String>,
) -> Item {
    Item {
        tone,
        title: title.into(),
        detail: detail.into(),
        fix: fix.into(),
    }
}

/// How to start scribed on `os`.
fn start_fix(os: Os) -> &'static str {
    match os {
        Os::Windows => {
            "Start the scribed service: Services → scribed → Start, or `sc start scribed` in an \
             elevated terminal. If it stops again, see C:\\Program Files\\scribe\\logs\\scribed.log."
        }
        Os::Macos => {
            "Start it: `sudo launchctl kickstart system/io.github.savex.scribed`. If it stops \
             again, see /var/log/scribe/scribed.log."
        }
        Os::Linux => {
            "Start it: `sudo systemctl start scribed`. If it stops again: `journalctl -u scribed`."
        }
    }
}

fn group_check(os: Os) -> &'static str {
    match os {
        Os::Windows => "`whoami /groups | findstr scribe` shows whether this sign-in has it",
        _ => "`id -Gn` shows whether this sign-in has it",
    }
}

/// How an administrator runs a scribe command on `os`.
pub fn as_admin(os: Os) -> &'static str {
    match os {
        Os::Windows => "in an elevated terminal",
        _ => "with sudo",
    }
}

fn module_label(id: &str) -> String {
    crate::ui::module_label(id)
}

pub fn page(model: &Model, access: &Access, local: &LocalFacts) -> DoctorPage {
    let mut items = Vec::new();
    if local.npcap == Some(false) {
        items.push(item(
            Tone::Error,
            "Npcap is not installed",
            "Windows reads packets with Npcap; without it scribed sees no traffic.",
            "Install Npcap from https://npcap.com (the defaults are fine), then restart scribed.",
        ));
    }
    match &model.conn {
        ConnState::Connecting { socket } => items.push(item(
            Tone::Info,
            "Connecting to scribed…",
            socket.clone(),
            "",
        )),
        ConnState::Unreachable { socket, error, .. } => items.push(item(
            Tone::Error,
            "scribed isn't running or can't be reached",
            format!("{socket}: {error}"),
            start_fix(local.os),
        )),
        ConnState::Refused { socket, error, .. } if error == REFUSED_HINT => items.push(item(
            Tone::Error,
            "The socket refused this user",
            format!("{socket}: only members of the scribe group may read it."),
            format!(
                "Join the scribe group (the installer adds the person installing), then sign \
                 out and back in: a new group counts from the next sign-in. {}.",
                group_check(local.os)
            ),
        )),
        ConnState::Refused { socket, error, .. } => items.push(item(
            Tone::Error,
            "The connection was refused",
            format!("{socket}: {error}"),
            "Check that the scribed service is the one installed with this app.",
        )),
        ConnState::VersionMismatch {
            daemon_version,
            daemon_api,
            our_api,
            ..
        } => items.push(item(
            Tone::Error,
            "scribed and this app speak different API versions",
            format!("scribed {daemon_version} speaks API {daemon_api}, this app {our_api}."),
            "Install scribed and the app from the same release.",
        )),
        ConnState::Connected { .. } => {}
    }
    if let (true, Some(status)) = (model.conn.is_connected(), model.status()) {
        connected(model, status, local, &mut items);
    }
    if let Some(why) = access.refusal() {
        items.push(item(
            Tone::Info,
            "Control actions are refused",
            why.to_owned(),
            "Reading works; mode, hibernation, baseline and alert changes need the admin group or \
             the OS prompt.",
        ));
    }
    let problems = items
        .iter()
        .filter(|i| matches!(i.tone, Tone::Error | Tone::Warn))
        .count();
    if problems == 0 && model.conn.is_connected() {
        items.push(item(Tone::Ok, "Nothing needs attention", "", ""));
    }
    items.sort_by_key(|i| i.tone);
    DoctorPage { items, problems }
}

fn connected(model: &Model, status: &pb::Status, local: &LocalFacts, items: &mut Vec<Item>) {
    items.push(item(
        Tone::Ok,
        format!("scribed {} is running", status.daemon_version),
        format!(
            "up {}, mode {}, config {}",
            format::uptime(status.uptime_s),
            status.mode,
            status.config_path
        ),
        "",
    ));
    if !local.app_version.is_empty() && status.daemon_version != local.app_version {
        items.push(item(
            Tone::Warn,
            "scribed and this app are different versions",
            format!(
                "scribed {}, this app {}.",
                status.daemon_version, local.app_version
            ),
            "Update both from the same release.",
        ));
    }
    let hibernating = status.run_state == "hibernating";
    if hibernating {
        let until = status
            .hibernating_until_ms
            .map(|ms| format!(" until {}", format::clock_utc(ms)))
            .unwrap_or_default();
        let by = if status.hibernated_by.is_empty() {
            String::new()
        } else {
            format!(" (by {})", status.hibernated_by)
        };
        items.push(item(
            Tone::Warn,
            format!("Hibernating{until}"),
            format!("Nothing is recorded while scribed hibernates{by}."),
            "Wake it up: the run state in Settings, the tray, or `scribe daemon wakeup`.",
        ));
    }
    if let Some(sensor) = &status.sensor {
        match sensor.health.as_str() {
            "ok" => {}
            "fallback" => items.push(item(
                Tone::Warn,
                format!("The sensor runs in fallback ({})", sensor.name),
                "It records connections with less detail than the native sensor.",
                "See scribed's log for why the native sensor didn't start.",
            )),
            other => items.push(item(
                Tone::Error,
                format!("The sensor is {other} ({})", sensor.name),
                "No new connections are recorded.",
                "Restart scribed; if it stays so, see scribed's log.",
            )),
        }
    }
    if let Some(list) = &model.interfaces {
        if !list.interfaces.is_empty() {
            let captured: Vec<&pb::Interface> =
                list.interfaces.iter().filter(|i| i.captured).collect();
            if captured.is_empty() {
                items.push(item(
                    Tone::Error,
                    "No network adapter is captured",
                    "Packet capture has no adapter to read.",
                    "Settings → Capture: choose Automatic or an adapter that is connected.",
                ));
            } else if captured.iter().all(|i| !i.connected) {
                items.push(item(
                    Tone::Warn,
                    "The captured adapters aren't connected",
                    captured
                        .iter()
                        .map(|i| {
                            if i.description.is_empty() {
                                i.name.clone()
                            } else {
                                i.description.clone()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                    "Settings → Capture: choose Automatic or an adapter that is connected.",
                ));
            }
        }
    }
    let flows = status.counters.as_ref().map_or(0, |c| c.flows);
    if !hibernating && flows == 0 && status.uptime_s >= 120 {
        items.push(item(
            Tone::Warn,
            "No connections recorded since scribed started",
            format!("up {} with no flows.", format::uptime(status.uptime_s)),
            "Check Settings → Capture and that this computer has network traffic.",
        ));
    }
    if let Some(storage) = &status.storage {
        if let Some(state) = &storage.state {
            if state.health != "ok" {
                items.push(item(
                    Tone::Error,
                    format!("The state store is {}", state.health),
                    state.detail.clone(),
                    "Hosts and baselines aren't saved; see scribed's log.",
                ));
            }
        }
        for sink in storage.sinks.iter().filter(|s| s.health != "ok") {
            items.push(item(
                Tone::Warn,
                format!("Event sink {} is {}", sink.name, sink.health),
                sink.detail.clone(),
                "Events are spooled and written when it comes back; see scribed's log.",
            ));
        }
    }
    for c in &status.critical {
        let title = match c.kind.as_str() {
            // Shown above with what to do.
            "hibernating" | "sink_unhealthy" | "sink_spooling" | "fallback_sensor" => continue,
            "drops" => "Flows are being dropped".to_owned(),
            kind if kind.contains('.') => format!(
                "{} reports {kind}",
                module_label(kind.split('.').next().unwrap_or(kind))
            ),
            kind => kind.replace('_', " "),
        };
        items.push(item(Tone::Warn, title, c.detail.clone(), ""));
    }
    for m in &model.modules {
        let label = module_label(&m.id);
        if !m.enabled {
            items.push(item(
                Tone::Info,
                format!("{label} is built in but off"),
                m.description.clone(),
                format!(
                    "Turn it on from its page (scribed restarts), or run `scribe modules enable {}` {}.",
                    m.id,
                    as_admin(local.os)
                ),
            ));
        } else if m.state == "failed" {
            items.push(item(
                Tone::Error,
                format!("The {label} module failed"),
                m.health.clone(),
                "See its page and scribed's log; turning it off and on restarts it.",
            ));
        } else if m.health != "ok" {
            items.push(item(
                Tone::Warn,
                format!("The {label} module: {}", m.health),
                format!("state {}", m.state),
                "See its page.",
            ));
        }
    }
}
