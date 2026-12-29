//! Switches (ui-spec 2.2): a key cycles a setting (or a value is picked: the mode chooser); the
//! new value applies after a 3-second countdown in the status bar, or at once for what a list
//! shows ([`SwitchKey::at_once`]). Pressing the key again moves to the next value and restarts the
//! countdown, Enter applies every pending switch now, Esc cancels them, and several can count
//! down together. Time comes from the caller (a [`scribe_core::Clock`]), so tests control it.

use std::time::{Duration, SystemTime};

use scribe_core::ConnType;
use serde::Serialize;

/// How long a switch counts down before it applies.
pub const COUNTDOWN: Duration = Duration::from_secs(3);

/// The switches of the key table, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchKey {
    Mode,
    Hibernate,
    Refresh,
    Window,
    Sort,
    Filter,
    /// Only hosts with a connection of this type.
    Type,
    Freeze,
    /// Totals or per-second rates in the lists (ui-spec 2.6 item 1).
    Rates,
    /// Every row or only those active since the last refresh (2.6 item 2).
    Active,
    /// Hosts one per row or folded by domain (2.6 item 9).
    Group,
    /// The columns of the host and program lists (2.6 item 10).
    Columns,
    KperfSections,
    KperfCapture,
}

/// Whether a switch changes scribed (a control call) or only the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchKind {
    Control,
    View,
}

impl SwitchKey {
    pub const ALL: [SwitchKey; 14] = [
        SwitchKey::Mode,
        SwitchKey::Hibernate,
        SwitchKey::Refresh,
        SwitchKey::Window,
        SwitchKey::Sort,
        SwitchKey::Filter,
        SwitchKey::Type,
        SwitchKey::Freeze,
        SwitchKey::Rates,
        SwitchKey::Active,
        SwitchKey::Group,
        SwitchKey::Columns,
        SwitchKey::KperfSections,
        SwitchKey::KperfCapture,
    ];

    /// The key that cycles it.
    pub fn key(self) -> char {
        match self {
            SwitchKey::Mode => 'm',
            SwitchKey::Hibernate => 'h',
            SwitchKey::Refresh => 'i',
            SwitchKey::Window => 'w',
            SwitchKey::Sort => 's',
            SwitchKey::Filter => 'f',
            SwitchKey::Type => 't',
            SwitchKey::Freeze => 'z',
            SwitchKey::Rates => 'd',
            SwitchKey::Active => 'x',
            SwitchKey::Group => 'g',
            SwitchKey::Columns => 'v',
            SwitchKey::KperfSections => 'o',
            SwitchKey::KperfCapture => 'c',
        }
    }

    pub fn from_key(c: char) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == c)
    }

    /// Its name in the status bar and the key table.
    pub fn label(self) -> &'static str {
        match self {
            SwitchKey::Mode => "mode",
            SwitchKey::Hibernate => "hibernate",
            SwitchKey::Refresh => "refresh",
            SwitchKey::Window => "window",
            SwitchKey::Sort => "sort",
            SwitchKey::Filter => "filter",
            SwitchKey::Type => "type",
            SwitchKey::Freeze => "freeze",
            SwitchKey::Rates => "counters",
            SwitchKey::Active => "show",
            SwitchKey::Group => "group",
            SwitchKey::Columns => "columns",
            SwitchKey::KperfSections => "kperf section",
            SwitchKey::KperfCapture => "kperf capture",
        }
    }

    /// The values it cycles through, in order. Hibernation's are capped by
    /// `daemon.max_hibernate` ([`hibernate_values`]).
    pub fn values(self) -> &'static [&'static str] {
        match self {
            SwitchKey::Mode => &["learn", "caution", "alert"],
            SwitchKey::Hibernate => &HIBERNATE,
            SwitchKey::Refresh => &["1s", "2s", "5s", "10s"],
            SwitchKey::Window => &["1h", "24h", "7d"],
            SwitchKey::Sort => &["last seen", "connections", "sent", "name"],
            SwitchKey::Filter => &["all", "new", "plaintext", "unresolved", "alerted"],
            SwitchKey::Type => &TYPES,
            SwitchKey::Freeze => &["live", "frozen"],
            SwitchKey::Rates => &["totals", "per second"],
            SwitchKey::Active => &["all", "active"],
            SwitchKey::Group => &["hosts", "domains"],
            SwitchKey::Columns => &COLUMN_SETS,
            SwitchKey::KperfSections => &["off", "demand", "log"],
            SwitchKey::KperfCapture => &["off", "10s", "60s", "5m"],
        }
    }

    pub fn kind(self) -> SwitchKind {
        match self {
            SwitchKey::Mode
            | SwitchKey::Hibernate
            | SwitchKey::KperfSections
            | SwitchKey::KperfCapture => SwitchKind::Control,
            _ => SwitchKind::View,
        }
    }

    /// Whether a press applies at once: what a list shows and in which order. Nothing is lost by a
    /// wrong press; the next one moves on.
    pub fn at_once(self) -> bool {
        matches!(
            self,
            SwitchKey::Sort
                | SwitchKey::Filter
                | SwitchKey::Type
                | SwitchKey::Active
                | SwitchKey::Group
        )
    }

    /// What applying it does, for the key table.
    pub fn call(self) -> &'static str {
        match self {
            SwitchKey::Mode => {
                "opens the chooser: l c a pick · Alt+L / Alt+C / Alt+A pick at once · SetMode · audited · needs scribe-admin"
            }
            SwitchKey::Hibernate => "Hibernate / Wakeup · audited · needs scribe-admin",
            SwitchKey::Refresh => "screen refresh",
            SwitchKey::Window => "chart window",
            SwitchKey::Sort => "host and program order, at once · < > step · r reverses",
            SwitchKey::Filter => "host filter, at once",
            SwitchKey::Type => "only hosts with connections of one type, at once",
            SwitchKey::Freeze => "stop redrawing to read",
            SwitchKey::Rates => "conns and sent as totals or per second since the last refresh",
            SwitchKey::Active => "hide hosts and programs with nothing since the last refresh, at once",
            SwitchKey::Group => "fold hosts under their domain, counters added up, at once",
            SwitchKey::Columns => {
                "host and program columns: traffic, security, or quality (kperf's last hour)"
            }
            SwitchKey::KperfSections => {
                "kperf page: the selected section's mode · no API call yet: set in the config"
            }
            SwitchKey::KperfCapture => {
                "kperf page: StartCapture of the selected section, every 1s · needs scribe-admin"
            }
        }
    }
}

const HIBERNATE: [&str; 4] = ["off", "15m", "1h", "4h"];

/// `all`, then every connection type's id.
pub const TYPES: [&str; ConnType::ALL.len() + 1] = {
    let mut values = ["all"; ConnType::ALL.len() + 1];
    let mut i = 0;
    while i < ConnType::ALL.len() {
        values[i + 1] = ConnType::ALL[i].id();
        i += 1;
    }
    values
};

/// The column sets of the host and program lists (ui-spec 2.6 item 10).
pub const COLUMN_SETS: [&str; 3] = ["traffic", "security", "quality"];

/// The hibernation values up to `max` (`daemon.max_hibernate`; `None`: no limit), `off` first.
pub fn hibernate_values(max: Option<Duration>) -> Vec<&'static str> {
    HIBERNATE
        .into_iter()
        .filter(|v| match (duration_of(v), max) {
            (Some(d), Some(max)) => d <= max,
            _ => true,
        })
        .collect()
}

/// `15m`, `1h`, `10s` … as a duration; `None` for `off` and anything else.
pub fn duration_of(value: &str) -> Option<Duration> {
    let (n, unit) = value.split_at(value.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    let secs = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

/// A switch counting down.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    key: SwitchKey,
    from: String,
    to: String,
    values: Vec<String>,
    applies_at: SystemTime,
}

/// A switch that applies now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Apply {
    pub key: SwitchKey,
    pub from: String,
    pub to: String,
}

/// What a key press did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Press {
    /// Counting down to this value.
    Counting { to: String },
    /// The next value is the current one: nothing to change, the switch is dropped.
    Back { to: String },
}

/// A pending switch as the status bar shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingView {
    pub key: SwitchKey,
    pub label: &'static str,
    pub from: String,
    pub to: String,
    pub ms_left: u64,
}

/// The switches counting down, in the order they started.
#[derive(Debug, Clone, Default)]
pub struct Switches {
    pending: Vec<Pending>,
}

impl Switches {
    /// The key of `switch` was pressed while its current value is `current` and it cycles through
    /// `values`. Starts the countdown to the next value, or moves a running one on and restarts
    /// it. A current value outside `values` (e.g. hibernating) moves to the first one.
    pub fn press(
        &mut self,
        switch: SwitchKey,
        current: &str,
        values: &[&str],
        now: SystemTime,
    ) -> Press {
        let at = self.pending.iter().position(|p| p.key == switch);
        let from_value = at.map_or(current, |i| self.pending[i].to.as_str());
        let next = match values.iter().position(|v| *v == from_value) {
            Some(i) => values[(i + 1) % values.len()],
            None => values[0],
        }
        .to_owned();
        if next == current {
            if let Some(i) = at {
                self.pending.remove(i);
            }
            return Press::Back { to: next };
        }
        let pending = Pending {
            key: switch,
            from: current.to_owned(),
            to: next.clone(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
            applies_at: now + COUNTDOWN,
        };
        match at {
            Some(i) => self.pending[i] = pending,
            None => self.pending.push(pending),
        }
        Press::Counting { to: next }
    }

    /// A value picked for `switch` (the mode chooser, Alt+L / Alt+C / Alt+A, a choice in the
    /// desktop's Settings): counts down to `to` as a press would, or drops the switch when `to`
    /// is the current value.
    pub fn choose(
        &mut self,
        switch: SwitchKey,
        current: &str,
        to: &str,
        values: &[&str],
        now: SystemTime,
    ) -> Press {
        let at = self.pending.iter().position(|p| p.key == switch);
        if to == current {
            if let Some(i) = at {
                self.pending.remove(i);
            }
            return Press::Back { to: to.to_owned() };
        }
        let pending = Pending {
            key: switch,
            from: current.to_owned(),
            to: to.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
            applies_at: now + COUNTDOWN,
        };
        match at {
            Some(i) => self.pending[i] = pending,
            None => self.pending.push(pending),
        }
        Press::Counting { to: to.to_owned() }
    }

    /// Enter: every pending switch applies now.
    pub fn enter(&mut self) -> Vec<Apply> {
        self.pending.drain(..).map(Self::apply).collect()
    }

    /// Esc: drops every pending switch; how many there were.
    pub fn escape(&mut self) -> usize {
        let n = self.pending.len();
        self.pending.clear();
        n
    }

    /// Drops one pending switch (e.g. its page went away).
    pub fn cancel(&mut self, key: SwitchKey) -> bool {
        let before = self.pending.len();
        self.pending.retain(|p| p.key != key);
        self.pending.len() < before
    }

    /// The switches whose countdown ended by `now`, in the order they started.
    pub fn tick(&mut self, now: SystemTime) -> Vec<Apply> {
        let (due, waiting): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.applies_at <= now);
        self.pending = waiting;
        due.into_iter().map(Self::apply).collect()
    }

    fn apply(p: Pending) -> Apply {
        Apply {
            key: p.key,
            from: p.from,
            to: p.to,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// The value `switch` counts down to, if it does.
    pub fn target(&self, switch: SwitchKey) -> Option<&str> {
        self.pending
            .iter()
            .find(|p| p.key == switch)
            .map(|p| p.to.as_str())
    }

    /// When the next one applies, for a UI that sleeps until then.
    pub fn next_deadline(&self) -> Option<SystemTime> {
        self.pending.iter().map(|p| p.applies_at).min()
    }

    /// The pending switches with the time left at `now`.
    pub fn view(&self, now: SystemTime) -> Vec<PendingView> {
        self.pending
            .iter()
            .map(|p| PendingView {
                key: p.key,
                label: p.key.label(),
                from: p.from.clone(),
                to: p.to.clone(),
                ms_left: p
                    .applies_at
                    .duration_since(now)
                    .map_or(0, |d| d.as_millis() as u64),
            })
            .collect()
    }

    /// The values a pending switch cycles through (as pressed).
    pub fn values_of(&self, switch: SwitchKey) -> Option<&[String]> {
        self.pending
            .iter()
            .find(|p| p.key == switch)
            .map(|p| p.values.as_slice())
    }
}
