//! The view switches' values (ui-spec 2.2), remembered per user by each interface (the TUI in
//! `~/.config/scribe/tui.toml`, the desktop app in its settings store), never in scribed.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::switch::{duration_of, SwitchKey};

/// The view switches. Values outside a switch's list read as its default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewSettings {
    pub refresh: String,
    pub window: String,
    pub sort: String,
    pub filter: String,
    pub names: String,
    /// Not remembered: a UI always starts live.
    #[serde(skip)]
    pub freeze: String,
}

impl Default for ViewSettings {
    fn default() -> Self {
        Self {
            refresh: "2s".into(),
            window: "24h".into(),
            sort: "last seen".into(),
            filter: "all".into(),
            names: "names".into(),
            freeze: "live".into(),
        }
    }
}

impl ViewSettings {
    /// Settings read back, each value checked against its switch's list.
    pub fn checked(mut self) -> Self {
        let defaults = Self::default();
        for key in [
            SwitchKey::Refresh,
            SwitchKey::Window,
            SwitchKey::Sort,
            SwitchKey::Filter,
            SwitchKey::Names,
            SwitchKey::Freeze,
        ] {
            let value = self.get(key).unwrap_or_default().to_owned();
            if !key.values().contains(&value.as_str()) {
                self.set(key, defaults.get(key).unwrap_or_default());
            }
        }
        self
    }

    /// The value of a view switch; `None` for a control switch.
    pub fn get(&self, key: SwitchKey) -> Option<&str> {
        Some(match key {
            SwitchKey::Refresh => &self.refresh,
            SwitchKey::Window => &self.window,
            SwitchKey::Sort => &self.sort,
            SwitchKey::Filter => &self.filter,
            SwitchKey::Names => &self.names,
            SwitchKey::Freeze => &self.freeze,
            _ => return None,
        })
    }

    /// Sets a view switch; a control switch is ignored.
    pub fn set(&mut self, key: SwitchKey, value: &str) {
        let field = match key {
            SwitchKey::Refresh => &mut self.refresh,
            SwitchKey::Window => &mut self.window,
            SwitchKey::Sort => &mut self.sort,
            SwitchKey::Filter => &mut self.filter,
            SwitchKey::Names => &mut self.names,
            SwitchKey::Freeze => &mut self.freeze,
            _ => return,
        };
        *field = value.to_owned();
    }

    /// How often the screen and the status are refreshed.
    pub fn refresh_interval(&self) -> Duration {
        duration_of(&self.refresh).unwrap_or(Duration::from_secs(2))
    }

    /// How far back charts reach.
    pub fn window_span(&self) -> Duration {
        duration_of(&self.window).unwrap_or(Duration::from_secs(86_400))
    }

    pub fn frozen(&self) -> bool {
        self.freeze == "frozen"
    }

    pub fn addresses(&self) -> bool {
        self.names == "addresses"
    }

    /// `ListHostsRequest.sort` for the sort switch.
    pub fn host_sort(&self) -> &'static str {
        match self.sort.as_str() {
            "connections" => "connections",
            "sent" => "sent",
            "name" => "name",
            _ => "last_seen",
        }
    }

    /// `ListHostsRequest.filter` for the filter switch.
    pub fn host_filter(&self) -> &'static str {
        match self.filter.as_str() {
            "new" => "new",
            "plaintext" => "plaintext",
            "unresolved" => "unresolved",
            "alerted" => "alerted",
            _ => "all",
        }
    }
}
