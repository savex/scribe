//! The view switches' values (ui-spec 2.2), remembered per user by each interface (the TUI in
//! `~/.config/scribe/tui.toml`, the desktop app in its settings store), never in scribed.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::switch::{duration_of, SwitchKey};

/// The columns the host and program lists show (`v`, ui-spec 2.6 item 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnSet {
    /// Connections, bytes, rates, trend (and last seen, security, flags as before).
    Traffic,
    /// TLS / plaintext, ECH, flags, the highest alert score.
    Security,
    /// kperf's connection times: handshake, smoothed RTT, retransmits.
    Quality,
}

/// The view switches. Values outside a switch's list read as its default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewSettings {
    pub refresh: String,
    pub window: String,
    pub sort: String,
    pub filter: String,
    /// `all` or a connection type's id (`dns`).
    pub conn_type: String,
    pub names: String,
    /// `totals` or `per second` (ui-spec 2.6 item 1).
    pub rates: String,
    /// `all` or `active` (2.6 item 2).
    pub active: String,
    /// `hosts` or `domains` (2.6 item 9).
    pub group: String,
    /// `traffic`, `security` or `quality` (2.6 item 10).
    pub columns: String,
    /// The sort runs the other way (`r`, 2.6 item 4): fewest, oldest or Z first.
    pub reverse: bool,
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
            conn_type: "all".into(),
            names: "names".into(),
            rates: "totals".into(),
            active: "all".into(),
            group: "hosts".into(),
            columns: "traffic".into(),
            reverse: false,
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
            SwitchKey::Type,
            SwitchKey::Names,
            SwitchKey::Freeze,
            SwitchKey::Rates,
            SwitchKey::Active,
            SwitchKey::Group,
            SwitchKey::Columns,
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
            SwitchKey::Type => &self.conn_type,
            SwitchKey::Names => &self.names,
            SwitchKey::Freeze => &self.freeze,
            SwitchKey::Rates => &self.rates,
            SwitchKey::Active => &self.active,
            SwitchKey::Group => &self.group,
            SwitchKey::Columns => &self.columns,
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
            SwitchKey::Type => &mut self.conn_type,
            SwitchKey::Names => &mut self.names,
            SwitchKey::Freeze => &mut self.freeze,
            SwitchKey::Rates => &mut self.rates,
            SwitchKey::Active => &mut self.active,
            SwitchKey::Group => &mut self.group,
            SwitchKey::Columns => &mut self.columns,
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

    /// Lists show per-second rates instead of totals.
    pub fn per_second(&self) -> bool {
        self.rates == "per second"
    }

    /// Lists hide rows with nothing since the last refresh.
    pub fn active_only(&self) -> bool {
        self.active == "active"
    }

    /// Hosts folded by domain.
    pub fn domains(&self) -> bool {
        self.group == "domains"
    }

    /// The lists' column set.
    pub fn column_set(&self) -> ColumnSet {
        match self.columns.as_str() {
            "security" => ColumnSet::Security,
            "quality" => ColumnSet::Quality,
            _ => ColumnSet::Traffic,
        }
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

    /// `ListHostsRequest.conn_type` for the type switch.
    pub fn host_type(&self) -> &str {
        match self.conn_type.as_str() {
            "all" => "",
            id => id,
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
