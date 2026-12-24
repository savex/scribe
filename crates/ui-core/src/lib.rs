//! `scribe-ui-core`: everything the scribe user interfaces share that isn't drawing (ui-spec 2.3),
//! so `scribe tui` and the desktop app behave the same and are tested once.
//!
//! - [`conn`]: reaching scribed through the `scribe-api` client, back-off 1, 2, 5 s, the
//!   `api_version` check.
//! - [`driver`]: the async side: polls `GetStatus` at the refresh interval, follows
//!   `WatchAlerts`, reads host pages, programs, hourly counters and the config, runs actions, and
//!   reports [`data::Event`]s.
//! - [`data`]: the [`data::Model`] those events build, the host paging window and the redraw
//!   gate that coalesces bursts.
//! - [`view`]: the view models (`serde::Serialize`) of the summary, status bar, key line and
//!   pages; [`format`] makes their strings.
//! - [`live`]: rates, activity and trend lines from the totals of polls in a row, and sorting
//!   on the client (ui-spec 2.6 tier A).
//! - [`group`]: hosts folded by their registrable domain (public suffix list), counters added up
//! - [`switch`]: the switch state machine (3 s countdown, cycle, Enter, Esc), driven by a
//!   [`scribe_core::Clock`].
//! - [`action`]: acknowledge, baseline, mode, hibernate, reset, export, module controls; each
//!   gives a status-bar message and is refused up front when it can't work ([`access`]).
//! - [`ui`]: [`ui::Ui`] ties them together: keys in, requests to the driver and a
//!   [`view::Screen`] out.
//!
//! No drawing and no elevation here: the TUI (step 2) and the desktop app (step 4) draw the
//! screens; elevation is step 3.

use std::time::{Duration, SystemTime};

use serde::Serialize;

pub mod access;
pub mod action;
pub mod conn;
pub mod data;
pub mod doctor;
pub mod driver;
pub mod format;
pub mod group;
pub mod kperf;
mod kperf_groups;
pub mod live;
pub mod replay;
pub mod settings;
pub mod switch;
pub mod uac;
pub mod ui;
pub mod view;

/// How a status-bar message reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Something was done.
    Ok,
    /// Nothing changed, or a hint.
    Info,
    /// Refused or cancelled.
    Warn,
    /// Failed, or a new alert.
    Error,
}

impl Level {
    /// How long a message of this level stays.
    pub fn shown_for(self) -> Duration {
        match self {
            Level::Ok => Duration::from_secs(5),
            Level::Info | Level::Warn => Duration::from_secs(3),
            Level::Error => Duration::from_secs(6),
        }
    }
}

/// A line for the status bar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub level: Level,
    pub text: String,
}

impl Message {
    pub fn ok(text: impl Into<String>) -> Self {
        Self {
            level: Level::Ok,
            text: text.into(),
        }
    }
    pub fn info(text: impl Into<String>) -> Self {
        Self {
            level: Level::Info,
            text: text.into(),
        }
    }
    pub fn warn(text: impl Into<String>) -> Self {
        Self {
            level: Level::Warn,
            text: text.into(),
        }
    }
    pub fn error(text: impl Into<String>) -> Self {
        Self {
            level: Level::Error,
            text: text.into(),
        }
    }
}

/// The status bar's message: one at a time, the newest wins; several given together (switches
/// applied at once) are joined.
#[derive(Debug, Clone, Default)]
pub struct Messages {
    current: Option<(Message, SystemTime)>,
}

/// What joins messages given together.
pub const JOIN: &str = " │ ";

impl Messages {
    /// Shows `message` from `now` for its level's time.
    pub fn say(&mut self, message: Message, now: SystemTime) {
        let until = now + message.level.shown_for();
        self.current = Some((message, until));
    }

    /// Shows several messages as one line; the strongest level wins.
    pub fn say_all(&mut self, messages: Vec<Message>, now: SystemTime) {
        let Some(level) = messages.iter().map(|m| m.level).max_by_key(|l| match l {
            Level::Info => 0,
            Level::Ok => 1,
            Level::Warn => 2,
            Level::Error => 3,
        }) else {
            return;
        };
        let text = messages
            .into_iter()
            .map(|m| m.text)
            .collect::<Vec<_>>()
            .join(JOIN);
        self.say(Message { level, text }, now);
    }

    /// The message shown at `now`, if one still is.
    pub fn current(&self, now: SystemTime) -> Option<&Message> {
        self.current
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(m, _)| m)
    }

    /// When the current message goes, for a UI that sleeps until then.
    pub fn expires(&self) -> Option<SystemTime> {
        self.current.as_ref().map(|(_, until)| *until)
    }
}
