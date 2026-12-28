//! Functional tests of `scribe-ui-core` (ui-spec 7): formatting, the switch state machine with a
//! `FakeClock`, view models from every mock scenario, paging and burst coalescing, the connection
//! states (reconnect, version mismatch) against `MockApiServer` on a temp socket.

mod conn;
mod day;
mod desktop;
mod elevation;
mod every_key;
mod filters;
mod format;
mod kperf;
mod live;
mod round;
mod scenarios;
mod switch;
mod tree;
mod uac;
mod ui;

use std::path::PathBuf;

/// The repository root (mock scenarios live in `ui/tests/mocks/`).
pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
