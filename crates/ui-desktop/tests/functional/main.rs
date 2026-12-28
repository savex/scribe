//! Functional tests of `scribe-ui-desktop` (ui-spec 7, phase 16 steps 4 and 5): the desktop app's
//! command layer against `MockApiServer` on a temp socket (view models out, keys, clicks, links
//! and buttons in, screens pushed), the key names of the web view, `scribe://` links, the
//! remembered view switches, and the view-model fixtures the front end's tests draw.

mod commands;
mod commands_allowed;
mod fixture;
mod keys;
mod links;
mod prefs;
mod shown;

use std::path::PathBuf;

/// The repository root (mock scenarios live in `ui/tests/mocks/`).
pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
