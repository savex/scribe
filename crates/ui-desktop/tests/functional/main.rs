//! Functional tests of `scribe-ui-desktop` (ui-spec 7, phase 16 step 4): the desktop app's command
//! layer against `MockApiServer` on a temp socket (view models out, keys and clicks in, screens
//! pushed), the key names of the web view, the remembered view switches, and the view-model
//! fixture the front end's tests draw.

mod commands;
mod fixture;
mod keys;
mod prefs;

use std::path::PathBuf;

/// The repository root (mock scenarios live in `ui/tests/mocks/`).
pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
