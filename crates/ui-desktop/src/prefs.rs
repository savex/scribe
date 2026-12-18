//! The view switches remembered per user (ui-spec 2.2): `view.json` in the app's own config
//! folder (the Tauri crate passes it), never in scribed. A missing or unreadable file means the
//! defaults.

use std::path::Path;

use scribe_ui_core::settings::ViewSettings;

/// The file name in the app's config folder.
pub const FILE: &str = "view.json";

/// The remembered settings; the defaults when there are none or they can't be read.
pub fn load(path: &Path) -> ViewSettings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<ViewSettings>(&text).ok())
        .unwrap_or_default()
        .checked()
}

/// Remembers `settings`; the folder is created when missing.
pub fn save(path: &Path, settings: &ViewSettings) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let text = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    std::fs::write(path, text + "\n")
}
