//! The view switches remembered per user (ui-spec 2.2): `tui.toml` in the user's config folder,
//! never in scribed. A missing or unreadable file means the defaults.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use scribe_ui_core::settings::ViewSettings;

/// `$XDG_CONFIG_HOME/scribe/tui.toml`, else `~/.config/scribe/tui.toml`; on Windows
/// `%APPDATA%\scribe\tui.toml`. `None` without any of them.
pub fn path(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
    appdata: Option<OsString>,
) -> Option<PathBuf> {
    let set = |v: Option<OsString>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    let folder = if cfg!(windows) {
        set(appdata)
    } else {
        set(xdg_config_home).or_else(|| set(home).map(|h| h.join(".config")))
    };
    folder.map(|f| f.join("scribe").join("tui.toml"))
}

/// The path for this user, from the environment.
pub fn user_path() -> Option<PathBuf> {
    path(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("APPDATA"),
    )
}

/// The remembered settings; the defaults when there are none or they can't be read.
pub fn load(path: Option<&Path>) -> ViewSettings {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| toml::from_str::<ViewSettings>(&text).ok())
        .unwrap_or_default()
        .checked()
}

/// Remembers `settings`; the folder is created when missing.
pub fn save(path: &Path, settings: &ViewSettings) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let text = toml::to_string(settings).map_err(std::io::Error::other)?;
    std::fs::write(
        path,
        format!("# scribe tui: view switches, written on exit\n{text}"),
    )
}
