//! The network adapters chosen with `scribe interfaces set` or the desktop app's Capture
//! settings (`SetInterfaces`). scribed can't write `scribe.toml` (root's on Linux and macOS,
//! read-only for the service on Windows), so the choice is kept in `<data_dir>/interfaces.json`
//! with the `[sensor] interfaces` value it was made against: while the file still says that, the
//! choice wins; once someone edits the file, the file wins and the choice is forgotten.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// The file in the data folder.
pub const FILE: &str = "interfaces.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Chosen {
    /// The adapters chosen; empty = automatic.
    interfaces: Vec<String>,
    /// `[sensor] interfaces` (or `interface`) in `scribe.toml` when they were chosen.
    config: Vec<String>,
}

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

/// The adapters to capture on: the saved choice while `scribe.toml` still says what it said when
/// the choice was made (`file`), else `file` (and the stale choice is deleted).
pub fn effective(data_dir: &Path, file: &[String]) -> Vec<String> {
    let p = path(data_dir);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return file.to_vec(),
        Err(e) => {
            warn!(
                "cannot read {}: {e}; capturing as scribe.toml says",
                p.display()
            );
            return file.to_vec();
        }
    };
    match serde_json::from_str::<Chosen>(&text) {
        Ok(c) if c.config == file => c.interfaces,
        Ok(_) => {
            info!(
                "[sensor] interfaces in scribe.toml changed since adapters were chosen in scribed; the file wins"
            );
            let _ = std::fs::remove_file(&p);
            file.to_vec()
        }
        Err(e) => {
            warn!(
                "{} is not valid ({e}); capturing as scribe.toml says",
                p.display()
            );
            file.to_vec()
        }
    }
}

/// Keeps `interfaces` (empty = automatic) as the choice over `file`; choosing what the file says
/// deletes the choice instead.
pub fn save(data_dir: &Path, interfaces: &[String], file: &[String]) -> io::Result<()> {
    let p = path(data_dir);
    if interfaces == file {
        return match std::fs::remove_file(&p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let chosen = Chosen {
        interfaces: interfaces.to_vec(),
        config: file.to_vec(),
    };
    let text = serde_json::to_string_pretty(&chosen).map_err(io::Error::other)?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, text + "\n")?;
    std::fs::rename(&tmp, &p)
}
