//! The mode picked while scribed runs (`scribe mode`, the interfaces, or the end of `learn_for`)
//! is kept across restarts, in the state store beside the mode scribe.toml had then. The file
//! wins as soon as its `mode` is another one: whoever edits it wants that mode.

use scribe_core::Mode;
use scribe_storage_api::StorageError;
use scribe_storage_manager::Storage;
use serde_json::json;
use tracing::{info, warn};

const OWNER: &str = "scribed";
const KEY: &str = "mode";

/// What the state store holds, so that it is written only when something changes.
pub struct KeptMode {
    /// The mode and scribe.toml's at that time; `None`: nothing kept, scribe.toml's counts.
    stored: Option<(Mode, Mode)>,
}

impl KeptMode {
    /// The mode to start with, given scribe.toml's.
    pub async fn start(storage: &Storage, file: Mode) -> (Mode, Self) {
        let stored = match storage.state().module_state(OWNER).await {
            Ok(state) => state.get(KEY).and_then(|v| {
                let mode = |k: &str| v.get(k)?.as_str()?.parse::<Mode>().ok();
                Some((mode("picked")?, mode("file")?))
            }),
            Err(StorageError::NotImplemented(_)) => None,
            Err(e) => {
                warn!("cannot read the mode picked before the restart, scribe.toml's counts: {e}");
                None
            }
        };
        let mut kept = Self { stored };
        match stored {
            Some((picked, then)) if then == file => {
                if picked != file {
                    info!("mode {picked} kept from before the restart (scribe.toml says {file})");
                }
                (picked, kept)
            }
            _ => {
                kept.update(storage, file, file).await;
                (file, kept)
            }
        }
    }

    /// Notes the mode in use, if it isn't noted yet; `file` is scribe.toml's.
    pub async fn update(&mut self, storage: &Storage, mode: Mode, file: Mode) {
        let now = (mode != file).then_some((mode, file));
        if now == self.stored {
            return;
        }
        let value = match now {
            Some((mode, file)) => json!({ "picked": mode.to_string(), "file": file.to_string() }),
            None => json!(null),
        };
        // Not tried again until the next change: a store that can't keep it says so once.
        self.stored = now;
        match storage.state().put_module_state(OWNER, KEY, &value).await {
            Ok(()) | Err(StorageError::NotImplemented(_)) => {}
            Err(e) => warn!("the mode is not kept for the next start: {e}"),
        }
    }
}
