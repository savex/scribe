//! The mode picked while scribed runs (`scribe mode`, the interfaces, or the end of `learn_for`)
//! is kept across restarts, in the state store beside the mode scribe.toml had then. The file
//! wins as soon as its `mode` is another one: whoever edits it wants that mode.
//!
//! So is the end of learn mode (`learn_for`), or a computer restarted often enough would never
//! leave it. Another `learn_for` in the file starts a new countdown.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::Mode;
use scribe_policy::Policy;
use scribe_storage_api::StorageError;
use scribe_storage_manager::Storage;
use serde_json::json;
use tracing::{info, warn};

const OWNER: &str = "scribed";
const KEY: &str = "mode";
const LEARN_KEY: &str = "learn";

/// What the state store holds, so that it is written only when something changes.
pub struct KeptMode {
    /// The mode and scribe.toml's at that time; `None`: nothing kept, scribe.toml's counts.
    stored: Option<(Mode, Mode)>,
    /// When learn mode ends and the `learn_for` that counts, as stored.
    learn: Option<(SystemTime, Duration)>,
}

impl KeptMode {
    /// The mode to start with, given scribe.toml's.
    pub async fn start(storage: &Storage, file: Mode) -> (Mode, Self) {
        let (stored, learn) = match storage.state().module_state(OWNER).await {
            Ok(state) => (
                state.get(KEY).and_then(|v| {
                    let mode = |k: &str| v.get(k)?.as_str()?.parse::<Mode>().ok();
                    Some((mode("picked")?, mode("file")?))
                }),
                state.get(LEARN_KEY).and_then(|v| {
                    let ms = |k: &str| Some(Duration::from_millis(v.get(k)?.as_u64()?));
                    Some((
                        UNIX_EPOCH.checked_add(ms("until_ms")?)?,
                        ms("learn_for_ms")?,
                    ))
                }),
            ),
            Err(StorageError::NotImplemented(_)) => (None, None),
            Err(e) => {
                warn!("cannot read the mode picked before the restart, scribe.toml's counts: {e}");
                (None, None)
            }
        };
        let mut kept = Self { stored, learn };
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

    /// Goes on with the learn countdown of the run before.
    pub fn resume_learning(&self, policy: &mut Policy) {
        if let Some((until, length)) = self.learn {
            policy.restore_learn_timer(until, length);
        }
    }

    /// Notes when learn mode ends, if it isn't noted yet. Not to be called at every tick of a
    /// hibernation, which moves the end all the time.
    pub async fn update_learning(&mut self, storage: &Storage, policy: &Policy) {
        // Whole milliseconds, as stored: a countdown read back is the same one.
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let now = policy.learn_timer().map(|(until, length)| {
            let until = ms(until.duration_since(UNIX_EPOCH).unwrap_or_default());
            (until, ms(length))
        });
        let as_read = now.and_then(|(until, length)| {
            let until = UNIX_EPOCH.checked_add(Duration::from_millis(until))?;
            Some((until, Duration::from_millis(length)))
        });
        if as_read == self.learn {
            return;
        }
        let value = match now {
            Some((until, length)) => json!({ "until_ms": until, "learn_for_ms": length }),
            None => json!(null),
        };
        self.learn = as_read;
        match storage
            .state()
            .put_module_state(OWNER, LEARN_KEY, &value)
            .await
        {
            Ok(()) | Err(StorageError::NotImplemented(_)) => {}
            Err(e) => warn!("the end of learn mode is not kept for the next start: {e}"),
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
