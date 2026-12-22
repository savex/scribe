//! Saving `scribe.toml` from a client (ui-spec 2.7): `scribe daemon config save`, `scribe modules
//! enable|disable` and `scribe daemon restart`. They run as root or an elevated Administrator
//! (the desktop app starts them through the OS prompt): scribed runs as its own user and can't
//! write its config, so this process writes the file and then asks scribed to reload (audited) or
//! has the service manager restart it.
//!
//! A save is refused when the file changed since the edit was opened, when scribed's checks find
//! a problem, or when it changes a setting only the file itself may change; a reload that fails
//! puts the previous file back.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use scribe_api::config_file;
use scribe_api::pb;
use scribe_api::pb::scribe_client::ScribeClient;
use tonic::transport::Channel;

use crate::client::{call_failure, connect, Failure, CALL_TIMEOUT};
use crate::commands::print;

type Outcome = Result<ExitCode, Failure>;

/// Exit codes of `daemon config save` and `modules enable|disable`, for the desktop app (an
/// elevated process hands back only its exit code).
pub mod exit {
    /// The file changed since the edit was opened.
    pub const STALE: u8 = 3;
    /// scribed's checks found a problem.
    pub const INVALID: u8 = 4;
    /// The edit changes a setting only the file itself may change.
    pub const LOCKED: u8 = 5;
    /// scribed refused the new file on reload; the previous one is back.
    pub const ROLLED_BACK: u8 = 6;
    /// Writing the file was refused: not root / not elevated.
    pub const NOT_ALLOWED: u8 = 7;
    /// Saved, but scribed didn't come back after the restart.
    pub const NOT_BACK: u8 = 8;
}

/// The longest edited text read.
const MAX_TEXT: u64 = 1024 * 1024;

/// How long scribed has to answer again after a restart.
const RESTART_WAIT: Duration = Duration::from_secs(30);

fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure {
        message: message.into(),
        code,
    }
}

/// The file scribed reads, and its bytes now.
async fn current_file(client: &mut ScribeClient<Channel>) -> Result<(PathBuf, Vec<u8>), Failure> {
    let file = client
        .get_config_file(pb::GetConfigFileRequest {})
        .await
        .map_err(call_failure)?
        .into_inner();
    if file.path.is_empty() {
        return Err(Failure::new(
            "scribed runs with built-in defaults: create scribe.toml (from config/scribe.toml) \
             and restart scribed first",
        ));
    }
    let path = PathBuf::from(&file.path);
    let bytes = std::fs::read(&path).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
            exit::NOT_ALLOWED
        } else {
            crate::EXIT_FAILURE
        };
        fail(code, format!("cannot read {}: {e}", path.display()))
    })?;
    Ok((path, bytes))
}

/// `scribe daemon config file`: the file with secrets as `<set>`.
/// With `json`: an object with `path`, `fingerprint` (for `save --base`), `note` and `toml`.
/// Otherwise the text alone (to redirect into a file) and the fingerprint on stderr.
pub async fn print_file(socket: &Path, json: bool) -> Outcome {
    let file = connect(socket, CALL_TIMEOUT)
        .await?
        .get_config_file(pb::GetConfigFileRequest {})
        .await
        .map_err(call_failure)?
        .into_inner();
    if file.path.is_empty() {
        return Err(Failure::new(
            "scribed runs with built-in defaults: there is no scribe.toml",
        ));
    }
    if json {
        let value = serde_json::json!({
            "path": file.path,
            "fingerprint": file.fingerprint,
            "note": file.note,
            "toml": file.toml,
        });
        let text = serde_json::to_string_pretty(&value)
            .map_err(|e| Failure::new(format!("cannot print JSON: {e}")))?;
        print(&(text + "\n"));
    } else {
        print(&file.toml);
        eprintln!(
            "# {} · fingerprint {} (for `save --base`)",
            file.path, file.fingerprint
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn read_edit(file: &Path) -> Result<String, Failure> {
    let len = std::fs::metadata(file)
        .map_err(|e| Failure::new(format!("cannot read {}: {e}", file.display())))?
        .len();
    if len > MAX_TEXT {
        return Err(Failure::new(format!("{} is over 1 MiB", file.display())));
    }
    std::fs::read_to_string(file)
        .map_err(|e| Failure::new(format!("cannot read {}: {e}", file.display())))
}

/// The report of a check, one line each.
fn describe(check: &pb::ConfigCheck) -> String {
    let mut out = String::new();
    if check.stale {
        out.push_str("scribe.toml changed since this edit was opened: open it again\n");
    }
    for p in &check.problems {
        if p.line > 0 {
            out.push_str(&format!(
                "line {}, column {}: {}\n",
                p.line, p.column, p.message
            ));
        } else {
            out.push_str(&format!("{}\n", p.message));
        }
    }
    if !check.locked.is_empty() {
        out.push_str(&format!(
            "only the file itself may change (with scribed stopped): {}\n",
            check.locked.join(", ")
        ));
    }
    if check.ok {
        let list = |l: &[String]| {
            if l.is_empty() {
                "nothing".to_owned()
            } else {
                l.join(", ")
            }
        };
        out.push_str(&format!(
            "ok: applies on reload: {}; needs a restart: {}\n",
            list(&check.applied),
            list(&check.needs_restart)
        ));
    }
    out
}

/// `scribe daemon config check FILE`: scribed's checks, nothing changed. Exit 1 when not ok.
pub async fn check(socket: &Path, file: &Path, base: Option<&str>) -> Outcome {
    let edited = read_edit(file)?;
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let fingerprint = match base {
        Some(b) => b.to_owned(),
        None => {
            client
                .get_config_file(pb::GetConfigFileRequest {})
                .await
                .map_err(call_failure)?
                .into_inner()
                .fingerprint
        }
    };
    let check = client
        .check_config(pb::CheckConfigRequest {
            toml: edited,
            fingerprint,
        })
        .await
        .map_err(call_failure)?
        .into_inner();
    print(&describe(&check));
    Ok(if check.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// `scribe daemon config save FILE --base FINGERPRINT [--restart]`.
pub async fn save(socket: &Path, file: &Path, base: &str, restart: bool) -> Outcome {
    let edited = read_edit(file)?;
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let (path, bytes) = current_file(&mut client).await?;
    if config_file::fingerprint(&bytes) != base {
        return Err(fail(
            exit::STALE,
            format!(
                "{} changed since this edit was opened: open it again",
                path.display()
            ),
        ));
    }
    let original = String::from_utf8_lossy(&bytes).into_owned();
    let text =
        config_file::restore(&edited, &original).map_err(|e| fail(exit::INVALID, e.to_string()))?;
    apply(&mut client, socket, &path, &bytes, &edited, &text, restart).await
}

/// `scribe modules enable|disable ID`: `[modules] enabled` in the file, then a restart (a module
/// starts and stops with scribed).
pub async fn set_module(socket: &Path, id: &str, on: bool) -> Outcome {
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let modules = client
        .list_modules(pb::ListModulesRequest {})
        .await
        .map_err(call_failure)?
        .into_inner()
        .items;
    let Some(module) = modules.iter().find(|m| m.id == id) else {
        let built: Vec<&str> = modules.iter().map(|m| m.id.as_str()).collect();
        return Err(Failure::new(format!(
            "module {id} is not built into this scribed (built in: {})",
            built.join(", ")
        )));
    };
    let running: Vec<String> = modules
        .iter()
        .filter(|m| m.enabled)
        .map(|m| m.id.clone())
        .collect();
    let (path, bytes) = current_file(&mut client).await?;
    let original = String::from_utf8_lossy(&bytes).into_owned();
    let text = config_file::set_module(&original, &running, id, on)
        .map_err(|e| fail(exit::INVALID, e.to_string()))?;
    if text == original && module.enabled == on {
        print(&format!(
            "module {id} is already {}\n",
            if on { "enabled" } else { "disabled" }
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let shown = config_file::redact(&text).map_err(|e| fail(exit::INVALID, e.to_string()))?;
    apply(&mut client, socket, &path, &bytes, &shown, &text, true).await
}

/// Checks `shown` (secrets as `<set>`) with scribed, writes `text` (the real file) in place of
/// `bytes`, then reloads or restarts.
async fn apply(
    client: &mut ScribeClient<Channel>,
    socket: &Path,
    path: &Path,
    bytes: &[u8],
    shown: &str,
    text: &str,
    restart: bool,
) -> Outcome {
    let check = client
        .check_config(pb::CheckConfigRequest {
            toml: shown.to_owned(),
            fingerprint: config_file::fingerprint(bytes),
        })
        .await
        .map_err(call_failure)?
        .into_inner();
    if !check.ok {
        let code = if check.stale {
            exit::STALE
        } else if !check.problems.is_empty() {
            exit::INVALID
        } else {
            exit::LOCKED
        };
        return Err(fail(code, describe(&check).trim_end().to_owned()));
    }
    if text.as_bytes() == bytes {
        print("no change\n");
        return Ok(ExitCode::SUCCESS);
    }
    write_in_place(path, text.as_bytes()).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
            exit::NOT_ALLOWED
        } else {
            crate::EXIT_FAILURE
        };
        fail(
            code,
            format!(
                "cannot write {}: {e} (run it as root or from an elevated terminal)",
                path.display()
            ),
        )
    })?;
    // The reload is the audited record of the change, a restart or not.
    let reloaded = client
        .reset(pb::ResetRequest {
            counters: false,
            caches: false,
            config: true,
        })
        .await;
    if let Err(status) = reloaded {
        let back = write_in_place(path, bytes);
        let why = call_failure(status).message;
        return Err(fail(
            exit::ROLLED_BACK,
            match back {
                Ok(()) => {
                    format!("scribed refused the new config, the previous file is back: {why}")
                }
                Err(e) => format!(
                    "scribed refused the new config ({why}) and putting the previous file back \
                     failed: {e}"
                ),
            },
        ));
    }
    let restart = restart || !check.needs_restart.is_empty();
    let mut report = format!("saved {}\n", path.display());
    if !check.applied.is_empty() {
        report.push_str(&format!("applied: {}\n", check.applied.join(", ")));
    }
    if restart {
        restart_service().map_err(Failure::new)?;
        if !back_up(socket).await {
            print(&report);
            return Err(fail(
                exit::NOT_BACK,
                format!(
                    "scribed was restarted but didn't answer within {} s: see its log",
                    RESTART_WAIT.as_secs()
                ),
            ));
        }
        report.push_str(&format!(
            "scribed restarted{}\n",
            if check.needs_restart.is_empty() {
                String::new()
            } else {
                format!(" for: {}", check.needs_restart.join(", "))
            }
        ));
    }
    print(&report);
    Ok(ExitCode::SUCCESS)
}

/// `scribe daemon restart`.
pub async fn restart(socket: &Path) -> Outcome {
    restart_service().map_err(Failure::new)?;
    if back_up(socket).await {
        print("scribed restarted\n");
        Ok(ExitCode::SUCCESS)
    } else {
        Err(fail(
            exit::NOT_BACK,
            format!(
                "scribed didn't answer within {} s after the restart: see its log",
                RESTART_WAIT.as_secs()
            ),
        ))
    }
}

/// Waits for scribed to answer a status call again.
async fn back_up(socket: &Path) -> bool {
    let until = tokio::time::Instant::now() + RESTART_WAIT;
    // Give the old process time to go away first.
    tokio::time::sleep(Duration::from_secs(1)).await;
    while tokio::time::Instant::now() < until {
        if let Ok(mut c) = connect(socket, Duration::from_secs(2)).await {
            if c.get_status(pb::StatusRequest {}).await.is_ok() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    false
}

/// Restarts the scribed service through the service manager.
fn restart_service() -> Result<(), String> {
    #[cfg(windows)]
    {
        restart_windows()
    }
    #[cfg(not(windows))]
    {
        let step: &[&str] = if cfg!(target_os = "macos") {
            &[
                "launchctl",
                "kickstart",
                "-k",
                "system/io.github.savex.scribed",
            ]
        } else {
            &["systemctl", "restart", "scribed.service"]
        };
        let status = std::process::Command::new(step[0])
            .args(&step[1..])
            .status()
            .map_err(|e| format!("cannot run {}: {e}", step[0]))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "{} failed ({status}): run it as root",
                step.join(" ")
            ))
        }
    }
}

#[cfg(windows)]
fn restart_windows() -> Result<(), String> {
    use std::process::Command;
    let sc = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("sc.exe")
            .args(args)
            .output()
            .map_err(|e| format!("cannot run sc.exe: {e}"))?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let state = |text: &str| {
        text.lines()
            .find(|l| l.contains("STATE"))
            .map(str::to_owned)
            .unwrap_or_default()
    };
    let stop = sc(&["stop", "scribed"])?;
    if stop.contains("FAILED 5") || stop.contains("Access is denied") {
        return Err("sc.exe stop scribed: access denied (run it from an elevated terminal)".into());
    }
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !state(&sc(&["query", "scribed"])?).contains("STOPPED") {
        if std::time::Instant::now() > until {
            return Err("scribed didn't stop within 30 s".into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let start = sc(&["start", "scribed"])?;
    if start.contains("FAILED") {
        return Err(format!("sc.exe start scribed: {}", start.trim()));
    }
    Ok(())
}

/// Writes `bytes` to `path` keeping its owner, mode (Unix) and permissions (Windows): a new file
/// beside it, then put in its place in one step.
pub fn write_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = dir.join(format!(".{name}.saving"));
    let _ = std::fs::remove_file(&temp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let meta = std::fs::metadata(path)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(meta.mode() & 0o7777)
            .open(&temp)?;
        let done = (|| {
            f.write_all(bytes)?;
            std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()))?;
            f.sync_all()?;
            std::fs::rename(&temp, path)?;
            std::fs::File::open(dir)?.sync_all()
        })();
        if done.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        done
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let wide = |p: &Path| {
            p.as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<u16>>()
        };
        let (target, source) = (wide(path), wide(&temp));
        // SAFETY: both strings are NUL-terminated and outlive the call; no backup file.
        let ok = unsafe {
            ReplaceFileW(
                target.as_ptr(),
                source.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
        Ok(())
    }
}
