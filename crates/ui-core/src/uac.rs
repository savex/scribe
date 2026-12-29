//! Control calls through the OS prompt. On Windows (ui-spec 2.4) a user outside the admin group
//! runs the matching `scribe.exe` command elevated (`ShellExecuteExW` with `runas`: the UAC
//! prompt) and the interface shows its result. scribed sees an Administrator's call on its pipe
//! and audits it with `elevated=uac`. Only the exit code comes back (an elevated process can't
//! hand its output to an unelevated one), so the message says what was run and whether it worked;
//! the next status poll shows the change.
//!
//! Writing scribe.toml (ui-spec 2.7: Settings' editor, a module's on/off switch) goes this way on
//! every OS, since scribed can't write its own config: `pkexec scribe …` on Linux (the polkit
//! agent's prompt), `do shell script … with administrator privileges` on macOS, UAC on Windows.
//!
//! The command line is built here from the action, never from text the interface was given, and
//! the program is the `scribe` next to this one (or the packages' place for it). An edited config
//! goes in a file of this user's, which the elevated scribe reads and checks with scribed.

use std::path::{Path, PathBuf};

use crate::action::{Action, Effect, Outcome};
use crate::Message;

/// What `ShellExecuteExW` reports when the user said no in the UAC prompt (`ERROR_CANCELLED`).
pub const CANCELLED: i32 = 1223;

/// The CLI's file name.
pub const CLI: &str = if cfg!(windows) {
    "scribe.exe"
} else {
    "scribe"
};

/// How running the elevated command went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// It ran and exited with this code.
    Exited(u32),
    /// It didn't start: the OS error code (`CANCELLED` when the prompt was declined).
    NotStarted(i32),
}

/// The CLI arguments that do `action` against `socket`, or the message saying it can't be done
/// this way.
pub fn cli_args(action: &Action, socket: &Path) -> Result<Vec<String>, Message> {
    let mut args: Vec<String> = match action {
        Action::Acknowledge { id } => vec!["alerts".into(), "ack".into(), id.to_string()],
        Action::Mute { id, for_s } => vec![
            "alerts".into(),
            "mute".into(),
            id.to_string(),
            "--for".into(),
            format!("{for_s}s"),
        ],
        Action::Reopen { id } => vec!["alerts".into(), "unack".into(), id.to_string()],
        Action::BaselineAdd { hosts } | Action::BaselineRemove { hosts } => {
            let verb = if matches!(action, Action::BaselineAdd { .. }) {
                "add"
            } else {
                "rm"
            };
            let mut args = vec!["baseline".into(), verb.into()];
            // `--` so a host can never be read as an option.
            args.push("--".into());
            args.extend(hosts.iter().cloned());
            args
        }
        Action::SetMode { mode } => vec!["mode".into(), mode.clone()],
        Action::SetInterfaces { names } if names.is_empty() => {
            vec!["interfaces".into(), "set".into(), "--auto".into()]
        }
        Action::SetInterfaces { names } => {
            // `--` so an adapter name can never be read as an option.
            let mut args = vec!["interfaces".into(), "set".into(), "--".into()];
            args.extend(names.iter().cloned());
            args
        }
        Action::CleanUp(c) if c.alerts => {
            let r = &c.request;
            let mut args = vec!["alerts".into(), "prune".into(), "--yes".into()];
            args.extend(r.older_than_s.map(|s| format!("--older-than={s}s")));
            args.extend(r.filter.as_ref().map(filter_args).unwrap_or_default());
            if r.include_kept {
                args.push("--include-kept".into());
            }
            args
        }
        Action::CleanUp(crate::action::Cleanup { request: r, .. }) => {
            let mut args = vec!["storage".into(), "prune".into(), "--yes".into()];
            args.extend(r.older_than_s.map(|s| format!("--older-than={s}s")));
            args.extend(r.max_size.map(|b| format!("--max-size={b}B")));
            args.extend(r.filter.as_ref().map(filter_args).unwrap_or_default());
            if r.include_kept {
                args.push("--include-kept".into());
            }
            args
        }
        Action::KeepRules { add, remove } if add.is_empty() && !remove.is_empty() => {
            let mut args = vec!["storage".into(), "keep".into(), "rm".into()];
            args.extend(remove.iter().map(u64::to_string));
            args
        }
        Action::KeepRules { add, remove } if add.len() == 1 && remove.is_empty() => {
            let mut args = vec!["storage".into(), "keep".into(), "add".into()];
            args.extend(add[0].filter.as_ref().map(filter_args).unwrap_or_default());
            args.push(match add[0].for_s {
                0 => "--for=forever".into(),
                s => format!("--for={s}s"),
            });
            args
        }
        Action::Hibernate { for_s } => {
            let mut args = vec!["daemon".into(), "hibernate".into()];
            if let Some(s) = for_s {
                args.push("--for".into());
                args.push(format!("{s}s"));
            }
            args
        }
        Action::Wakeup => vec!["daemon".into(), "wakeup".into()],
        Action::Reset {
            counters,
            caches,
            config,
        } => {
            let mut args = vec!["daemon".into(), "reset".into()];
            for (on, flag) in [
                (*counters, "--counters"),
                (*caches, "--caches"),
                (*config, "--config"),
            ] {
                if on {
                    args.push(flag.into());
                }
            }
            args
        }
        Action::SetModule { id, on } => vec![
            "modules".into(),
            if *on { "enable" } else { "disable" }.into(),
            "--".into(),
            id.clone(),
        ],
        Action::SaveConfig { .. } => {
            return Err(Message::warn(
                "save config: the edit goes in a file first (uac::run does that)",
            ))
        }
        Action::Export { .. }
        | Action::PreviewCleanup(_)
        | Action::KeepRules { .. }
        | Action::StartCapture { .. }
        | Action::StopCapture
        | Action::SetModuleConfig { .. } => {
            return Err(Message::warn(format!(
                "{}: not from the desktop app without the admin group — use an elevated terminal",
                action.name()
            )));
        }
    };
    // Global options go before the command; `--socket` names the same scribed.
    let mut all = vec!["--socket".to_owned(), socket.display().to_string()];
    all.append(&mut args);
    Ok(all)
}

/// `--name=value` in one argument, so a value can never be read as an option.
fn filter_args(f: &scribe_api::pb::RecordFilter) -> Vec<String> {
    let mut args = Vec::new();
    for (name, value) in [
        ("program", &f.program),
        ("host", &f.host),
        ("address", &f.address),
        ("type", &f.conn_type),
    ] {
        if !value.is_empty() {
            args.push(format!("--{name}={value}"));
        }
    }
    if f.port > 0 {
        args.push(format!("--port={}", f.port));
    }
    if f.alerted {
        args.push("--alerted".into());
    }
    if f.new_host {
        args.push("--new".into());
    }
    args
}

/// The CLI arguments that save an edited config written to `file`.
pub fn save_args(file: &Path, fingerprint: &str, socket: &Path) -> Vec<String> {
    vec![
        "--socket".into(),
        socket.display().to_string(),
        "daemon".into(),
        "config".into(),
        "save".into(),
        file.display().to_string(),
        "--base".into(),
        fingerprint.to_owned(),
    ]
}

/// What the OS prompt is called here, for messages.
pub const PROMPT: &str = if cfg!(windows) {
    "UAC"
} else if cfg!(target_os = "macos") {
    "administrator"
} else {
    "polkit"
};

/// One Windows command line from `args` (`CommandLineToArgvW` rules: quotes around an argument
/// with spaces, tabs or quotes; backslashes doubled before a quote).
pub fn command_line(args: &[String]) -> String {
    args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ")
}

fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"', '\n']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(other);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The status-bar message and effect of a finished elevated run.
pub fn outcome(action: &Action, run: Run) -> Outcome {
    let name = action.name();
    let writes = action.needs_root();
    // Control calls go through the elevated scribe on Windows only; writing scribe.toml through
    // each OS's own prompt.
    let prompt = if writes { PROMPT } else { "UAC" };
    let (message, ok) = match run {
        Run::Exited(0) if writes => (
            Message::ok(format!(
                "{name}: done ({prompt}, audited); scribed has the new config"
            )),
            true,
        ),
        Run::Exited(0) => (
            Message::ok(format!("{name}: done ({prompt}, audited)")),
            true,
        ),
        Run::Exited(code) if writes => (
            Message::error(format!("{name}: {}", save_failure(code))),
            false,
        ),
        Run::Exited(code) => (
            Message::error(format!(
                "{name}: scribe exited with {code}; run it in an elevated terminal to see why"
            )),
            false,
        ),
        Run::NotStarted(CANCELLED) => (
            Message::warn(format!("{name}: cancelled in the {prompt} prompt")),
            false,
        ),
        Run::NotStarted(code) => (
            Message::error(format!(
                "{name}: the elevated scribe didn't start (error {code})"
            )),
            false,
        ),
    };
    let mut effect = Effect::default();
    if ok {
        match action {
            Action::Acknowledge { id } => effect.acknowledged = Some(*id),
            Action::Mute { id, for_s } => effect.muted = Some((*id, *for_s)),
            Action::Reopen { id } => effect.reopened = Some(*id),
            Action::BaselineAdd { hosts } => {
                effect.listed = hosts.iter().map(|h| (h.clone(), true)).collect()
            }
            Action::BaselineRemove { hosts } => {
                effect.listed = hosts.iter().map(|h| (h.clone(), false)).collect()
            }
            Action::SaveConfig { .. } | Action::SetModule { .. } => effect.config_saved = true,
            Action::CleanUp(c) => {
                effect.storage_changed = true;
                effect.alerts_deleted = c.alerts;
            }
            Action::KeepRules { .. } => effect.storage_changed = true,
            _ => {}
        }
    }
    Outcome { message, effect }
}

/// What an exit code of `scribe daemon config save` / `modules enable|disable` means.
fn save_failure(code: u32) -> String {
    match code {
        3 => "scribe.toml changed since the edit was opened — cancel and edit again".into(),
        4 => "scribed's checks found a problem; nothing was written".into(),
        5 => "it changes a setting only the file itself may change (with scribed stopped)".into(),
        6 => "scribed refused the new config on reload; the previous file is back".into(),
        7 => "writing scribe.toml was refused: the prompt didn't give administrator rights".into(),
        8 => "saved, but scribed didn't answer after the restart: see its log".into(),
        126 | 127 => "not authorized in the polkit prompt".into(),
        code => {
            format!("scribe exited with {code}; run the command in an elevated terminal to see why")
        }
    }
}

/// The `scribe` next to this program, else where the packages put it.
pub fn cli_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let beside = exe.parent()?.join(CLI);
    if beside.is_file() || cfg!(windows) {
        return Some(beside);
    }
    ["/usr/bin/scribe", "/usr/local/bin/scribe"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// Writes an edited config to a new file of this user's (`0600`) for the elevated scribe.
fn write_edit(text: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path =
        std::env::temp_dir().join(format!("scribe-config-{}-{nanos}.toml", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(path)
}

/// Runs `action` through the elevated `scribe` and waits for it.
pub async fn run(action: &Action, socket: &Path) -> Outcome {
    let failed = |message| Outcome {
        message,
        effect: Effect::default(),
    };
    let mut edit = None;
    let args = match action {
        Action::SaveConfig { text, fingerprint } => match write_edit(text) {
            Ok(path) => {
                let args = save_args(&path, fingerprint, socket);
                edit = Some(path);
                args
            }
            Err(e) => {
                return failed(Message::error(format!(
                    "save config: cannot write the edit to a temporary file: {e}"
                )))
            }
        },
        _ => match cli_args(action, socket) {
            Ok(args) => args,
            Err(message) => return failed(message),
        },
    };
    let Some(exe) = cli_path().filter(|p| p.is_file()) else {
        if let Some(path) = &edit {
            let _ = std::fs::remove_file(path);
        }
        return failed(Message::error(format!(
            "{}: {CLI} is not next to this program; use an elevated terminal",
            action.name()
        )));
    };
    let run = tokio::task::spawn_blocking(move || elevated(&exe, &args))
        .await
        .unwrap_or(Run::NotStarted(-1));
    if let Some(path) = &edit {
        let _ = std::fs::remove_file(path);
    }
    outcome(action, run)
}

#[cfg(windows)]
fn elevated(exe: &Path, args: &[String]) -> Run {
    let line = command_line(args);
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let verb = wide("runas".as_ref());
    let file = wide(exe.as_os_str());
    let params = wide(line.as_str().as_ref());
    // SAFETY: the strings outlive the call, the struct is zeroed and sized as the API asks.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Run::NotStarted(GetLastError() as i32);
        }
        if info.hProcess.is_null() {
            return Run::NotStarted(-1);
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        let got = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if got == 0 {
            Run::NotStarted(-1)
        } else {
            Run::Exited(code)
        }
    }
}

/// Linux: `pkexec` (126: dismissed or not authorized, 127: authentication failed).
#[cfg(all(unix, not(target_os = "macos")))]
fn elevated(exe: &Path, args: &[String]) -> Run {
    match std::process::Command::new("pkexec")
        .arg(exe)
        .args(args)
        .status()
    {
        Ok(status) => match status.code() {
            Some(126) => Run::NotStarted(CANCELLED),
            Some(code) => Run::Exited(code as u32),
            None => Run::NotStarted(-1),
        },
        Err(e) => Run::NotStarted(e.raw_os_error().unwrap_or(-1)),
    }
}

/// macOS: `do shell script` with administrator privileges; the command line goes in as an
/// argument, quoted for the shell, never pasted into the script.
#[cfg(target_os = "macos")]
fn elevated(exe: &Path, args: &[String]) -> Run {
    let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let mut line = quote(&exe.display().to_string());
    for a in args {
        line.push(' ');
        line.push_str(&quote(a));
    }
    let script = [
        "on run argv",
        "try",
        "do shell script (item 1 of argv) with administrator privileges",
        "return \"0\"",
        "on error number n",
        "return n as text",
        "end try",
        "end run",
    ];
    let mut cmd = std::process::Command::new("/usr/bin/osascript");
    for l in script {
        cmd.arg("-e").arg(l);
    }
    match cmd.arg(line).output() {
        Ok(out) => match String::from_utf8_lossy(&out.stdout).trim().parse::<i64>() {
            Ok(-128) => Run::NotStarted(CANCELLED),
            Ok(code) if code >= 0 => Run::Exited(code as u32),
            _ => Run::NotStarted(-1),
        },
        Err(e) => Run::NotStarted(e.raw_os_error().unwrap_or(-1)),
    }
}
