//! Control calls through UAC (ui-spec 2.4, Windows): a user outside the admin group runs the
//! matching `scribe.exe` command elevated (`ShellExecuteExW` with `runas`: the UAC prompt) and
//! the interface shows its result. scribed sees an Administrator's call on its pipe and audits it
//! with `elevated=uac`. Only the exit code comes back (an elevated process can't hand its output
//! to an unelevated one), so the message says what was run and whether it worked; the next status
//! poll shows the change.
//!
//! The command line is built here from the action, never from text the interface was given, and
//! the program is the `scribe.exe` next to this one.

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
        Action::Export { .. }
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
    let (message, ok) = match run {
        Run::Exited(0) => (Message::ok(format!("{name}: done (UAC, audited)")), true),
        Run::Exited(code) => (
            Message::error(format!(
                "{name}: scribe exited with {code}; run it in an elevated terminal to see why"
            )),
            false,
        ),
        Run::NotStarted(CANCELLED) => (
            Message::warn(format!("{name}: cancelled in the UAC prompt")),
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
            Action::BaselineAdd { hosts } => {
                effect.listed = hosts.iter().map(|h| (h.clone(), true)).collect()
            }
            Action::BaselineRemove { hosts } => {
                effect.listed = hosts.iter().map(|h| (h.clone(), false)).collect()
            }
            _ => {}
        }
    }
    Outcome { message, effect }
}

/// The `scribe.exe` next to this program.
pub fn cli_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(CLI))
}

/// Runs `action` through an elevated `scribe.exe` and waits for it.
pub async fn run(action: &Action, socket: &Path) -> Outcome {
    let args = match cli_args(action, socket) {
        Ok(args) => args,
        Err(message) => {
            return Outcome {
                message,
                effect: Effect::default(),
            }
        }
    };
    let Some(exe) = cli_path().filter(|p| p.is_file()) else {
        return Outcome {
            message: Message::error(format!(
                "{}: {CLI} is not next to this program; use an elevated terminal",
                action.name()
            )),
            effect: Effect::default(),
        };
    };
    let line = command_line(&args);
    let run = tokio::task::spawn_blocking(move || elevated(&exe, &line))
        .await
        .unwrap_or(Run::NotStarted(-1));
    outcome(action, run)
}

#[cfg(windows)]
fn elevated(exe: &Path, line: &str) -> Run {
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
    let params = wide(line.as_ref());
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

#[cfg(not(windows))]
fn elevated(_exe: &Path, _line: &str) -> Run {
    // UAC is Windows only: access never says to elevate this way elsewhere.
    Run::NotStarted(-1)
}
