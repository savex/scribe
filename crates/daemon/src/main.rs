//! `scribed` — the scribe background service.
//!
//! Starts as root under systemd or launchd and continues as `[daemon] user` (macOS: with a root
//! helper, `--privileged-helper`); a service account under the Windows Service Control Manager.
//! The logic lives in the `scribe_daemon` library; see `app.rs`.

fn main() -> std::process::ExitCode {
    scribe_daemon::app::main()
}
