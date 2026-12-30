//! `scribe tui`: the full-screen terminal UI (ui-spec 3). `scribe-ui-core` does the work (the
//! connection, data, view models, switches and actions); this module draws its screens with
//! ratatui, reads keys and clicks with crossterm and keeps the terminal sane.

pub mod draw;
pub mod input;
pub mod prefs;

use std::io::{IsTerminal, Stdout};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{DisableMouseCapture, EnableMouseCapture, EventStream};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use scribe_core::{Clock, SystemClock};
use scribe_ui_core::access;
use scribe_ui_core::driver::{self, Handle, Options, Request};
use scribe_ui_core::ui::{Flavor, Ui};
use tokio_stream::StreamExt;

use crate::client::Failure;
use crate::TuiArgs;
use draw::{Areas, Look};
use input::Input;

/// The group control calls need unless the daemon says otherwise (`[api] admin_group`).
const ADMIN_GROUP: &str = "scribe-admin";
/// Longest wait between loop turns; countdowns redraw at this pace.
const TICK: Duration = Duration::from_millis(200);

/// Leaves raw mode, the alternate screen and mouse capture; safe to call more than once.
fn restore() {
    let _ = disable_raw_mode();
    let mut out = std::io::stdout();
    let _ = out.execute(DisableMouseCapture);
    let _ = out.execute(LeaveAlternateScreen);
    let _ = out.execute(crossterm::cursor::Show);
}

/// Restores the terminal when dropped, so an early return or an error leaves it usable.
struct Screen {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl Screen {
    fn open(mouse: bool) -> std::io::Result<Self> {
        // A panic prints its message on a normal screen.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            previous(info);
        }));
        let open = || -> std::io::Result<Terminal<CrosstermBackend<Stdout>>> {
            enable_raw_mode()?;
            let mut out = std::io::stdout();
            out.execute(EnterAlternateScreen)?;
            if mouse {
                out.execute(EnableMouseCapture)?;
            }
            let mut terminal = Terminal::new(CrosstermBackend::new(out))?;
            terminal.hide_cursor()?;
            Ok(terminal)
        };
        // `Terminal::clear` asks the terminal where the cursor is; the alternate screen starts
        // empty and the first draw writes every cell, so nothing needs clearing.
        open()
            .map(|terminal| Self { terminal })
            .inspect_err(|_| restore())
    }

    /// Clears the screen and draws every cell on the next draw (Ctrl-L, a resize).
    fn redraw_all(&mut self) {
        if let Ok(size) = self.terminal.size() {
            let _ = self
                .terminal
                .resize(ratatui::layout::Rect::new(0, 0, size.width, size.height));
        }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        restore();
    }
}

fn send(handle: &Handle, requests: Vec<Request>) {
    for r in requests {
        handle.send(r);
    }
}

/// Runs `scribe tui` against `socket` until `q`, Ctrl-C or SIGTERM.
pub async fn run(socket: &Path, args: &TuiArgs) -> Result<ExitCode, Failure> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(Failure::new(
            "scribe tui needs a terminal; for scripts use scribe status, hosts or alerts with --json",
        ));
    }
    let look = Look::from_env(std::env::var_os("NO_COLOR").as_deref(), args.ascii);
    let prefs_path = prefs::user_path();
    let settings = prefs::load(prefs_path.as_deref());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let access = access::detect(ADMIN_GROUP);
    let mut options = Options::new(socket.to_owned());
    options.clock = clock.clone();
    // Outside the admin group: scribed asks polkit (Linux), or this program obtains the
    // Authorization Services right (macOS), for each control call (ui-spec 2.4).
    options.elevation = access.elevation();
    let mut ui = Ui::new(Flavor::Terminal, clock.clone(), settings, access);
    ui.set_local(scribe_ui_core::doctor::LocalFacts::probe());
    let (handle, mut events) = driver::spawn(options);
    send(&handle, ui.start());

    let mut screen = Screen::open(!args.no_mouse)
        .map_err(|e| Failure::new(format!("cannot use the terminal: {e}")))?;
    let mut keys = EventStream::new();
    let mut stop = stop_signal();
    let mut areas = Areas::default();
    let mut want_page = args.page.map(|n| usize::from(n.max(1)) - 1);
    let mut draw_now = true;
    loop {
        if let Some(i) = want_page {
            if let Some(page) = ui.pages().get(i).cloned() {
                want_page = None;
                send(&handle, ui.go(page));
                draw_now = true;
            }
        }
        if draw_now || ui.redraw_due() {
            let view = ui.screen();
            screen
                .terminal
                .draw(|f| areas = draw::draw(f, &view, look))
                .map_err(|e| Failure::new(format!("cannot draw: {e}")))?;
            ui.drawn();
            draw_now = false;
            if areas.list_rows > 0 {
                let reads = ui.set_rows(areas.list_rows);
                if !reads.is_empty() {
                    send(&handle, reads);
                }
            }
        }
        let wait = ui
            .next_wakeup()
            .and_then(|t| t.duration_since(clock.now()).ok())
            .map_or(TICK, |d| d.min(TICK));
        tokio::select! {
            key = keys.next() => match key {
                Some(Ok(event)) => match input::read(&event, &areas) {
                    Some(Input::Key(k)) => {
                        send(&handle, ui.key(k));
                        draw_now = true;
                    }
                    Some(Input::Id(id)) => {
                        send(&handle, ui.click(&id));
                        draw_now = true;
                    }
                    Some(Input::Row(n)) => {
                        send(&handle, ui.click_row(n));
                        draw_now = true;
                    }
                    Some(Input::Redraw) => {
                        screen.redraw_all();
                        draw_now = true;
                    }
                    Some(Input::Quit) => break,
                    None => {}
                },
                Some(Err(e)) => return Err(Failure::new(format!("cannot read the terminal: {e}"))),
                None => break,
            },
            event = events.recv() => match event {
                Some(e) => send(&handle, ui.event(e)),
                None => break,
            },
            _ = tokio::time::sleep(wait) => {}
            _ = &mut stop => break,
        }
        send(&handle, ui.tick());
        if ui.quit_requested() {
            break;
        }
    }
    drop(screen);
    if let Some(path) = &prefs_path {
        if let Err(e) = prefs::save(path, ui.settings()) {
            eprintln!(
                "scribe: the view settings were not saved to {}: {e}",
                path.display()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Resolves on SIGTERM or SIGHUP (Unix) or Ctrl-Break (Windows); Ctrl-C arrives as a key.
fn stop_signal() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let term = signal(SignalKind::terminate());
        let hup = signal(SignalKind::hangup());
        Box::pin(async move {
            match (term, hup) {
                (Ok(mut term), Ok(mut hup)) => {
                    tokio::select! {
                        _ = term.recv() => {}
                        _ = hup.recv() => {}
                    }
                }
                _ => std::future::pending::<()>().await,
            }
        })
    }
    #[cfg(windows)]
    {
        Box::pin(async {
            match tokio::signal::windows::ctrl_break() {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        })
    }
}
