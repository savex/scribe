//! One function per command: call the API, print the answer, pick the exit code.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use scribe_api::pb;
use tokio_stream::StreamExt;

use crate::client::{call_failure, connect, Failure, CALL_TIMEOUT};
use crate::{
    output, AlertsAction, AuditCommand, BaselineAction, Command, DaemonCommand, StatusArgs,
};

type Outcome = Result<ExitCode, Failure>;

fn json<T: serde::Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string_pretty(value).map_err(|e| Failure::new(format!("cannot print JSON: {e}")))
}

fn print(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

pub async fn run(command: &Command, socket: &Path) -> Outcome {
    match command {
        Command::Status(args) => status(socket, args).await,
        Command::Daemon { command } => daemon(command, socket).await,
        Command::Audit {
            command: AuditCommand::Verify { json: as_json },
        } => {
            let report = connect(socket, CALL_TIMEOUT)
                .await?
                .verify_audit(pb::VerifyAuditRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&report)? + "\n"
            } else {
                output::audit(&report)
            });
            Ok(if report.problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(crate::EXIT_FAILURE)
            })
        }
        #[cfg(feature = "url")]
        Command::Url { command } => {
            let channel = scribe_api::transport::channel(
                socket,
                scribe_api::ServerCheck::RootOrSelf,
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| crate::client::transport_failure(socket, e))?;
            let text = scribe_module_url::api::run(command, channel)
                .await
                .map_err(|s| module_failure(scribe_module_url::ID, s))?;
            print(&text);
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "encdns")]
        Command::Encdns { command } => {
            let channel = scribe_api::transport::channel(
                socket,
                scribe_api::ServerCheck::RootOrSelf,
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| crate::client::transport_failure(socket, e))?;
            let text = scribe_module_encdns::api::run(command, channel)
                .await
                .map_err(|s| module_failure(scribe_module_encdns::ID, s))?;
            print(&text);
            Ok(ExitCode::SUCCESS)
        }
        Command::Alerts {
            action: None,
            watch: true,
            json: as_json,
        } => watch_alerts(socket, *as_json).await,
        Command::Notify(args) => notify(socket, args).await,
        Command::Version => unreachable!("handled before connecting"),
        other => data(other, socket).await,
    }
}

/// `scribe alerts --watch`: one line (or JSON object) per new alert until Ctrl-C.
async fn watch_alerts(socket: &Path, as_json: bool) -> Outcome {
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let mut stream = client
        .watch_alerts(pb::WatchAlertsRequest {})
        .await
        .map_err(call_failure)?
        .into_inner();
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(ExitCode::SUCCESS),
            item = stream.next() => match item {
                Some(Ok(alert)) => print(&if as_json {
                    serde_json::to_string(&alert)
                        .map_err(|e| Failure::new(format!("cannot print JSON: {e}")))?
                        + "\n"
                } else {
                    output::alert_line(&alert)
                }),
                Some(Err(status)) => return Err(call_failure(status)),
                None => return Err(Failure::new("scribed stopped; the alert stream ended")),
            },
        }
    }
}

/// `scribe notify`: the desktop-notification agent.
async fn notify(socket: &Path, args: &crate::NotifyArgs) -> Outcome {
    use crate::notify::{follow, AgentOptions, Notification, Notifier};
    struct Printer;
    impl Notifier for Printer {
        fn show(&mut self, n: &Notification) -> Result<(), String> {
            print(&format!("{}\n{}\n\n", n.title, n.body));
            Ok(())
        }
    }
    let options = AgentOptions {
        max_per_minute: args.max_per_minute,
        min_score: args.min_score,
        ..AgentOptions::default()
    };
    let clock: std::sync::Arc<dyn scribe_core::Clock> =
        std::sync::Arc::new(scribe_core::SystemClock);
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let report = if args.print {
        follow(socket, &mut Printer, &options, clock, stop).await?
    } else {
        #[cfg(feature = "notify")]
        {
            follow(
                socket,
                &mut crate::notify::DesktopNotifier,
                &options,
                clock,
                stop,
            )
            .await?
        }
        #[cfg(not(feature = "notify"))]
        {
            let _ = (clock, stop);
            return Err(Failure::new(
                "this scribe was built without desktop notifications; use --print",
            ));
        }
    };
    eprintln!(
        "scribe notify: stopped ({} shown, {} over the rate limit, {} below --min-score)",
        report.shown, report.suppressed, report.below_min_score
    );
    Ok(ExitCode::SUCCESS)
}

/// Commands about the data scribed collected.
async fn data(command: &Command, socket: &Path) -> Outcome {
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    match command {
        Command::Hosts {
            hourly: Some(host),
            since,
            json: as_json,
            ..
        } => {
            let since_ms = since.map(|d| {
                let t = std::time::SystemTime::now()
                    .checked_sub(d)
                    .unwrap_or(std::time::UNIX_EPOCH);
                t.duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as i64)
            });
            let hours = client
                .list_host_hours(pb::ListHostHoursRequest {
                    host: host.clone(),
                    since_ms,
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&hours)? + "\n"
            } else {
                output::host_hours(&hours)
            });
        }
        Command::Hosts {
            filter,
            json: as_json,
            ..
        } => {
            let page = client
                .list_hosts(pb::ListHostsRequest {
                    name_contains: filter.clone().unwrap_or_default(),
                    ..Default::default()
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&page)? + "\n"
            } else {
                output::hosts(&page)
            });
        }
        Command::Mode { mode } => {
            let reply = client
                .set_mode(pb::SetModeRequest {
                    mode: scribe_api::mode_to_api(*mode),
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&format!("mode: {} -> {}\n", reply.previous, reply.mode));
        }
        Command::Alerts {
            action: None,
            json: as_json,
            ..
        } => {
            let page = client
                .list_alerts(pb::ListAlertsRequest::default())
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&page)? + "\n"
            } else {
                output::alerts(&page)
            });
        }
        Command::Alerts {
            action: Some(AlertsAction::Ack { id }),
            ..
        } => {
            let reply = client
                .ack_alert(pb::AckAlertRequest { id: *id })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if reply.changed {
                format!("alert {id} acknowledged\n")
            } else {
                format!("alert {id} was already acknowledged\n")
            });
        }
        Command::Baseline {
            action: None,
            json: as_json,
        } => {
            let baseline = client
                .get_baseline(pb::GetBaselineRequest::default())
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&baseline)? + "\n"
            } else {
                output::baseline(&baseline)
            });
        }
        Command::Baseline {
            action: Some(action),
            ..
        } => {
            let request = match action {
                BaselineAction::Add { hosts } => pb::EditBaselineRequest {
                    add: hosts.clone(),
                    remove: vec![],
                },
                BaselineAction::Rm { hosts } => pb::EditBaselineRequest {
                    add: vec![],
                    remove: hosts.clone(),
                },
            };
            let reply = client
                .edit_baseline(request)
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&output::edit(&reply));
        }
        Command::Export { output: file } => {
            let mut items = client
                .export(pb::ExportRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            let mut hosts = Vec::new();
            let mut baseline = Vec::new();
            while let Some(item) = items.next().await {
                match item.map_err(call_failure)?.item {
                    Some(pb::export_item::Item::Host(h)) => hosts.push(h),
                    Some(pb::export_item::Item::BaselineEntry(e)) => baseline.push(e),
                    None => {}
                }
            }
            let doc = serde_json::json!({ "hosts": hosts, "baseline": baseline });
            let text = json(&doc)? + "\n";
            match file {
                Some(path) => {
                    write_private(path, &text)?;
                    eprintln!(
                        "exported {} hosts and {} baseline entries to {}",
                        hosts.len(),
                        baseline.len(),
                        path.display()
                    );
                }
                None => print(&text),
            }
        }
        Command::Modules { json: as_json } => {
            let list = client
                .list_modules(pb::ListModulesRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&list)? + "\n"
            } else {
                output::modules(&list)
            });
        }
        #[cfg(feature = "url")]
        Command::Url { .. } => unreachable!("dispatched by run"),
        #[cfg(feature = "encdns")]
        Command::Encdns { .. } => unreachable!("dispatched by run"),
        Command::Status(_)
        | Command::Daemon { .. }
        | Command::Audit { .. }
        | Command::Notify(_)
        | Command::Version => {
            unreachable!("dispatched by run")
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A module call that failed: a scribed without the module answers `unimplemented`.
#[cfg_attr(not(any(feature = "url", feature = "encdns")), allow(dead_code))]
fn module_failure(id: &str, status: tonic::Status) -> Failure {
    if status.code() == tonic::Code::Unimplemented {
        Failure::new(format!("module {id} is not enabled in this scribed"))
    } else {
        call_failure(status)
    }
}

/// Writes the export as the caller, readable only by them (it lists every host contacted).
fn write_private(path: &Path, text: &str) -> Result<(), Failure> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| Failure::new(format!("cannot write {}: {e}", path.display())))
}

async fn status(socket: &Path, args: &StatusArgs) -> Outcome {
    let Some(every) = args.watch else {
        let mut client = connect(socket, CALL_TIMEOUT).await?;
        let s = client
            .get_status(pb::StatusRequest {})
            .await
            .map_err(call_failure)?
            .into_inner();
        warn_on_mismatch(&s);
        print(&render_status(&s, args.json)?);
        return Ok(ExitCode::SUCCESS);
    };
    let tty = std::io::stdout().is_terminal();
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        let text = match connect(socket, CALL_TIMEOUT).await {
            Ok(mut client) => match client.get_status(pb::StatusRequest {}).await {
                Ok(s) => render_status(&s.into_inner(), args.json)?,
                Err(e) => format!("scribe: {}\n", call_failure(e).message),
            },
            Err(f) => format!("scribe: {}\n", f.message),
        };
        if tty && !args.json {
            print("\x1b[2J\x1b[H");
        }
        print(&text);
        tokio::select! {
            _ = &mut stop => return Ok(ExitCode::SUCCESS),
            _ = tokio::time::sleep(every) => {}
        }
    }
}

fn render_status(s: &pb::Status, as_json: bool) -> Result<String, Failure> {
    if as_json {
        // One object per line, so `--watch --json` is a stream of JSON lines.
        serde_json::to_string(s)
            .map(|t| t + "\n")
            .map_err(|e| Failure::new(format!("cannot print JSON: {e}")))
    } else {
        Ok(output::status(s, std::io::stdout().is_terminal()))
    }
}

fn warn_on_mismatch(s: &pb::Status) {
    if s.api_version != scribe_api::API_VERSION {
        eprintln!(
            "scribe: warning: scribed speaks API version {}, this scribe {}; update one of them",
            s.api_version,
            scribe_api::API_VERSION
        );
    }
}

async fn daemon(command: &DaemonCommand, socket: &Path) -> Outcome {
    match command {
        DaemonCommand::Status(args) => status(socket, args).await,
        DaemonCommand::Health { json, timeout } => Ok(health(socket, *json, *timeout).await),
        DaemonCommand::Reset {
            counters,
            caches,
            config,
        } => {
            let reply = connect(socket, CALL_TIMEOUT)
                .await?
                .reset(pb::ResetRequest {
                    counters: *counters,
                    caches: *caches,
                    config: *config,
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&output::reset(&reply));
            Ok(ExitCode::SUCCESS)
        }
        DaemonCommand::Hibernate { for_ } => {
            let s = connect(socket, CALL_TIMEOUT)
                .await?
                .hibernate(pb::HibernateRequest {
                    for_s: for_.map(|d| d.as_secs()),
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&output::run_state(&s));
            Ok(ExitCode::SUCCESS)
        }
        DaemonCommand::Wakeup => {
            let s = connect(socket, CALL_TIMEOUT)
                .await?
                .wakeup(pb::WakeupRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&output::run_state(&s));
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Exit 0 for healthy or degraded, 1 for unhealthy or unreachable; the answer goes to stdout
/// either way, for scripts and service managers.
async fn health(socket: &Path, as_json: bool, timeout: Duration) -> ExitCode {
    let answer = async {
        let mut client = connect(socket, timeout).await?;
        client
            .health(pb::HealthRequest {})
            .await
            .map(|r| r.into_inner())
            .map_err(call_failure)
    };
    let (level, reasons) = match tokio::time::timeout(timeout, answer).await {
        Ok(Ok(reply)) => (output::level_name(reply.level), reply.reasons),
        Ok(Err(failure)) => ("unhealthy", vec![failure.message]),
        Err(_) => (
            "unhealthy",
            vec![format!(
                "no answer within {}",
                scribe_core::time::human_duration(timeout)
            )],
        ),
    };
    if as_json {
        print(&format!("{}\n", output::health_json(level, &reasons)));
    } else {
        print(&format!(
            "{}\n",
            output::health(&pb::HealthReply {
                level: match level {
                    "healthy" => pb::health_reply::Level::Healthy,
                    "degraded" => pb::health_reply::Level::Degraded,
                    _ => pb::health_reply::Level::Unhealthy,
                } as i32,
                reasons,
            })
        ));
    }
    if level == "unhealthy" {
        ExitCode::from(crate::EXIT_FAILURE)
    } else {
        ExitCode::SUCCESS
    }
}
