//! One function per command: call the API, print the answer, pick the exit code.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use scribe_api::pb;
use tokio_stream::StreamExt;

use crate::client::{call_failure, connect, Failure, CALL_TIMEOUT};
use crate::{
    output, AlertsAction, AuditCommand, BaselineAction, Command, ConfigAction, DaemonCommand,
    KeepAction, KperfCommand, MetricsCommand, ModulesAction, StatusArgs, StorageCommand,
};
use scribe_api::pb::scribe_client::ScribeClient;
use tonic::transport::Channel;

type Outcome = Result<ExitCode, Failure>;

fn json<T: serde::Serialize>(value: &T) -> Result<String, Failure> {
    serde_json::to_string_pretty(value).map_err(|e| Failure::new(format!("cannot print JSON: {e}")))
}

pub(crate) fn print(text: &str) {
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
        #[cfg(feature = "tlsproxy")]
        Command::Tlsproxy { command } => {
            let channel = scribe_api::transport::channel(
                socket,
                scribe_api::ServerCheck::RootOrSelf,
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| crate::client::transport_failure(socket, e))?;
            let text = scribe_module_tlsproxy::api::run(command, channel)
                .await
                .map_err(|s| module_failure(scribe_module_tlsproxy::ID, s))?;
            print(&text);
            Ok(ExitCode::SUCCESS)
        }
        Command::Alerts {
            action: None,
            watch: true,
            json: as_json,
        } => watch_alerts(socket, *as_json).await,
        Command::Notify(args) => notify(socket, args).await,
        #[cfg(feature = "tui")]
        Command::Tui(args) => crate::tui::run(socket, args).await,
        Command::Kperf {
            command:
                KperfCommand::Live {
                    sections,
                    every,
                    frames,
                    json: as_json,
                },
        } => kperf_live(socket, sections, *every, *frames, *as_json).await,
        Command::Kperf {
            command:
                KperfCommand::Summary {
                    watch,
                    every,
                    json: as_json,
                },
        } => kperf_summary(socket, *watch, *every, *as_json).await,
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

/// Rows above which `scribe kperf capture` asks first (kperf spec 12.2).
const CAPTURE_ASK_ROWS: u64 = 100_000;

/// `scribe kperf live`: a frame every step until Ctrl-C (or `--frames`). On a terminal each frame
/// replaces the last; otherwise frames follow each other.
async fn kperf_live(
    socket: &Path,
    sections: &[String],
    every: Duration,
    frames: Option<u64>,
    as_json: bool,
) -> Outcome {
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let every_ms = u32::try_from(every.as_millis()).unwrap_or(u32::MAX);
    let mut stream = client
        .watch_module(pb::WatchModuleRequest {
            module: "kperf".into(),
            views: sections.to_vec(),
            every_ms,
        })
        .await
        .map_err(|s| match s.code() {
            tonic::Code::NotFound => {
                Failure::new("kperf is not enabled in scribed: add it to [modules] enabled")
            }
            _ => call_failure(s),
        })?
        .into_inner();
    let redraw = !as_json && std::io::IsTerminal::is_terminal(&std::io::stdout());
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    let mut shown = 0u64;
    loop {
        if frames.is_some_and(|n| shown >= n) {
            return Ok(ExitCode::SUCCESS);
        }
        tokio::select! {
            _ = &mut stop => return Ok(ExitCode::SUCCESS),
            item = stream.next() => match item {
                Some(Ok(frame)) => {
                    shown += 1;
                    print(&if as_json {
                        serde_json::to_string(&frame)
                            .map_err(|e| Failure::new(format!("cannot print JSON: {e}")))?
                            + "\n"
                    } else if redraw {
                        // Home, clear, then the frame.
                        format!("\x1b[H\x1b[2J{}", output::kperf_live(&frame, every))
                    } else {
                        output::kperf_live(&frame, every) + "\n"
                    });
                }
                Some(Err(status)) => return Err(call_failure(status)),
                None => return Ok(ExitCode::SUCCESS),
            },
        }
    }
}

/// Frames `scribe kperf summary` waits for before printing what it has: rates need two.
const SUMMARY_FRAMES: u64 = 3;

/// `scribe kperf summary`: the summary view of the live stream (kperf spec 12.4). Printed once,
/// as soon as a frame has rates; with `--watch` every frame until Ctrl-C.
async fn kperf_summary(socket: &Path, watch: bool, every: Duration, as_json: bool) -> Outcome {
    let mut client = connect(socket, CALL_TIMEOUT).await?;
    let every_ms = u32::try_from(every.as_millis()).unwrap_or(u32::MAX);
    let mut stream = client
        .watch_module(pb::WatchModuleRequest {
            module: "kperf".into(),
            views: vec!["summary".into()],
            every_ms,
        })
        .await
        .map_err(|s| match s.code() {
            tonic::Code::NotFound => {
                Failure::new("kperf is not enabled in scribed: add it to [modules] enabled")
            }
            _ => call_failure(s),
        })?
        .into_inner();
    let redraw = watch && !as_json && std::io::IsTerminal::is_terminal(&std::io::stdout());
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    let mut seen = 0u64;
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(ExitCode::SUCCESS),
            item = stream.next() => match item {
                Some(Ok(frame)) => {
                    seen += 1;
                    if !watch && frame.samples.is_empty() && seen < SUMMARY_FRAMES {
                        continue;
                    }
                    let text = if as_json {
                        serde_json::to_string(&frame)
                            .map_err(|e| Failure::new(format!("cannot print JSON: {e}")))?
                            + "\n"
                    } else if redraw {
                        format!("\x1b[H\x1b[2J{}", output::kperf_summary(&frame))
                    } else {
                        output::kperf_summary(&frame)
                    };
                    print(&text);
                    if !watch {
                        return Ok(ExitCode::SUCCESS);
                    }
                    if !redraw && !as_json {
                        print("\n");
                    }
                }
                Some(Err(status)) => return Err(call_failure(status)),
                None => return Ok(ExitCode::SUCCESS),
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

/// Epoch milliseconds `d` ago.
fn ms_ago(d: Duration) -> i64 {
    std::time::SystemTime::now()
        .checked_sub(d)
        .unwrap_or(std::time::UNIX_EPOCH)
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The last hour of kperf's per-host values for `scribe hosts --quality`: the newest srtt p50
/// (else handshake p50) and how many connections retransmitted, by host.
async fn host_quality(
    client: &pb::scribe_client::ScribeClient<tonic::transport::Channel>,
) -> Result<output::Quality, Failure> {
    let query = |name: &str, stat: &str| {
        let request = pb::QueryMetricsRequest {
            name: name.into(),
            labels: [("stat".to_owned(), stat.to_owned())].into(),
            since_ms: Some(ms_ago(Duration::from_secs(3600))),
            ..Default::default()
        };
        let mut client = client.clone();
        async move {
            client
                .query_metrics(request)
                .await
                .map(|r| r.into_inner().items)
                .map_err(call_failure)
        }
    };
    let srtt = query("kperf.srtt_ms", "p50").await?;
    let handshake = query("kperf.connect_rtt_ms", "p50").await?;
    let retrans = query("kperf.retrans", "count").await?;
    Ok(output::Quality::from_points(&srtt, &handshake, &retrans))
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
        Command::Programs {
            sort,
            json: as_json,
        } => {
            let page = client
                .list_processes(pb::ListProcessesRequest {
                    sort: sort.clone().unwrap_or_default(),
                    ..Default::default()
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&page)? + "\n"
            } else {
                output::programs(&page)
            });
        }
        Command::Hosts {
            filter,
            quality,
            sort,
            only,
            process,
            conn_type,
            json: as_json,
            ..
        } => {
            let page = client
                .list_hosts(pb::ListHostsRequest {
                    name_contains: filter.clone().unwrap_or_default(),
                    sort: sort.clone().unwrap_or_default(),
                    filter: only.clone().unwrap_or_default(),
                    process: process.clone().unwrap_or_default(),
                    conn_type: conn_type.clone().unwrap_or_default(),
                    ..Default::default()
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            if *quality {
                let quality = host_quality(&client).await?;
                print(&if *as_json {
                    json(&output::hosts_quality_json(&page, &quality))? + "\n"
                } else {
                    output::hosts_with_quality(&page, &quality)
                });
            } else {
                print(&if *as_json {
                    json(&page)? + "\n"
                } else {
                    output::hosts(&page)
                });
            }
        }
        Command::Metrics {
            command:
                MetricsCommand::List {
                    prefix,
                    since,
                    json: as_json,
                },
        } => {
            let list = client
                .list_metric_series(pb::ListMetricSeriesRequest {
                    prefix: prefix.clone().unwrap_or_default(),
                    since_ms: Some(ms_ago(*since)),
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&list)? + "\n"
            } else {
                output::metric_series(&list)
            });
        }
        Command::Metrics {
            command:
                MetricsCommand::Show {
                    name,
                    host,
                    labels,
                    capture,
                    since,
                    json: as_json,
                },
        } => {
            let mut wanted: std::collections::HashMap<String, String> =
                labels.iter().cloned().collect();
            if let Some(id) = capture {
                wanted.insert("capture".into(), id.clone());
            }
            let since_ms = match (since, capture) {
                (Some(d), _) => ms_ago(*d),
                (None, Some(_)) => 0,
                (None, None) => ms_ago(Duration::from_secs(3_600)),
            };
            if let Some(h) = host {
                wanted.insert(
                    "host".into(),
                    h.trim().trim_end_matches('.').to_ascii_lowercase(),
                );
            }
            let page = client
                .query_metrics(pb::QueryMetricsRequest {
                    name: name.clone(),
                    labels: wanted,
                    since_ms: Some(since_ms),
                    ..Default::default()
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&page)? + "\n"
            } else {
                output::metric_samples(name, &page)
            });
        }
        Command::Kperf {
            command:
                KperfCommand::Captures {
                    since,
                    json: as_json,
                },
        } => {
            let list = client
                .list_captures(pb::ListCapturesRequest {
                    module: "kperf".into(),
                    since_ms: Some(ms_ago(*since)),
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&list)? + "\n"
            } else {
                output::captures(&list)
            });
        }
        Command::Kperf {
            command:
                KperfCommand::Capture {
                    stop: true,
                    json: as_json,
                    ..
                },
        } => {
            let c = client
                .stop_capture(pb::StopCaptureRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&c)? + "\n"
            } else {
                format!("capture {} stopped after {} rows\n", c.id, c.rows)
            });
        }
        Command::Kperf {
            command:
                KperfCommand::Capture {
                    sections,
                    every,
                    window,
                    yes,
                    json: as_json,
                    ..
                },
        } => {
            let request = |dry_run: bool| pb::StartCaptureRequest {
                module: "kperf".into(),
                views: sections.clone(),
                every_ms: u32::try_from(every.as_millis()).unwrap_or(u32::MAX),
                for_ms: window.map_or(0, |w| u64::try_from(w.as_millis()).unwrap_or(u64::MAX)),
                dry_run,
            };
            let plan = client
                .start_capture(request(true))
                .await
                .map_err(call_failure)?
                .into_inner();
            if !*as_json {
                print(&output::capture_plan(&plan));
            }
            if plan.expected_rows > CAPTURE_ASK_ROWS && !*yes {
                let asked = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
                if !asked {
                    return Err(Failure::new(format!(
                        "about {} rows; add --yes to start it anyway",
                        plan.expected_rows
                    )));
                }
                eprint!("Store about {} rows? [y/N] ", plan.expected_rows);
                let mut answer = String::new();
                let _ = std::io::stdin().read_line(&mut answer);
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    eprintln!("not started");
                    return Ok(ExitCode::from(1));
                }
            }
            let c = client
                .start_capture(request(false))
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&c)? + "\n"
            } else {
                output::capture_started(&c)
            });
        }
        Command::Kperf {
            command: KperfCommand::Status { json: as_json },
        } => {
            let module = client
                .get_module(pb::GetModuleRequest { id: "kperf".into() })
                .await
                .map_err(call_failure)?
                .into_inner();
            if !module.enabled {
                return Err(Failure::new(
                    "kperf is not enabled in scribed: add it to [modules] enabled",
                ));
            }
            let stored = client
                .list_metric_series(pb::ListMetricSeriesRequest {
                    prefix: "kperf.".into(),
                    since_ms: Some(ms_ago(Duration::from_secs(86_400))),
                })
                .await
                .map(|r| r.into_inner())
                .map_err(|s| s.message().to_owned());
            let details: serde_json::Value = if module.details_json.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_str(&module.details_json)
                    .map_err(|e| Failure::new(format!("kperf's status isn't JSON: {e}")))?
            };
            print(&if *as_json {
                json(&serde_json::json!({
                    "state": module.state,
                    "health": module.health,
                    "details": details,
                    "conditions": module.conditions.iter().map(|c| serde_json::json!({
                        "id": c.id,
                        "detail": c.detail,
                        "since_ms": c.since_ms,
                    })).collect::<Vec<_>>(),
                    "stored_series": stored.as_ref().ok().map(|l| l.items.len()),
                }))? + "\n"
            } else {
                output::kperf_status(&module, &details, &stored)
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
        Command::Alerts {
            action: Some(AlertsAction::Mute { id, for_ }),
            ..
        } => {
            let reply = client
                .mute_alert(pb::MuteAlertRequest {
                    id: *id,
                    for_s: for_.as_secs(),
                })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&format!(
                "alert {id} muted until {}\n",
                scribe_core::time::rfc3339_ms(reply.muted_until_ms)
            ));
        }
        Command::Alerts {
            action: Some(AlertsAction::Unack { id }),
            ..
        } => {
            let reply = client
                .unack_alert(pb::UnackAlertRequest { id: *id })
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if reply.changed {
                format!("alert {id} is open again\n")
            } else {
                format!("alert {id} was open already\n")
            });
        }
        Command::Alerts {
            action:
                Some(AlertsAction::Prune {
                    older_than,
                    filter,
                    include_kept,
                    dry_run,
                    yes,
                    json: as_json,
                }),
            ..
        } => {
            let cleanup = Cleanup::Alerts(pb::PruneAlertsRequest {
                older_than_s: Some(older_than.as_secs()),
                filter: filter.filter(),
                include_kept: *include_kept,
                dry_run: false,
            });
            return clean_up(socket, &cleanup, *dry_run, *yes, *as_json).await;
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
        Command::Interfaces {
            action,
            json: as_json,
        } => {
            let list = match action {
                None => client.list_interfaces(pb::ListInterfacesRequest {}).await,
                Some(crate::InterfacesAction::Set { names, auto }) => {
                    client
                        .set_interfaces(pb::SetInterfacesRequest {
                            names: if *auto { Vec::new() } else { names.clone() },
                        })
                        .await
                }
            }
            .map_err(call_failure)?
            .into_inner();
            print(&if *as_json {
                json(&list)? + "\n"
            } else {
                output::interfaces(&list)
            });
        }
        Command::Storage { command } => return storage(socket, &mut client, command).await,
        Command::Modules {
            action: Some(action),
            ..
        } => {
            let (id, on) = match action {
                ModulesAction::Enable { id } => (id, true),
                ModulesAction::Disable { id } => (id, false),
            };
            return crate::config_edit::set_module(socket, id, on).await;
        }
        Command::Modules {
            action: None,
            json: as_json,
        } => {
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
        #[cfg(feature = "tlsproxy")]
        Command::Tlsproxy { .. } => unreachable!("dispatched by run"),
        #[cfg(feature = "tui")]
        Command::Tui(_) => unreachable!("dispatched by run"),
        Command::Status(_)
        | Command::Daemon { .. }
        | Command::Audit { .. }
        | Command::Notify(_)
        | Command::Kperf {
            command: KperfCommand::Live { .. } | KperfCommand::Summary { .. },
        }
        | Command::Version => {
            unreachable!("dispatched by run")
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Counting and deleting in a large database takes its time.
const PRUNE_TIMEOUT: Duration = Duration::from_secs(600);

/// What `scribe storage prune` or `scribe alerts prune` deletes.
enum Cleanup {
    History(pb::PruneHistoryRequest),
    Alerts(pb::PruneAlertsRequest),
}

impl Cleanup {
    async fn send(
        &self,
        client: &mut ScribeClient<Channel>,
        dry_run: bool,
    ) -> Result<pb::PruneHistoryReply, Failure> {
        let reply = match self {
            Cleanup::History(r) => {
                let r = pb::PruneHistoryRequest {
                    dry_run,
                    ..r.clone()
                };
                client.prune_history(r).await
            }
            Cleanup::Alerts(r) => {
                let r = pb::PruneAlertsRequest {
                    dry_run,
                    ..r.clone()
                };
                client.prune_alerts(r).await
            }
        };
        Ok(reply.map_err(call_failure)?.into_inner())
    }
}

/// Counts, asks (unless `yes`) and deletes.
async fn clean_up(
    socket: &Path,
    cleanup: &Cleanup,
    dry_run: bool,
    yes: bool,
    as_json: bool,
) -> Result<ExitCode, Failure> {
    let mut client = connect(socket, PRUNE_TIMEOUT).await?;
    if !yes || dry_run {
        let plan = cleanup.send(&mut client, true).await?;
        if dry_run {
            print(&if as_json {
                json(&plan)? + "\n"
            } else {
                output::pruned(&plan, true)
            });
            return Ok(ExitCode::SUCCESS);
        }
        eprint!("{}", output::pruned(&plan, true));
        let any = plan.sinks.iter().any(|s| !s.records.is_empty());
        let compact = matches!(cleanup, Cleanup::History(r) if r.compact);
        if !any && !compact {
            return Ok(ExitCode::SUCCESS);
        }
        if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
            return Err(Failure::new("add --yes to delete without being asked"));
        }
        eprint!("Delete this for good? [y/N] ");
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            eprintln!("nothing deleted");
            return Ok(ExitCode::from(1));
        }
    }
    let done = cleanup.send(&mut client, false).await?;
    print(&if as_json {
        json(&done)? + "\n"
    } else {
        output::pruned(&done, false)
    });
    Ok(ExitCode::SUCCESS)
}

/// `scribe storage …`.
async fn storage(
    socket: &Path,
    client: &mut ScribeClient<Channel>,
    command: &StorageCommand,
) -> Result<ExitCode, Failure> {
    match command {
        StorageCommand::Status { json: as_json } => {
            let info = client
                .get_storage(pb::GetStorageRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json {
                json(&info)? + "\n"
            } else {
                output::storage(&info)
            });
        }
        StorageCommand::Prune {
            older_than,
            max_size,
            filter,
            include_kept,
            compact,
            dry_run,
            yes,
            json: as_json,
        } => {
            let cleanup = Cleanup::History(pb::PruneHistoryRequest {
                older_than_s: older_than.map(|d| d.as_secs()),
                max_size: *max_size,
                filter: filter.filter(),
                include_kept: *include_kept,
                compact: *compact,
                dry_run: false,
            });
            return clean_up(socket, &cleanup, *dry_run, *yes, *as_json).await;
        }
        StorageCommand::Keep { action } => {
            let request = match action {
                KeepAction::Add { filter, for_ } => pb::EditKeepRulesRequest {
                    add: vec![pb::KeepRule {
                        filter: Some(filter.filter().ok_or_else(|| {
                            Failure::new(
                                "say what to keep: --program, --host, --port, --address, --type, \
                                 --alerted or --new",
                            )
                        })?),
                        for_s: for_.0.map_or(0, |d| d.as_secs()),
                        ..Default::default()
                    }],
                    remove: vec![],
                },
                KeepAction::Rm { ids } => pb::EditKeepRulesRequest {
                    add: vec![],
                    remove: ids.clone(),
                },
            };
            let rules = client
                .edit_keep_rules(request)
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&output::keep_rules(&rules.keep));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A module call that failed: a scribed without the module answers `unimplemented`.
#[cfg_attr(
    not(any(feature = "url", feature = "encdns", feature = "tlsproxy")),
    allow(dead_code)
)]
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
        DaemonCommand::Config {
            action: Some(action),
            json,
        } => match action {
            ConfigAction::File => crate::config_edit::print_file(socket, *json).await,
            ConfigAction::Check { file, base } => {
                crate::config_edit::check(socket, file, base.as_deref()).await
            }
            ConfigAction::Save {
                file,
                base,
                restart,
            } => crate::config_edit::save(socket, file, base, *restart).await,
        },
        DaemonCommand::Restart => crate::config_edit::restart(socket).await,
        DaemonCommand::Config {
            action: None,
            json: as_json,
        } => {
            let c = connect(socket, CALL_TIMEOUT)
                .await?
                .get_config(pb::GetConfigRequest {})
                .await
                .map_err(call_failure)?
                .into_inner();
            print(&if *as_json { json(&c)? + "\n" } else { c.toml });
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
