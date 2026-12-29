//! Actions (ui-spec 2.3): acknowledge, baseline add / remove, mode, hibernate, wake up, reset,
//! export, module controls. [`check`] refuses up front, with the reason, what can't work (not
//! connected, not allowed, nothing to change); [`run`] makes the call and says what happened in a
//! status-bar [`Message`]. Export is written by the client as the user, as `scribe export` does.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use scribe_api::elevation::{refusal_of, Refusal, PROOF_KEY};
use scribe_api::pb;
use scribe_api::pb::scribe_client::ScribeClient;
use serde::Serialize;
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use crate::access::Access;
use crate::data::{alert_host, Model};
use crate::Message;

/// Something the user asked scribed to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    Acknowledge {
        id: u64,
    },
    /// Silent for a while instead of for good.
    Mute {
        id: u64,
        for_s: u64,
    },
    /// Takes an acknowledgement or a mute back.
    Reopen {
        id: u64,
    },
    BaselineAdd {
        hosts: Vec<String>,
    },
    BaselineRemove {
        hosts: Vec<String>,
    },
    SetMode {
        mode: String,
    },
    /// `None`: `daemon.max_hibernate`.
    Hibernate {
        for_s: Option<u64>,
    },
    Wakeup,
    /// None set: all three.
    Reset {
        counters: bool,
        caches: bool,
        config: bool,
    },
    /// Hosts and baseline as one JSON document, written to `path` (created `0600`).
    Export {
        path: PathBuf,
    },
    StartCapture {
        module: String,
        views: Vec<String>,
        every_ms: u32,
        for_ms: u64,
    },
    StopCapture,
    /// The adapters to capture on; empty: every connected one (`SetInterfaces`).
    SetInterfaces {
        names: Vec<String>,
    },
    /// Counts what `PruneHistory` or `PruneAlerts` would delete (a read call); the cleanup
    /// dialog's preview.
    PreviewCleanup(Cleanup),
    /// Deletes history or alerts now.
    CleanUp(Cleanup),
    KeepRules {
        add: Vec<pb::KeepRule>,
        remove: Vec<u64>,
    },
    /// scribe.toml edited in Settings (ui-spec 2.7): `text` with secrets as `<set>`, made from
    /// the file whose fingerprint is `fingerprint`. Saved by the elevated `scribe daemon config
    /// save`, which reloads or restarts scribed.
    SaveConfig {
        text: String,
        fingerprint: String,
    },
    /// A module turned on or off (`[modules] enabled`), by the elevated `scribe modules
    /// enable|disable`, which restarts scribed.
    SetModule {
        id: String,
        on: bool,
    },
    /// A module setting (kperf section modes): there is no API call for it yet.
    SetModuleConfig {
        module: String,
        key: String,
        value: String,
    },
}

impl Action {
    /// Whether scribed treats it as a control call (admin group, audited).
    pub fn is_control(&self) -> bool {
        !matches!(self, Action::Export { .. } | Action::PreviewCleanup(_))
    }

    /// Whether it writes scribe.toml: always done by the elevated `scribe` (the OS prompt), never
    /// over the socket, since scribed can't write its own config.
    pub fn needs_root(&self) -> bool {
        matches!(self, Action::SaveConfig { .. } | Action::SetModule { .. })
    }

    /// Whether it may take longer than a call usually may.
    pub fn is_long(&self) -> bool {
        matches!(self, Action::CleanUp(_) | Action::PreviewCleanup(_))
    }

    /// Its name in messages.
    pub fn name(&self) -> &'static str {
        match self {
            Action::Acknowledge { .. } => "acknowledge",
            Action::Mute { .. } => "mute",
            Action::Reopen { .. } => "undo",
            Action::BaselineAdd { .. } => "baseline add",
            Action::BaselineRemove { .. } => "baseline remove",
            Action::SetMode { .. } => "mode",
            Action::Hibernate { .. } => "hibernate",
            Action::Wakeup => "wake up",
            Action::Reset { .. } => "reset",
            Action::Export { .. } => "export",
            Action::StartCapture { .. } => "capture",
            Action::StopCapture => "stop capture",
            Action::SetModuleConfig { .. } => "module setting",
            Action::SaveConfig { .. } => "save config",
            Action::SetModule { on: true, .. } => "turn module on",
            Action::SetModule { on: false, .. } => "turn module off",
            Action::SetInterfaces { .. } => "capture adapters",
            Action::PreviewCleanup(_) | Action::CleanUp(_) => "clean up",
            Action::KeepRules { .. } => "keep history",
        }
    }
}

/// A cleanup: of the history, or with `alerts` of the alerts (then only the age and
/// `include_kept` count).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Cleanup {
    pub alerts: bool,
    pub request: pb::PruneHistoryRequest,
}

/// Sends a cleanup by its own call: an older scribed refuses `PruneAlerts`, and never takes it for
/// a cleanup of connections.
async fn send_cleanup(
    client: &mut ScribeClient<Channel>,
    c: &Cleanup,
    dry_run: bool,
    proof: Option<&[u8]>,
) -> Result<pb::PruneHistoryReply, tonic::Status> {
    let r = c.request.clone();
    let reply = if c.alerts {
        let r = pb::PruneAlertsRequest {
            older_than_s: r.older_than_s,
            filter: r.filter,
            include_kept: r.include_kept,
            dry_run,
        };
        client.prune_alerts(request(r, proof)).await?
    } else {
        let r = pb::PruneHistoryRequest { dry_run, ..r };
        client.prune_history(request(r, proof)).await?
    };
    Ok(reply.into_inner())
}

/// What a finished action changes besides its message.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Effect {
    /// scribed refused a control call: refuse the next ones up front, with this reason.
    pub refused: Option<String>,
    pub acknowledged: Option<u64>,
    /// An alert muted, and for how many seconds from now.
    pub muted: Option<(u64, u64)>,
    /// An alert open again.
    pub reopened: Option<u64>,
    /// Hosts now on (`true`) or off the baseline.
    pub listed: Vec<(String, bool)>,
    /// The status scribed answered with (hibernate, wake up, reset).
    pub status: Option<pb::Status>,
    /// The adapters as scribed has them after `SetInterfaces`.
    pub interfaces: Option<pb::InterfaceList>,
    /// What a cleanup would delete.
    pub preview: Option<(Cleanup, pb::PruneHistoryReply)>,
    /// History was deleted or keep rules changed: read `GetStorage` again.
    pub storage_changed: bool,
    /// Alerts were deleted: read the list again.
    pub alerts_deleted: bool,
    /// scribe.toml was written: close the editor and read the file again.
    pub config_saved: bool,
}

/// An action's message and effect.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Outcome {
    pub message: Message,
    pub effect: Effect,
}

impl Outcome {
    fn just(message: Message) -> Self {
        Self {
            message,
            effect: Effect::default(),
        }
    }
}

/// Records a cleanup deleted, or would.
pub fn pruned_total(reply: &pb::PruneHistoryReply) -> u64 {
    reply
        .sinks
        .iter()
        .flat_map(|s| &s.records)
        .map(|r| r.count)
        .sum()
}

fn records(n: u64) -> String {
    format!(
        "{} {}",
        crate::format::number(n),
        if n == 1 { "record" } else { "records" }
    )
}

/// Acknowledged, not only muted for a while.
pub fn for_good(a: &pb::Alert) -> bool {
    a.acknowledged && a.muted_until_ms.is_none()
}

/// Refuses up front what can't work: `Err` holds the status-bar message.
pub fn check(action: &Action, model: &Model, access: &Access) -> Result<(), Message> {
    let name = action.name();
    if !model.conn.is_connected() {
        return Err(Message::warn(format!("{name}: not connected to scribed")));
    }
    // Writing scribe.toml goes through the OS prompt, not scribed's admin group.
    if action.is_control() && !action.needs_root() {
        if let Some(why) = access.refusal() {
            return Err(Message::warn(format!("{name}: not allowed — {why}")));
        }
    }
    let status = model.status();
    let hibernating = status.is_some_and(|s| s.run_state == "hibernating");
    match action {
        Action::Reopen { id } => match model.alert(*id) {
            Some(a) if !a.acknowledged => Err(Message::info(format!("alert {id} is open"))),
            Some(_) => Ok(()),
            None => Err(Message::warn(format!("no alert {id}"))),
        },
        Action::Acknowledge { id } | Action::Mute { id, .. } => match model.alert(*id) {
            Some(a) if for_good(a) => Err(Message::info(format!(
                "alert {id} is already acknowledged"
            ))),
            Some(_) => Ok(()),
            None => Err(Message::warn(format!("no alert {id}"))),
        },
        Action::BaselineAdd { hosts } | Action::BaselineRemove { hosts } if hosts.is_empty() => {
            Err(Message::info(format!("{name}: no host selected")))
        }
        Action::BaselineAdd { hosts } => {
            let listed = |h: &String| known_listed(model, h) == Some(true);
            if hosts.iter().all(listed) {
                Err(Message::info(format!(
                    "{} already on the baseline",
                    names_are(hosts)
                )))
            } else {
                Ok(())
            }
        }
        Action::BaselineRemove { hosts } => {
            let unlisted = |h: &String| known_listed(model, h) == Some(false);
            if hosts.iter().all(unlisted) {
                Err(Message::info(format!(
                    "{} not on the baseline",
                    names_are(hosts)
                )))
            } else {
                Ok(())
            }
        }
        Action::SetMode { mode } => {
            if scribe_api::mode_from_api(mode).is_err() {
                Err(Message::warn(format!("mode: no mode {mode}")))
            } else if status.is_some_and(|s| s.mode == *mode) {
                Err(Message::info(format!("mode: already {mode}")))
            } else {
                Ok(())
            }
        }
        Action::Hibernate { for_s: Some(0) } => {
            Err(Message::warn("hibernate: a time of 0 is refused"))
        }
        Action::Hibernate { .. } if hibernating => Err(Message::info(
            "hibernate: already hibernating (h to off wakes it up)",
        )),
        Action::Wakeup if !hibernating => Err(Message::info("wake up: scribed is not hibernating")),
        Action::StartCapture { module, .. } => {
            match model.modules.iter().find(|m| m.id == *module) {
                None => Err(Message::warn(format!(
                    "capture: module {module} is not built into this scribed"
                ))),
                Some(m) if !m.enabled || m.state != "running" => Err(Message::warn(format!(
                    "capture: module {module} is {}",
                    if m.enabled { m.state.as_str() } else { "not enabled" }
                ))),
                Some(_) if hibernating => Err(Message::warn(
                    "capture: scribed is hibernating; nothing would be recorded",
                )),
                Some(_) => Ok(()),
            }
        }
        Action::SetInterfaces { names } => match &model.interfaces {
            None => Err(Message::warn(
                "capture adapters: this scribed doesn't list them (older than the app)",
            )),
            Some(list) if list.interfaces.is_empty() => Err(Message::warn(
                "capture adapters: this sensor has none to choose",
            )),
            Some(list) if *names == list.chosen => {
                Err(Message::info("capture adapters: nothing to change"))
            }
            Some(list) => match names
                .iter()
                .find(|n| !list.interfaces.iter().any(|i| i.name == **n))
            {
                Some(n) => Err(Message::warn(format!("capture adapters: no adapter {n}"))),
                None => Ok(()),
            },
        },
        Action::PreviewCleanup(_) | Action::CleanUp(_) | Action::KeepRules { .. }
            if model.storage.is_none() =>
        {
            Err(Message::warn(format!(
                "{name}: this scribed can't (older than the app)"
            )))
        }
        Action::SetModuleConfig { module, key, .. } => Err(Message::warn(format!(
            "{module} {key}: this scribed has no call to change module settings yet (SetModuleConfig)"
        ))),
        Action::SetModule { id, on } => match model.modules.iter().find(|m| m.id == *id) {
            None => Err(Message::warn(format!(
                "module {id} is not built into this scribed"
            ))),
            Some(m) if m.enabled == *on => Err(Message::info(format!(
                "module {id} is already {}",
                if *on { "on" } else { "off" }
            ))),
            Some(_) => Ok(()),
        },
        Action::SaveConfig { fingerprint, .. } => match &model.config_file {
            None => Err(Message::warn(
                "save config: this scribed doesn't give its config file (older than the app)",
            )),
            Some(f) if f.path.is_empty() => Err(Message::warn(
                "save config: scribed runs with built-in defaults, there is no scribe.toml",
            )),
            Some(f) if f.fingerprint != *fingerprint => Err(Message::warn(
                "save config: scribe.toml changed since the edit was opened — cancel and edit again",
            )),
            Some(_) => Ok(()),
        },
        _ => Ok(()),
    }
}

/// Whether the model knows `host` to be on the baseline (from the loaded host pages).
fn known_listed(model: &Model, host: &str) -> Option<bool> {
    let total = model.hosts.total().unwrap_or(0);
    (0..total)
        .filter_map(|i| model.hosts.get(i))
        .find(|h| h.name == host)
        .map(|h| h.on_list)
}

fn names_are(hosts: &[String]) -> String {
    match hosts {
        [one] => format!("{one} is"),
        many => format!("{} hosts are", many.len()),
    }
}

/// The outcome of a refused or failed call: the message, and whether to refuse the next control
/// call up front (scribed refused the caller, and asking again won't help).
pub fn failure(action: &Action, e: &tonic::Status) -> Outcome {
    let name = action.name();
    let text = e.message();
    match e.code() {
        tonic::Code::PermissionDenied => match refusal_of(e) {
            // Asking again may help: say what happened, and don't refuse the next one up front.
            Some(kind) if kind.may_retry() => {
                Outcome::just(Message::warn(format!("{name}: {}", retry_text(kind, text))))
            }
            _ => Outcome {
                message: Message::warn(format!("{name}: {text}")),
                effect: Effect {
                    refused: Some(text.trim_start_matches("permission denied: ").to_owned()),
                    ..Default::default()
                },
            },
        },
        tonic::Code::Unimplemented => Outcome::just(Message::warn(format!(
            "{name}: this scribed can't do that: {text}"
        ))),
        tonic::Code::Unavailable | tonic::Code::Cancelled | tonic::Code::DeadlineExceeded => {
            Outcome::just(Message::error(format!(
                "{name}: scribed did not answer ({text})"
            )))
        }
        _ => Outcome::just(Message::error(format!("{name} failed: {text}"))),
    }
}

/// The status-bar text for an elevation refusal that may go another way next time.
fn retry_text(kind: Refusal, text: &str) -> String {
    // scribed's message ends with ", and <why>".
    let why = text.rsplit_once(", and ").map_or(text, |(_, why)| why);
    match kind {
        Refusal::NoAgent => crate::access::no_agent_hint(std::process::id()),
        Refusal::Dismissed => "not done: the password prompt was dismissed".into(),
        Refusal::Timeout => format!("not done: {why}"),
        _ => format!("refused: {why}"),
    }
}

/// Obtains the Authorization Services right for `action` (macOS; a password prompt unless it is
/// held) and returns its external form, or the outcome to report when it can't be had.
#[cfg(target_os = "macos")]
pub async fn authorization_proof(
    action: &Action,
    auth: std::sync::Arc<std::sync::Mutex<scribe_api::authorization::Client>>,
) -> Result<Vec<u8>, Box<Outcome>> {
    use scribe_api::authorization::AuthError;
    let name = action.name();
    let got = tokio::task::spawn_blocking(move || {
        let mut client = auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        client.proof()
    })
    .await;
    match got {
        Ok(Ok(proof)) => Ok(proof),
        Ok(Err(AuthError::Canceled)) => Err(Box::new(Outcome::just(Message::warn(format!(
            "{name}: not done: the password prompt was dismissed"
        ))))),
        Ok(Err(AuthError::Denied)) => Err(Box::new(Outcome::just(Message::warn(format!(
            "{name}: refused: the administrator password was not accepted"
        ))))),
        Ok(Err(AuthError::NoInteraction)) => {
            let why =
                "no GUI session for the password prompt (SSH?): use sudo or join the admin group";
            Err(Box::new(Outcome {
                message: Message::warn(format!("{name}: {why}")),
                effect: Effect {
                    refused: Some(why.into()),
                    ..Default::default()
                },
            }))
        }
        Ok(Err(e)) => Err(Box::new(Outcome::just(Message::error(format!(
            "{name}: {e}"
        ))))),
        Err(e) => Err(Box::new(Outcome::just(Message::error(format!(
            "{name}: {e}"
        ))))),
    }
}

/// Attaches the macOS authorization's external form, when there is one, to `message`.
fn request<T>(message: T, proof: Option<&[u8]>) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    if let Some(proof) = proof {
        request
            .metadata_mut()
            .insert_bin(PROOF_KEY, tonic::metadata::MetadataValue::from_bytes(proof));
    }
    request
}

/// Makes the call(s) for `action` and says what happened.
pub async fn run(action: &Action, client: &mut ScribeClient<Channel>) -> Outcome {
    run_with(action, client, None).await
}

/// [`run`], sending `proof` (the macOS authorization's external form) with each control call.
pub async fn run_with(
    action: &Action,
    client: &mut ScribeClient<Channel>,
    proof: Option<&[u8]>,
) -> Outcome {
    match run_inner(action, client, proof).await {
        Ok(outcome) => outcome,
        Err(e) => failure(action, &e),
    }
}

async fn run_inner(
    action: &Action,
    client: &mut ScribeClient<Channel>,
    proof: Option<&[u8]>,
) -> Result<Outcome, tonic::Status> {
    Ok(match action {
        Action::Acknowledge { id } => {
            let reply = client
                .ack_alert(request(pb::AckAlertRequest { id: *id }, proof))
                .await?
                .into_inner();
            Outcome {
                message: if reply.changed {
                    Message::ok(format!("acknowledged alert {id} (AckAlert, audited)"))
                } else {
                    Message::info(format!("alert {id} was already acknowledged"))
                },
                effect: Effect {
                    acknowledged: Some(*id),
                    ..Default::default()
                },
            }
        }
        Action::Mute { id, for_s } => {
            let r = pb::MuteAlertRequest {
                id: *id,
                for_s: *for_s,
            };
            client.mute_alert(request(r, proof)).await?;
            Outcome {
                message: Message::ok(format!(
                    "muted alert {id} for {} (MuteAlert, audited)",
                    crate::format::age(*for_s)
                )),
                effect: Effect {
                    muted: Some((*id, *for_s)),
                    ..Default::default()
                },
            }
        }
        Action::Reopen { id } => {
            let reply = client
                .unack_alert(request(pb::UnackAlertRequest { id: *id }, proof))
                .await?
                .into_inner();
            Outcome {
                message: if reply.changed {
                    Message::ok(format!("alert {id} is open again (UnackAlert, audited)"))
                } else {
                    Message::info(format!("alert {id} was open already"))
                },
                effect: Effect {
                    reopened: Some(*id),
                    ..Default::default()
                },
            }
        }
        Action::BaselineAdd { hosts } | Action::BaselineRemove { hosts } => {
            let add = matches!(action, Action::BaselineAdd { .. });
            let edit = if add {
                pb::EditBaselineRequest {
                    add: hosts.clone(),
                    remove: vec![],
                }
            } else {
                pb::EditBaselineRequest {
                    add: vec![],
                    remove: hosts.clone(),
                }
            };
            let reply = client
                .edit_baseline(self::request(edit, proof))
                .await?
                .into_inner();
            let changed = if add { &reply.added } else { &reply.removed };
            let text = match (changed.as_slice(), add) {
                ([], true) => format!("{} already on the baseline", names_are(&reply.unchanged)),
                ([], false) => format!("{} not on the baseline", names_are(&reply.unchanged)),
                ([one], true) => format!("added {one} to the baseline (EditBaseline, audited)"),
                ([one], false) => {
                    format!("removed {one} from the baseline (EditBaseline, audited)")
                }
                (many, true) => format!(
                    "added {} hosts to the baseline (EditBaseline, audited)",
                    many.len()
                ),
                (many, false) => format!(
                    "removed {} hosts from the baseline (EditBaseline, audited)",
                    many.len()
                ),
            };
            Outcome {
                message: if changed.is_empty() {
                    Message::info(text)
                } else {
                    Message::ok(text)
                },
                effect: Effect {
                    listed: reply
                        .added
                        .iter()
                        .map(|h| (h.clone(), true))
                        .chain(reply.removed.iter().map(|h| (h.clone(), false)))
                        .collect(),
                    ..Default::default()
                },
            }
        }
        Action::SetMode { mode } => {
            let reply = client
                .set_mode(request(pb::SetModeRequest { mode: mode.clone() }, proof))
                .await?
                .into_inner();
            Outcome::just(Message::ok(format!(
                "mode: {} → {} (SetMode, audited)",
                reply.previous, reply.mode
            )))
        }
        Action::SetInterfaces { names } => {
            let list = client
                .set_interfaces(request(
                    pb::SetInterfacesRequest {
                        names: names.clone(),
                    },
                    proof,
                ))
                .await?
                .into_inner();
            Outcome {
                message: Message::ok(format!(
                    "capture on {} (SetInterfaces, audited)",
                    interfaces_text(&list)
                )),
                effect: Effect {
                    interfaces: Some(list),
                    ..Default::default()
                },
            }
        }
        Action::PreviewCleanup(c) => {
            let reply = send_cleanup(client, c, true, None).await?;
            Outcome {
                message: Message::info(format!(
                    "clean up: would delete {}",
                    records(pruned_total(&reply))
                )),
                effect: Effect {
                    preview: Some((c.clone(), reply)),
                    ..Default::default()
                },
            }
        }
        Action::CleanUp(c) => {
            let reply = send_cleanup(client, c, false, proof).await?;
            let mut text = format!("deleted {}", records(pruned_total(&reply)));
            for note in reply
                .sinks
                .iter()
                .map(|s| &s.note)
                .filter(|n| !n.is_empty())
            {
                text += &format!("; {note}");
            }
            Outcome {
                message: Message::ok(format!(
                    "{text} ({}, audited)",
                    if c.alerts {
                        "PruneAlerts"
                    } else {
                        "PruneHistory"
                    }
                )),
                effect: Effect {
                    storage_changed: true,
                    alerts_deleted: c.alerts,
                    ..Default::default()
                },
            }
        }
        Action::KeepRules { add, remove } => {
            client
                .edit_keep_rules(request(
                    pb::EditKeepRulesRequest {
                        add: add.clone(),
                        remove: remove.clone(),
                    },
                    proof,
                ))
                .await?;
            let text = if add.is_empty() {
                "keep rule removed"
            } else {
                "keep rule added"
            };
            Outcome {
                message: Message::ok(format!("{text} (EditKeepRules, audited)")),
                effect: Effect {
                    storage_changed: true,
                    ..Default::default()
                },
            }
        }
        Action::Hibernate { for_s } => {
            let status = client
                .hibernate(request(pb::HibernateRequest { for_s: *for_s }, proof))
                .await?
                .into_inner();
            let until = status
                .hibernating_until_ms
                .map(|ms| format!(" until {} UTC", crate::format::clock_utc(ms)))
                .unwrap_or_default();
            Outcome {
                message: Message::ok(format!(
                    "hibernating{until}: nothing is recorded (Hibernate, audited)"
                )),
                effect: Effect {
                    status: Some(status),
                    ..Default::default()
                },
            }
        }
        Action::Wakeup => {
            let status = client
                .wakeup(request(pb::WakeupRequest {}, proof))
                .await?
                .into_inner();
            Outcome {
                message: Message::ok("woke up: recording again (Wakeup, audited)"),
                effect: Effect {
                    status: Some(status),
                    ..Default::default()
                },
            }
        }
        Action::Reset {
            counters,
            caches,
            config,
        } => {
            let reply = client
                .reset(request(
                    pb::ResetRequest {
                        counters: *counters,
                        caches: *caches,
                        config: *config,
                    },
                    proof,
                ))
                .await?
                .into_inner();
            let mut text = format!("reset {} (Reset, audited)", reply.done.join(", "));
            if !reply.needs_restart.is_empty() {
                text.push_str(&format!(
                    "; after a restart: {}",
                    reply.needs_restart.join(", ")
                ));
            }
            Outcome {
                message: Message::ok(text),
                effect: Effect {
                    status: reply.status,
                    ..Default::default()
                },
            }
        }
        Action::Export { path } => match export(client, path).await {
            Ok((hosts, entries)) => Outcome::just(Message::ok(format!(
                "exported {hosts} hosts and {entries} baseline entries to {}",
                path.display()
            ))),
            Err(ExportError::Call(e)) => return Err(e),
            Err(ExportError::Write(e)) => Outcome::just(Message::error(format!(
                "export: cannot write {}: {e}",
                path.display()
            ))),
        },
        Action::StartCapture {
            module,
            views,
            every_ms,
            for_ms,
        } => {
            let c = client
                .start_capture(request(
                    pb::StartCaptureRequest {
                        module: module.clone(),
                        views: views.clone(),
                        every_ms: *every_ms,
                        for_ms: *for_ms,
                        dry_run: false,
                    },
                    proof,
                ))
                .await?
                .into_inner();
            let what = if c.views.is_empty() {
                "summary".to_owned()
            } else {
                c.views.join(", ")
            };
            Outcome::just(Message::ok(format!(
                "capture {}: {what} every {} for {}, about {} rows",
                c.id,
                crate::format::age(u64::from(c.every_ms) / 1000),
                crate::format::age(c.for_ms / 1000),
                crate::format::number(c.expected_rows)
            )))
        }
        Action::StopCapture => {
            let c = client
                .stop_capture(request(pb::StopCaptureRequest {}, proof))
                .await?
                .into_inner();
            Outcome::just(Message::ok(format!(
                "capture {} stopped: {} rows kept",
                c.id,
                crate::format::number(c.rows)
            )))
        }
        Action::SetModuleConfig { module, key, .. } => Outcome::just(Message::warn(format!(
            "{module} {key}: this scribed has no call to change module settings yet"
        ))),
        // Written by the elevated scribe (`crate::uac::run`), never over the socket.
        Action::SaveConfig { .. } | Action::SetModule { .. } => Outcome::just(Message::warn(
            format!("{}: needs the elevated scribe", action.name()),
        )),
    })
}

enum ExportError {
    Call(tonic::Status),
    Write(std::io::Error),
}

/// `{hosts, baseline}` as `scribe export` writes it, to `path` created `0600` by this user.
/// Returns how many hosts and baseline entries were written.
async fn export(
    client: &mut ScribeClient<Channel>,
    path: &Path,
) -> Result<(usize, usize), ExportError> {
    let mut items = client
        .export(pb::ExportRequest {})
        .await
        .map_err(ExportError::Call)?
        .into_inner();
    let mut hosts = Vec::new();
    let mut baseline = Vec::new();
    while let Some(item) = items.next().await {
        match item.map_err(ExportError::Call)?.item {
            Some(pb::export_item::Item::Host(h)) => hosts.push(h),
            Some(pb::export_item::Item::BaselineEntry(e)) => baseline.push(e),
            None => {}
        }
    }
    let doc = serde_json::json!({ "hosts": hosts, "baseline": baseline });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| ExportError::Write(e.into()))? + "\n";
    write_private(path, &text).map_err(ExportError::Write)?;
    Ok((hosts.len(), baseline.len()))
}

/// Writes `text` to `path`, created `0600` on Unix.
pub fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(text.as_bytes())
}

/// The hosts an alert names, for `b` on the Alerts page.
pub fn alert_hosts(model: &Model, id: u64) -> Vec<String> {
    model
        .alert(id)
        .map(|a| vec![alert_host(a).to_owned()])
        .unwrap_or_default()
}

/// What a capture-adapter list captures on, for messages: `every connected adapter (…)` or the
/// chosen names.
pub fn interfaces_text(list: &pb::InterfaceList) -> String {
    let captured: Vec<&str> = list
        .interfaces
        .iter()
        .filter(|i| i.captured)
        .map(|i| i.name.as_str())
        .collect();
    let on = if captured.is_empty() {
        "none".to_owned()
    } else {
        captured.join(", ")
    };
    if list.chosen.is_empty() {
        format!("every connected adapter ({on})")
    } else {
        on
    }
}
