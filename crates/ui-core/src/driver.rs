//! The async side of an interface (ui-spec 2.3 *Connection* and *Data*): one task that keeps a
//! connection to scribed, polls `GetStatus` at the refresh interval, follows `WatchAlerts`, runs
//! what the UI asks for ([`Request`]) and reports [`Event`]s. A lost connection (scribed
//! restarted) is opened again with the back-off, then the alerts are listed and followed again.
//!
//! Actions run in tasks of their own, so polling goes on while a control call waits for a
//! password prompt (ui-spec 2.4); an elevated one gets a connection with a longer call limit and,
//! on macOS, the Authorization Services right obtained first.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use scribe_api::elevation::Elevation;
use scribe_api::pb;
use scribe_api::pb::scribe_client::ScribeClient;
use scribe_api::ServerCheck;
use scribe_core::{Clock, SystemClock};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use crate::action::{self, Action, Outcome};
use crate::conn::{
    self, Backoff, ConnState, OpenError, CALL_TIMEOUT, CONTROL_TIMEOUT, LONG_TIMEOUT,
};
use crate::data::{Event, HostCounts, ALERTS_KEPT, HOST_COUNTS_EVERY};
use crate::Message;

/// Hosts the Overview lists as the busiest (its card reaches the bottom of the window and
/// scrolls).
pub const BUSIEST: u64 = 25;

/// What the UI asks the driver for.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    /// A page of the host list.
    Hosts(pb::ListHostsRequest),
    /// The summary's host counts now (they are also read every [`HOST_COUNTS_EVERY`]).
    HostCounts,
    Processes(pb::ListProcessesRequest),
    /// One host's hourly counters; an empty host for every host added up.
    HostHours(pb::ListHostHoursRequest),
    /// Hourly counters of the hosts or programs listed (their 24-hour strips).
    RowHours(pb::ListRowHoursRequest),
    /// The [`BUSIEST`] hosts with the most connections (the desktop's Overview).
    Busiest,
    Config,
    /// scribe.toml as text (`GetConfigFile`, Settings' editor).
    ConfigFile,
    /// Check an edited scribe.toml (`CheckConfig`); nothing changes.
    CheckConfig {
        toml: String,
        fingerprint: String,
    },
    /// The capture adapters (`ListInterfaces`, the desktop's Settings).
    Interfaces,
    /// The history's size, periods and keep rules (`GetStorage`, the desktop).
    Storage,
    /// The newest alerts again (after some were deleted).
    Alerts,
    /// Read the status now (after a key that changes what it shows).
    Status,
    /// Poll at this interval from now on.
    SetRefresh(Duration),
    /// Follow a module's live view (`WatchModule`; one at a time, a new one replaces the old);
    /// `None` stops following, so scribed can close what it opened for it.
    Watch(Option<pb::WatchModuleRequest>),
    /// A module's captures (`ListCaptures`).
    Captures(String),
    /// kperf's per-host connection times of the last hour (`QueryMetrics`, the quality columns).
    Quality,
    Act(Action),
}

/// How the driver runs.
#[derive(Clone)]
pub struct Options {
    pub socket: PathBuf,
    pub refresh: Duration,
    pub backoff: Backoff,
    pub timeout: Duration,
    /// Stamps statuses (rates are worked out between two of them).
    pub clock: Arc<dyn Clock>,
    /// How control calls are elevated ([`crate::access::Access::elevation`]); `None` sends them
    /// as they are.
    pub elevation: Option<Elevation>,
}

impl Options {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            refresh: Duration::from_secs(2),
            backoff: Backoff::default(),
            timeout: CALL_TIMEOUT,
            clock: Arc::new(SystemClock),
            elevation: None,
        }
    }
}

/// Where the UI sends requests; dropping it (and the event receiver) ends the driver.
#[derive(Debug, Clone)]
pub struct Handle {
    requests: mpsc::UnboundedSender<Request>,
}

impl Handle {
    /// Sends `request`; false when the driver has ended.
    pub fn send(&self, request: Request) -> bool {
        self.requests.send(request).is_ok()
    }
}

/// Starts the driver on the current Tokio runtime.
pub fn spawn(options: Options) -> (Handle, mpsc::UnboundedReceiver<Event>) {
    let (requests, requests_rx) = mpsc::unbounded_channel();
    let (events, events_rx) = mpsc::unbounded_channel();
    tokio::spawn(run(options, requests_rx, events));
    (Handle { requests }, events_rx)
}

/// Why a connected session ended.
enum End {
    /// The UI went away: stop.
    Closed,
    /// The connection broke: open it again.
    Lost(String),
}

struct Driver {
    options: Options,
    requests: mpsc::UnboundedReceiver<Request>,
    events: mpsc::UnboundedSender<Event>,
    /// Outcomes of actions running in their own tasks.
    done_tx: mpsc::UnboundedSender<Outcome>,
    done_rx: mpsc::UnboundedReceiver<Outcome>,
    /// The authorization this program holds (macOS): obtained once, it holds for the right's
    /// 5 minutes without another prompt.
    #[cfg(target_os = "macos")]
    auth: Arc<std::sync::Mutex<scribe_api::authorization::Client>>,
}

impl Driver {
    fn emit(&self, event: Event) -> bool {
        self.events.send(event).is_ok()
    }

    fn socket(&self) -> String {
        self.options.socket.display().to_string()
    }

    /// Waits `wait` while answering requests: actions are refused (not connected), a new refresh
    /// interval is kept, reads are dropped (they are asked again once connected). False when the
    /// UI went away.
    async fn wait_disconnected(&mut self, wait: Duration) -> bool {
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => return true,
                request = self.requests.recv() => match request {
                    None => return false,
                    Some(Request::SetRefresh(every)) => self.options.refresh = every,
                    Some(Request::Act(action)) => {
                        let message = Message::warn(format!("{}: not connected to scribed", action.name()));
                        if !self.emit(Event::Done(Box::new(Outcome { message, effect: Default::default() }))) {
                            return false;
                        }
                    }
                    Some(_) => {}
                },
                Some(outcome) = self.done_rx.recv() => {
                    if !self.emit(Event::Done(Box::new(outcome))) {
                        return false;
                    }
                }
            }
        }
    }

    async fn run(mut self) {
        let mut backoff = self.options.backoff.clone();
        loop {
            if !self.emit(Event::Conn(ConnState::Connecting {
                socket: self.socket(),
            })) {
                return;
            }
            match conn::open(&self.options.socket, self.options.timeout).await {
                Ok(session) => {
                    backoff.reset();
                    match self.connected(session.client, session.status).await {
                        End::Closed => return,
                        End::Lost(why) => {
                            let wait = backoff.next_wait();
                            let state =
                                OpenError::Unreachable(why).state(&self.options.socket, wait);
                            if !self.emit(Event::Conn(state)) || !self.wait_disconnected(wait).await
                            {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    let wait = match e {
                        // Retrying soon won't help: wait the longest step.
                        OpenError::Refused(_) | OpenError::VersionMismatch { .. } => {
                            let mut longest = backoff.clone();
                            (0..8)
                                .map(|_| longest.next_wait())
                                .last()
                                .unwrap_or_default()
                        }
                        OpenError::Unreachable(_) => backoff.next_wait(),
                    };
                    if !self.emit(Event::Conn(e.state(&self.options.socket, wait)))
                        || !self.wait_disconnected(wait).await
                    {
                        return;
                    }
                }
            }
        }
    }

    /// Serves one connection until it breaks or the UI goes away.
    async fn connected(&mut self, mut client: ScribeClient<Channel>, status: pb::Status) -> End {
        let now = self.options.clock.now();
        if !self.emit(Event::Conn(ConnState::Connected {
            socket: self.socket(),
        })) || !self.emit(Event::Status(Box::new(status), now))
        {
            return End::Closed;
        }
        // Subscribe first, then list, so no alert falls between the two.
        let mut alerts = match client.watch_alerts(pb::WatchAlertsRequest {}).await {
            Ok(stream) => stream.into_inner(),
            Err(e) => return End::Lost(e.message().to_owned()),
        };
        match newest_alerts(&mut client).await {
            Ok(page) => {
                if !self.emit(Event::Alerts(page)) {
                    return End::Closed;
                }
            }
            Err(e) if is_lost(&e) => return End::Lost(e.message().to_owned()),
            Err(_) => {}
        }
        if !self.read(&mut client, Request::Config).await
            || !self.read(&mut client, Request::HostCounts).await
        {
            return End::Closed;
        }
        let mut poll = tokio::time::interval(self.options.refresh);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll.tick().await;
        let mut counts = tokio::time::interval(HOST_COUNTS_EVERY);
        counts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        counts.tick().await;
        // The module live view being followed (the kperf page).
        let mut watch: Option<tonic::Streaming<pb::LiveFrame>> = None;
        loop {
            tokio::select! {
                frame = next_frame(&mut watch) => match frame {
                    Some(Ok(frame)) => {
                        if !self.emit(Event::Frame(Box::new(frame))) {
                            return End::Closed;
                        }
                    }
                    Some(Err(e)) if is_lost(&e) => return End::Lost(e.message().to_owned()),
                    Some(Err(e)) => {
                        watch = None;
                        if !self.emit(Event::WatchEnded(Some(e.message().to_owned()))) {
                            return End::Closed;
                        }
                    }
                    None => {
                        watch = None;
                        if !self.emit(Event::WatchEnded(None)) {
                            return End::Closed;
                        }
                    }
                },
                _ = poll.tick() => {
                    match self.poll(&mut client).await {
                        Ok(true) => {}
                        Ok(false) => return End::Closed,
                        Err(why) => return End::Lost(why),
                    }
                }
                _ = counts.tick() => {
                    if !self.read(&mut client, Request::HostCounts).await {
                        return End::Closed;
                    }
                }
                item = alerts.next() => match item {
                    Some(Ok(alert)) => {
                        if !self.emit(Event::Alert(Box::new(alert))) {
                            return End::Closed;
                        }
                    }
                    Some(Err(e)) => return End::Lost(e.message().to_owned()),
                    None => return End::Lost("scribed ended the alert stream".into()),
                },
                request = self.requests.recv() => match request {
                    None => return End::Closed,
                    Some(Request::SetRefresh(every)) => {
                        self.options.refresh = every;
                        poll = tokio::time::interval(every);
                        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        poll.tick().await;
                    }
                    Some(Request::Status) => match self.poll(&mut client).await {
                        Ok(true) => {}
                        Ok(false) => return End::Closed,
                        Err(why) => return End::Lost(why),
                    },
                    Some(Request::Act(action)) => self.start_action(action, &client),
                    Some(Request::Watch(None)) => watch = None,
                    Some(Request::Watch(Some(r))) => {
                        watch = None;
                        // The first frame answers the call, a step later.
                        let limit = self.options.timeout + Duration::from_millis(u64::from(r.every_ms));
                        match timed(limit, client.watch_module(r)).await {
                            Ok(stream) => watch = Some(stream),
                            Err(e) if is_lost(&e) => return End::Lost(e.message().to_owned()),
                            Err(e) => {
                                if !self.emit(Event::WatchEnded(Some(e.message().to_owned()))) {
                                    return End::Closed;
                                }
                            }
                        }
                    }
                    Some(read) => {
                        if !self.read(&mut client, read).await {
                            return End::Closed;
                        }
                    }
                },
                Some(outcome) = self.done_rx.recv() => {
                    if !self.emit(Event::Done(Box::new(outcome))) {
                        return End::Closed;
                    }
                    match self.poll(&mut client).await {
                        Ok(true) => {}
                        Ok(false) => return End::Closed,
                        Err(why) => return End::Lost(why),
                    }
                }
            }
        }
    }

    /// Reads the status: `Ok(false)` when the UI went away, `Err` when the connection broke.
    async fn poll(&mut self, client: &mut ScribeClient<Channel>) -> Result<bool, String> {
        match timed(
            self.options.timeout,
            client.get_status(pb::StatusRequest {}),
        )
        .await
        {
            Ok(status) => Ok(self.emit(Event::Status(Box::new(status), self.options.clock.now()))),
            Err(e) if is_lost(&e) => Err(e.message().to_owned()),
            Err(e) => Ok(self.say_failed("status", &e)),
        }
    }

    /// Starts `action` in a task of its own; its outcome comes back through `done_rx`.
    fn start_action(&self, action: Action, client: &ScribeClient<Channel>) {
        let mut client = client.clone();
        let done = self.done_tx.clone();
        let elevation = if action.needs_root() {
            // scribe.toml is written by the elevated scribe on every OS.
            Some(Elevation::Uac)
        } else {
            self.options.elevation.filter(|_| action.is_control())
        };
        let socket = self.options.socket.clone();
        #[cfg(target_os = "macos")]
        let auth = self.auth.clone();
        tokio::spawn(async move {
            let outcome = match elevation {
                None => {
                    if action.is_long() {
                        // The connection's own call limit is short.
                        let check = ServerCheck::RootOrSelf;
                        if let Ok(c) =
                            scribe_api::transport::connect(&socket, check, LONG_TIMEOUT).await
                        {
                            client = c;
                        }
                    }
                    action::run(&action, &mut client).await
                }
                // The matching scribe command, run elevated: the UAC prompt on Windows, and for
                // writing scribe.toml pkexec (Linux) or the administrator prompt (macOS).
                Some(Elevation::Uac) => crate::uac::run(&action, &socket).await,
                Some(by) => {
                    // A prompt may take a while: a connection with a longer call limit. The
                    // macOS authorization is a bearer token while it lasts: it goes only to a
                    // scribed run by root, never to a server this user could run.
                    let carries_proof = by == Elevation::Authorization;
                    let limit = if action.is_long() {
                        LONG_TIMEOUT
                    } else {
                        CONTROL_TIMEOUT
                    };
                    let check = if carries_proof {
                        ServerCheck::Root
                    } else {
                        ServerCheck::RootOrSelf
                    };
                    let mut client =
                        match scribe_api::transport::connect(&socket, check, limit).await {
                            Ok(c) => c,
                            Err(e) if carries_proof => {
                                let message = Message::error(format!(
                                    "{}: not sending the authorization: {e}",
                                    action.name()
                                ));
                                let _ = done.send(Outcome {
                                    message,
                                    effect: Default::default(),
                                });
                                return;
                            }
                            Err(_) => client,
                        };
                    let proof: Option<Vec<u8>> = match by {
                        #[cfg(target_os = "macos")]
                        Elevation::Authorization => {
                            match action::authorization_proof(&action, auth).await {
                                Ok(proof) => Some(proof),
                                Err(outcome) => {
                                    let _ = done.send(*outcome);
                                    return;
                                }
                            }
                        }
                        _ => None,
                    };
                    action::run_with(&action, &mut client, proof.as_deref()).await
                }
            };
            let _ = done.send(outcome);
        });
    }

    /// Runs a read request and reports its answer; a failed read is a status-bar message.
    /// False when the UI went away.
    async fn read(&mut self, client: &mut ScribeClient<Channel>, request: Request) -> bool {
        let timeout = self.options.timeout;
        match request {
            Request::Hosts(r) => match timed(timeout, client.list_hosts(r.clone())).await {
                Ok(page) => self.emit(Event::Hosts(r, page)),
                Err(e) => self.say_failed("hosts", &e),
            },
            Request::Alerts => match newest_alerts(client).await {
                Ok(page) => self.emit(Event::Alerts(page)),
                Err(e) => self.say_failed("alerts", &e),
            },
            Request::HostCounts => match host_counts(client, timeout).await {
                Ok(counts) => self.emit(Event::HostCounts(counts)),
                Err(e) => self.say_failed("host counts", &e),
            },
            Request::Processes(r) => match timed(timeout, client.list_processes(r)).await {
                Ok(page) => self.emit(Event::Processes(page)),
                Err(e) => self.say_failed("programs", &e),
            },
            Request::HostHours(r) => match timed(timeout, client.list_host_hours(r)).await {
                Ok(hours) => self.emit(Event::HostHours(hours)),
                Err(e) => self.say_failed("hourly counters", &e),
            },
            Request::RowHours(r) => match timed(timeout, client.list_row_hours(r.clone())).await {
                Ok(hours) => self.emit(Event::RowHours(r, Some(hours))),
                // An older scribed has no ListRowHours: the lists keep the trend of the last polls.
                Err(e) if e.code() == tonic::Code::Unimplemented => {
                    self.emit(Event::RowHours(r, None))
                }
                Err(e) => self.say_failed("hourly counters", &e),
            },
            Request::Busiest => {
                let r = pb::ListHostsRequest {
                    sort: "connections".into(),
                    limit: BUSIEST,
                    ..Default::default()
                };
                match timed(timeout, client.list_hosts(r)).await {
                    Ok(page) => self.emit(Event::Busiest(page)),
                    Err(e) => self.say_failed("busiest hosts", &e),
                }
            }
            Request::Config => {
                match timed(timeout, client.get_config(pb::GetConfigRequest {})).await {
                    Ok(config) => self.emit(Event::Config(config)),
                    // An older scribed has no GetConfig: the Settings page says so.
                    Err(e) if e.code() == tonic::Code::Unimplemented => true,
                    Err(e) => self.say_failed("config", &e),
                }
            }
            Request::ConfigFile => {
                match timed(timeout, client.get_config_file(pb::GetConfigFileRequest {})).await {
                    Ok(file) => self.emit(Event::ConfigFile(file)),
                    // An older scribed has no GetConfigFile: Settings can't edit.
                    Err(e) if e.code() == tonic::Code::Unimplemented => true,
                    Err(e) => self.say_failed("config file", &e),
                }
            }
            Request::CheckConfig { toml, fingerprint } => {
                let r = pb::CheckConfigRequest {
                    toml: toml.clone(),
                    fingerprint,
                };
                match timed(timeout, client.check_config(r)).await {
                    Ok(check) => self.emit(Event::ConfigCheck(toml, check)),
                    Err(e) => self.say_failed("config check", &e),
                }
            }
            Request::Interfaces => {
                match timed(
                    timeout,
                    client.list_interfaces(pb::ListInterfacesRequest {}),
                )
                .await
                {
                    Ok(list) => self.emit(Event::Interfaces(list)),
                    // An older scribed has no ListInterfaces: Settings shows no adapters.
                    Err(e) if e.code() == tonic::Code::Unimplemented => true,
                    Err(e) => self.say_failed("capture adapters", &e),
                }
            }
            Request::Storage => {
                match timed(timeout, client.get_storage(pb::GetStorageRequest {})).await {
                    Ok(info) => self.emit(Event::Storage(Box::new(info))),
                    // An older scribed: no history card, no keep buttons.
                    Err(e) if e.code() == tonic::Code::Unimplemented => true,
                    Err(e) => self.say_failed("storage", &e),
                }
            }
            Request::Captures(module) => {
                let r = pb::ListCapturesRequest {
                    module,
                    since_ms: None,
                };
                match timed(timeout, client.list_captures(r)).await {
                    Ok(list) => self.emit(Event::Captures(list)),
                    // An older scribed or a module without captures: the page says none.
                    Err(e) if e.code() == tonic::Code::Unimplemented => true,
                    Err(e) => self.say_failed("captures", &e),
                }
            }
            Request::Quality => match quality(client, timeout).await {
                Ok(q) => self.emit(Event::Quality(Box::new(q))),
                Err(e) if e.code() == tonic::Code::Unimplemented => true,
                Err(e) => self.say_failed("connection times", &e),
            },
            Request::Status | Request::SetRefresh(_) | Request::Watch(_) | Request::Act(_) => true,
        }
    }

    fn say_failed(&self, what: &str, e: &tonic::Status) -> bool {
        let message = Message::error(format!("{what}: {}", e.message()));
        self.emit(Event::Done(Box::new(Outcome {
            message,
            effect: Default::default(),
        })))
    }
}

async fn run(
    options: Options,
    requests: mpsc::UnboundedReceiver<Request>,
    events: mpsc::UnboundedSender<Event>,
) {
    let (done_tx, done_rx) = mpsc::unbounded_channel();
    Driver {
        options,
        requests,
        events,
        done_tx,
        done_rx,
        #[cfg(target_os = "macos")]
        auth: Default::default(),
    }
    .run()
    .await;
}

/// The next frame of the live view followed; never, while none is.
async fn next_frame(
    watch: &mut Option<tonic::Streaming<pb::LiveFrame>>,
) -> Option<Result<pb::LiveFrame, tonic::Status>> {
    match watch {
        Some(stream) => stream.next().await,
        None => std::future::pending().await,
    }
}

/// kperf's stored per-host times: smoothed RTT and handshake p50, retransmitting connections.
/// No `since_ms`: scribed answers with its last hour.
async fn quality(
    client: &mut ScribeClient<Channel>,
    timeout: Duration,
) -> Result<crate::kperf::Quality, tonic::Status> {
    let query = |name: &'static str, stat: &'static str| {
        let mut client = client.clone();
        async move {
            timed(
                timeout,
                client.query_metrics(pb::QueryMetricsRequest {
                    name: name.into(),
                    labels: [("stat".to_owned(), stat.to_owned())].into(),
                    ..Default::default()
                }),
            )
            .await
            .map(|page| page.items)
        }
    };
    use crate::kperf::{CONNECT_RTT, RETRANS, SRTT};
    let srtt = query(SRTT, "p50").await?;
    let handshake = query(CONNECT_RTT, "p50").await?;
    let retrans = query(RETRANS, "count").await?;
    Ok(crate::kperf::Quality::from_points(
        &srtt, &handshake, &retrans,
    ))
}

/// Whether an error means the connection is gone.
fn is_lost(e: &tonic::Status) -> bool {
    matches!(
        e.code(),
        tonic::Code::Unavailable | tonic::Code::Cancelled | tonic::Code::Unknown
    )
}

async fn timed<T>(
    timeout: Duration,
    call: impl std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
) -> Result<T, tonic::Status> {
    match tokio::time::timeout(timeout, call).await {
        Ok(reply) => reply.map(tonic::Response::into_inner),
        Err(_) => Err(tonic::Status::unavailable("scribed did not answer in time")),
    }
}

/// The newest [`ALERTS_KEPT`] alerts (the list is oldest first).
async fn newest_alerts(client: &mut ScribeClient<Channel>) -> Result<pb::AlertPage, tonic::Status> {
    let first = client
        .list_alerts(pb::ListAlertsRequest {
            limit: 1,
            ..Default::default()
        })
        .await?
        .into_inner();
    let offset = first
        .total
        .map_or(0, |t| t.saturating_sub(ALERTS_KEPT as u64));
    let mut page = client
        .list_alerts(pb::ListAlertsRequest {
            offset,
            limit: ALERTS_KEPT as u64,
            ..Default::default()
        })
        .await?
        .into_inner();
    page.total = first.total.or(page.total);
    Ok(page)
}

/// The summary's host counts: one `ListHosts` per filter, a single host each.
async fn host_counts(
    client: &mut ScribeClient<Channel>,
    timeout: Duration,
) -> Result<HostCounts, tonic::Status> {
    let count = |filter: &'static str| {
        let mut client = client.clone();
        async move {
            timed(
                timeout,
                client.list_hosts(pb::ListHostsRequest {
                    limit: 1,
                    filter: filter.into(),
                    ..Default::default()
                }),
            )
            .await
            .map(|p| p.total.unwrap_or(p.items.len() as u64))
        }
    };
    Ok(HostCounts {
        total: count("all").await?,
        new: count("new").await?,
        plaintext: count("plaintext").await?,
        unresolved: count("unresolved").await?,
    })
}
