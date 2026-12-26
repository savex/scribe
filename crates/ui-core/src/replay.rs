//! A `Ui` fed from fixed API data without a socket: what a driver would report for a daemon in
//! that state. Used to check the view models of the mock scenarios, to draw the TUI's expected
//! screens and (phase 16 step 7) to generate the desktop app's view-model fixtures.

use std::path::Path;
use std::time::{Duration, SystemTime};

use scribe_api::pb;

use crate::conn::{ConnState, OpenError};
use crate::data::{Event, HostCounts};
use crate::driver::Request;
use crate::ui::Ui;

/// The socket the replayed connection names.
pub const SOCKET: &str = "/var/run/scribe/api.sock";

/// A daemon's state as the API reports it (a mock scenario's content).
#[derive(Debug, Clone, Default)]
pub struct Daemon {
    pub status: pb::Status,
    pub hosts: Vec<pb::Host>,
    /// Newest first or not: they are listed as given.
    pub alerts: Vec<pb::Alert>,
    pub processes: Vec<pb::Process>,
    pub config: pb::ConfigReply,
    /// `GetConfigFile`'s answer; `CheckConfig` is answered against it as `MockApiServer` does.
    pub config_file: pb::ConfigFile,
    /// `ListInterfaces`' answer.
    pub interfaces: pb::InterfaceList,
    /// `GetStorage`'s answer.
    pub storage: pb::StorageInfo,
    /// Hourly counters per host: what an empty host (every host added up, the Overview) is
    /// answered from. A named host's chart is made up (one connection more each hour back), as
    /// the TUI's expected screens were drawn with.
    pub host_hours: Vec<pb::HostHours>,
    /// Hourly counters per program, by path.
    pub process_hours: Vec<pb::HostHours>,
    /// Live frames by `<module>` or `<module>/<view>` (as the mock scenarios hold them): a
    /// `Watch` is answered with every frame of its view (else of its module), in order, and
    /// stays open.
    pub live: Vec<(String, pb::LiveFrame)>,
    /// Stored metric samples as (name, point), oldest first (the quality columns).
    pub metrics: Vec<(String, pb::MetricPoint)>,
    /// `ListCaptures`' answer.
    pub captures: Vec<pb::Capture>,
    /// `false`: nothing answers on the socket.
    pub reachable: bool,
}

impl Daemon {
    /// A page of hosts for `r`, sorted as scribed sorts and filtered by name, program and filter
    /// as `MockApiServer` filters them.
    pub fn hosts_page(&self, r: &pb::ListHostsRequest) -> pb::HostPage {
        let mut hosts = self.hosts.clone();
        // As `MockApiServer` filters: the name search, the program, the filter switch.
        let alerted = |h: &pb::Host| {
            self.alerts.iter().any(|a| {
                a.host.as_deref() == Some(h.name.as_str())
                    || (a.host.is_none()
                        && a.dst.rsplit_once(':').map(|(ip, _)| ip) == Some(h.name.as_str()))
            })
        };
        hosts.retain(|h| {
            h.name.contains(&r.name_contains)
                && (r.process.is_empty() || h.processes.contains(&r.process))
                && (r.conn_type.is_empty() || h.types.iter().any(|t| t.conn_type == r.conn_type))
                && match r.filter.as_str() {
                    "new" => !h.on_list,
                    "plaintext" => h.plaintext_seen,
                    "unresolved" => h.unresolved,
                    "alerted" => alerted(h),
                    _ => true,
                }
        });
        hosts.sort_by(|a, b| {
            let by = match r.sort.as_str() {
                "last_seen" => b.last_seen_ms.cmp(&a.last_seen_ms),
                "connections" => b.conn_count.cmp(&a.conn_count),
                "sent" => b.bytes_out.cmp(&a.bytes_out),
                _ => std::cmp::Ordering::Equal,
            };
            by.then_with(|| a.name.cmp(&b.name))
        });
        let total = hosts.len() as u64;
        let limit = if r.limit == 0 { u64::MAX } else { r.limit };
        pb::HostPage {
            items: hosts
                .into_iter()
                .skip(r.offset as usize)
                .take(limit as usize)
                .collect(),
            total: Some(total),
        }
    }

    /// Answers the reads `requests` asks for, and those their answers ask for, as a driver
    /// would; `now` is the time hourly counters end at. Control calls are not answered.
    pub fn serve(&self, ui: &mut Ui, mut requests: Vec<Request>, now: SystemTime) {
        let now_ms = epoch_ms(now);
        while let Some(r) = requests.pop() {
            let more = match r {
                Request::Hosts(r) => {
                    let page = self.hosts_page(&r);
                    ui.event(Event::Hosts(r, page))
                }
                Request::Processes(_) => ui.event(Event::Processes(pb::ProcessPage {
                    total: Some(self.processes.len() as u64),
                    items: self.processes.clone(),
                })),
                Request::HostHours(r) if r.host.is_empty() => {
                    ui.event(Event::HostHours(self.all_hours(r.since_ms)))
                }
                Request::RowHours(r) => {
                    let answer = self.row_hours(&r);
                    ui.event(Event::RowHours(r, Some(answer)))
                }
                Request::Busiest => {
                    ui.event(Event::Busiest(self.hosts_page(&pb::ListHostsRequest {
                        sort: "connections".into(),
                        limit: crate::driver::BUSIEST,
                        ..Default::default()
                    })))
                }
                Request::HostHours(r) => ui.event(Event::HostHours(pb::HostHours {
                    items: (0..24)
                        .map(|h| pb::HostHour {
                            hour_ms: now_ms - h * 3_600_000,
                            conn_count: h as u64,
                            ..Default::default()
                        })
                        .collect(),
                    host: r.host,
                })),
                Request::Config => ui.event(Event::Config(self.config.clone())),
                Request::ConfigFile => ui.event(Event::ConfigFile(self.config_file.clone())),
                Request::CheckConfig { toml, fingerprint } => {
                    let check = scribe_api::config_file::offline_check(
                        &self.config_file,
                        &toml,
                        &fingerprint,
                    );
                    ui.event(Event::ConfigCheck(toml, check))
                }
                Request::Interfaces => ui.event(Event::Interfaces(self.interfaces.clone())),
                Request::Storage => ui.event(Event::Storage(Box::new(self.storage.clone()))),
                Request::Watch(Some(w)) => {
                    let mut more = Vec::new();
                    for frame in self.frames(&w) {
                        more.extend(ui.event(Event::Frame(Box::new(frame))));
                    }
                    more
                }
                Request::Captures(_) => ui.event(Event::Captures(pb::CaptureList {
                    items: self.captures.clone(),
                })),
                Request::Quality => {
                    let points = |name: &str, stat: &str| -> Vec<pb::MetricPoint> {
                        self.metrics
                            .iter()
                            .filter(|(n, p)| {
                                n == name && p.labels.get("stat").map(String::as_str) == Some(stat)
                            })
                            .map(|(_, p)| p.clone())
                            .collect()
                    };
                    use crate::kperf::{Quality, CONNECT_RTT, RETRANS, SRTT};
                    ui.event(Event::Quality(Box::new(Quality::from_points(
                        &points(SRTT, "p50"),
                        &points(CONNECT_RTT, "p50"),
                        &points(RETRANS, "count"),
                    ))))
                }
                _ => vec![],
            };
            requests.extend(more);
        }
    }

    /// The frames a live view `w` gets: those of its one view, else its module's.
    pub fn frames(&self, w: &pb::WatchModuleRequest) -> Vec<pb::LiveFrame> {
        let of = |key: &str| -> Vec<pb::LiveFrame> {
            self.live
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, f)| f.clone())
                .collect()
        };
        let mut frames = match w.views.as_slice() {
            // `interval` adds to a section's values: the recorded frames have them.
            [view] | [view, _] => of(&format!("{}/{view}", w.module)),
            _ => vec![],
        };
        if frames.is_empty() {
            frames = of(&w.module);
        }
        frames
    }

    /// `ListRowHours`' answer: the names asked for that have hours from `since_ms`'s on.
    pub fn row_hours(&self, r: &pb::ListRowHoursRequest) -> pb::RowHours {
        let from = r
            .since_ms
            .map_or(i64::MIN, |ms| ms - ms.rem_euclid(3_600_000));
        let of = if r.kind == crate::data::PROGRAMS {
            &self.process_hours
        } else {
            &self.host_hours
        };
        let mut items: Vec<pb::HostHours> = of
            .iter()
            .filter(|h| r.names.contains(&h.host))
            .cloned()
            .collect();
        for h in &mut items {
            h.items.retain(|b| b.hour_ms >= from);
        }
        items.retain(|h| !h.items.is_empty());
        items.sort_by(|a, b| a.host.cmp(&b.host));
        pb::RowHours { items }
    }

    /// Every host's hours added up per hour from the hour holding `since_ms` on.
    pub fn all_hours(&self, since_ms: Option<i64>) -> pb::HostHours {
        let from = since_ms.map_or(i64::MIN, |ms| ms - ms.rem_euclid(3_600_000));
        let mut items: Vec<pb::HostHour> = Vec::new();
        for b in self.host_hours.iter().flat_map(|h| &h.items) {
            if b.hour_ms < from {
                continue;
            }
            match items.iter_mut().find(|x| x.hour_ms == b.hour_ms) {
                Some(x) => {
                    x.conn_count += b.conn_count;
                    x.req_count += b.req_count;
                    x.bytes_out += b.bytes_out;
                }
                None => items.push(*b),
            }
        }
        items.sort_by_key(|b| b.hour_ms);
        pb::HostHours {
            host: String::new(),
            items,
        }
    }

    /// Connects `ui` as the driver would at `now`: the connection, the status, the alerts and
    /// the host counts (or the state that stops a connection).
    pub fn connect(&self, ui: &mut Ui, now: SystemTime) {
        let socket = Path::new(SOCKET);
        if !self.reachable {
            ui.event(Event::Conn(
                OpenError::Unreachable("connection refused".into())
                    .state(socket, Duration::from_secs(2)),
            ));
            return;
        }
        if self.status.api_version != scribe_api::API_VERSION {
            ui.event(Event::Conn(
                OpenError::VersionMismatch {
                    daemon_version: self.status.daemon_version.clone(),
                    daemon_api: self.status.api_version,
                }
                .state(socket, Duration::from_secs(5)),
            ));
            return;
        }
        let reads = ui.start();
        self.serve(ui, reads, now);
        let reads = ui.event(Event::Conn(ConnState::Connected {
            socket: SOCKET.to_owned(),
        }));
        self.serve(ui, reads, now);
        let reads = ui.event(Event::Status(Box::new(self.status.clone()), now));
        self.serve(ui, reads, now);
        ui.event(Event::Alerts(pb::AlertPage {
            total: Some(self.alerts.len() as u64),
            items: self.alerts.clone(),
        }));
        let hosts = &self.hosts;
        ui.event(Event::HostCounts(HostCounts {
            total: hosts.len() as u64,
            new: hosts.iter().filter(|h| !h.on_list).count() as u64,
            plaintext: hosts.iter().filter(|h| h.plaintext_seen).count() as u64,
            unresolved: hosts.iter().filter(|h| h.unresolved).count() as u64,
        }));
    }
}

fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}
