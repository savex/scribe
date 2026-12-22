//! The kperf page (ui-spec 5, phase 16 step 6; kperf-spec 12): the section list beside the
//! summary, a section's live view, captures; and kperf's stored connection times for the
//! *quality* column set of the host and program lists (ui-spec 2.6 item 10).
//!
//! The page follows one live view at a time (`WatchModule`): `summary` while the summary row is
//! selected, else the selected section, stepping at the refresh interval. A section that is
//! `off` is not opened. Section modes come from the module's details (`details_json.sections`).

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use scribe_api::pb;
use serde::Serialize;

use crate::data::Model;
use crate::format;
use crate::view::{Condition, UNKNOWN};

/// The module's id.
pub const MODULE: &str = "kperf";
/// The live view and capture name of the summary.
pub const SUMMARY_VIEW: &str = "summary";
/// kperf's per-host metrics the quality columns read (kperf-spec 2.2).
pub const SRTT: &str = "kperf.srtt_ms";
pub const CONNECT_RTT: &str = "kperf.connect_rtt_ms";
pub const RETRANS: &str = "kperf.retrans";
/// Values a section row's trend keeps (one per frame).
pub const TREND: usize = 16;
/// The quality columns read kperf's times again at most this often (kperf stores them once an
/// interval, 60 s by default).
pub const QUALITY_EVERY: Duration = Duration::from_secs(30);
/// The captures list is read again at most this often, unless one is running.
pub const CAPTURES_EVERY: Duration = Duration::from_secs(10);
/// Captures the page lists (the newest).
pub const CAPTURES_SHOWN: usize = 5;
/// A capture's step from the page's `c` switch.
pub const CAPTURE_STEP_MS: u32 = 1_000;
/// The note a summary frame names the sections that are off with (kperf step 11).
const OFF_NOTE: &str = "sections off: ";

/// The sections in the order kperf lists them, with their names on the page.
pub const SECTIONS: [(&str, &str); 8] = [
    ("cpu", "CPU"),
    ("sched", "Scheduler"),
    ("syscalls", "System calls"),
    ("fs", "File systems"),
    ("disk", "Disk"),
    ("net", "Network"),
    ("mem", "Memory"),
    ("tracepoints", "Tracepoints"),
];

/// A summary counter: its `counter` label, its name on the page and its unit.
type Counter = (&'static str, &'static str, &'static str);

/// Each section's summary counters (kperf-spec 12.4; the module's `summary::COUNTERS`, named as
/// `scribe kperf summary` names them).
pub const COUNTERS: [(&str, [Counter; 3]); 8] = [
    (
        "cpu",
        [
            ("cpu_pct", "CPU", "%"),
            ("ipc", "IPC", ""),
            ("cache_miss_pct", "cache misses", "%"),
        ],
    ),
    (
        "sched",
        [
            ("runq_p99_ms", "run queue p99", " ms"),
            ("ctx_switches", "switches", "/s"),
            ("execs", "execs", "/s"),
        ],
    ),
    (
        "syscalls",
        [
            ("syscalls", "calls", "/s"),
            ("top_syscall", "top", "/s"),
            ("error_pct", "errors", "%"),
        ],
    ),
    (
        "fs",
        [
            ("opens", "opens", "/s"),
            ("open_errors", "failed opens", "/s"),
            ("dirty_mb", "dirty", " MB"),
        ],
    ),
    (
        "disk",
        [
            ("iops", "IOPS", ""),
            ("mb", "throughput", " MB/s"),
            ("io_p99_ms", "I/O p99", " ms"),
        ],
    ),
    (
        "net",
        [
            ("retrans_pct", "retransmits", "%"),
            ("connect_p50_ms", "connect p50", " ms"),
            ("dns_p90_ms", "DNS p90", " ms"),
        ],
    ),
    (
        "mem",
        [
            ("available_mb", "available", " MB"),
            ("major_faults", "major faults", "/s"),
            ("pressure_pct", "pressure", "%"),
        ],
    ),
    (
        "tracepoints",
        [("top", "", "/s"), ("top", "", "/s"), ("top", "", "/s")],
    ),
];

// ------------------------------------------------------------------------------------ quality

/// One host's or program's connection times.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Times {
    /// Handshake (first SYN → SYN-ACK) p50 in ms.
    pub handshake: Option<f64>,
    /// Smoothed RTT p50 in ms (Linux).
    pub rtt: Option<f64>,
    /// Connections that retransmitted, summed over the hour's intervals.
    pub retrans: Option<f64>,
}

impl Times {
    pub fn handshake_text(&self) -> String {
        ms(self.handshake)
    }

    pub fn rtt_text(&self) -> String {
        ms(self.rtt)
    }

    pub fn retrans_text(&self) -> String {
        self.retrans.map_or(UNKNOWN.into(), format::value)
    }
}

fn ms(v: Option<f64>) -> String {
    v.map_or(UNKNOWN.into(), |v| format!("{} ms", format::value(v)))
}

/// kperf's stored times of the last hour, by host and program (`process` is empty unless
/// kperf's `by_process` is on): the newest p50 of each, the retransmits added up.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Quality {
    srtt: BTreeMap<(String, String), f64>,
    handshake: BTreeMap<(String, String), f64>,
    retrans: BTreeMap<(String, String), f64>,
}

impl Quality {
    /// From `QueryMetrics` answers (oldest first): later samples replace earlier ones. kperf's
    /// `(other)` row (the hosts past `top_hosts`) is left out.
    pub fn from_points(
        srtt: &[pb::MetricPoint],
        handshake: &[pb::MetricPoint],
        retrans: &[pb::MetricPoint],
    ) -> Self {
        let key = |p: &pb::MetricPoint| -> Option<(String, String)> {
            let host = p.labels.get("host").filter(|h| *h != "(other)")?;
            Some((
                host.clone(),
                p.labels.get("process").cloned().unwrap_or_default(),
            ))
        };
        let mut q = Quality::default();
        for (points, into) in [(srtt, &mut q.srtt), (handshake, &mut q.handshake)] {
            for p in points.iter().filter(|p| p.value.is_finite()) {
                if let Some(k) = key(p) {
                    into.insert(k, p.value);
                }
            }
        }
        for p in retrans.iter().filter(|p| p.value.is_finite()) {
            if let Some(k) = key(p) {
                *q.retrans.entry(k).or_default() += p.value;
            }
        }
        q
    }

    /// Whether kperf named programs (its `by_process` is on).
    pub fn by_process(&self) -> bool {
        [&self.srtt, &self.handshake, &self.retrans]
            .into_iter()
            .flat_map(|m| m.keys())
            .any(|(_, p)| !p.is_empty())
    }

    pub fn is_empty(&self) -> bool {
        self.srtt.is_empty() && self.handshake.is_empty() && self.retrans.is_empty()
    }

    /// A host's times over every program (the middle of the programs' values).
    pub fn host(&self, host: &str) -> Times {
        self.times(|h, _| h == host)
    }

    /// The times of several hosts (a domain's).
    pub fn hosts(&self, hosts: &[String]) -> Times {
        self.times(|h, _| hosts.iter().any(|m| m == h))
    }

    /// A program's times over its hosts; nothing unless kperf names programs.
    pub fn program(&self, path: &str) -> Times {
        self.times(|_, p| p == path)
    }

    /// A host's times for one program; the host's over every program when kperf names none.
    pub fn pair(&self, host: &str, path: &str) -> Times {
        if self.by_process() {
            self.times(|h, p| h == host && p == path)
        } else {
            self.host(host)
        }
    }

    fn times(&self, pick: impl Fn(&str, &str) -> bool) -> Times {
        let values = |m: &BTreeMap<(String, String), f64>| -> Vec<f64> {
            m.iter()
                .filter(|((h, p), _)| pick(h, p))
                .map(|(_, v)| *v)
                .collect()
        };
        let retrans = values(&self.retrans);
        Times {
            handshake: median(values(&self.handshake)),
            rtt: median(values(&self.srtt)),
            retrans: (!retrans.is_empty()).then(|| retrans.iter().sum()),
        }
    }
}

/// The middle value (the mean of the two middle ones for an even count).
fn median(mut values: Vec<f64>) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    Some(if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    })
}

// -------------------------------------------------------------------------------- page state

/// What the kperf page keeps between frames.
#[derive(Debug, Clone, Default)]
pub struct Kperf {
    /// 0: the summary; 1–8: a section of [`SECTIONS`].
    pub selected: usize,
    /// The live view asked of the driver (`None`: none followed).
    pub watching: Option<pb::WatchModuleRequest>,
    /// The latest summary frame, kept while a section is open.
    summary: Option<pb::LiveFrame>,
    /// The latest frame of the open section, by section.
    section: Option<(String, pb::LiveFrame)>,
    /// Why the live view failed or couldn't open.
    pub error: Option<String>,
    /// The open section's values per series, oldest first (its trend lines).
    history: BTreeMap<String, VecDeque<f64>>,
}

impl Kperf {
    /// Rows of the section list: the summary, then the sections.
    pub const ROWS: usize = SECTIONS.len() + 1;

    /// The view the selected row shows: `summary` or a section.
    pub fn view(&self) -> &'static str {
        match self.selected {
            0 => SUMMARY_VIEW,
            i => SECTIONS[(i - 1).min(SECTIONS.len() - 1)].0,
        }
    }

    /// The live view to follow at step `every`: none for a section that is off.
    pub fn request(
        &self,
        every: Duration,
        modes: &BTreeMap<String, String>,
    ) -> Option<pb::WatchModuleRequest> {
        let view = self.view();
        if view != SUMMARY_VIEW && modes.get(view).is_some_and(|m| m == "off") {
            return None;
        }
        Some(pb::WatchModuleRequest {
            module: MODULE.into(),
            views: vec![view.into()],
            every_ms: every.as_millis().clamp(250, 10_000) as u32,
        })
    }

    /// Selects row `row` (clamped); true when it changed.
    pub fn select(&mut self, row: usize) -> bool {
        let row = row.min(Self::ROWS - 1);
        if row == self.selected {
            return false;
        }
        self.selected = row;
        self.error = None;
        true
    }

    /// Takes a frame of the view being followed.
    pub fn frame(&mut self, frame: pb::LiveFrame) {
        let Some(view) = self
            .watching
            .as_ref()
            .and_then(|w| w.views.first().cloned())
        else {
            return;
        };
        self.error = None;
        if view == SUMMARY_VIEW {
            self.summary = Some(frame);
            return;
        }
        if self.section.as_ref().is_none_or(|(v, _)| *v != view) {
            self.history.clear();
        }
        for s in &frame.samples {
            let h = self.history.entry(series_key(s)).or_default();
            h.push_back(s.value);
            while h.len() > TREND {
                h.pop_front();
            }
        }
        self.section = Some((view, frame));
    }

    /// The live view ended (`why` when it failed): followed again at the next refresh.
    pub fn ended(&mut self, why: Option<String>) {
        self.watching = None;
        if why.is_some() {
            self.error = why;
        }
    }
}

/// A series' key: its name and labels.
fn series_key(s: &pb::LiveSample) -> String {
    format!("{} {}", s.name, labels_text(&s.labels))
}

/// Labels as `k=v,k=v` (sorted); empty for none.
fn labels_text(labels: &std::collections::HashMap<String, String>) -> String {
    let sorted: BTreeMap<&String, &String> = labels.iter().collect();
    sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The module's details (`details_json`), or null.
fn details(module: Option<&pb::Module>) -> serde_json::Value {
    module
        .and_then(|m| serde_json::from_str(&m.details_json).ok())
        .unwrap_or_default()
}

/// Each section's mode (`off`, `demand`, `log`) from the module's details.
pub fn modes(module: Option<&pb::Module>) -> BTreeMap<String, String> {
    details(module)["sections"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

/// A step or window in milliseconds: `250ms`, `1s`, `2.5s`, `10m`, `1h`.
pub fn step_text(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if !ms.is_multiple_of(1000) {
        format!("{}s", ms as f64 / 1000.0)
    } else if ms.is_multiple_of(3_600_000) {
        format!("{}h", ms / 3_600_000)
    } else if ms >= 60_000 && ms.is_multiple_of(60_000) {
        format!("{}m", ms / 60_000)
    } else {
        format!("{}s", ms / 1000)
    }
}

// -------------------------------------------------------------------------------- view models

/// The kperf page.
#[derive(Debug, Clone, Serialize)]
pub struct KperfPage {
    /// The module is reported and enabled.
    pub found: bool,
    pub version: u32,
    pub state: String,
    pub health: String,
    pub failed: bool,
    /// `interval 60s · summary logged · times by host and program`.
    pub facts: String,
    /// The running capture, in words; `None` when none runs.
    pub capture: Option<String>,
    /// The summary row, then a row per section, each with its summary counters.
    pub sections: Vec<KperfSection>,
    pub selected: usize,
    /// What the selected row shows beside the list.
    pub panel: KperfPanel,
    pub conditions: Vec<Condition>,
    /// The newest captures, the running one first.
    pub captures: Vec<CaptureRow>,
    /// What the page says when the module isn't there, or the keys.
    pub hint: String,
    /// Built into this scribed (on or off).
    pub built: bool,
    /// On: in `[modules] enabled`.
    pub enabled: bool,
    /// What the module is for (its manifest).
    pub description: String,
}

/// A row of the section list.
#[derive(Debug, Clone, Serialize)]
pub struct KperfSection {
    pub index: u64,
    /// `summary` or the section's name in the config.
    pub id: String,
    pub label: String,
    /// `log`, `demand`, `off`; `—` when not reported; empty for the summary row.
    pub mode: String,
    /// What the mode means on the list: `log`, `live`, `off`.
    pub tag: String,
    pub selected: bool,
    /// The section's summary counters (from the summary view); empty when off.
    pub counters: Vec<KperfCounter>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KperfCounter {
    pub label: String,
    /// `22.4%`, `read 5,200/s`; `—` when it has no value (no source here, nothing yet).
    pub value: String,
    pub missing: bool,
}

/// The panel beside the list: the summary, or a section's live view.
#[derive(Debug, Clone, Serialize)]
pub struct KperfPanel {
    pub summary: bool,
    pub title: String,
    /// What the mode means: `logged every 60s · live while open`, …
    pub how: String,
    /// A section's series: one row each, sorted by metric and labels.
    pub rows: Vec<KperfRow>,
    /// The frame's notes (what is missing and why).
    pub notes: Vec<String>,
    /// What an empty panel says: off, waiting, an error.
    pub empty: Option<String>,
    /// When the frame shown was made (UTC clock), empty before one came.
    pub at: String,
}

/// One series of a section's live view.
#[derive(Debug, Clone, Serialize)]
pub struct KperfRow {
    /// The metric without `kperf.`.
    pub metric: String,
    /// `iface=eth0`, `host=api.example.com,stat=p50`; empty for none.
    pub labels: String,
    pub value: String,
    /// The last [`TREND`] frames as a sparkline, and their values scaled to 0–1000.
    pub trend: String,
    pub trend_values: Vec<u64>,
}

/// A capture of the list.
#[derive(Debug, Clone, Serialize)]
pub struct CaptureRow {
    pub id: String,
    /// `running`, `done`, `stopped (…)`, …
    pub state: String,
    pub running: bool,
    pub sections: String,
    pub step: String,
    pub window: String,
    pub started: String,
    pub rows: String,
}

fn mode_tag(mode: &str) -> &'static str {
    match mode {
        "log" => "log",
        "demand" => "live",
        "off" => "off",
        _ => UNKNOWN,
    }
}

/// `summary`, `net`, or `net, sched`.
fn views_text(views: &[String]) -> String {
    if views.is_empty() {
        "every section that isn't off".into()
    } else {
        views.join(", ")
    }
}

fn capture_row(c: &pb::Capture, now_ms: i64) -> CaptureRow {
    let running = c.state == "running";
    CaptureRow {
        id: c.id.clone(),
        state: if c.detail.is_empty() || running {
            c.state.clone()
        } else {
            format!("{} ({})", c.state, c.detail)
        },
        running,
        sections: if c.views.is_empty() {
            "all".into()
        } else {
            c.views.join(",")
        },
        step: step_text(u64::from(c.every_ms)),
        window: step_text(c.for_ms),
        started: format::age_ms(now_ms, c.started_ms),
        rows: format::number(c.rows),
    }
}

/// The running capture in words.
fn capture_text(c: &pb::Capture, now_ms: i64) -> String {
    let mut text = format!(
        "capturing {} every {} for {}",
        views_text(&c.views),
        step_text(u64::from(c.every_ms)),
        step_text(c.for_ms)
    );
    let left = c.started_ms + c.for_ms as i64 - now_ms;
    if left > 0 && left <= c.for_ms as i64 {
        text.push_str(&format!(
            ", {} left",
            step_text((left as u64).div_ceil(1000) * 1000)
        ));
    }
    if c.rows > 0 {
        text.push_str(&format!(" · {} rows", format::number(c.rows)));
    }
    text
}

/// A summary frame's counters for `section`, by counter: (name label, value), largest first.
fn summary_values<'a>(
    frame: &'a pb::LiveFrame,
    section: &str,
    counter: &str,
) -> Vec<(Option<&'a str>, f64)> {
    let mut found: Vec<(Option<&str>, f64)> = frame
        .samples
        .iter()
        .filter(|s| {
            s.labels.get("section").map(String::as_str) == Some(section)
                && s.labels.get("counter").map(String::as_str) == Some(counter)
                && s.value.is_finite()
        })
        .map(|s| (s.labels.get("name").map(String::as_str), s.value))
        .collect();
    found.sort_by(|a, b| b.1.total_cmp(&a.1));
    found
}

/// A section's summary counters from the summary frame (`scribe kperf summary`'s cells).
fn counters(section: &str, frame: Option<&pb::LiveFrame>) -> Vec<KperfCounter> {
    let Some((_, list)) = COUNTERS.iter().find(|(s, _)| *s == section) else {
        return vec![];
    };
    let missing = |label: &str| KperfCounter {
        label: label.to_owned(),
        value: UNKNOWN.into(),
        missing: true,
    };
    let Some(frame) = frame else {
        return list.iter().map(|(_, label, _)| missing(label)).collect();
    };
    if section == "tracepoints" {
        let top = summary_values(frame, section, "top");
        if top.is_empty() {
            return vec![missing("")];
        }
        return top
            .iter()
            .take(3)
            .map(|(name, v)| KperfCounter {
                label: name.unwrap_or("?").to_owned(),
                value: format!("{}/s", format::value(*v)),
                missing: false,
            })
            .collect();
    }
    list.iter()
        .map(
            |(counter, label, unit)| match summary_values(frame, section, counter).first() {
                Some((Some(name), v)) => KperfCounter {
                    label: (*label).to_owned(),
                    value: format!("{name} {}{unit}", format::value(*v)),
                    missing: false,
                },
                Some((None, v)) => KperfCounter {
                    label: (*label).to_owned(),
                    value: format!("{}{unit}", format::value(*v)),
                    missing: false,
                },
                None => missing(label),
            },
        )
        .collect()
}

/// A trend's values scaled to 0–1000 of their largest.
fn scaled(values: &VecDeque<f64>) -> Vec<u64> {
    let max = values.iter().copied().fold(0.0_f64, f64::max);
    if max <= 0.0 {
        return values.iter().map(|_| 0).collect();
    }
    values
        .iter()
        .map(|v| ((v.max(0.0) / max) * 1000.0).round() as u64)
        .collect()
}

/// The kperf page from the model and the page's state, at `now_ms`.
pub fn page(model: &Model, k: &Kperf, now_ms: i64) -> KperfPage {
    let module = model.module(MODULE);
    let enabled = module.is_some_and(|m| m.enabled);
    let details = details(module);
    let mut modes = modes(module);
    // A summary frame names the sections that are off (an older details without them).
    if let Some(note) = k
        .summary
        .as_ref()
        .and_then(|f| f.notes.iter().find_map(|n| n.strip_prefix(OFF_NOTE)))
    {
        for s in note.split(", ") {
            modes.entry(s.to_owned()).or_insert_with(|| "off".into());
        }
    }
    let interval = details["interval_s"].as_u64();
    let mut facts = Vec::new();
    if let Some(s) = interval {
        facts.push(format!("interval {}", step_text(s * 1000)));
    }
    match details["summary"].as_str() {
        Some("log") => facts.push("summary logged".into()),
        Some("off") => facts.push("summary not logged".into()),
        _ => {}
    }
    match details["by_process"].as_bool() {
        Some(true) => facts.push("connection times by host and program".into()),
        Some(false) if details["hosts"].as_bool() == Some(true) => {
            facts.push("connection times by host".into())
        }
        _ => {}
    }
    if let Some(s) = details["capture_max_s"].as_u64() {
        facts.push(format!("captures up to {}", step_text(s * 1000)));
    }
    let captures: Vec<&pb::Capture> = model
        .captures
        .as_ref()
        .map(|l| l.items.iter().collect())
        .unwrap_or_default();
    let running = captures.iter().find(|c| c.state == "running");

    let mut sections = vec![KperfSection {
        index: 0,
        id: SUMMARY_VIEW.into(),
        label: "Summary".into(),
        mode: String::new(),
        tag: String::new(),
        selected: k.selected == 0,
        counters: vec![],
    }];
    for (i, (id, label)) in SECTIONS.iter().enumerate() {
        let mode = modes.get(*id).cloned().unwrap_or_else(|| UNKNOWN.into());
        sections.push(KperfSection {
            index: i as u64 + 1,
            id: (*id).into(),
            label: (*label).into(),
            tag: mode_tag(&mode).into(),
            selected: k.selected == i + 1,
            counters: if mode == "off" {
                vec![]
            } else {
                counters(id, k.summary.as_ref())
            },
            mode,
        });
    }

    let view = k.view();
    let running_module = model.module_running(MODULE);
    let not_running = module
        .filter(|_| !running_module)
        .map(|m| format!("kperf is {}: nothing to show live", m.state));
    let panel = if view == SUMMARY_VIEW {
        KperfPanel {
            summary: true,
            title: "Summary".into(),
            how: "up to three counters per section, live".into(),
            rows: vec![],
            notes: k
                .summary
                .as_ref()
                .map(|f| {
                    f.notes
                        .iter()
                        .filter(|n| !n.starts_with(OFF_NOTE))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            empty: not_running.or_else(|| k.error.clone()).or_else(|| {
                k.summary
                    .is_none()
                    .then(|| "waiting for the first frame…".to_owned())
            }),
            at: k
                .summary
                .as_ref()
                .map(|f| format::clock_utc(f.ts_ms))
                .unwrap_or_default(),
        }
    } else {
        let mode = modes.get(view).map(String::as_str).unwrap_or(UNKNOWN);
        let label = SECTIONS
            .iter()
            .find(|(id, _)| *id == view)
            .map_or(view, |(_, l)| l);
        let frame = k
            .section
            .as_ref()
            .filter(|(v, _)| v == view)
            .map(|(_, f)| f);
        let mut samples: Vec<&pb::LiveSample> = frame
            .map(|f| f.samples.iter().collect())
            .unwrap_or_default();
        samples.sort_by(|a, b| {
            (&a.name, labels_text(&a.labels)).cmp(&(&b.name, labels_text(&b.labels)))
        });
        let rows = samples
            .iter()
            .map(|s| {
                let values = k.history.get(&series_key(s)).cloned().unwrap_or_default();
                let trend_values = scaled(&values);
                KperfRow {
                    metric: s.name.strip_prefix("kperf.").unwrap_or(&s.name).to_owned(),
                    labels: labels_text(&s.labels),
                    value: format::value(s.value),
                    trend: if trend_values.len() > 1 {
                        format::sparkline(&trend_values)
                    } else {
                        String::new()
                    },
                    trend_values,
                }
            })
            .collect::<Vec<_>>();
        let how = match mode {
            "log" => match interval {
                Some(s) => format!("logged every {} · live while open", step_text(s * 1000)),
                None => "logged · live while open".into(),
            },
            "demand" => "live while open · nothing stored".into(),
            "off" => "off · nothing opened or stored".into(),
            _ => "mode not reported by this scribed".into(),
        };
        let empty = if mode == "off" {
            Some(format!(
                "{view} is off: nothing is opened or stored (o: how to turn it on)"
            ))
        } else {
            not_running.or_else(|| k.error.clone()).or_else(|| {
                if frame.is_none() {
                    Some("waiting for the first frame…".to_owned())
                } else if rows.is_empty() {
                    Some("no values in this frame (rates start with the second)".to_owned())
                } else {
                    None
                }
            })
        };
        KperfPanel {
            summary: false,
            title: (*label).to_owned(),
            how,
            rows,
            notes: frame.map(|f| f.notes.clone()).unwrap_or_default(),
            empty,
            at: frame
                .map(|f| format::clock_utc(f.ts_ms))
                .unwrap_or_default(),
        }
    };

    let hint = if module.is_none() {
        "kperf is not built into this scribed: a daemon built with the kperf feature".to_owned()
    } else if !enabled {
        "kperf is off: e or the switch turns it on (scribed restarts)".to_owned()
    } else if view == SUMMARY_VIEW {
        "j k section · c capture the summary every 1s · scribe kperf summary | live | capture"
            .to_owned()
    } else {
        format!("Esc summary · c capture {view} every 1s · o mode · scribe kperf live {view}")
    };
    KperfPage {
        found: enabled,
        version: module.map_or(0, |m| m.version),
        state: module.map_or_else(|| UNKNOWN.into(), |m| m.state.clone()),
        health: module.map_or_else(|| UNKNOWN.into(), |m| m.health.clone()),
        failed: module.is_some_and(|m| m.state == "failed"),
        facts: facts.join(" · "),
        capture: running.map(|c| capture_text(c, now_ms)),
        sections,
        selected: k.selected,
        panel,
        conditions: module
            .map(|m| {
                m.conditions
                    .iter()
                    .map(|c| Condition {
                        id: c.id.clone(),
                        detail: c.detail.clone(),
                        since: format::age_ms(now_ms, c.since_ms),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        captures: captures
            .iter()
            .take(CAPTURES_SHOWN)
            .map(|c| capture_row(c, now_ms))
            .collect(),
        hint,
        built: module.is_some(),
        enabled,
        description: module.map(|m| m.description.clone()).unwrap_or_default(),
    }
}
