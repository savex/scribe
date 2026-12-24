//! How the kperf page groups its values: the summary by the question a counter answers (*How
//! full?*, *How slow?*, *How busy?*, *Anything failing?*), a section's series by what they
//! measure, each group on a scale of its own kind (ui-spec 5). Positions on a scale are in
//! thousandths, so both interfaces only draw them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use scribe_api::pb;
use serde::Serialize;

use crate::format;
use crate::view::UNKNOWN;

/// How a group's items are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Shares of 0–100 %: a bar, a mark at the limit.
    Meters,
    /// Times on one logarithmic scale: a point, a mark at the limit.
    Times,
    /// Rates and other values: a trend line on a scale of its own.
    Rates,
    /// Errors: the bar is the share of the limit used.
    Errors,
    /// Values without a scale.
    Facts,
    /// Rows by interface, disk or host, a column per value.
    Table,
    /// Times by host, resolver or disk: a bar from the middle to p90 or p99, a line to the longest.
    Spans,
}

/// Values that belong together, on one kind of scale.
#[derive(Debug, Clone, Serialize)]
pub struct KperfGroup {
    pub id: String,
    pub title: String,
    /// The scale in words: `share, 0–100%`, `one scale, 1–1,000 ms`.
    pub note: String,
    pub kind: GroupKind,
    /// A table's or spans' header: what a row is, then a name per cell. Empty for the others.
    pub columns: Vec<String>,
    pub items: Vec<KperfItem>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct KperfItem {
    pub label: String,
    /// `22.4%`, `18 ms`; `—` when it has no value. Empty in tables and spans (see `cells`).
    pub value: String,
    pub cells: Vec<String>,
    pub missing: bool,
    /// Thousandths of the scale: a bar's or point's end, or where a span's bar ends.
    pub at: Option<u32>,
    /// Where a span's bar starts, and where its line to the longest time ends.
    pub from: Option<u32>,
    pub end: Option<u32>,
    /// The limit's mark on the scale, and in words (`limit 40%`).
    pub limit_at: Option<u32>,
    pub limit: String,
    pub over: bool,
    /// The last frames as a sparkline, and scaled to 0–1000 of the largest.
    pub trend: String,
    pub trend_values: Vec<u64>,
}

type History = BTreeMap<String, VecDeque<f64>>;
/// kperf's health limits in effect, by `<section>.<counter>` (its details' `limits`).
pub type Limits = BTreeMap<String, f64>;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Unit {
    Plain,
    Pct,
    /// 0–1, shown as a percentage.
    Ratio,
    PerS,
    BytesPerS,
    Mb,
    MbPerS,
    Ms,
    /// Microseconds, shown in milliseconds.
    Us,
}

impl Unit {
    fn text(self, v: f64) -> String {
        let n = |v: f64, unit: &str| format!("{}{unit}", format::value(v));
        match self {
            Unit::Plain => n(v, ""),
            Unit::Pct => n(v, "%"),
            Unit::Ratio => n(v * 100.0, "%"),
            Unit::PerS => n(v, "/s"),
            Unit::BytesPerS => format::bytes_rate(v),
            Unit::Mb => n(v, " MB"),
            Unit::MbPerS => n(v, " MB/s"),
            Unit::Ms => n(v, " ms"),
            Unit::Us => n(v / 1000.0, " ms"),
        }
    }
}

/// Thousandths of a scale's length.
const FULL: f64 = 1000.0;
/// The longest time on the time scales, in ms.
const LONGEST_MS: f64 = 1000.0;

fn share(v: f64, of: f64) -> u32 {
    if of <= 0.0 {
        return 0;
    }
    (v / of * FULL).clamp(0.0, FULL).round() as u32
}

/// Where `ms` lies on a logarithmic scale from `lowest` to [`LONGEST_MS`].
fn log_at(ms: f64, lowest: f64) -> u32 {
    let ms = ms.clamp(lowest, LONGEST_MS);
    share((ms / lowest).log10(), (LONGEST_MS / lowest).log10())
}

/// A trend's values scaled to 0–1000 of their largest.
fn scaled(values: &VecDeque<f64>) -> Vec<u64> {
    let max = values.iter().copied().fold(0.0_f64, f64::max);
    values
        .iter()
        .map(|v| share(v.max(0.0), max) as u64)
        .collect()
}

fn with_trend(mut item: KperfItem, values: Option<&VecDeque<f64>>) -> KperfItem {
    if let Some(values) = values {
        item.trend_values = scaled(values);
        if item.trend_values.len() > 1 {
            item.trend = format::sparkline(&item.trend_values);
        }
    }
    item
}

/// A value of a group of `kind`, with its place on the scale and its limit.
fn item(
    label: String,
    v: Option<f64>,
    unit: Unit,
    kind: GroupKind,
    limit: Option<f64>,
) -> KperfItem {
    let Some(v) = v.filter(|v| v.is_finite()) else {
        return KperfItem {
            label,
            value: UNKNOWN.into(),
            missing: true,
            ..KperfItem::default()
        };
    };
    let place = |v: f64| match kind {
        GroupKind::Meters => Some(share(
            if unit == Unit::Ratio { v * 100.0 } else { v },
            100.0,
        )),
        GroupKind::Times => Some(log_at(if unit == Unit::Us { v / 1000.0 } else { v }, 1.0)),
        GroupKind::Errors => limit.map(|l| share(v, l)),
        _ => None,
    };
    KperfItem {
        value: unit.text(v),
        at: place(v),
        limit_at: limit.and_then(place),
        limit: limit
            .map(|l| format!("limit {}", unit.text(l)))
            .unwrap_or_default(),
        over: limit.is_some_and(|l| v > l),
        label,
        ..KperfItem::default()
    }
}

// ------------------------------------------------------------------------------- the summary

/// A summary counter: section, `counter` label, name, unit.
type Counter = (&'static str, &'static str, &'static str, Unit);

/// The summary's groups: id, title, note, kind, counters.
type Question = (
    &'static str,
    &'static str,
    &'static str,
    GroupKind,
    &'static [Counter],
);

const QUESTIONS: [Question; 5] = [
    (
        "full",
        "How full?",
        "share, 0–100%",
        GroupKind::Meters,
        &[
            ("cpu", "cpu_pct", "CPU used", Unit::Pct),
            ("sched", "pressure_pct", "CPU pressure", Unit::Pct),
            ("mem", "pressure_pct", "Memory pressure", Unit::Pct),
            ("disk", "busy_pct", "Disk busy", Unit::Pct),
        ],
    ),
    (
        "slow",
        "How slow?",
        "one scale, 1–1,000 ms",
        GroupKind::Times,
        &[
            ("sched", "runq_p99_ms", "Run queue p99", Unit::Ms),
            ("disk", "io_p99_ms", "Disk I/O p99", Unit::Ms),
            ("net", "connect_p50_ms", "Connect p50", Unit::Ms),
            ("net", "dns_p90_ms", "DNS p90", Unit::Ms),
        ],
    ),
    (
        "busy",
        "How busy?",
        "each on its own scale",
        GroupKind::Rates,
        &[
            ("sched", "ctx_switches", "Switches", Unit::PerS),
            ("disk", "iops", "Disk IOPS", Unit::PerS),
            ("net", "bytes_in", "Network in", Unit::BytesPerS),
            ("net", "bytes_out", "Network out", Unit::BytesPerS),
            ("disk", "mb", "Disk traffic", Unit::MbPerS),
            ("syscalls", "syscalls", "System calls", Unit::PerS),
            ("syscalls", "top_syscall", "Top call", Unit::PerS),
            ("fs", "opens", "File opens", Unit::PerS),
            ("sched", "execs", "Execs", Unit::PerS),
            ("mem", "major_faults", "Major faults", Unit::PerS),
            ("tracepoints", "top", "", Unit::PerS),
        ],
    ),
    (
        "failing",
        "Anything failing?",
        "bar: share of the limit",
        GroupKind::Errors,
        &[
            ("net", "retrans_pct", "Retransmits", Unit::Pct),
            ("net", "if_errors", "Interface errors", Unit::PerS),
            ("net", "connect_fails", "Failed connects", Unit::PerS),
            ("net", "timeouts", "Timeouts", Unit::PerS),
            ("syscalls", "error_pct", "Failed calls", Unit::Pct),
            ("fs", "open_errors", "Failed opens", Unit::PerS),
        ],
    ),
    (
        "facts",
        "Also",
        "",
        GroupKind::Facts,
        &[
            ("cpu", "ipc", "IPC", Unit::Plain),
            ("cpu", "cache_miss_pct", "Cache misses", Unit::Pct),
            ("mem", "available_mb", "Memory available", Unit::Mb),
            ("fs", "dirty_mb", "Not yet written", Unit::Mb),
        ],
    ),
];

/// Counters a kperf from before the grouped summary doesn't send.
const ADDED: [(&str, &str); 6] = [
    ("sched", "pressure_pct"),
    ("disk", "busy_pct"),
    ("net", "bytes_in"),
    ("net", "bytes_out"),
    ("net", "if_errors"),
    ("net", "connect_fails"),
];

fn counter_of(s: &pb::LiveSample) -> (&str, &str) {
    let get = |k: &str| s.labels.get(k).map_or("", String::as_str);
    (get("section"), get("counter"))
}

/// The summary frame's counters by question. Sections in `off` are left out, and so are the
/// counters an older kperf doesn't know.
pub fn summary(
    frame: &pb::LiveFrame,
    off: &BTreeSet<String>,
    limits: &Limits,
    history: &History,
) -> Vec<KperfGroup> {
    let old = !frame.samples.iter().any(|s| ADDED.contains(&counter_of(s)));
    let mut groups = Vec::new();
    for (id, title, note, kind, counters) in QUESTIONS {
        let mut items = Vec::new();
        for (section, counter, name, unit) in counters {
            let known = !old || (!ADDED.contains(&(section, counter)) && *counter != "timeouts");
            if off.contains(*section) || !known {
                continue;
            }
            let mut found: Vec<&pb::LiveSample> = frame
                .samples
                .iter()
                .filter(|s| counter_of(s) == (*section, *counter))
                .collect();
            found.sort_by(|a, b| b.value.total_cmp(&a.value));
            let limit = limits.get(&format!("{section}.{counter}")).copied();
            if found.is_empty() {
                if !name.is_empty() {
                    items.push(item((*name).into(), None, *unit, kind, limit));
                }
                continue;
            }
            for s in found.iter().take(if name.is_empty() { 3 } else { 1 }) {
                let label = match (name.is_empty(), s.labels.get("name")) {
                    (true, Some(n)) => n.clone(),
                    (false, Some(n)) => format!("{name}: {n}"),
                    _ => (*name).to_owned(),
                };
                items.push(with_trend(
                    item(label, Some(s.value), *unit, kind, limit),
                    history.get(&super::kperf::series_key(s)),
                ));
            }
        }
        if !items.is_empty() {
            groups.push(KperfGroup {
                id: id.into(),
                title: title.into(),
                note: note.into(),
                kind,
                columns: vec![],
                items,
            });
        }
    }
    groups
}

// -------------------------------------------------------------------------------- a section

/// A metric's name on the page, its unit and the key of its limit.
type Named = (&'static str, &'static str, Unit, &'static str);

const NAMES: &[Named] = &[
    ("tcp_out_segs", "TCP segments out", Unit::PerS, ""),
    ("tcp_retrans_segs", "Retransmitted segments", Unit::PerS, ""),
    (
        "tcp_retrans_ratio",
        "Retransmits",
        Unit::Ratio,
        "net.retrans_pct",
    ),
    ("tcp_connect_fails", "Failed connects", Unit::PerS, ""),
    ("tcp_resets_out", "Resets sent", Unit::PerS, ""),
    ("tcp_timeouts", "Retransmit timeouts", Unit::PerS, ""),
    (
        "udp_rcvbuf_errors",
        "UDP receive buffer full",
        Unit::PerS,
        "",
    ),
    ("skb_drops", "Packets dropped", Unit::PerS, ""),
    ("retrans", "Retransmits", Unit::Plain, ""),
    ("load", "Load", Unit::Plain, ""),
    (
        "cpu_pressure",
        "CPU pressure",
        Unit::Pct,
        "sched.pressure_pct",
    ),
    ("cpu_util", "CPU used", Unit::Pct, ""),
    ("page_faults", "Page faults", Unit::PerS, ""),
    ("swap_in", "Swapped in", Unit::PerS, ""),
    ("swap_out", "Swapped out", Unit::PerS, ""),
    ("mem_pressure", "Memory pressure", Unit::Pct, ""),
    ("mem_available_mb", "Available", Unit::Mb, ""),
    ("dirty_mb", "Waiting to be written", Unit::Mb, ""),
    ("writeback_mb", "Being written", Unit::Mb, ""),
    ("ctx_switches", "Context switches", Unit::PerS, ""),
    ("cpu_migrations", "Moves between CPUs", Unit::PerS, ""),
    ("execs", "Programs started", Unit::PerS, ""),
    ("forks", "Processes forked", Unit::PerS, ""),
    ("signals", "Signals", Unit::PerS, ""),
    ("ipc", "Instructions per cycle", Unit::Plain, ""),
    ("cache_miss_ratio", "Cache misses", Unit::Ratio, ""),
    ("branch_miss_ratio", "Branch misses", Unit::Ratio, ""),
    (
        "stalled_frontend_ratio",
        "Stalled, front end",
        Unit::Ratio,
        "",
    ),
    (
        "stalled_backend_ratio",
        "Stalled, back end",
        Unit::Ratio,
        "",
    ),
    ("self_task_clock_ms", "CPU time per second", Unit::Ms, ""),
    ("self_ctx_switches", "Context switches", Unit::PerS, ""),
    ("self_page_faults", "Page faults", Unit::PerS, ""),
    ("cgroup_cpu_ms", "CPU time per second", Unit::Ms, ""),
    ("cgroup_ctx_switches", "Context switches", Unit::PerS, ""),
    ("cgroup_ipc", "Instructions per cycle", Unit::Plain, ""),
    ("syscalls", "System calls", Unit::PerS, ""),
    ("syscall_error_ratio", "Failed calls", Unit::Ratio, ""),
    ("opens", "File opens", Unit::PerS, ""),
    ("open_errors", "Failed opens", Unit::PerS, ""),
    ("tracepoint", "Tracepoint", Unit::PerS, ""),
];

/// What a group takes from a section's samples.
enum Take {
    /// These metrics, one item each (and one per remaining label set).
    Values(GroupKind, &'static [&'static str]),
    /// One metric split by a label, largest first.
    By(&'static str, &'static str),
    /// A row per value of a label; a column per metric (and `dir`).
    Table(&'static str, &'static [Col]),
    /// A metric's `stat` values per remaining label set: metric, unit, the scale's lowest ms,
    /// what a row is, the key of the limit on its p90 or p99.
    Spans(&'static str, Unit, f64, &'static str, &'static str),
    /// A cumulative histogram (`le`): the share of each range; the unit of `le`.
    Spread(&'static str, &'static str),
    /// Errors and drops per interface added up, against their limit.
    InterfaceErrors,
}

/// Metric, `dir` label (empty: none), header, unit.
type Col = (&'static str, &'static str, &'static str, Unit);
type Spec = (&'static str, &'static str, &'static str, &'static [Take]);

const NET: &[Spec] = &[
    (
        "traffic",
        "Traffic per interface",
        "",
        &[Take::Table(
            "iface",
            &[
                ("if_bytes_in", "", "in", Unit::BytesPerS),
                ("if_bytes_out", "", "out", Unit::BytesPerS),
            ],
        )],
    ),
    (
        "errors",
        "Errors",
        "bar: share of the limit",
        &[
            Take::Values(GroupKind::Errors, &["tcp_retrans_ratio"]),
            Take::InterfaceErrors,
            Take::Values(
                GroupKind::Errors,
                &[
                    "tcp_connect_fails",
                    "tcp_timeouts",
                    "tcp_resets_out",
                    "udp_rcvbuf_errors",
                    "skb_drops",
                ],
            ),
        ],
    ),
    (
        "connect",
        "Connection times by host",
        "1–1,000 ms",
        &[Take::Spans("connect_rtt_ms", Unit::Ms, 1.0, "host", "")],
    ),
    (
        "dns",
        "DNS by resolver",
        "1–1,000 ms",
        &[Take::Spans(
            "dns_ms",
            Unit::Ms,
            1.0,
            "resolver",
            "net.dns_p90_ms",
        )],
    ),
    (
        "srtt",
        "Round trips by host",
        "1–1,000 ms",
        &[Take::Spans("srtt_ms", Unit::Ms, 1.0, "host", "")],
    ),
    (
        "retrans",
        "Retransmits by host",
        "in the last interval",
        &[Take::By("retrans", "host")],
    ),
    (
        "segments",
        "Segments",
        "",
        &[Take::Values(
            GroupKind::Rates,
            &["tcp_out_segs", "tcp_retrans_segs"],
        )],
    ),
    (
        "if_errors",
        "Errors per interface",
        "",
        &[Take::Table(
            "iface",
            &[
                ("if_errors", "in", "errors in", Unit::PerS),
                ("if_errors", "out", "errors out", Unit::PerS),
                ("if_drops", "in", "drops in", Unit::PerS),
                ("if_drops", "out", "drops out", Unit::PerS),
            ],
        )],
    ),
    (
        "drops",
        "Packets dropped, by reason",
        "",
        &[Take::By("skb_drops", "reason")],
    ),
];

const CPU: &[Spec] = &[
    (
        "use",
        "How full?",
        "share, 0–100%",
        &[Take::Values(GroupKind::Meters, &["cpu_util"])],
    ),
    (
        "efficiency",
        "Work per cycle",
        "",
        &[
            Take::Values(GroupKind::Rates, &["ipc"]),
            Take::Values(
                GroupKind::Rates,
                &[
                    "cache_miss_ratio",
                    "branch_miss_ratio",
                    "stalled_frontend_ratio",
                    "stalled_backend_ratio",
                ],
            ),
        ],
    ),
    (
        "self",
        "scribed itself",
        "",
        &[Take::Values(
            GroupKind::Rates,
            &[
                "self_task_clock_ms",
                "self_ctx_switches",
                "self_page_faults",
            ],
        )],
    ),
    (
        "cgroups",
        "By cgroup",
        "",
        &[Take::Table(
            "cgroup",
            &[
                ("cgroup_cpu_ms", "", "CPU ms/s", Unit::Plain),
                ("cgroup_ctx_switches", "", "switches", Unit::PerS),
                ("cgroup_ipc", "", "IPC", Unit::Plain),
            ],
        )],
    ),
];

const SCHED: &[Spec] = &[
    (
        "pressure",
        "How full?",
        "share, 0–100%",
        &[Take::Values(GroupKind::Meters, &["cpu_pressure"])],
    ),
    (
        "wait",
        "Waiting for a CPU",
        "0.1–1,000 ms",
        &[Take::Spans(
            "runq_latency_us",
            Unit::Us,
            0.1,
            "queue",
            "sched.runq_p99_ms",
        )],
    ),
    (
        "work",
        "Load and switches",
        "each on its own scale",
        &[Take::Values(
            GroupKind::Rates,
            &["load", "ctx_switches", "cpu_migrations"],
        )],
    ),
    (
        "programs",
        "Processes",
        "each on its own scale",
        &[Take::Values(
            GroupKind::Rates,
            &["execs", "forks", "signals"],
        )],
    ),
    (
        "spread",
        "How long the waits were",
        "share of the waits",
        &[Take::Spread("runq_latency_us", "µs")],
    ),
];

const SYSCALLS: &[Spec] = &[
    (
        "all",
        "All calls",
        "",
        &[Take::Values(
            GroupKind::Rates,
            &["syscalls", "syscall_error_ratio"],
        )],
    ),
    (
        "calls",
        "Busiest calls",
        "",
        &[Take::By("syscalls", "syscall")],
    ),
    (
        "programs",
        "Busiest programs",
        "",
        &[Take::By("syscalls", "program")],
    ),
];

const FS: &[Spec] = &[
    (
        "opens",
        "Opens",
        "",
        &[Take::Values(GroupKind::Rates, &["opens", "open_errors"])],
    ),
    (
        "cache",
        "Not on the disk yet",
        "",
        &[Take::Values(
            GroupKind::Rates,
            &["dirty_mb", "writeback_mb"],
        )],
    ),
    (
        "programs",
        "Opens by program",
        "",
        &[Take::By("opens", "program")],
    ),
];

const DISK: &[Spec] = &[
    (
        "disks",
        "Traffic per disk",
        "",
        &[Take::Table(
            "disk",
            &[
                ("disk_iops", "read", "reads", Unit::PerS),
                ("disk_iops", "write", "writes", Unit::PerS),
                ("disk_mb", "read", "read", Unit::MbPerS),
                ("disk_mb", "write", "written", Unit::MbPerS),
                ("disk_util", "", "busy", Unit::Pct),
            ],
        )],
    ),
    (
        "latency",
        "Time per operation",
        "0.1–1,000 ms",
        &[Take::Spans("io_latency_ms", Unit::Ms, 0.1, "disk", "")],
    ),
    (
        "spread",
        "How long operations took",
        "share of the operations",
        &[Take::Spread("io_latency_us", "µs")],
    ),
    (
        "sizes",
        "How large they were",
        "share of the operations",
        &[Take::Spread("io_size_kb", "KB")],
    ),
];

const MEM: &[Spec] = &[
    (
        "full",
        "How full?",
        "share, 0–100%",
        &[Take::Values(GroupKind::Meters, &["mem_pressure"])],
    ),
    (
        "left",
        "Memory left",
        "",
        &[Take::Values(GroupKind::Rates, &["mem_available_mb"])],
    ),
    (
        "paging",
        "Paging",
        "each on its own scale",
        &[Take::Values(
            GroupKind::Rates,
            &["page_faults", "swap_in", "swap_out"],
        )],
    ),
];

const TRACEPOINTS: &[Spec] = &[(
    "tracepoints",
    "Busiest tracepoints",
    "",
    &[Take::By("tracepoint", "tracepoint")],
)];

/// Labels that split a metric into a group of their own: plain values leave them alone.
const SPLITS: [&str; 7] = [
    "syscall",
    "program",
    "reason",
    "cgroup",
    "le",
    "stat",
    "tracepoint",
];

struct Section<'a> {
    samples: &'a [&'a pb::LiveSample],
    taken: BTreeSet<usize>,
    limits: &'a Limits,
    history: &'a History,
}

fn short(name: &str) -> &str {
    name.strip_prefix("kperf.").unwrap_or(name)
}

fn get<'a>(s: &'a pb::LiveSample, key: &str) -> Option<&'a str> {
    s.labels.get(key).map(String::as_str)
}

/// The values of a sample's labels but `not`, by the labels' names: `eth0, in`.
fn label_values(s: &pb::LiveSample, not: &[&str]) -> String {
    let sorted: BTreeMap<&String, &String> = s
        .labels
        .iter()
        .filter(|(k, _)| !not.contains(&k.as_str()))
        .collect();
    sorted
        .values()
        .map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

impl<'a> Section<'a> {
    /// The samples of `metric` not taken yet that `pick` wants, taken now.
    fn take(
        &mut self,
        metric: &str,
        pick: impl Fn(&pb::LiveSample) -> bool,
    ) -> Vec<&'a pb::LiveSample> {
        let samples = self.samples;
        let mut out = Vec::new();
        for (i, s) in samples.iter().enumerate() {
            if short(&s.name) == metric && pick(s) && self.taken.insert(i) {
                out.push(*s);
            }
        }
        out
    }

    fn trend(&self, s: &pb::LiveSample) -> Option<&'a VecDeque<f64>> {
        self.history.get(&super::kperf::series_key(s))
    }

    fn limit(&self, key: &str) -> Option<f64> {
        self.limits.get(key).copied()
    }

    /// One item per sample, named by its metric and labels.
    fn values(&mut self, kind: GroupKind, metrics: &[&str]) -> Vec<KperfItem> {
        let mut items = Vec::new();
        for metric in metrics {
            let (_, name, unit, limit) = NAMES
                .iter()
                .find(|n| n.0 == *metric)
                .copied()
                .unwrap_or(("", "", Unit::Plain, ""));
            // The limits are percentages where the metric is a share of 1.
            let limit = self
                .limit(limit)
                .map(|l| if unit == Unit::Ratio { l / 100.0 } else { l });
            for s in self.take(metric, |s| {
                !SPLITS.iter().any(|k| s.labels.contains_key(*k))
            }) {
                let labels = label_values(s, &[]);
                let label = if labels.is_empty() {
                    name.to_owned()
                } else {
                    format!("{name} ({labels})")
                };
                items.push(with_trend(
                    item(label, Some(s.value), unit, kind, limit),
                    self.trend(s),
                ));
            }
        }
        items
    }

    fn by(&mut self, metric: &str, key: &str) -> Vec<KperfItem> {
        let unit = NAMES
            .iter()
            .find(|n| n.0 == metric)
            .map_or(Unit::Plain, |n| n.2);
        let mut found = self.take(metric, |s| s.labels.contains_key(key));
        // Largest first, what was folded into `(other)` last.
        found.sort_by(|a, b| {
            let other = |s: &pb::LiveSample| get(s, key) == Some("(other)");
            other(a)
                .cmp(&other(b))
                .then(b.value.total_cmp(&a.value))
                .then_with(|| label_values(a, &[]).cmp(&label_values(b, &[])))
        });
        found
            .into_iter()
            .map(|s| {
                with_trend(
                    item(
                        label_values(s, &[]),
                        Some(s.value),
                        unit,
                        GroupKind::Rates,
                        None,
                    ),
                    self.trend(s),
                )
            })
            .collect()
    }

    fn table(&mut self, key: &str, columns: &[Col]) -> Vec<KperfItem> {
        let mut rows: BTreeMap<String, Vec<Option<&pb::LiveSample>>> = BTreeMap::new();
        for (i, (metric, dir, _, _)) in columns.iter().enumerate() {
            for s in self.take(metric, |s| {
                s.labels.contains_key(key) && get(s, "dir").unwrap_or("") == *dir
            }) {
                rows.entry(label_values(s, &["dir"]))
                    .or_insert_with(|| vec![None; columns.len()])[i] = Some(s);
            }
        }
        rows.into_iter()
            .map(|(label, cells)| {
                // The trend is both ways together: the first two columns.
                let mut sum: VecDeque<f64> = VecDeque::new();
                for s in cells.iter().take(2).flatten() {
                    for (i, v) in self.trend(s).into_iter().flatten().rev().enumerate() {
                        match sum.len().checked_sub(i + 1) {
                            Some(at) => sum[at] += v,
                            None => sum.push_front(*v),
                        }
                    }
                }
                let row = KperfItem {
                    label,
                    cells: cells
                        .iter()
                        .zip(columns)
                        .map(|(s, c)| s.map_or_else(|| UNKNOWN.into(), |s| c.3.text(s.value)))
                        .collect(),
                    ..KperfItem::default()
                };
                with_trend(row, Some(&sum))
            })
            .collect()
    }

    fn spans(&mut self, metric: &str, unit: Unit, lowest: f64, limit: &str) -> Vec<KperfItem> {
        let limit = self.limit(limit);
        let mut rows: BTreeMap<String, BTreeMap<&str, f64>> = BTreeMap::new();
        for s in self.take(metric, |s| s.labels.contains_key("stat")) {
            if let Some(stat) = get(s, "stat").filter(|_| s.value.is_finite()) {
                let label = match label_values(s, &["stat"]) {
                    l if l.is_empty() => "all".to_owned(),
                    l => l,
                };
                rows.entry(label).or_default().insert(stat, s.value);
            }
        }
        let ms = |v: f64| if unit == Unit::Us { v / 1000.0 } else { v };
        let mut rows: Vec<(f64, KperfItem)> = rows
            .into_iter()
            .map(|(label, stats)| {
                let stat = |k: &str| stats.get(k).copied().map(ms);
                let middle = stat("p50").or(stat("avg"));
                let high = stat("p90").or(stat("p99"));
                let text =
                    |v: Option<f64>| v.map_or_else(|| UNKNOWN.to_owned(), |v| Unit::Ms.text(v));
                let far = high.or(middle).or(stat("max"));
                let row = KperfItem {
                    label,
                    cells: vec![
                        text(middle),
                        text(high),
                        text(stat("max")),
                        stats
                            .get("count")
                            .map_or_else(|| UNKNOWN.into(), |n| format::value(*n)),
                    ],
                    from: middle.or(high).map(|v| log_at(v, lowest)),
                    at: far.map(|v| log_at(v, lowest)),
                    end: stat("max").map(|v| log_at(v, lowest)),
                    limit_at: limit.map(|v| log_at(v, lowest)),
                    limit: limit
                        .map(|l| format!("limit {}", Unit::Ms.text(l)))
                        .unwrap_or_default(),
                    over: limit.zip(high).is_some_and(|(l, v)| v > l),
                    ..KperfItem::default()
                };
                (far.unwrap_or(0.0), row)
            })
            .collect();
        // The slowest first.
        rows.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.label.cmp(&b.1.label)));
        rows.into_iter().map(|(_, r)| r).collect()
    }

    fn spread(&mut self, metric: &str, unit: &str) -> Vec<KperfItem> {
        let mut steps: Vec<(u64, f64)> = self
            .take(metric, |s| s.labels.contains_key("le"))
            .into_iter()
            .filter_map(|s| Some((get(s, "le")?.parse().ok()?, s.value)))
            .collect();
        steps.sort_by_key(|s| s.0);
        let total = steps.last().map_or(0.0, |s| s.1);
        let mut below = 0.0;
        let mut items = Vec::new();
        for (le, cumulative) in steps {
            let n = (cumulative - below).max(0.0);
            below = cumulative;
            if n > 0.0 && total > 0.0 {
                items.push(item(
                    format!("up to {} {unit}", format::number(le)),
                    Some(n / total),
                    Unit::Ratio,
                    GroupKind::Meters,
                    None,
                ));
            }
        }
        items
    }

    fn interface_errors(&mut self) -> Vec<KperfItem> {
        let mut sums: BTreeMap<&str, f64> = BTreeMap::new();
        for s in self.samples {
            if matches!(short(&s.name), "if_errors" | "if_drops") {
                if let Some(iface) = get(s, "iface") {
                    *sums.entry(iface).or_default() += s.value;
                }
            }
        }
        let limit = self.limit("net.if_errors");
        sums.into_iter()
            .map(|(iface, v)| {
                item(
                    format!("Errors and drops ({iface})"),
                    Some(v),
                    Unit::PerS,
                    GroupKind::Errors,
                    limit,
                )
            })
            .collect()
    }
}

/// A section's series by what they measure; whatever no group takes comes last.
pub fn section(
    view: &str,
    samples: &[&pb::LiveSample],
    limits: &Limits,
    history: &History,
) -> Vec<KperfGroup> {
    let specs = match view {
        "cpu" => CPU,
        "sched" => SCHED,
        "syscalls" => SYSCALLS,
        "fs" => FS,
        "disk" => DISK,
        "net" => NET,
        "mem" => MEM,
        "tracepoints" => TRACEPOINTS,
        _ => &[],
    };
    let mut s = Section {
        samples,
        taken: BTreeSet::new(),
        limits,
        history,
    };
    let mut groups = Vec::new();
    for (id, title, note, takes) in specs {
        let mut items = Vec::new();
        let mut kind = GroupKind::Rates;
        let mut columns: Vec<String> = Vec::new();
        for take in *takes {
            items.extend(match take {
                Take::Values(k, metrics) => {
                    kind = *k;
                    s.values(*k, metrics)
                }
                Take::By(metric, key) => s.by(metric, key),
                Take::Table(key, cols) => {
                    kind = GroupKind::Table;
                    columns = std::iter::once(match *key {
                        "iface" => "interface",
                        k => k,
                    })
                    .chain(cols.iter().map(|c| c.2))
                    .map(str::to_owned)
                    .collect();
                    s.table(key, cols)
                }
                Take::Spans(metric, unit, lowest, what, limit) => {
                    kind = GroupKind::Spans;
                    let high = if matches!(view, "sched" | "disk") {
                        "p99"
                    } else {
                        "p90"
                    };
                    columns = [what, "p50", high, "max", "count"]
                        .map(str::to_owned)
                        .to_vec();
                    s.spans(metric, *unit, *lowest, limit)
                }
                Take::Spread(metric, unit) => {
                    kind = GroupKind::Meters;
                    s.spread(metric, unit)
                }
                Take::InterfaceErrors => s.interface_errors(),
            });
        }
        if !items.is_empty() {
            groups.push(KperfGroup {
                id: (*id).into(),
                title: (*title).into(),
                note: (*note).into(),
                kind,
                columns,
                items,
            });
        }
    }
    let rest: Vec<KperfItem> = samples
        .iter()
        .enumerate()
        .filter(|(i, _)| !s.taken.contains(i))
        .map(|(_, x)| {
            let labels = super::kperf::labels_text(&x.labels);
            let label = format!("{} {labels}", short(&x.name)).trim_end().to_owned();
            with_trend(
                item(label, Some(x.value), Unit::Plain, GroupKind::Rates, None),
                s.trend(x),
            )
        })
        .collect();
    if !rest.is_empty() {
        groups.push(KperfGroup {
            id: "other".into(),
            title: "Other".into(),
            note: String::new(),
            kind: GroupKind::Rates,
            columns: vec![],
            items: rest,
        });
    }
    groups
}
