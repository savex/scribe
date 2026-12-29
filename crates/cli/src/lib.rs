//! `scribe` — command line client. Talks to `scribed` over the local API (specs 6.2, 6.3).
//!
//! Exit codes: 0 success, 1 failure (scribed unreachable, permission denied, a refused call,
//! `daemon health` unhealthy), 2 usage error.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use scribe_core::{HumanDuration, Mode, VERSION};

mod client;
mod commands;
mod config_edit;
pub mod notify;
pub mod output;
#[cfg(feature = "tui")]
pub mod tui;

pub use client::{socket_path, Failure};

pub const EXIT_FAILURE: u8 = 1;

#[derive(Debug, Parser)]
#[command(
    name = "scribe",
    version = VERSION,
    about = "Command line client for scribed",
    arg_required_else_help = true
)]
pub struct Cli {
    /// scribed's API socket (default: SCRIBE_SOCKET, else the OS default)
    #[arg(long, global = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Daemon, sensor and storage health; current mode and profile (= `daemon status`)
    Status(StatusArgs),
    /// Tracked hosts with counters and flags
    Hosts {
        /// Only hosts whose name contains this text
        #[arg(long, value_name = "TEXT", conflicts_with = "hourly")]
        filter: Option<String>,
        /// One host's counters per hour instead of the list
        #[arg(long, value_name = "HOST")]
        hourly: Option<String>,
        /// Add each host's smoothed RTT and retransmits from the kperf module's last hour
        #[arg(long, conflicts_with = "hourly")]
        quality: bool,
        /// With --hourly: how far back, e.g. 7d (default 24h)
        #[arg(long, value_name = "DURATION", requires = "hourly", value_parser = parse_duration)]
        since: Option<Duration>,
        /// Order: name (default), last_seen, connections or sent
        #[arg(long, value_name = "ORDER", conflicts_with = "hourly",
              value_parser = clap::builder::PossibleValuesParser::new(scribe_api::HOST_SORTS))]
        sort: Option<String>,
        /// Only new (not in the baseline), plaintext, unresolved or alerted hosts
        #[arg(long, value_name = "KIND", conflicts_with = "hourly",
              value_parser = clap::builder::PossibleValuesParser::new(scribe_api::HOST_FILTERS))]
        only: Option<String>,
        /// Only hosts this program reached (its path, as `scribe programs` shows it)
        #[arg(long, value_name = "PATH", conflicts_with = "hourly")]
        process: Option<String>,
        /// Only hosts with a connection of this type, e.g. dns, ssh or http
        #[arg(long = "type", value_name = "TYPE", conflicts_with = "hourly",
              value_parser = clap::builder::PossibleValuesParser::new(scribe_api::conn_type_ids()))]
        conn_type: Option<String>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Programs that made connections, with the hosts they reached and their counters
    #[command(alias = "processes")]
    Programs {
        /// Order: connections (default), hosts, sent, new_hosts, last_seen or name
        #[arg(long, value_name = "ORDER",
              value_parser = clap::builder::PossibleValuesParser::new(scribe_api::PROCESS_SORTS))]
        sort: Option<String>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Switch the policy mode
    Mode {
        /// learn, caution or alert
        #[arg(value_parser = parse_mode)]
        mode: Mode,
    },
    /// List alerts with their notes, or acknowledge one
    Alerts {
        #[command(subcommand)]
        action: Option<AlertsAction>,
        /// Print JSON (one object per line with --watch)
        #[arg(long)]
        json: bool,
        /// Print new alerts as they are raised, until Ctrl-C
        #[arg(long)]
        watch: bool,
    },
    /// Show a desktop notification for each new alert; runs in your session (e.g. at login)
    Notify(NotifyArgs),
    /// Full-screen terminal UI: summary, hosts, alerts, programs and module pages, live
    #[cfg(feature = "tui")]
    Tui(TuiArgs),
    /// List or edit the baseline (known hosts) of the active profile
    Baseline {
        #[command(subcommand)]
        action: Option<BaselineAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Dump hosts and baseline as JSON
    Export {
        /// Write to this file (created 0600) instead of standard output
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Network adapters packet capture can use and which it captures on; `set` chooses them
    Interfaces {
        #[command(subcommand)]
        action: Option<InterfacesAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// The history scribed keeps: its size, how long it stays, keep rules, and cleaning it up
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// Modules built into scribed: id, version, enabled, state, health, drops; `enable` / `disable`
    /// turn one on or off in scribe.toml and restart scribed (as root or Administrator)
    Modules {
        #[command(subcommand)]
        action: Option<ModulesAction>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Metric samples modules stored (e.g. kperf's connection quality and counters)
    Metrics {
        #[command(subcommand)]
        command: MetricsCommand,
    },
    /// The kernel metrics module (kperf)
    Kperf {
        #[command(subcommand)]
        command: KperfCommand,
    },
    /// Inspect and control the running scribed
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    /// Plaintext HTTP requests the URL module stored (needs the module enabled in scribed)
    #[cfg(feature = "url")]
    Url {
        #[command(subcommand)]
        command: scribe_module_url::api::UrlCommand,
    },
    /// Programs that used encrypted DNS (needs the encdns module enabled in scribed)
    #[cfg(feature = "encdns")]
    Encdns {
        #[command(subcommand)]
        command: scribe_module_encdns::api::EncdnsCommand,
    },
    /// Full URLs inside TLS, from the tlsproxy module (needs the module enabled in scribed)
    #[cfg(feature = "tlsproxy")]
    Tlsproxy {
        #[command(subcommand)]
        command: scribe_module_tlsproxy::api::TlsproxyCommand,
    },
    /// The tamper-evident record of what was done to scribed
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Print the version
    Version,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct StatusArgs {
    /// Print JSON (one object per line with --watch)
    #[arg(long)]
    pub json: bool,
    /// Redraw every interval, e.g. 2s, until Ctrl-C
    #[arg(long, value_name = "INTERVAL", value_parser = parse_duration)]
    pub watch: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct NotifyArgs {
    /// At most this many notifications a minute; the rest become one summary (0 = unlimited)
    #[arg(long, value_name = "N", default_value_t = 10)]
    pub max_per_minute: u32,
    /// Skip alerts with a lower score (hibernation is always shown)
    #[arg(long, value_name = "SCORE", default_value_t = 0)]
    pub min_score: u32,
    /// Print the notifications instead of showing them (to check a setup)
    #[arg(long)]
    pub print: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub struct TuiArgs {
    /// Open this page (1 Keys, 2 Hosts, 3 Alerts, 4 Programs, then module pages)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=10))]
    pub page: Option<u8>,
    /// ASCII only, for terminals without block and line characters
    #[arg(long)]
    pub ascii: bool,
    /// Leave the mouse to the terminal (no clicks on tabs, rows and keys)
    #[arg(long)]
    pub no_mouse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum InterfacesAction {
    /// Capture on these adapters only (names as `scribe interfaces` prints them), or on every
    /// connected one with --auto; kept until [sensor] interfaces in scribe.toml is edited
    Set {
        /// Adapter names
        #[arg(required_unless_present = "auto", conflicts_with = "auto")]
        names: Vec<String>,
        /// Every connected adapter (the default)
        #[arg(long)]
        auto: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AlertsAction {
    /// Acknowledge an alert so it stops repeating
    Ack { id: u64 },
    /// Silence an alert's host and program for a while; it can alert again after that
    Mute {
        id: u64,
        /// How long, e.g. 1h, 1d or 7d (one minute to one year)
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
        for_: Duration,
    },
    /// Open an acknowledged or muted alert again
    Unack { id: u64 },
    /// Delete old alerts now, open ones too. Shows how many go and asks first. Hosts and programs
    /// acknowledged or muted stay silent; what a keep rule holds stays without --include-kept
    Prune {
        /// Older than this, e.g. 7d or 12h
        #[arg(long, value_name = "DURATION", default_value = "3d", value_parser = parse_age)]
        older_than: Duration,
        #[command(flatten)]
        filter: FilterArgs,
        /// Also what keep rules hold
        #[arg(long)]
        include_kept: bool,
        /// Only show what would go
        #[arg(long)]
        dry_run: bool,
        /// Don't ask
        #[arg(long)]
        yes: bool,
        /// Print JSON (with --dry-run or --yes)
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum StorageCommand {
    /// Size, number of records, how long they stay, and the keep rules
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete connections and module records now: older than a time, down to a size, or those of
    /// a program, host, port, address or type. Shows what goes and asks first. Never deletes
    /// alerts, the audit log, or (without --include-kept) what a keep rule holds
    Prune {
        /// Older than this, e.g. 3d or 12h; with none, of any age (when something else is given)
        #[arg(long, value_name = "DURATION", value_parser = parse_age)]
        older_than: Option<Duration>,
        /// Then the oldest until the data takes at most this much, e.g. 200MiB
        #[arg(long, value_name = "SIZE", value_parser = parse_size)]
        max_size: Option<u64>,
        #[command(flatten)]
        filter: FilterArgs,
        /// Also what keep rules hold
        #[arg(long)]
        include_kept: bool,
        /// Give freed space back to the disk even if that rewrites a large database
        #[arg(long)]
        compact: bool,
        /// Only show what would go
        #[arg(long)]
        dry_run: bool,
        /// Don't ask
        #[arg(long)]
        yes: bool,
        /// Print JSON (with --dry-run or --yes)
        #[arg(long)]
        json: bool,
    },
    /// Keep some connections longer than the rest
    Keep {
        #[command(subcommand)]
        action: KeepAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum KeepAction {
    /// Keep what matches every option given; the same options again change the time
    Add {
        #[command(flatten)]
        filter: FilterArgs,
        /// How long, e.g. 90d, 1y or forever
        #[arg(long = "for", value_name = "DURATION", default_value = "forever", value_parser = parse_keep)]
        for_: KeepFor,
    },
    /// Remove rules by the number `scribe storage status` shows
    #[command(alias = "remove")]
    Rm {
        #[arg(required = true)]
        ids: Vec<u64>,
    },
}

/// `None`: forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepFor(pub Option<Duration>);

/// Which connections; all parts given must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct FilterArgs {
    /// A program: its whole path or only its file name
    #[arg(long, value_name = "PATH")]
    pub program: Option<String>,
    /// A host and everything below it
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
    /// An address or range, e.g. 192.0.2.0/24
    #[arg(long, value_name = "RANGE")]
    pub address: Option<String>,
    /// Labelled with this type, e.g. ssh (see `scribe hosts --type`)
    #[arg(long = "type", value_name = "TYPE", value_parser = clap::builder::PossibleValuesParser::new(scribe_api::conn_type_ids()))]
    pub conn_type: Option<String>,
    /// Hosts an alert was raised for
    #[arg(long)]
    pub alerted: bool,
    /// Hosts not on the baseline
    #[arg(long = "new")]
    pub new_host: bool,
}

impl FilterArgs {
    /// `None` when no option was given.
    pub fn filter(&self) -> Option<scribe_api::pb::RecordFilter> {
        (*self != Self::default()).then(|| scribe_api::pb::RecordFilter {
            program: self.program.clone().unwrap_or_default(),
            host: self.host.clone().unwrap_or_default(),
            port: self.port.unwrap_or(0).into(),
            address: self.address.clone().unwrap_or_default(),
            conn_type: self.conn_type.clone().unwrap_or_default(),
            alerted: self.alerted,
            new_host: self.new_host,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum BaselineAction {
    /// Add hosts to the baseline
    Add {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Remove hosts from the baseline
    #[command(alias = "remove")]
    Rm {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum MetricsCommand {
    /// Stored series: each metric name with each set of labels
    List {
        /// Only names starting with this, e.g. kperf.
        #[arg(long, value_name = "TEXT")]
        prefix: Option<String>,
        /// How far back
        #[arg(long, value_name = "DURATION", default_value = "1d", value_parser = parse_duration)]
        since: Duration,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// One metric's values over time, a line per series
    Show {
        /// The metric's name, e.g. kperf.srtt_ms
        name: String,
        /// Only this host (the `host` label)
        #[arg(long, value_name = "HOST")]
        host: Option<String>,
        /// Only samples with this label value, e.g. stat=p50 (repeatable)
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = parse_label)]
        labels: Vec<(String, String)>,
        /// Only the samples of this capture (`scribe kperf captures`)
        #[arg(long, value_name = "ID")]
        capture: Option<String>,
        /// How far back (default 1h; with --capture, all of it)
        #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
        since: Option<Duration>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum KperfCommand {
    /// What kperf collects, from which sources, which probes are loaded, and its last interval
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Up to three counters from each section, from a live view of every section that isn't off
    Summary {
        /// Keep refreshing every step until Ctrl-C instead of printing once
        #[arg(long)]
        watch: bool,
        /// Step between frames, 250ms to 10s
        #[arg(long, value_name = "DURATION", default_value = "1s", value_parser = parse_step)]
        every: Duration,
        /// JSON instead of the table (one object per frame with --watch)
        #[arg(long)]
        json: bool,
    },
    /// A live view of kperf's counters, refreshed every step until Ctrl-C; nothing is stored
    Live {
        /// Sections to show (net, sched, cpu, mem, disk, fs, syscalls, tracepoints); none: every
        /// one that isn't off
        sections: Vec<String>,
        /// Step between frames, 250ms to 10s
        #[arg(long, value_name = "DURATION", default_value = "1s", value_parser = parse_step)]
        every: Duration,
        /// Stop after this many frames
        #[arg(long, value_name = "N")]
        frames: Option<u64>,
        /// One JSON object per frame instead of the view
        #[arg(long)]
        json: bool,
    },
    /// Store kperf's counters every step for a while (a timed capture), then stop by itself
    Capture {
        /// Sections to capture (net, sched, cpu, mem, disk, fs, syscalls, tracepoints), or summary;
        /// none: every one that isn't off
        sections: Vec<String>,
        /// Step, 250ms to 60s
        #[arg(long, value_name = "DURATION", default_value = "1s", value_parser = parse_capture_step)]
        every: Duration,
        /// How long, up to capture_max (default 10m)
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration, required_unless_present = "stop")]
        window: Option<Duration>,
        /// Start without asking, however many rows it stores
        #[arg(long)]
        yes: bool,
        /// End the running capture now
        #[arg(long, conflicts_with_all = ["sections", "window", "yes"])]
        stop: bool,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Captures: the running one and those stored
    Captures {
        /// How far back
        #[arg(long, value_name = "DURATION", default_value = "30d", value_parser = parse_duration)]
        since: Duration,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AuditCommand {
    /// Check the chain of stored audit and alert records; exit 1 when it is broken
    Verify {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DaemonCommand {
    /// Run state and live counters, critical metrics first
    Status(StatusArgs),
    /// healthy / degraded / unhealthy for scripts; exit 1 when unhealthy or unreachable
    Health {
        /// Print JSON
        #[arg(long)]
        json: bool,
        /// Give up after this long
        #[arg(long, value_name = "DURATION", default_value = "2s", value_parser = parse_duration)]
        timeout: Duration,
    },
    /// Zero runtime counters, clear caches, reload the config (all three without a flag)
    Reset {
        /// Zero the counters `status` shows (stored history is never touched)
        #[arg(long)]
        counters: bool,
        /// Write pending batches, then clear the host and DNS caches
        #[arg(long)]
        caches: bool,
        /// Re-read the config file and apply what can change live
        #[arg(long)]
        config: bool,
    },
    /// Stop processing for a while; it always wakes up on its own
    #[command(visible_alias = "hybernate", alias = "sleep")]
    Hibernate {
        /// How long, e.g. 30m (at most daemon.max_hibernate, which is also the default)
        #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
        for_: Option<Duration>,
    },
    /// Resume processing
    #[command(alias = "wake")]
    Wakeup,
    /// The configuration scribed runs with, secrets shown as <set>; `file`, `check` and `save` work
    /// on scribe.toml itself
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
        /// Print JSON (the TOML, where it was read from and when; with `file`, also its
        /// fingerprint and what may be changed)
        #[arg(long, global = true)]
        json: bool,
    },
    /// Restart scribed through the service manager (as root or Administrator)
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ConfigAction {
    /// scribe.toml as it is on disk, secrets and secret references shown as <set>
    File,
    /// Check an edited scribe.toml with scribed's own checks; nothing is changed
    Check {
        /// The edited file (<set> keeps the saved secret)
        file: PathBuf,
        /// Fingerprint of the text it was made from (default: the file now)
        #[arg(long, value_name = "SHA256")]
        base: Option<String>,
    },
    /// Write an edited scribe.toml in place and reload scribed, or restart it when a change
    /// needs that (as root or Administrator). Exit 3: the file changed since; 4: a problem;
    /// 5: a setting only the file itself may change; 6: scribed refused it, the previous file is
    /// back; 7: not allowed to write; 8: scribed didn't come back after the restart
    Save {
        /// The edited file (<set> keeps the saved secret)
        file: PathBuf,
        /// Fingerprint of the text it was made from, as `GetConfigFile` gave it
        #[arg(long, value_name = "SHA256")]
        base: String,
        /// Restart scribed even if a reload would do
        #[arg(long)]
        restart: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ModulesAction {
    /// Add a module to [modules] enabled and restart scribed
    Enable { id: String },
    /// Take a module out of [modules] enabled and restart scribed
    Disable { id: String },
}

fn parse_mode(s: &str) -> Result<Mode, String> {
    s.parse()
}

fn parse_label(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.trim().is_empty() => Ok((k.trim().to_owned(), v.trim().to_owned())),
        _ => Err(format!("expected KEY=VALUE, got {s:?}")),
    }
}

/// `250ms`, or a duration as elsewhere.
fn parse_millis(s: &str) -> Result<Duration, String> {
    match s.strip_suffix("ms") {
        Some(ms) => ms
            .parse()
            .map(Duration::from_millis)
            .map_err(|_| format!("invalid step {s:?}: e.g. 250ms, 1s or 10s")),
        None => parse_duration(s),
    }
}

/// A capture's step: `250ms` to `60s` (`scribe_module_api::CAPTURE_MIN_STEP`, `CAPTURE_MAX_STEP`).
fn parse_capture_step(s: &str) -> Result<Duration, String> {
    let step = parse_millis(s)?;
    if !(Duration::from_millis(250)..=Duration::from_secs(60)).contains(&step) {
        return Err(format!("the step must be between 250ms and 60s, not {s}"));
    }
    Ok(step)
}

/// A live view's step: `250ms` to `10s` (milliseconds, or a duration as elsewhere).
fn parse_step(s: &str) -> Result<Duration, String> {
    let step = parse_millis(s)?;
    // `scribe_module_api::LIVE_MIN_STEP` and `LIVE_MAX_STEP`; scribed checks them too.
    if !(Duration::from_millis(250)..=Duration::from_secs(10)).contains(&step) {
        return Err(format!("the step must be between 250ms and 10s, not {s}"));
    }
    Ok(step)
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    s.parse::<HumanDuration>()
        .map(Duration::from)
        .map_err(|e| e.to_string())
}

/// As [`parse_duration`], with `1y` too.
fn parse_age(s: &str) -> Result<Duration, String> {
    match parse_keep(s)? {
        KeepFor(Some(d)) => Ok(d),
        KeepFor(None) => Err("give a time such as 3d".into()),
    }
}

fn parse_keep(s: &str) -> Result<KeepFor, String> {
    scribe_core::units::parse_period(s)
        .map(|d| KeepFor(d.map(Duration::from)))
        .map_err(|e| e.to_string())
}

fn parse_size(s: &str) -> Result<u64, String> {
    match s.parse::<scribe_core::SizeLimit>() {
        Ok(size) if !size.is_percent() => Ok(size.resolve(0)),
        Ok(_) => Err("give a size such as 200MiB".into()),
        Err(e) => Err(e.to_string()),
    }
}

impl Command {
    /// The command as a user would type it, for messages.
    pub fn describe(&self) -> String {
        match self {
            Command::Status(_) => "status".into(),
            Command::Hosts { .. } => "hosts".into(),
            Command::Programs { .. } => "programs".into(),
            Command::Mode { mode } => format!("mode {mode}"),
            Command::Alerts {
                action: None,
                watch: true,
                ..
            } => "alerts --watch".into(),
            Command::Alerts { action: None, .. } => "alerts".into(),
            Command::Notify(_) => "notify".into(),
            #[cfg(feature = "tui")]
            Command::Tui(_) => "tui".into(),
            Command::Alerts {
                action: Some(AlertsAction::Ack { id }),
                ..
            } => format!("alerts ack {id}"),
            Command::Alerts {
                action: Some(AlertsAction::Mute { id, .. }),
                ..
            } => format!("alerts mute {id}"),
            Command::Alerts {
                action: Some(AlertsAction::Unack { id }),
                ..
            } => format!("alerts unack {id}"),
            Command::Alerts {
                action: Some(AlertsAction::Prune { .. }),
                ..
            } => "alerts prune".into(),
            Command::Baseline { action: None, .. } => "baseline".into(),
            Command::Baseline {
                action: Some(BaselineAction::Add { hosts }),
                ..
            } => format!("baseline add {}", hosts.join(" ")),
            Command::Baseline {
                action: Some(BaselineAction::Rm { hosts }),
                ..
            } => format!("baseline rm {}", hosts.join(" ")),
            Command::Export { .. } => "export".into(),
            Command::Modules { action: None, .. } => "modules".into(),
            Command::Modules {
                action: Some(ModulesAction::Enable { id }),
                ..
            } => format!("modules enable {id}"),
            Command::Modules {
                action: Some(ModulesAction::Disable { id }),
                ..
            } => format!("modules disable {id}"),
            Command::Storage { command } => match command {
                StorageCommand::Status { .. } => "storage status".into(),
                StorageCommand::Prune { .. } => "storage prune".into(),
                StorageCommand::Keep {
                    action: KeepAction::Add { .. },
                } => "storage keep add".into(),
                StorageCommand::Keep {
                    action: KeepAction::Rm { ids },
                } => {
                    let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
                    format!("storage keep rm {}", ids.join(" "))
                }
            },
            Command::Interfaces { action: None, .. } => "interfaces".into(),
            Command::Interfaces {
                action: Some(InterfacesAction::Set { auto: true, .. }),
                ..
            } => "interfaces set --auto".into(),
            Command::Interfaces {
                action: Some(InterfacesAction::Set { names, .. }),
                ..
            } => format!("interfaces set {}", names.join(" ")),
            Command::Metrics {
                command: MetricsCommand::List { .. },
            } => "metrics list".into(),
            Command::Metrics {
                command: MetricsCommand::Show { name, .. },
            } => format!("metrics show {name}"),
            Command::Kperf {
                command: KperfCommand::Status { .. },
            } => "kperf status".into(),
            Command::Kperf {
                command: KperfCommand::Live { .. },
            } => "kperf live".into(),
            Command::Kperf {
                command: KperfCommand::Summary { .. },
            } => "kperf summary".into(),
            Command::Kperf {
                command: KperfCommand::Capture { .. },
            } => "kperf capture".into(),
            Command::Kperf {
                command: KperfCommand::Captures { .. },
            } => "kperf captures".into(),
            Command::Daemon { command } => format!(
                "daemon {}",
                match command {
                    DaemonCommand::Status(_) => "status",
                    DaemonCommand::Health { .. } => "health",
                    DaemonCommand::Reset { .. } => "reset",
                    DaemonCommand::Hibernate { .. } => "hibernate",
                    DaemonCommand::Wakeup => "wakeup",
                    DaemonCommand::Restart => "restart",
                    DaemonCommand::Config { action: None, .. } => "config",
                    DaemonCommand::Config {
                        action: Some(ConfigAction::File),
                        ..
                    } => "config file",
                    DaemonCommand::Config {
                        action: Some(ConfigAction::Check { .. }),
                        ..
                    } => "config check",
                    DaemonCommand::Config {
                        action: Some(ConfigAction::Save { .. }),
                        ..
                    } => "config save",
                }
            ),
            Command::Audit {
                command: AuditCommand::Verify { .. },
            } => "audit verify".into(),
            #[cfg(feature = "url")]
            Command::Url { .. } => "url list".into(),
            #[cfg(feature = "encdns")]
            Command::Encdns { .. } => "encdns list".into(),
            #[cfg(feature = "tlsproxy")]
            Command::Tlsproxy { command } => match command {
                scribe_module_tlsproxy::api::TlsproxyCommand::List { .. } => "tlsproxy list",
                scribe_module_tlsproxy::api::TlsproxyCommand::Ca => "tlsproxy ca",
            }
            .into(),
            Command::Version => "version".into(),
        }
    }
}

/// Entry point of the `scribe` binary.
pub fn main() -> ExitCode {
    run(Cli::parse(), std::env::var_os(scribe_api::SOCKET_ENV))
}

/// Runs one command; `socket_env` is the value of `SCRIBE_SOCKET`.
pub fn run(cli: Cli, socket_env: Option<OsString>) -> ExitCode {
    if cli.command == Command::Version {
        println!("scribe {VERSION}");
        return ExitCode::SUCCESS;
    }
    let socket = socket_path(cli.socket.clone(), socket_env);
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("scribe: cannot start: {e}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    match runtime.block_on(commands::run(&cli.command, &socket)) {
        Ok(code) => code,
        Err(failure) => {
            eprintln!("scribe: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}
