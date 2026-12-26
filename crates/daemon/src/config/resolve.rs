//! Turns a checked config into runtime settings: absolute paths, byte limits, storage config.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use scribe_core::platform::{self, DefaultPaths};
use scribe_core::units::human_bytes;
use scribe_core::{HumanDuration, Mode, SizeLimit};
use scribe_module_api::ConfigDoc;
use scribe_policy::{PolicyConfig, Scores, ThreatFormat, UsualPorts};
use scribe_storage_api::{BackendOptions, EventKind};
use scribe_storage_manager::{BackendConfig, RetentionPolicy, SinkConfig, StorageConfig};
use toml::Spanned;

use super::load::{ConfigError, Context, Source};

/// Folder under `data_dir` with the last good copy of each downloaded threat list.
pub const THREAT_CACHE_DIR: &str = "threat-lists";

/// One `[[policy.threat_lists]]` entry, ready to load.
#[derive(Debug, Clone, PartialEq)]
pub struct ThreatSource {
    pub name: String,
    pub format: ThreatFormat,
    pub max_entries: usize,
    pub origin: ThreatOrigin,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ThreatOrigin {
    File(PathBuf),
    Download {
        url: String,
        refresh: std::time::Duration,
        sha256: Option<String>,
        minisign_key: Option<String>,
        /// The last good copy.
        cache: PathBuf,
    },
}
use super::model::{Backend, Config, LogFormat, LogLevel, LogOutput, Rotate, StorageKind};

/// Host facts needed to resolve percentages; a trait so tests can supply fixed numbers.
pub trait SystemFacts {
    fn total_memory(&self) -> io::Result<u64>;
    fn volume_total(&self, path: &Path) -> io::Result<u64>;
    /// This computer's host name, the default `[daemon] machine`.
    fn host_name(&self) -> String;
}

/// The real host.
pub struct HostFacts;

impl SystemFacts for HostFacts {
    fn total_memory(&self) -> io::Result<u64> {
        platform::total_memory()
    }

    fn volume_total(&self, path: &Path) -> io::Result<u64> {
        platform::volume_space(path).map(|v| v.total)
    }
    fn host_name(&self) -> String {
        crate::app::machine_name()
    }
}

/// Cache, buffer and spool limits in absolute numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub cache_hosts: u64,
    pub cache_memory: u64,
    pub buffer_events: u64,
    pub buffer_memory: u64,
    pub spool_dir: PathBuf,
    pub spool_max_size: u64,
    pub spool_min_free: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSettings {
    pub level: LogLevel,
    pub format: LogFormat,
    pub output: LogOutput,
    /// `None` writes the file part to stderr.
    pub file: Option<PathBuf>,
    pub rotate: Rotate,
    pub max_size: u64,
    pub keep: u32,
}

/// Everything scribed needs from its config, resolved for this host.
#[derive(Debug, Clone)]
pub struct Settings {
    pub source: Source,
    /// The checked config as written (relative paths, percentages).
    pub config: Config,
    pub data_dir: PathBuf,
    /// Where the local API listens: `[api] socket`, or the OS default.
    pub api_socket: PathBuf,
    pub mode: Mode,
    pub profile: String,
    pub storage: StorageConfig,
    /// `[daemon] machine`, or the host name: written into every sink row and webhook.
    pub machine: String,
    pub limits: Limits,
    pub log: LogSettings,
    /// How each percentage was resolved, for the startup log.
    pub notes: Vec<String>,
    /// Problems worth a warning that don't stop scribed (deprecated keys).
    pub warnings: Vec<String>,
    /// The config file text (empty for built-in defaults); modules read their sections from it.
    pub text: String,
    /// Enabled modules and the settings each reports (`Module::effective_config`).
    pub modules: BTreeMap<String, toml::Table>,
}

/// Configure every enabled module from `text` (already checked) and collect what it reports.
pub fn module_settings(
    config: &Config,
    text: &str,
    ctx: &Context,
) -> BTreeMap<String, toml::Table> {
    let doc = ConfigDoc::new(text);
    ctx.modules
        .iter()
        .filter(|m| config.modules.enabled.get_ref().iter().any(|id| id == m.id))
        .map(|spec| {
            let mut module = (spec.make)();
            let _ = module.configure(&doc);
            (
                spec.id.to_owned(),
                module.effective_config().unwrap_or_default(),
            )
        })
        .collect()
}

pub fn resolve(
    config: Config,
    source: Source,
    defaults: &DefaultPaths,
    facts: &dyn SystemFacts,
) -> Result<Settings, ConfigError> {
    let data_dir = config
        .data_dir
        .as_ref()
        .map(|d| d.get_ref().clone())
        .unwrap_or_else(|| defaults.data_dir.clone());
    let abs = |p: &Path| absolute(&data_dir, p);
    let mut notes = Vec::new();

    let mut memory = |limit: SizeLimit, what: &str| -> Result<u64, ConfigError> {
        let SizeLimit::Percent(_) = limit else {
            return Ok(limit.resolve(0));
        };
        let total = facts.total_memory().map_err(|e| {
            ConfigError::new(
                &source,
                format!("cannot read total memory to resolve {what} = \"{limit}\": {e}"),
            )
        })?;
        let bytes = limit.resolve(total);
        notes.push(format!(
            "{what} = {limit} of {} RAM = {}",
            human_bytes(total),
            human_bytes(bytes)
        ));
        Ok(bytes)
    };
    let cache_memory = memory(config.storage.cache.max_memory, "storage.cache.max_memory")?;
    let buffer_memory = memory(
        config.storage.buffer.max_memory,
        "storage.buffer.max_memory",
    )?;

    let spool_dir = abs(&config.storage.spool.dir);
    let mut disk = |limit: SizeLimit, what: &str| -> Result<u64, ConfigError> {
        let SizeLimit::Percent(_) = limit else {
            return Ok(limit.resolve(0));
        };
        let total = facts.volume_total(&spool_dir).map_err(|e| {
            ConfigError::new(
                &source,
                format!(
                    "cannot read the size of the volume holding {} to resolve {what} = \"{limit}\": {e}",
                    spool_dir.display()
                ),
            )
        })?;
        let bytes = limit.resolve(total);
        notes.push(format!(
            "{what} = {limit} of a {} volume = {}",
            human_bytes(total),
            human_bytes(bytes)
        ));
        Ok(bytes)
    };
    let spool_max_size = disk(config.storage.spool.max_size, "storage.spool.max_size")?;
    let spool_min_free = disk(
        config.storage.spool.min_free_disk,
        "storage.spool.min_free_disk",
    )?;

    let machine = match config.daemon.machine.as_str() {
        "" => facts.host_name(),
        name => name.to_owned(),
    };
    let storage = StorageConfig {
        state: {
            let state = config.storage.state.get_ref();
            let mut backend = backend_config(state, &abs);
            // A shared Postgres state store keeps each computer's rows apart (schema v6); a
            // SQLite one belongs to this computer alone.
            if state.kind == StorageKind::Postgres {
                backend.options.insert("machine".into(), machine.clone());
            }
            backend
        },
        sinks: config
            .storage
            .sinks
            .iter()
            .map(|s| {
                let s = s.get_ref();
                SinkConfig {
                    name: s.name.clone(),
                    backend: {
                        let mut backend = backend_config(&s.backend(), &abs);
                        backend.options.insert("machine".into(), machine.clone());
                        backend
                    },
                    events: s
                        .events
                        .iter()
                        .filter_map(|e| EventKind::parse(e.get_ref()))
                        .collect(),
                    retention: s
                        .retention
                        .unwrap_or(config.storage.retention.default)
                        .get(),
                    batch_max_events: s.batch_max_events.get(),
                    batch_max_wait: s.batch_max_wait.get(),
                }
            })
            .collect(),
    };

    let log_cfg = &config.log;
    let log = LogSettings {
        level: log_cfg.level,
        format: log_cfg.format,
        output: *log_cfg.output.get_ref(),
        file: match &log_cfg.file {
            None => Some(defaults.log_file.clone()),
            Some(p) if p.as_os_str().is_empty() => None,
            Some(p) => Some(abs(p)),
        },
        rotate: log_cfg.rotate,
        max_size: log_cfg.max_size.get_ref().resolve(0),
        keep: log_cfg.keep.get(),
    };

    let mut warnings = Vec::new();
    if config.daemon.max_hibernate.is_none() {
        warnings.push(
            "daemon.max_hibernate is unlimited: `scribe daemon hibernate` can silence scribed until someone wakes it up".to_owned(),
        );
    }
    if let Some(q) = &config.privacy.url_query {
        let value = toml::Value::try_from(q.get_ref())
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        warnings.push(format!(
            "privacy.url_query is deprecated: write `[modules.url] query = \"{value}\"` instead (the old key is read for one more minor version)"
        ));
    }

    warnings.extend(kperf_retention_warnings(&config));

    let api_socket = match config.api.socket.get_ref().as_str() {
        "" => PathBuf::from(scribe_api::default_socket()),
        socket => PathBuf::from(socket),
    };
    Ok(Settings {
        api_socket,
        machine,
        limits: Limits {
            cache_hosts: config.storage.cache.max_hosts.get(),
            cache_memory,
            buffer_events: config.storage.buffer.max_events.get(),
            buffer_memory,
            spool_dir,
            spool_max_size,
            spool_min_free,
        },
        mode: config.mode,
        profile: config.profile.clone(),
        storage,
        log,
        notes,
        warnings,
        text: String::new(),
        modules: BTreeMap::new(),
        data_dir,
        config,
        source,
    })
}

fn absolute(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

fn backend_config(b: &Backend, abs: &dyn Fn(&Path) -> PathBuf) -> BackendConfig {
    let mut options = BackendOptions::new();
    if let Some(path) = &b.path {
        options.insert("path".into(), abs(path).to_string_lossy().into_owned());
    }
    if let Some(url) = &b.url {
        options.insert("url".into(), url.clone());
    }
    if let Some(credentials) = &b.credentials {
        options.insert("credentials".into(), credentials.clone());
    }
    if !b.sslmode.is_empty() {
        options.insert("sslmode".into(), b.sslmode.clone());
    }
    if let Some(ca) = &b.ca {
        options.insert("ca".into(), abs(ca).to_string_lossy().into_owned());
    }
    if let Some(cert) = &b.client_cert {
        options.insert(
            "client_cert".into(),
            abs(cert).to_string_lossy().into_owned(),
        );
    }
    if let Some(key) = &b.client_key {
        options.insert("client_key".into(), key.clone());
    }
    BackendConfig {
        kind: b.kind.name().into(),
        options,
    }
}

impl Settings {
    /// What the policy engine needs (`mode` and `[policy]`).
    pub fn policy_config(&self) -> PolicyConfig {
        let p = &self.config.policy;
        let s = &p.scores;
        PolicyConfig {
            mode: self.mode,
            learn_for: p.learn_for.map(|d| d.get()),
            then: p.then.into(),
            dedupe_window: p.dedupe_window.get(),
            threshold: p.threshold.0,
            scores: Scores {
                raw_ip: s.raw_ip.0,
                unusual_port: s.unusual_port.0,
                high_entropy: s.high_entropy.0,
                new_tld: s.new_tld.0,
                new_process: s.new_process.0,
                threat_list: s.threat_list.0,
                modules: s
                    .modules
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), u8::try_from(v.as_integer()?).ok()?)))
                    .collect(),
            },
            usual_ports: UsualPorts {
                tcp: p.usual_ports.tcp.iter().map(|p| p.get()).collect(),
                udp: p.usual_ports.udp.iter().map(|p| p.get()).collect(),
            },
            entropy_min_length: p.entropy.min_label_length.get() as usize,
            entropy_min_bits: *p.entropy.min_bits_per_char.get_ref(),
        }
    }

    /// Every threat list: files with absolute paths, downloads with their settings and the
    /// path of their last good copy (`<data_dir>/threat-lists/<name>.txt`).
    pub fn threat_sources(&self) -> Vec<ThreatSource> {
        self.config
            .policy
            .threat_lists
            .iter()
            .map(|list| {
                let list = list.get_ref();
                let format = match list.format {
                    super::model::ThreatFormat::Domains => ThreatFormat::Domains,
                    super::model::ThreatFormat::Hosts => ThreatFormat::Hosts,
                    super::model::ThreatFormat::Ips => ThreatFormat::Ips,
                };
                let origin = match (&list.path, &list.url) {
                    (Some(path), _) => ThreatOrigin::File(absolute(&self.data_dir, path)),
                    (None, url) => ThreatOrigin::Download {
                        url: url.clone().unwrap_or_default(),
                        refresh: list.refresh(),
                        sha256: list.sha256.clone(),
                        minisign_key: list.minisign_key.clone(),
                        cache: self
                            .data_dir
                            .join(THREAT_CACHE_DIR)
                            .join(format!("{}.txt", list.name)),
                    },
                };
                ThreatSource {
                    name: list.name.clone(),
                    format,
                    max_entries: list.max_entries(),
                    origin,
                }
            })
            .collect()
    }

    /// The config as scribed will use it: data_dir, log file and every path made absolute.
    pub fn effective(&self) -> Config {
        let abs = |p: &Path| absolute(&self.data_dir, p);
        let mut c = self.config.clone();
        c.data_dir = Some(Spanned::new(0..0, self.data_dir.clone()));
        c.log.file = Some(self.log.file.clone().unwrap_or_default());
        c.storage.spool.dir = self.limits.spool_dir.clone();
        c.api.socket = Spanned::new(0..0, self.api_socket.display().to_string());
        let fix = |kind: StorageKind, path: &mut Option<PathBuf>| {
            if kind == StorageKind::Sqlite {
                *path = path.as_deref().map(abs);
            }
        };
        let mut state = c.storage.state.get_ref().clone();
        fix(state.kind, &mut state.path);
        c.storage.state = Spanned::new(0..0, state);
        c.storage.sinks = c
            .storage
            .sinks
            .iter()
            .map(|s| {
                let mut s = s.get_ref().clone();
                fix(s.kind, &mut s.path);
                Spanned::new(0..0, s)
            })
            .collect();
        c.policy.threat_lists = c
            .policy
            .threat_lists
            .iter()
            .map(|t| {
                let mut t = t.get_ref().clone();
                t.path = t.path.as_deref().map(abs);
                Spanned::new(0..0, t)
            })
            .collect();
        // Only the enabled modules this build runs (the default list names some it may lack).
        let running: Vec<String> = c
            .modules
            .enabled
            .get_ref()
            .iter()
            .filter(|id| self.modules.contains_key(id.as_str()))
            .cloned()
            .collect();
        c.modules.enabled = Spanned::new(0..0, running);
        if !self.modules.is_empty() {
            // Each module reports what it uses; the deprecated key has been folded in.
            c.privacy = Default::default();
            c.modules.sections = self
                .modules
                .iter()
                .map(|(id, t)| {
                    (
                        id.clone(),
                        Spanned::new(0..0, toml::Value::Table(t.clone())),
                    )
                })
                .collect();
        }
        c
    }

    /// `effective()` as TOML, headed by where it came from and how percentages were resolved.
    pub fn effective_toml(&self) -> String {
        self.effective_toml_as(
            toml::to_string_pretty(&self.effective())
                .expect("config types always serialize to TOML"),
        )
    }

    /// [`Self::effective_toml`] with every secret and secret reference shown as `<set>`, and a
    /// password inside a URL too (the API's `GetConfig`, open to the read group).
    pub fn redacted_toml(&self) -> String {
        let mut value =
            toml::Value::try_from(self.effective()).expect("config types always serialize to TOML");
        redact(&mut value);
        self.effective_toml_as(
            toml::to_string_pretty(&value).expect("a TOML value always serializes"),
        )
    }

    fn effective_toml_as(&self, body: String) -> String {
        let mut out = format!(
            "# Effective scribed configuration (source: {})\n",
            self.source
        );
        for note in &self.notes {
            out.push_str(&format!("# {note}\n"));
        }
        for warning in &self.warnings {
            out.push_str(&format!("# warning: {warning}\n"));
        }
        out.push('\n');
        out.push_str(&body);
        out
    }

    /// One line per setting worth logging at startup.
    pub fn summary(&self) -> Vec<String> {
        let mut lines = vec![
            format!("config: {}", self.source),
            format!("mode: {}, profile: {}", self.mode, self.profile),
            format!("data dir: {}", self.data_dir.display()),
            format!(
                "state store: {} {}",
                self.storage.state.kind,
                describe_options(&self.storage.state.options)
            ),
        ];
        for sink in &self.storage.sinks {
            lines.push(format!(
                "event sink \"{}\": {} {}",
                sink.name,
                sink.backend.kind,
                describe_options(&sink.backend.options)
            ));
        }
        let enabled = self.config.modules.enabled.get_ref();
        lines.push(if enabled.is_empty() {
            "modules: none".to_owned()
        } else {
            format!("modules: {}", enabled.join(", "))
        });
        let l = &self.limits;
        lines.push(format!(
            "cache: {} hosts / {}; buffer: {} events / {}; spool: {} max, {} kept free, in {}",
            l.cache_hosts,
            human_bytes(l.cache_memory),
            l.buffer_events,
            human_bytes(l.buffer_memory),
            human_bytes(l.spool_max_size),
            human_bytes(l.spool_min_free),
            l.spool_dir.display()
        ));
        lines.extend(self.notes.iter().cloned());
        lines
    }
}

/// `path=/var/lib/scribe/state.db`; credentials are never printed.
fn describe_options(options: &BackendOptions) -> String {
    let mut parts: Vec<String> = options
        .iter()
        .map(|(k, v)| {
            if k == "credentials" || k == "client_key" {
                format!("{k}=<secret>")
            } else {
                format!("{k}={v}")
            }
        })
        .collect();
    parts.sort();
    parts.join(" ")
}

/// Metric samples kperf writes per interval with its defaults, typical laptop (kperf spec 7.1):
/// with per-host values, and without.
const KPERF_SAMPLES_WITH_HOSTS: u64 = 125;
const KPERF_SAMPLES_WITHOUT_HOSTS: u64 = 21;
/// Added by `perf = true` (step 4b): context switches, migrations, five hardware ratios, scribed's
/// own three, and drops with up to 11 reasons, at most.
const KPERF_PERF_SAMPLES: u64 = 22;
/// Added by logging `cpu` (CPU %), `mem` (faults, swap, pressure, available) and `disk` (six per
/// disk, two disks) (step 9).
const KPERF_SECTION_SAMPLES: [(&str, u64); 3] = [("cpu", 1), ("mem", 6), ("disk", 12)];
/// Added on Linux by the kernel probes of logged sections (step 10): `sched` execs, forks and
/// signals with the busiest names and programs; `disk` I/O time and size buckets; `fs` opens,
/// their programs and dirty pages; `syscalls` the total, error ratio, names and programs.
/// `tracepoints` adds one per allowlisted name.
const KPERF_PROBE_SAMPLES: [(&str, u64); 4] =
    [("sched", 20), ("disk", 40), ("fs", 10), ("syscalls", 19)];
/// Added by `summary = "log"` (the default, step 11) for each section on `demand`: its summary
/// counters from the system's own tables (CPU %; IOPS, MB/s, I/O time; retransmit %; memory
/// available, major faults, pressure).
const KPERF_SUMMARY_SAMPLES: [(&str, u64); 4] = [("cpu", 1), ("disk", 3), ("net", 1), ("mem", 3)];
/// Sections on `demand` by default (spec 12.3).
const KPERF_DEMAND_BY_DEFAULT: [&str; 4] = ["sched", "cpu", "mem", "disk"];
/// `[modules.kperf.tracepoints] allow` by default.
const KPERF_DEFAULT_TRACEPOINTS: u64 = 3;
/// Bytes per metric row on SQLite, index included (kperf spec 7).
const METRIC_ROW_BYTES: u64 = 60;
/// `[storage.retention]`, `[[storage.keep]]` and the sinks' own `retention` (all checked).
pub(crate) fn retention_policy(config: &Config) -> RetentionPolicy {
    let storage = &config.storage;
    RetentionPolicy {
        history: storage
            .sinks
            .iter()
            .map(|s| {
                let s = s.get_ref();
                let own = s.retention.unwrap_or(storage.retention.default);
                (s.name.clone(), own.get())
            })
            .collect(),
        alerts: storage.retention.alerts.get(),
        audit: storage.retention.audit.get(),
        max_size: storage.retention.max_size.map(|s| s.resolve(0)),
        keep: storage
            .keep
            .iter()
            .filter_map(|k| k.get_ref().rule().ok())
            .collect(),
        profile: config.profile.clone(),
    }
}

/// Longest retention for metrics before `--check-config` suggests a separate sink.
const KPERF_RETENTION_LIMIT: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);

/// With kperf enabled: a warning for each sink that takes metric samples and keeps them forever
/// or longer than 30 days, naming the rows a day to expect (kperf spec 7).
pub(crate) fn kperf_retention_warnings(config: &Config) -> Vec<String> {
    if !config
        .modules
        .enabled
        .get_ref()
        .iter()
        .any(|id| id == "kperf")
    {
        return Vec::new();
    }
    let section = config.modules.sections.get("kperf").map(|s| s.get_ref());
    let value = |key: &str| section.and_then(|s| s.get(key));
    let interval = value("interval")
        .and_then(toml::Value::as_str)
        .and_then(|s| s.parse::<HumanDuration>().ok())
        .map_or(60, |d| d.get().as_secs().max(1));
    let mode = |name: &str| {
        value("sections")
            .and_then(|s| s.get(name))
            .and_then(toml::Value::as_str)
    };
    let net_logged = mode("net").is_none_or(|m| m == "log");
    let sections: u64 = KPERF_SECTION_SAMPLES
        .iter()
        .filter(|(name, _)| mode(name) == Some("log"))
        .map(|(_, n)| n)
        .sum::<u64>()
        + if cfg!(target_os = "linux") {
            let tracepoints = (mode("tracepoints") == Some("log")).then(|| {
                value("tracepoints")
                    .and_then(|t| t.get("allow"))
                    .and_then(toml::Value::as_array)
                    .map_or(KPERF_DEFAULT_TRACEPOINTS, |a| a.len() as u64)
            });
            KPERF_PROBE_SAMPLES
                .iter()
                .filter(|(name, _)| mode(name) == Some("log"))
                .map(|(_, n)| n)
                .sum::<u64>()
                + tracepoints.unwrap_or(0)
        } else {
            0
        };
    let summary = value("summary")
        .and_then(toml::Value::as_str)
        .is_none_or(|m| m == "log");
    let demand = |name: &str| match mode(name) {
        Some(m) => m == "demand",
        None => KPERF_DEMAND_BY_DEFAULT.contains(&name),
    };
    let sections = sections
        + if summary {
            KPERF_SUMMARY_SAMPLES
                .iter()
                .filter(|(name, _)| demand(name))
                .map(|(_, n)| n)
                .sum::<u64>()
        } else {
            0
        };
    let hosts = net_logged
        && value("hosts")
            .and_then(toml::Value::as_bool)
            .unwrap_or(true);
    let perf = value("perf")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    let per_tick = if hosts {
        KPERF_SAMPLES_WITH_HOSTS
    } else {
        KPERF_SAMPLES_WITHOUT_HOSTS
    } + if perf {
        // Per cgroup in `perf_cgroups`: CPU ms, switches, IPC.
        let cgroups = value("perf_cgroups")
            .and_then(toml::Value::as_array)
            .map_or(0, |a| a.len() as u64);
        KPERF_PERF_SAMPLES + 3 * cgroups
    } else {
        0
    } + sections;
    let rows = per_tick * 86_400 / interval;
    let mb = rows * METRIC_ROW_BYTES / 1_000_000;
    config
        .storage
        .sinks
        .iter()
        .map(|s| s.get_ref())
        .filter(|s| s.events.is_empty() || s.events.iter().any(|e| e.get_ref() == "metric"))
        .filter_map(|s| {
            let kept = match s.retention.unwrap_or(config.storage.retention.default).0 {
                None => "forever".to_owned(),
                Some(d) if d.get() > KPERF_RETENTION_LIMIT => format!("for {d}"),
                Some(_) => return None,
            };
            Some(format!(
                "kperf writes about {rows} metric rows a day at interval {interval}s (~{mb} MB a \
                 day on SQLite) and sink '{}' keeps them {kept}: give metrics a sink of their \
                 own with events = [\"metric\"] and retention = \"7d\", and list this sink's \
                 other events (docs/configuration.md, kperf)",
                s.name
            ))
        })
        .collect()
}

use scribe_api::config_file::redact_url;
pub use scribe_api::config_file::{REDACTED, SECRET_KEYS};

/// Replaces secrets in `value`: non-empty values of [`SECRET_KEYS`], and the password of any
/// `scheme://user:password@host` URL.
pub fn redact(value: &mut toml::Value) {
    match value {
        toml::Value::Table(t) => {
            for (k, v) in t.iter_mut() {
                let secret = SECRET_KEYS.contains(&k.as_str())
                    && !matches!(v, toml::Value::String(s) if s.is_empty());
                if secret {
                    *v = toml::Value::String(REDACTED.into());
                } else {
                    redact(v);
                }
            }
        }
        toml::Value::Array(a) => a.iter_mut().for_each(redact),
        toml::Value::String(s) => {
            if let Some(clean) = redact_url(s) {
                *s = clean;
            }
        }
        _ => {}
    }
}
