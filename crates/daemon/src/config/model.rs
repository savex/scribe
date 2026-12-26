//! The config file as written: config format version 1, `config/scribe.toml`.
//!
//! Every `Default` here equals the value in `config/scribe.toml`; a test keeps them in sync.
//! Types reject what they can on their own (unknown keys, bad enums, out-of-range numbers), so
//! those errors carry the line from the TOML parser. Cross-field rules live in `validate`.

use std::collections::BTreeMap;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::path::PathBuf;

use scribe_core::units::optional_duration;
use scribe_core::{HumanDuration, Mode, SizeLimit};
use serde::{de, Deserialize, Deserializer, Serialize};
use toml::Spanned;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub version: Spanned<u32>,
    pub mode: Mode,
    pub profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<Spanned<PathBuf>>,
    pub policy: Policy,
    #[serde(skip_serializing_if = "Privacy::is_empty")]
    pub privacy: Privacy,
    pub modules: Modules,
    pub storage: Storage,
    pub log: Log,
    pub daemon: Daemon,
    pub sensor: SensorConfig,
    pub api: Api,
    pub alerts: Alerts,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: Spanned::new(0..0, CONFIG_VERSION),
            mode: Mode::Learn,
            profile: "default".into(),
            data_dir: None,
            policy: Policy::default(),
            privacy: Privacy::default(),
            modules: Modules::default(),
            storage: Storage::default(),
            log: Log::default(),
            daemon: Daemon::default(),
            sensor: SensorConfig::default(),
            api: Api::default(),
            alerts: Alerts::default(),
        }
    }
}

// ─── Sensor ─────────────────────────────────────────────────────────────────

/// `[sensor]`: capture settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SensorConfig {
    /// One pcap capture device (the older key; `interfaces` lists several). `""` = automatic.
    pub interface: String,
    /// pcap capture devices, as `scribe interfaces` lists them; `[]` = automatic: Linux `any`,
    /// else every adapter that is up, connected and has an address other than a link-local one.
    /// On Windows also where the ETW sensor reads packets. Ignored by the other native sensors.
    pub interfaces: Vec<String>,
    /// The pcap sensor looks up each new flow's process in the OS socket table.
    pub process_lookup: bool,
}

impl SensorConfig {
    /// The devices to capture on: `interfaces`, else `interface`, else none (automatic).
    pub fn devices(&self) -> Vec<String> {
        let listed: Vec<String> = self
            .interfaces
            .iter()
            .map(|i| i.trim().to_owned())
            .filter(|i| !i.is_empty())
            .collect();
        if !listed.is_empty() {
            return listed;
        }
        let one = self.interface.trim();
        if one.is_empty() {
            Vec::new()
        } else {
            vec![one.to_owned()]
        }
    }
}

impl Default for SensorConfig {
    fn default() -> Self {
        Self {
            interface: String::new(),
            interfaces: Vec::new(),
            process_lookup: true,
        }
    }
}

// ─── Local API ──────────────────────────────────────────────────────────────

/// `[api]`: the local API socket and who may make control calls (specs 6.3, 12.1.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Api {
    /// Unix socket path or Windows pipe name; `""` = the OS default (`/run/scribe/api.sock`,
    /// `/var/run/scribe/api.sock`, `\\.\pipe\scribed`). Must be absolute.
    pub socket: Spanned<String>,
    /// Members may make control calls (reset, hibernate, wakeup, mode, ack, baseline edits)
    /// besides root / Administrators.
    pub admin_group: Spanned<String>,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            socket: Spanned::new(0..0, String::new()),
            admin_group: Spanned::new(0..0, "scribe-admin".to_owned()),
        }
    }
}

// ─── Alert outputs ──────────────────────────────────────────────────────────

/// `[alerts]`: where alerts go besides storage and the API's alert stream (specs 9.1, phase 11).
/// Applies live on reload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    /// Write each alert as a `scribe::alert` warning in scribed's log.
    pub log: bool,
    /// Per output, at most this many alerts a minute; the rest are counted and reported once
    /// when the minute ends. `0` = unlimited. Storage and `scribe alerts` always get every alert.
    pub max_per_minute: u32,
    /// `[[alerts.webhooks]]`: signed JSON over HTTPS per alert.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<Spanned<Webhook>>,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            log: true,
            max_per_minute: 30,
            webhooks: Vec::new(),
        }
    }
}

/// One `[[alerts.webhooks]]` entry (specs 12.1.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    /// Shown in logs and status; unique, not `log`.
    pub name: String,
    /// `https://…`; `http://` only to a loopback host.
    pub url: String,
    /// Secret reference (`file:`, `keychain:`, `dpapi:`, `secret-service:`) to the HMAC key of
    /// the `X-Scribe-Signature` header.
    pub secret: String,
    /// Optional hex SHA-256 of the server's certificate (DER); replaces the system trust check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_sha256: Option<String>,
    /// Connecting, and each read or write; 1s to 60s.
    #[serde(default = "webhook_timeout")]
    pub timeout: HumanDuration,
}

fn webhook_timeout() -> HumanDuration {
    HumanDuration::from_secs(10)
}

// ─── Daemon ─────────────────────────────────────────────────────────────────

/// `[daemon]`: run states (specs 8.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Daemon {
    /// The longest `scribe daemon hibernate` may last; `""` = unlimited (warned at every start).
    #[serde(with = "optional_duration")]
    pub max_hibernate: Option<HumanDuration>,
    /// Unix: continue as this user after start-up (`""` = stay as started). `data_dir` must
    /// belong to it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// This computer's name in records that leave it: event sinks (`machine` column) and
    /// webhooks. `""` = the host name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub machine: String,
}

impl Default for Daemon {
    fn default() -> Self {
        Self {
            max_hibernate: Some(HumanDuration::from_secs(4 * 3600)),
            user: String::new(),
            machine: String::new(),
        }
    }
}

// ─── Policy ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    #[serde(with = "optional_duration")]
    pub learn_for: Option<HumanDuration>,
    pub then: AfterLearn,
    pub dedupe_window: HumanDuration,
    pub threshold: Score,
    pub scores: Scores,
    pub usual_ports: UsualPorts,
    pub entropy: Entropy,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub threat_lists: Vec<Spanned<ThreatList>>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            learn_for: None,
            then: AfterLearn::Caution,
            dedupe_window: HumanDuration::from_secs(600),
            threshold: Score(50),
            scores: Scores::default(),
            usual_ports: UsualPorts::default(),
            entropy: Entropy::default(),
            threat_lists: vec![],
        }
    }
}

/// The mode learn mode switches to; `learn` itself is not allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AfterLearn {
    Caution,
    Alert,
}

impl From<AfterLearn> for Mode {
    fn from(m: AfterLearn) -> Self {
        match m {
            AfterLearn::Caution => Mode::Caution,
            AfterLearn::Alert => Mode::Alert,
        }
    }
}

/// A score or threshold from 0 to 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Score(pub u8);

impl<'de> Deserialize<'de> for Score {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = i64::deserialize(deserializer)?;
        match u8::try_from(value) {
            Ok(v) if v <= 100 => Ok(Score(v)),
            _ => Err(de::Error::custom(format!(
                "score {value} is out of range: must be between 0 and 100"
            ))),
        }
    }
}

/// Built-in signal scores, plus module signals by their namespaced reason, written with quotes:
/// `"url.credentials_in_query" = 40`. The loader checks that every other key names a signal of an
/// enabled module and holds a score from 0 to 100 (`flatten` loses spans, so the loader checks
/// these values itself to report the right line).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scores {
    pub raw_ip: Score,
    pub unusual_port: Score,
    pub high_entropy: Score,
    pub new_tld: Score,
    pub new_process: Score,
    pub threat_list: Score,
    #[serde(flatten)]
    pub modules: BTreeMap<String, toml::Value>,
}

impl Default for Scores {
    fn default() -> Self {
        Self {
            raw_ip: Score(60),
            unusual_port: Score(30),
            high_entropy: Score(50),
            new_tld: Score(20),
            new_process: Score(25),
            threat_list: Score(100),
            modules: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UsualPorts {
    pub tcp: Vec<NonZeroU16>,
    pub udp: Vec<NonZeroU16>,
}

fn ports(list: &[u16]) -> Vec<NonZeroU16> {
    list.iter().filter_map(|&p| NonZeroU16::new(p)).collect()
}

impl Default for UsualPorts {
    fn default() -> Self {
        Self {
            tcp: ports(&[22, 53, 80, 443, 465, 587, 853, 993, 995]),
            udp: ports(&[53, 123, 443, 853, 5353]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Entropy {
    pub min_label_length: NonZeroU32,
    pub min_bits_per_char: Spanned<f64>,
}

impl Default for Entropy {
    fn default() -> Self {
        Self {
            min_label_length: NonZeroU32::new(10).unwrap(),
            min_bits_per_char: Spanned::new(0..0, 3.5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatList {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub format: ThreatFormat,
    /// With `url`: how often to download it again (default `24h`, at least `5m`).
    #[serde(
        default,
        with = "optional_duration",
        skip_serializing_if = "Option::is_none"
    )]
    pub refresh: Option<HumanDuration>,
    /// With `url`: the download must have this SHA-256 (hex), else the last good list stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// With `url`: a minisign public key (base64, the second line of `minisign.pub`); the
    /// signature is downloaded from `<url>.minisig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minisign_key: Option<String>,
    /// A list with more entries than this is refused (default 1,000,000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u32>,
}

impl ThreatList {
    pub const DEFAULT_REFRESH: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
    pub const DEFAULT_MAX_ENTRIES: u32 = 1_000_000;

    pub fn refresh(&self) -> std::time::Duration {
        self.refresh.map_or(Self::DEFAULT_REFRESH, |d| d.get())
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries.unwrap_or(Self::DEFAULT_MAX_ENTRIES) as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatFormat {
    Domains,
    Hosts,
    Ips,
}

// ─── Privacy ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Privacy {
    /// Deprecated: replaced by `[modules.url] query`, still read by the URL module for one minor
    /// version. Kept here so the value is checked and the deprecation can be reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_query: Option<Spanned<UrlQuery>>,
}

impl Privacy {
    pub fn is_empty(&self) -> bool {
        self.url_query.is_none()
    }
}

/// How plaintext HTTP URLs are stored; see `workfiles/specs.md` section 12.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlQuery {
    Full,
    #[default]
    RedactValues,
    Strip,
    PathOnly,
    Hash,
}

// ─── Modules ────────────────────────────────────────────────────────────────

/// `[modules]`: which compiled-in modules run, plus one `[modules.<id>]` table per module. Each
/// module reads and checks its own table (specs 7.4.5); `validate` checks the ids.
#[derive(Debug, Clone, PartialEq)]
pub struct Modules {
    pub enabled: Spanned<Vec<String>>,
    /// `[modules.<id>]` tables as written.
    pub sections: BTreeMap<String, Spanned<toml::Value>>,
}

/// Without a `[modules] enabled` line: url, heartbeat and encdns (kperf only when listed); a
/// build that leaves one out runs the others (`load` skips unbuilt defaults).
fn default_enabled() -> Spanned<Vec<String>> {
    Spanned::new(
        0..0,
        vec!["url".into(), "heartbeat".into(), "encdns".into()],
    )
}

impl Default for Modules {
    fn default() -> Self {
        let mut url = toml::Table::new();
        url.insert("query".into(), "redact_values".into());
        Self {
            enabled: default_enabled(),
            sections: BTreeMap::from([("url".into(), Spanned::new(0..0, toml::Value::Table(url)))]),
        }
    }
}

impl<'de> Deserialize<'de> for Modules {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut map = BTreeMap::<String, Spanned<toml::Value>>::deserialize(d)?;
        let enabled = match map.remove("enabled") {
            None => default_enabled(),
            Some(value) => {
                let span = value.span();
                let ids = value.into_inner().try_into::<Vec<String>>().map_err(|_| {
                    de::Error::custom("`modules.enabled` must be a list of module ids")
                })?;
                Spanned::new(span, ids)
            }
        };
        if let Some((id, _)) = map.iter().find(|(_, v)| !v.get_ref().is_table()) {
            return Err(de::Error::custom(format!(
                "`modules.{id}` must be a table ([modules.{id}])"
            )));
        }
        Ok(Self {
            enabled,
            sections: map,
        })
    }
}

impl Serialize for Modules {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = s.serialize_map(Some(1 + self.sections.len()))?;
        map.serialize_entry("enabled", self.enabled.get_ref())?;
        for (id, table) in &self.sections {
            map.serialize_entry(id, table.get_ref())?;
        }
        map.end()
    }
}

// ─── Storage ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Storage {
    pub state: Spanned<Backend>,
    pub cache: Cache,
    pub buffer: Buffer,
    pub spool: Spool,
    pub hours: Hours,
    pub retention: Retention,
    /// History that stays longer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keep: Vec<Spanned<Keep>>,
    pub sinks: Vec<Spanned<Sink>>,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            state: Spanned::new(0..0, Backend::sqlite("state.db")),
            cache: Cache::default(),
            buffer: Buffer::default(),
            spool: Spool::default(),
            hours: Hours::default(),
            retention: Retention::default(),
            keep: vec![],
            sinks: vec![Spanned::new(0..0, Sink::default())],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageKind {
    #[default]
    Sqlite,
    Postgres,
}

impl StorageKind {
    pub fn name(self) -> &'static str {
        match self {
            StorageKind::Sqlite => "sqlite",
            StorageKind::Postgres => "postgres",
        }
    }
}

/// A storage backend table: `kind` plus that backend's options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    #[serde(default)]
    pub kind: StorageKind,
    /// SQLite database file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// PostgreSQL connection string without password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// PostgreSQL secret reference: `keychain:`, `dpapi:`, `secret-service:` or `file:`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<String>,
    /// PostgreSQL TLS: `verify-full`, `verify-ca`, `require`, `prefer`, `disable`; `""` = the URL's
    /// `sslmode`, else verify-full for another machine and no TLS on this one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sslmode: String,
    /// PostgreSQL: PEM file of the CA certificates to trust instead of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// PostgreSQL: PEM file with this computer's client certificate (chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    /// PostgreSQL: secret reference holding the client certificate's PEM private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
}

impl Backend {
    pub fn sqlite(path: &str) -> Self {
        Self {
            kind: StorageKind::Sqlite,
            path: Some(path.into()),
            url: None,
            credentials: None,
            sslmode: String::new(),
            ca: None,
            client_cert: None,
            client_key: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Cache {
    pub max_hosts: NonZeroU64,
    pub max_memory: SizeLimit,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            max_hosts: NonZeroU64::new(50_000).unwrap(),
            max_memory: SizeLimit::mib(32),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Buffer {
    pub max_events: NonZeroU64,
    pub max_memory: SizeLimit,
}

impl Default for Buffer {
    fn default() -> Self {
        Self {
            max_events: NonZeroU64::new(50_000).unwrap(),
            max_memory: SizeLimit::mib(32),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Spool {
    pub dir: PathBuf,
    pub max_size: SizeLimit,
    pub min_free_disk: SizeLimit,
}

impl Default for Spool {
    fn default() -> Self {
        Self {
            dir: "spool".into(),
            max_size: SizeLimit::mib(512),
            min_free_disk: SizeLimit::Percent(5.0),
        }
    }
}

/// `[storage.hours]`: hourly counter buckets per host in the state store (FR-9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Hours {
    /// Buckets older than this are deleted (checked hourly); `""` keeps them forever.
    #[serde(with = "optional_duration")]
    pub keep: Option<HumanDuration>,
}

impl Default for Hours {
    fn default() -> Self {
        Self {
            keep: Some(HumanDuration::from_secs(90 * 86_400)),
        }
    }
}

/// How long something is kept: a duration, or `"forever"` (`""` means the same).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period(pub Option<HumanDuration>);

impl Period {
    const fn days(n: u64) -> Self {
        Self(Some(HumanDuration::from_secs(n * 86_400)))
    }

    pub fn get(self) -> Option<std::time::Duration> {
        self.0.map(HumanDuration::get)
    }
}

impl std::fmt::Display for Period {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(d) => d.fmt(f),
            None => f.write_str("forever"),
        }
    }
}

impl std::str::FromStr for Period {
    type Err = scribe_core::units::UnitError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        scribe_core::units::parse_period(s).map(Self)
    }
}

impl Serialize for Period {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Period {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(|e| de::Error::custom(format!("{e}, \"1y\" or \"forever\"")))
    }
}

/// `[storage.retention]`: how long history is kept and how large it may get.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retention {
    /// Connections, module records and metrics, for sinks without a `retention` of their own.
    pub default: Period,
    /// Alerts and audit records stay at least this long.
    pub alerts: Period,
    pub audit: Period,
    /// The oldest history goes when an SQLite sink's data takes more than this; `""`: no limit.
    #[serde(with = "optional_size")]
    pub max_size: Option<SizeLimit>,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            // The shipped scribe.toml says 7d: a file from before this table keeps its 30 days.
            default: Period::days(30),
            alerts: Period::days(90),
            audit: Period::days(365),
            max_size: None,
        }
    }
}

mod optional_size {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Option<SizeLimit>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(size) => serializer.collect_str(size),
            None => serializer.serialize_str(""),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SizeLimit>, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.trim() {
            "" => Ok(None),
            s => s.parse().map(Some).map_err(de::Error::custom),
        }
    }
}

/// `[[storage.keep]]`: history that matches every part given stays for `for`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub conn_type: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub alerted: bool,
    #[serde(default, rename = "new", skip_serializing_if = "std::ops::Not::not")]
    pub new_host: bool,
    #[serde(rename = "for")]
    pub keep_for: Period,
}

impl Keep {
    pub fn rule(&self) -> Result<scribe_storage_api::KeepRule, String> {
        let filter = scribe_storage_api::RecordFilter {
            program: self.program.clone(),
            host: self.host.clone(),
            port: self.port,
            address: self.address.as_deref().map(str::parse).transpose()?,
            conn_type: self
                .conn_type
                .as_deref()
                .map(scribe_api::conn_type)
                .transpose()?
                .flatten(),
            alerted: self.alerted,
            new_host: self.new_host,
        }
        .checked()?;
        Ok(scribe_storage_api::KeepRule {
            id: 0,
            filter,
            keep: self.keep_for.get(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sink {
    pub name: String,
    #[serde(default)]
    pub kind: StorageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<String>,
    /// PostgreSQL TLS: `verify-full`, `verify-ca`, `require`, `prefer`, `disable`; `""` = the URL's
    /// `sslmode`, else verify-full for another machine and no TLS on this one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sslmode: String,
    /// PostgreSQL: PEM file of the CA certificates to trust instead of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// PostgreSQL: PEM file with this computer's client certificate (chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    /// PostgreSQL: secret reference holding the client certificate's PEM private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
    /// Event kind names (`flow`, `alert`, `audit`, `metric`, module kinds like `url.request`);
    /// checked in `validate`. Empty means all kinds.
    #[serde(default)]
    pub events: Vec<Spanned<String>>,
    /// Instead of `[storage.retention] default`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<Period>,
    #[serde(default = "default_batch_events")]
    pub batch_max_events: NonZeroU32,
    #[serde(default = "default_batch_wait")]
    pub batch_max_wait: HumanDuration,
}

fn default_batch_events() -> NonZeroU32 {
    NonZeroU32::new(500).unwrap()
}

fn default_batch_wait() -> HumanDuration {
    HumanDuration::from_secs(1)
}

impl Default for Sink {
    fn default() -> Self {
        Self {
            name: "local-history".into(),
            kind: StorageKind::Sqlite,
            path: Some("events.db".into()),
            url: None,
            credentials: None,
            sslmode: String::new(),
            ca: None,
            client_cert: None,
            client_key: None,
            events: vec![],
            retention: None,
            batch_max_events: default_batch_events(),
            batch_max_wait: default_batch_wait(),
        }
    }
}

impl Sink {
    /// The backend part of this sink.
    pub fn backend(&self) -> Backend {
        Backend {
            kind: self.kind,
            path: self.path.clone(),
            url: self.url.clone(),
            credentials: self.credentials.clone(),
            sslmode: self.sslmode.clone(),
            ca: self.ca.clone(),
            client_cert: self.client_cert.clone(),
            client_key: self.client_key.clone(),
        }
    }
}

// ─── Logging ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    pub level: LogLevel,
    pub format: LogFormat,
    pub output: Spanned<LogOutput>,
    /// `None` = OS default; `""` = stderr only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    pub rotate: Rotate,
    pub max_size: Spanned<SizeLimit>,
    pub keep: NonZeroU32,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Text,
            output: Spanned::new(0..0, LogOutput::File),
            file: None,
            rotate: Rotate::Daily,
            max_size: Spanned::new(0..0, SizeLimit::mib(50)),
            keep: NonZeroU32::new(14).unwrap(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogOutput {
    File,
    System,
    Both,
}

impl LogOutput {
    pub fn uses_file(self) -> bool {
        matches!(self, LogOutput::File | LogOutput::Both)
    }

    pub fn uses_system(self) -> bool {
        matches!(self, LogOutput::System | LogOutput::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rotate {
    Daily,
    Size,
}
