//! Finding, parsing and checking the config file.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use scribe_core::platform::Os;
use scribe_core::SizeLimit;
use scribe_module_api::{ConfigDoc, ModuleError};
use scribe_storage_api::EventKind;

use crate::modules::ModuleSpec;

use super::model::{Backend, Config, LogOutput, StorageKind, CONFIG_VERSION};

/// Longest `[daemon] machine`.
pub const MACHINE_MAX: usize = 255;

/// Where the config came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    /// No file found: built-in defaults.
    BuiltIn,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::File(path) => write!(f, "{}", path.display()),
            Source::BuiltIn => f.write_str("built-in defaults"),
        }
    }
}

/// A config problem, with the position in the file when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub source: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub message: String,
}

impl ConfigError {
    pub fn new(source: &Source, message: impl Into<String>) -> Self {
        Self {
            source: source.to_string(),
            line: None,
            column: None,
            message: message.into(),
        }
    }

    /// An error at byte `span` of `text`. An empty span at 0 (a built-in default) has no position.
    pub fn at(source: &Source, text: &str, span: Range<usize>, message: impl Into<String>) -> Self {
        let mut err = Self::new(source, message);
        if span != (0..0) || !text.is_empty() {
            let (line, column) = line_column(text, span.start);
            err.line = Some(line);
            err.column = Some(column);
        }
        err
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(line), Some(column)) => write!(
                f,
                "{}, line {line}, column {column}: {}",
                self.source, self.message
            ),
            _ => write!(f, "{}: {}", self.source, self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// 1-based line and column of byte `offset`.
fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// Picks the config file: `--config`, then `SCRIBE_CONFIG`, then the OS default if it exists,
/// otherwise built-in defaults. An explicitly named file must exist.
pub fn discover(
    flag: Option<&Path>,
    env: Option<OsString>,
    default_file: &Path,
) -> Result<Source, ConfigError> {
    let named = |path: PathBuf, origin: &str| {
        if path.is_file() {
            Ok(Source::File(path))
        } else {
            Err(ConfigError::new(
                &Source::File(path),
                format!("config file not found (named by {origin})"),
            ))
        }
    };
    if let Some(path) = flag {
        return named(path.to_path_buf(), "--config");
    }
    if let Some(path) = env.filter(|p| !p.is_empty()) {
        return named(PathBuf::from(path), "SCRIBE_CONFIG");
    }
    if default_file.is_file() {
        return Ok(Source::File(default_file.to_path_buf()));
    }
    Ok(Source::BuiltIn)
}

/// What the checks need to know about this build and host.
#[derive(Debug, Clone)]
pub struct Context {
    pub os: Os,
    /// Storage kinds built into this binary (Cargo features).
    pub storage_kinds: Vec<&'static str>,
    /// Modules built into this binary (Cargo features).
    pub modules: Vec<ModuleSpec>,
}

/// Reads and checks the config from `source`. Returns the config and its text (empty for built-in).
pub fn load(source: &Source, ctx: &Context) -> Result<(Config, String), ConfigError> {
    let text = match source {
        Source::BuiltIn => String::new(),
        Source::File(path) => std::fs::read_to_string(path)
            .map_err(|e| ConfigError::new(source, format!("cannot read config file: {e}")))?,
    };
    let config = parse(&text, source, ctx)?;
    Ok((config, text))
}

/// Reads config text into its shape (syntax, keys, types) without the checks that read values,
/// such as secret references: for an edit whose secrets still show as `<set>`.
pub fn parse_shape(text: &str, source: &Source) -> Result<Config, ConfigError> {
    toml::from_str(text).map_err(|e| {
        let span = e.span().unwrap_or(0..0);
        ConfigError::at(source, text, span, e.message().trim())
    })
}

/// Parses and checks config text.
pub fn parse(text: &str, source: &Source, ctx: &Context) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(text).map_err(|e| {
        let span = e.span().unwrap_or(0..0);
        ConfigError::at(source, text, span, e.message().trim())
    })?;
    validate(&config, text, source, ctx)?;
    Ok(config)
}

/// A socket path (Unix) or pipe name (`\\.\pipe\…` on Windows) that doesn't depend on the
/// working directory.
fn api_socket_is_absolute(socket: &str) -> bool {
    std::path::Path::new(socket).is_absolute() || socket.starts_with(r"\\.\pipe\")
}

/// Rules that span several fields or depend on the build and OS.
pub fn validate(
    config: &Config,
    text: &str,
    source: &Source,
    ctx: &Context,
) -> Result<(), ConfigError> {
    let at = |span: Range<usize>, message: String| ConfigError::at(source, text, span, message);

    if *config.version.get_ref() != CONFIG_VERSION {
        return Err(at(
            config.version.span(),
            format!(
                "unsupported config version {}: this scribed reads version {CONFIG_VERSION}",
                config.version.get_ref()
            ),
        ));
    }

    if let Some(dir) = &config.data_dir {
        if !dir.get_ref().is_absolute() {
            return Err(at(
                dir.span(),
                format!(
                    "data_dir must be an absolute path, got \"{}\"",
                    dir.get_ref().display()
                ),
            ));
        }
    }

    let socket = config.api.socket.get_ref();
    if !socket.is_empty() && !api_socket_is_absolute(socket) {
        return Err(at(
            config.api.socket.span(),
            format!("api socket must be an absolute path, got \"{socket}\""),
        ));
    }
    if config.api.admin_group.get_ref().trim().is_empty() {
        return Err(at(
            config.api.admin_group.span(),
            "api admin_group must name a group".into(),
        ));
    }

    let bits = *config.policy.entropy.min_bits_per_char.get_ref();
    if !(bits > 0.0 && bits <= 8.0) {
        return Err(at(
            config.policy.entropy.min_bits_per_char.span(),
            format!(
                "min_bits_per_char {bits} is out of range: must be greater than 0 and at most 8"
            ),
        ));
    }

    let mut list_names = HashSet::new();
    for list in &config.policy.threat_lists {
        let span = list.span();
        let list = list.get_ref();
        let label = format!("threat list \"{}\"", list.name);
        if list.name.is_empty()
            || !list
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || list.name.starts_with('.')
        {
            return Err(at(
                span,
                format!("{label}: names use letters, digits, `-`, `_` and `.` (it names the cached copy)"),
            ));
        }
        if !list_names.insert(list.name.as_str()) {
            return Err(at(span, format!("{label} is listed twice")));
        }
        if list.max_entries == Some(0) {
            return Err(at(span, format!("{label}: max_entries must be at least 1")));
        }
        if list.url.is_none() && (list.sha256.is_some() || list.minisign_key.is_some()) {
            return Err(at(
                span,
                format!("{label}: `sha256` and `minisign_key` check a download; they need a `url`"),
            ));
        }
        if let Some(hash) = &list.sha256 {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(at(span, format!("{label}: sha256 must be 64 hex digits")));
            }
        }
        if let Some(key) = &list.minisign_key {
            minisign_verify::PublicKey::from_base64(key.trim()).map_err(|e| {
                at(
                    span.clone(),
                    format!("{label}: minisign_key is not a minisign public key ({e})"),
                )
            })?;
        }
        if list
            .refresh
            .is_some_and(|r| r.get() < std::time::Duration::from_secs(300))
        {
            return Err(at(span, format!("{label}: refresh must be at least 5m")));
        }
        if let Some(url) = &list.url {
            scribe_net::checked_url(url).map_err(|e| at(span.clone(), format!("{label}: {e}")))?;
        }
        match (&list.path, &list.url) {
            (Some(_), Some(_)) | (None, None) => {
                return Err(at(
                    span,
                    format!(
                        "threat list \"{}\" needs exactly one of `path` or `url`",
                        list.name
                    ),
                ))
            }
            (Some(_), None) if list.refresh.is_some() => {
                return Err(at(
                    span,
                    format!(
                        "threat list \"{}\": `refresh` only applies to a `url`",
                        list.name
                    ),
                ))
            }
            _ => {}
        }
    }

    let mut hooks = HashSet::new();
    for hook in &config.alerts.webhooks {
        let span = hook.span();
        let h = hook.get_ref();
        let label = format!("webhook \"{}\"", h.name);
        if h.name.trim().is_empty() {
            return Err(at(span, "webhook name must not be empty".into()));
        }
        if h.name == "log" || !hooks.insert(h.name.as_str()) {
            return Err(at(
                span,
                format!("{label}: the name is already used by another alert output"),
            ));
        }
        scribe_net::checked_url(&h.url).map_err(|e| at(span.clone(), format!("{label}: {e}")))?;
        h.secret
            .parse::<scribe_secrets::SecretRef>()
            .map_err(|e| at(span.clone(), format!("{label}: secret: {e}")))?;
        if let Some(pin) = &h.pin_sha256 {
            scribe_net::parse_pin(pin).map_err(|e| at(span.clone(), format!("{label}: {e}")))?;
        }
        let timeout = h.timeout.get();
        if timeout < std::time::Duration::from_secs(1)
            || timeout > std::time::Duration::from_secs(60)
        {
            return Err(at(
                span,
                format!("{label}: timeout must be between 1s and 60s"),
            ));
        }
    }

    check_backend(config.storage.state.get_ref(), "[storage.state]", ctx)
        .map_err(|m| at(config.storage.state.span(), m))?;

    const SMALLEST: u64 = 10 << 20;
    match config.storage.retention.max_size {
        Some(SizeLimit::Percent(_)) => {
            return Err(at(
                0..0,
                "[storage.retention] max_size must be an absolute size such as \"500MiB\", not a percentage".into(),
            ));
        }
        Some(SizeLimit::Bytes(b)) if b < SMALLEST => {
            return Err(at(
                0..0,
                "[storage.retention] max_size must be at least 10MiB".into(),
            ));
        }
        _ => {}
    }
    for keep in &config.storage.keep {
        keep.get_ref()
            .rule()
            .map_err(|m| at(keep.span(), format!("[[storage.keep]]: {m}")))?;
    }

    let mut names = HashSet::new();
    for sink in &config.storage.sinks {
        let span = sink.span();
        let s = sink.get_ref();
        if s.name.trim().is_empty() {
            return Err(at(span, "sink name must not be empty".into()));
        }
        if !names.insert(s.name.as_str()) {
            return Err(at(span, format!("sink name \"{}\" is used twice", s.name)));
        }
        check_backend(&s.backend(), &format!("sink \"{}\"", s.name), ctx)
            .map_err(|m| at(span, m))?;
    }

    let enabled = check_modules(config, text, source, ctx)?;
    check_module_scores(config, text, source, &enabled)?;
    let known: Vec<&str> = EventKind::CORE
        .iter()
        .map(EventKind::name)
        .chain(enabled.iter().flat_map(|m| m.record_kinds()))
        .collect();
    for sink in &config.storage.sinks {
        for name in &sink.get_ref().events {
            if !known.contains(&name.get_ref().as_str()) {
                return Err(at(
                    name.span(),
                    format!(
                        "unknown event kind \"{}\" in sink \"{}\": known kinds are {}",
                        name.get_ref(),
                        sink.get_ref().name,
                        known.join(", ")
                    ),
                ));
            }
        }
    }

    let output = *config.log.output.get_ref();
    if ctx.os == Os::Windows && output.uses_system() {
        return Err(at(
            config.log.output.span(),
            format!(
                "log output \"{}\" is not available on Windows yet: the Event Log source is registered by the installer (plan phase 13); use output = \"file\"",
                if output == LogOutput::Both { "both" } else { "system" }
            ),
        ));
    }
    if ctx.os == Os::Windows && !config.daemon.user.trim().is_empty() {
        return Err(at(
            0..0,
            "daemon.user is for Unix; on Windows the installer sets the service account (plan phase 13)".into(),
        ));
    }
    let machine = &config.daemon.machine;
    if machine.len() > MACHINE_MAX
        || machine.chars().any(char::is_control)
        || machine.trim() != machine
    {
        return Err(at(
            0..0,
            format!("daemon.machine must be at most {MACHINE_MAX} bytes, without control characters or leading and trailing spaces"),
        ));
    }
    if config.log.max_size.get_ref().is_percent() {
        return Err(at(
            config.log.max_size.span(),
            "log max_size must be an absolute size such as \"50MiB\", not a percentage".into(),
        ));
    }
    Ok(())
}

/// `[modules]`: enabled ids are built in and listed once, every section names a built-in module,
/// and each enabled module accepts its section. Returns the enabled modules.
fn check_modules(
    config: &Config,
    text: &str,
    source: &Source,
    ctx: &Context,
) -> Result<Vec<ModuleSpec>, ConfigError> {
    let at = |span: Range<usize>, message: String| ConfigError::at(source, text, span, message);
    let built = || {
        let ids: Vec<_> = ctx.modules.iter().map(|m| m.id).collect();
        if ids.is_empty() {
            "none".to_owned()
        } else {
            ids.join(", ")
        }
    };
    let find = |id: &str| ctx.modules.iter().find(|m| m.id == id).copied();
    let enabled_span = config.modules.enabled.span();
    let written = enabled_span != (0..0);
    let mut enabled = Vec::new();
    for id in config.modules.enabled.get_ref() {
        match find(id) {
            Some(_) if enabled.iter().any(|m: &ModuleSpec| m.id == id) => {
                return Err(at(
                    enabled_span,
                    format!("module \"{id}\" is listed twice in modules.enabled"),
                ))
            }
            Some(spec) => enabled.push(spec),
            // The built-in default list may name modules this build leaves out.
            None if !written => {}
            None => {
                return Err(at(
                    enabled_span,
                    format!(
                        "module \"{id}\" is not built into this scribed (built: {}); rebuild with `--features {id}`",
                        built()
                    ),
                ))
            }
        }
    }
    for (id, section) in &config.modules.sections {
        // A built-in default section (no span) for a module this build leaves out is fine.
        if find(id).is_none() && section.span() != (0..0) {
            return Err(at(
                section.span(),
                format!(
                    "[modules.{id}]: no module \"{id}\" is built into this scribed (built: {})",
                    built()
                ),
            ));
        }
    }
    let doc = ConfigDoc::new(text);
    for spec in &enabled {
        let mut module = (spec.make)();
        match module.configure(&doc) {
            Ok(_) => {}
            Err(ModuleError::Config(e)) => {
                let span = e.span.clone().unwrap_or(0..0);
                return Err(at(span, format!("module {}: {}", spec.id, e.message)));
            }
            Err(e) => return Err(at(0..0, format!("module {}: {e}", spec.id))),
        }
    }
    Ok(enabled)
}

/// `[policy.scores]` keys beyond the built-in signals must be `"<module>.<reason>"` for an
/// enabled module.
fn check_module_scores(
    config: &Config,
    text: &str,
    source: &Source,
    enabled: &[ModuleSpec],
) -> Result<(), ConfigError> {
    let doc = ConfigDoc::new(text);
    for key in config.policy.scores.modules.keys() {
        let span = doc
            .span_of(&["policy", "scores", key])
            .or_else(|| doc.span_of(&["policy", "scores"]))
            .unwrap_or(0..0);
        let at = |message: String| ConfigError::at(source, text, span.clone(), message);
        let Some((module, reason)) = key.split_once('.') else {
            return Err(at(format!(
                "unknown signal \"{key}\" in [policy.scores]: built-in signals are raw_ip, unusual_port, high_entropy, new_tld, new_process, threat_list; module signals are written \"<module>.<reason>\" in quotes"
            )));
        };
        if reason.is_empty() {
            return Err(at(format!(
                "signal \"{key}\" has no reason after the module id"
            )));
        }
        if !enabled.iter().any(|m| m.id == module) {
            return Err(at(format!(
                "signal \"{key}\": module \"{module}\" is not enabled (modules.enabled), so it never sends this signal"
            )));
        }
        match config.policy.scores.modules[key].as_integer() {
            Some(v) if (0..=100).contains(&v) => {}
            Some(v) => {
                return Err(at(format!(
                    "score {v} is out of range: must be between 0 and 100"
                )))
            }
            None => {
                return Err(at(format!(
                    "signal \"{key}\": the score must be a whole number between 0 and 100"
                )))
            }
        }
    }
    Ok(())
}

fn check_backend(backend: &Backend, what: &str, ctx: &Context) -> Result<(), String> {
    let kind = backend.kind.name();
    if !ctx.storage_kinds.contains(&kind) {
        return Err(format!(
            "{what}: storage kind \"{kind}\" is not built into this scribed (built: {}); rebuild with `--features {kind}`",
            ctx.storage_kinds.join(", ")
        ));
    }
    let forbid = |field: &str, present: bool| {
        if present {
            Err(format!("{what}: `{field}` is not an option of {kind}"))
        } else {
            Ok(())
        }
    };
    match backend.kind {
        StorageKind::Sqlite => {
            if backend
                .path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty())
            {
                return Err(format!("{what}: sqlite needs `path`"));
            }
            forbid("url", backend.url.is_some())?;
            forbid("credentials", backend.credentials.is_some())?;
            forbid("sslmode", !backend.sslmode.is_empty())?;
            forbid("ca", backend.ca.is_some())?;
            forbid("client_cert", backend.client_cert.is_some())?;
            forbid("client_key", backend.client_key.is_some())
        }
        StorageKind::Postgres => {
            match &backend.url {
                None => return Err(format!("{what}: postgres needs `url`")),
                Some(url) if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) => {
                    return Err(format!("{what}: url must start with postgres:// or postgresql://"))
                }
                Some(url) if url_has_password(url) => {
                    return Err(format!(
                        "{what}: url must not contain a password; use `credentials` to name a stored secret"
                    ))
                }
                Some(url) => {
                    let in_url = url_sslmode(url);
                    let mode = match (in_url, backend.sslmode.as_str()) {
                        (Some(a), b) if !b.is_empty() && a != b => {
                            return Err(format!(
                                "{what}: sslmode is \"{a}\" in the url but \"{b}\" here; set it in one place"
                            ))
                        }
                        (Some(a), _) => a,
                        (None, b) => b,
                    };
                    if !matches!(
                        mode,
                        "" | "disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full"
                    ) {
                        return Err(format!(
                            "{what}: sslmode \"{mode}\": use verify-full, verify-ca, require, prefer or disable"
                        ));
                    }
                    if matches!(mode, "disable" | "allow") && has_remote_host(url) {
                        return Err(format!(
                            "{what}: sslmode={mode} is only allowed for a server on this machine; \
                             other servers are always reached over TLS with certificate checks"
                        ));
                    }
                    if mode == "verify-ca" && backend.ca.is_none() {
                        return Err(format!(
                            "{what}: sslmode = \"verify-ca\" needs `ca`, the CA certificate file"
                        ));
                    }
                    if backend.client_cert.is_some() != backend.client_key.is_some() {
                        return Err(format!(
                            "{what}: client_cert and client_key go together: set both or neither"
                        ));
                    }
                    if mode == "disable" && backend.client_cert.is_some() {
                        return Err(format!(
                            "{what}: client_cert needs TLS, but sslmode=disable turns it off"
                        ));
                    }
                    if let Some(credentials) = &backend.credentials {
                        credentials
                            .parse::<scribe_secrets::SecretRef>()
                            .map_err(|e| format!("{what}: credentials: {e}"))?;
                    }
                    if let Some(key) = &backend.client_key {
                        key.parse::<scribe_secrets::SecretRef>()
                            .map_err(|e| format!("{what}: client_key: {e}"))?;
                    }
                }
            }
            forbid("path", backend.path.is_some())
        }
    }
}

/// The `sslmode` in a URL's query, if any.
fn url_sslmode(url: &str) -> Option<&str> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    query.split('&').find_map(|kv| kv.strip_prefix("sslmode="))
}

/// Whether the URL names a server that isn't on this machine (not loopback, not a Unix socket).
fn has_remote_host(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let hosts = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    hosts.split(',').any(|h| {
        let host = if let Some(v6) = h.strip_prefix('[') {
            v6.split(']').next().unwrap_or("")
        } else {
            h.split(':').next().unwrap_or("")
        };
        !host.is_empty() && !host.starts_with('/') && !scribe_net::is_loopback(host)
    })
}

/// `sslmode=disable` (or `allow`) in the URL for a server that isn't on this machine
/// (specs 12.1.1).
#[cfg(test)]
fn plaintext_to_remote(url: &str) -> bool {
    matches!(url_sslmode(url), Some("disable" | "allow")) && has_remote_host(url)
}

/// `postgres://user:secret@host/db` has a password; `postgres://user@host/db` doesn't.
fn url_has_password(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    authority
        .rsplit_once('@')
        .is_some_and(|(user_info, _)| user_info.contains(':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod functional {
        use super::*;

        #[test]
        fn line_and_column() {
            let text = "a = 1\nbb = 2\n";
            assert_eq!(line_column(text, 0), (1, 1));
            assert_eq!(line_column(text, 6), (2, 1));
            assert_eq!(line_column(text, 9), (2, 4));
        }

        #[test]
        fn spots_passwords_in_urls() {
            assert!(url_has_password("postgres://scribe:secret@db/scribe"));
            assert!(!url_has_password("postgres://scribe@db:5432/scribe"));
            assert!(!url_has_password("postgres://db/scribe?sslmode=require"));
        }

        #[test]
        fn spots_plaintext_to_remote_servers() {
            assert!(plaintext_to_remote(
                "postgres://u@db.example.com/s?sslmode=disable"
            ));
            assert!(plaintext_to_remote(
                "postgres://u@192.0.2.1:5432/s?a=1&sslmode=allow"
            ));
            assert!(!plaintext_to_remote(
                "postgres://u@localhost/s?sslmode=disable"
            ));
            assert!(!plaintext_to_remote(
                "postgres://u@[::1]:5432/s?sslmode=disable"
            ));
            assert!(!plaintext_to_remote(
                "postgres://u@db.example.com/s?sslmode=require"
            ));
            assert!(!plaintext_to_remote("postgres://u@db.example.com/s"));
        }
    }
}
