//! Connection settings: the URL (no password in it), the password from `credentials`, an optional
//! `schema`, and the TLS rule of specs 12.1.1: a server that isn't on this machine is reached only
//! over TLS with its certificate checked (the system trust store, or `ca`); `sslmode=disable` is
//! refused for it. A loopback or Unix-socket server may go without TLS. See `Settings::from_options`.

use std::str::FromStr;
use std::sync::Arc;

use scribe_storage_api::{required_option, BackendOptions, Result, StorageError};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::{Client, Config, NoTls};

use crate::{tls, KIND};

#[derive(Clone)]
pub struct Settings {
    config: Config,
    tls: Option<Arc<tokio_postgres_rustls::MakeRustlsConnect>>,
    schema: Option<String>,
    /// For messages: host and database, never the user or password.
    pub label: String,
    /// Written into every event and metric row (option `machine`, schema v5).
    pub machine: Option<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("label", &self.label)
            .field("tls", &self.tls.is_some())
            .field("schema", &self.schema)
            .field("machine", &self.machine)
            .finish()
    }
}

fn config_error(message: String) -> StorageError {
    StorageError::Config(format!("{KIND}: {message}"))
}

/// The server's own message: tokio-postgres' `Display` says only "db error" for errors the server
/// sent.
pub fn describe(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => match db.detail() {
            Some(detail) => format!("{} ({detail})", db.message()),
            None => db.message().to_owned(),
        },
        None => e.to_string(),
    }
}

fn read_secret(reference: &str, what: &str) -> Result<scribe_secrets::Secret> {
    let reference: scribe_secrets::SecretRef = reference
        .parse()
        .map_err(|e| config_error(format!("{what}: {e}")))?;
    scribe_secrets::read(&reference).map_err(|e| config_error(format!("{what}: {e}")))
}

fn is_local(host: &Host) -> bool {
    match host {
        Host::Tcp(name) => scribe_net::is_loopback(name),
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

/// A schema name scribed may put in SQL unquoted: lower-case letters, digits and `_`.
fn check_schema(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit();
    if ok {
        Ok(())
    } else {
        Err(config_error(format!(
            "schema `{name}`: use lower-case letters, digits and `_`, not starting with a digit"
        )))
    }
}

/// `sslmode`, as libpq names it; `Auto` is the default when neither the option nor the URL
/// sets one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl Mode {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "" => Mode::Auto,
            "disable" => Mode::Disable,
            "allow" => Mode::Allow,
            "prefer" => Mode::Prefer,
            "require" => Mode::Require,
            "verify-ca" => Mode::VerifyCa,
            "verify-full" => Mode::VerifyFull,
            other => {
                return Err(config_error(format!(
                    "sslmode `{other}`: use verify-full, verify-ca, require, prefer or disable"
                )))
            }
        })
    }
}

/// Takes `sslmode=…` out of a URL's query: tokio-postgres knows only disable / prefer / require,
/// and scribed decides the TLS settings itself.
fn take_sslmode(url: &str) -> (String, Option<String>) {
    let Some((base, query)) = url.split_once('?') else {
        return (url.to_owned(), None);
    };
    let mut mode = None;
    let rest: Vec<&str> = query
        .split('&')
        .filter(|kv| match kv.strip_prefix("sslmode=") {
            Some(v) => {
                mode = Some(v.to_owned());
                false
            }
            None => true,
        })
        .collect();
    let url = if rest.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    (url, mode)
}

impl Settings {
    /// From the backend options: `url` (required), `credentials` (secret reference holding the
    /// password), `schema` (tables in this schema instead of `public`; created if missing),
    /// `sslmode`, `ca`, `client_cert`, `client_key` (secret reference holding the PEM key).
    ///
    /// TLS (specs 12.1.1): a server on another machine always gets TLS with its certificate
    /// checked: `verify-full` (the default; `require` and `prefer` mean the same there) or
    /// `verify-ca`; `disable` and `allow` are refused for it. A server on this machine goes
    /// without TLS unless `sslmode`, `ca` or a client certificate asks for it.
    pub fn from_options(options: &BackendOptions) -> Result<Self> {
        let (url, url_mode) = take_sslmode(required_option(options, KIND, "url")?);
        let mode = match (url_mode, options.get("sslmode")) {
            (Some(a), Some(b)) if a != *b => {
                return Err(config_error(format!(
                    "sslmode is `{a}` in the url but `{b}` in the option; set it in one place"
                )))
            }
            (Some(m), _) => Mode::parse(&m)?,
            (None, Some(m)) => Mode::parse(m)?,
            (None, None) => Mode::Auto,
        };
        let mut config =
            Config::from_str(&url).map_err(|e| config_error(format!("url can't be read: {e}")))?;
        if let Some(reference) = options.get("credentials") {
            let secret = read_secret(reference, "credentials")?;
            config.password(secret.expose());
        }
        let schema = options.get("schema").cloned();
        if let Some(schema) = &schema {
            check_schema(schema)?;
        }
        let hosts = config.get_hosts().to_vec();
        if hosts.is_empty() {
            return Err(config_error("url names no host".into()));
        }
        let local = hosts.iter().all(is_local);

        let ca = match options.get("ca") {
            Some(path) => tls::read_certificates(path, "ca").map_err(config_error)?,
            None => Vec::new(),
        };
        let client = match (options.get("client_cert"), options.get("client_key")) {
            (None, None) => None,
            (Some(cert), Some(key)) => {
                let chain = tls::read_certificates(cert, "client_cert").map_err(config_error)?;
                let secret = read_secret(key, "client_key")?;
                let key = tls::read_key(secret.expose())
                    .map_err(|e| config_error(format!("client_key: {e}")))?;
                Some((chain, key))
            }
            _ => {
                return Err(config_error(
                    "client_cert and client_key go together: set both or neither".into(),
                ))
            }
        };
        let wants_tls = !ca.is_empty() || client.is_some();
        let checked = |ca: &Vec<_>| {
            if ca.is_empty() {
                tls::Check::None
            } else {
                tls::Check::Chain
            }
        };
        // (TLS check, tokio-postgres mode); `None` = plain text.
        let plan = if local {
            match mode {
                Mode::Auto if !wants_tls => None,
                Mode::Disable => None,
                Mode::Auto | Mode::Require => Some((checked(&ca), SslMode::Require)),
                Mode::Allow | Mode::Prefer => Some((checked(&ca), SslMode::Prefer)),
                Mode::VerifyCa => Some((tls::Check::Chain, SslMode::Require)),
                Mode::VerifyFull => Some((tls::Check::Full, SslMode::Require)),
            }
        } else {
            match mode {
                Mode::Disable | Mode::Allow => {
                    let name = if mode == Mode::Disable {
                        "disable"
                    } else {
                        "allow"
                    };
                    return Err(config_error(format!(
                        "sslmode={name} is only allowed for a server on this machine"
                    )));
                }
                // `prefer` could fall back to plain text and `require` checks nothing:
                // a server elsewhere always gets its certificate checked.
                Mode::Auto | Mode::Prefer | Mode::Require | Mode::VerifyFull => {
                    Some((tls::Check::Full, SslMode::Require))
                }
                Mode::VerifyCa => Some((tls::Check::Chain, SslMode::Require)),
            }
        };
        let tls = match plan {
            None => {
                if client.is_some() {
                    return Err(config_error(
                        "client_cert needs TLS, but sslmode=disable turns it off".into(),
                    ));
                }
                config.ssl_mode(SslMode::Disable);
                None
            }
            Some((check, ssl_mode)) => {
                config.ssl_mode(ssl_mode);
                let rustls = tls::client_config(check, tls::Material { ca, client })
                    .map_err(config_error)?;
                Some(Arc::new(tokio_postgres_rustls::MakeRustlsConnect::new(
                    rustls,
                )))
            }
        };
        let label = format!(
            "{}/{}",
            hosts
                .iter()
                .map(|h| match h {
                    Host::Tcp(name) => name.clone(),
                    #[cfg(unix)]
                    Host::Unix(path) => path.display().to_string(),
                })
                .collect::<Vec<_>>()
                .join(","),
            config.get_dbname().unwrap_or("")
        );
        Ok(Self {
            config,
            tls,
            schema,
            label,
            machine: options.get("machine").cloned(),
        })
    }

    pub fn uses_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Connect; the connection runs as a task on the current (worker) runtime.
    pub async fn connect(&self) -> Result<Client> {
        let failed = |e: tokio_postgres::Error| {
            StorageError::Backend(
                format!("{KIND} {}: cannot connect: {}", self.label, describe(&e)).into(),
            )
        };
        let client = match &self.tls {
            Some(tls) => {
                let (client, connection) =
                    self.config.connect((**tls).clone()).await.map_err(failed)?;
                tokio::spawn(connection);
                client
            }
            None => {
                let (client, connection) = self.config.connect(NoTls).await.map_err(failed)?;
                tokio::spawn(connection);
                client
            }
        };
        if let Some(schema) = &self.schema {
            let failed = |e| {
                StorageError::Backend(format!("{KIND}: schema {schema}: {}", describe(&e)).into())
            };
            // Created only when missing: `CREATE SCHEMA IF NOT EXISTS` needs the right to create
            // even when the schema exists, which an insert-only account lacks.
            let exists = client
                .query_opt("SELECT 1 FROM pg_namespace WHERE nspname = $1", &[schema])
                .await
                .map_err(failed)?
                .is_some();
            let create = if exists {
                String::new()
            } else {
                format!("CREATE SCHEMA IF NOT EXISTS {schema}; ")
            };
            client
                .batch_execute(&format!("{create}SET search_path TO {schema}"))
                .await
                .map_err(failed)?;
        }
        Ok(client)
    }
}
