//! TLS proxy module (specs 7.4.10): full URLs inside TLS, for the programs and hosts the user
//! picks. TLS hides everything but the host's name from a sensor, so this module is a proxy on a
//! loopback address instead: a program is pointed at it (`HTTPS_PROXY`), and the connections to the
//! hosts in `decrypt` are decrypted, recorded as `tlsproxy.request` (method and URL, shortened by
//! `[modules.url] query`) and encrypted again. Everything else passes through untouched.
//!
//! It is off until listed, decrypts nothing until hosts are named, and works only for programs
//! that trust the authority it makes on this computer ([`ca`]). Headers, cookies and bodies are
//! never stored.

#[cfg(any(feature = "server", feature = "client"))]
pub mod api;
pub mod ca;
pub mod http;
pub mod proxy;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::{FlowKind, Protocol};
use scribe_module_api::{
    Access, Call, ConfigDoc, FlowContext, FlowHook, HookOutput, Manifest, Module, ModuleContext,
    ModuleError, ModuleHealth, RecordKind, Reload, SectionError,
};
use serde::Deserialize;
use serde_json::{json, Value};

use ca::Ca;
use proxy::{lock, Shared};

pub const ID: &str = "tlsproxy";
pub const REQUEST: &str = "tlsproxy.request";
/// Module-state key: when the authority's certificate ends.
const CA_UNTIL: &str = "ca_until_ms";
/// The health says so when the certificate ends sooner than this.
const CA_WARN: Duration = Duration::from_secs(30 * 86_400);

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Section {
    listen: String,
    decrypt: Vec<String>,
    never: Vec<String>,
}

impl Default for Section {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8899".into(),
            decrypt: vec![],
            never: vec![],
        }
    }
}

struct Running {
    /// Dropping it ends the proxy's thread and its connections.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// The address in use (`listen` may name port 0).
    addr: SocketAddr,
    ca_until: Option<SystemTime>,
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Hook(Arc<Shared>);

impl FlowHook for Hook {
    /// The proxy's connections are scribed's own: the note says for which program.
    fn on_flow(&self, flow: &FlowContext<'_>) -> HookOutput {
        let e = flow.event;
        if e.kind != FlowKind::NewFlow
            || e.proto != Protocol::Tcp
            || self.0.paused.load(Ordering::Relaxed)
        {
            return HookOutput::none();
        }
        match self.0.opened_for(e.src) {
            Some(program) => HookOutput::note(json!({
                "for": program.as_deref().unwrap_or("unknown program"),
            })),
            None => HookOutput::none(),
        }
    }
}

pub struct TlsproxyModule {
    manifest: Manifest,
    shared: Arc<Shared>,
    hook: Hook,
    section: Section,
    listen: SocketAddr,
    url: scribe_module_url::Settings,
    /// Used instead of the system's certificate rules (tests).
    upstream: Option<Arc<rustls::ClientConfig>>,
    running: Option<Running>,
}

impl Default for TlsproxyModule {
    fn default() -> Self {
        let mut manifest = Manifest::new(
            ID,
            1,
            "Records full URLs inside TLS for the programs you point at it: a local HTTPS proxy \
             that decrypts only the hosts you name in the config and passes everything else on \
             untouched. Headers, cookies and content are never stored.",
        );
        manifest.records.push(RecordKind {
            name: REQUEST,
            schema: 1,
        });
        for name in ["list", "certificate"] {
            manifest.calls.push(Call {
                name,
                access: Access::Read,
            });
        }
        let shared = Arc::<Shared>::default();
        Self {
            manifest,
            hook: Hook(shared.clone()),
            shared,
            section: Section::default(),
            listen: SocketAddr::from(([127, 0, 0, 1], 8899)),
            url: Default::default(),
            upstream: None,
            running: None,
        }
    }
}

impl TlsproxyModule {
    /// Checks the servers' certificates by `config` instead of the system's rules, for tests
    /// against servers with certificates of their own.
    pub fn with_upstream(mut self, config: Arc<rustls::ClientConfig>) -> Self {
        self.upstream = Some(config);
        self
    }

    /// The address the proxy listens on, while it runs.
    pub fn addr(&self) -> Option<SocketAddr> {
        self.running.as_ref().map(|r| r.addr)
    }

    fn load_key(&self, data_dir: Option<&std::path::Path>) -> Result<(), ModuleError> {
        let key = scribe_module_url::hash_key(&self.url, data_dir)?;
        let mut rules = lock(&self.shared.rules);
        rules.query = self.url.query;
        rules.hash_key = key;
        Ok(())
    }
}

/// `*`, or a host's name or address as `CONNECT` gives it.
fn host_list(
    names: &[String],
    key: &str,
    all: bool,
    doc: &ConfigDoc<'_>,
) -> Result<Vec<String>, SectionError> {
    names
        .iter()
        .map(|name| {
            let host = name.trim().trim_start_matches("*.");
            if host == "*" && all {
                return Ok("*".to_owned());
            }
            let ip = host.parse::<std::net::IpAddr>().ok();
            ip.map(|ip| ip.to_string())
                .or_else(|| scribe_enrich::tls::valid_host(host.as_bytes()))
                .ok_or_else(|| {
                    SectionError::new(
                        format!("[modules.tlsproxy] {key}: `{name}` is not a host name"),
                        doc.span_of(&["modules", ID, key]),
                    )
                })
        })
        .collect()
}

impl Module for TlsproxyModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn configure(&mut self, doc: &ConfigDoc<'_>) -> Result<Reload, ModuleError> {
        let section: Section = doc.section(ID)?;
        let listen: Option<SocketAddr> = section.listen.parse().ok();
        // Anyone who can reach it can use it, and what it hears first is not encrypted.
        let Some(listen) = listen.filter(|a| a.ip().is_loopback()) else {
            return Err(SectionError::new(
                "[modules.tlsproxy] listen must be a loopback address and a port, e.g. \
                 \"127.0.0.1:8899\"",
                doc.span_of(&["modules", ID, "listen"]),
            )
            .into());
        };
        let decrypt = host_list(&section.decrypt, "decrypt", true, doc)?;
        let never = host_list(&section.never, "never", false, doc)?;
        self.url = scribe_module_url::settings(doc)?;
        if self.running.is_some() {
            let dir = lock(&self.shared.ctx)
                .as_ref()
                .and_then(|c| c.data_dir.clone());
            self.load_key(dir.as_deref())?;
        }
        {
            let mut rules = lock(&self.shared.rules);
            rules.decrypt = decrypt;
            rules.never = never;
        }
        let old = std::mem::replace(&mut self.section, section);
        if self.running.is_some() && listen != self.listen {
            self.section.listen = old.listen;
            return Ok(Reload::NeedsRestart(vec!["modules.tlsproxy.listen".into()]));
        }
        self.listen = listen;
        Ok(Reload::Live)
    }

    fn start(&mut self, ctx: ModuleContext) -> Result<(), ModuleError> {
        self.running = None;
        self.load_key(ctx.data_dir.as_deref())?;
        let fail =
            |what: &str, e: &dyn std::fmt::Display| ModuleError::Start(format!("{what}: {e}"));
        let now = ctx.now();
        let ca = Ca::open(ctx.data_dir.as_deref(), now).map_err(|e| fail("its certificate", &e))?;
        let ca_until = if ca.fresh {
            let until = now + ca::CA_LIFE;
            let ms = until
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            ctx.emitter.put_state(CA_UNTIL, Value::from(ms));
            Some(until)
        } else {
            let ms = ctx.state.get(CA_UNTIL).and_then(Value::as_u64);
            ms.map(|ms| UNIX_EPOCH + Duration::from_millis(ms))
        };
        let upstream = match &self.upstream {
            Some(config) => config.clone(),
            None => scribe_net::tls_config(None).map_err(|e| fail("TLS", &e))?,
        };
        let mut upstream = rustls::ClientConfig::clone(&upstream);
        upstream.alpn_protocols = vec![proxy::ALPN.to_vec()];

        let listen = |e: &dyn std::fmt::Display| fail(&format!("listening on {}", self.listen), e);
        let listener = std::net::TcpListener::bind(self.listen).map_err(|e| listen(&e))?;
        listener.set_nonblocking(true).map_err(|e| listen(&e))?;
        let addr = listener.local_addr().map_err(|e| listen(&e))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| fail("its thread", &e))?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let shared = self.shared.clone();
        *lock(&shared.ctx) = Some(ctx);
        shared.paused.store(false, Ordering::Relaxed);
        let thread = std::thread::Builder::new()
            .name("tlsproxy".into())
            .spawn(move || {
                runtime.block_on(async {
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(listener) => listener,
                        Err(e) => return tracing::error!("tlsproxy: {e}"),
                    };
                    tokio::select! {
                        () = proxy::run(listener, shared, Arc::new(ca), Arc::new(upstream)) => {}
                        _ = stopped => {}
                    }
                });
                // Not waiting for a name lookup under way.
                runtime.shutdown_background();
            })
            .map_err(|e| fail("its thread", &e))?;
        self.running = Some(Running {
            stop: Some(stop),
            thread: Some(thread),
            addr,
            ca_until,
        });
        Ok(())
    }

    /// Programs still need their connections while scribed hibernates: they pass, new ones
    /// undecrypted, and nothing is recorded.
    fn pause(&mut self) {
        self.shared.paused.store(true, Ordering::Relaxed);
    }

    fn resume(&mut self) {
        self.shared.paused.store(false, Ordering::Relaxed);
    }

    fn stop(&mut self) {
        self.running = None;
        *lock(&self.shared.ctx) = None;
    }

    fn health(&self) -> ModuleHealth {
        let Some(running) = &self.running else {
            return ModuleHealth::Healthy;
        };
        if running.thread.as_ref().is_some_and(|t| t.is_finished()) {
            return ModuleHealth::Unhealthy("the proxy stopped; restart scribed".into());
        }
        let now = lock(&self.shared.ctx).as_ref().map(|c| c.now());
        match (now, running.ca_until) {
            (Some(now), Some(until)) if until < now + CA_WARN => ModuleHealth::Degraded(format!(
                "its certificate ends {}: delete {} and {} in data_dir and restart scribed for a \
                 new one, then trust that",
                scribe_core::time::rfc3339(until),
                ca::KEY_FILE,
                ca::CERT_FILE,
            )),
            _ => ModuleHealth::Healthy,
        }
    }

    fn details(&self) -> Option<Value> {
        let running = self.running.as_ref()?;
        let c = &self.shared.counters;
        let n = |v: &std::sync::atomic::AtomicU64| v.load(Ordering::Relaxed);
        let rules = lock(&self.shared.rules);
        let list = |names: &[String]| match names {
            [] => "nothing yet: name hosts in [modules.tlsproxy] decrypt".to_owned(),
            names if names.iter().any(|n| n == "*") => "every host".to_owned(),
            names => names.join(", "),
        };
        let mut details = json!({
            "listening": running.addr.to_string(),
            "decrypts": list(&rules.decrypt),
            "connections": n(&c.connections),
            "decrypted": n(&c.decrypted),
            "requests": n(&c.requests),
            "failed": n(&c.failed),
        });
        if !rules.never.is_empty() {
            details["never"] = json!(rules.never.join(", "));
        }
        if let Some(until) = running.ca_until {
            details["certificate_until"] = json!(scribe_core::time::rfc3339(until));
        }
        let refused = lock(&self.shared.refused);
        if !refused.is_empty() {
            details["certificate_refused"] = json!(*refused);
        }
        Some(details)
    }

    fn effective_config(&self) -> Option<toml::Table> {
        let mut table = toml::Table::new();
        table.insert("listen".into(), self.section.listen.clone().into());
        let rules = lock(&self.shared.rules);
        table.insert("decrypt".into(), rules.decrypt.clone().into());
        table.insert("never".into(), rules.never.clone().into());
        Some(table)
    }

    fn flow_hook(&self) -> Option<&dyn FlowHook> {
        Some(&self.hook)
    }
}
