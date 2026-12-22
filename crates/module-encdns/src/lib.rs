//! Encrypted DNS detector (plan phase 14): notes flows to DNS-over-TLS, DNS-over-QUIC and
//! DNS-over-HTTPS resolvers, records which program used which resolver, and signals
//! `encdns.resolver` for programs not in `[modules.encdns] allow_processes`.
//!
//! The lookups inside stay unread (they are encrypted). What the module adds is *that* a program
//! resolved names around the system resolver, which explains later hosts that scribe can only
//! track by address (`unresolved`). Detection rules: [`detect`].
//!
//! Outputs, per new flow it recognises:
//! - note `encdns`: `{ "protocol": "dot" | "doq" | "doh", "resolver": <name or address> }`;
//! - record `encdns.use` (schema 1), host = the resolver, payload `protocol`, `resolver`,
//!   `process` (path or null), `port`;
//! - signal `encdns.resolver` unless the program is allowed. Like every module signal it counts
//!   only with a score in `[policy.scores]` and only for hosts not on the baseline.

#[cfg(any(feature = "server", feature = "client"))]
pub mod api;
pub mod detect;
pub mod resolvers;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use scribe_core::ModuleRecord;
use scribe_module_api::{
    Access, Call, ConfigDoc, FlowContext, FlowHook, HookOutput, Manifest, Module, ModuleContext,
    ModuleError, ModuleHealth, RecordKind, Reload, SectionError, Signal,
};
use serde::Deserialize;
use serde_json::json;

pub use detect::{detect, Detection, Kind};
pub use resolvers::ResolverList;

pub const ID: &str = "encdns";
pub const USE: &str = "encdns.use";
pub const SIGNAL: &str = "encdns.resolver";

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Section {
    builtin: bool,
    resolvers: Vec<String>,
    resolver_file: String,
    allow_processes: Vec<String>,
}

impl Default for Section {
    fn default() -> Self {
        Self {
            builtin: true,
            resolvers: Vec::new(),
            resolver_file: String::new(),
            allow_processes: Vec::new(),
        }
    }
}

/// The settings the module runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Include [`resolvers::BUILTIN`].
    pub builtin: bool,
    /// More DoH resolver names from the config.
    pub resolvers: Vec<String>,
    /// A file of more names, one per line.
    pub resolver_file: Option<PathBuf>,
    /// Programs that may use encrypted DNS without the signal: a full path, or a file name
    /// (no `/` or `\`) that matches the program in any folder.
    pub allow_processes: Vec<String>,
    /// The resolver list built from the three sources above.
    pub list: ResolverList,
    /// Lines of `resolver_file` that weren't a host name.
    pub file_skipped: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            builtin: true,
            resolvers: Vec::new(),
            resolver_file: None,
            allow_processes: Vec::new(),
            list: ResolverList::new(resolvers::BUILTIN),
            file_skipped: 0,
        }
    }
}

impl Settings {
    /// Whether `process` may use encrypted DNS without the signal.
    pub fn allowed(&self, process: Option<&str>) -> bool {
        let Some(path) = process else {
            return false;
        };
        let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
        self.allow_processes.iter().any(|a| {
            if a.contains(['/', '\\']) {
                a == path
            } else {
                a == file
            }
        })
    }
}

/// Read `[modules.encdns]` and build the resolver list.
pub fn settings(doc: &ConfigDoc<'_>) -> Result<Settings, SectionError> {
    let section: Section = doc.section(ID)?;
    let mut list = if section.builtin {
        ResolverList::new(resolvers::BUILTIN)
    } else {
        ResolverList::default()
    };
    for name in &section.resolvers {
        if !list.add(name) {
            return Err(SectionError::new(
                format!("resolvers: `{name}` is not a host name"),
                doc.span_of(&["modules", ID, "resolvers"]),
            ));
        }
    }
    let mut file_skipped = 0;
    let resolver_file = match section.resolver_file.trim() {
        "" => None,
        path => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                SectionError::new(
                    format!("resolver_file {path}: {e}"),
                    doc.span_of(&["modules", ID, "resolver_file"]),
                )
            })?;
            let (names, skipped) = resolvers::parse_file(&text);
            file_skipped = skipped;
            for n in names.names() {
                list.add(n);
            }
            Some(PathBuf::from(path))
        }
    };
    for p in &section.allow_processes {
        if p.trim().is_empty() {
            return Err(SectionError::new(
                "allow_processes has an empty entry",
                doc.span_of(&["modules", ID, "allow_processes"]),
            ));
        }
    }
    Ok(Settings {
        builtin: section.builtin,
        resolvers: section.resolvers,
        resolver_file,
        allow_processes: section.allow_processes,
        list,
        file_skipped,
    })
}

struct Hook {
    ctx: Mutex<Option<ModuleContext>>,
    settings: Mutex<Arc<Settings>>,
    paused: AtomicBool,
}

impl FlowHook for Hook {
    fn on_flow(&self, flow: &FlowContext<'_>) -> HookOutput {
        if self.paused.load(Ordering::Relaxed) {
            return HookOutput::none();
        }
        let settings = self.settings.lock().unwrap().clone();
        let Some(found) = detect(flow.event, flow.head, &settings.list) else {
            return HookOutput::none();
        };
        let event = flow.event;
        let process = event.process_path.as_deref();
        if let Some(ctx) = self.ctx.lock().unwrap().as_ref() {
            ctx.emitter.record(ModuleRecord {
                ts: event.ts,
                module: ID.into(),
                kind: USE.into(),
                schema: 1,
                host: Some(found.resolver.clone()),
                payload: json!({
                    "protocol": found.kind.name(),
                    "resolver": found.resolver,
                    "process": process,
                    "port": event.dst_port,
                }),
            });
        }
        let mut out = HookOutput::note(json!({
            "protocol": found.kind.name(),
            "resolver": found.resolver,
        }));
        if !settings.allowed(process) {
            out.signals.push(Signal {
                reason: SIGNAL.into(),
                detail: Some(format!(
                    "{} to {} by {}",
                    found.kind.name(),
                    found.resolver,
                    process.unwrap_or("an unknown program")
                )),
            });
        }
        out
    }
}

pub struct EncdnsModule {
    manifest: Manifest,
    hook: Arc<Hook>,
}

impl Default for EncdnsModule {
    fn default() -> Self {
        let mut manifest = Manifest::new(
            ID,
            1,
            "Spots programs that look up names over encrypted DNS (DNS over TLS, QUIC or HTTPS) \
             with known resolvers: they bypass the system's resolver, so the names they look up \
             stay hidden.",
        );
        manifest.records.push(RecordKind {
            name: USE,
            schema: 1,
        });
        manifest.calls.push(Call {
            name: "list",
            access: Access::Read,
        });
        Self {
            manifest,
            hook: Arc::new(Hook {
                ctx: Mutex::new(None),
                settings: Mutex::new(Arc::new(Settings::default())),
                paused: AtomicBool::new(false),
            }),
        }
    }
}

impl EncdnsModule {
    pub fn settings(&self) -> Arc<Settings> {
        self.hook.settings.lock().unwrap().clone()
    }
}

impl Module for EncdnsModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn configure(&mut self, doc: &ConfigDoc<'_>) -> Result<Reload, ModuleError> {
        *self.hook.settings.lock().unwrap() = Arc::new(settings(doc)?);
        Ok(Reload::Live)
    }

    fn start(&mut self, ctx: ModuleContext) -> Result<(), ModuleError> {
        *self.hook.ctx.lock().unwrap() = Some(ctx);
        self.hook.paused.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn pause(&mut self) {
        self.hook.paused.store(true, Ordering::Relaxed);
    }

    fn resume(&mut self) {
        self.hook.paused.store(false, Ordering::Relaxed);
    }

    fn stop(&mut self) {
        *self.hook.ctx.lock().unwrap() = None;
    }

    fn health(&self) -> ModuleHealth {
        match self.settings().file_skipped {
            0 => ModuleHealth::Healthy,
            n => ModuleHealth::Degraded(format!(
                "resolver_file: {n} line(s) are not host names and were skipped"
            )),
        }
    }

    fn effective_config(&self) -> Option<toml::Table> {
        let s = self.settings();
        let mut table = toml::Table::new();
        table.insert("builtin".into(), s.builtin.into());
        table.insert(
            "resolvers".into(),
            toml::Value::Array(s.resolvers.iter().map(|r| r.as_str().into()).collect()),
        );
        table.insert(
            "resolver_file".into(),
            s.resolver_file
                .as_ref()
                .map_or(String::new(), |p| p.display().to_string())
                .into(),
        );
        table.insert(
            "allow_processes".into(),
            toml::Value::Array(
                s.allow_processes
                    .iter()
                    .map(|r| r.as_str().into())
                    .collect(),
            ),
        );
        table.insert("resolver_names".into(), (s.list.len() as i64).into());
        Some(table)
    }

    fn flow_hook(&self) -> Option<&dyn FlowHook> {
        Some(self.hook.as_ref())
    }
}
