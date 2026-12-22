//! Heartbeat module (specs 12.1.1, NFR-18): every `[modules.heartbeat] every` (default 60 s) it
//! records `heartbeat.beat`, so a central sink shows a stopped scribed as missing beats and
//! deleted rows as gaps in the beats' numbers.
//!
//! Payload (schema 1): `seq` (counts up from 1 across restarts; the last number is kept in
//! module state), `started_ms` (when this run of the module started), `every_s`, `version`
//! (scribe's) and `first` (true for the beat sent at start). No beats while scribed hibernates:
//! hibernation's own audit records explain that gap.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::{HumanDuration, ModuleRecord, VERSION};
use scribe_module_api::{
    ConfigDoc, Manifest, Module, ModuleContext, ModuleError, ModuleHealth, RecordKind, Reload,
    SectionError, Source,
};
use serde::Deserialize;
use serde_json::{json, Value};

pub const ID: &str = "heartbeat";
pub const BEAT: &str = "heartbeat.beat";
/// Module-state key holding the last beat's number.
pub const SEQ_KEY: &str = "seq";
/// Allowed range for `every`.
pub const MIN_EVERY: Duration = Duration::from_secs(5);
pub const MAX_EVERY: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Section {
    every: HumanDuration,
}

impl Default for Section {
    fn default() -> Self {
        Self {
            every: HumanDuration::from_secs(60),
        }
    }
}

pub struct HeartbeatModule {
    manifest: Manifest,
    every: Duration,
    ctx: Option<ModuleContext>,
    paused: bool,
    seq: u64,
    started: SystemTime,
}

impl Default for HeartbeatModule {
    fn default() -> Self {
        let mut manifest = Manifest::new(
            ID,
            1,
            "Writes a numbered heartbeat to the event sinks at a fixed interval, so a central \
             database can tell a computer that is quiet from one that stopped reporting or was \
             tampered with.",
        );
        manifest.records.push(RecordKind {
            name: BEAT,
            schema: 1,
        });
        Self {
            manifest,
            every: Section::default().every.into(),
            ctx: None,
            paused: false,
            seq: 0,
            started: UNIX_EPOCH,
        }
    }
}

fn millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl HeartbeatModule {
    fn beat(&mut self, now: SystemTime, first: bool) {
        let Some(ctx) = &self.ctx else { return };
        self.seq += 1;
        ctx.emitter.record(ModuleRecord {
            ts: now,
            module: ID.into(),
            kind: BEAT.into(),
            schema: 1,
            host: None,
            payload: json!({
                "seq": self.seq,
                "started_ms": millis(self.started),
                "every_s": self.every.as_secs(),
                "version": VERSION,
                "first": first,
            }),
        });
        ctx.emitter.put_state(SEQ_KEY, Value::from(self.seq));
    }
}

impl Module for HeartbeatModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn configure(&mut self, doc: &ConfigDoc<'_>) -> Result<Reload, ModuleError> {
        let section: Section = doc.section(ID)?;
        let every: Duration = section.every.into();
        if !(MIN_EVERY..=MAX_EVERY).contains(&every) {
            return Err(SectionError::new(
                format!(
                    "[modules.heartbeat] every must be between {}s and {}s",
                    MIN_EVERY.as_secs(),
                    MAX_EVERY.as_secs()
                ),
                doc.span_of(&["modules", ID, "every"]),
            )
            .into());
        }
        if self.ctx.is_some() && every != self.every {
            return Ok(Reload::NeedsRestart(vec!["modules.heartbeat.every".into()]));
        }
        self.every = every;
        Ok(Reload::Live)
    }

    fn start(&mut self, ctx: ModuleContext) -> Result<(), ModuleError> {
        self.seq = ctx.state.get(SEQ_KEY).and_then(Value::as_u64).unwrap_or(0);
        self.started = ctx.now();
        self.paused = false;
        let now = self.started;
        self.ctx = Some(ctx);
        self.beat(now, true);
        Ok(())
    }

    fn pause(&mut self) {
        self.paused = true;
    }

    fn resume(&mut self) {
        self.paused = false;
    }

    fn stop(&mut self) {
        self.ctx = None;
    }

    fn health(&self) -> ModuleHealth {
        ModuleHealth::Healthy
    }

    fn effective_config(&self) -> Option<toml::Table> {
        let mut table = toml::Table::new();
        table.insert(
            "every".into(),
            toml::Value::String(HumanDuration::from_secs(self.every.as_secs()).to_string()),
        );
        Some(table)
    }

    fn source(&mut self) -> Option<&mut dyn Source> {
        Some(self)
    }
}

impl Source for HeartbeatModule {
    fn interval(&self) -> Duration {
        self.every
    }

    fn tick(&mut self, now: SystemTime) {
        if !self.paused {
            self.beat(now, false);
        }
    }
}
