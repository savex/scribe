//! Runs the enabled modules: lifecycle, flow hooks with a time budget, sources on their
//! schedule, and isolation (a panicking module is switched off, the rest keep running; NFR-20).

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use scribe_core::{Clock, Notes, Observation};
use scribe_module_api::{
    Condition, ConfigDoc, DnsTiming, Emitter, FlowContext, LiveFrame, Module, ModuleContext,
    ModuleError, ModuleHealth, Privilege, ProbeHost, ProcessLookup, Reload, Retransmit, Signal,
};
use serde_json::Value;

mod capture;

pub use capture::{from_summary, CaptureError, CaptureInfo, CaptureState};

/// Default time budget for one flow-hook call.
pub const HOOK_BUDGET: Duration = Duration::from_millis(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Configured,
    Running,
    Paused,
    /// Switched off after a fault; the reason is kept for status.
    Failed(String),
    Stopped,
}

/// Why a live frame wasn't given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveError {
    /// No module with that id is built and enabled.
    NoModule,
    /// The module has no live view.
    NoLiveView,
    /// The module refused the request (a section that is off, say).
    Refused(String),
    /// The module is failed or stopped.
    NotRunning(String),
}

/// What `scribe daemon status` and `scribe modules` show per module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleStatus {
    pub id: &'static str,
    pub version: u32,
    pub state: RunState,
    pub health: ModuleHealth,
    /// Hook calls over the time budget.
    pub over_budget: u64,
    /// `Module::details`.
    pub details: Option<serde_json::Value>,
    /// `Module::conditions` (none while the module is not running).
    pub conditions: Vec<Condition>,
}

struct Slot {
    module: Box<dyn Module>,
    state: RunState,
    failed: AtomicBool,
    failure: std::sync::Mutex<Option<String>>,
    over_budget: AtomicU64,
    next_tick: Option<SystemTime>,
    /// Conditions as of the last tick (id, since), to log raises and clears.
    conditions: Vec<(String, SystemTime)>,
    /// The module's output channel, also used for its captures.
    emitter: Option<Arc<dyn Emitter>>,
}

impl Slot {
    fn active(&self) -> bool {
        self.state == RunState::Running && !self.failed.load(Ordering::Relaxed)
    }
}

pub struct ModuleHost {
    slots: Vec<Slot>,
    budget: Duration,
    clock: Option<Arc<dyn Clock>>,
    data_dir: Option<PathBuf>,
    probes: Option<Arc<dyn ProbeHost>>,
    processes: Option<Arc<dyn ProcessLookup>>,
    captures: capture::Captures,
}

impl ModuleHost {
    /// Configure each module from `doc`. The config was checked already, so an error here is a bug
    /// in the module; it is returned with the module's id.
    pub fn new(modules: Vec<Box<dyn Module>>, doc: &ConfigDoc<'_>) -> Result<Self, String> {
        let mut slots = Vec::new();
        for mut module in modules {
            let id = module.manifest().id;
            module
                .configure(doc)
                .map_err(|e| format!("module {id}: {e}"))?;
            slots.push(Slot {
                module,
                state: RunState::Configured,
                failed: AtomicBool::new(false),
                failure: std::sync::Mutex::new(None),
                over_budget: AtomicU64::new(0),
                next_tick: None,
                conditions: Vec::new(),
                emitter: None,
            });
        }
        Ok(Self {
            slots,
            budget: HOOK_BUDGET,
            clock: None,
            data_dir: None,
            probes: None,
            processes: None,
            captures: capture::Captures::default(),
        })
    }

    pub fn with_budget(mut self, budget: Duration) -> Self {
        self.budget = budget;
        self
    }

    /// The directory modules keep their files in (`data_dir`).
    pub fn with_data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = Some(dir);
        self
    }

    /// The kernel probe host, given to modules that declare `Privilege::Bpf`.
    pub fn with_probes(mut self, probes: Arc<dyn ProbeHost>) -> Self {
        self.probes = Some(probes);
        self
    }

    /// Tells modules which program has a connection open.
    pub fn with_processes(mut self, processes: Arc<dyn ProcessLookup>) -> Self {
        self.processes = Some(processes);
        self
    }

    pub fn ids(&self) -> Vec<&'static str> {
        self.slots.iter().map(|s| s.module.manifest().id).collect()
    }

    /// Whether any running module needs payload bytes past the ClientHello / `Host` header.
    pub fn needs_payload(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.active() && s.module.manifest().needs.payload)
    }

    /// Start every module. `emitter` gives each module its output channel; `state` its stored
    /// state. A module that fails to start is marked failed; the others still start.
    pub fn start(
        &mut self,
        clock: Arc<dyn Clock>,
        emitter: impl Fn(&'static str) -> Arc<dyn Emitter>,
        mut state: BTreeMap<String, BTreeMap<String, Value>>,
    ) -> Vec<(&'static str, Result<(), ModuleError>)> {
        let now = clock.now();
        let mut results = Vec::new();
        for slot in &mut self.slots {
            let id = slot.module.manifest().id;
            let out = emitter(id);
            slot.emitter = Some(out.clone());
            let ctx = ModuleContext {
                clock: clock.clone(),
                emitter: out,
                state: state.remove(id).unwrap_or_default(),
                data_dir: self.data_dir.clone(),
                probes: self.probes.clone().filter(|_| {
                    let needs = &slot.module.manifest().needs.privileges;
                    needs.contains(&Privilege::Bpf) || needs.contains(&Privilege::RootCounters)
                }),
                processes: self.processes.clone(),
            };
            let started = guarded(|| slot.module.start(ctx)).unwrap_or_else(|why| {
                Err(ModuleError::Start(format!(
                    "panicked while starting: {why}"
                )))
            });
            match &started {
                Ok(()) => {
                    slot.state = RunState::Running;
                    slot.failed.store(false, Ordering::Relaxed);
                    slot.next_tick = slot.module.source().map(|s| now + s.interval());
                }
                Err(e) => slot.state = RunState::Failed(e.to_string()),
            }
            results.push((id, started));
        }
        self.clock = Some(clock);
        results
    }

    /// Pass a timed DNS answer to every active flow hook.
    pub fn on_dns(&self, dns: &DnsTiming) {
        for slot in self.slots.iter().filter(|s| s.active()) {
            let Some(hook) = slot.module.flow_hook() else {
                continue;
            };
            if let Err(why) = guarded(|| hook.on_dns(dns)) {
                slot.failed.store(true, Ordering::Relaxed);
                *slot.failure.lock().unwrap() = Some(format!("DNS hook panicked: {why}"));
                tracing::error!(
                    module = slot.module.manifest().id,
                    "DNS hook panicked ({why}); module switched off"
                );
            }
        }
    }

    /// Pass a retransmitted TCP segment to every active flow hook.
    pub fn on_retransmit(&self, retransmit: &Retransmit) {
        for slot in self.slots.iter().filter(|s| s.active()) {
            let Some(hook) = slot.module.flow_hook() else {
                continue;
            };
            if let Err(why) = guarded(|| hook.on_retransmit(retransmit)) {
                slot.failed.store(true, Ordering::Relaxed);
                *slot.failure.lock().unwrap() = Some(format!("retransmit hook panicked: {why}"));
                tracing::error!(
                    module = slot.module.manifest().id,
                    "retransmit hook panicked ({why}); module switched off"
                );
            }
        }
    }

    /// Run every active flow hook on one observation. Notes are keyed by module id.
    pub fn on_flow(&self, obs: &Observation) -> (Notes, Vec<Signal>) {
        let mut notes = Notes::new();
        let mut signals = Vec::new();
        let flow = FlowContext::of(obs);
        for slot in self.slots.iter().filter(|s| s.active()) {
            let Some(hook) = slot.module.flow_hook() else {
                continue;
            };
            let started = Instant::now();
            match guarded(|| hook.on_flow(&flow)) {
                Ok(out) => {
                    if started.elapsed() > self.budget {
                        slot.over_budget.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some(note) = out.note {
                        notes.insert(slot.module.manifest().id, note);
                    }
                    signals.extend(out.signals);
                }
                Err(why) => {
                    slot.failed.store(true, Ordering::Relaxed);
                    *slot.failure.lock().unwrap() = Some(format!("flow hook panicked: {why}"));
                    tracing::error!(
                        module = slot.module.manifest().id,
                        "flow hook panicked ({why}); module switched off"
                    );
                }
            }
        }
        (notes, signals)
    }

    /// Tick every source whose interval has passed.
    pub fn tick(&mut self) {
        let Some(clock) = self.clock.clone() else {
            return;
        };
        let now = clock.now();
        for slot in &mut self.slots {
            if !slot.active() || slot.next_tick.is_none_or(|t| t > now) {
                continue;
            }
            let Some(source) = slot.module.source() else {
                continue;
            };
            let interval = source.interval();
            if let Err(why) = guarded(|| source.tick(now)) {
                slot.failed.store(true, Ordering::Relaxed);
                *slot.failure.lock().unwrap() = Some(format!("source panicked: {why}"));
            }
            slot.next_tick = Some(now + interval);
            log_conditions(slot);
        }
        // Live views close what no viewer uses any more (every main-loop tick, about 1 s).
        for slot in self.slots.iter_mut().filter(|s| s.active()) {
            if let Some(live) = slot.module.live() {
                if let Err(why) = guarded(|| live.idle(now)) {
                    slot.failed.store(true, Ordering::Relaxed);
                    *slot.failure.lock().unwrap() = Some(format!("live view panicked: {why}"));
                }
            }
        }
    }

    /// One live frame of `module` for `viewer` (kperf spec 12.2). A paused module answers with
    /// its own note; a failed or stopped one with [`LiveError::NotRunning`].
    pub fn live_frame(
        &mut self,
        module: &str,
        viewer: u64,
        views: &[String],
    ) -> Result<(SystemTime, LiveFrame), LiveError> {
        let now = self.now()?;
        let slot = self.live_slot(module)?;
        let live = slot.module.live().ok_or(LiveError::NoLiveView)?;
        match guarded(|| live.frame(viewer, views, now)) {
            Ok(frame) => frame.map(|f| (now, f)).map_err(LiveError::Refused),
            Err(why) => {
                slot.failed.store(true, Ordering::Relaxed);
                let why = format!("live view panicked: {why}");
                *slot.failure.lock().unwrap() = Some(why.clone());
                Err(LiveError::NotRunning(why))
            }
        }
    }

    fn now(&self) -> Result<SystemTime, LiveError> {
        Ok(self
            .clock
            .as_ref()
            .ok_or_else(|| LiveError::NotRunning("modules are not started".into()))?
            .now())
    }

    /// `module`'s slot when it runs or is paused (its live view says so itself).
    fn live_slot(&mut self, module: &str) -> Result<&mut Slot, LiveError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.module.manifest().id == module)
            .ok_or(LiveError::NoModule)?;
        if slot.failed.load(Ordering::Relaxed) {
            let why = slot.failure.lock().unwrap().clone().unwrap_or_default();
            return Err(LiveError::NotRunning(format!(
                "module {module} failed: {why}"
            )));
        }
        match &slot.state {
            RunState::Running | RunState::Paused => Ok(slot),
            RunState::Failed(why) => Err(LiveError::NotRunning(format!(
                "module {module} failed: {why}"
            ))),
            RunState::Configured | RunState::Stopped => Err(LiveError::NotRunning(format!(
                "module {module} is not running"
            ))),
        }
    }

    /// `viewer` of `module`'s live view went away.
    pub fn live_leave(&mut self, module: &str, viewer: u64) {
        let Some(now) = self.clock.as_ref().map(|c| c.now()) else {
            return;
        };
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.module.manifest().id == module)
        {
            if let Some(live) = slot.module.live() {
                let _ = guarded(|| live.leave(viewer, now));
            }
        }
    }

    /// Re-read every module's section; returns what needs a restart.
    pub fn reconfigure(&mut self, doc: &ConfigDoc<'_>) -> Result<Vec<String>, String> {
        let mut restart = Vec::new();
        for slot in &mut self.slots {
            let id = slot.module.manifest().id;
            match slot.module.configure(doc) {
                Ok(Reload::Live) => {}
                Ok(Reload::NeedsRestart(keys)) => restart.extend(keys),
                Err(e) => return Err(format!("module {id}: {e}")),
            }
        }
        Ok(restart)
    }

    pub fn pause(&mut self) {
        self.capture_interrupted(CaptureState::Hibernated);
        for slot in self
            .slots
            .iter_mut()
            .filter(|s| s.state == RunState::Running)
        {
            slot.module.pause();
            slot.state = RunState::Paused;
        }
    }

    pub fn resume(&mut self) {
        for slot in self
            .slots
            .iter_mut()
            .filter(|s| s.state == RunState::Paused)
        {
            slot.module.resume();
            slot.state = RunState::Running;
        }
    }

    pub fn stop(&mut self) {
        self.capture_interrupted(CaptureState::Stopped("scribed stopping".into()));
        for slot in &mut self.slots {
            if matches!(slot.state, RunState::Running | RunState::Paused) {
                let _ = guarded(|| slot.module.stop());
                slot.state = RunState::Stopped;
            }
        }
    }

    pub fn status(&self) -> Vec<ModuleStatus> {
        self.slots
            .iter()
            .map(|slot| {
                let failure = slot.failure.lock().unwrap().clone();
                let (state, health) = match failure {
                    Some(why) if slot.failed.load(Ordering::Relaxed) => {
                        (RunState::Failed(why.clone()), ModuleHealth::Degraded(why))
                    }
                    _ => {
                        let health = match &slot.state {
                            RunState::Failed(why) => ModuleHealth::Unhealthy(why.clone()),
                            _ => slot.module.health(),
                        };
                        (slot.state.clone(), health)
                    }
                };
                ModuleStatus {
                    id: slot.module.manifest().id,
                    version: slot.module.manifest().version,
                    state,
                    health,
                    over_budget: slot.over_budget.load(Ordering::Relaxed),
                    details: guarded(|| slot.module.details()).ok().flatten(),
                    conditions: if slot.active() {
                        guarded(|| slot.module.conditions()).unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect()
    }
}

/// Run `f`, turning a panic into its message (printed once through tracing, not stderr).
/// One log line for each condition raised and each cleared since the last tick (kperf spec 8).
fn log_conditions(slot: &mut Slot) {
    let now = if slot.active() {
        guarded(|| slot.module.conditions()).unwrap_or_default()
    } else {
        Vec::new()
    };
    let module = slot.module.manifest().id;
    let key = |c: &Condition| (c.id.clone(), c.since);
    for c in &now {
        if !slot.conditions.contains(&key(c)) {
            tracing::warn!(module, condition = %c.id, "condition raised: {} ({})", c.id, c.detail);
        }
    }
    for (id, since) in &slot.conditions {
        if !now.iter().any(|c| &c.id == id && c.since == *since) {
            tracing::info!(module, condition = %id, "condition cleared: {id}");
        }
    }
    slot.conditions = now.iter().map(key).collect();
}

fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    panic::catch_unwind(AssertUnwindSafe(f)).map_err(|p| {
        p.downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic".into())
    })
}
