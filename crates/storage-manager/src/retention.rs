//! Deleting history: by age and size every hour (FR-19), and on demand. What a keep rule picks
//! stays longer; alerts and the audit log have periods of their own. Before alert or audit
//! records go, [`BeforeDelete`] hears of it, so that the audit chain can tell this from tampering.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use scribe_core::Clock;
use scribe_storage_api::{
    EventSink, KeepRule, KnownHosts, Prune, Pruned, RecordFilter, Result, SinkUsage, StateStore,
    StorageError,
};
use serde_json::{json, Value};

use crate::cache::CachedState;
use crate::writer::SinkCounters;
use crate::SinkConfig;

/// Called with the sink's name and the sequence numbers; nothing is deleted when it fails.
pub type BeforeDelete = Arc<dyn Fn(&str, &[u64]) -> std::io::Result<()> + Send + Sync>;

/// Where the state store keeps the rules added while running.
const OWNER: &str = "scribed";
const RULES: &str = "keep_rules";
/// Most rules that can be added while running.
pub const MAX_RULES: usize = 200;
/// Rounds to get below a size limit: each deletes what should be enough.
const SIZE_ROUNDS: u32 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// How long history is kept, by sink; without an entry the sink's own `retention`. `None`:
    /// forever.
    pub history: BTreeMap<String, Option<Duration>>,
    /// Alerts and audit records stay this long, or as long as the history if that is longer.
    pub alerts: Option<Duration>,
    pub audit: Option<Duration>,
    /// The oldest history goes when a sink's data takes more bytes than this.
    pub max_size: Option<u64>,
    pub keep: Vec<KeepRule>,
    /// Whose baseline says which hosts are new.
    pub profile: String,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            history: BTreeMap::new(),
            alerts: Some(Duration::ZERO),
            audit: Some(Duration::ZERO),
            max_size: None,
            keep: vec![],
            profile: String::new(),
        }
    }
}

/// How long one sink keeps each kind; `None`: forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Periods {
    pub history: Option<Duration>,
    pub alerts: Option<Duration>,
    pub audit: Option<Duration>,
}

impl RetentionPolicy {
    pub fn periods(&self, sink: &SinkConfig) -> Periods {
        let history = self
            .history
            .get(&sink.name)
            .copied()
            .unwrap_or(sink.retention);
        let longer = |own: Option<Duration>| Some(own?.max(history?));
        Periods {
            history,
            alerts: longer(self.alerts),
            audit: longer(self.audit),
        }
    }
}

/// Cleaning up on demand: connections and module records, or alerts. Never the audit log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cleanup {
    /// Alerts instead of the history; `max_size` is not for them.
    pub alerts: bool,
    pub older_than: Option<Duration>,
    /// Then the oldest, until the data takes no more than this.
    pub max_size: Option<u64>,
    pub only: Option<RecordFilter>,
    /// Also what the keep rules hold.
    pub include_kept: bool,
    /// Give the freed space back also when that rewrites a large database.
    pub compact: bool,
    /// Count only.
    pub dry_run: bool,
}

/// What [`Retention::clean_up`] did to one sink.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanedSink {
    pub name: String,
    pub pruned: Pruned,
    /// Bytes on disk before and after; 0 when the sink can't tell.
    pub bytes_before: u64,
    pub bytes_after: u64,
    /// Why nothing (or not everything) was done.
    pub note: Option<String>,
}

/// What a sink holds and how long it keeps it.
#[derive(Debug, Clone)]
pub struct SinkInfo {
    pub name: String,
    pub kind: String,
    pub periods: Periods,
    pub max_size: Option<u64>,
    /// `None`: a database shared with others, or on a server that deletes itself.
    pub usage: Option<SinkUsage>,
    /// scribed deletes here (else the server does).
    pub deletes: bool,
}

struct Part {
    config: SinkConfig,
    sink: Arc<dyn EventSink>,
    counters: Arc<SinkCounters>,
}

pub struct Retention {
    parts: Vec<Part>,
    state: Arc<CachedState>,
    clock: Arc<dyn Clock>,
    policy: RwLock<RetentionPolicy>,
    before_delete: Option<BeforeDelete>,
    /// One deletion or rule change at a time.
    turn: tokio::sync::Mutex<()>,
}

impl Retention {
    pub(crate) fn new(
        sinks: Vec<(SinkConfig, Arc<dyn EventSink>, Arc<SinkCounters>)>,
        state: Arc<CachedState>,
        clock: Arc<dyn Clock>,
        policy: RetentionPolicy,
        before_delete: Option<BeforeDelete>,
    ) -> Self {
        Self {
            parts: sinks
                .into_iter()
                .map(|(config, sink, counters)| Part {
                    config,
                    sink,
                    counters,
                })
                .collect(),
            state,
            clock,
            policy: RwLock::new(policy),
            before_delete,
            turn: tokio::sync::Mutex::new(()),
        }
    }

    pub fn policy(&self) -> RetentionPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// From the next hourly run on.
    pub fn set_policy(&self, policy: RetentionPolicy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
    }

    /// The hourly run. A sink whose rules or hosts can't be read is left alone until the next.
    pub(crate) async fn run(&self) {
        let _turn = self.turn.lock().await;
        let policy = self.policy();
        for part in &self.parts {
            if part.sink.capabilities().native_retention {
                continue;
            }
            let name = &part.config.name;
            if let Err(e) = self.run_one(part, &policy).await {
                tracing::warn!(
                    sink = name,
                    "retention failed, nothing more is deleted: {e}"
                );
            }
        }
    }

    async fn run_one(&self, part: &Part, policy: &RetentionPolicy) -> Result<()> {
        let periods = policy.periods(&part.config);
        let now = self.clock.now();
        let before = |keep: Option<Duration>| keep.and_then(|d| now.checked_sub(d));
        let mut prune = Prune {
            history: before(periods.history),
            alerts: before(periods.alerts),
            audit: before(periods.audit),
            ..Prune::default()
        };
        if prune.latest().is_none() && policy.max_size.is_none() {
            return Ok(());
        }
        self.protect(&mut prune, policy, now).await?;
        let mut removed = 0;
        if prune.latest().is_some() {
            removed += self.delete(part, &prune).await?.total();
        }
        if let Some(max) = policy.max_size {
            removed += match self.shrink_to(part, prune, max, now).await {
                Ok(p) => p.total(),
                Err(StorageError::Unsupported(_)) => 0,
                Err(e) => return Err(e),
            };
        }
        if removed > 0 {
            tracing::debug!(sink = part.config.name, removed, "old history deleted");
            self.give_back(part).await;
        }
        Ok(())
    }

    /// Fills in the keep rules and the hosts they and `only` ask about.
    async fn protect(
        &self,
        prune: &mut Prune,
        policy: &RetentionPolicy,
        now: SystemTime,
    ) -> Result<()> {
        prune.keep = policy
            .keep
            .iter()
            .cloned()
            .chain(self.added_rules().await?)
            // Longer than time itself: for good.
            .map(|r| (r.filter, r.keep.and_then(|d| now.checked_sub(d))))
            .collect();
        self.look_up(prune, policy).await
    }

    async fn look_up(&self, prune: &mut Prune, policy: &RetentionPolicy) -> Result<()> {
        let filters = || prune.keep.iter().map(|(f, _)| f).chain(&prune.only);
        let (alerted, new) = (filters().any(|f| f.alerted), filters().any(|f| f.new_host));
        let mut known = KnownHosts::default();
        if alerted {
            let states = self.state.alert_states().await?;
            known.alerted = states
                .iter()
                .map(|s| {
                    let host = s.key.split_once('|').map_or(&s.key[..], |(h, _)| h);
                    host.to_ascii_lowercase()
                })
                .collect();
            known.alerted.sort();
            known.alerted.dedup();
        }
        if new {
            let baseline = self.state.baseline(&policy.profile).await?;
            known.baseline = baseline
                .entries
                .iter()
                .map(|e| e.host.to_ascii_lowercase())
                .collect();
        }
        prune.known = known;
        Ok(())
    }

    async fn delete(&self, part: &Part, prune: &Prune) -> Result<Pruned> {
        if prune.dry_run {
            return part.sink.prune(prune).await;
        }
        if prune.alerts.is_some() || prune.audit.is_some() {
            if let Some(tell) = &self.before_delete {
                let plan = Prune {
                    dry_run: true,
                    ..prune.clone()
                };
                let chained = part.sink.prune(&plan).await?.chained;
                if !chained.is_empty() {
                    tell(&part.config.name, &chained).map_err(StorageError::backend)?;
                }
            }
        }
        let done = part.sink.prune(prune).await?;
        SinkCounters::add(&part.counters.retention_deleted, done.total() as usize);
        Ok(done)
    }

    /// Deletes the oldest history `prune` leaves free until the data takes at most `max` bytes
    /// (then down to 90 % of it, so that it isn't at the limit again at once). Alerts, the audit
    /// log and what the rules keep stay, also when they alone take more.
    async fn shrink_to(
        &self,
        part: &Part,
        mut prune: Prune,
        max: u64,
        now: SystemTime,
    ) -> Result<Pruned> {
        (prune.alerts, prune.audit) = (None, None);
        let mut all = Pruned::default();
        let mut goal = max;
        for _ in 0..SIZE_ROUNDS {
            let usage = part.sink.usage().await?;
            if usage.bytes <= goal {
                return Ok(all);
            }
            goal = max - max / 10;
            let each = (usage.bytes / usage.total().max(1)).max(1);
            let n = (usage.bytes.saturating_sub(goal) / each).max(100);
            prune.history = Some(now);
            let Some(last) = part.sink.nth_oldest(&prune, n - 1).await? else {
                break;
            };
            prune.history = Some(last + Duration::from_millis(1));
            let done = self.delete(part, &prune).await?;
            for (kind, n) in &done.removed {
                *all.removed.entry(kind.clone()).or_default() += n;
            }
            all.kept = done.kept;
            if prune.dry_run || done.total() == 0 {
                return Ok(all);
            }
        }
        tracing::warn!(
            sink = part.config.name,
            "the history takes more than its size limit: alerts, the audit log and keep rules hold the rest"
        );
        Ok(all)
    }

    /// Freed space goes back to the disk once it is worth it.
    async fn give_back(&self, part: &Part) {
        let Ok(usage) = part.sink.usage().await else {
            return;
        };
        let free = usage.file_bytes.saturating_sub(usage.bytes);
        if free < (usage.file_bytes / 10).max(256 << 10) {
            return;
        }
        if let Err(e) = part.sink.compact(false).await {
            tracing::warn!(sink = part.config.name, "cannot shrink the database: {e}");
        }
    }

    /// Cleans up every sink scribed deletes from.
    pub async fn clean_up(&self, what: &Cleanup) -> Result<Vec<CleanedSink>> {
        let _turn = self.turn.lock().await;
        let policy = self.policy();
        let now = self.clock.now();
        let mut prune = Prune {
            only: what.only.clone(),
            dry_run: what.dry_run,
            ..Prune::default()
        };
        if what.include_kept {
            self.look_up(&mut prune, &policy).await?;
        } else {
            self.protect(&mut prune, &policy, now).await?;
        }
        let mut out = Vec::new();
        for part in &self.parts {
            let mut done = CleanedSink {
                name: part.config.name.clone(),
                ..CleanedSink::default()
            };
            if part.sink.capabilities().native_retention {
                done.note = Some("the database server deletes history here".into());
                out.push(done);
                continue;
            }
            let bytes = |u: Result<SinkUsage>| u.map_or(0, |u| u.file_bytes);
            done.bytes_before = bytes(part.sink.usage().await);
            if let Err(e) = self.clean_one(part, what, &prune, now, &mut done).await {
                done.note = Some(e.to_string());
            }
            done.bytes_after = bytes(part.sink.usage().await);
            out.push(done);
        }
        Ok(out)
    }

    async fn clean_one(
        &self,
        part: &Part,
        what: &Cleanup,
        prune: &Prune,
        now: SystemTime,
        done: &mut CleanedSink,
    ) -> Result<()> {
        // A filter without an age means everything it picks.
        let cutoff = match what.older_than {
            Some(age) => now.checked_sub(age),
            None => what.only.is_some().then_some(now),
        };
        if let Some(cutoff) = cutoff {
            let prune = Prune {
                history: (!what.alerts).then_some(cutoff),
                alerts: what.alerts.then_some(cutoff),
                ..prune.clone()
            };
            done.pruned = self.delete(part, &prune).await?;
        }
        if let Some(max) = what.max_size.filter(|_| !what.alerts) {
            match self.shrink_to(part, prune.clone(), max, now).await {
                Ok(more) => {
                    for (kind, n) in more.removed {
                        // A dry run removed nothing first, so both count the oldest records.
                        let sum = done.pruned.removed.entry(kind).or_default();
                        *sum = if what.dry_run { n.max(*sum) } else { *sum + n };
                    }
                    done.pruned.kept = done.pruned.kept.max(more.kept);
                }
                Err(StorageError::Unsupported(_)) => {
                    done.note = Some("no size limit for a database on a server".into());
                }
                Err(e) => return Err(e),
            }
        }
        if !what.dry_run && (what.compact || done.pruned.total() > 0) {
            match part.sink.compact(what.compact).await {
                Ok(_) | Err(StorageError::Unsupported(_)) => {}
                Err(e) => done.note = Some(format!("cannot shrink the database: {e}")),
            }
        }
        Ok(())
    }

    /// The rules added while running, oldest first. An unreadable list is an error, so nothing
    /// is deleted that a rule might hold.
    pub async fn added_rules(&self) -> Result<Vec<KeepRule>> {
        let state = match self.state.module_state(OWNER).await {
            Ok(state) => state,
            Err(StorageError::NotImplemented(_)) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let Some(rules) = state.get(RULES) else {
            return Ok(vec![]);
        };
        rules
            .as_array()
            .and_then(|list| list.iter().map(KeepRule::from_json).collect())
            .ok_or_else(|| StorageError::Data("the stored keep rules can't be read".into()))
    }

    /// Removes rules by id, then adds `add` (their ids are given here); a rule that is there
    /// already only gets the new period. Returns the rules now.
    pub async fn edit_rules(&self, add: Vec<KeepRule>, remove: &[u64]) -> Result<Vec<KeepRule>> {
        let _turn = self.turn.lock().await;
        let mut rules = self.added_rules().await?;
        let mut next = rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        rules.retain(|r| !remove.contains(&r.id));
        for mut rule in add {
            if let Some(same) = rules.iter_mut().find(|r| r.filter == rule.filter) {
                same.keep = rule.keep;
                continue;
            }
            rule.id = next;
            next += 1;
            rules.push(rule);
        }
        if rules.len() > MAX_RULES {
            return Err(StorageError::Config(format!(
                "at most {MAX_RULES} keep rules can be added"
            )));
        }
        let list: Value = rules.iter().map(KeepRule::to_json).collect();
        self.state
            .put_module_state(OWNER, RULES, &json!(list))
            .await?;
        Ok(rules)
    }

    pub async fn info(&self) -> Vec<SinkInfo> {
        let policy = self.policy();
        let mut out = Vec::new();
        for part in &self.parts {
            let deletes = !part.sink.capabilities().native_retention;
            let usage = part.sink.usage().await.ok();
            out.push(SinkInfo {
                name: part.config.name.clone(),
                kind: part.config.backend.kind.clone(),
                periods: policy.periods(&part.config),
                max_size: policy.max_size.filter(|_| usage.is_some()),
                usage,
                deletes,
            });
        }
        out
    }
}
