//! Timed captures (kperf spec 12.2, plan step 8): a module's live view stored every step for a
//! window. One capture runs at a time. Its samples go through the module's own emitter with the
//! label `capture = <id>`; when it ends, one summary sample `<module>.capture` (value: rows
//! stored; labels: `capture`, `views`, `every_ms`, `for_ms`, `started_ms`, `state`) lets it be
//! listed from storage later.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::MetricSample;
use scribe_module_api::{CAPTURE_MAX, CAPTURE_MAX_STEP, CAPTURE_MIN_STEP};

use super::{guarded, LiveError, ModuleHost, RunState};

/// Captures that ended kept in memory for `ListCaptures` until storage has their summary.
const RECENT: usize = 20;

/// How a capture is doing or ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureState {
    Running,
    /// Its window passed.
    Done,
    /// Ended early by `StopCapture` (or scribed stopping), with who did it.
    Stopped(String),
    /// scribed started hibernating.
    Hibernated,
    /// The module refused a frame (a reload turned the section off) or failed.
    Failed(String),
}

impl CaptureState {
    /// The word stored in the summary's `state` label.
    pub fn word(&self) -> &'static str {
        match self {
            CaptureState::Running => "running",
            CaptureState::Done => "done",
            CaptureState::Stopped(_) => "stopped",
            CaptureState::Hibernated => "hibernated",
            CaptureState::Failed(_) => "failed",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            CaptureState::Stopped(by) => format!("stopped by {by}"),
            CaptureState::Failed(why) => why.clone(),
            _ => String::new(),
        }
    }
}

/// One capture as `StartCapture`, `StopCapture` and `ListCaptures` report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureInfo {
    pub id: String,
    pub module: String,
    pub views: Vec<String>,
    pub every: Duration,
    pub window: Duration,
    pub started: SystemTime,
    pub ended: Option<SystemTime>,
    /// Samples stored so far.
    pub rows: u64,
    pub state: CaptureState,
    /// The module's estimate of samples per frame, and of rows for the whole window.
    pub series: u64,
    pub expected_rows: u64,
    /// The last frame's notes (what is missing and why).
    pub notes: Vec<String>,
}

/// Why a capture didn't start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    Live(LiveError),
    /// One capture at a time: the one running.
    Busy(Box<CaptureInfo>),
    /// A step or window out of range, or a module without captures.
    Invalid(String),
}

/// What the host keeps for captures.
#[derive(Default)]
pub(super) struct Captures {
    running: Option<CaptureInfo>,
    recent: VecDeque<CaptureInfo>,
    seq: u64,
    last_id: String,
}

/// A capture's live viewer id, apart from the API's (which count up from 1).
fn viewer(seq: u64) -> u64 {
    u64::MAX - seq
}

fn epoch_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `YYYYMMDD-HHMMSS` (UTC) of `t`.
fn stamp(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

impl ModuleHost {
    /// Starts a capture of `module`'s `views` every `every` for `window` (with `dry_run`, only
    /// checks it and estimates its rows). The first frame is the baseline for rates.
    pub fn capture_start(
        &mut self,
        module: &str,
        views: &[String],
        every: Duration,
        window: Duration,
        dry_run: bool,
    ) -> Result<CaptureInfo, CaptureError> {
        if !(CAPTURE_MIN_STEP..=CAPTURE_MAX_STEP).contains(&every) {
            return Err(CaptureError::Invalid(format!(
                "the step must be between {} ms and {} s",
                CAPTURE_MIN_STEP.as_millis(),
                CAPTURE_MAX_STEP.as_secs()
            )));
        }
        if !dry_run {
            if let Some(running) = &self.captures.running {
                return Err(CaptureError::Busy(Box::new(running.clone())));
            }
        }
        let now = self.now().map_err(CaptureError::Live)?;
        let slot = self.live_slot(module).map_err(CaptureError::Live)?;
        let id_module = slot.module.manifest().id;
        let live = slot
            .module
            .live()
            .ok_or(CaptureError::Live(LiveError::NoLiveView))?;
        let max = guarded(|| live.capture_max())
            .ok()
            .flatten()
            .map(|m| m.min(CAPTURE_MAX))
            .ok_or_else(|| CaptureError::Invalid(format!("module {module} has no captures")))?;
        if window < every || window > max {
            return Err(CaptureError::Invalid(format!(
                "the window must be between the step and {} (capture_max of module {module})",
                scribe_core::HumanDuration::from_secs(max.as_secs())
            )));
        }
        let series = match guarded(|| live.series(views)) {
            Ok(Ok(n)) => n,
            Ok(Err(why)) => return Err(CaptureError::Live(LiveError::Refused(why))),
            Err(why) => return Err(CaptureError::Invalid(format!("module {module}: {why}"))),
        };
        let steps = (window.as_millis() / every.as_millis()) as u64;
        let mut info = CaptureInfo {
            id: String::new(),
            module: id_module.to_owned(),
            views: views.to_vec(),
            every,
            window,
            started: now,
            ended: None,
            rows: 0,
            state: CaptureState::Running,
            series,
            expected_rows: series * steps,
            notes: Vec::new(),
        };
        if dry_run {
            return Ok(info);
        }
        let mut id = stamp(now);
        if id == self.captures.last_id || id.starts_with(&format!("{}-", self.captures.last_id)) {
            id = format!("{id}-{}", self.captures.seq + 1);
        }
        self.captures.seq += 1;
        self.captures.last_id = id.clone();
        info.id = id;
        self.captures.running = Some(info);
        // The baseline frame (rates come from the next one).
        self.capture_frame(now);
        self.captures
            .running
            .clone()
            .or_else(|| self.captures.recent.front().cloned())
            .ok_or(CaptureError::Live(LiveError::NoModule))
    }

    /// The running capture's next step; `false` once it has ended (or none runs).
    pub fn capture_step(&mut self) -> bool {
        let Ok(now) = self.now() else {
            return false;
        };
        if self.captures.running.is_none() {
            return false;
        }
        self.capture_frame(now);
        let Some(running) = &self.captures.running else {
            return false;
        };
        if now.duration_since(running.started).unwrap_or_default() >= running.window {
            self.capture_end(CaptureState::Done, now);
            return false;
        }
        true
    }

    /// Ends the running capture early; the capture as it ended, or `None` when none ran.
    pub fn capture_stop(&mut self, by: &str) -> Option<CaptureInfo> {
        let now = self.now().ok()?;
        self.captures.running.as_ref()?;
        self.capture_end(CaptureState::Stopped(by.to_owned()), now);
        self.captures.recent.front().cloned()
    }

    /// The running capture first, then the ones that ended since scribed started, newest first.
    pub fn captures(&self) -> Vec<CaptureInfo> {
        self.captures
            .running
            .iter()
            .chain(self.captures.recent.iter())
            .cloned()
            .collect()
    }

    /// Ends the running capture as hibernation starts or scribed stops.
    pub(super) fn capture_interrupted(&mut self, state: CaptureState) {
        if self.captures.running.is_some() {
            if let Ok(now) = self.now() {
                self.capture_end(state, now);
            }
        }
    }

    /// Stores one frame of the running capture; ends it when the module can't give one.
    fn capture_frame(&mut self, now: SystemTime) {
        let Some(running) = self.captures.running.clone() else {
            return;
        };
        let seq = self.captures.seq;
        if self.paused_module(&running.module) {
            self.capture_end(CaptureState::Hibernated, now);
            return;
        }
        let slot = match self.live_slot(&running.module) {
            Ok(slot) => slot,
            Err(e) => {
                let state = match e {
                    LiveError::NotRunning(why) | LiveError::Refused(why) => {
                        CaptureState::Failed(why)
                    }
                    other => CaptureState::Failed(format!("{other:?}")),
                };
                self.capture_end(state, now);
                return;
            }
        };
        let emitter = slot.emitter.clone();
        let Some(live) = slot.module.live() else {
            self.capture_end(CaptureState::Failed("no live view".into()), now);
            return;
        };
        let frame = match guarded(|| live.frame(viewer(seq), &running.views, now)) {
            Ok(Ok(frame)) => frame,
            Ok(Err(why)) => {
                self.capture_end(CaptureState::Failed(why), now);
                return;
            }
            Err(why) => {
                let why = format!("live view panicked: {why}");
                slot.failed.store(true, Ordering::Relaxed);
                *slot.failure.lock().unwrap() = Some(why.clone());
                self.capture_end(CaptureState::Failed(why), now);
                return;
            }
        };
        let n = frame.samples.len() as u64;
        if let Some(emitter) = emitter {
            for mut sample in frame.samples {
                sample.labels.insert("capture".into(), running.id.clone());
                emitter.metric(sample);
            }
        }
        if let Some(r) = self.captures.running.as_mut() {
            r.rows += n;
            r.notes = frame.notes;
        }
    }

    fn capture_end(&mut self, state: CaptureState, now: SystemTime) {
        let Some(mut info) = self.captures.running.take() else {
            return;
        };
        info.state = state;
        info.ended = Some(now);
        let seq = self.captures.seq;
        if let Ok(slot) = self.live_slot(&info.module) {
            let emitter = slot.emitter.clone();
            if let Some(live) = slot.module.live() {
                let _ = guarded(|| live.leave(viewer(seq), now));
            }
            if let Some(emitter) = emitter {
                emitter.metric(summary(&info, now));
            }
        } else if let Some(slot) = self
            .slots
            .iter()
            .find(|s| s.module.manifest().id == info.module)
        {
            // Paused or failed: the summary is still stored.
            if let Some(emitter) = &slot.emitter {
                emitter.metric(summary(&info, now));
            }
        }
        tracing::info!(
            capture = %info.id,
            module = %info.module,
            rows = info.rows,
            "capture ended: {} {}",
            info.state.word(),
            info.state.detail()
        );
        self.captures.recent.push_front(info);
        self.captures.recent.truncate(RECENT);
    }

    fn paused_module(&self, module: &str) -> bool {
        self.slots
            .iter()
            .any(|s| s.module.manifest().id == module && s.state == RunState::Paused)
    }
}

/// The `<module>.capture` sample stored when a capture ends.
fn summary(info: &CaptureInfo, now: SystemTime) -> MetricSample {
    let labels: BTreeMap<String, String> = [
        ("capture", info.id.clone()),
        ("views", info.views.join(",")),
        ("every_ms", info.every.as_millis().to_string()),
        ("for_ms", info.window.as_millis().to_string()),
        ("started_ms", epoch_ms(info.started).to_string()),
        ("state", info.state.word().to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    MetricSample {
        ts: now,
        module: info.module.clone().into(),
        name: format!("{}.capture", info.module).into(),
        labels,
        value: info.rows as f64,
    }
}

/// A capture read back from its stored summary.
pub fn from_summary(
    module: &str,
    ts: SystemTime,
    labels: &BTreeMap<String, String>,
    rows: f64,
) -> Option<CaptureInfo> {
    let ms = |k: &str| labels.get(k).and_then(|v| v.parse::<u64>().ok());
    let state = match labels.get("state").map(String::as_str) {
        Some("done") => CaptureState::Done,
        Some("stopped") => CaptureState::Stopped(String::new()),
        Some("hibernated") => CaptureState::Hibernated,
        Some("failed") => CaptureState::Failed(String::new()),
        _ => return None,
    };
    Some(CaptureInfo {
        id: labels.get("capture")?.clone(),
        module: module.to_owned(),
        views: labels
            .get("views")
            .map(|v| {
                v.split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        every: Duration::from_millis(ms("every_ms")?),
        window: Duration::from_millis(ms("for_ms")?),
        started: UNIX_EPOCH + Duration::from_millis(ms("started_ms")?),
        ended: Some(ts),
        rows: rows as u64,
        state,
        series: 0,
        expected_rows: 0,
        notes: Vec::new(),
    })
}

#[cfg(test)]
mod functional {
    use super::*;

    #[test]
    fn ids_are_utc_stamps() {
        let t = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(stamp(t), "20270115-080000");
        assert_eq!(stamp(UNIX_EPOCH), "19700101-000000");
        assert_eq!(
            stamp(UNIX_EPOCH + Duration::from_secs(951_782_400 + 3_661)),
            "20000229-010101"
        );
    }
}
