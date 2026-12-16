//! Live view (spec 12.2, plan step 7): `scribe kperf live [section …]`. Each viewer gets frames at
//! its own step with rates since its previous frame; nothing is stored. The perf counters and drop
//! probe a viewer needs are opened by the first viewer that needs them (separately from the logged
//! ones, so a live view never disturbs an interval) and closed [`LIVE_LINGER`] after the last
//! viewer left.
//!
//! This version serves `net`, `sched` and `cpu`: tier 1 counters, perf counters and drops by
//! reason. Per-host values (tier 2) and `runqlat` stay per interval.
//!
//! [`LIVE_LINGER`]: scribe_module_api::LIVE_LINGER

use std::collections::BTreeMap;
use std::time::SystemTime;

use crate::perf::Counted;
use crate::snapshot::Snapshot;
use crate::Mode;

/// Sections a live view can show in this version.
pub const LIVE_SECTIONS: [&str; 3] = ["net", "sched", "cpu"];
/// Viewers at a time.
pub const MAX_VIEWERS: usize = 8;

/// The sections one viewer shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Shown {
    pub net: bool,
    pub sched: bool,
    pub cpu: bool,
}

impl Shown {
    fn add(&mut self, name: &str) {
        match name {
            "net" => self.net = true,
            "sched" => self.sched = true,
            "cpu" => self.cpu = true,
            _ => {}
        }
    }

    fn any(self) -> bool {
        self.net || self.sched || self.cpu
    }
}

/// Which sections to show for `requested` (empty: every section a live view can show that is
/// not `off`), with `modes` from the config. Unknown, `off` and not yet offered sections are
/// refused with the reason.
pub fn chosen(requested: &[String], modes: &[(&'static str, Mode)]) -> Result<Shown, String> {
    let mut shown = Shown::default();
    if requested.is_empty() {
        for (name, mode) in modes {
            if *mode != Mode::Off && LIVE_SECTIONS.contains(name) {
                shown.add(name);
            }
        }
        if !shown.any() {
            return Err(format!(
                "kperf: no section to show live; {} are all off in [modules.kperf.sections]",
                LIVE_SECTIONS.join(", ")
            ));
        }
        return Ok(shown);
    }
    for name in requested {
        let Some((_, mode)) = modes.iter().find(|(n, _)| n == name) else {
            let all: Vec<&str> = modes.iter().map(|(n, _)| *n).collect();
            return Err(format!(
                "kperf: no section {name:?}; the sections are {}",
                all.join(", ")
            ));
        };
        if *mode == Mode::Off {
            return Err(format!(
                "kperf: section {name} is off; set it to \"demand\" or \"log\" in \
                 [modules.kperf.sections] to watch it"
            ));
        }
        if !LIVE_SECTIONS.contains(&name.as_str()) {
            return Err(format!(
                "kperf: section {name} has no live view in this version (only {})",
                LIVE_SECTIONS.join(", ")
            ));
        }
        shown.add(name);
    }
    Ok(shown)
}

/// About how many samples one frame of `shown` holds: `net` 7 system counters, 6 per interface
/// and with perf the drops (total, top 10, other); `sched` 2, with perf 2 more; `cpu` with perf
/// the 3 ratios and 3 per cgroup.
pub fn series(shown: Shown, interfaces: usize, perf: bool, cgroups: usize) -> u64 {
    let mut n = 0;
    if shown.net {
        n += 7 + 6 * interfaces as u64 + if perf { 12 } else { 0 };
    }
    if shown.sched {
        n += 2 + if perf { 2 } else { 0 };
    }
    if shown.cpu && perf {
        n += 3 + 3 * cgroups as u64;
    }
    n
}

/// One viewer's previous readings.
#[derive(Debug, Clone)]
pub(crate) struct Viewer {
    pub shown: Shown,
    /// Its last frame.
    pub last: SystemTime,
    pub snap: Option<(SystemTime, Snapshot)>,
    pub perf: Option<(SystemTime, BTreeMap<String, u64>)>,
    pub drops: Option<(SystemTime, BTreeMap<String, u64>)>,
}

impl Viewer {
    pub fn new(shown: Shown, now: SystemTime) -> Self {
        Self {
            shown,
            last: now,
            snap: None,
            perf: None,
            drops: None,
        }
    }
}

/// Everything live views hold open.
#[derive(Default)]
pub(crate) struct LiveState {
    pub viewers: BTreeMap<u64, Viewer>,
    pub perf: Counted,
    pub drops: Counted,
    /// When the last viewer left (the probes close [`LIVE_LINGER`] later).
    ///
    /// [`LIVE_LINGER`]: scribe_module_api::LIVE_LINGER
    pub empty_since: Option<SystemTime>,
}

impl LiveState {
    /// The sections any viewer shows.
    pub fn union(&self) -> Shown {
        self.viewers.values().fold(Shown::default(), |a, v| Shown {
            net: a.net || v.shown.net,
            sched: a.sched || v.shown.sched,
            cpu: a.cpu || v.shown.cpu,
        })
    }

    pub fn close(&mut self) {
        self.viewers.clear();
        self.perf.close();
        self.drops.close();
        self.empty_since = None;
    }
}
