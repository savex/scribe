//! Tamper evidence (NFR-18, specs 12.1.1): every audit and alert record gets the next sequence
//! number and the HMAC of the record before it. A deleted row leaves a gap in the sequence; an
//! edited row no longer matches the `prev_hmac` its successor carries.
//!
//! The key is a per-install secret (`audit.key` in `data_dir`, created on first start, mode 600);
//! the last sequence number and HMAC live in `audit.chain` so the chain continues across restarts.
//!
//! `audit.chain` holds two fixed-size slots, written in turn in place (one `pwrite` per sealed batch,
//! no new file and rename each time). Each slot carries a check keyed with the chain key, so a torn
//! or edited slot is ignored and the other one, one batch older at most, is used. The older
//! one-line format is still read and replaced on the first save.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use ring::hmac;
use scribe_secrets::SecretRef;
use scribe_storage_api::codec::chain_bytes;
use scribe_storage_api::{ChainLink, StoredEvent};

pub const KEY_FILE: &str = "audit.key";
pub const STATE_FILE: &str = "audit.chain";
/// Bytes per slot in `audit.chain`; a slot is `v2 <seq> <hmac> <check>`, padded, ending in `\n`.
const SLOT: usize = 128;

pub struct Chain {
    key: hmac::Key,
    seq: u64,
    last: String,
    state: PathBuf,
    /// `audit.chain` in the two-slot layout, open for writing; `None` until the first save.
    file: Option<File>,
}

/// The HMAC of one sealed record, as lowercase hex.
pub fn record_hmac(key: &hmac::Key, event: &StoredEvent) -> Option<String> {
    let link = link(event)?;
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(format!("{}\n{}\n", link.seq, link.prev_hmac).as_bytes());
    ctx.update(&chain_bytes(event));
    Some(hex(ctx.sign().as_ref()))
}

fn link(event: &StoredEvent) -> Option<&ChainLink> {
    match event {
        StoredEvent::Audit(a) => a.link.as_ref(),
        StoredEvent::Alert(a) => a.link.as_ref(),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Chain {
    /// Open (or start) the chain in `data_dir`.
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let secret = scribe_secrets::read_or_create(&SecretRef::File(data_dir.join(KEY_FILE)), 32)
            .map_err(|e| format!("audit chain key: {e}"))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.expose());
        let state = data_dir.join(STATE_FILE);
        let (seq, last) = match fs::read_to_string(&state) {
            Ok(text) => read_state(&key, &text)
                .ok_or_else(|| format!("{}: unreadable chain state", state.display()))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (0, String::new()),
            Err(e) => return Err(format!("{}: {e}", state.display())),
        };
        Ok(Self {
            key,
            seq,
            last,
            state,
            file: None,
        })
    }

    /// The key, for verification.
    pub fn key(&self) -> &hmac::Key {
        &self.key
    }

    /// Sequence number of the last sealed record (0 before the first).
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Link every audit and alert record in `events`, in order, and save the chain state.
    pub fn seal(&mut self, events: &mut [StoredEvent]) -> io::Result<()> {
        let mut sealed = false;
        for event in events.iter_mut() {
            let slot = match event {
                StoredEvent::Audit(a) => &mut a.link,
                StoredEvent::Alert(a) => &mut a.link,
                _ => continue,
            };
            *slot = Some(ChainLink {
                seq: self.seq + 1,
                prev_hmac: self.last.clone(),
            });
            self.seq += 1;
            self.last = record_hmac(&self.key, event).expect("just linked");
            sealed = true;
        }
        if sealed {
            self.save()?;
        }
        Ok(())
    }

    fn save(&mut self) -> io::Result<()> {
        let slot = slot_text(&self.key, self.seq, &self.last);
        if let Some(file) = &self.file {
            return write_at(file, slot.as_bytes(), (self.seq % 2) as usize * SLOT);
        }
        // First save since start: write the whole two-slot file once, atomically, then keep it open.
        let tmp = self.state.with_extension("chain.tmp");
        fs::write(&tmp, format!("{slot}{slot}"))?;
        fs::rename(&tmp, &self.state)?;
        self.file = Some(fs::OpenOptions::new().write(true).open(&self.state)?);
        Ok(())
    }
}

fn slot_check(key: &hmac::Key, seq: u64, last: &str) -> String {
    let tag = hmac::sign(key, format!("audit.chain {seq} {last}").as_bytes());
    hex(&tag.as_ref()[..8])
}

fn slot_text(key: &hmac::Key, seq: u64, last: &str) -> String {
    let body = format!("v2 {seq} {last} {}", slot_check(key, seq, last));
    debug_assert!(body.len() < SLOT);
    format!("{body:<width$}\n", width = SLOT - 1)
}

/// The newest valid slot, or the older one-line format.
fn read_state(key: &hmac::Key, text: &str) -> Option<(u64, String)> {
    if !text.starts_with("v2 ") {
        let mut parts = text.split_whitespace();
        let seq = parts.next()?.parse().ok()?;
        return Some((seq, parts.next().unwrap_or("").to_owned()));
    }
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            (parts.next()? == "v2").then_some(())?;
            let seq: u64 = parts.next()?.parse().ok()?;
            let (last, check) = match (parts.next()?, parts.next()) {
                (last, Some(check)) => (last.to_owned(), check),
                (check, None) => (String::new(), check), // seq 0 has no previous HMAC
            };
            (slot_check(key, seq, &last) == check).then_some((seq, last))
        })
        .max_by_key(|(seq, _)| *seq)
}

#[cfg(unix)]
fn write_at(file: &File, buf: &[u8], offset: usize) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, buf, offset as u64)
}

#[cfg(windows)]
fn write_at(file: &File, mut buf: &[u8], mut offset: usize) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset as u64)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n..];
        offset += n;
    }
    Ok(())
}

/// What [`verify`] found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainProblem {
    /// Records `after + 1 .. next` are missing (deleted, or never stored).
    Gap { after: u64, next: u64 },
    /// Record `seq` doesn't carry the HMAC of the record before it: one of the two was edited.
    Mismatch { seq: u64 },
    /// An audit or alert record without a chain link (written before the chain existed).
    Unlinked,
}

/// Check sealed audit and alert records, in sequence order (other events are ignored).
pub fn verify(key: &hmac::Key, events: &[StoredEvent]) -> Vec<ChainProblem> {
    let mut linked: Vec<&StoredEvent> = Vec::new();
    let mut problems = Vec::new();
    for e in events {
        match e {
            StoredEvent::Audit(_) | StoredEvent::Alert(_) => match link(e) {
                Some(_) => linked.push(e),
                None => problems.push(ChainProblem::Unlinked),
            },
            _ => {}
        }
    }
    linked.sort_by_key(|e| link(e).map(|l| l.seq));
    for pair in linked.windows(2) {
        let (a, b) = (link(pair[0]).unwrap(), link(pair[1]).unwrap());
        if b.seq != a.seq + 1 {
            problems.push(ChainProblem::Gap {
                after: a.seq,
                next: b.seq,
            });
        } else if record_hmac(key, pair[0]).as_deref() != Some(b.prev_hmac.as_str()) {
            problems.push(ChainProblem::Mismatch { seq: b.seq });
        }
    }
    problems
}

/// Which alert and audit records scribed itself deleted (their time was over), by sink, so that
/// [`verify`]'s gaps can be told from tampering. Kept in `audit.removed` in `data_dir` with a
/// check keyed with the chain key; a file that doesn't match its check explains nothing.
pub struct Removed {
    key: hmac::Key,
    path: PathBuf,
    /// Sequence ranges, both ends included, in order and apart.
    sinks: std::sync::Mutex<BTreeMap<String, Vec<(u64, u64)>>>,
}

pub const REMOVED_FILE: &str = "audit.removed";

impl Removed {
    pub fn open(data_dir: &Path, key: hmac::Key) -> Self {
        let path = data_dir.join(REMOVED_FILE);
        let sinks = match fs::read_to_string(&path) {
            Ok(text) => Self::read(&key, &text).unwrap_or_else(|| {
                tracing::warn!(
                    "{} was changed or damaged: `scribe audit verify` will report gaps",
                    path.display()
                );
                BTreeMap::new()
            }),
            Err(_) => BTreeMap::new(),
        };
        Self {
            key,
            path,
            sinks: std::sync::Mutex::new(sinks),
        }
    }

    fn check(key: &hmac::Key, body: &str) -> String {
        hex(hmac::sign(key, format!("{REMOVED_FILE} {body}").as_bytes()).as_ref())
    }

    /// The first line is the check, the second the ranges as JSON.
    fn read(key: &hmac::Key, text: &str) -> Option<BTreeMap<String, Vec<(u64, u64)>>> {
        let (check, body) = text.split_once('\n')?;
        let body = body.trim_end();
        if Self::check(key, body) != check {
            return None;
        }
        serde_json::from_str(body).ok()
    }

    /// Notes records about to be deleted; saved before this returns.
    pub fn note(&self, sink: &str, seqs: &[u64]) -> io::Result<()> {
        let mut sinks = self.sinks.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = sinks.clone();
        let ranges = next.entry(sink.to_owned()).or_default();
        ranges.extend(seqs.iter().map(|s| (*s, *s)));
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (from, to) in ranges.drain(..) {
            match merged.last_mut() {
                Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        *ranges = merged;
        let body = serde_json::to_string(&next)?;
        let tmp = self.path.with_extension("removed.tmp");
        fs::write(&tmp, format!("{}\n{body}\n", Self::check(&self.key, &body)))?;
        fs::rename(&tmp, &self.path)?;
        *sinks = next;
        Ok(())
    }

    /// scribed deleted every record from `from` to `to` in `sink`.
    pub fn explains(&self, sink: &str, from: u64, to: u64) -> bool {
        let sinks = self.sinks.lock().unwrap_or_else(|e| e.into_inner());
        sinks
            .get(sink)
            .is_some_and(|r| r.iter().any(|(a, b)| *a <= from && to <= *b))
    }
}
