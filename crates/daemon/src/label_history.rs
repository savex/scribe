//! Labels connections stored before schema v9 with their type, once: the flow records kept in the
//! history name each connection's port, encryption and program, which is enough for a guess. Runs
//! beside the pipeline, which counts new connections itself; only records without a type are
//! read, so nothing is counted twice.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use scribe_core::{FlowKind, TypeLabel};
use scribe_storage_api::{
    add_types, EventKind, EventQuery, HostDelta, StorageError, StoredEvent, TypeCount,
};
use scribe_storage_manager::Storage;
use serde_json::json;
use tracing::{debug, info, warn};

/// Where the state store keeps that it was done.
const OWNER: &str = "scribed";
const DONE: &str = "history_labelled";
/// Records are read a window at a time, so no read skips over many rows.
const WINDOW: Duration = Duration::from_secs(6 * 3600);
const PAGE: usize = 5_000;
/// How far back to look; longer histories keep their older connections without a type.
const DAYS: u32 = 90;

/// Reads the history up to `now` and adds the types it finds; does nothing the second time.
pub async fn run(storage: &Storage, now: SystemTime) {
    match storage.state().module_state(OWNER).await {
        Ok(state) if state.contains_key(DONE) => return,
        Ok(_) => {}
        Err(StorageError::NotImplemented(_)) => return,
        Err(e) => return warn!("cannot tell whether the history has connection types: {e}"),
    }
    let hosts = match read(storage, now).await {
        Ok(hosts) => hosts,
        // No history to read back (a write-only sink): nothing to label.
        Err(StorageError::NotImplemented(_) | StorageError::Unsupported(_)) => HashMap::new(),
        Err(e) => return warn!("cannot label the stored connections, next start tries again: {e}"),
    };
    let deltas: Vec<HostDelta> = hosts.into_values().collect();
    if let Err(e) = storage.state().upsert_hosts(&deltas).await {
        return warn!("cannot store the types of past connections: {e}");
    }
    let done = json!(true);
    if let Err(e) = storage.state().put_module_state(OWNER, DONE, &done).await {
        return warn!("cannot note that past connections have types: {e}");
    }
    if deltas.is_empty() {
        debug!("no past connections to label");
    } else {
        info!(hosts = deltas.len(), "past connections labelled by type");
    }
}

async fn read(
    storage: &Storage,
    now: SystemTime,
) -> scribe_storage_api::Result<HashMap<String, HostDelta>> {
    let mut hosts = HashMap::new();
    let mut until = now;
    for _ in 0..DAYS * 4 {
        let Some(since) = until.checked_sub(WINDOW) else {
            break;
        };
        let mut offset = 0;
        loop {
            let page = storage
                .query(&EventQuery {
                    since: Some(since),
                    until: Some(until),
                    kinds: vec![EventKind::Flow],
                    offset,
                    limit: Some(PAGE),
                })
                .await?;
            let n = page.items.len();
            for event in page.items {
                add(&mut hosts, &event);
            }
            offset += n;
            if n < PAGE {
                break;
            }
        }
        until = since;
    }
    Ok(hosts)
}

/// Counts one stored flow, unless it has a type already.
fn add(hosts: &mut HashMap<String, HostDelta>, event: &StoredEvent) {
    let StoredEvent::Flow(f) = event else {
        return;
    };
    if f.kind != FlowKind::NewFlow || f.conn_type.is_some() {
        return;
    }
    // Every one a guess: the bytes that would show it are gone.
    let label = TypeLabel::guess(scribe_enrich::classify(f, None, &[]).conn_type);
    let name = match &f.hostname {
        Some(name) => name.to_ascii_lowercase(),
        None => f.dst_ip.to_string(),
    };
    let host = hosts.entry(name).or_insert_with_key(|name| HostDelta {
        name: name.clone(),
        seen_at: f.ts,
        connections: 0,
        requests: 0,
        bytes_out: 0,
        security: f.security,
        unresolved: f.unresolved(),
        process: None,
        types: vec![],
    });
    add_types(&mut host.types, &[TypeCount::one(label)]);
}
