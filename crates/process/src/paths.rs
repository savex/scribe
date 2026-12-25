use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use scribe_core::Clock;

use crate::table::SocketTable;

/// How long a path found by pid is used again; a pid can go to another program.
pub const PATH_TTL: Duration = Duration::from_secs(5);
/// Paths kept before old ones are dropped.
const PATHS_KEPT: usize = 1024;

type Known = HashMap<(u32, String), (String, SystemTime)>;

/// Executables of processes a sensor names by pid (macOS `pktap`), without a socket-table read.
pub struct Paths {
    inner: Mutex<(Box<dyn SocketTable>, Known)>,
    clock: Arc<dyn Clock>,
}

impl Paths {
    pub fn new(table: Box<dyn SocketTable>, clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new((table, HashMap::new())),
            clock,
        }
    }

    /// The executable of a process (`name`: its short name, so a pid that runs another program by
    /// now is asked for again). `None` when it has ended.
    pub fn path_of(&self, pid: u32, name: &str) -> Option<String> {
        let now = self.clock.now();
        let fresh = |at: &SystemTime| now.duration_since(*at).is_ok_and(|age| age < PATH_TTL);
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (table, known) = &mut *inner;
        let key = (pid, name.to_owned());
        if let Some((path, at)) = known.get(&key) {
            if fresh(at) {
                return Some(path.clone());
            }
        }
        if known.len() >= PATHS_KEPT {
            known.retain(|_, (_, at)| fresh(at));
        }
        let path = table.process_path(pid)?;
        known.insert(key, (path.clone(), now));
        Some(path)
    }
}
