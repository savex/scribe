//! Keeps capture running: when to start it again after it couldn't start, and when it runs on no
//! adapter that is connected.
//!
//! At boot scribed can be up before the network is: then no adapter is usable yet, or the only one
//! up is one nothing is sent through (macOS `awdl0`, a `utun`). The main loop asks [`Watch`] on
//! every one-second tick, so everything here counts ticks and needs no clock.

use scribe_core::Interface;

/// Ticks before the first retry; each further one waits twice as long, up to [`MAX_WAIT`].
pub const FIRST_WAIT: u32 = 2;
pub const MAX_WAIT: u32 = 60;
/// Ticks between two looks at the adapters while capture runs.
pub const LOOK_EVERY: u32 = 15;

#[derive(Debug)]
pub struct Watch {
    /// Ticks until the next retry, and the wait after that one.
    left: u32,
    next_wait: u32,
    look_in: u32,
    /// The connected adapters capture was last restarted for: not again for the same ones, or a
    /// restart that doesn't help would repeat (and drop the open flows) for ever.
    tried: Vec<String>,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            left: FIRST_WAIT,
            next_wait: FIRST_WAIT * 2,
            look_in: LOOK_EVERY,
            tried: Vec::new(),
        }
    }
}

impl Watch {
    /// One tick with capture not running: whether to try starting it now.
    pub fn retry_now(&mut self) -> bool {
        self.left = self.left.saturating_sub(1);
        if self.left > 0 {
            return false;
        }
        self.left = self.next_wait;
        self.next_wait = (self.next_wait * 2).min(MAX_WAIT);
        true
    }

    /// One tick with capture running (or stopped on purpose): the next failure is retried from
    /// [`FIRST_WAIT`] again. Returns whether to look at the adapters now.
    pub fn running(&mut self) -> bool {
        self.left = FIRST_WAIT;
        self.next_wait = FIRST_WAIT * 2;
        self.look_in = self.look_in.saturating_sub(1);
        if self.look_in > 0 {
            return false;
        }
        self.look_in = LOOK_EVERY;
        true
    }

    /// Whether capture should restart: adapters it may use (`chosen`, empty = any) are connected
    /// and it runs on none of them.
    pub fn misses_all(&mut self, adapters: &[Interface], chosen: &[String]) -> bool {
        let usable: Vec<&Interface> = adapters
            .iter()
            .filter(|a| a.connected && (chosen.is_empty() || chosen.contains(&a.name)))
            .collect();
        if usable.is_empty() || usable.iter().any(|a| a.captured) {
            self.tried.clear();
            return false;
        }
        let names: Vec<String> = usable.iter().map(|a| a.name.clone()).collect();
        if names == self.tried {
            return false;
        }
        self.tried = names;
        true
    }
}
