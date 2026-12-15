use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_core::Clock;

/// Clock that only moves when the test moves it. Clones share the same time.
#[derive(Debug, Clone)]
pub struct FakeClock(Arc<Mutex<SystemTime>>);

impl FakeClock {
    pub fn at(time: SystemTime) -> Self {
        Self(Arc::new(Mutex::new(time)))
    }

    pub fn at_unix(secs: u64) -> Self {
        Self::at(UNIX_EPOCH + Duration::from_secs(secs))
    }

    pub fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }

    pub fn set(&self, time: SystemTime) {
        *self.0.lock().unwrap() = time;
    }
}

impl Default for FakeClock {
    /// 2023-11-14T22:13:20Z, the same base time as the pcap fixtures.
    fn default() -> Self {
        Self::at_unix(1_700_000_000)
    }
}

impl Clock for FakeClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// Clock that runs `factor` times faster than real time from the moment it is made, for the
/// time-squeezed soak (`scribe-load --time-scale`): virtual time = start + real elapsed × factor.
/// Follows the monotonic clock, so it never steps back. Factor 1 reads like the system clock.
#[derive(Debug, Clone, Copy)]
pub struct ScaledClock {
    start: SystemTime,
    real_start: std::time::Instant,
    factor: u32,
}

impl ScaledClock {
    pub fn new(factor: u32) -> Self {
        Self::starting_at(SystemTime::now(), factor)
    }

    pub fn starting_at(start: SystemTime, factor: u32) -> Self {
        Self {
            start,
            real_start: std::time::Instant::now(),
            factor: factor.max(1),
        }
    }

    pub fn factor(&self) -> u32 {
        self.factor
    }

    /// Virtual time passed since the clock was made.
    pub fn elapsed(&self) -> Duration {
        self.real_start.elapsed() * self.factor
    }

    /// Real time a virtual span takes.
    pub fn real(&self, virtual_span: Duration) -> Duration {
        virtual_span / self.factor
    }
}

impl Clock for ScaledClock {
    fn now(&self) -> SystemTime {
        self.start + self.elapsed()
    }
}
