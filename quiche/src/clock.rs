// Copyright (C) 2026, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! The clock that quiche uses for every time read.
//!
//! By default this is the system's monotonic clock, `Instant::now()`. An
//! application such as a network simulator can drive time instead by calling
//! [`set_simulated_time_us()`]. Simulated time applies to every connection in
//! the process, and once enabled it can't be turned off. Enable it before
//! creating any connection.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::Duration;
use std::time::Instant;

/// Process-wide clock state.
static CLOCK: Clock = Clock::new();

/// Returns the current time as quiche should see it.
pub(crate) fn now() -> Instant {
    CLOCK.now()
}

/// Enables simulated time, and sets it to `time_us` microseconds since the
/// simulated epoch. The epoch is fixed by the first call.
///
/// quiche requires time to move forward, so a value smaller than the current
/// simulated time is ignored.
#[cfg_attr(not(feature = "ffi"), allow(dead_code))]
pub(crate) fn set_simulated_time_us(time_us: u64) {
    CLOCK.set_simulated_time_us(time_us);
}

/// Returns `time` as an offset from the simulated epoch, or `None` when
/// simulated time is not enabled.
// Only the FFI uses this, and only on platforms where it converts times.
#[allow(dead_code)]
pub(crate) fn since_simulated_epoch(time: Instant) -> Option<Duration> {
    CLOCK
        .simulated_epoch()
        .map(|epoch| time.saturating_duration_since(epoch))
}

struct Clock {
    epoch: OnceLock<Instant>,
    offset_us: AtomicU64,
    simulated: AtomicBool,
}

impl Clock {
    const fn new() -> Self {
        Clock {
            epoch: OnceLock::new(),
            offset_us: AtomicU64::new(0),
            simulated: AtomicBool::new(false),
        }
    }

    fn simulated_epoch(&self) -> Option<Instant> {
        // `simulated` is set only after `epoch`, so the epoch is always
        // initialized here.
        if self.simulated.load(Ordering::Acquire) {
            self.epoch.get().copied()
        } else {
            None
        }
    }

    fn now(&self) -> Instant {
        match self.simulated_epoch() {
            Some(epoch) => {
                epoch + Duration::from_micros(
                    self.offset_us.load(Ordering::Acquire),
                )
            }

            None => Instant::now(),
        }
    }

    fn set_simulated_time_us(&self, time_us: u64) {
        self.epoch.get_or_init(Instant::now);

        // `fetch_max()` is an atomic compare-and-swap that never lowers the
        // stored value, so time can't move backward.
        self.offset_us.fetch_max(time_us, Ordering::AcqRel);

        self.simulated.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test uses its own `Clock`, so tests running in parallel never
    // see each other's simulated time.

    #[test]
    fn real_clock_by_default() {
        let clock = Clock::new();
        let before = Instant::now();

        assert!(clock.now() >= before);
        assert_eq!(clock.simulated_epoch(), None);
    }

    #[test]
    fn simulated_time_follows_setter() {
        let clock = Clock::new();

        clock.set_simulated_time_us(1_000);
        let t1 = clock.now();

        clock.set_simulated_time_us(26_000);
        let t2 = clock.now();

        assert_eq!(t2 - t1, Duration::from_millis(25));

        let epoch = clock.simulated_epoch().unwrap();
        assert_eq!(t2 - epoch, Duration::from_micros(26_000));
    }

    #[test]
    fn simulated_time_never_moves_backward() {
        let clock = Clock::new();

        clock.set_simulated_time_us(5_000);
        let t1 = clock.now();

        clock.set_simulated_time_us(1_000);

        assert_eq!(clock.now(), t1);
    }
}
