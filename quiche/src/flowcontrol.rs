// Copyright (C) 2021, Cloudflare, Inc.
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

use std::time::Duration;
use std::time::Instant;

// When autotuning the receiver window, decide how much
// we increase the window.
const WINDOW_INCREASE_FACTOR: u64 = 2;

// When autotuning the receiver window, check if the last
// update is within RTT * this constant.
const WINDOW_TRIGGER_FACTOR: u32 = 2;

// The limit is renewed each time one part in this many of the window has been
// consumed.
//
// With two parts, a peer that waits for credit gets one update per round trip:
// the bytes that bring the next update on are allowed only by the update
// before it. Every update is worth half a window, so half of it is never used.
const CREDIT_PARTS: u64 = 8;

#[derive(Default, Debug)]
pub struct FlowControl {
    /// Total consumed bytes by the receiver.
    consumed: u64,

    /// Flow control limit.
    max_data: u64,

    /// The receive window. This value is used for updating
    /// flow control limit.
    window: u64,

    /// The maximum receive window.
    max_window: u64,

    /// Last time the window was considered for autotuning.
    last_tune: Option<Instant>,

    /// Bytes consumed by then.
    tuned_consumed: u64,
}

impl FlowControl {
    pub fn new(max_data: u64, window: u64, max_window: u64) -> Self {
        Self {
            max_data,

            window: std::cmp::min(window, max_window),

            max_window,

            ..Default::default()
        }
    }

    /// Returns the current window size.
    pub fn window(&self) -> u64 {
        self.window
    }

    /// Returns the current flow limit.
    pub fn max_data(&self) -> u64 {
        self.max_data
    }

    /// Returns the consumed bytes by the receiver.
    #[cfg(test)]
    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    /// Update consumed bytes.
    pub fn add_consumed(&mut self, consumed: u64) {
        self.consumed += consumed;
    }

    /// Returns true if the flow control needs to update max_data.
    ///
    /// This happens when more than one part in `CREDIT_PARTS` of the current
    /// window has been consumed, and at least a packet's worth. In a window too
    /// small for that, when less than half of it is available.
    pub fn should_update_max_data(&self) -> bool {
        let available_window = self.max_data - self.consumed;
        let gain = self.max_data_next().saturating_sub(self.max_data);
        let packet = crate::MIN_CLIENT_INITIAL_LEN as u64;

        available_window < (self.window / 2) ||
            gain > (self.window / CREDIT_PARTS).max(packet)
    }

    /// Returns the new max_data limit.
    pub fn max_data_next(&self) -> u64 {
        self.consumed + self.window
    }

    /// Commits the new max_data limit.
    pub fn update_max_data(&mut self) {
        self.max_data = self.max_data_next();
    }

    /// Autotune the window size. When half of the window is consumed
    /// within RTT x 2, bump the window x 2, capped by
    /// max_window.
    ///
    /// Updates of the limit are more frequent than that, so most calls do
    /// nothing: the window must not grow because its limit is renewed often.
    pub fn autotune_window(&mut self, now: Instant, rtt: Duration) {
        if self.consumed - self.tuned_consumed < self.window / 2 {
            return;
        }

        if let Some(last_tune) = self.last_tune {
            if now - last_tune < rtt * WINDOW_TRIGGER_FACTOR {
                self.set_window(self.window * WINDOW_INCREASE_FACTOR);
            }
        }

        self.last_tune = Some(now);
        self.tuned_consumed = self.consumed;
    }

    fn set_window(&mut self, window: u64) {
        self.window = std::cmp::min(window, self.max_window);
    }

    /// Make sure the lower bound of the window is same to
    /// the current window.
    pub fn ensure_window_lower_bound(&mut self, min_window: u64) {
        if min_window > self.window {
            // ... we still need to clamp to `max_window`
            self.set_window(min_window);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_window_in_new() {
        let fc = FlowControl::new(100, 100, 50);
        assert_eq!(fc.max_data(), 100);
        assert_eq!(fc.window, 50);
    }

    #[test]
    fn max_data() {
        let fc = FlowControl::new(100, 20, 100);

        assert_eq!(fc.max_data(), 100);
    }

    #[test]
    fn should_update_max_data() {
        let mut fc = FlowControl::new(100, 20, 100);

        fc.add_consumed(85);
        assert!(!fc.should_update_max_data());

        fc.add_consumed(10);
        assert!(fc.should_update_max_data());
    }

    #[test]
    fn max_data_next() {
        let mut fc = FlowControl::new(100, 20, 100);

        let consumed = 95;

        fc.add_consumed(consumed);
        assert!(fc.should_update_max_data());
        assert_eq!(fc.max_data_next(), consumed + 20);
    }

    #[test]
    fn update_max_data() {
        let mut fc = FlowControl::new(100, 20, 100);

        let consumed = 95;

        fc.add_consumed(consumed);
        assert!(fc.should_update_max_data());

        let max_data_next = fc.max_data_next();
        assert_eq!(fc.max_data_next(), consumed + 20);

        fc.update_max_data();
        assert_eq!(fc.max_data(), max_data_next);
    }

    #[test]
    fn autotune_window() {
        let w = 20;
        let mut fc = FlowControl::new(100, w, 100);

        let consumed = 95;

        fc.add_consumed(consumed);
        assert!(fc.should_update_max_data());

        let max_data_next = fc.max_data_next();
        assert_eq!(max_data_next, consumed + w);

        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        fc.autotune_window(start, rtt);
        fc.update_max_data();
        assert_eq!(fc.max_data(), max_data_next);
        assert_eq!(fc.window(), w);

        // A limit renewed before half of the window is consumed says nothing
        // about the window.
        fc.add_consumed(9);
        fc.autotune_window(start, rtt);
        assert_eq!(fc.window(), w);

        // Half of it within two round trips: the window is doubled.
        fc.add_consumed(1);
        fc.autotune_window(start + rtt, rtt);
        assert_eq!(fc.window(), w * 2);
        assert_eq!(fc.max_data_next(), consumed + 10 + w * 2);

        // Half of the new one, but slower than that: it stays.
        fc.add_consumed(w);
        fc.autotune_window(start + rtt * 3, rtt);
        assert_eq!(fc.window(), w * 2);
    }

    /// Bytes per round trip of a sender that always has data and stops only
    /// for credit. The receiver reads at once; what it announces during one
    /// round trip lets the sender go on in the next.
    #[test]
    fn a_sender_waiting_for_credit_uses_most_of_the_window() {
        const PACKET: u64 = 1200;

        for window in [64 << 10, 1 << 20, 16 << 20] {
            let mut fc = FlowControl::new(window, window, window);
            let mut known_limit = window;
            let mut sent = 0;

            for round_trip in 0..32 {
                let arriving = known_limit - sent;
                assert!(
                    arriving >= window / 4 * 3,
                    "round trip {round_trip}: {arriving} of {window}"
                );

                let mut left = arriving;
                while left > 0 {
                    let packet = left.min(PACKET);
                    fc.add_consumed(packet);
                    left -= packet;
                    if fc.should_update_max_data() {
                        fc.update_max_data();
                    }
                }

                sent = known_limit;
                known_limit = fc.max_data();
            }
        }
    }

    /// The limit is not renewed for less than a packet, however small a part of
    /// the window that is.
    #[test]
    fn a_small_window_is_not_renewed_for_less_than_a_packet() {
        let packet = crate::MIN_CLIENT_INITIAL_LEN as u64;
        let mut fc = FlowControl::new(packet * 4, packet * 4, packet * 4);

        fc.add_consumed(packet);
        assert!(!fc.should_update_max_data());

        fc.add_consumed(1);
        assert!(fc.should_update_max_data());
    }

    #[test]
    fn ensure_window_lower_bound() {
        let w = 20;
        let mut fc = FlowControl::new(100, w, 100);

        // Window doesn't change.
        fc.ensure_window_lower_bound(w);
        assert_eq!(fc.window(), 20);

        // Window changed to the new value.
        fc.ensure_window_lower_bound(w * 2);
        assert_eq!(fc.window(), 40);

        // Window clamped to max_window
        fc.ensure_window_lower_bound(101);
        assert_eq!(fc.window(), 100);
    }
}
