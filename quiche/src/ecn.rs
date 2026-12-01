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

//! Sender-side ECN validation (RFC 9000 Section 13.4.2).

use crate::frame::EcnCounts;
use crate::packet::Epoch;
use crate::EcnCodepoint;

/// Number of packets marked while testing the path (RFC 9000 Appendix A.4).
// TODO: also stop testing after 3 PTOs, as Appendix A.4 suggests.
const ECN_TESTING_PACKET_BUDGET: u64 = 10;

/// ECN states of the network path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Marking packets to test ECN support.
    Testing,

    /// Test packets sent; waiting for their ACKs.
    Unknown,

    /// ECN is supported and working.
    Capable,

    /// ECN validation failed; the path is not ECN capable.
    // TODO: test the path again later, as RFC 9000 Section 13.4.2.2 allows.
    Failed,
}

/// ECN state of the sender on one path.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EcnSender {
    state: State,

    /// Packets marked ECT(0) in the `Testing` state.
    testing_sent: u64,

    /// Packets sent with ECT(0) in total.
    sent_ect0: u64,

    /// Last ECT(0) and CE counts reported by the peer, tracked separately
    /// for each packet number space.
    acked_ect0: [u64; Epoch::count()],
    acked_ce: [u64; Epoch::count()],
}

impl EcnSender {
    pub(crate) fn new() -> Self {
        EcnSender {
            state: State::Testing,
            testing_sent: 0,
            sent_ect0: 0,
            acked_ect0: [0; Epoch::count()],
            acked_ce: [0; Epoch::count()],
        }
    }

    /// Returns the codepoint for the next datagram (no state change).
    pub(crate) fn current_codepoint(&self) -> EcnCodepoint {
        match self.state {
            State::Testing | State::Capable => EcnCodepoint::Ect0,
            State::Unknown | State::Failed => EcnCodepoint::NotEct,
        }
    }

    /// Records that a datagram with `current_codepoint()` was sent (state
    /// change).
    pub(crate) fn commit_sent(&mut self) {
        match self.state {
            State::Testing => {
                self.testing_sent += 1;
                self.sent_ect0 += 1;

                if self.testing_sent >= ECN_TESTING_PACKET_BUDGET {
                    self.state = State::Unknown;
                }
            },

            State::Capable => self.sent_ect0 += 1,

            State::Unknown | State::Failed => (),
        }
    }

    #[cfg(test)]
    fn next_codepoint(&mut self) -> EcnCodepoint {
        let codepoint = self.current_codepoint();
        self.commit_sent();
        codepoint
    }

    /// Checks the ECN counts of an ACK frame (RFC 9000 Section 13.4.2.1).
    ///
    /// `counts` are the peer's counts, all zero if the ACK had none.
    /// `newly_acked_ect0` is the number of ECT(0) packets this ACK newly
    /// acknowledges.
    ///
    /// Returns `true` if the counts are valid and the CE count went up.
    pub(crate) fn validate(
        &mut self, epoch: Epoch, counts: &EcnCounts, newly_acked_ect0: u64,
    ) -> bool {
        if self.state == State::Failed || newly_acked_ect0 == 0 {
            return false;
        }

        let ect0 = counts.ect0_count;
        let ce = counts.ecn_ce_count;

        // Counts must not go down, and must not exceed what we sent. Any
        // ECT(1) count is invalid because we only send ECT(0): the path
        // changed our marks, so it is not ECN capable.
        if ect0 < self.acked_ect0[epoch] ||
            ce < self.acked_ce[epoch] ||
            ect0 > self.sent_ect0 ||
            counts.ect1_count > 0
        {
            self.state = State::Failed;
            return false;
        }

        let new_ect0 = ect0 - self.acked_ect0[epoch];
        let new_ce = ce - self.acked_ce[epoch];

        // Every newly acked ECT(0) packet must show up as ECT(0) or CE.
        if new_ect0 + new_ce < newly_acked_ect0 {
            self.state = State::Failed;
            return false;
        }

        self.acked_ect0[epoch] = ect0;
        self.acked_ce[epoch] = ce;

        if matches!(self.state, State::Testing | State::Unknown) {
            self.state = State::Capable;
        }

        new_ce > 0
    }

    #[cfg(test)]
    pub(crate) fn is_capable(&self) -> bool {
        self.state == State::Capable
    }

    #[cfg(test)]
    pub(crate) fn is_failed(&self) -> bool {
        self.state == State::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(ect0: u64, ect1: u64, ce: u64) -> EcnCounts {
        EcnCounts {
            ect0_count: ect0,
            ect1_count: ect1,
            ecn_ce_count: ce,
        }
    }

    const APP: Epoch = Epoch::Application;

    #[test]
    fn marks_only_while_testing_budget_lasts() {
        let mut sender = EcnSender::new();

        for _ in 0..ECN_TESTING_PACKET_BUDGET {
            assert_eq!(sender.next_codepoint(), EcnCodepoint::Ect0);
        }

        assert_eq!(sender.state, State::Unknown);
        assert_eq!(sender.next_codepoint(), EcnCodepoint::NotEct);
    }

    #[test]
    fn valid_counts_make_path_capable() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();

        assert!(!sender.validate(APP, &counts(1, 0, 0), 1));
        assert!(sender.is_capable());
        assert_eq!(sender.next_codepoint(), EcnCodepoint::Ect0);
    }

    #[test]
    fn ce_count_is_valid_and_reported() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();

        // ECT(0) came back as CE: valid, and a congestion signal.
        assert!(sender.validate(APP, &counts(0, 0, 1), 1));
        assert!(sender.is_capable());
    }

    #[test]
    fn cleared_marks_fail() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();

        // A marked packet was acked, but no count went up. This is also
        // the case when the ACK has no ECN counts.
        assert!(!sender.validate(APP, &counts(0, 0, 0), 1));
        assert!(sender.is_failed());
        assert_eq!(sender.next_codepoint(), EcnCodepoint::NotEct);
    }

    #[test]
    fn too_many_ect0_fail() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();

        // Only one ECT(0) packet was sent.
        assert!(!sender.validate(APP, &counts(5, 0, 0), 1));
        assert!(sender.is_failed());
    }

    #[test]
    fn any_ect1_fails() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();

        // We never send ECT(1).
        assert!(!sender.validate(APP, &counts(1, 1, 0), 1));
        assert!(sender.is_failed());
    }

    #[test]
    fn lower_count_fails() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();
        sender.next_codepoint();
        assert!(!sender.validate(APP, &counts(2, 0, 0), 2));

        sender.next_codepoint();
        assert!(!sender.validate(APP, &counts(1, 0, 0), 1));
        assert!(sender.is_failed());
    }

    #[test]
    fn nothing_to_check_without_newly_acked_marks() {
        let mut sender = EcnSender::new();

        assert!(!sender.validate(APP, &counts(0, 0, 0), 0));
        assert_eq!(sender.state, State::Testing);
    }

    #[test]
    fn ce_after_capable_is_reported() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();
        assert!(!sender.validate(APP, &counts(1, 0, 0), 1));

        sender.next_codepoint();
        assert!(sender.validate(APP, &counts(1, 0, 1), 1));
        assert!(sender.is_capable());
    }

    #[test]
    fn failed_is_final() {
        let mut sender = EcnSender::new();
        sender.next_codepoint();
        assert!(!sender.validate(APP, &counts(0, 0, 0), 1));

        assert!(!sender.validate(APP, &counts(100, 0, 100), 1));
        assert!(sender.is_failed());
    }

    #[test]
    fn counts_are_per_packet_number_space() {
        let mut sender = EcnSender::new();
        for _ in 0..4 {
            sender.next_codepoint();
        }

        assert!(!sender.validate(Epoch::Initial, &counts(2, 0, 0), 2));

        // The application space counts from zero again (not a drop).
        assert!(!sender.validate(APP, &counts(1, 0, 0), 1));
        assert!(sender.is_capable());
    }
}
