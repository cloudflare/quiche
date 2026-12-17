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
//!
//! The peer reports one set of ECN counts per packet number space, for the
//! whole connection. So the counts and the number of marked packets sent are
//! kept for the whole connection, and never reset. What is validated is the
//! active path: only packets sent on it are marked, and when it changes the
//! test starts again on the new path (RFC 9000 Section 13.4.2).
//!
//! An ACK frame that acks only the old path's packets is not checked, but its
//! counts become the baseline, so that its CE marks don't cut the new path's
//! window. Right after a change, one ACK frame can also ack marked packets of
//! both paths. Only the new path's packets are checked, so the counts of the
//! old path's packets can hide, for that one ACK, that the new path clears
//! the marks, and their CE marks cut the new path's window. If the old path
//! changed the marks to ECT(1), that ACK fails the new path. The next ACK of
//! the new path's packets alone then fails the check. Counting the old path's
//! packets too would make the opposite mistake: a new path that keeps the marks
//! would fail for good because the old one cleared them.

use std::time::Instant;

use crate::frame::EcnCounts;
use crate::packet::Epoch;
use crate::EcnCodepoint;

/// Number of datagrams marked while testing the path (RFC 9000 Appendix
/// A.4).
const ECN_TESTING_PACKET_BUDGET: u64 = 10;

/// Number of PTOs after which testing stops, even if fewer than
/// `ECN_TESTING_PACKET_BUDGET` datagrams were marked (RFC 9000 Appendix A.4).
/// If the path drops marked packets, no ACK arrives and only PTOs fire, so
/// this bounds how long such a path is tested.
const ECN_TESTING_PTO_BUDGET: u32 = 3;

/// Same as `ECN_TESTING_PTO_BUDGET`, until the handshake is confirmed. If the
/// path drops marked packets, each PTO delays the handshake: the first one
/// already takes about a second with the default initial RTT. A test stopped
/// by this budget runs again once the handshake is confirmed, so that one
/// lost flight doesn't turn ECN off on a path that supports it.
const ECN_HANDSHAKE_TESTING_PTO_BUDGET: u32 = 1;

/// Number of PTOs in a row, with nothing acked, after which a capable path
/// stops marking. If the path started to drop marked packets, the PTO probes
/// must not be marked, or they are dropped too.
const ECN_CAPABLE_PTO_LIMIT: u32 = 3;

/// ECN states of the active path.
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

/// The ECT(0) packets that one ACK frame newly acknowledges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NewlyAckedEct0 {
    /// How many there are.
    pub count: u64,

    /// The largest packet number among them.
    pub largest_pkt_num: u64,
}

/// ECN state of the sender.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EcnSender {
    state: State,

    /// Datagrams marked ECT(0) in the current test.
    testing_sent: u64,

    /// PTOs that fired in the current test.
    testing_ptos: u32,

    /// Packet number of the first packet of the current test. Packet numbers
    /// are shared by all packet number spaces, so one number is enough.
    test_start_pkt_num: u64,

    /// Send time of the latest packet whose ACK reported a CE mark in the
    /// current test, before the path was capable.
    testing_ce: Option<Instant>,

    /// Whether the handshake is confirmed.
    handshake_confirmed: bool,

    /// Packets sent with ECT(0), for each packet number space.
    sent_ect0: [u64; Epoch::count()],

    /// Last counts reported by the peer, for each packet number space. We
    /// never send ECT(1), so its count only goes up on a path that changes
    /// the marks.
    acked: [EcnCounts; Epoch::count()],
}

/// The ECN counts of an ACK frame, for the recovery of the active path to
/// check while it processes the frame.
pub(crate) struct EcnAck<'a> {
    /// The connection's ECN state.
    pub sender: &'a mut EcnSender,

    /// The peer's counts, all zero if the ACK frame had none.
    pub counts: &'a EcnCounts,
}

impl EcnSender {
    pub(crate) fn new() -> Self {
        EcnSender {
            state: State::Testing,
            testing_sent: 0,
            testing_ptos: 0,
            test_start_pkt_num: 0,
            testing_ce: None,
            handshake_confirmed: false,
            sent_ect0: [0; Epoch::count()],
            acked: Default::default(),
        }
    }

    /// Starts a new test, because the active path changed (RFC 9000 Section
    /// 13.4.2). `next_pkt_num` is the packet number of the next packet to
    /// send.
    ///
    /// The counts are kept: the peer keeps counting from where it was, and
    /// they are the baseline for the next ACK (RFC 9000 Appendix A.4). This
    /// also restarts a path whose validation failed.
    pub(crate) fn restart(&mut self, next_pkt_num: u64) {
        self.state = State::Testing;
        self.testing_sent = 0;
        self.testing_ptos = 0;
        self.test_start_pkt_num = next_pkt_num;
        self.testing_ce = None;
    }

    /// Records that the handshake is confirmed (state change).
    ///
    /// If the test stopped at a PTO during the handshake, a lost flight may
    /// have stopped it on a path that supports ECN. Test once more, with 1-RTT
    /// packets that can't delay the handshake (RFC 9000 Section 13.4.2 allows
    /// to validate again later).
    pub(crate) fn on_handshake_confirmed(&mut self, next_pkt_num: u64) {
        if self.handshake_confirmed {
            return;
        }

        self.handshake_confirmed = true;

        if self.state == State::Unknown && self.testing_ptos > 0 {
            self.restart(next_pkt_num);
        }
    }

    /// Returns the codepoint for the next datagram on the active path (no
    /// state change).
    pub(crate) fn current_codepoint(&self) -> EcnCodepoint {
        match self.state {
            State::Testing | State::Capable => EcnCodepoint::Ect0,
            State::Unknown | State::Failed => EcnCodepoint::NotEct,
        }
    }

    /// Records that a packet marked `ecn` was sent in the `epoch` packet
    /// number space. The peer counts marks per packet, not per datagram (RFC
    /// 9000 Section 13.4.1).
    pub(crate) fn on_packet_sent(&mut self, epoch: Epoch, ecn: EcnCodepoint) {
        if ecn == EcnCodepoint::Ect0 {
            self.sent_ect0[epoch] += 1;
        }
    }

    /// Records that a datagram marked `ecn` was sent (state change).
    pub(crate) fn on_datagram_sent(&mut self, ecn: EcnCodepoint) {
        if ecn == EcnCodepoint::Ect0 && self.state == State::Testing {
            self.testing_sent += 1;

            if self.testing_sent >= ECN_TESTING_PACKET_BUDGET {
                self.state = State::Unknown;
            }
        }
    }

    /// Records that a PTO fired on the active path (state change).
    ///
    /// `pto_count` is the number of PTOs in a row since something was last
    /// acked.
    ///
    /// While testing, no marked packet of the test has been acked yet. After
    /// `ECN_TESTING_PTO_BUDGET` PTOs, or `ECN_HANDSHAKE_TESTING_PTO_BUDGET`
    /// before the handshake is confirmed, stop marking, in case the path drops
    /// marked packets.
    ///
    /// While capable, after `ECN_CAPABLE_PTO_LIMIT` PTOs in a row, the path
    /// may have started to drop marked packets, so stop marking for good.
    // TODO: a path that was only down for a while also ends here. Pause
    // marking instead, and test the path again once unmarked packets are
    // acked.
    pub(crate) fn on_pto(&mut self, pto_count: u32) {
        match self.state {
            State::Testing => {
                self.testing_ptos += 1;

                let budget = if self.handshake_confirmed {
                    ECN_TESTING_PTO_BUDGET
                } else {
                    ECN_HANDSHAKE_TESTING_PTO_BUDGET
                };

                if self.testing_ptos >= budget {
                    self.state = State::Unknown;
                }
            },

            State::Capable if pto_count >= ECN_CAPABLE_PTO_LIMIT =>
                self.state = State::Failed,

            _ => (),
        }
    }

    /// Takes the counts of an ACK frame as the baseline for the next one,
    /// without checking them.
    ///
    /// Returns `true` if the CE count went up on a capable path: a congestion
    /// signal, even from an ACK that is not checked (RFC 9002 Appendix A.7).
    /// Before the path is capable, CE marks are not taken as congestion (RFC
    /// 9002 Section 7.1): the path may set CE on every packet.
    pub(crate) fn set_baseline(
        &mut self, epoch: Epoch, counts: &EcnCounts,
    ) -> bool {
        let acked = &mut self.acked[epoch];
        let new_ce = counts.ecn_ce_count > acked.ecn_ce_count;

        acked.ect0_count = acked.ect0_count.max(counts.ect0_count);
        acked.ect1_count = acked.ect1_count.max(counts.ect1_count);
        acked.ecn_ce_count = acked.ecn_ce_count.max(counts.ecn_ce_count);

        new_ce && self.state == State::Capable
    }

    /// Checks the ECN counts of an ACK frame (RFC 9000 Section 13.4.2.1).
    ///
    /// `counts` are the peer's counts, all zero if the ACK had none. `acked`
    /// are the ECT(0) packets that the ACK newly acknowledges on the active
    /// path, and `time_sent` the send time of the largest packet it newly
    /// acknowledges.
    ///
    /// If the path is capable and has new CE marks, which are a congestion
    /// signal (RFC 9002 Section 7.1), returns the send time to reduce the
    /// congestion window for. When this ACK makes the path capable, CE marks
    /// seen during the test count, with the send time they were seen for:
    /// a loss may have reduced the window for them already.
    pub(crate) fn validate(
        &mut self, epoch: Epoch, counts: &EcnCounts, acked: NewlyAckedEct0,
        time_sent: Instant,
    ) -> Option<Instant> {
        let last = self.acked[epoch];

        // The counts are the baseline for the next ACK even if they are not
        // checked, fail the check, or the path already failed: marks acked
        // now must not look new to the test of the next path, after
        // `restart()`.
        let congestion = self.set_baseline(epoch, counts).then_some(time_sent);

        // Without newly acked ECT(0) packets there is nothing to check, but a
        // CE mark on a capable path is still congestion.
        if acked.count == 0 || self.state == State::Failed {
            return congestion;
        }

        // Counts must not go down. The peer can't have received more marked
        // packets than were sent: CE is only set on packets sent as ECT, so
        // both count against the ECT(0) packets of this space. A new ECT(1)
        // mark is invalid because we only send ECT(0): the path changed our
        // marks, so it is not ECN capable.
        let (ect0, ce) = (counts.ect0_count, counts.ecn_ce_count);

        if ect0 < last.ect0_count ||
            ce < last.ecn_ce_count ||
            counts.ect1_count != last.ect1_count ||
            ect0.saturating_add(ce) > self.sent_ect0[epoch]
        {
            self.state = State::Failed;
            return None;
        }

        let new_ect0 = ect0 - last.ect0_count;
        let new_ce = ce - last.ecn_ce_count;

        // Every newly acked ECT(0) packet must show up as ECT(0) or CE. The
        // counts may go up by more, for packets of other paths or packets
        // acked after being declared lost.
        if new_ect0 + new_ce < acked.count {
            self.state = State::Failed;
            return None;
        }

        // Only the ACK of a packet sent in the current test says something
        // about the active path, and not an old path (RFC 9000 Appendix A.4).
        if matches!(self.state, State::Testing | State::Unknown) &&
            acked.largest_pkt_num >= self.test_start_pkt_num
        {
            if new_ce > 0 {
                self.testing_ce = Some(time_sent);
            }

            // A path that sets CE on every packet is not capable, so wait for
            // an ECT(0) packet that arrived unchanged. Until then, the CE
            // marks may not mean congestion. Once the path is capable they
            // do, so report the latest one seen so far.
            if new_ect0 > 0 {
                self.state = State::Capable;
                return self.testing_ce;
            }
        }

        congestion
    }

    #[cfg(test)]
    pub(crate) fn is_capable(&self) -> bool {
        self.state == State::Capable
    }

    #[cfg(test)]
    pub(crate) fn is_testing(&self) -> bool {
        self.state == State::Testing
    }

    #[cfg(test)]
    pub(crate) fn is_failed(&self) -> bool {
        self.state == State::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    fn counts(ect0: u64, ect1: u64, ce: u64) -> EcnCounts {
        EcnCounts {
            ect0_count: ect0,
            ect1_count: ect1,
            ecn_ce_count: ce,
        }
    }

    fn acked(count: u64, largest_pkt_num: u64) -> NewlyAckedEct0 {
        NewlyAckedEct0 {
            count,
            largest_pkt_num,
        }
    }

    fn now() -> Instant {
        Instant::now()
    }

    const APP: Epoch = Epoch::Application;

    /// Sends a datagram with one packet in `epoch`, and returns its mark.
    fn send_in(sender: &mut EcnSender, epoch: Epoch) -> EcnCodepoint {
        let codepoint = sender.current_codepoint();

        sender.on_packet_sent(epoch, codepoint);
        sender.on_datagram_sent(codepoint);

        codepoint
    }

    fn send(sender: &mut EcnSender) -> EcnCodepoint {
        send_in(sender, APP)
    }

    #[test]
    fn marks_only_while_testing_budget_lasts() {
        let mut sender = EcnSender::new();

        for _ in 0..ECN_TESTING_PACKET_BUDGET {
            assert_eq!(send(&mut sender), EcnCodepoint::Ect0);
        }

        assert_eq!(sender.state, State::Unknown);
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);
    }

    #[test]
    fn marks_only_until_pto_budget() {
        let mut sender = EcnSender::new();
        sender.on_handshake_confirmed(0);
        send(&mut sender);

        for pto_count in 1..ECN_TESTING_PTO_BUDGET {
            sender.on_pto(pto_count);
            assert_eq!(send(&mut sender), EcnCodepoint::Ect0);
        }

        sender.on_pto(ECN_TESTING_PTO_BUDGET);
        assert_eq!(sender.state, State::Unknown);
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);

        // A late ACK of a marked packet can still validate the path.
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn marks_only_until_first_pto_in_handshake_then_tests_again() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        sender.on_pto(1);
        assert_eq!(sender.state, State::Unknown);
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);

        // Once the handshake is confirmed, the path is tested again, with the
        // full PTO budget.
        sender.on_handshake_confirmed(2);
        assert!(sender.is_testing());

        for pto_count in 1..ECN_TESTING_PTO_BUDGET {
            sender.on_pto(pto_count);
            assert_eq!(send(&mut sender), EcnCodepoint::Ect0);
        }

        sender.on_pto(ECN_TESTING_PTO_BUDGET);
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);

        // Only once.
        sender.on_handshake_confirmed(10);
        assert_eq!(sender.state, State::Unknown);
    }

    #[test]
    fn handshake_confirmed_tests_again_only_after_a_pto() {
        // Still testing: nothing changes.
        let mut sender = EcnSender::new();
        send(&mut sender);
        sender.on_handshake_confirmed(1);
        assert!(sender.is_testing());
        assert_eq!(sender.test_start_pkt_num, 0);

        // All test packets sent, waiting for their ACKs.
        let mut sender = EcnSender::new();
        for _ in 0..ECN_TESTING_PACKET_BUDGET {
            send(&mut sender);
        }
        sender.on_handshake_confirmed(10);
        assert_eq!(sender.state, State::Unknown);

        // Capable.
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());
        sender.on_handshake_confirmed(1);
        assert!(sender.is_capable());

        // Failed: the path changed the marks.
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(0, 1, 0), acked(1, 0), now())
            .is_none());
        sender.on_pto(1);
        sender.on_handshake_confirmed(1);
        assert!(sender.is_failed());
    }

    #[test]
    fn capable_stops_marking_after_pto_limit() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());

        for pto_count in 1..ECN_CAPABLE_PTO_LIMIT {
            sender.on_pto(pto_count);
            assert!(sender.is_capable());
            assert_eq!(send(&mut sender), EcnCodepoint::Ect0);
        }

        sender.on_pto(ECN_CAPABLE_PTO_LIMIT);
        assert!(sender.is_failed());
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);
    }

    #[test]
    fn valid_counts_make_path_capable() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_capable());
        assert_eq!(send(&mut sender), EcnCodepoint::Ect0);
    }

    #[test]
    fn path_that_marks_every_packet_ce_is_not_capable() {
        let mut sender = EcnSender::new();

        for i in 0..ECN_TESTING_PACKET_BUDGET {
            assert_eq!(send(&mut sender), EcnCodepoint::Ect0);

            // The marks are not taken as congestion.
            assert!(sender
                .validate(APP, &counts(0, 0, i + 1), acked(1, i), now())
                .is_none());
            assert!(!sender.is_capable());
        }

        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);
    }

    #[test]
    fn ce_while_testing_is_reported_once_capable() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        let ce_time_sent = now();
        assert!(sender
            .validate(APP, &counts(0, 0, 1), acked(1, 0), ce_time_sent)
            .is_none());

        // The next packet keeps its mark, so the first CE mark was congestion,
        // for the packet it was reported for.
        send(&mut sender);
        assert_eq!(
            sender.validate(
                APP,
                &counts(1, 0, 1),
                acked(1, 1),
                ce_time_sent + Duration::from_millis(10)
            ),
            Some(ce_time_sent)
        );
        assert!(sender.is_capable());

        // It is only reported once.
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(2, 0, 1), acked(1, 2), now())
            .is_none());
    }

    #[test]
    fn ce_from_old_test_is_not_reported_after_restart() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(0, 0, 1), acked(1, 0), now())
            .is_none());

        sender.restart(1);
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 1), acked(1, 1), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn unchecked_ce_is_congestion_only_once_capable() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        // While testing, CE from an ACK that is not checked is not taken as
        // congestion either.
        assert!(!sender.set_baseline(APP, &counts(0, 0, 1)));

        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 1), acked(1, 1), now())
            .is_none());
        assert!(sender.is_capable());

        assert!(sender.set_baseline(APP, &counts(1, 0, 2)));
    }

    #[test]
    fn cleared_marks_fail() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        // A marked packet was acked, but no count went up. This is also
        // the case when the ACK has no ECN counts.
        assert!(sender
            .validate(APP, &counts(0, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);
    }

    #[test]
    fn too_many_ect0_fail() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        // Only one ECT(0) packet was sent.
        assert!(sender
            .validate(APP, &counts(5, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn exactly_as_many_as_sent_is_valid() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        send(&mut sender);

        // Every marked packet arrived, one of them as CE.
        assert!(sender
            .validate(APP, &counts(1, 0, 1), acked(2, 1), now())
            .is_some());
        assert!(sender.is_capable());
    }

    #[test]
    fn too_many_ce_fail() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        // CE is only set on packets sent as ECT, and only one was sent.
        assert!(sender
            .validate(APP, &counts(0, 0, 5), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn upper_bound_is_per_packet_number_space() {
        let mut sender = EcnSender::new();
        send_in(&mut sender, Epoch::Initial);

        for _ in 0..3 {
            send(&mut sender);
        }

        // Only one ECT(0) packet was sent in the Initial space, although
        // four were sent in total.
        assert!(sender
            .validate(Epoch::Initial, &counts(4, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn any_ect1_fails() {
        let mut sender = EcnSender::new();
        send(&mut sender);

        // We never send ECT(1).
        assert!(sender
            .validate(APP, &counts(1, 1, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn lower_count_fails() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(2, 0, 0), acked(2, 1), now())
            .is_none());

        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn nothing_to_check_without_newly_acked_marks() {
        let mut sender = EcnSender::new();

        assert!(sender
            .validate(APP, &counts(0, 0, 0), acked(0, 0), now())
            .is_none());
        assert_eq!(sender.state, State::Testing);
    }

    #[test]
    fn ce_after_capable_is_reported() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());

        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 1), acked(1, 1), now())
            .is_some());
        assert!(sender.is_capable());
    }

    #[test]
    fn failed_is_final_on_the_same_path() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(0, 0, 0), acked(1, 0), now())
            .is_none());

        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn counts_are_per_packet_number_space() {
        let mut sender = EcnSender::new();
        send_in(&mut sender, Epoch::Initial);
        send_in(&mut sender, Epoch::Initial);
        send(&mut sender);

        assert!(sender
            .validate(Epoch::Initial, &counts(2, 0, 0), acked(2, 1), now())
            .is_none());

        // The application space counts from zero again (not a drop).
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn restart_tests_the_new_path_and_keeps_the_counts() {
        let mut sender = EcnSender::new();

        // Packets 0 and 1 on the first path, both acked.
        send(&mut sender);
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(2, 0, 0), acked(2, 1), now())
            .is_none());
        assert!(sender.is_capable());

        // The active path changes before packet 2 is sent.
        sender.restart(2);
        assert!(sender.is_testing());
        assert_eq!(send(&mut sender), EcnCodepoint::Ect0);

        // The peer keeps counting from 2: this is a valid ACK of packet 2,
        // not more marks than were sent.
        assert!(sender
            .validate(APP, &counts(3, 0, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn old_path_ack_does_not_make_new_path_capable() {
        let mut sender = EcnSender::new();

        // Packets 0 and 1 on the first path, not acked yet.
        send(&mut sender);
        send(&mut sender);

        sender.restart(2);
        send(&mut sender);

        // A late ACK of packet 1 says nothing about the new path.
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 1), now())
            .is_none());
        assert!(sender.is_testing());

        // The ACK of packet 2 does.
        assert!(sender
            .validate(APP, &counts(3, 0, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn new_path_that_clears_marks_fails() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());

        sender.restart(1);
        send(&mut sender);

        // Packet 1 was acked, but the counts did not go up.
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 1), now())
            .is_none());
        assert!(sender.is_failed());
    }

    #[test]
    fn restart_after_failure_tests_again() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(0, 0, 0), acked(1, 0), now())
            .is_none());
        assert_eq!(send(&mut sender), EcnCodepoint::NotEct);

        sender.restart(2);
        assert_eq!(send(&mut sender), EcnCodepoint::Ect0);

        // The peer counted packet 0 as Not-ECT, so its counts start at 0.
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn ect1_from_failed_path_does_not_fail_next_path() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        send(&mut sender);

        // The first path changes ECT(0) into ECT(1).
        assert!(sender
            .validate(APP, &counts(0, 2, 0), acked(2, 1), now())
            .is_none());
        assert!(sender.is_failed());

        sender.restart(10);
        send(&mut sender);

        // The peer's ECT(1) count stays at 2 for the whole connection. The
        // new path keeps the marks, so it changes nothing.
        assert!(sender
            .validate(APP, &counts(1, 2, 0), acked(1, 10), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn counts_without_newly_acked_ect0_are_the_baseline() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        send(&mut sender);

        // The path changes the first mark to ECT(1).
        assert!(sender
            .validate(APP, &counts(0, 1, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_failed());

        // The second packet is acked after being declared lost, so the ACK
        // newly acks no ECT(0) packet.
        assert!(sender
            .validate(APP, &counts(0, 2, 0), acked(0, 0), now())
            .is_none());

        // A new path that keeps the marks is not blamed for it.
        sender.restart(2);
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 2, 0), acked(1, 2), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn ce_acked_while_failed_is_not_new_after_restart() {
        let mut sender = EcnSender::new();
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());
        assert!(sender.is_capable());

        // Two more marked packets, then nothing is acked for 3 PTOs.
        send(&mut sender);
        send(&mut sender);

        for pto_count in 1..=ECN_CAPABLE_PTO_LIMIT {
            sender.on_pto(pto_count);
        }

        assert!(sender.is_failed());

        // Both are acked late, CE marked.
        assert!(sender
            .validate(APP, &counts(1, 0, 2), acked(2, 2), now())
            .is_none());

        // The next path keeps the marks and sees no congestion: its first
        // ACK must not report the old CE marks as new.
        sender.restart(10);
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(2, 0, 2), acked(1, 10), now())
            .is_none());
        assert!(sender.is_capable());
    }

    #[test]
    fn old_path_marks_hide_new_path_for_one_ack() {
        let mut sender = EcnSender::new();
        send(&mut sender); // Packet 0, on the old path.
        assert!(sender
            .validate(APP, &counts(1, 0, 0), acked(1, 0), now())
            .is_none());

        send(&mut sender); // Packets 1 and 2, still in flight on the old
        send(&mut sender); // path when the active path changes.
        sender.restart(3);
        send(&mut sender); // Packets 3 and 4, on a new path that clears the
        send(&mut sender); // marks.

        // One ACK acks all four. Only the new path's packets are checked,
        // and the old path's marks hide that they were cleared.
        assert!(sender
            .validate(APP, &counts(3, 0, 0), acked(2, 4), now())
            .is_none());
        assert!(sender.is_capable());

        // The next ACK of the new path's packets alone fails the check.
        send(&mut sender);
        assert!(sender
            .validate(APP, &counts(3, 0, 0), acked(1, 5), now())
            .is_none());
        assert!(sender.is_failed());
    }
}
