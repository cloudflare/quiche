// Copyright (C) 2023, Cloudflare, Inc.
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

use std::cmp;

use std::collections::BTreeMap;
use std::collections::VecDeque;

use crate::buffers::BufSplit;
use crate::range_buf::RangeBuf;
use crate::BufFactory;
use crate::Error;
use crate::Result;

use crate::buffers::DefaultBufFactory;
use crate::ranges;

#[cfg(test)]
const SEND_BUFFER_SIZE: usize = 5;

#[cfg(not(test))]
const SEND_BUFFER_SIZE: usize = 4096;

struct SendReserve<'a, F: BufFactory> {
    inner: &'a mut SendBuf<F>,
    reserved: usize,
    fin: bool,
}

impl<F: BufFactory> SendReserve<'_, F> {
    fn append_buf(&mut self, buf: F::Buf) -> Result<()> {
        let len = buf.as_ref().len();
        debug_assert!(len > 0);
        let inner = &mut self.inner;

        if len > self.reserved {
            return Err(Error::BufferTooShort);
        }

        let fin: bool = self.reserved == len && self.fin;

        let buf = RangeBuf::from_raw(buf, inner.off, fin);

        // The new data can simply be appended at the end of the send buffer.
        inner.data.push_back(buf);

        inner.off += len as u64;
        inner.buffered_bytes += len as u64;
        self.reserved -= len;

        Ok(())
    }
}

impl<F: BufFactory> Drop for SendReserve<'_, F> {
    fn drop(&mut self) {
        assert_eq!(self.reserved, 0)
    }
}

/// A received STOP_SENDING error and its application notification state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PeerStopSendingState {
    /// No STOP_SENDING has been received.
    #[default]
    NotReceived,

    /// STOP_SENDING was received but has not been reported to the application.
    NotReported(u64),

    /// STOP_SENDING was reported; retain its code for subsequent write errors.
    Reported(u64),
}

impl PeerStopSendingState {
    /// Returns whether a STOP_SENDING has been received, regardless of
    /// delivery.
    pub(crate) fn is_stopped(self) -> bool {
        match self {
            Self::NotReceived => false,
            Self::NotReported(_) | Self::Reported(_) => true,
        }
    }

    /// Returns the peer's error without consuming its application notification.
    fn check_not_stopped(self) -> Result<()> {
        match self {
            Self::NotReceived => Ok(()),
            Self::NotReported(code) | Self::Reported(code) =>
                Err(Error::StreamStopped(code)),
        }
    }

    /// Records application delivery and retains the code for later errors.
    fn report(&mut self) -> Result<()> {
        match *self {
            Self::NotReceived => Ok(()),
            Self::NotReported(code) => {
                *self = Self::Reported(code);
                Err(Error::StreamStopped(code))
            },
            Self::Reported(code) => Err(Error::StreamStopped(code)),
        }
    }
}

/// The lifecycle of the stream's final size.
///
/// This is only meaningful once `fin_off` is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FinState {
    /// The final size still needs to be sent in a STREAM frame carrying FIN,
    /// because no such frame was sent yet, or the last one was lost.
    #[default]
    Pending,

    /// No STREAM frame carrying FIN needs to be sent, because one was already
    /// sent, or because RESET_STREAM carries the final size instead.
    Sent,

    /// A STREAM frame carrying FIN was acknowledged.
    Acked,
}

impl FinState {
    /// Returns true if the final size still needs to be sent.
    fn is_pending(self) -> bool {
        matches!(self, Self::Pending)
    }

    /// Returns true if a STREAM frame carrying FIN was acknowledged.
    fn is_acked(self) -> bool {
        matches!(self, Self::Acked)
    }

    /// Records that a STREAM frame carrying FIN was sent.
    ///
    /// An acknowledged FIN stays acknowledged, as the peer may have already
    /// acknowledged a retransmitted range that ends at the final offset.
    fn sent(self) -> Self {
        match self {
            Self::Acked => Self::Acked,
            Self::Pending | Self::Sent => Self::Sent,
        }
    }
}

/// Disjoint, non-empty, non-adjacent `[start, end)` offset ranges queued for
/// retransmission. Inline `Empty`/`Single` variants avoid allocation on the
/// common no-loss and single-range paths.
#[derive(Debug, Default)]
enum RetransRanges {
    #[default]
    Empty,
    Single(u64, u64),
    Many(BTreeMap<u64, u64>),
}

impl RetransRanges {
    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn first(&self) -> Option<(u64, u64)> {
        match self {
            Self::Empty => None,
            Self::Single(s, e) => Some((*s, *e)),
            Self::Many(map) => map.first_key_value().map(|(&s, &e)| (s, e)),
        }
    }

    /// Inserts `[start, end)` (`start < end`), merging overlapping or adjacent
    /// ranges, and returns the number of newly added bytes.
    fn insert(&mut self, start: u64, end: u64) -> u64 {
        debug_assert!(start < end);

        match self {
            Self::Empty => {
                *self = Self::Single(start, end);
                end - start
            },

            Self::Single(s, e) if start <= *e && end >= *s => {
                let old_len = *e - *s;
                *s = cmp::min(*s, start);
                *e = cmp::max(*e, end);
                (*e - *s) - old_len
            },

            Self::Single(s, e) => {
                *self = Self::Many(BTreeMap::from([(*s, *e), (start, end)]));
                end - start
            },

            Self::Many(map) => {
                let (mut ns, mut ne, mut existing) = (start, end, 0u64);

                if let Some((&k, &v)) = map.range(..=start).next_back() {
                    if v >= start {
                        if v >= end {
                            return 0;
                        }
                        ns = k;
                        existing += v - k;
                        map.remove(&k);
                    }
                }

                while let Some((&k, &v)) = map.range(start..=end).next() {
                    existing += v - k;
                    ne = cmp::max(ne, v);
                    map.remove(&k);
                }

                let added = (ne - ns) - existing;
                if map.is_empty() {
                    *self = Self::Single(ns, ne);
                } else {
                    map.insert(ns, ne);
                }
                added
            },
        }
    }

    /// Drops all bytes strictly below `off` and returns the count dropped.
    #[inline]
    fn drop_until(&mut self, off: u64) -> u64 {
        if self.is_empty() {
            return 0;
        }
        self.drop_until_non_empty(off)
    }

    #[cold]
    fn drop_until_non_empty(&mut self, off: u64) -> u64 {
        match self {
            Self::Empty => 0,

            Self::Single(s, _) if off <= *s => 0,

            Self::Single(s, e) => {
                let dropped = cmp::min(off, *e) - *s;
                if off >= *e {
                    *self = Self::Empty;
                } else {
                    *s = off;
                }
                dropped
            },

            Self::Many(map) => {
                let mut dropped = 0u64;

                while let Some((&s, &e)) = map.first_key_value() {
                    if off <= s {
                        break;
                    }
                    map.pop_first();
                    if off < e {
                        dropped += off - s;
                        map.insert(off, e);
                        break;
                    }
                    dropped += e - s;
                }

                if map.is_empty() {
                    *self = Self::Empty;
                } else if map.len() == 1 {
                    let (s, e) = map.pop_first().unwrap();
                    *self = Self::Single(s, e);
                }

                dropped
            },
        }
    }
}

/// Send-side stream buffer.
///
/// Stream data scheduled to be sent to the peer is buffered in a list of data
/// chunks ordered by offset in ascending order. Contiguous data can then be
/// read into a slice.
///
/// New data is appended at the end of `data` and emitted sequentially from
/// `pos`. Lost ranges below the unsent cursor are tracked separately in
/// `retrans` so retransmission neither splits queued chunks nor scans already
/// emitted buffers.
#[derive(Debug, Default)]
pub struct SendBuf<F = DefaultBufFactory>
where
    F: BufFactory,
{
    /// Chunks of unacked data, contiguous and ordered by ascending offset.
    data: VecDeque<RangeBuf<F>>,

    /// The index of the next chunk containing unsent (never-emitted) data, or
    /// `data.len()` if all buffered chunks have been emitted at least once.
    pos: usize,

    /// Offset ranges of previously emitted data queued for retransmission.
    retrans: RetransRanges,

    /// The maximum offset of data buffered in the stream.
    off: u64,

    /// The maximum offset of data sent to the peer, regardless of
    /// retransmissions.
    emit_off: u64,

    /// The number of bytes buffered and ready to be emitted to the peer.
    ///
    /// This includes fresh data that has not yet been sent, as well as data
    /// marked for retransmission. It excludes data that has been emitted but
    /// not yet acknowledged (in-flight data).
    buffered_bytes: u64,

    /// The maximum offset we are allowed to send to the peer.
    max_data: u64,

    /// The last offset the stream was blocked at, if any.
    blocked_at: Option<u64>,

    /// The final stream offset written to the stream, if any.
    fin_off: Option<u64>,

    /// The lifecycle of the final size, only meaningful once `fin_off` is set.
    fin_state: FinState,

    /// Whether a RESET_STREAM frame has been acknowledged, or is not needed
    /// because the send side was already complete when it was reset.
    reset_acked: bool,

    /// Whether the stream's send-side has been shut down.
    shutdown: bool,

    /// Ranges of data offsets that have been acked.
    acked: ranges::RangeSet,

    /// The STOP_SENDING error and whether it was returned to the application.
    peer_stop_sending: PeerStopSendingState,
}

impl<F: BufFactory> SendBuf<F> {
    /// Creates a new send buffer.
    pub fn new(max_data: u64) -> SendBuf<F> {
        SendBuf {
            max_data,
            ..SendBuf::default()
        }
    }

    /// Try to reserve the required number of bytes to be sent
    fn reserve_for_write(
        &mut self, mut len: usize, mut fin: bool,
    ) -> Result<SendReserve<'_, F>> {
        let max_off = self.off + len as u64;

        // Get the stream send capacity. This will return an error if the stream
        // was stopped.
        if len > self.cap()? {
            len = self.cap()?;
            fin = false;
        }

        if let Some(fin_off) = self.fin_off {
            // Can't write past final offset.
            if max_off > fin_off {
                return Err(Error::FinalSize);
            }

            // Can't "undo" final offset.
            if max_off == fin_off && !fin {
                return Err(Error::FinalSize);
            }
        }

        if fin {
            self.fin_off = Some(max_off);
        }

        // Don't queue data that was already fully acked.
        if self.ack_off() >= max_off {
            return Ok(SendReserve {
                inner: self,
                reserved: 0,
                fin,
            });
        }

        Ok(SendReserve {
            inner: self,
            reserved: len,
            fin,
        })
    }

    /// Inserts the given slice of data at the end of the buffer.
    ///
    /// The number of bytes that were actually stored in the buffer is returned
    /// (this may be lower than the size of the input buffer, in case of partial
    /// writes).
    pub fn write(&mut self, data: &[u8], fin: bool) -> Result<usize> {
        let mut reserve = self.reserve_for_write(data.len(), fin)?;

        if reserve.reserved == 0 {
            return Ok(0);
        }

        let ret = reserve.reserved;

        // Split the remaining input data into consistently-sized buffers to
        // avoid fragmentation.
        for chunk in data[..reserve.reserved].chunks(SEND_BUFFER_SIZE) {
            reserve.append_buf(F::buf_from_slice(chunk))?;
        }

        Ok(ret)
    }

    /// Inserts the given buffer of data at the end of the buffer.
    ///
    /// The number of bytes that were actually stored in the buffer is returned
    /// (this may be lower than the size of the input buffer, in case of partial
    /// writes, in which case the unwritten buffer is also returned).
    pub fn append_buf(
        &mut self, mut data: F::Buf, cap: usize, fin: bool,
    ) -> Result<(usize, Option<F::Buf>)>
    where
        F::Buf: BufSplit,
    {
        let len = data.as_ref().len();
        let mut reserve = self.reserve_for_write(cap.min(len), fin)?;

        if reserve.reserved == 0 {
            return Ok((0, Some(data)));
        }

        let remainder =
            (reserve.reserved < len).then(|| data.split_at(reserve.reserved));

        let ret = reserve.reserved;

        reserve.append_buf(data)?;

        Ok((ret, remainder))
    }

    /// Emits bytes from the lowest-offset retransmission range into `out`.
    /// Returns `(out_off, next_off, continue_fresh)`.
    #[cold]
    fn emit_retrans(&mut self, out: &mut [u8]) -> (u64, u64, bool) {
        let (r_start, r_end) = self.retrans.first().unwrap();
        let mut next_off = r_start;

        let avail =
            cmp::min(out.len() as u64, self.max_data.saturating_sub(next_off));
        let max_retrans = cmp::min(avail, r_end - r_start) as usize;

        if max_retrans > 0 {
            let mut idx = self
                .data
                .partition_point(|b| b.off + b.len as u64 <= next_off);
            debug_assert!(self.data[idx].off <= next_off);

            let mut remaining = max_retrans;
            let mut out_pos = 0;
            while remaining > 0 {
                let buf = &self.data[idx];
                let chunk_off = (next_off - buf.off) as usize;
                let copy_len = cmp::min(buf.len - chunk_off, remaining);
                let src = buf.start + chunk_off;

                out[out_pos..out_pos + copy_len]
                    .copy_from_slice(&buf.data.as_ref()[src..src + copy_len]);

                next_off += copy_len as u64;
                out_pos += copy_len;
                remaining -= copy_len;
                idx += 1;
            }

            self.buffered_bytes -= max_retrans as u64;
            let dropped = self.retrans.drop_until_non_empty(next_off);
            debug_assert_eq!(dropped, max_retrans as u64);
        }

        let continue_fresh =
            self.retrans.is_empty() && next_off == self.fresh_off();
        (r_start, next_off, continue_fresh)
    }

    /// Writes data from the send buffer into the given output buffer.
    pub fn emit(&mut self, out: &mut [u8]) -> Result<(usize, bool)> {
        let (out_off, mut next_off, emit_fresh) = if self.retrans.is_empty() {
            let off = self.fresh_off();
            (off, off, true)
        } else {
            self.emit_retrans(out)
        };

        if emit_fresh {
            let mut out_pos = (next_off - out_off) as usize;
            let mut out_len = cmp::min(
                (out.len() - out_pos) as u64,
                self.max_data.saturating_sub(next_off),
            ) as usize;

            while out_len > 0 {
                let Some(buf) = self.data.get_mut(self.pos) else {
                    break;
                };
                debug_assert!(!buf.is_empty());
                debug_assert_eq!(buf.off(), next_off);

                let buf_len = cmp::min(buf.len(), out_len);
                let partial = buf_len < buf.len();

                // Copy data to the output buffer.
                out[out_pos..out_pos + buf_len].copy_from_slice(&buf[..buf_len]);

                self.buffered_bytes -= buf_len as u64;
                out_len -= buf_len;
                out_pos += buf_len;
                next_off += buf_len as u64;
                buf.consume(buf_len);

                if partial {
                    // We reached the maximum capacity, so end here.
                    break;
                }
                self.pos += 1;
            }
        }

        // Override the `fin` flag set for the output buffer by matching the
        // buffer's maximum offset against the stream's final offset (if known).
        //
        // This is more efficient than tracking `fin` using the range buffers
        // themselves, and lets us avoid queueing empty buffers just so we can
        // propagate the final size.
        let fin = self.fin_off == Some(next_off);

        if fin {
            self.fin_state = self.fin_state.sent();
        }

        // Record the largest offset that has been sent so we can accurately
        // report final_size
        self.emit_off = cmp::max(self.emit_off, next_off);

        Ok(((next_off - out_off) as usize, fin))
    }

    /// Updates the max_data limit to the given value.
    pub fn update_max_data(&mut self, max_data: u64) {
        self.max_data = cmp::max(self.max_data, max_data);
    }

    /// Updates the last offset the stream was blocked at, if any.
    pub fn update_blocked_at(&mut self, blocked_at: Option<u64>) {
        self.blocked_at = blocked_at;
    }

    /// The last offset the stream was blocked at, if any.
    pub fn blocked_at(&self) -> Option<u64> {
        self.blocked_at
    }

    /// Increments the acked data offset.
    pub fn ack(&mut self, off: u64, len: usize) {
        self.acked.insert(off..off + len as u64);
    }

    /// Marks the stream's final size as acknowledged by the peer.
    pub(crate) fn ack_fin(&mut self) {
        self.fin_state = FinState::Acked;
    }

    /// Marks the stream's reset as acknowledged by the peer.
    pub(crate) fn ack_reset_stream(&mut self) {
        self.reset_acked = true;
    }

    pub fn ack_and_drop(&mut self, off: u64, len: usize) -> usize {
        self.ack(off, len);

        let ack_off = self.ack_off();

        if self.data.is_empty() {
            return 0;
        }

        if off > ack_off {
            return 0;
        }

        // Drop any queued retransmission ranges already covered by `ack_off`.
        let mut dropped_len = self.retrans.drop_until(ack_off);

        let mut drop_until = None;

        // Drop contiguously acked data from the front of the buffer.
        for (i, buf) in self.data.iter().enumerate() {
            // Stop at the first buffer that extends past the highest
            // contiguously acked offset.
            if buf.off + buf.len as u64 > ack_off {
                break;
            }

            // Newly acked range can be dropped.
            drop_until = Some(i);
        }

        if let Some(drop) = drop_until {
            // Only chunks at or after `self.pos` still hold un-emitted bytes;
            // retransmission bytes below `ack_off` were already counted.
            if self.pos <= drop {
                dropped_len += (self.pos..=drop)
                    .map(|i| self.data[i].len() as u64)
                    .sum::<u64>();
            }

            if drop == 0 {
                self.data.pop_front();
            } else {
                self.data.drain(..=drop);
            }

            self.pos = self.pos.saturating_sub(drop + 1);
        }

        self.buffered_bytes = self.buffered_bytes.saturating_sub(dropped_len);

        dropped_len as usize
    }

    pub fn retransmit(&mut self, off: u64, len: usize) -> usize {
        let max_off = off.saturating_add(len as u64);
        let ack_off = self.ack_off();

        if self.data.is_empty() {
            return 0;
        }

        if max_off <= ack_off {
            return 0;
        }

        let data_start = self.data.front().unwrap().off;
        let fresh_off = self.fresh_off();

        let start = cmp::max(off, cmp::max(data_start, ack_off));
        let end = cmp::min(max_off, fresh_off);

        if start >= end {
            return 0;
        }

        let retransmitted = self.retrans.insert(start, end);
        self.buffered_bytes += retransmitted;

        retransmitted as usize
    }

    /// Marks the final size for retransmission after a STREAM frame carrying
    /// FIN was lost.
    ///
    /// This is needed even when the frame's data was acknowledged in another
    /// packet, as the FIN still has to reach the peer.
    pub(crate) fn retransmit_fin(&mut self) {
        if self.fin_state.is_acked() {
            return;
        }

        self.fin_state = FinState::Pending;
    }

    /// Resets the stream at the current offset and clears all buffered data.
    pub fn reset(&mut self) -> (u64, u64) {
        // A send side whose data and FIN were already acknowledged needs no
        // RESET_STREAM and stays complete. This must run before the caller
        // marks the stream as stopped or shut down.
        self.reset_acked |= self.is_complete();

        let unsent_off = cmp::max(self.off_front(), self.emit_off);
        let unsent_len = self.off_back().saturating_sub(unsent_off);

        self.fin_off = Some(unsent_off);

        // The final size is sent in RESET_STREAM instead.
        self.fin_state = self.fin_state.sent();

        // Drop all buffered data.
        self.data.clear();
        self.retrans = RetransRanges::Empty;

        // Mark relevant data as acked.
        self.off = unsent_off;
        self.ack(0, self.off as usize);

        self.pos = 0;
        self.buffered_bytes = 0;

        (self.emit_off, unsent_len)
    }

    /// Resets the streams and records the received error code.
    ///
    /// Calling this again after the first time has no effect.
    pub fn stop(&mut self, error_code: u64) -> Result<(u64, u64)> {
        if self.peer_stop_sending.is_stopped() {
            return Err(Error::Done);
        }

        let (max_off, unsent) = self.reset();

        self.peer_stop_sending = PeerStopSendingState::NotReported(error_code);

        Ok((max_off, unsent))
    }

    /// Shuts down sending data.
    pub fn shutdown(&mut self) -> Result<(u64, u64)> {
        if self.shutdown {
            return Err(Error::Done);
        }

        let (max_off, unsent) = self.reset();

        self.shutdown = true;

        Ok((max_off, unsent))
    }

    /// Seeds send offsets without buffering the preceding data.
    #[cfg(test)]
    pub fn seed_offsets_for_test(&mut self, off: u64) {
        assert!(self.data.is_empty());
        self.off = off;
        self.emit_off = off;
    }

    /// Returns the largest offset of data buffered.
    pub fn off_back(&self) -> u64 {
        self.off
    }

    /// Returns the offset of the next byte to send for the first time.
    pub(crate) fn emit_off(&self) -> u64 {
        self.emit_off
    }

    /// Returns the offset of the next un-emitted byte in `self.data`.
    #[inline]
    fn fresh_off(&self) -> u64 {
        match self.data.get(self.pos) {
            Some(b) => b.off(),
            None => self.off,
        }
    }

    /// Returns the lowest offset of data buffered.
    pub fn off_front(&self) -> u64 {
        if let Some((start, _)) = self.retrans.first() {
            return start;
        }

        self.fresh_off()
    }

    /// Returns true if the next call to [`Self::emit`] will emit an empty FIN.
    pub fn empty_fin_next(&self) -> bool {
        self.fin_off == Some(self.off_front())
    }

    /// The maximum offset we are allowed to send to the peer.
    pub fn max_off(&self) -> u64 {
        self.max_data
    }

    /// Returns true if all data in the stream has been sent.
    ///
    /// This happens when the stream's send final size is known, and the
    /// application has already written data up to that point.
    pub fn is_fin(&self) -> bool {
        self.fin_off == Some(self.off)
    }

    /// Returns true if the final size still needs to be sent to the peer.
    pub(crate) fn is_fin_pending(&self) -> bool {
        self.fin_off.is_some() && self.fin_state.is_pending()
    }

    /// Returns true if the send-side of the stream is complete.
    ///
    /// This happens when the peer has acknowledged the stream's final size and
    /// all stream data up to that point, or has acknowledged RESET_STREAM.
    pub fn is_complete(&self) -> bool {
        if self.is_reset() {
            return self.reset_acked;
        }

        if let Some(fin_off) = self.fin_off {
            if self.fin_state.is_acked() && self.acked == (0..fin_off) {
                return true;
            }
        }

        false
    }

    /// Returns the received STOP_SENDING error's notification state.
    pub(crate) fn peer_stop_sending_state(&self) -> PeerStopSendingState {
        self.peer_stop_sending
    }

    /// Returns true if the stream was shut down.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown
    }

    /// Returns true if the send side was shut down by the application or
    /// stopped by the peer.
    pub(crate) fn is_reset(&self) -> bool {
        self.shutdown || self.peer_stop_sending.is_stopped()
    }

    /// Returns true if there is no data.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the highest contiguously acked offset.
    pub fn ack_off(&self) -> u64 {
        match self.acked.iter().next() {
            // Only consider the initial range if it contiguously covers the
            // start of the stream (i.e. from offset 0).
            Some(std::ops::Range { start: 0, end }) => end,

            Some(_) | None => 0,
        }
    }

    /// Returns the outgoing flow control capacity.
    pub fn cap(&self) -> Result<usize> {
        // The stream was stopped, so return the error code instead.
        self.peer_stop_sending.check_not_stopped()?;

        Ok((self.max_data - self.off) as usize)
    }

    /// Returns capacity, reporting a received STOP_SENDING to the application.
    /// Internal writability checks use `cap()` without consuming notification.
    pub fn cap_and_report_stop_sending(&mut self) -> Result<usize> {
        self.peer_stop_sending.report()?;
        self.cap()
    }

    /// Returns the number of separate buffers stored.
    #[allow(dead_code)]
    pub fn bufs_count(&self) -> usize {
        self.data.len()
    }

    /// Returns the number of bytes ready to be emitted to the peer.
    ///
    /// This includes fresh data that has not yet been sent, as well as data
    /// marked for retransmission. It excludes data that has been emitted but
    /// not yet acknowledged (in-flight data).
    pub fn buffered_bytes(&self) -> u64 {
        self.buffered_bytes
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    fn reset_waits_for_ack(
        #[values(true, false)] local_reset: bool,
        #[values(true, false)] acked_before_reset: bool,
    ) {
        let mut send = <SendBuf>::new(15);
        let mut out = [0; 5];
        assert_eq!(send.write(b"hello", true), Ok(5));
        assert_eq!(send.emit(&mut out), Ok((5, true)));

        if acked_before_reset {
            send.ack_and_drop(0, 5);
            send.ack_fin();
        }

        let result = if local_reset {
            send.shutdown()
        } else {
            send.stop(42)
        };
        assert_eq!(result, Ok((5, 0)));
        assert_eq!(send.is_complete(), acked_before_reset);

        send.ack_and_drop(0, 5);
        send.ack_fin();
        assert_eq!(send.is_complete(), acked_before_reset);

        send.ack_reset_stream();
        assert!(send.is_complete());
    }

    #[test]
    fn empty_write() {
        let mut buf = [0; 5];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);

        let (written, fin) = send.emit(&mut buf).unwrap();
        assert_eq!(written, 0);
        assert!(!fin);
    }

    #[test]
    fn multi_write() {
        let mut buf = [0; 128];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);

        let first = b"something";
        let second = b"helloworld";

        assert!(send.write(first, false).is_ok());
        assert_eq!(send.buffered_bytes, 9);

        assert!(send.write(second, true).is_ok());
        assert_eq!(send.buffered_bytes, 19);

        let (written, fin) = send.emit(&mut buf[..128]).unwrap();
        assert_eq!(written, 19);
        assert!(fin);
        assert_eq!(&buf[..written], b"somethinghelloworld");
        assert_eq!(send.buffered_bytes, 0);
    }

    #[test]
    fn split_write() {
        let mut buf = [0; 10];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);

        let first = b"something";
        let second = b"helloworld";

        assert!(send.write(first, false).is_ok());
        assert_eq!(send.buffered_bytes, 9);

        assert!(send.write(second, true).is_ok());
        assert_eq!(send.buffered_bytes, 19);

        assert_eq!(send.off_front(), 0);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 10);
        assert!(!fin);
        assert_eq!(&buf[..written], b"somethingh");
        assert_eq!(send.buffered_bytes, 9);

        assert_eq!(send.off_front(), 10);

        let (written, fin) = send.emit(&mut buf[..5]).unwrap();
        assert_eq!(written, 5);
        assert!(!fin);
        assert_eq!(&buf[..written], b"ellow");
        assert_eq!(send.buffered_bytes, 4);

        assert_eq!(send.off_front(), 15);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 4);
        assert!(fin);
        assert_eq!(&buf[..written], b"orld");
        assert_eq!(send.buffered_bytes, 0);

        assert_eq!(send.off_front(), 19);
    }

    #[test]
    fn resend() {
        let mut buf = [0; 15];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);
        assert_eq!(send.off_front(), 0);

        let first = b"something";
        let second = b"helloworld";

        assert!(send.write(first, false).is_ok());
        assert_eq!(send.off_front(), 0);

        assert!(send.write(second, true).is_ok());
        assert_eq!(send.off_front(), 0);

        assert_eq!(send.buffered_bytes, 19);

        let (written, fin) = send.emit(&mut buf[..4]).unwrap();
        assert_eq!(written, 4);
        assert!(!fin);
        assert_eq!(&buf[..written], b"some");
        assert_eq!(send.buffered_bytes, 15);
        assert_eq!(send.off_front(), 4);

        let (written, fin) = send.emit(&mut buf[..5]).unwrap();
        assert_eq!(written, 5);
        assert!(!fin);
        assert_eq!(&buf[..written], b"thing");
        assert_eq!(send.buffered_bytes, 10);
        assert_eq!(send.off_front(), 9);

        let (written, fin) = send.emit(&mut buf[..5]).unwrap();
        assert_eq!(written, 5);
        assert!(!fin);
        assert_eq!(&buf[..written], b"hello");
        assert_eq!(send.buffered_bytes, 5);
        assert_eq!(send.off_front(), 14);

        send.retransmit(4, 5);
        assert_eq!(send.buffered_bytes, 10);
        assert_eq!(send.off_front(), 4);

        send.retransmit(0, 4);
        assert_eq!(send.buffered_bytes, 14);
        assert_eq!(send.off_front(), 0);

        let (written, fin) = send.emit(&mut buf[..11]).unwrap();
        assert_eq!(written, 9);
        assert!(!fin);
        assert_eq!(&buf[..written], b"something");
        assert_eq!(send.buffered_bytes, 5);
        assert_eq!(send.off_front(), 14);

        let (written, fin) = send.emit(&mut buf[..11]).unwrap();
        assert_eq!(written, 5);
        assert!(fin);
        assert_eq!(&buf[..written], b"world");
        assert_eq!(send.buffered_bytes, 0);
        assert_eq!(send.off_front(), 19);
    }

    #[test]
    fn write_blocked_by_off() {
        let mut buf = [0; 10];

        let mut send = <SendBuf>::default();
        assert_eq!(send.buffered_bytes, 0);

        let first = b"something";
        let second = b"helloworld";

        assert_eq!(send.write(first, false), Ok(0));
        assert_eq!(send.buffered_bytes, 0);

        assert_eq!(send.write(second, true), Ok(0));
        assert_eq!(send.buffered_bytes, 0);

        send.update_max_data(5);

        assert_eq!(send.write(first, false), Ok(5));
        assert_eq!(send.buffered_bytes, 5);

        assert_eq!(send.write(second, true), Ok(0));
        assert_eq!(send.buffered_bytes, 5);

        assert_eq!(send.off_front(), 0);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 5);
        assert!(!fin);
        assert_eq!(&buf[..written], b"somet");
        assert_eq!(send.buffered_bytes, 0);

        assert_eq!(send.off_front(), 5);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 0);
        assert!(!fin);
        assert_eq!(&buf[..written], b"");
        assert_eq!(send.buffered_bytes, 0);

        send.update_max_data(15);

        assert_eq!(send.write(&first[5..], false), Ok(4));
        assert_eq!(send.buffered_bytes, 4);

        assert_eq!(send.write(second, true), Ok(6));
        assert_eq!(send.buffered_bytes, 10);

        assert_eq!(send.off_front(), 5);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 10);
        assert!(!fin);
        assert_eq!(&buf[..10], b"hinghellow");
        assert_eq!(send.buffered_bytes, 0);

        send.update_max_data(25);

        assert_eq!(send.write(&second[6..], true), Ok(4));
        assert_eq!(send.buffered_bytes, 4);

        assert_eq!(send.off_front(), 15);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 4);
        assert!(fin);
        assert_eq!(&buf[..written], b"orld");
        assert_eq!(send.buffered_bytes, 0);
    }

    #[test]
    fn zero_len_write() {
        let mut buf = [0; 10];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);

        let first = b"something";

        assert!(send.write(first, false).is_ok());
        assert_eq!(send.buffered_bytes, 9);

        assert!(send.write(&[], true).is_ok());
        assert_eq!(send.buffered_bytes, 9);

        assert_eq!(send.off_front(), 0);

        let (written, fin) = send.emit(&mut buf[..10]).unwrap();
        assert_eq!(written, 9);
        assert!(fin);
        assert_eq!(&buf[..written], b"something");
        assert_eq!(send.buffered_bytes, 0);
    }

    /// Check SendBuf::len calculation on a retransmit case
    #[test]
    fn send_buf_len_on_retransmit() {
        let mut buf = [0; 15];

        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.buffered_bytes, 0);
        assert_eq!(send.off_front(), 0);

        let first = b"something";

        assert!(send.write(first, false).is_ok());
        assert_eq!(send.off_front(), 0);

        assert_eq!(send.buffered_bytes, 9);

        let (written, fin) = send.emit(&mut buf[..4]).unwrap();
        assert_eq!(written, 4);
        assert!(!fin);
        assert_eq!(&buf[..written], b"some");
        assert_eq!(send.buffered_bytes, 5);
        assert_eq!(send.off_front(), 4);

        send.retransmit(3, 5);
        assert_eq!(send.buffered_bytes, 6);
        assert_eq!(send.off_front(), 3);
    }

    #[test]
    fn send_buf_final_size_retransmit() {
        let mut buf = [0; 50];
        let mut send = <SendBuf>::new(u64::MAX);

        send.write(&buf, false).unwrap();
        assert_eq!(send.off_front(), 0);

        // Emit the whole buffer
        let (written, _fin) = send.emit(&mut buf).unwrap();
        assert_eq!(written, buf.len());
        assert_eq!(send.off_front(), buf.len() as u64);

        // Server decides to retransmit the last 10 bytes. It's possible
        // it's not actually lost and that the client did receive it.
        send.retransmit(40, 10);

        // Server receives STOP_SENDING from client. The final_size we
        // send in the RESET_STREAM should be 50. If we send anything less,
        // it's a FINAL_SIZE_ERROR.
        let (fin_off, unsent) = send.stop(0).unwrap();
        assert_eq!(fin_off, 50);
        assert_eq!(unsent, 0);
    }

    #[test]
    fn peer_stop_sending_notification_lifecycle() {
        let mut send = <SendBuf>::new(100);
        assert_eq!(send.cap_and_report_stop_sending(), Ok(100));
        assert_eq!(
            send.peer_stop_sending_state(),
            PeerStopSendingState::NotReceived
        );

        send.stop(0).unwrap();
        assert!(!send.is_fin_pending());
        assert_eq!(
            send.peer_stop_sending_state(),
            PeerStopSendingState::NotReported(0)
        );
        assert_eq!(send.cap(), Err(Error::StreamStopped(0)));
        assert_eq!(
            send.peer_stop_sending_state(),
            PeerStopSendingState::NotReported(0)
        );
        assert_eq!(
            send.cap_and_report_stop_sending(),
            Err(Error::StreamStopped(0))
        );
        assert_eq!(
            send.cap_and_report_stop_sending(),
            Err(Error::StreamStopped(0))
        );
        assert_eq!(
            send.peer_stop_sending_state(),
            PeerStopSendingState::Reported(0)
        );
        // Reporting preserves the code for subsequent writes and duplicate
        // STOP_SENDING must not replace it or create another notification.
        assert_eq!(send.stop(42), Err(Error::Done));
        assert_eq!(send.cap(), Err(Error::StreamStopped(0)));
        assert_eq!(
            send.peer_stop_sending_state(),
            PeerStopSendingState::Reported(0)
        );
    }

    #[test]
    fn retrans_ranges_transitions() {
        let mut r = RetransRanges::default();
        assert!(r.is_empty());
        assert_eq!((r.first(), r.drop_until(10)), (None, 0));

        // Empty -> Single: dup, adjacent, and encompassing merges stay Single.
        assert_eq!(r.insert(10, 20), 10);
        assert_eq!(r.insert(12, 18), 0);
        assert_eq!(r.insert(20, 25), 5);
        assert_eq!(r.insert(5, 10), 5);
        assert_eq!(r.insert(0, 30), 10);
        assert!(matches!(r, RetransRanges::Single(0, 30)));
        assert_eq!((r.drop_until(0), r.drop_until(10)), (0, 10));
        assert_eq!((r.first(), r.drop_until(30)), (Some((10, 30)), 20));
        assert!(r.is_empty());

        // Single -> Many -> bridge back to Single.
        assert_eq!((r.insert(10, 20), r.insert(30, 40)), (10, 10));
        assert!(matches!(r, RetransRanges::Many(_)));
        assert_eq!((r.insert(10, 20), r.insert(32, 38)), (0, 0));
        assert_eq!((r.insert(22, 28), r.insert(15, 35)), (6, 4));
        assert!(matches!(r, RetransRanges::Single(10, 40)));

        // Many drop_until -> Many -> Single -> Many -> Empty.
        assert_eq!((r.insert(50, 60), r.insert(70, 80)), (10, 10));
        assert_eq!((r.drop_until(15), r.drop_until(55)), (5, 30));
        assert_eq!(r.first(), Some((55, 60)));
        assert!(matches!(r, RetransRanges::Many(_)));
        assert_eq!(r.drop_until(60), 5);
        assert!(matches!(r, RetransRanges::Single(70, 80)));
        assert_eq!((r.insert(90, 100), r.drop_until(100)), (10, 20));
        assert!(r.is_empty());
    }

    #[test]
    fn retransmit_coalesce_and_partial_ack_without_split() {
        let mut out = [0u8; 8];

        // Retransmit overlapping fresh cursor coalesces in one emit, no split.
        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.write(b"01234", true), Ok(5));
        assert_eq!(send.emit(&mut out[..2]), Ok((2, false)));
        assert_eq!(send.retransmit(1, 3), 1);
        assert_eq!(send.bufs_count(), 1);
        assert_eq!((send.off_front(), send.buffered_bytes()), (1, 4));
        assert_eq!(send.emit(&mut out), Ok((4, true)));
        assert_eq!(&out[..4], b"1234");
        assert_eq!((send.off_front(), send.buffered_bytes()), (5, 0));

        // Partial ACK drops pending retransmit bytes inside an unsplit chunk.
        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.write(b"01234", false), Ok(5));
        assert_eq!(send.emit(&mut out), Ok((5, false)));
        assert_eq!((send.retransmit(0, 4), send.ack_and_drop(0, 2)), (4, 2));
        assert_eq!(send.bufs_count(), 1);
        assert_eq!((send.off_front(), send.buffered_bytes()), (2, 2));
        assert_eq!(send.retransmit(0, 3), 0);
        assert_eq!(send.emit(&mut out), Ok((2, false)));
        assert_eq!(&out[..2], b"23");
        assert_eq!(send.ack_and_drop(2, 3), 0);
        assert!(send.is_empty());
    }

    #[test]
    fn retransmit_disjoint_multi_chunk_and_fin() {
        let mut out = [0u8; 20];
        let mut send = <SendBuf>::new(u64::MAX);
        assert_eq!(send.write(b"abcdefghijklmnopqrst", true), Ok(20));
        assert_eq!(send.emit(&mut out), Ok((20, true)));
        for (off, len) in [(0, 0), (u64::MAX, 10), (20, 5)] {
            assert_eq!(send.retransmit(off, len), 0);
        }

        // Out-of-order disjoint ranges spanning 5-byte chunk boundaries.
        assert_eq!((send.retransmit(13, 4), send.retransmit(2, 6)), (4, 6));
        assert_eq!((send.off_front(), send.buffered_bytes()), (2, 10));
        assert_eq!(send.emit(&mut out), Ok((6, false)));
        assert_eq!(&out[..6], b"cdefgh");
        assert_eq!((send.off_front(), send.buffered_bytes()), (13, 4));
        assert_eq!(send.emit(&mut out), Ok((4, false)));
        assert_eq!(&out[..4], b"nopq");
        assert_eq!((send.off_front(), send.buffered_bytes()), (20, 0));

        send.retransmit_fin();
        assert!(send.empty_fin_next());
        assert_eq!(send.emit(&mut out), Ok((0, true)));
    }
}
