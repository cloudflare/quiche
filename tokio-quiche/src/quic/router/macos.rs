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

//! Batched UDP receives on macOS.

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::task::ready;
use std::task::Context;
use std::task::Poll;

use datagram_socket::MAX_DATAGRAM_SIZE;
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::PollRecvData;
use super::RecvBuf;
use crate::socket::macos;
use crate::socket::macos::MAX_BATCH;

/// Receives datagrams from a connected UDP socket with `recvmsg_x` and hands
/// them out one at a time.
pub(super) struct BatchReceiver {
    peer: SocketAddr,
    /// One `MAX_DATAGRAM_SIZE` slot per datagram of a batch.
    slots: Box<[u8]>,
    lens: [usize; MAX_BATCH],
    received: usize,
    handed_out: usize,
}

impl BatchReceiver {
    /// Returns a receiver for `socket`, or `None` if it isn't connected.
    pub(super) fn new(socket: &UdpSocket) -> Option<Self> {
        Some(Self {
            peer: socket.peer_addr().ok()?,
            slots: vec![0; MAX_BATCH * MAX_DATAGRAM_SIZE].into_boxed_slice(),
            lens: [0; MAX_BATCH],
            received: 0,
            handed_out: 0,
        })
    }

    /// Polls for the next datagram from `socket`, receiving a new batch once
    /// the current one is handed out.
    pub(super) fn poll_next(
        &mut self, socket: &UdpSocket, cx: &mut Context<'_>,
    ) -> Poll<io::Result<PollRecvData>> {
        loop {
            if let Some(dgram) = self.next_datagram() {
                return Poll::Ready(Ok(dgram));
            }

            match socket.try_io(Interest::READABLE, || self.recv(socket)) {
                Ok(()) => {},
                Err(e) if e.kind() == io::ErrorKind::WouldBlock =>
                    ready!(socket.poll_recv_ready(cx))?,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    /// Receives a batch of datagrams from `socket`, dropping any not yet
    /// handed out.
    ///
    /// # Errors
    /// [`io::ErrorKind::WouldBlock`] if no datagram is waiting.
    fn recv(&mut self, socket: &UdpSocket) -> io::Result<()> {
        let received = macos::recv_batch(
            socket.as_fd(),
            &mut self.slots,
            MAX_DATAGRAM_SIZE,
            &mut self.lens,
        )?;
        if received == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }

        self.received = received;
        self.handed_out = 0;
        Ok(())
    }

    /// Takes the next datagram of the batch, or `None` once the batch is
    /// handed out.
    fn next_datagram(&mut self) -> Option<PollRecvData> {
        if self.handed_out == self.received {
            return None;
        }

        let start = self.handed_out * MAX_DATAGRAM_SIZE;
        let len = self.lens[self.handed_out];
        self.handed_out += 1;
        Some(PollRecvData {
            buf: RecvBuf::Owned(self.slots[start..start + len].to_vec()),
            src_addr: self.peer,
            dst_addr_override: None,
            rx_time: None,
            gro: None,
        })
    }
}
