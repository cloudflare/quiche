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

//! Batched UDP sends and receives on macOS.
//!
//! `sendmsg_x` and `recvmsg_x` send or receive several datagrams on a
//! connected socket in one system call. libSystem exports them, but the SDK
//! declares neither them nor `struct msghdr_x`; all come from XNU's
//! `bsd/sys/socket_private.h`.

use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::ptr;

/// Most datagrams one [`send_batch`] or [`recv_batch`] call carries, the
/// batch size `datagram-socket` uses for `sendmmsg` and `recvmmsg` on Linux.
pub(crate) const MAX_BATCH: usize = 16;

/// `struct msghdr_x` from XNU's `bsd/sys/socket_private.h`.
#[repr(C)]
struct MsghdrX {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: libc::c_int,
    msg_control: *mut libc::c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: libc::c_int,
    msg_datalen: usize,
}

impl MsghdrX {
    /// A header for one datagram in `iov`, with no address, as the socket is
    /// connected, and no ancillary data.
    fn for_iov(iov: &mut libc::iovec) -> Self {
        Self {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: iov,
            msg_iovlen: 1,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: 0,
        }
    }
}

extern "C" {
    fn sendmsg_x(
        s: libc::c_int, msgp: *const MsghdrX, cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> libc::ssize_t;

    fn recvmsg_x(
        s: libc::c_int, msgp: *mut MsghdrX, cnt: libc::c_uint, flags: libc::c_int,
    ) -> libc::ssize_t;
}

/// Whether `socket` is connected to a peer.
pub(crate) fn is_connected(socket: BorrowedFd<'_>) -> bool {
    socket
        .try_clone_to_owned()
        .and_then(|fd| UdpSocket::from(fd).peer_addr())
        .is_ok()
}

/// Sends `buf` on the connected `socket` as datagrams of `segment_size`
/// bytes, the last of which may be shorter, with one `sendmsg_x` call.
///
/// # Returns
/// The number of datagrams sent. This is at most [`MAX_BATCH`], and
/// fewer when the kernel stops part way through the batch, for example
/// because the interface queue is full.
///
/// # Errors
/// The error `sendmsg_x` returned, after which some datagrams of the batch
/// may still have been sent.
pub(crate) fn send_batch(
    socket: BorrowedFd<'_>, buf: &[u8], segment_size: usize,
) -> io::Result<usize> {
    let mut iovs = [libc::iovec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }; MAX_BATCH];
    let mut count = 0;
    for (iov, dgram) in iovs.iter_mut().zip(buf.chunks(segment_size)) {
        iov.iov_base = dgram.as_ptr().cast_mut().cast();
        iov.iov_len = dgram.len();
        count += 1;
    }

    let hdrs: [MsghdrX; MAX_BATCH] =
        std::array::from_fn(|i| MsghdrX::for_iov(&mut iovs[i]));

    // SAFETY: the first `count` headers each point at one entry of `iovs`,
    // which points into `buf`. All outlive the call, and `sendmsg_x` only
    // reads through them.
    let sent = unsafe {
        sendmsg_x(socket.as_raw_fd(), hdrs.as_ptr(), count as libc::c_uint, 0)
    };
    if sent >= 0 {
        return Ok(sent as usize);
    }

    Err(io::Error::last_os_error())
}

/// Receives datagrams from the connected `socket` with one `recvmsg_x`
/// call, datagram `i` into the `i`th `slot_size` bytes of `slots` and its
/// length into `lens[i]`.
///
/// # Returns
/// The number of datagrams received, at most [`MAX_BATCH`]. A datagram
/// larger than `slot_size` is truncated, as `recv(2)` truncates it.
///
/// # Errors
/// The error `recvmsg_x` returned, such as [`io::ErrorKind::WouldBlock`].
pub(crate) fn recv_batch(
    socket: BorrowedFd<'_>, slots: &mut [u8], slot_size: usize,
    lens: &mut [usize],
) -> io::Result<usize> {
    let mut iovs = [libc::iovec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }; MAX_BATCH];
    let mut count = 0;
    for (iov, slot) in iovs
        .iter_mut()
        .zip(slots.chunks_exact_mut(slot_size))
        .take(lens.len())
    {
        iov.iov_base = slot.as_mut_ptr().cast();
        iov.iov_len = slot.len();
        count += 1;
    }

    let mut hdrs: [MsghdrX; MAX_BATCH] =
        std::array::from_fn(|i| MsghdrX::for_iov(&mut iovs[i]));

    // SAFETY: the first `count` headers each point at one entry of `iovs`,
    // which points at a distinct slot of `slots`. All outlive the call, and
    // `recvmsg_x` writes at most `iov_len` bytes into each slot.
    let received = unsafe {
        recvmsg_x(
            socket.as_raw_fd(),
            hdrs.as_mut_ptr(),
            count as libc::c_uint,
            0,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }

    let received = received as usize;
    for (len, hdr) in lens.iter_mut().zip(&hdrs[..received]) {
        *len = hdr.msg_datalen;
    }
    Ok(received)
}
