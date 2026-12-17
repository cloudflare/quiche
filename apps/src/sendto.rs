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

use std::cmp;

use std::io;

use std::net::SocketAddr;

/// For Linux, try to detect GSO is available.
#[cfg(target_os = "linux")]
pub fn detect_gso(socket: &mio::net::UdpSocket, segment_size: usize) -> bool {
    use nix::sys::socket::setsockopt;
    use nix::sys::socket::sockopt::UdpGsoSegment;
    use std::os::unix::io::AsFd;

    setsockopt(&socket.as_fd(), UdpGsoSegment, &(segment_size as i32)).is_ok()
}

/// For non-Linux, there is no GSO support.
#[cfg(not(target_os = "linux"))]
pub fn detect_gso(_socket: &mio::net::UdpSocket, _segment_size: usize) -> bool {
    false
}

/// Send packets using sendmsg() with GSO.
#[cfg(target_os = "linux")]
fn send_to_gso_pacing(
    socket: &mio::net::UdpSocket, buf: &[u8], send_info: &quiche::SendInfo,
    segment_size: usize,
) -> io::Result<usize> {
    use nix::sys::socket::sendmsg;
    use nix::sys::socket::ControlMessage;
    use nix::sys::socket::MsgFlags;
    use nix::sys::socket::SockaddrStorage;
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd;

    let iov = [IoSlice::new(buf)];
    let segment_size = segment_size as u16;
    let dst = SockaddrStorage::from(send_info.to);
    let sockfd = socket.as_raw_fd();

    // GSO option.
    let cmsg_gso = ControlMessage::UdpGsoSegments(&segment_size);

    // Pacing option.
    let send_time = std_time_to_u64(&send_info.at);
    let cmsg_txtime = ControlMessage::TxTime(&send_time);

    // ECN option, only added when the packets are marked.
    let tos = send_info.ecn as u8;
    let tclass = tos as i32;
    let cmsg_ecn = ecn_cmsg(&send_info.to, &tos, &tclass);

    let cmsgs = [cmsg_gso, cmsg_txtime, cmsg_ecn];
    let len = if send_info.ecn == quiche::EcnCodepoint::NotEct {
        2
    } else {
        3
    };

    match sendmsg(sockfd, &iov, &cmsgs[..len], MsgFlags::empty(), Some(&dst)) {
        Ok(v) => Ok(v),
        Err(e) => Err(e.into()),
    }
}

/// For non-Linux platforms.
#[cfg(not(target_os = "linux"))]
fn send_to_gso_pacing(
    _socket: &mio::net::UdpSocket, _buf: &[u8], _send_info: &quiche::SendInfo,
    _segment_size: usize,
) -> io::Result<usize> {
    panic!("send_to_gso() should not be called on non-linux platforms");
}

/// A wrapper function of send_to().
///
/// When GSO and SO_TXTIME are enabled, send packets using send_to_gso().
/// Else, send packets using send_one(). All packets get the ECN mark of
/// `send_info`.
pub fn send_to(
    socket: &mio::net::UdpSocket, buf: &[u8], send_info: &quiche::SendInfo,
    segment_size: usize, pacing: bool, enable_gso: bool,
) -> io::Result<usize> {
    if pacing && enable_gso {
        match send_to_gso_pacing(socket, buf, send_info, segment_size) {
            Ok(v) => {
                return Ok(v);
            },
            Err(e) => {
                return Err(e);
            },
        }
    }

    let mut off = 0;
    let mut left = buf.len();
    let mut written = 0;

    while left > 0 {
        let pkt_len = cmp::min(left, segment_size);

        {
            let v = send_one(
                socket,
                &buf[off..off + pkt_len],
                send_info.to,
                send_info.ecn,
            )?;
            written += v;
        }

        off += pkt_len;
        left -= pkt_len;
    }

    Ok(written)
}

/// The control message that sets the ECN bits of a datagram sent to `to`.
///
/// On a dual-stack IPv6 socket, IPv4 peers have IPv4-mapped addresses, and
/// their datagrams are sent as IPv4, which ignores `IPV6_TCLASS`. They need
/// `IP_TOS` instead.
#[cfg(target_os = "linux")]
fn ecn_cmsg<'a>(
    to: &SocketAddr, tos: &'a u8, tclass: &'a i32,
) -> nix::sys::socket::ControlMessage<'a> {
    use nix::sys::socket::ControlMessage;

    let is_ipv4 = match to {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(addr) => addr.ip().to_ipv4_mapped().is_some(),
    };

    if is_ipv4 {
        ControlMessage::Ipv4Tos(tos)
    } else {
        ControlMessage::Ipv6TClass(tclass)
    }
}

/// Sends one datagram with the given ECN mark.
#[cfg(target_os = "linux")]
pub fn send_one(
    socket: &mio::net::UdpSocket, buf: &[u8], to: SocketAddr,
    ecn: quiche::EcnCodepoint,
) -> io::Result<usize> {
    use nix::sys::socket::sendmsg;
    use nix::sys::socket::MsgFlags;
    use nix::sys::socket::SockaddrStorage;
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd;

    if ecn == quiche::EcnCodepoint::NotEct {
        return socket.send_to(buf, to);
    }

    let iov = [IoSlice::new(buf)];
    let dst = SockaddrStorage::from(to);

    let tos = ecn as u8;
    let tclass = tos as i32;
    let cmsg_ecn = ecn_cmsg(&to, &tos, &tclass);

    sendmsg(
        socket.as_raw_fd(),
        &iov,
        &[cmsg_ecn],
        MsgFlags::empty(),
        Some(&dst),
    )
    .map_err(|e| e.into())
}

/// For non-Linux, the ECN mark is not set.
#[cfg(not(target_os = "linux"))]
pub fn send_one(
    socket: &mio::net::UdpSocket, buf: &[u8], to: SocketAddr,
    _ecn: quiche::EcnCodepoint,
) -> io::Result<usize> {
    socket.send_to(buf, to)
}

/// Asks the kernel to report the ECN bits of received datagrams.
#[cfg(target_os = "linux")]
pub fn enable_ecn_reporting(socket: &mio::net::UdpSocket) {
    use nix::sys::socket::setsockopt;
    use nix::sys::socket::sockopt::IpRecvTos;
    use nix::sys::socket::sockopt::Ipv6RecvTClass;
    use std::os::unix::io::AsFd;

    let _ = setsockopt(&socket.as_fd(), IpRecvTos, &true);
    let _ = setsockopt(&socket.as_fd(), Ipv6RecvTClass, &true);
}

/// For non-Linux, ECN reporting is not supported.
#[cfg(not(target_os = "linux"))]
pub fn enable_ecn_reporting(_socket: &mio::net::UdpSocket) {}

/// Same as socket.recv_from(), and also returns the ECN bits of the
/// datagram, if `ecn` is set and enable_ecn_reporting() was called. Else
/// they are Not-ECT.
#[cfg(target_os = "linux")]
pub fn recv_from(
    socket: &mio::net::UdpSocket, buf: &mut [u8], ecn: bool,
) -> io::Result<(usize, SocketAddr, quiche::EcnCodepoint)> {
    use nix::sys::socket::recvmsg;
    use nix::sys::socket::ControlMessageOwned;
    use nix::sys::socket::MsgFlags;
    use nix::sys::socket::SockaddrStorage;
    use std::io::IoSliceMut;
    use std::os::unix::io::AsRawFd;

    if !ecn {
        let (len, from) = socket.recv_from(buf)?;
        return Ok((len, from, quiche::EcnCodepoint::NotEct));
    }

    let mut iov = [IoSliceMut::new(buf)];
    let mut cmsg_buf = nix::cmsg_space!(i32);

    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::empty(),
    )
    .map_err(io::Error::from)?;

    let from = msg
        .address
        .and_then(|a| {
            a.as_sockaddr_in()
                .map(|v4| SocketAddr::from(*v4))
                .or_else(|| a.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6)))
        })
        .ok_or_else(|| io::Error::other("no source address"))?;

    // Without the control message, the ECN bits are not known and left as
    // Not-ECT.
    let tos = msg.cmsgs().ok().and_then(|mut cmsgs| {
        cmsgs.find_map(|c| match c {
            ControlMessageOwned::Ipv4Tos(tos) => Some(tos),
            ControlMessageOwned::Ipv6TClass(tclass) => Some(tclass as u8),
            _ => None,
        })
    });

    let ecn = quiche::EcnCodepoint::from_tos(tos.unwrap_or(0));

    Ok((msg.bytes, from, ecn))
}

/// For non-Linux, the ECN bits are not known and left as Not-ECT.
#[cfg(not(target_os = "linux"))]
pub fn recv_from(
    socket: &mio::net::UdpSocket, buf: &mut [u8], _ecn: bool,
) -> io::Result<(usize, SocketAddr, quiche::EcnCodepoint)> {
    let (len, from) = socket.recv_from(buf)?;
    Ok((len, from, quiche::EcnCodepoint::NotEct))
}

#[cfg(target_os = "linux")]
fn std_time_to_u64(time: &std::time::Instant) -> u64 {
    const NANOS_PER_SEC: u64 = 1_000_000_000;

    const INSTANT_ZERO: std::time::Instant =
        unsafe { std::mem::transmute(std::time::UNIX_EPOCH) };

    let raw_time = time.duration_since(INSTANT_ZERO);

    let sec = raw_time.as_secs();
    let nsec = raw_time.subsec_nanos();

    sec * NANOS_PER_SEC + nsec as u64
}
