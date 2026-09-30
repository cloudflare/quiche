// Copyright (C) 2025, Cloudflare, Inc.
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

mod client;
/// Wrapper for running HTTP/3 connections.
pub mod connection;
mod datagram;
// `DriverHooks` must stay private to prevent users from creating their own
// H3Drivers.
mod hooks;
mod server;
mod streams;
#[cfg(test)]
pub mod test_utils;
#[cfg(test)]
mod tests;

use debug_panic::debug_panic;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Instant;

use bytes::BufMut as _;
use bytes::Bytes;
use bytes::BytesMut;
use datagram_socket::DgramBuffer;
use datagram_socket::StreamClosureKind;
use foundations::telemetry::log;
use futures::FutureExt;
use quiche::h3;
use quiche::h3::WireErrorCode;
use tokio::select;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::PollSender;

use self::hooks::DriverHooks;
use self::hooks::InboundHeaders;
use self::streams::FlowCtx;
use self::streams::ReadyStreamSender;
use self::streams::ReadyStreams;
use self::streams::RecvState;
use self::streams::SendState;
use self::streams::StreamCtx;
use crate::http3::settings::Http3Settings;
use crate::http3::H3AuditStats;
use crate::metrics::Metrics;
use crate::quic::HandshakeError;
use crate::quic::HandshakeInfo;
use crate::quic::QuicCommand;
use crate::quic::QuicheConnection;
use crate::ApplicationOverQuic;
use crate::QuicResult;

pub use self::client::ClientEventStream;
pub use self::client::ClientH3Command;
pub use self::client::ClientH3Controller;
pub use self::client::ClientH3Driver;
pub use self::client::ClientH3Event;
pub use self::client::ClientRequestSender;
pub use self::client::NewClientRequest;
pub use self::server::IsInEarlyData;
pub use self::server::RawPriorityValue;
pub use self::server::ServerEventStream;
pub use self::server::ServerH3Command;
pub use self::server::ServerH3Controller;
pub use self::server::ServerH3Driver;
pub use self::server::ServerH3Event;

// The default priority for HTTP/3 responses if the application didn't provide
// one.
const DEFAULT_PRIO: h3::Priority = h3::Priority::new(3, true);

// For a stream use a channel with 16 entries, which works out to 16 * 64KB =
// 1MB of max buffered data.
#[cfg(not(any(test, debug_assertions)))]
const STREAM_CAPACITY: usize = 16;
// A single entry stresses `write_pending` in test and debug builds.
#[cfg(any(test, debug_assertions))]
const STREAM_CAPACITY: usize = 1;

// For *all* flows use a shared channel with 2048 entries, which works out
// to 3MB of max buffered data at 1500 bytes per datagram.
const FLOW_CAPACITY: usize = 2048;

// Floor for the lazily-allocated body receive buffer. The buffer is sized to
// the amount currently readable on the stream (see [`process_h3_data`]), but we
// never allocate below this floor, for two reasons:
//
// - A `Limit<BytesMut>` with a zero limit reports no remaining capacity and
//   would make `recv_body_buf` a no-op.
// - Sizing strictly to the readable length defeats allocation amortization: a
//   body that trickles in a few bytes at a time (e.g. one byte per read) would
//   reallocate the buffer on every read. Allocating at least this many bytes
//   lets a single allocation absorb many small reads (each `split()` off)
//   before it is exhausted and reallocated.
//
// The floor is a soft hint, not a hard minimum: it never overrides the
// configured cap, so a cap smaller than the floor still bounds the allocation
// (see [`body_recv_buf_size`]).
const MIN_BODY_RECV_BUF_SIZE: usize = 1024;

// Default cap for the body receive buffer when
// [`Http3Settings::max_recv_body_buf_size`] is unset or zero. Chosen well below
// `BufFactory::MAX_BUF_SIZE` (64 KiB) so a request that carries a body doesn't
// pin a large allocation for the life of the stream; a larger streamed body
// simply reallocates once per driver read-cycle.
const DEFAULT_MAX_BODY_RECV_BUF_SIZE: usize = 16 * 1024;

/// Computes the capacity to use for the body receive buffer given the number of
/// bytes currently readable on the stream and the configured maximum.
///
/// The result is clamped to `[floor, max]`, where `floor` is
/// [`MIN_BODY_RECV_BUF_SIZE`] capped by `max`. Reads below the floor still
/// allocate the floor (so a trickle of tiny reads reuses one allocation instead
/// of reallocating each time), while a single (potentially adversarial) read
/// never allocates more than `max`. `max` is derived from
/// [`Http3Settings::max_recv_body_buf_size`], defaulting to
/// [`DEFAULT_MAX_BODY_RECV_BUF_SIZE`] when the setting is unset or zero.
///
/// `max` is the hard upper bound: when it is smaller than the floor it wins, so
/// the range passed to `clamp` is always valid (`floor <= max`). The
/// constructor guarantees `max >= 1`, so the result is never zero.
fn body_recv_buf_size(readable: usize, max: usize) -> usize {
    let floor = MIN_BODY_RECV_BUF_SIZE.min(max);
    readable.clamp(floor, max)
}

/// Largest legal Quarter Stream ID value (RFC 9297 §2.1).
/// Receipt of a datagram with a larger value MUST be treated as
/// H3_DATAGRAM_ERROR (0x33).
pub const MAX_QUARTER_STREAM_ID: u64 = (1 << 60) - 1;

/// A validated RFC 9297 Quarter Stream ID or legacy `datagram-flow-id`.
///
/// The inner value is guaranteed not to exceed [`MAX_QUARTER_STREAM_ID`].
///
/// Note, that legacy flow_ids have a max value of 10^15-1, which is less
/// than the value of [`MAX_QUARTER_STREAM_ID`]. This struct only checks
/// against [`MAX_QUARTER_STREAM_ID`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DgramFlowId(u64);

impl DgramFlowId {
    /// Creates a new [`DgramFlowId`].
    ///
    /// Returns `None` when `id` exceeds [`MAX_QUARTER_STREAM_ID`].
    pub fn new(id: u64) -> Option<Self> {
        (id <= MAX_QUARTER_STREAM_ID).then_some(Self(id))
    }

    /// Returns the validated raw ID.
    pub fn id(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DgramFlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Used by a local task to send [`OutboundFrame`]s to a peer on the
/// stream or flow associated with this channel.
pub type OutboundFrameSender = PollSender<OutboundFrame>;

/// Used internally to receive [`OutboundFrame`]s which should be sent to a peer
/// on the stream or flow associated with this channel.
type OutboundFrameStream = mpsc::Receiver<OutboundFrame>;

/// Used internally to send [`InboundFrame`]s (data) from the peer to a local
/// task on the stream or flow associated with this channel.
type InboundFrameSender = PollSender<InboundFrame>;

/// Used by a local task to receive [`InboundFrame`]s (data) on the stream or
/// flow associated with this channel.
pub type InboundFrameStream = mpsc::Receiver<InboundFrame>;

/// The error type used internally in [H3Driver].
///
/// Note that [`ApplicationOverQuic`] errors are not exposed to users at this
/// time. The type is public to document the failure modes in [H3Driver].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3ConnectionError {
    /// The controller task was shut down and is no longer listening.
    ControllerWentAway,
    /// Other error at the connection, but not stream level.
    H3(h3::Error),
    /// Received data for a stream that was closed or never opened.
    NonexistentStream,
    /// The server's post-accept timeout was hit.
    /// The timeout can be configured in [`Http3Settings`].
    PostAcceptTimeout,
}

impl From<h3::Error> for H3ConnectionError {
    fn from(err: h3::Error) -> Self {
        H3ConnectionError::H3(err)
    }
}

impl From<quiche::Error> for H3ConnectionError {
    fn from(err: quiche::Error) -> Self {
        H3ConnectionError::H3(h3::Error::TransportError(err))
    }
}

impl Error for H3ConnectionError {}

impl fmt::Display for H3ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s: &dyn fmt::Display = match self {
            Self::ControllerWentAway => &"controller went away",
            Self::H3(e) => e,
            Self::NonexistentStream => &"nonexistent stream",
            Self::PostAcceptTimeout => &"post accept timeout hit",
        };

        write!(f, "H3ConnectionError: {s}")
    }
}

type H3ConnectionResult<T> = Result<T, H3ConnectionError>;

/// The channels and metadata for a newly established HTTP/3 DATAGRAM flow
/// (RFC 9297). Delivered as part of [`IncomingH3Headers`] when the associated
/// stream exchange carries DATAGRAM semantics (e.g. CONNECT-UDP / MASQUE).
pub struct DatagramFlowInfo {
    /// RFC 9297 Quarter Stream ID or legacy flow_id for this flow.
    pub flow_id: DgramFlowId,
    /// Sender for transmitting datagrams to the peer.
    pub send: OutboundFrameSender,
    /// Receiver for receiving datagrams from the peer.
    pub recv: InboundFrameStream,
}

/// HTTP/3 headers that were received on a stream.
///
/// `recv` is used to read the message body, while `send` is used to transmit
/// data back to the peer.
pub struct IncomingH3Headers {
    /// Stream ID of the frame.
    pub stream_id: u64,
    /// The actual [`h3::Header`]s which were received.
    pub headers: Vec<h3::Header>,
    /// An [`OutboundFrameSender`] for streaming body data to the peer. For
    /// [ClientH3Driver], note that the request body can also be passed a
    /// cloned sender via [`NewClientRequest`].
    pub send: OutboundFrameSender,
    /// An [`InboundFrameStream`] of body data received from the peer.
    pub recv: InboundFrameStream,
    /// Whether there is a body associated with the incoming headers.
    pub read_fin: bool,
    /// Handle to the [`H3AuditStats`] for the message's stream.
    pub h3_audit_stats: Arc<H3AuditStats>,
    /// If the associated stream exchange carries HTTP/3 DATAGRAM semantics
    /// (e.g. CONNECT-UDP), this field contains the flow channels and flow_id.
    /// `None` for ordinary streams.
    pub dgram_flow: Option<DatagramFlowInfo>,
}

impl fmt::Debug for IncomingH3Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingH3Headers")
            .field("stream_id", &self.stream_id)
            .field("headers", &self.headers)
            .field("read_fin", &self.read_fin)
            .field(
                "dgram_flow_id",
                &self.dgram_flow.as_ref().map(|f| f.flow_id),
            )
            .field("h3_audit_stats", &self.h3_audit_stats)
            .finish()
    }
}

/// [`H3Event`]s are produced by an [H3Driver] to describe HTTP/3 state updates.
///
/// Both [ServerH3Driver] and [ClientH3Driver] may extend this enum with
/// endpoint-specific variants. The events must be consumed by users of the
/// drivers, like a higher-level `Server` or `Client` controller.
#[derive(Debug)]
pub enum H3Event {
    /// A SETTINGS frame was received.
    IncomingSettings {
        /// Raw HTTP/3 setting pairs, in the order received from the peer.
        settings: Vec<(u64, u64)>,
    },

    /// A HEADERS frame was received on the given stream. This is either a
    /// request or a response depending on the perspective of the [`H3Event`]
    /// receiver.
    IncomingHeaders(IncomingH3Headers),

    /// A RST_STREAM frame was seen on the given `stream_id`. The user of the
    /// driver should clean up any state allocated for this stream.
    ResetStream { stream_id: u64 },
    /// The connection has irrecoverably errored and is shutting down.
    ConnectionError(h3::Error),
    /// The connection has been shutdown, optionally due to an
    /// [`H3ConnectionError`].
    ConnectionShutdown(Option<H3ConnectionError>),
    /// Body data has been received over a stream.
    BodyBytesReceived {
        /// Stream ID of the body data.
        stream_id: u64,
        /// Number of bytes received.
        num_bytes: u64,
        /// Whether the stream is finished and won't yield any more data.
        fin: bool,
    },
    /// The stream has been closed. This is used to signal stream closures that
    /// don't result from RST_STREAM frames, unlike the
    /// [`H3Event::ResetStream`] variant.
    StreamClosed { stream_id: u64 },
    /// A GOAWAY frame was received from the peer containing `id`,
    /// as described in https://datatracker.ietf.org/doc/html/rfc9114#section-5.2.
    GoAway { id: u64 },
}

impl H3Event {
    /// Generates an event from an applicable [`H3ConnectionError`].
    fn from_error(err: &H3ConnectionError) -> Option<Self> {
        Some(match err {
            H3ConnectionError::H3(e) => Self::ConnectionError(*e),
            H3ConnectionError::PostAcceptTimeout => Self::ConnectionShutdown(
                Some(H3ConnectionError::PostAcceptTimeout),
            ),
            _ => return None,
        })
    }
}

/// An [`OutboundFrame`] is a data frame that should be sent from a local task
/// to a peer over a [`quiche::h3::Connection`].
///
/// This is used, for example, to send response body data to a peer, or proxied
/// UDP datagrams.
#[derive(Debug)]
pub enum OutboundFrame {
    /// Response headers to be sent to the peer, with optional priority.
    Headers(Vec<h3::Header>, Option<quiche::h3::Priority>),
    /// Response body/CONNECT downstream data plus FIN flag.
    Body(Bytes, bool),
    /// CONNECT-UDP (DATAGRAM) downstream data plus flow ID.
    Datagram(DgramBuffer, DgramFlowId),
    /// Close the stream with a trailers, with optional priority.
    Trailers(Vec<h3::Header>, Option<quiche::h3::Priority>),
    /// An error encountered when serving the request. Stream should be closed.
    PeerStreamError,
    /// DATAGRAM flow explicitly closed.
    FlowShutdown { flow_id: DgramFlowId },
}

/// An [`InboundFrame`] is a data frame that was received from the peer over a
/// [`quiche::h3::Connection`]. This is used by peers to send body or datagrams
/// to the local task.
#[derive(Debug)]
pub enum InboundFrame {
    /// Request body/CONNECT upstream data plus FIN flag.
    Body(BytesMut, bool),
    /// CONNECT-UDP (DATAGRAM) upstream data.
    Datagram(DgramBuffer),
}

/// A ready-made [`ApplicationOverQuic`] which can handle HTTP/3 and MASQUE.
/// Depending on the `DriverHooks` in use, it powers either a client or a
/// server.
///
/// Use the [ClientH3Driver] and [ServerH3Driver] aliases to access the
/// respective driver types. The driver is passed into an I/O loop and
/// communicates with the driver's user (e.g., an HTTP client or a server) via
/// its associated [H3Controller]. The controller allows the application to both
/// listen for [`H3Event`]s of note and send [`H3Command`]s into the I/O loop.
pub struct H3Driver<H: DriverHooks> {
    /// Configuration used to initialize `conn`. Created from [`Http3Settings`]
    /// in the constructor.
    h3_config: h3::Config,
    /// The underlying HTTP/3 connection. Initialized in
    /// `ApplicationOverQuic::on_conn_established`.
    conn: Option<h3::Connection>,
    /// State required by the client/server hooks.
    hooks: H,
    /// Sends [`H3Event`]s to the [H3Controller] paired with this driver.
    h3_event_sender: mpsc::UnboundedSender<H::Event>,
    /// Receives [`H3Command`]s from the [H3Controller] paired with this driver.
    cmd_recv: mpsc::UnboundedReceiver<H::Command>,
    /// A sender that feeds back into `cmd_recv`. Used by hooks that need to
    /// re-queue commands (e.g. retrying blocked requests) without access to
    /// the [H3Controller]'s copy of the sender.
    cmd_sender: mpsc::UnboundedSender<H::Command>,

    /// A map of stream IDs to their [StreamCtx]. This is mainly used to
    /// retrieve the internal Tokio channels associated with the stream.
    stream_map: BTreeMap<u64, StreamCtx>,
    /// A map of flow IDs to their [FlowCtx]. This is mainly used to retrieve
    /// the internal Tokio channels associated with the flow.
    flow_map: BTreeMap<DgramFlowId, FlowCtx>,
    /// Coalesced notifications from per-stream channel wakers.
    ready_streams: ReadyStreams,
    /// Kept open for the connection's lifetime and cloned into stream wakers.
    ready_stream_sender: ReadyStreamSender,
    /// Receives [`OutboundFrame`]s from all datagram flows on the connection.
    dgram_recv: OutboundFrameStream,
    /// Keeps the datagram channel open such that datagram flows can be created.
    dgram_send: OutboundFrameSender,
    /// A buffer to receive H3 body data from quiche. Lazily allocated on the
    /// first body read and released once no streams remain, so idle
    /// connections hold no receive buffer. We `split()` off filled parts until
    /// we need to reallocate.
    body_recv_buf: Option<bytes::buf::Limit<BytesMut>>,
    /// Upper bound on the capacity of `body_recv_buf`, from
    /// [`Http3Settings::max_recv_body_buf_size`]. Unset or `0` defaults to
    /// [`DEFAULT_MAX_BODY_RECV_BUF_SIZE`], so this is always non-zero.
    max_recv_body_buf_size: usize,

    /// The maximum HTTP/3 stream ID seen on this connection, if any.
    max_stream_seen: Option<u64>,

    /// Tracks whether we have forwarded the HTTP/3 SETTINGS frame
    /// to the [H3Controller] once.
    settings_received_and_forwarded: bool,
    /// Tracks whether the H3 event receiver has been dropped.
    /// Used to avoid busy-looping on `h3_event_sender.closed()`.
    h3_event_receiver_dropped: bool,
}

impl<H: DriverHooks> H3Driver<H> {
    /// Builds a new [H3Driver] and an associated [H3Controller].
    ///
    /// The driver should then be passed to
    /// [`InitialQuicConnection`](crate::InitialQuicConnection)'s `start`
    /// method.
    pub fn new(http3_settings: Http3Settings) -> (Self, H3Controller<H>) {
        let (dgram_send, dgram_recv) = mpsc::channel(FLOW_CAPACITY);
        let (cmd_sender, cmd_recv) = mpsc::unbounded_channel();
        let (h3_event_sender, h3_event_recv) = mpsc::unbounded_channel();
        let (ready_stream_sender, ready_streams) = ReadyStreams::new();

        (
            H3Driver {
                h3_config: (&http3_settings).into(),
                conn: None,
                hooks: H::new(&http3_settings),
                h3_event_sender,
                cmd_recv,
                cmd_sender: cmd_sender.clone(),

                stream_map: BTreeMap::new(),
                flow_map: BTreeMap::new(),

                dgram_recv,
                dgram_send: PollSender::new(dgram_send),
                max_stream_seen: None,
                body_recv_buf: None,
                // `Some(0)` would make `recv_body_buf` a no-op, so treat it as
                // unset.
                max_recv_body_buf_size: http3_settings
                    .max_recv_body_buf_size
                    .filter(|&size| size > 0)
                    .unwrap_or(DEFAULT_MAX_BODY_RECV_BUF_SIZE),

                ready_streams,
                ready_stream_sender,
                settings_received_and_forwarded: false,
                h3_event_receiver_dropped: false,
            },
            H3Controller {
                cmd_sender,
                h3_event_recv: Some(h3_event_recv),
            },
        )
    }

    /// Returns a sender that feeds back into this driver's own `cmd_recv`.
    ///
    /// Hooks that need to re-queue commands (e.g. retrying a request that
    /// was temporarily blocked) can use this sender without needing access
    /// to the paired [H3Controller].
    pub(crate) fn self_cmd_sender(&self) -> &mpsc::UnboundedSender<H::Command> {
        &self.cmd_sender
    }

    /// Create a new [`FlowCtx`] for `flow_id`, insert it into the flow map, and
    /// return the channels that should be delivered to the application via
    /// [`IncomingH3Headers::dgram_flow`].
    /// `stream_id` is the QUIC stream that carried the request establishing
    /// the datagram flow.
    ///
    /// Returns an error and closes the connection if a flow with the same
    /// `flow_id` already exists. Panics in debug builds.
    pub(crate) fn establish_flow(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
        flow_id: DgramFlowId,
    ) -> H3ConnectionResult<DatagramFlowInfo> {
        if self.flow_map.contains_key(&flow_id) {
            debug_panic!(
                "establish_flow called for already-established flow {}",
                flow_id
            );
            let _ = qconn.close(
                true,
                WireErrorCode::DatagramError as u64,
                b"duplicate flow_id",
            );
            return Err(H3ConnectionError::H3(h3::Error::IdError));
        }
        let (flow_ctx, recv) = FlowCtx::new(stream_id, FLOW_CAPACITY);
        self.flow_map.insert(flow_id, flow_ctx);
        Ok(DatagramFlowInfo {
            flow_id,
            send: self.dgram_send.clone(),
            recv,
        })
    }

    /// Return a mutable reference to the [`FlowCtx`] for `flow_id`, or `None`
    /// if no flow with that ID has been established.
    pub(crate) fn get_flow(
        &mut self, flow_id: DgramFlowId,
    ) -> Option<&mut FlowCtx> {
        self.flow_map.get_mut(&flow_id)
    }

    /// Adds a [StreamCtx] to the stream map with the given `stream_id`.
    fn insert_stream(&mut self, stream_id: u64, ctx: StreamCtx) {
        self.stream_map.insert(stream_id, ctx);
        self.max_stream_seen = self.max_stream_seen.max(Some(stream_id));
    }

    /// Fetches body chunks from the [`quiche::h3::Connection`] and forwards
    /// them to the stream's associated [`InboundFrameStream`].
    fn process_h3_data(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> H3ConnectionResult<()> {
        // Split self borrow between conn and stream_map
        let conn = self.conn.as_mut().ok_or(Self::connection_not_present())?;
        let ctx = self
            .stream_map
            .get_mut(&stream_id)
            .ok_or(H3ConnectionError::NonexistentStream)?;

        /// Result of one receive-body processing pass.
        enum StreamStatus {
            /// No more receive work can be completed in this pass.
            Done,
            /// Peer FIN was queued to the application channel.
            Fin,
            /// Peer RESET_STREAM was received with this application error code.
            Reset { wire_err_code: u64 },
            /// Application-channel capacity is unavailable and must be awaited.
            Blocked,
            /// An unrecoverable receive error requires stream cleanup.
            Failed,
        }

        let status = loop {
            let Some(sender) = ctx.recv_state.inbound_sender_if_not_waiting()
            else {
                break StreamStatus::Done;
            };

            let try_reserve_result = sender.try_reserve();
            let permit = match try_reserve_result {
                Ok(permit) => permit,
                Err(TrySendError::Closed(())) => {
                    // The channel has closed before we delivered a fin or reset
                    // to the application.
                    // Release the channel borrow before updating the context.
                    drop(try_reserve_result);
                    match ctx.recv_state {
                        RecvState::Open(_) => {
                            let err = h3::WireErrorCode::RequestCancelled as u64;
                            let _ = qconn.stream_shutdown(
                                stream_id,
                                quiche::Shutdown::Read,
                                err,
                            );
                            ctx.handle_sent_stop_sending(err)?;
                            // TODO: should channel abandonment emit an H3Event
                            // for logging or auditing?
                        },
                        RecvState::FinPending(_) => {
                            ctx.recv_state = RecvState::Closed;
                        },
                        RecvState::Closed => {},
                    }
                    break StreamStatus::Done;
                },
                Err(TrySendError::Full(())) => {
                    match ctx.recv_state {
                        RecvState::FinPending(_) | RecvState::Closed =>
                            break StreamStatus::Blocked,
                        RecvState::Open(_) =>
                            if qconn.stream_readable(stream_id) {
                                break StreamStatus::Blocked;
                            },
                    }
                    break StreamStatus::Done;
                },
            };

            match ctx.recv_state {
                RecvState::FinPending(_) | RecvState::Closed => {
                    // Signal end-of-body to upstream.
                    permit.send(InboundFrame::Body(Default::default(), true));
                    break StreamStatus::Fin;
                },
                RecvState::Open(_) => {},
            }

            // Size the buffer for currently readable, in-order data, capped at
            // the configured maximum. The readable length includes H3 framing,
            // so it can drain all readable body bytes. The minimum keeps the
            // allocation nonzero and amortizes a trickle of small reads.
            let want = body_recv_buf_size(
                qconn.stream_readable_len(stream_id, self.max_recv_body_buf_size),
                self.max_recv_body_buf_size,
            );
            // Lazily allocate the receive buffer on first use; idle
            // connections never receive body bytes and never allocate it.
            let body_recv_buf = self
                .body_recv_buf
                .get_or_insert_with(|| BytesMut::with_capacity(want).limit(want));
            // `Limit<BytesMut>` reports only capacity below its limit. Plain
            // `BytesMut` can reallocate and always reports available space.
            //
            // Reallocate when the remaining room cannot hold this read. This
            // handles exhausted buffers and reads larger than the previous
            // allocation. Keep capacity equal to the limit to preserve the
            // `split()` invariant checked below.
            if body_recv_buf.remaining_mut() < want {
                *body_recv_buf = BytesMut::with_capacity(want).limit(want);
            }
            match conn.recv_body_buf(qconn, stream_id, &mut *body_recv_buf) {
                Ok(n) => {
                    ctx.audit_stats.add_downstream_bytes_recvd(n as u64);
                    let event = H3Event::BodyBytesReceived {
                        stream_id,
                        num_bytes: n as u64,
                        fin: false,
                    };
                    let _ = self.h3_event_sender.send(event.into());
                    // Take the filled part, leave the remaining capacity
                    let filled_body = body_recv_buf.get_mut().split();
                    // Sanity check: the remaining spare capacity should equal
                    // the limit.
                    debug_assert_eq!(
                        body_recv_buf.get_mut().spare_capacity_mut().len(),
                        body_recv_buf.remaining_mut()
                    );
                    // A full split leaves only an empty shared handle, so let
                    // the forwarded frame own the allocation.
                    if !body_recv_buf.has_remaining_mut() {
                        self.body_recv_buf = None;
                    }
                    permit.send(InboundFrame::Body(filled_body, false));
                },
                Err(h3::Error::Done) => break StreamStatus::Done,
                Err(h3::Error::TransportError(quiche::Error::StreamReset(
                    code,
                ))) => {
                    break StreamStatus::Reset {
                        wire_err_code: code,
                    };
                },
                Err(_) => break StreamStatus::Failed,
            }
        };

        if let StreamStatus::Fin = status {
            ctx.recv_state = RecvState::Closed;
        }

        match status {
            StreamStatus::Done | StreamStatus::Fin => {
                if ctx.fully_closed() {
                    return self.cleanup_stream(qconn, stream_id);
                }

                // The QUIC stream is finished, manually invoke `process_h3_fin`
                // in case `h3::poll()` is never called again.
                //
                // Note that this case will not conflict with StreamStatus::Done
                // being returned due to the body channel being
                // blocked. qconn.stream_finished() will guarantee
                // that we've fully parsed the body as it only returns true
                // if we've seen a Fin for the read half of the stream.
                match ctx.recv_state {
                    RecvState::Open(_) =>
                        if qconn.stream_finished(stream_id) {
                            return self.process_h3_fin(qconn, stream_id);
                        },
                    RecvState::FinPending(_) | RecvState::Closed => {},
                }
            },
            StreamStatus::Reset { wire_err_code } => {
                ctx.handle_recvd_reset(wire_err_code)?;
                let fully_closed = ctx.fully_closed();
                H::stream_recv_closed(self, stream_id);
                self.h3_event_sender
                    .send(H3Event::ResetStream { stream_id }.into())
                    .map_err(|_| H3ConnectionError::ControllerWentAway)?;
                if fully_closed {
                    return self.cleanup_stream(qconn, stream_id);
                }
            },
            StreamStatus::Blocked => {
                ctx.wait_for_send();
            },
            StreamStatus::Failed => return self.cleanup_stream(qconn, stream_id),
        }

        Ok(())
    }

    /// Processes an end-of-stream event from the [`quiche::h3::Connection`].
    fn process_h3_fin(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> H3ConnectionResult<()> {
        let Some(ctx) = self.stream_map.get_mut(&stream_id) else {
            // Report a pending stop because no context remains to handle it.
            //
            // This removes its writable notification and permits transport
            // cleanup.
            let _ = qconn.stream_capacity(stream_id);
            return Ok(());
        };

        if !ctx.recv_state.mark_fin_pending() {
            return Ok(());
        }
        ctx.audit_stats
            .set_recvd_stream_fin(StreamClosureKind::Explicit);
        H::stream_recv_closed(self, stream_id);

        // It's important to send this H3Event before process_h3_data so that
        // a server can (potentially) generate the control response before the
        // corresponding receiver drops.
        let event = H3Event::BodyBytesReceived {
            stream_id,
            num_bytes: 0,
            fin: true,
        };
        let _ = self.h3_event_sender.send(event.into());

        // The state is no longer Open, so process_h3_data's finished-stream
        // fallback cannot call process_h3_fin recursively.
        self.process_h3_data(qconn, stream_id)
    }

    /// Processes a single [`quiche::h3::Event`] received from the underlying
    /// [`quiche::h3::Connection`]. Some events are dispatched to helper
    /// methods.
    fn process_read_event(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64, event: h3::Event,
    ) -> H3ConnectionResult<()> {
        self.forward_settings()?;

        match event {
            // Requests/responses are exclusively handled by hooks.
            h3::Event::Headers { list, more_frames } =>
                H::headers_received(self, qconn, InboundHeaders {
                    stream_id,
                    headers: list,
                    has_body: more_frames,
                }),

            h3::Event::Data => self.process_h3_data(qconn, stream_id),
            h3::Event::Finished => self.process_h3_fin(qconn, stream_id),

            h3::Event::Reset(code) => {
                if let Some(ctx) = self.stream_map.get_mut(&stream_id) {
                    ctx.handle_recvd_reset(code)?;

                    let fully_closed = ctx.fully_closed();
                    H::stream_recv_closed(self, stream_id);
                    self.h3_event_sender
                        .send(H3Event::ResetStream { stream_id }.into())
                        .map_err(|_| H3ConnectionError::ControllerWentAway)?;
                    if fully_closed {
                        return self.cleanup_stream(qconn, stream_id);
                    }
                } else {
                    // A reset can finish a stream that never had a context.
                    let _ = qconn.stream_capacity(stream_id);
                }

                // TODO: if we don't have the stream in our map: should we
                // send the H3Event::ResetStream?
                Ok(())
            },

            h3::Event::PriorityUpdate => Ok(()),
            h3::Event::GoAway => {
                self.h3_event_sender
                    .send(H3Event::GoAway { id: stream_id }.into())
                    .map_err(|_| H3ConnectionError::ControllerWentAway)?;
                Ok(())
            },
        }
    }

    /// The SETTINGS frame can be received at any point, so we
    /// need to check `peer_settings_raw` to decide if we've received it.
    ///
    /// Settings should only be sent once, so we generate a single event
    /// when `peer_settings_raw` transitions from None to Some.
    fn forward_settings(&mut self) -> H3ConnectionResult<()> {
        if self.settings_received_and_forwarded {
            return Ok(());
        }

        // capture the peer settings and forward it
        if let Some(settings) = self.conn_mut()?.peer_settings_raw() {
            let incoming_settings = H3Event::IncomingSettings {
                settings: settings.to_vec(),
            };

            self.h3_event_sender
                .send(incoming_settings.into())
                .map_err(|_| H3ConnectionError::ControllerWentAway)?;

            self.settings_received_and_forwarded = true;
        }
        Ok(())
    }

    /// Send an individual frame to the underlying [`quiche::h3::Connection`] to
    /// be flushed at a later time.
    ///
    /// `Self::process_writes` will iterate over all writable streams and call
    /// this method in a loop for each stream to send all writable packets.
    fn process_write_frame(
        conn: &mut h3::Connection, qconn: &mut QuicheConnection,
        ctx: &mut StreamCtx,
    ) -> h3::Result<()> {
        let audit_stats = &ctx.audit_stats;
        let stream_id = audit_stats.stream_id();

        // Observe STOP before H3 validates queued output (which may no longer
        // be valid, e.g. body data before response headers). An application
        // error must still close both directions even after the write side
        // has stopped, so let it reach the MessageError path below.
        if !matches!(ctx.queued_frame, Some(OutboundFrame::PeerStreamError)) {
            if let Err(error @ quiche::Error::StreamStopped(_)) =
                qconn.stream_capacity(stream_id)
            {
                return Err(h3::Error::TransportError(error));
            }
        }

        match &mut ctx.queued_frame {
            Some(OutboundFrame::Headers(headers, priority)) => {
                let prio = priority.as_ref().unwrap_or(&DEFAULT_PRIO);

                let res = if ctx.initial_headers_sent {
                    // Initial headers were already sent, send additional
                    // headers now.
                    conn.send_additional_headers_with_priority(
                        qconn, stream_id, headers, prio, false, false,
                    )
                } else {
                    // Send initial headers.
                    conn.send_response_with_priority(
                        qconn, stream_id, headers, prio, false,
                    )
                    .inspect(|_| ctx.initial_headers_sent = true)
                };

                if let Err(h3::Error::StreamBlocked) = res {
                    ctx.first_full_headers_flush_fail_time
                        .get_or_insert(Instant::now());
                }

                if res.is_ok() {
                    if let Some(first) =
                        ctx.first_full_headers_flush_fail_time.take()
                    {
                        ctx.audit_stats.add_header_flush_duration(
                            Instant::now().duration_since(first),
                        );
                    }
                }

                return res;
            },

            Some(OutboundFrame::Body(body, fin)) if !body.is_empty() || *fin => {
                let len = body.len();

                if *fin {
                    // Drop the receiver on FIN to prevent more frames.
                    // We cannot use `mpsc::Receiver::close()` because of a
                    // Tokio inconsistency when reading a closed channel.
                    // See https://github.com/tokio-rs/tokio/issues/7631.
                    ctx.recv = None;
                }

                let n = conn.send_body_zc(qconn, stream_id, body, *fin)?;

                audit_stats.add_downstream_bytes_sent(n as _);

                return if n != len {
                    // Couldn't write the entire body, `send_body_zc` will
                    // have trimmed `body` accordingly. The driver keeps
                    // the remainder of the body to send in the future.
                    debug_assert_eq!(
                        n + body.len(),
                        len,
                        "send_body_zc() should have trimmed body but did not"
                    );
                    Err(h3::Error::StreamBlocked)
                } else {
                    if *fin {
                        Self::on_fin_sent(ctx)?;
                    }

                    Ok(())
                };
            },

            Some(OutboundFrame::Body(..)) => {
                // Empty non-FIN bodies need no H3 write. STOP was probed above.
            },

            Some(OutboundFrame::Trailers(headers, priority)) => {
                let prio = priority.as_ref().unwrap_or(&DEFAULT_PRIO);

                // trailers always set fin=true
                let res = conn.send_additional_headers_with_priority(
                    qconn, stream_id, headers, prio, true, true,
                );

                if res.is_ok() {
                    Self::on_fin_sent(ctx)?;
                }

                return res;
            },

            Some(OutboundFrame::PeerStreamError) => {
                return Err(h3::Error::MessageError);
            },

            Some(OutboundFrame::FlowShutdown { .. }) => {
                unreachable!("Only flows send shutdowns")
            },

            Some(OutboundFrame::Datagram(..)) => {
                unreachable!("Only flows send datagrams")
            },

            None => {
                // Idle streams still observe STOP through the probe above.
            },
        }

        Ok(())
    }

    fn on_fin_sent(ctx: &mut StreamCtx) -> h3::Result<()> {
        match ctx.send_state {
            SendState::Open => {},
            SendState::Closed => {
                debug_assert!(
                    false,
                    "FIN completion requires an open send direction"
                );
                return Err(h3::Error::InternalError);
            },
        }
        ctx.cancel_recv_wait();
        ctx.recv = None;
        ctx.send_state = SendState::Closed;
        ctx.audit_stats
            .set_sent_stream_fin(StreamClosureKind::Explicit);
        if ctx.fully_closed() {
            // Return a TransportError to trigger stream cleanup
            // instead of h3::Error::Done.
            Err(h3::Error::TransportError(quiche::Error::Done))
        } else {
            Ok(())
        }
    }

    /// Re-polls the waiting channels for an awakened stream and resumes the
    /// corresponding connection reads and writes. Queue acknowledgment has
    /// already occurred in ReadyStreams. Stale IDs after cleanup are ignored;
    /// their wake metadata owns no stream endpoints.
    fn upstream_ready(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> H3ConnectionResult<()> {
        let Some(stream) = self.stream_map.get_mut(&stream_id) else {
            return Ok(());
        };
        let (recv_ready, send_ready) = stream.poll_waiting()?;
        // Service app-bound capacity before outbound data so pending peer FIN
        // reaches the app before outbound FIN can clean up the stream.
        if send_ready {
            self.process_h3_data(qconn, stream_id)?;
        }
        if recv_ready && self.stream_map.contains_key(&stream_id) {
            self.process_writable_stream(qconn, stream_id)?;
        }
        Ok(())
    }

    /// Processes all queued outbound datagrams from the `dgram_recv` channel.
    fn dgram_ready(
        &mut self, qconn: &mut QuicheConnection, frame: OutboundFrame,
    ) -> H3ConnectionResult<()> {
        // Opportunistically purge expired pending datagrams.
        self.hooks.expire_pending_dgrams();

        let mut frame = Ok(frame);

        loop {
            match frame {
                Ok(OutboundFrame::Datagram(dgram, flow_id)) => {
                    // Drop datagrams if there is no capacity
                    let _ = datagram::send_h3_dgram(qconn, flow_id, dgram);
                },
                Ok(OutboundFrame::FlowShutdown { flow_id }) => {
                    self.cleanup_flow(qconn, flow_id)?;
                    break;
                },
                Ok(_) => unreachable!("Flows can't send frame of other types"),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) =>
                    return Err(H3ConnectionError::ControllerWentAway),
            }

            frame = self.dgram_recv.try_recv();
        }

        Ok(())
    }

    /// Return a mutable reference to the driver's HTTP/3 connection.
    ///
    /// If the connection doesn't exist yet, this function returns
    /// a `Self::connection_not_present()` error.
    fn conn_mut(&mut self) -> H3ConnectionResult<&mut h3::Connection> {
        self.conn.as_mut().ok_or(Self::connection_not_present())
    }

    /// Alias for [`quiche::Error::TlsFail`], which is used in the case where
    /// this driver doesn't have an established HTTP/3 connection attached
    /// to it yet.
    const fn connection_not_present() -> H3ConnectionError {
        H3ConnectionError::H3(h3::Error::TransportError(quiche::Error::TlsFail))
    }

    /// Cleans up internal state for the indicated HTTP/3 stream.
    ///
    /// This function removes the stream and its channel endpoints from the
    /// stream map, removes associated DATAGRAM flows, and sends a
    /// [`H3Event::StreamClosed`] event (for servers).
    fn cleanup_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> H3ConnectionResult<()> {
        let Some(mut stream_ctx) = self.stream_map.remove(&stream_id) else {
            return Ok(());
        };

        // Receive-side cleanup can precede the writable stop notification.
        if let Err(quiche::Error::StreamStopped(code)) =
            qconn.stream_capacity(stream_id)
        {
            stream_ctx.handle_recvd_stop_sending(code);
        }

        // Close any DATAGRAM-proxying channels when we close the stream, if
        // they exist, and remove any pending buffered datagrams for that flow.
        if let Some(mapped_flow_id) = stream_ctx.associated_dgram_flow_id {
            // We can call `cleanup_flow()`. While `cleanup_flow()` transitively
            // calls `cleanup_stream()`, it won't lead to a loop, since
            // `cleanup_flow()` and `cleanup_stream()` remove the flow / stream
            // entry first.
            self.cleanup_flow(qconn, mapped_flow_id)?;
        }

        H::stream_closed(self, stream_id);

        self.close_if_idle(qconn);

        Ok(())
    }

    /// Handles connection cleanup once no streams or flows remain.
    ///
    /// Releases the body receive buffer (it is reallocated lazily on the next
    /// body read; body bytes only flow on active streams, so an empty stream
    /// map means it is unused) and closes the connection with `NoError` if the
    /// H3 event receiver has been dropped.
    fn close_if_idle(&mut self, qconn: &mut QuicheConnection) {
        if self.stream_map.is_empty() && self.flow_map.is_empty() {
            self.body_recv_buf = None;

            if self.h3_event_receiver_dropped {
                let _ = qconn.close(
                    true,
                    quiche::h3::WireErrorCode::NoError as u64,
                    &[],
                );
            }
        }
    }

    /// Cleans up a datagram flow and shuts down its associated HTTP/3 stream.
    ///
    /// This is intentionally idempotent: a flow might be cleaned up both by an
    /// explicit [`OutboundFrame::FlowShutdown`] and associated stream cleanup.
    /// Only the first caller performs the shutdown.
    fn cleanup_flow(
        &mut self, qconn: &mut QuicheConnection, flow_id: DgramFlowId,
    ) -> H3ConnectionResult<()> {
        let Some(flow_ctx) = self.flow_map.remove(&flow_id) else {
            return Ok(());
        };

        self.shutdown_stream(
            qconn,
            flow_ctx.associated_stream_id,
            StreamShutdown::Both {
                read_error_code: WireErrorCode::NoError as u64,
                write_error_code: WireErrorCode::NoError as u64,
            },
        )?;

        self.close_if_idle(qconn);

        Ok(())
    }

    /// Shuts down the indicated HTTP/3 stream by sending frames and cleaning
    /// up then cleans up internal state by calling
    /// [`Self::cleanup_stream`].
    fn shutdown_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
        shutdown: StreamShutdown,
    ) -> H3ConnectionResult<()> {
        let Some(stream_ctx) = self.stream_map.get(&stream_id) else {
            return Ok(());
        };

        let audit_stats = &stream_ctx.audit_stats;

        if let Some(error_code) = shutdown.read_error_code() {
            audit_stats.set_sent_stop_sending_error_code(error_code as _);
        }

        if let Some(error_code) = shutdown.write_error_code() {
            audit_stats.set_sent_reset_stream_error_code(error_code as _);
        }

        Self::shutdown_quiche_stream(qconn, stream_id, shutdown);

        self.cleanup_stream(qconn, stream_id)
    }

    /// Shuts down the indicated directions of a stream in quiche, sending
    /// `STOP_SENDING` and `RESET_STREAM` frames, whether or not the driver
    /// has any state for the stream.
    ///
    /// Returns whether any direction was shut down, which is `false` if quiche
    /// has no state for the stream, e.g. because the peer only opened it
    /// implicitly.
    ///
    /// Only the transport stream is shut down: quiche's HTTP/3 layer keeps its
    /// state for the stream until the connection closes (see the TODO in
    /// quiche's `collect_reset_streams` test).
    fn shutdown_quiche_stream(
        qconn: &mut QuicheConnection, stream_id: u64, shutdown: StreamShutdown,
    ) -> bool {
        let mut shut_down = false;

        if let Some(error_code) = shutdown.read_error_code() {
            shut_down |= qconn
                .stream_shutdown(stream_id, quiche::Shutdown::Read, error_code)
                .is_ok();
        }

        if let Some(error_code) = shutdown.write_error_code() {
            shut_down |= qconn
                .stream_shutdown(stream_id, quiche::Shutdown::Write, error_code)
                .is_ok();
        }

        shut_down
    }

    /// Handles a regular [`H3Command`]. May be called internally by
    /// [DriverHooks] for non-endpoint-specific [`H3Command`]s.
    fn handle_core_command(
        &mut self, qconn: &mut QuicheConnection, cmd: H3Command,
    ) -> H3ConnectionResult<()> {
        match cmd {
            H3Command::QuicCmd(cmd) => cmd.execute(qconn),
            H3Command::GoAway => {
                // The GOAWAY ID is the first request stream the peer must
                // treat as unprocessed (RFC 9114 Section 5.2), so it has to
                // lie past every stream accepted so far. Once the last stream
                // ID is consumed, no such ID exists, and none is needed since
                // the peer cannot open further requests.
                let id = self.max_stream_seen.map_or(0, |id| id + 4);
                if id > octets::MAX_VAR_INT {
                    return Ok(());
                }
                self.conn_mut()
                    .expect("connection should be established")
                    .send_goaway(qconn, id)?;
            },
            H3Command::ShutdownStream {
                stream_id,
                shutdown,
            } => {
                self.shutdown_stream(qconn, stream_id, shutdown)?;
            },
        }
        Ok(())
    }
}

impl<H: DriverHooks> H3Driver<H> {
    /// Reads all buffered datagrams out of `qconn` and hands them to the
    /// `H::handle_incoming_dgram()` hook for delivery, buffering, or dropping.
    fn process_available_dgrams(
        &mut self, qconn: &mut QuicheConnection,
    ) -> H3ConnectionResult<()> {
        loop {
            match datagram::receive_h3_dgram(qconn) {
                Ok((raw_flow_id, dgram)) => {
                    // RFC 9297 §2.1: Quarter Stream ID > 2^60-1 is a
                    // connection-level error.
                    let Some(flow_id) = DgramFlowId::new(raw_flow_id) else {
                        let _ = qconn.close(
                            true,
                            WireErrorCode::DatagramError as u64,
                            b"",
                        );
                        return Err(H3ConnectionError::H3(h3::Error::IdError));
                    };
                    H::handle_incoming_dgram(self, flow_id, dgram);
                },
                Err(quiche::Error::Done) => return Ok(()),
                Err(err) => return Err(H3ConnectionError::from(err)),
            }
        }
    }

    /// Flushes any queued-up frames for `stream_id` into `qconn` until either
    /// there is no more capacity in `qconn` or no more frames to send.
    fn process_writable_stream(
        &mut self, qconn: &mut QuicheConnection, stream_id: u64,
    ) -> H3ConnectionResult<()> {
        // Split self borrow between conn and stream_map
        let conn = self.conn.as_mut().ok_or(Self::connection_not_present())?;
        let Some(ctx) = self.stream_map.get_mut(&stream_id) else {
            // Keep the stop pending while headers can still create a context.
            if qconn.stream_finished(stream_id) {
                let _ = qconn.stream_capacity(stream_id);
            }

            return Ok(());
        };

        loop {
            // Process each writable frame, queue the next frame for processing
            // and shut down any errored streams.
            match Self::process_write_frame(conn, qconn, ctx) {
                Ok(()) => ctx.queued_frame = None,
                Err(h3::Error::StreamBlocked | h3::Error::Done) => break,
                Err(h3::Error::MessageError) => {
                    return self.shutdown_stream(
                        qconn,
                        stream_id,
                        StreamShutdown::Both {
                            read_error_code: WireErrorCode::MessageError as u64,
                            write_error_code: WireErrorCode::MessageError as u64,
                        },
                    );
                },
                Err(h3::Error::TransportError(quiche::Error::StreamStopped(
                    e,
                ))) => {
                    ctx.handle_recvd_stop_sending(e);

                    // A buffered application error still closes both halves
                    // after STOP_SENDING has discarded ordinary outbound data.
                    if matches!(
                        ctx.queued_frame,
                        Some(OutboundFrame::PeerStreamError)
                    ) {
                        continue;
                    }

                    if ctx.fully_closed() {
                        return self.cleanup_stream(qconn, stream_id);
                    }
                    return Ok(());
                },
                Err(h3::Error::TransportError(
                    quiche::Error::InvalidStreamState(stream),
                )) => {
                    return self.cleanup_stream(qconn, stream);
                },
                Err(_) => {
                    return self.cleanup_stream(qconn, stream_id);
                },
            }

            if ctx.waiting_for_recv() {
                return Ok(());
            }
            let Some(recv) = ctx.recv.as_mut() else {
                // We wrote a fin or otherwise closed the channel.
                // Defensive: successful frame processing cleared queued output.
                if ctx.queued_frame.is_some() {
                    debug_assert!(
                        false,
                        "A closed outbound channel must not have a queued frame"
                    );
                    return Err(H3ConnectionError::H3(h3::Error::InternalError));
                }
                return Ok(());
            };

            // Attempt to queue the next frame for processing. The corresponding
            // sender is created at the same time as the `StreamCtx`
            // and ultimately ends up in an `H3Body`. The body then
            // determines which frames to send to the peer via
            // this processing loop.
            match recv.try_recv() {
                Ok(frame) => ctx.queued_frame = Some(frame),
                Err(TryRecvError::Disconnected) => {
                    match ctx.send_state {
                        SendState::Open => {
                            // No FIN was written before channel closure. Reset
                            // because no more data will follow.
                            let err = h3::WireErrorCode::RequestCancelled as u64;
                            let _ = qconn.stream_shutdown(
                                stream_id,
                                quiche::Shutdown::Write,
                                err,
                            );
                            ctx.handle_sent_reset(err)?;
                            if ctx.fully_closed() {
                                return self.cleanup_stream(qconn, stream_id);
                            }
                        },
                        SendState::Closed => {},
                    }
                    break;
                },
                Err(TryRecvError::Empty) => {
                    ctx.wait_for_recv();
                    break;
                },
            }
        }

        Ok(())
    }

    /// Tests `qconn` for either a local or peer error and increments
    /// the associated HTTP/3 or QUIC error counter.
    fn record_quiche_error(qconn: &mut QuicheConnection, metrics: &impl Metrics) {
        // split metrics between local/peer and QUIC/HTTP/3 level errors
        if let Some(err) = qconn.local_error() {
            if err.is_app {
                metrics.local_h3_conn_close_error_count(err.error_code.into())
            } else {
                metrics.local_quic_conn_close_error_count(err.error_code.into())
            }
            .inc();
        } else if let Some(err) = qconn.peer_error() {
            if err.is_app {
                metrics.peer_h3_conn_close_error_count(err.error_code.into())
            } else {
                metrics.peer_quic_conn_close_error_count(err.error_code.into())
            }
            .inc();
        }
    }
}

impl<H: DriverHooks> ApplicationOverQuic for H3Driver<H> {
    fn on_conn_established(
        &mut self, quiche_conn: &mut QuicheConnection,
        handshake_info: &HandshakeInfo,
    ) -> QuicResult<()> {
        let conn = h3::Connection::with_transport(quiche_conn, &self.h3_config)?;
        self.conn = Some(conn);

        H::conn_established(self, quiche_conn, handshake_info)?;
        Ok(())
    }

    #[inline]
    fn should_act(&self) -> bool {
        self.conn.is_some()
    }

    /// Poll the underlying [`quiche::h3::Connection`] for
    /// [`quiche::h3::Event`]s and DATAGRAMs, delegating processing to
    /// `Self::process_read_event`.
    ///
    /// If a DATAGRAM is found, it is sent to the receiver on its channel.
    fn process_reads(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
        H::before_process_reads(self, qconn)?;

        loop {
            match self.conn_mut()?.poll(qconn) {
                Ok((stream_id, event)) =>
                    self.process_read_event(qconn, stream_id, event)?,
                Err(h3::Error::Done) => break,
                Err(err) => {
                    // Don't bubble error up, instead keep the worker loop going
                    // until quiche reports the connection is
                    // closed.
                    log::debug!("connection closed due to h3 protocol error"; "error"=>?err);
                    return Ok(());
                },
            };
        }
        // opportunistically expire pending datagrams based on their timeout
        self.hooks.expire_pending_dgrams();
        self.process_available_dgrams(qconn)?;
        Ok(())
    }

    /// Write as much data as possible into the [`quiche::h3::Connection`] from
    /// all sources. This will attempt to write any queued frames into their
    /// respective streams, if writable.
    fn process_writes(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
        while let Some(stream_id) = qconn.stream_writable_next() {
            self.process_writable_stream(qconn, stream_id)?;
        }

        // Also optimistically check for any ready streams
        // Keep the cooperative-budget-aware recv future here. A channel poll
        // can yield and immediately requeue its own stream ID; try_recv would
        // ignore the exhausted budget and spin on that notification forever.
        while let Some(ready) = self.ready_streams.recv().now_or_never().flatten()
        {
            self.upstream_ready(qconn, ready)?;
        }

        Ok(())
    }

    /// Reports connection-level error metrics and forwards
    /// IOWorker errors to the associated [H3Controller].
    fn on_conn_close<M: Metrics>(
        &mut self, quiche_conn: &mut QuicheConnection, metrics: &M,
        work_loop_result: &QuicResult<()>,
    ) {
        let max_stream_seen = self.max_stream_seen.unwrap_or(0);
        metrics
            .maximum_writable_streams()
            .observe(max_stream_seen as f64);

        Self::record_quiche_error(quiche_conn, metrics);

        H::conn_closed(self, metrics);

        let Err(work_loop_error) = work_loop_result else {
            return;
        };

        let Some(h3_err) = work_loop_error.downcast_ref::<H3ConnectionError>()
        else {
            // Errors returned by the IoWorker rather than the driver are
            // expected and already counted in metrics:
            // - `HandshakeError`: with 0-RTT early data, the handshake can
            //   still fail (e.g. time out) after the application was started.
            // - `quiche::Error`: the connection was closed by quiche, typically
            //   because of a peer protocol violation.
            if work_loop_error.is::<HandshakeError>() ||
                work_loop_error.is::<quiche::Error>()
            {
                log::debug!("connection closed by IoWorker"; "error" => %work_loop_error);
            } else {
                log::error!("Found non-H3ConnectionError"; "error" => %work_loop_error);
            }
            return;
        };

        if matches!(h3_err, H3ConnectionError::ControllerWentAway) {
            // Inform client that we won't (can't) respond anymore
            let _ = quiche_conn.close(true, WireErrorCode::NoError as u64, &[]);
            return;
        }

        if let Some(ev) = H3Event::from_error(h3_err) {
            let _ = self.h3_event_sender.send(ev.into());
            #[expect(clippy::needless_return)]
            return; // avoid accidental fallthrough in the future
        }
    }

    /// Wait for incoming data from the [H3Controller]. The next iteration of
    /// the I/O loop commences when one of the `select!`ed futures triggers.
    #[inline]
    async fn wait_for_data(
        &mut self, qconn: &mut QuicheConnection,
    ) -> QuicResult<()> {
        select! {
            biased;
            Some(ready) = self.ready_streams.recv() => self.upstream_ready(qconn, ready),
            Some(dgram) = self.dgram_recv.recv() => self.dgram_ready(qconn, dgram),
            Some(cmd) = self.cmd_recv.recv() => H::conn_command(self, qconn, cmd),
            r = self.hooks.wait_for_action(qconn), if H::has_wait_action(self) => r,
            _ = self.h3_event_sender.closed(), if !self.h3_event_receiver_dropped => {
                self.h3_event_receiver_dropped = true;
                self.close_if_idle(qconn);
                Ok(())
            }
        }?;

        // Make sure controller is not starved, but also not prioritized in the
        // biased select. So poll it last, however also perform a try_recv
        // each iteration.
        if let Ok(cmd) = self.cmd_recv.try_recv() {
            H::conn_command(self, qconn, cmd)?;
        }

        Ok(())
    }
}

impl<H: DriverHooks> Drop for H3Driver<H> {
    fn drop(&mut self) {
        for stream in self.stream_map.values() {
            stream
                .audit_stats
                .set_recvd_stream_fin(StreamClosureKind::Implicit);
        }
    }
}

/// [`H3Command`]s are sent by the [H3Controller] to alter the [H3Driver]'s
/// state.
///
/// Both [ServerH3Driver] and [ClientH3Driver] may extend this enum with
/// endpoint-specific variants.
#[derive(Debug)]
pub enum H3Command {
    /// A connection-level command that executes directly on the
    /// [`quiche::Connection`].
    QuicCmd(QuicCommand),
    /// Send a GOAWAY frame to the peer to initiate a graceful connection
    /// shutdown.
    GoAway,
    /// Shuts down a stream in the specified direction(s) and removes it from
    /// local state.
    ///
    /// This removes the stream from local state and sends a `RESET_STREAM`
    /// frame (for write direction) and/or a `STOP_SENDING` frame (for read
    /// direction) to the peer. See [`quiche::Connection::stream_shutdown`]
    /// for details.
    ShutdownStream {
        stream_id: u64,
        shutdown: StreamShutdown,
    },
}

/// Specifies which direction(s) of a stream to shut down.
///
/// Used with [`H3Controller::shutdown_stream`] and the internal
/// `shutdown_stream` function to control whether to send a `STOP_SENDING` frame
/// (read direction), and/or a `RESET_STREAM` frame (write direction)
///
/// Note: Despite its name, "shutdown" here refers to signaling the peer about
/// stream termination, not sending a FIN flag. `STOP_SENDING` asks the peer to
/// stop sending data, while `RESET_STREAM` abruptly terminates the write side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamShutdown {
    /// Shut down only the read direction (sends `STOP_SENDING` frame with the
    /// given error code).
    Read { error_code: u64 },
    /// Shut down only the write direction (sends `RESET_STREAM` frame with the
    /// given error code).
    Write { error_code: u64 },
    /// Shut down both directions (sends both `STOP_SENDING` and `RESET_STREAM`
    /// frames).
    Both {
        read_error_code: u64,
        write_error_code: u64,
    },
}

impl StreamShutdown {
    /// Returns the error code for the read direction, if it's shut down.
    fn read_error_code(&self) -> Option<u64> {
        match *self {
            Self::Read { error_code } => Some(error_code),
            Self::Write { .. } => None,
            Self::Both {
                read_error_code, ..
            } => Some(read_error_code),
        }
    }

    /// Returns the error code for the write direction, if it's shut down.
    fn write_error_code(&self) -> Option<u64> {
        match *self {
            Self::Read { .. } => None,
            Self::Write { error_code } => Some(error_code),
            Self::Both {
                write_error_code, ..
            } => Some(write_error_code),
        }
    }
}

/// Sends [`H3Command`]s to an [H3Driver]. The sender is typed and internally
/// wraps instances of `T` in the appropriate `H3Command` variant.
pub struct RequestSender<C, T> {
    sender: UnboundedSender<C>,
    // Required to work around dangling type parameter
    _r: PhantomData<fn() -> T>,
}

impl<C, T: Into<C>> RequestSender<C, T> {
    /// Send a request to the [H3Driver]. This can only fail if the driver is
    /// gone.
    #[inline(always)]
    pub fn send(&self, v: T) -> Result<(), mpsc::error::SendError<C>> {
        self.sender.send(v.into())
    }
}

impl<C, T> Clone for RequestSender<C, T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            _r: Default::default(),
        }
    }
}

/// Interface to communicate with a paired [H3Driver].
///
/// An [H3Controller] receives [`H3Event`]s from its driver, which must be
/// consumed by the application built on top of the driver to react to incoming
/// events. The controller also allows the application to send ad-hoc
/// [`H3Command`]s to the driver, which will be processed when the driver waits
/// for incoming data.
pub struct H3Controller<H: DriverHooks> {
    /// Sends [`H3Command`]s to the [H3Driver], like [`QuicCommand`]s or
    /// outbound HTTP requests.
    cmd_sender: UnboundedSender<H::Command>,
    /// Receives [`H3Event`]s from the [H3Driver]. Can be extracted and
    /// used independently of the [H3Controller].
    h3_event_recv: Option<UnboundedReceiver<H::Event>>,
}

impl<H: DriverHooks> H3Controller<H> {
    /// Gets a mut reference to the [`H3Event`] receiver for the paired
    /// [H3Driver].
    pub fn event_receiver_mut(&mut self) -> &mut UnboundedReceiver<H::Event> {
        self.h3_event_recv
            .as_mut()
            .expect("No event receiver on H3Controller")
    }

    /// Takes the [`H3Event`] receiver for the paired [H3Driver].
    pub fn take_event_receiver(&mut self) -> UnboundedReceiver<H::Event> {
        self.h3_event_recv
            .take()
            .expect("No event receiver on H3Controller")
    }

    /// Creates a [`QuicCommand`] sender for the paired [H3Driver].
    pub fn cmd_sender(&self) -> RequestSender<H::Command, QuicCommand> {
        RequestSender {
            sender: self.cmd_sender.clone(),
            _r: Default::default(),
        }
    }

    /// Sends a GOAWAY frame to initiate a graceful connection shutdown.
    pub fn send_goaway(&self) {
        let _ = self.cmd_sender.send(H3Command::GoAway.into());
    }

    /// Creates an [`H3Command`] sender for the paired [H3Driver].
    pub fn h3_cmd_sender(&self) -> RequestSender<H::Command, H3Command> {
        RequestSender {
            sender: self.cmd_sender.clone(),
            _r: Default::default(),
        }
    }

    /// Shuts down a stream in the specified direction(s) and removes it from
    /// local state.
    ///
    /// This removes the stream from local state and sends a `RESET_STREAM`
    /// frame (for write direction) and/or a `STOP_SENDING` frame (for read
    /// direction) to the peer, depending on the [`StreamShutdown`] variant.
    pub fn shutdown_stream(&self, stream_id: u64, shutdown: StreamShutdown) {
        let _ = self.cmd_sender.send(
            H3Command::ShutdownStream {
                stream_id,
                shutdown,
            }
            .into(),
        );
    }
}
