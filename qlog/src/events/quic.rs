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

use serde::de;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;

use std::fmt;
use std::ops::RangeInclusive;

use super::ExData;
use crate::HexSlice;

use crate::events::ApplicationError;
use crate::events::ConnectionClosedEventError;
use crate::events::ConnectionClosedFrameError;
use crate::events::DataRecipient;
use crate::events::IpAddressPort;
use crate::events::RawInfo;
use crate::events::Token;
use crate::events::TupleEndpointInfo;
use crate::Bytes;
use crate::StatelessResetToken;

/// A single ACK range with inclusive start and end packet numbers.
///
/// Serializes as a 1-element JSON array `[n]` when `start == end`, and as a
/// 2-element JSON array `[start, end]` otherwise. Both forms are accepted
/// during deserialization.
///
/// *Note*, the draft-ietf-quic-qlog-quic-events-12 specifies that the
/// range is a closed interval, i.e., `range.end` is part of the range.
#[derive(Clone, PartialEq, Debug, Copy)]
pub struct AckRange {
    /// The first packet number in the range (inclusive).
    pub start: u64,
    /// The last packet number in the range (inclusive).
    pub end: u64,
}

impl AckRange {
    /// Creates a new `AckRange` spanning `[start, end]` (both inclusive).
    pub fn new(start: u64, end: u64) -> Self {
        AckRange { start, end }
    }

    pub fn as_range_inclusive(&self) -> RangeInclusive<u64> {
        self.start..=self.end
    }
}

impl fmt::Display for AckRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for AckRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.start == self.end {
            [self.start].serialize(s)
        } else {
            [self.start, self.end].serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for AckRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<u64>::deserialize(d)?;
        match v.as_slice() {
            [x] => Ok(AckRange::new(*x, *x)),
            [a, b] => Ok(AckRange::new(*a, *b)),
            _ => Err(de::Error::custom("ack range must have 1 or 2 elements")),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum PacketType {
    Initial,
    Handshake,

    #[serde(rename = "0RTT")]
    ZeroRtt,

    #[serde(rename = "1RTT")]
    OneRtt,

    Retry,
    VersionNegotiation,
    StatelessReset,
    #[default]
    Unknown,
}

/// A QUIC version, as its 32-bit wire value and a label.
#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct QuicVersion {
    pub value: Option<Bytes>,
    pub name: Option<QuicVersionName>,
}

impl From<u32> for QuicVersion {
    /// Logs `version` as 8 hex digits, labelled if it is a known version.
    fn from(version: u32) -> Self {
        let name = match version {
            0 => Some(QuicVersionName::VersionNegotiation),
            0x00000001 => Some(QuicVersionName::V1),
            0x6b3343cf => Some(QuicVersionName::V2),
            v if v & 0x0f0f0f0f == 0x0a0a0a0a => Some(QuicVersionName::Reserved),
            _ => None,
        };

        QuicVersion {
            value: Some(format!("{version:08x}")),
            name,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum QuicVersionName {
    VersionNegotiation,
    V1,
    V2,
    Reserved,
    #[serde(untagged)]
    Other(String),
}

#[serde_with::skip_serializing_none]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug, Default)]
pub struct PacketHeader {
    pub packet_type: PacketType,
    pub packet_type_value: Option<u64>,
    pub spin_bit: Option<bool>,
    pub key_phase: Option<u64>,
    pub key_phase_bit: Option<bool>,
    pub packet_number_length: Option<u8>,
    pub packet_number: Option<u64>,

    pub token: Option<Box<Token>>,

    pub version: Option<QuicVersion>,

    pub scil: Option<u8>,
    pub dcil: Option<u8>,
    pub scid: Option<Bytes>,
    pub dcid: Option<Bytes>,
}

impl PacketHeader {
    #[allow(clippy::too_many_arguments)]
    /// Creates a new PacketHeader.
    pub fn new(
        packet_type: PacketType, packet_number: Option<u64>,
        token: Option<Box<Token>>, version: Option<u32>, scid: Option<&[u8]>,
        dcid: Option<&[u8]>,
    ) -> Self {
        let (scil, scid) = match scid {
            Some(cid) => (
                Some(cid.len() as u8),
                Some(format!("{}", HexSlice::new(&cid))),
            ),

            None => (None, None),
        };

        let (dcil, dcid) = match dcid {
            Some(cid) => (
                Some(cid.len() as u8),
                Some(format!("{}", HexSlice::new(&cid))),
            ),

            None => (None, None),
        };

        let version = version.map(QuicVersion::from);

        PacketHeader {
            packet_type,
            packet_number,
            token,
            version,
            scil,
            dcil,
            scid,
            dcid,
            ..Default::default()
        }
    }

    /// Creates a new PacketHeader.
    ///
    /// Once a QUIC connection has formed, version, dcid and scid are stable, so
    /// there are space benefits to not logging them in every packet, especially
    /// PacketType::OneRtt.
    pub fn with_type(
        ty: PacketType, packet_number: Option<u64>, version: Option<u32>,
        scid: Option<&[u8]>, dcid: Option<&[u8]>,
    ) -> Self {
        match ty {
            PacketType::OneRtt =>
                PacketHeader::new(ty, packet_number, None, None, None, None),

            _ => PacketHeader::new(ty, packet_number, None, version, scid, dcid),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PacketNumberSpace {
    Initial,
    Handshake,
    ApplicationData,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum StreamSide {
    Sending,
    Receiving,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum StreamType {
    Unidirectional,
    Bidirectional,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum StreamTrigger {
    Local,
    Remote,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum StreamState {
    Idle,
    Open,
    Closed,

    HalfClosedLocal,
    HalfClosedRemote,
    Ready,
    Send,
    DataSent,
    ResetSent,
    Receive,
    SizeKnown,
    DataRead,
    ResetRead,
    DataReceived,
    ResetReceived,
    Destroyed,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ErrorSpace {
    Transport,
    Application,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum TransportError {
    NoError,
    InternalError,
    ConnectionRefused,
    FlowControlError,
    StreamLimitError,
    StreamStateError,
    FinalSizeError,
    FrameEncodingError,
    TransportParameterError,
    ConnectionIdLimitError,
    ProtocolViolation,
    InvalidToken,
    ApplicationError,
    CryptoBufferExceeded,
    KeyUpdateError,
    AeadLimitReached,
    NoViablePath,
    VersionNegotiationError,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum QuicEventType {
    ServerListening,
    ConnectionStarted,
    ConnectionClosed,
    SpinBitUpdated,
    ConnectionStateUpdated,
    TupleAssigned,
    MtuUpdated,

    VersionInformation,
    ParametersSet,
    ParametersRestored,
    PacketSent,
    PacketReceived,
    PacketDropped,
    PacketBuffered,
    PacketsAcked,
    UdpDatagramsSent,
    UdpDatagramsReceived,
    UdpDatagramDropped,
    StreamStateUpdated,
    FramesCreated,
    FramesParsed,
    StreamDataMoved,
    DatagramDataMoved,
    DatagramDropped,
    ConnectionDataBlockedUpdated,
    StreamDataBlockedUpdated,
    DatagramDataBlockedUpdated,
    TupleValidationUpdated,
    MigrationStateUpdated,
    TimerUpdated,

    KeyUpdated,
    KeyDiscarded,

    RecoveryParametersSet,
    RecoveryMetricsUpdated,
    CongestionStateUpdated,
    PacketLost,
    MarkedForRetransmit,
    EcnStateUpdated,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum TransportInitiator {
    Local,
    Remote,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Attempted,
    PeerValidated,
    HandshakeStarted,
    EarlyWrite,
    HandshakeComplete,
    HandshakeConfirmed,
    Closing,
    Draining,
    Closed,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionClosedTrigger {
    IdleTimeout,
    Application,
    Error,
    VersionMismatch,
    StatelessReset,
    Aborted,
    Unspecified,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ServerListening {
    pub address_v4: Option<IpAddressPort>,
    pub address_v6: Option<IpAddressPort>,

    pub retry_required: Option<bool>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ConnectionStarted {
    pub local: TupleEndpointInfo,
    pub remote: TupleEndpointInfo,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ConnectionClosed {
    pub initiator: Option<TransportInitiator>,

    pub connection_error: Option<ConnectionClosedEventError>,
    pub application_error: Option<ApplicationError>,
    pub error_code: Option<u64>,
    pub internal_code: Option<u64>,

    pub reason: Option<String>,

    pub trigger: Option<ConnectionClosedTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SpinBitUpdated {
    pub state: bool,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ConnectionStateUpdated {
    pub old: Option<ConnectionState>,
    pub new: ConnectionState,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TupleAssigned {
    pub tuple_id: String,
    pub tuple_remote: Option<TupleEndpointInfo>,
    pub tuple_local: Option<TupleEndpointInfo>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct MtuUpdated {
    pub old: Option<u32>,
    pub new: u32,
    pub done: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PacketSentTrigger {
    RetransmitReordered,
    RetransmitTimeout,
    PtoProbe,
    RetransmitCrypto,
    CcBandwidthProbe,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PacketReceivedTrigger {
    KeysAvailable,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PacketDroppedTrigger {
    InternalError,
    Rejected,
    Unsupported,
    Invalid,
    Duplicate,
    ConnectionUnknown,
    DecryptionFailure,
    KeysUnavailable,
    General,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PacketBufferedTrigger {
    Backpressure,
    KeysUnavailable,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuicFrameTypeName {
    Padding,
    Ping,
    Ack,
    ResetStream,
    StopSending,
    Crypto,
    NewToken,
    Stream,
    MaxData,
    MaxStreamData,
    MaxStreams,
    DataBlocked,
    StreamDataBlocked,
    StreamsBlocked,
    NewConnectionId,
    RetireConnectionId,
    PathChallenge,
    PathResponse,
    ConnectionClose,
    ApplicationClose,
    HandshakeDone,
    #[default]
    Unknown,
    Datagram,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "frame_type")]
#[serde(rename_all = "snake_case")]
// Strictly, the qlog spec says that all these frame types have a frame_type
// field. But instead of making that a rust object property, just use serde to
// ensure it goes out on the wire. This means that deserialization of frames
// also works automatically.
pub enum QuicFrame {
    Padding {
        raw: Option<Box<RawInfo>>,
    },

    Ping {
        raw: Option<Box<RawInfo>>,
    },

    Ack {
        ack_delay: Option<f32>,
        acked_ranges: Option<Vec<AckRange>>,

        ect1: Option<u64>,
        ect0: Option<u64>,
        ce: Option<u64>,

        raw: Option<Box<RawInfo>>,
    },

    ResetStream {
        stream_id: u64,
        error: ApplicationError,
        error_code: Option<u64>,
        final_size: u64,

        raw: Option<Box<RawInfo>>,
    },

    ResetStreamAt {
        stream_id: u64,
        error: ApplicationError,
        error_code: Option<u64>,
        final_size: u64,
        reliable_size: u64,

        raw: Option<Box<RawInfo>>,
    },

    StopSending {
        stream_id: u64,
        error: ApplicationError,
        error_code: Option<u64>,

        raw: Option<Box<RawInfo>>,
    },

    Crypto {
        offset: u64,
        raw: Option<Box<RawInfo>>,
    },

    NewToken {
        token: Token,
        raw: Option<Box<RawInfo>>,
    },

    Stream {
        stream_id: u64,
        offset: Option<u64>,
        fin: Option<bool>,

        raw: Option<Box<RawInfo>>,
    },

    MaxData {
        maximum: u64,
        raw: Option<Box<RawInfo>>,
    },

    MaxStreamData {
        stream_id: u64,
        maximum: u64,
        raw: Option<Box<RawInfo>>,
    },

    MaxStreams {
        stream_type: StreamType,
        maximum: u64,
        raw: Option<Box<RawInfo>>,
    },

    DataBlocked {
        limit: u64,
        raw: Option<Box<RawInfo>>,
    },

    StreamDataBlocked {
        stream_id: u64,
        limit: u64,
        raw: Option<Box<RawInfo>>,
    },

    StreamsBlocked {
        stream_type: StreamType,
        limit: u64,
        raw: Option<Box<RawInfo>>,
    },

    NewConnectionId {
        sequence_number: u64,
        retire_prior_to: u64,
        connection_id_length: Option<u8>,
        connection_id: Bytes,
        stateless_reset_token: Option<StatelessResetToken>,
        raw: Option<Box<RawInfo>>,
    },

    RetireConnectionId {
        sequence_number: u64,
        raw: Option<Box<RawInfo>>,
    },

    PathChallenge {
        data: Option<Bytes>,
        raw: Option<Box<RawInfo>>,
    },

    PathResponse {
        data: Option<Bytes>,
        raw: Option<Box<RawInfo>>,
    },

    ConnectionClose {
        error_space: Option<ErrorSpace>,
        error: Option<ConnectionClosedFrameError>,
        error_code: Option<u64>,
        reason: Option<String>,
        reason_bytes: Option<Bytes>,

        trigger_frame_type: Option<String>,
        trigger_frame_type_value: Option<u64>,
    },

    HandshakeDone {
        raw: Option<Box<RawInfo>>,
    },

    Unknown {
        frame_type_value: Option<u64>,
        raw: Option<Box<RawInfo>>,
    },

    Datagram {
        raw: Option<Box<RawInfo>>,
    },
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PreferredAddress {
    pub address_v4: Option<IpAddressPort>,
    pub address_v6: Option<IpAddressPort>,

    pub connection_id: Bytes,
    pub stateless_reset_token: StatelessResetToken,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct QuicVersionInformation {
    pub server_versions: Option<Vec<QuicVersion>>,
    pub client_versions: Option<Vec<QuicVersion>>,
    pub chosen_version: Option<QuicVersion>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ParametersSet {
    pub initiator: TransportInitiator,

    pub original_destination_connection_id: Option<Bytes>,
    pub initial_source_connection_id: Option<Bytes>,
    pub retry_source_connection_id: Option<Bytes>,
    pub stateless_reset_token: Option<StatelessResetToken>,
    pub disable_active_migration: Option<bool>,

    pub max_idle_timeout: Option<u64>,
    pub max_udp_payload_size: Option<u64>,
    pub ack_delay_exponent: Option<u64>,
    pub max_ack_delay: Option<u64>,
    pub active_connection_id_limit: Option<u64>,

    pub initial_max_data: Option<u64>,
    pub initial_max_stream_data_bidi_local: Option<u64>,
    pub initial_max_stream_data_bidi_remote: Option<u64>,
    pub initial_max_stream_data_uni: Option<u64>,
    pub initial_max_streams_bidi: Option<u64>,
    pub initial_max_streams_uni: Option<u64>,

    pub preferred_address: Option<PreferredAddress>,

    pub unknown_parameters: Vec<UnknownTransportParameter>,

    pub max_datagram_frame_size: Option<u64>,
    pub grease_quic_bit: Option<bool>,
    pub version_information: Option<VersionInformationParameter>,
    pub reset_stream_at: Option<bool>,
}

/// The version_information transport parameter (RFC 9368).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VersionInformationParameter {
    pub chosen_version: QuicVersion,
    pub available_versions: Vec<QuicVersion>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct UnknownTransportParameter {
    pub id: u64,
    pub value: Bytes,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ParametersRestored {
    pub disable_active_migration: Option<bool>,

    pub max_idle_timeout: Option<u64>,
    pub max_udp_payload_size: Option<u64>,
    pub active_connection_id_limit: Option<u64>,

    pub initial_max_data: Option<u64>,
    pub initial_max_stream_data_bidi_local: Option<u64>,
    pub initial_max_stream_data_bidi_remote: Option<u64>,
    pub initial_max_stream_data_uni: Option<u64>,
    pub initial_max_streams_bidi: Option<u64>,
    pub initial_max_streams_uni: Option<u64>,

    pub max_datagram_frame_size: Option<u64>,
    pub grease_quic_bit: Option<bool>,
    pub reset_stream_at: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum Ecn {
    #[serde(rename = "Not-ECT")]
    NotEct,
    #[serde(rename = "ECT(1)")]
    Ect1,
    #[serde(rename = "ECT(0)")]
    Ect0,
    #[serde(rename = "CE")]
    CE,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct UdpDatagramsReceived {
    pub count: Option<u16>,
    pub raw: Option<Vec<RawInfo>>,
    pub ecn: Option<Vec<Ecn>>,
    pub datagram_payload_checksums: Option<Vec<u32>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct UdpDatagramsSent {
    pub count: Option<u16>,
    pub raw: Option<Vec<RawInfo>>,
    pub ecn: Option<Vec<Ecn>>,
    pub datagram_payload_checksums: Option<Vec<u32>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct UdpDatagramDropped {
    pub raw: Option<RawInfo>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct PacketReceived {
    pub header: PacketHeader,
    // `frames` is defined here in the QLog schema specification. However,
    // our streaming serializer requires serde to put the object at the end,
    // so we define it there and depend on serde's preserve_order feature.
    pub stateless_reset_token: Option<Box<StatelessResetToken>>,

    pub supported_versions: Option<Vec<QuicVersion>>,

    pub raw: Option<RawInfo>,
    pub datagram_payload_checksum: Option<u32>,
    pub tuple: Option<String>,

    pub trigger: Option<PacketReceivedTrigger>,

    pub frames: Option<Vec<QuicFrame>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct PacketSent {
    pub header: PacketHeader,
    // `frames` is defined here in the QLog schema specification. However,
    // our streaming serializer requires serde to put the object at the end,
    // so we define it there and depend on serde's preserve_order feature.
    pub stateless_reset_token: Option<Box<StatelessResetToken>>,

    pub supported_versions: Option<Vec<QuicVersion>>,

    pub raw: Option<RawInfo>,
    pub datagram_payload_checksum: Option<u32>,
    pub is_mtu_probe_packet: Option<bool>,
    pub tuple: Option<String>,

    pub trigger: Option<PacketSentTrigger>,

    pub send_at_time: Option<f64>,

    pub frames: Option<Vec<QuicFrame>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct PacketDropped {
    pub header: Option<PacketHeader>,

    pub raw: Option<RawInfo>,
    pub datagram_payload_checksum: Option<u32>,

    pub details: Option<ExData>,
    pub tuple: Option<String>,

    pub trigger: Option<PacketDroppedTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct PacketBuffered {
    pub header: Option<PacketHeader>,

    pub raw: Option<RawInfo>,
    pub datagram_payload_checksum: Option<u32>,
    pub tuple: Option<String>,

    pub trigger: Option<PacketBufferedTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct PacketsAcked {
    pub packet_number_space: Option<PacketNumberSpace>,
    pub packet_numbers: Option<Vec<u64>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct StreamStateUpdated {
    pub stream_id: u64,
    pub stream_type: Option<StreamType>,

    pub old: Option<StreamState>,
    pub new: StreamState,
    pub stream_side: StreamSide,

    pub trigger: Option<StreamTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct FramesCreated {
    pub frames: Vec<QuicFrame>,

    pub packet_numbers: Option<Vec<u64>>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct FramesParsed {
    pub frames: Vec<QuicFrame>,

    pub packet_numbers: Option<Vec<u64>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum DataMovedAdditionalInfo {
    FinSet,
    StreamReset,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct StreamDataMoved {
    pub stream_id: Option<u64>,
    pub offset: Option<u64>,
    pub from: Option<DataRecipient>,
    pub to: Option<DataRecipient>,
    pub additional_info: Option<DataMovedAdditionalInfo>,
    pub raw: Option<RawInfo>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DatagramDataMoved {
    pub from: Option<DataRecipient>,
    pub to: Option<DataRecipient>,
    pub raw: Option<RawInfo>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum DatagramDroppedDirection {
    Sending,
    Receiving,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum DatagramDroppedTrigger {
    BufferFull,
    TooLarge,
    #[serde(untagged)]
    Other(String),
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DatagramDropped {
    pub direction: Option<DatagramDroppedDirection>,
    pub raw: Option<RawInfo>,
    pub trigger: Option<DatagramDroppedTrigger>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockedState {
    Blocked,
    Unblocked,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum BlockedReason {
    Scheduling,
    Pacing,
    AmplificationProtection,
    CongestionControl,
    ConnectionFlowControl,
    StreamFlowControl,
    StreamId,
    Application,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct ConnectionDataBlockedUpdated {
    pub old: Option<BlockedState>,
    pub new: BlockedState,
    pub reason: Option<BlockedReason>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct StreamDataBlockedUpdated {
    pub old: Option<BlockedState>,
    pub new: BlockedState,
    pub stream_id: u64,
    pub reason: Option<BlockedReason>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DatagramDataBlockedUpdated {
    pub old: Option<BlockedState>,
    pub new: BlockedState,
    pub reason: Option<BlockedReason>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum TupleValidationState {
    Started,
    Succeeded,
    Failed,
    Abandoned,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TupleValidationUpdated {
    pub old: Option<TupleValidationState>,
    pub new: TupleValidationState,

    pub tuple: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum MigrationState {
    MigrationStarted,
    MigrationAbandoned,
    MigrationComplete,
    #[default]
    Unknown,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct MigrationStateUpdated {
    pub old: Option<MigrationState>,
    pub new: MigrationState,

    pub tuple: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum CongestionStateUpdatedTrigger {
    PersistentCongestion,
    Ecn,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimerType {
    Ack,
    Pto,
    LossTimeout,
    PathValidation,
    HandshakeTimeout,
    IdleTimeout,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum PacketLostTrigger {
    ReorderingThreshold,
    TimeThreshold,
    PtoExpired,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimerEventType {
    Set,
    Expired,
    Cancelled,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(untagged)]
pub enum ReorderingThreshold {
    Packets(u16),
    Disabled(ReorderingThresholdDisabled),
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ReorderingThresholdDisabled {
    Disabled,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct RecoveryParametersSet {
    pub reordering_threshold: Option<ReorderingThreshold>,
    pub time_threshold: Option<f32>,
    pub timer_granularity: Option<u16>,
    pub initial_rtt: Option<f32>,

    pub max_datagram_size: Option<u32>,
    pub initial_congestion_window: Option<u64>,
    pub minimum_congestion_window: Option<u32>,
    pub loss_reduction_factor: Option<f32>,
    pub persistent_congestion_threshold: Option<u16>,

    pub congestion_controller: Option<String>,
    pub congestion_controller_parameters: Option<ExData>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct RecoveryMetricsUpdated {
    /// Extension data for non-standard fields. `flatten` causes these fields to
    /// be serialized into the `data` field of a qlog event. On deserialize,
    /// unknown fields are collected into `ex_data`.
    #[serde(flatten)]
    pub ex_data: ExData,

    pub min_rtt: Option<f32>,
    pub smoothed_rtt: Option<f32>,
    pub latest_rtt: Option<f32>,
    pub rtt_variance: Option<f32>,

    pub pto_count: Option<u16>,

    pub congestion_window: Option<u64>,
    pub bytes_in_flight: Option<u64>,

    pub ssthresh: Option<u64>,

    // qlog defined
    pub packets_in_flight: Option<u64>,

    pub pacing_rate: Option<u64>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct CongestionStateUpdated {
    pub old: Option<String>,
    pub new: String,

    pub trigger: Option<CongestionStateUpdatedTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TimerUpdated {
    pub timer_type: Option<TimerType>,
    pub timer_id: Option<u64>,
    pub packet_number_space: Option<PacketNumberSpace>,
    pub event_type: TimerEventType,
    pub delta: Option<f32>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct PacketLost {
    pub header: Option<PacketHeader>,

    pub frames: Option<Vec<QuicFrame>>,
    pub is_mtu_probe_packet: Option<bool>,
    pub tuple: Option<String>,

    pub trigger: Option<PacketLostTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct MarkedForRetransmit {
    pub frames: Vec<QuicFrame>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum EcnState {
    Testing,
    #[default]
    Unknown,
    Failed,
    Capable,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct EcnStateUpdated {
    pub old: Option<EcnState>,
    pub new: EcnState,
    pub trigger: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeyType {
    ServerInitialSecret,
    ClientInitialSecret,

    ServerHandshakeSecret,
    ClientHandshakeSecret,

    #[serde(rename = "server_0rtt_secret")]
    Server0RttSecret,
    #[serde(rename = "client_0rtt_secret")]
    Client0RttSecret,
    #[serde(rename = "server_1rtt_secret")]
    Server1RttSecret,
    #[serde(rename = "client_1rtt_secret")]
    Client1RttSecret,
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum KeyUpdateOrRetiredTrigger {
    Tls,
    RemoteUpdate,
    LocalUpdate,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct KeyUpdated {
    pub key_type: KeyType,

    pub old: Option<Bytes>,
    pub new: Option<Bytes>,

    pub key_phase: Option<u64>,

    pub trigger: Option<KeyUpdateOrRetiredTrigger>,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct KeyDiscarded {
    pub key_type: KeyType,
    pub key: Option<Bytes>,

    pub key_phase: Option<u64>,

    pub trigger: Option<KeyUpdateOrRetiredTrigger>,
}
