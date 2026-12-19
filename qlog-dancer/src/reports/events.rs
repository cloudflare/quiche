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

use qlog::events::http3::Http3Frame;
use qlog::events::quic::QuicFrame;
use qlog::events::EventData;
use tabled::Table;
use tabled::Tabled;

use crate::category_and_type_from_event;
use crate::category_and_type_from_name;
use crate::EventRef;

macro_rules! printy {
    ($k:expr, $value:expr, $s:expr) => {{
        $s += &format!("{}={}, ", $k, $value);
    }};
}

macro_rules! printyo {
    ($k:expr, $value:expr, $s:expr) => {{
        if let Some(v) = $value {
            $s += &format!("{}={}, ", $k, v);
        }
    }};
}

macro_rules! printy_json {
    ($k:expr, $value:expr, $s:expr) => {{
        $s += &format!(
            "{}={}, ",
            $k,
            &serde_json::to_string(&$value).unwrap().replace("\"", "")
        );
    }};
}

macro_rules! printyo_json {
    ($k:expr, $value:expr, $s:expr) => {{
        if let Some(v) = $value {
            $s += &format!(
                "{}={}, ",
                $k,
                &serde_json::to_string(&v).unwrap().replace("\"", "")
            );
        }
    }};
}

#[derive(Debug, Default, Tabled)]
struct PrintableEvent {
    pub time: f64,
    pub category: String,
    #[tabled(rename = "Type")]
    pub ty: String,
    pub details: String,
}

pub fn frames_to_string(frames: &[QuicFrame]) -> String {
    let mut s = String::new();
    for f in frames {
        match f {
            QuicFrame::Padding { raw, .. } => {
                s += &format!(" PADDING {{raw={raw:?}}}");
            },
            QuicFrame::Ping { .. } => {
                s += " PING";
            },
            QuicFrame::Ack { acked_ranges, .. } => {
                s += " ACK {";
                if let Some(acked_ranges) = acked_ranges {
                    for range in acked_ranges {
                        s += &format!("{}, ", range);
                    }
                }
                s += "}";
            },
            QuicFrame::ResetStream { stream_id, error, error_code, final_size, .. } => {
                s += &format!(" RESET_STREAM {{id={stream_id}, error={error:?}, error_code={error_code:?}, final_size={final_size}}}");
            },
            QuicFrame::StopSending { stream_id, error, error_code, ..} => {
                s += &format!(" STOP_SENDING {{id={stream_id}, error={error:?}, error_code={error_code:?}}}");
            },
            QuicFrame::Crypto { offset, raw } => {
                s += &format!(" CRYPTO {{off={offset}, raw={raw:?}}}");
            },
            QuicFrame::NewToken { token , ..} => {
               s += " NEW_TOKEN ";
               if let Some(ty) = &token.ty {
                    s += &format!("{{ty={ty:?}}}");
               }
            },
            QuicFrame::Stream { stream_id, offset, fin, raw } => {
                s += &format!(" STREAM {{id={stream_id}, off={offset:?}, raw={raw:?}");
                if let Some(f) = fin {
                    s += &format!(", fin={f}")
                }
                s += "}";
            },
            QuicFrame::MaxData { maximum, .. } => {
                s += &format!(" MAX_DATA {{max={maximum}}}");
            },
            QuicFrame::MaxStreamData { stream_id, maximum, .. } => {
                s += &format!(" MAX_STREAM_DATA {{id={stream_id}, max={maximum}}}");
            },
            QuicFrame::MaxStreams { stream_type, maximum, .. } => {
                s += &format!(" MAX_STREAMS {{ty={stream_type:?}, max={maximum}}}");
            },
            QuicFrame::DataBlocked { limit, .. } => {
                s += &format!(" DATA_BLOCKED {{limit={limit}}}");
            },
            QuicFrame::StreamDataBlocked { stream_id, limit, .. } => {
                s += &format!(" STREAM_DATA_BLOCKED {{id={stream_id}, limit={limit}}}");
            },
            QuicFrame::StreamsBlocked { stream_type, limit , ..} => {
                s += &format!(" STREAMS_BLOCKED {{ty={stream_type:?}, limit={limit}}}");
            },
            QuicFrame::NewConnectionId { /*sequence_number, retire_prior_to, connection_id_length, connection_id, stateless_reset_token*/ .. } => {
                s += " NEW_CONNECTION_ID {{todo='todo'}}";
            },
            QuicFrame::RetireConnectionId { sequence_number , ..} => {
                s += &format!(" RETIRE_CONNECION_ID {{sn={sequence_number}}}");
            },
            QuicFrame::PathChallenge { /*data*/ .. } => {
                s += " PATH_CHALLENGE {{todo='todo'}}";
            },
            QuicFrame::PathResponse { /*data*/ .. } => {
                s += " PATH_RESPONSE {{todo='todo'}}";
            },
            QuicFrame::ConnectionClose { error_space, error_code, reason, .. } => {
               s += " CONNECTION_CLOSE {";
               if let Some(es) = error_space {
                    s += &format!(" ty={es:?},");
               }
               printyo!(" code", error_code, s);
               printyo!(" reason", reason, s);
               s += "}";
            },
            QuicFrame::HandshakeDone { .. } => {
                s += " HANDSHAKE_DONE";
            },
            QuicFrame::Datagram { raw, .. } => {
               s += &format!(" DATAGRAM {{raw={raw:?}}}");
            },
            QuicFrame::Unknown { frame_type_bytes, .. } => {
               s += &format!(" UNKNOWN {{frame_type_bytes={frame_type_bytes:?}}}");
            },
        }
    }

    s
}

fn http_frame_to_string(frame: &Http3Frame) -> String {
    let mut s = String::new();

    match frame {
        Http3Frame::Data { raw } =>{
            s += " DATA";
            if let Some(r) = raw {
                printyo!("len", r.length, s);
            }
        },
        Http3Frame::Headers { headers, .. } => {
            s += " HEADERS {";

            for header in headers {
                let name = header.name.as_deref().unwrap_or("<binary>");
                let value = header.value.as_deref().unwrap_or("<binary>");
                s += &format!("{}: {}, ", name, value);
            }

            s += "}";
        },
        Http3Frame::CancelPush { push_id , ..} => {
            s += &format!(" CANCEL_PUSH {{id={push_id}}}");
        },
        Http3Frame::Settings { /* settings */ ..} => {
            s += " SETTINGS {{todo}}";
        }
        Http3Frame::PushPromise { /*push_id, headers */ ..} => {
            s += " PUSH_PROMISE {{todo}}";
        }
        Http3Frame::Goaway { id , ..} => {
            s += &format!(" GOAWAY {{id={id}}}");
        }
        Http3Frame::MaxPushId { push_id , ..} => {
            s += &format!(" MAX_PUSH_ID {{id={push_id}}}");
        }
        Http3Frame::PriorityUpdate { /*target_stream_type, prioritized_element_id, priority_field_value*/ .. } => {
            s += " PRIORITY_UPDATE {{todo}}";
        },
        Http3Frame::Reserved { /*length*/ .. } => {
            s += " GREASE {{todo}}";
        },
        Http3Frame::Unknown { frame_type_bytes, .. } => {
            s += &format!(" UNKNOWN {{ty={frame_type_bytes}}}");
        }
    }

    s
}

pub fn sqlog_event_list(
    events: &[qlog::reader::Event],
) -> tabled::builder::Builder {
    event_list(events.iter().map(EventRef::from))
}

pub fn qlog_event_list(
    raw: &crate::RawLogEvents,
) -> Option<tabled::builder::Builder> {
    match raw {
        crate::RawLogEvents::QlogJson { events } =>
            Some(event_list(events.iter().map(EventRef::Qlog))),
        crate::RawLogEvents::QlogJsonSeq { events } =>
            Some(sqlog_event_list(events)),
        crate::RawLogEvents::Netlog => None,
    }
}

fn event_list<'a>(
    events: impl Iterator<Item = EventRef<'a>>,
) -> tabled::builder::Builder {
    let mut pp = vec![];

    for event in events {
        match event {
            EventRef::Qlog(ev) => {
                let (cat, ty) = category_and_type_from_event(ev);

                let mut p = PrintableEvent {
                    time: ev.time,
                    ty,
                    category: cat,
                    ..Default::default()
                };

                match &ev.data {
                    EventData::QuicConnectionStarted(v) => {
                        printyo!("local_ip_v4", &v.local.ip_v4, p.details);
                        printyo!("local_port_v4", &v.local.port_v4, p.details);
                        printyo!("local_ip_v6", &v.local.ip_v6, p.details);
                        printyo!("local_port_v6", &v.local.port_v6, p.details);
                        printy!(
                            "local_cids",
                            format!("{:?}", &v.local.connection_ids),
                            p.details
                        );
                        printyo!("remote_ip_v4", &v.remote.ip_v4, p.details);
                        printyo!("remote_port_v4", &v.remote.port_v4, p.details);
                        printyo!("remote_ip_v6", &v.remote.ip_v6, p.details);
                        printyo!("remote_port_v6", &v.remote.port_v6, p.details);
                        printy!(
                            "remote_cid",
                            format!("{:?}", &v.local.connection_ids),
                            p.details
                        );
                    },
                    EventData::QuicConnectionClosed(v) => {
                        printyo_json!("initiator", &v.initiator, p.details);
                        printyo_json!(
                            "connection_code",
                            &v.connection_error,
                            p.details
                        );
                        printyo_json!(
                            "application_error",
                            &v.application_error,
                            p.details
                        );
                        printyo!("internal_code", &v.internal_code, p.details);
                        printyo!("reason", &v.reason, p.details);
                        printyo_json!("trigger", &v.trigger, p.details);
                    },
                    EventData::QuicParametersSet(v) => {
                        printyo_json!("initiator", &v.initiator, p.details);
                        printyo!(
                            "resumption_allowed",
                            &v.resumption_allowed,
                            p.details
                        );
                        printyo!(
                            "early_data_enabled",
                            &v.early_data_enabled,
                            p.details
                        );
                        printyo!("tls_cipher", &v.tls_cipher, p.details);
                        printyo!(
                            "odcid",
                            &v.original_destination_connection_id,
                            p.details
                        );
                        printyo!(
                            "initial_scid",
                            &v.initial_source_connection_id,
                            p.details
                        );
                        printyo!(
                            "retry_scid",
                            &v.retry_source_connection_id,
                            p.details
                        );
                        printyo!(
                            "stateless_reset_token",
                            &v.stateless_reset_token,
                            p.details
                        );
                        printyo!(
                            "disable_active_migration",
                            &v.disable_active_migration,
                            p.details
                        );
                        printyo!(
                            "max_idle_timeout",
                            &v.max_idle_timeout,
                            p.details
                        );
                        printyo!(
                            "max_udp_payload_size",
                            &v.max_udp_payload_size,
                            p.details
                        );
                        printyo!("max_ack_delay", &v.max_ack_delay, p.details);
                        printyo!(
                            "active_connection_id_limit",
                            &v.active_connection_id_limit,
                            p.details
                        );
                        printyo!(
                            "initial_max_data",
                            &v.initial_max_data,
                            p.details
                        );
                        printyo!(
                            "initial_max_stream_data_bidi_local",
                            &v.initial_max_stream_data_bidi_local,
                            p.details
                        );
                        printyo!(
                            "initial_max_stream_data_bidi_remote",
                            &v.initial_max_stream_data_bidi_remote,
                            p.details
                        );
                        printyo!(
                            "initial_max_stream_data_uni",
                            &v.initial_max_stream_data_uni,
                            p.details
                        );
                        printyo!(
                            "initial_max_streams_bidi",
                            &v.initial_max_streams_bidi,
                            p.details
                        );
                        printyo!(
                            "initial_max_streams_uni",
                            &v.initial_max_streams_uni,
                            p.details
                        );
                        printyo_json!(
                            "preferred_address",
                            &v.preferred_address,
                            p.details
                        );
                        // TODO: v.unknown_parameters
                    },
                    EventData::QuicPacketSent(v) => {
                        p.details +=
                            &serde_json::to_string(&v.header.packet_type)
                                .unwrap()
                                .replace("\"", "");
                        printyo!(" pn", v.header.packet_number, p.details);

                        if let Some(frames) = &v.frames {
                            p.details += &frames_to_string(frames);
                        }
                    },
                    EventData::QuicPacketReceived(v) => {
                        p.details +=
                            &serde_json::to_string(&v.header.packet_type)
                                .unwrap()
                                .replace("\"", "");
                        printyo!(" pn", v.header.packet_number, p.details);

                        if let Some(frames) = &v.frames {
                            p.details += &frames_to_string(frames);
                        }
                    },
                    EventData::QuicStreamDataMoved(v) => {
                        printyo!("id", v.stream_id, p.details);
                        printyo!("off", v.offset, p.details);
                        if let Some(raw) = &v.raw {
                            printyo!("len", raw.length, p.details);
                        }
                        printyo_json!("from", &v.from, p.details);
                        printyo_json!("to", &v.to, p.details);
                    },
                    EventData::QuicMetricsUpdated(v) => {
                        printyo!("min_rtt", v.min_rtt, p.details);
                        printyo!("smoothed_rtt", v.smoothed_rtt, p.details);
                        printyo!("latest_rtt", v.latest_rtt, p.details);
                        printyo!("rtt_variance", v.rtt_variance, p.details);
                        printyo!("pto_count", v.pto_count, p.details);
                        printyo!("cwnd", v.congestion_window, p.details);
                        printyo!("bytes_in_flight", v.bytes_in_flight, p.details);
                        printyo!("ssthresh", v.ssthresh, p.details);
                        printyo!(
                            "packets_in_flight",
                            v.packets_in_flight,
                            p.details
                        );
                        printyo!("pacing_rate", v.pacing_rate, p.details);
                    },
                    EventData::Http3StreamTypeSet(ev) => {
                        printy!("id", &ev.stream_id, p.details);
                        printyo_json!("initiator", &ev.initiator, p.details);
                        printy_json!("ty", &ev.stream_type, p.details);
                    },
                    EventData::Http3FrameCreated(v) => {
                        printy!("id", v.stream_id, p.details);
                        printyo!("len", v.length, p.details);
                        p.details += &http_frame_to_string(&v.frame);
                    },
                    EventData::Http3FrameParsed(v) => {
                        printy!("id", v.stream_id, p.details);
                        printyo!("len", v.length, p.details);
                        p.details += &http_frame_to_string(&v.frame);
                    },

                    _ => {
                        p.details += &serde_json::to_string(&ev.data).unwrap();
                    },
                }

                pp.push(p);
            },

            EventRef::Json(ev) => {
                let (cat, ty) = category_and_type_from_name(&ev.name);

                let p = PrintableEvent {
                    time: ev.time,
                    ty,
                    category: cat,
                    details: serde_json::to_string(&ev.data).unwrap(),
                };

                pp.push(p);
            },
        }
    }

    Table::builder(pp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reports::html::event_table_html;
    use crate::RawLogEvents;

    #[test]
    fn qlog_event_list_matches_across_qlog_formats() {
        let event: qlog::events::Event =
            serde_json::from_value(serde_json::json!({
                "time": 1.0,
                "name": "quic:parameters_set",
                "data": { "initial_max_data": 512, "unknown_parameters": [] }
            }))
            .unwrap();
        let contained = RawLogEvents::QlogJson {
            events: vec![event.clone()],
        };
        let sequential = RawLogEvents::QlogJsonSeq {
            events: vec![qlog::reader::Event::Qlog(event)],
        };

        let render = |raw| qlog_event_list(raw).unwrap().build().to_string();
        let table = render(&contained);
        assert!(table.contains("parameters_set"));
        assert_eq!(table, render(&sequential));
        let html = |raw| event_table_html(qlog_event_list(raw).unwrap());
        let rendered = html(&contained);
        assert!(rendered.contains("parameters_set"));
        assert_eq!(rendered, html(&sequential));
        assert!(qlog_event_list(&RawLogEvents::Netlog).is_none());
    }
}
