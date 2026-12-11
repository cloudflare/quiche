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

use foundations::telemetry::log;
use std::borrow::Cow;
use std::fs::File;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use qlog::writer::QlogCompression;

use crate::quic::ConnectionHook;
use crate::result::QuicResult;
use crate::settings::CertificateKind;
use crate::settings::ConnectionParams;
use crate::settings::TlsCertificatePaths;
use crate::socket::SocketCapabilities;

/// Whether `--cfg capture_keylogs` was set at build time. We keep supporting
/// the `capture_keylogs` feature for backward compatibility.
const KEYLOGFILE_ENABLED: bool =
    cfg!(capture_keylogs) || cfg!(feature = "capture_keylogs");

/// Internal representation of the combined configuration for a QUIC connection.
pub(crate) struct Config {
    pub quiche_config: quiche::Config,
    pub disable_client_ip_validation: bool,
    pub qlog_dir: Option<String>,
    pub qlog_compression: QlogCompression,
    pub has_gso: bool,
    #[cfg_attr(not(apple_fast), expect(dead_code))]
    pub has_gro: bool,
    pub pacing_offload: bool,
    pub enable_expensive_packet_count_metrics: bool,
    pub keylog_file: Option<File>,
    pub listen_backlog: usize,
    pub handshake_timeout: Option<Duration>,
    pub has_ippktinfo: bool,
    pub has_ipv6pktinfo: bool,
    pub pool_send_buffer: bool,
    pub connection_hook: Option<Arc<dyn ConnectionHook + Send + Sync + 'static>>,
}

impl AsMut<quiche::Config> for Config {
    fn as_mut(&mut self) -> &mut quiche::Config {
        &mut self.quiche_config
    }
}

impl Config {
    pub(crate) fn new(
        params: &ConnectionParams, socket_capabilities: SocketCapabilities,
    ) -> QuicResult<Self> {
        let quic_settings = &params.settings;
        let keylog_path = match &quic_settings.keylog_file {
            Some(f) => Some(Cow::Borrowed(f.as_ref())),
            None => std::env::var_os("SSLKEYLOGFILE").map(Cow::from),
        };
        let keylog_file = keylog_path.and_then(|path| if KEYLOGFILE_ENABLED {
                File::options().create(true).append(true).open(path)
                    .inspect_err(|e| {
                        log::warn!("failed to open SSLKEYLOGFILE"; "error" => e);
                    })
                    .ok()
            } else {
                log::warn!("SSLKEYLOGFILE is set, but `--cfg capture_keylogs` was not enabled. No keys will be logged.");
                None
            });

        let SocketCapabilities {
            has_gso,
            has_gro,
            has_txtime: pacing_offload,
            has_ippktinfo,
            has_ipv6pktinfo,
            ..
        } = socket_capabilities;

        #[cfg(feature = "gcongestion")]
        let pacing_offload = quic_settings.enable_pacing && pacing_offload;

        Ok(Config {
            quiche_config: make_quiche_config(params, keylog_file.is_some())?,
            disable_client_ip_validation: quic_settings
                .disable_client_ip_validation,
            qlog_dir: quic_settings.qlog_dir.clone(),
            qlog_compression: quic_settings.qlog_compression,
            has_gso,
            has_gro,
            pacing_offload,
            enable_expensive_packet_count_metrics: quic_settings
                .enable_expensive_packet_count_metrics,
            keylog_file,
            listen_backlog: quic_settings.listen_backlog,
            handshake_timeout: quic_settings.handshake_timeout,
            has_ippktinfo,
            has_ipv6pktinfo,
            pool_send_buffer: quic_settings.pool_send_buffer,
            connection_hook: params.hooks.connection_hook.clone(),
        })
    }
}

fn make_quiche_config(
    params: &ConnectionParams, should_log_keys: bool,
) -> QuicResult<quiche::Config> {
    let ssl_ctx_builder = params
        .hooks
        .connection_hook
        .as_ref()
        .zip(params.tls_cert)
        .and_then(|(hook, tls)| hook.create_custom_ssl_context_builder(tls));

    let mut config = if let Some(builder) = ssl_ctx_builder {
        quiche::Config::with_boring_ssl_ctx_builder(
            quiche::PROTOCOL_VERSION,
            builder,
        )?
    } else {
        quiche_config_with_tls(params.tls_cert)?
    };

    let quic_settings = &params.settings;

    let alpns: Vec<&[u8]> =
        quic_settings.alpn.iter().map(Vec::as_slice).collect();
    config.set_application_protos(&alpns).unwrap();

    if let Some(timeout) = quic_settings.max_idle_timeout {
        let ms = timeout
            .as_millis()
            .try_into()
            .map_err(|_| "QuicSettings::max_idle_timeout exceeds u64")?;
        config.set_max_idle_timeout(ms);
    }

    config.enable_dgram(
        quic_settings.enable_dgram,
        quic_settings.dgram_recv_max_queue_len,
        quic_settings.dgram_send_max_queue_len,
    );

    config.set_max_recv_udp_payload_size(quic_settings.max_recv_udp_payload_size);
    config.set_max_send_udp_payload_size(quic_settings.max_send_udp_payload_size);
    config.set_initial_max_data(quic_settings.initial_max_data);
    config.set_initial_max_stream_data_bidi_local(
        quic_settings.initial_max_stream_data_bidi_local,
    );
    config.set_initial_max_stream_data_bidi_remote(
        quic_settings.initial_max_stream_data_bidi_remote,
    );
    config.set_initial_max_stream_data_uni(
        quic_settings.initial_max_stream_data_uni,
    );
    config.set_initial_max_streams_bidi(quic_settings.initial_max_streams_bidi);
    config.set_initial_max_streams_uni(quic_settings.initial_max_streams_uni);
    config.set_disable_active_migration(quic_settings.disable_active_migration);
    config
        .set_active_connection_id_limit(quic_settings.active_connection_id_limit);
    config.set_cc_algorithm_name(quic_settings.cc_algorithm.as_str())?;
    config.set_initial_congestion_window_packets(
        quic_settings.initial_congestion_window_packets,
    );
    config.set_unchecked_congestion_window(
        quic_settings.unchecked_congestion_window,
    );
    config.set_enable_relaxed_loss_threshold(
        quic_settings.enable_relaxed_loss_threshold,
    );
    config.discover_pmtu(quic_settings.discover_path_mtu);
    config.set_pmtud_max_probes(quic_settings.pmtud_max_probes);
    config.enable_hystart(quic_settings.enable_hystart);

    config.enable_pacing(quic_settings.enable_pacing);
    if let Some(max_pacing_rate) = quic_settings.max_pacing_rate {
        config.set_max_pacing_rate(max_pacing_rate);
    }

    if quic_settings.verify_peer {
        config.verify_peer(quic_settings.verify_peer);
    }

    config.set_max_connection_window(quic_settings.max_connection_window);
    config.set_max_stream_window(quic_settings.max_stream_window);
    config.set_enable_send_streams_blocked(
        quic_settings.enable_send_streams_blocked,
    );
    config.grease(quic_settings.grease);
    config.set_max_amplification_factor(quic_settings.max_amplification_factor);
    config.set_max_outstanding_sent_packets(
        quic_settings
            .max_outstanding_sent_packets
            .and_then(NonZeroUsize::new),
    );
    config.set_send_capacity_factor(quic_settings.send_capacity_factor);
    config.set_ack_delay_exponent(quic_settings.ack_delay_exponent);
    config.set_max_ack_delay(quic_settings.max_ack_delay);
    config.set_path_challenge_recv_max_queue_len(
        quic_settings.max_path_challenge_recv_queue_len,
    );
    config.set_stateless_reset_token(quic_settings.stateless_reset_token);
    config.set_disable_dcid_reuse(quic_settings.disable_dcid_reuse);

    if let Some(track_unknown_transport_params) =
        quic_settings.track_unknown_transport_parameters
    {
        config.enable_track_unknown_transport_parameters(
            track_unknown_transport_params,
        );
    }
    if params.settings.enable_early_data {
        config.enable_early_data();
    }

    if should_log_keys {
        config.log_keys();
    }

    Ok(config)
}

fn quiche_config_with_tls(
    tls_cert: Option<TlsCertificatePaths>,
) -> QuicResult<quiche::Config> {
    let Some(tls) = tls_cert else {
        return Ok(quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap());
    };

    match tls.kind {
        #[cfg(not(feature = "rpk"))]
        CertificateKind::RawPublicKey => {
            // TODO: Gate this variant on the `rpk` feature.
            panic!("Can't use RPK when compiled without rpk feature");
        },
        #[cfg(all(feature = "rpk", not(boring_v5)))]
        CertificateKind::RawPublicKey => {
            // boring 4.x (the default) exposes a dedicated
            // `SslContextBuilder::new_rpk()` constructor plus
            // `set_rpk_certificate` / `set_null_chain_private_key`.
            let mut ssl_ctx_builder = boring::ssl::SslContextBuilder::new_rpk()?;
            let raw_public_key = read_file(tls.cert)?;
            ssl_ctx_builder.set_rpk_certificate(&raw_public_key)?;

            let raw_private_key = read_file(tls.private_key)?;
            let pkey =
                boring::pkey::PKey::private_key_from_pem(&raw_private_key)?;
            ssl_ctx_builder.set_null_chain_private_key(&pkey)?;

            Ok(quiche::Config::with_boring_ssl_ctx_builder(
                quiche::PROTOCOL_VERSION,
                ssl_ctx_builder,
            )?)
        },
        #[cfg(all(feature = "rpk", boring_v5))]
        CertificateKind::RawPublicKey => {
            // boring 5.x replaced the dedicated `SslContextBuilder::new_rpk()`
            // entry point with a credential-based API: build an
            // `SslCredential` configured for raw public keys and add it
            // to a regular `SslContextBuilder` via `add_credential`.
            let raw_public_key = read_file(tls.cert)?;
            let raw_private_key = read_file(tls.private_key)?;
            let pkey =
                boring::pkey::PKey::private_key_from_pem(&raw_private_key)?;

            let mut credential_builder =
                boring::ssl::SslCredential::new_raw_public_key()?;
            credential_builder.set_spki_bytes(Some(&raw_public_key))?;
            credential_builder.set_private_key(&pkey)?;
            let credential = credential_builder.build();

            let mut ssl_ctx_builder = boring::ssl::SslContextBuilder::new(
                boring::ssl::SslMethod::tls(),
            )?;
            ssl_ctx_builder.add_credential(&credential)?;

            Ok(quiche::Config::with_boring_ssl_ctx_builder(
                quiche::PROTOCOL_VERSION,
                ssl_ctx_builder,
            )?)
        },
        CertificateKind::X509 => {
            let mut config =
                quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            config.load_cert_chain_from_pem_file(tls.cert)?;
            config.load_priv_key_from_pem_file(tls.private_key)?;
            Ok(config)
        },
    }
}

#[cfg(feature = "rpk")]
fn read_file(path: &str) -> QuicResult<Vec<u8>> {
    use anyhow::Context as _;
    std::fs::read(path)
        .with_context(|| format!("read {path}"))
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use quiche::CongestionControlAlgorithm;
    use quiche::Error;

    use super::make_quiche_config;
    use crate::settings::ConnectionParams;
    use crate::settings::QuicSettings;
    use std::net::SocketAddr;

    #[test]
    fn unchecked_congestion_window_reaches_connections() {
        let local = SocketAddr::from(([127, 0, 0, 1], 443));
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let connection_id = quiche::ConnectionId::from_ref(&[0xba; 16]);

        for algorithm in [
            "reno",
            "cubic",
            "bbr2_gcongestion",
            "congestion_window_unchecked",
        ] {
            let unsupported_algorithm =
                algorithm.parse::<CongestionControlAlgorithm>().err();
            for window in [
                QuicSettings::default().unchecked_congestion_window,
                0,
                7,
                40 * 1024 * 1024,
            ] {
                let settings = QuicSettings {
                    cc_algorithm: algorithm.to_string(),
                    unchecked_congestion_window: window,
                    ..QuicSettings::default()
                };
                let expected_window =
                    if algorithm == "congestion_window_unchecked" {
                        window
                    } else {
                        settings.max_send_udp_payload_size *
                            settings.initial_congestion_window_packets
                    };
                let params = ConnectionParams::new_client(
                    settings,
                    None,
                    Default::default(),
                );
                let config = make_quiche_config(&params, false);
                if let Some(expected_error) = &unsupported_algorithm {
                    let error = config
                        .err()
                        .expect("unsupported controller must be rejected");
                    assert_eq!(
                        error.downcast_ref::<Error>(),
                        Some(expected_error),
                    );
                    continue;
                }
                let mut config = config.expect("build shared QUIC configuration");

                for (endpoint, connection) in [
                    (
                        "client",
                        quiche::connect(
                            None,
                            &connection_id,
                            local,
                            peer,
                            &mut config,
                        )
                        .expect("create client connection"),
                    ),
                    (
                        "server",
                        quiche::accept(
                            &connection_id,
                            None,
                            local,
                            peer,
                            &mut config,
                        )
                        .expect("create server connection"),
                    ),
                ] {
                    let path = connection
                        .path_stats()
                        .next()
                        .expect("connection has an initial path");
                    assert_eq!(
                        path.cwnd, expected_window,
                        "{endpoint}: {algorithm}, configured window {window}",
                    );
                }
            }
        }
    }

    #[test]
    fn invalid_alpn_is_reported_as_configuration_error() {
        let mut settings = QuicSettings::default();
        settings.alpn = vec![vec![b'x'; 256]];
        let params =
            ConnectionParams::new_client(settings, None, Default::default());

        assert!(make_quiche_config(&params, false).is_err());
    }

    #[cfg(not(feature = "rpk"))]
    #[test]
    fn raw_public_key_without_feature_is_unsupported() {
        let tls = TlsCertificatePaths {
            cert: "unused-rpk-cert",
            private_key: "unused-rpk-key",
            kind: CertificateKind::RawPublicKey,
        };

        let Err(err) = quiche_config_with_tls(Some(tls)) else {
            panic!("RPK without the rpk feature must return an error");
        };

        let io_err = err
            .downcast_ref::<std::io::Error>()
            .expect("unsupported RPK error should be an io::Error");
        assert_eq!(io_err.kind(), std::io::ErrorKind::Unsupported);
    }

}
