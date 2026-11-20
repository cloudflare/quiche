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

use crate::fixtures::*;
use h3i_fixtures::received_status_code_on_stream;

use foundations::telemetry::with_test_telemetry;
use foundations::telemetry::TestTelemetryContext;
use futures::StreamExt;
use futures_util::future::try_join_all;
use std::time::Duration;
use tokio::time::timeout;
use tokio_quiche::listen;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::quic::connect_with_config;
use tokio_quiche::quic::HandshakeClosed;
#[cfg(feature = "custom-client-dcid")]
use tokio_quiche::quiche::ConnectionId;
use tokio_quiche::settings::Hooks;
use tokio_quiche::settings::TlsCertificatePaths;
use tokio_quiche::socket::Socket;
use tokio_quiche::ClientH3Driver;
use tokio_quiche::ConnectionParams;
use tokio_quiche::InitialQuicConnection;

pub mod async_callbacks;
pub mod connection_close;
pub mod headers;
pub mod migration;
pub mod path_events;
pub mod qlog_compression;
pub mod stream_limit;
pub mod timeouts;
pub mod zero_rtt;

#[tokio::test]
async fn echo() {
    const CONN_COUNT: usize = 5;

    let req_count = |conn_num| conn_num * 100;
    let (url, hook, _) = start_server();
    let mut reqs = vec![];

    for i in 1..=CONN_COUNT {
        let url = format!("{url}/{i}");

        reqs.push(request(url, req_count(i) as u64))
    }

    let res = try_join_all(reqs).await.unwrap();
    let res_map = map_responses(res);

    assert_eq!(res_map.len(), CONN_COUNT);

    for i in 1..=CONN_COUNT {
        let resps = res_map.get(&i).unwrap();

        assert_eq!(resps.len(), req_count(i));
    }

    assert!(hook.was_called());
}

#[tokio::test]
async fn e2e() {
    let (url, hook, _) = start_server();
    let url = format!("{url}/1");

    let res = request(url, 1).await.unwrap();
    let res_map = map_responses(vec![res]);

    assert_eq!(res_map.len(), 1);

    let resps = res_map.get(&1).unwrap();
    assert_eq!(resps.len(), 1);
    assert!(hook.was_called());
}

#[tokio::test]
async fn e2e_client_ip_validation_disabled() {
    let mut quic_settings = QuicSettings::default();
    quic_settings.max_recv_udp_payload_size = 1400;
    quic_settings.max_send_udp_payload_size = 1400;
    quic_settings.max_idle_timeout = Some(Duration::from_secs(5));
    quic_settings.disable_client_ip_validation = true;

    let hook = TestConnectionHook::new();

    let (url, _) = start_server_with_settings(
        quic_settings,
        Http3Settings::default(),
        hook.clone(),
        handle_connection,
    );
    let url = format!("{url}/1");
    let reqs = vec![request(url, 1)];

    let res = try_join_all(reqs).await.unwrap();
    let res_map = map_responses(res);

    assert_eq!(res_map.len(), 1);

    let resps = res_map.get(&1).unwrap();
    assert_eq!(resps.len(), 1);
    assert!(hook.was_called());
}

// Exercise the persistent per-connection egress buffer path, i.e. the IO
// worker with `QuicSettings::pool_send_buffer` disabled. The default (pooling
// enabled) path is covered by every other end-to-end test.
#[tokio::test]
async fn e2e_pooled_send_buffer_disabled() {
    let mut quic_settings = QuicSettings::default();
    quic_settings.max_recv_udp_payload_size = 1400;
    quic_settings.max_send_udp_payload_size = 1400;
    quic_settings.pool_send_buffer = false;

    let hook = TestConnectionHook::new();

    let (url, _) = start_server_with_settings(
        quic_settings,
        Http3Settings::default(),
        hook.clone(),
        handle_connection,
    );
    let url = format!("{url}/1");
    let reqs = vec![request(url, 1)];

    let res = try_join_all(reqs).await.unwrap();
    let res_map = map_responses(res);

    assert_eq!(res_map.len(), 1);

    let resps = res_map.get(&1).unwrap();
    assert_eq!(resps.len(), 1);
    assert!(hook.was_called());
}

#[with_test_telemetry(tokio::test)]
async fn quiche_logs_forwarded_server_side(cx: TestTelemetryContext) {
    let mut quic_settings = QuicSettings::default();
    quic_settings.capture_quiche_logs = true;

    let hook = TestConnectionHook::new();

    let (url, _) = start_server_with_settings(
        quic_settings,
        Http3Settings::default(),
        hook,
        handle_connection,
    );
    let url = format!("{url}/1");
    let reqs = vec![request(url, 1)];

    let res = try_join_all(reqs).await.unwrap();
    let res_map = map_responses(res);

    assert_eq!(res_map.len(), 1);

    // Unfortunately, the Foundations `fields` struct is empty for some reason.
    // This is a bit of a hacky test, but it checks for a string that should
    // come from Quiche's Trace logs
    assert!(cx.log_records().iter().any(|record| (record
        .message
        .contains("rx pkt") ||
        record.message.contains("tx pkt")) &&
        record.level.as_str() == "TRACE"));
}

#[tokio::test]
async fn test_ioworker_state_machine_pause() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", socket.local_addr().unwrap().port());

    let tls_cert_settings = TlsCertificatePaths {
        cert: TEST_CERT_FILE,
        private_key: TEST_KEY_FILE,
        kind: tokio_quiche::settings::CertificateKind::X509,
    };

    let hooks = Hooks {
        connection_hook: Some(TestConnectionHook::new()),
    };

    let params = ConnectionParams::new_server(
        QuicSettings::default(),
        tls_cert_settings,
        hooks,
    );
    let mut stream = listen(vec![socket], params, DefaultMetrics)
        .unwrap()
        .remove(0);

    tokio::spawn(async move {
        loop {
            let (h3_driver, h3_controller) =
                ServerH3Driver::new(Http3Settings::default());
            let conn = stream.next().await.unwrap().unwrap();

            let (quic_connection, worker) =
                conn.handshake(h3_driver).await.expect("handshake failed");

            InitialQuicConnection::resume(worker);

            let h3_over_quic =
                ServerH3Connection::new(quic_connection, h3_controller);
            tokio::spawn(async move {
                handle_connection(h3_over_quic).await;
            });
        }
    });

    let url = format!("{url}/1");
    let summary = timeout(Duration::from_secs(2), h3i_fixtures::request(&url, 1))
        .await
        .expect("request timed out")
        .expect("request failed");

    assert!(received_status_code_on_stream(&summary, 0, 200));
}

#[tokio::test]
#[cfg(feature = "custom-client-dcid")]
async fn test_connect_with_custom_dcid() {
    use tokio_quiche::http3::settings::Http3Settings;
    use tokio_quiche::quic::connect_with_config;
    use tokio_quiche::socket::Socket;
    use tokio_quiche::ClientH3Driver;
    use tokio_quiche::ConnectionIdGenerator;

    let (url, _hook, _audit_stats_rx) = start_server();
    let addr = extract_host_ipv4(&url);

    let tokio_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio_socket.connect(addr).await.unwrap();
    let socket = Socket::try_from(tokio_socket).unwrap();
    let (h3_driver, _h3_controller) =
        ClientH3Driver::new(Http3Settings::default());
    let dcid =
        tokio_quiche::quic::SimpleConnectionIdGenerator.new_connection_id();
    let mut params = ConnectionParams::default();
    params.dcid = Some(dcid);

    assert!(timeout(
        Duration::from_secs(5),
        connect_with_config(socket, Some("127.0.0.1"), &params, h3_driver,),
    )
    .await
    .expect("connection timed out")
    .is_ok());
}

/// Connects a client that picks `dcid` for its first Initial and returns the
/// `original_dcid` the server's `InitialQuicConnection` reports.
#[cfg(feature = "custom-client-dcid")]
async fn server_original_dcid(
    disable_client_ip_validation: bool, dcid: ConnectionId<'static>,
) -> Option<ConnectionId<'static>> {
    use tokio_quiche::quic::connect_with_config;
    use tokio_quiche::socket::Socket;
    use tokio_quiche::ClientH3Driver;

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();

    let mut quic_settings = QuicSettings::default();
    quic_settings.disable_client_ip_validation = disable_client_ip_validation;
    let params = ConnectionParams::new_server(
        quic_settings,
        TlsCertificatePaths {
            cert: TEST_CERT_FILE,
            private_key: TEST_KEY_FILE,
            kind: tokio_quiche::settings::CertificateKind::X509,
        },
        Hooks::default(),
    );
    let mut stream = listen(vec![socket], params, DefaultMetrics)
        .unwrap()
        .remove(0);

    let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_socket.connect(addr).await.unwrap();
    let client_socket = Socket::try_from(client_socket).unwrap();
    let mut client_params = ConnectionParams::default();
    client_params.dcid = Some(dcid);
    let (h3_driver, _h3_controller) =
        ClientH3Driver::new(Http3Settings::default());
    tokio::spawn(async move {
        let _ = connect_with_config(
            client_socket,
            Some("127.0.0.1"),
            &client_params,
            h3_driver,
        )
        .await;
    });

    let conn = timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("no connection accepted")
        .unwrap()
        .unwrap();
    conn.original_dcid().cloned()
}

#[tokio::test]
#[cfg(feature = "custom-client-dcid")]
async fn test_original_dcid_without_retry() {
    let dcid = ConnectionId::from_vec(vec![0x02; 20]);
    assert_eq!(server_original_dcid(true, dcid.clone()).await, Some(dcid));
}

#[tokio::test]
#[cfg(feature = "custom-client-dcid")]
async fn test_original_dcid_after_retry() {
    // The client's retried Initial carries the server's Retry SCID; the
    // original DCID must still be the one the client picked first.
    let dcid = ConnectionId::from_vec(vec![0x02; 20]);
    assert_eq!(server_original_dcid(false, dcid.clone()).await, Some(dcid));
}

#[tokio::test]
async fn test_connect_reports_rejected_server_certificate() {
    let (url, _hook, _audit_stats_rx) = start_server();
    let addr = extract_host_ipv4(&url);

    let tokio_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio_socket.connect(addr).await.unwrap();
    let socket = Socket::try_from(tokio_socket).unwrap();
    let (h3_driver, _h3_controller) =
        ClientH3Driver::new(Http3Settings::default());

    // The client has no CA for the test server's certificate.
    let mut params = ConnectionParams::default();
    params.settings.verify_peer = true;

    let Err(err) = timeout(
        Duration::from_secs(5),
        connect_with_config(socket, Some("127.0.0.1"), &params, h3_driver),
    )
    .await
    .expect("connection timed out") else {
        panic!("connected without verifying the server");
    };

    let closed = err
        .downcast_ref::<std::io::Error>()
        .and_then(|err| err.get_ref())
        .and_then(|err| err.downcast_ref::<HandshakeClosed>())
        .expect("error carries the handshake close");

    // The client sent an `unknown_ca` alert.
    let local_error = closed.local_error.as_ref().unwrap();
    assert_eq!(local_error.tls_alert(), Some(48));
    assert_eq!(closed.peer_error, None);
    assert!(!closed.timed_out);
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn test_so_mark_receive_data() {
    let (url, _, mut audit_stats_rx) = start_server();

    let url = format!("{url}/1");
    let summary = timeout(Duration::from_secs(2), h3i_fixtures::request(&url, 1))
        .await
        .expect("request timed out")
        .expect("request failed");

    assert!(received_status_code_on_stream(&summary, 0, 200));

    let audit_stats = audit_stats_rx.recv().await.expect("should receive stats");
    let so_mark_data = audit_stats.initial_so_mark_data();
    // SO_MARK is not set. Only verify that `Some` indicates receipt of the
    // socket control message.
    assert_eq!(so_mark_data.unwrap(), &[0, 0, 0, 0]);
}
