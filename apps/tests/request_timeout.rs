use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use quiche_apps::args::Args;
use quiche_apps::args::ClientArgs;
use quiche_apps::args::CommonArgs;
use quiche_apps::args::CLIENT_USAGE;
use quiche_apps::client::connect;
use quiche_apps::client::ClientError;

fn spawn_keepalive_stall_server(
    stop: Arc<AtomicBool>,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    let local_addr = socket.local_addr().unwrap();

    let handle = thread::spawn(move || {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        config
            .load_cert_chain_from_pem_file(&format!(
                "{manifest_dir}/src/bin/cert.crt"
            ))
            .unwrap();
        config
            .load_priv_key_from_pem_file(&format!(
                "{manifest_dir}/src/bin/cert.key"
            ))
            .unwrap();
        config
            .set_application_protos(&[b"hq-interop", b"http/0.9"])
            .unwrap();
        config.set_max_idle_timeout(10_000);
        config.set_max_recv_udp_payload_size(1350);
        config.set_max_send_udp_payload_size(1350);
        config.set_initial_max_data(10_000_000);
        config.set_initial_max_stream_data_bidi_local(1_000_000);
        config.set_initial_max_stream_data_bidi_remote(1_000_000);
        config.set_initial_max_streams_bidi(100);

        let mut buf = [0u8; 65535];
        let mut out = [0u8; 1350];
        let mut conn: Option<quiche::Connection> = None;
        let mut last_ping = Instant::now();

        while !stop.load(Ordering::Relaxed) {
            if let Ok((len, from)) = socket.recv_from(&mut buf) {
                let recv_info = quiche::RecvInfo {
                    to: local_addr,
                    from,
                };

                if conn.is_none() {
                    if let Ok(hdr) = quiche::Header::from_slice(
                        &mut buf[..len],
                        quiche::MAX_CONN_ID_LEN,
                    ) {
                        let scid = quiche::ConnectionId::from_ref(&[0xba; 16]);
                        if let Ok(c) = quiche::accept(
                            &scid,
                            None,
                            local_addr,
                            from,
                            &mut config,
                        ) {
                            conn = Some(c);
                            let _ = hdr;
                        }
                    }
                }

                if let Some(c) = conn.as_mut() {
                    let _ = c.recv(&mut buf[..len], recv_info);
                }
            }

            if let Some(c) = conn.as_mut() {
                if c.is_closed() {
                    break;
                }

                // Periodically emit a zero-progress 1-RTT packet (PING) so the
                // peer's QUIC idle timer is continuously reset without sending
                // any HTTP response bytes.
                let ping_due = last_ping.elapsed() >= Duration::from_millis(40);
                if c.is_established() && ping_due {
                    let _ = c.send_ack_eliciting();
                    last_ping = Instant::now();
                }

                loop {
                    match c.send(&mut out) {
                        Ok((write, send_info)) => {
                            let _ = socket.send_to(&out[..write], send_info.to);
                        },
                        Err(quiche::Error::Done) => break,
                        Err(_) => break,
                    }
                }
            }
        }
    });

    (local_addr, handle)
}

#[test]
fn request_timeout_bounds_keepalive_stalled_connection() {
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, server_handle) = spawn_keepalive_stall_server(Arc::clone(&stop));

    let url = format!("https://{addr}/index.html");
    let docopt = docopt::Docopt::new(CLIENT_USAGE).unwrap().argv([
        "quiche-client",
        "--no-verify",
        "--wire-version",
        "00000001",
        "--http-version",
        "HTTP/0.9",
        "--idle-timeout",
        "3000",
        "--request-timeout",
        "350",
        &url,
    ]);

    assert!(
        docopt.parse().is_ok(),
        "CLIENT_USAGE must accept --request-timeout"
    );

    let conn_args = CommonArgs::with_docopt(&docopt);
    let client_args = ClientArgs::with_docopt(&docopt);

    let start = Instant::now();
    let res = connect(client_args, conn_args, |_| {});
    let elapsed = start.elapsed();

    stop.store(true, Ordering::Relaxed);
    let _ = server_handle.join();

    assert!(
        matches!(res, Err(ClientError::HttpFail)),
        "expected HttpFail after request timeout on established stalled connection, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "client waited {elapsed:?}, exceeding --request-timeout 350ms despite keepalive frames"
    );
}

#[test]
fn request_timeout_bounds_handshake_on_silent_peer() {
    let silent_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent_socket.local_addr().unwrap();

    let url = format!("https://{addr}/index.html");
    let docopt = docopt::Docopt::new(CLIENT_USAGE).unwrap().argv([
        "quiche-client",
        "--no-verify",
        "--wire-version",
        "00000001",
        "--http-version",
        "HTTP/0.9",
        "--idle-timeout",
        "5000",
        "--request-timeout",
        "250",
        &url,
    ]);

    let conn_args = CommonArgs::with_docopt(&docopt);
    let client_args = ClientArgs::with_docopt(&docopt);

    let start = Instant::now();
    let res = connect(client_args, conn_args, |_| {});
    let elapsed = start.elapsed();

    assert!(
        matches!(res, Err(ClientError::HandshakeFail)),
        "expected HandshakeFail after request timeout before handshake, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "client waited {elapsed:?}, exceeding --request-timeout 250ms"
    );
}

#[test]
fn client_args_request_timeout_default_and_parsing() {
    assert_eq!(ClientArgs::default().request_timeout, None);

    let without_flag = docopt::Docopt::new(CLIENT_USAGE)
        .unwrap()
        .argv(["quiche-client", "https://example.com"]);
    assert_eq!(ClientArgs::with_docopt(&without_flag).request_timeout, None);

    let with_flag = docopt::Docopt::new(CLIENT_USAGE).unwrap().argv([
        "quiche-client",
        "--request-timeout",
        "250",
        "https://example.com",
    ]);
    assert_eq!(
        ClientArgs::with_docopt(&with_flag).request_timeout,
        Some(Duration::from_millis(250))
    );
}
