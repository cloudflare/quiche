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

use boring::hash::MessageDigest;
use boring::pkey::PKey;
use boring::pkey::Private;
use boring::rsa::Padding;
use boring::sign::RsaPssSaltlen;
use boring::sign::Signer;
use boring::ssl::AsyncPrivateKeyMethod;
use boring::ssl::AsyncPrivateKeyMethodError;
use boring::ssl::BoxPrivateKeyMethodFinish;
use boring::ssl::BoxPrivateKeyMethodFuture;
use boring::ssl::BoxSelectCertFinish;
use boring::ssl::ClientHello;
use boring::ssl::SslContextBuilder;
use boring::ssl::SslFiletype;
use boring::ssl::SslMethod;
use boring::ssl::SslRef;
use boring::ssl::SslSignatureAlgorithm;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::yield_now;
use tokio::time;
use tokio_quiche::quic::ConnectionHook;
use tokio_quiche::settings::TlsCertificatePaths;

#[rstest::rstest]
#[case::select_certificate(false, false)]
#[case::private_key(true, false)]
#[case::private_key_after_hello_retry_request(true, true)]
#[tokio::test]
async fn test_hello_world_async_callbacks(
    #[case] async_private_key: bool, #[case] force_hello_retry_request: bool,
) {
    // TODO: migrate this to rxtx-h3, copied from examples/client as a simple
    // Hello World to sanity check that the client builder works.

    struct DelayedPrivateKey(PKey<Private>);

    impl AsyncPrivateKeyMethod for DelayedPrivateKey {
        fn sign(
            &self, _ssl: &mut SslRef, input: &[u8],
            algorithm: SslSignatureAlgorithm, _output: &mut [u8],
        ) -> Result<BoxPrivateKeyMethodFuture, AsyncPrivateKeyMethodError>
        {
            assert_eq!(algorithm, SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256);
            let mut signer =
                Signer::new(MessageDigest::sha256(), &self.0).unwrap();
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
            let signature = signer.sign_oneshot_to_vec(input).unwrap();

            Ok(Box::pin(async move {
                // Give the client time to ACK ServerHello.
                time::sleep(Duration::from_millis(50)).await;
                let finish: BoxPrivateKeyMethodFinish =
                    Box::new(move |_, output| {
                        output[..signature.len()].copy_from_slice(&signature);
                        Ok(signature.len())
                    });
                Ok(finish)
            }))
        }

        fn decrypt(
            &self, _ssl: &mut SslRef, _input: &[u8], _output: &mut [u8],
        ) -> Result<BoxPrivateKeyMethodFuture, AsyncPrivateKeyMethodError>
        {
            Err(AsyncPrivateKeyMethodError)
        }
    }

    struct TestAsyncCallbackConnectionHook {
        was_called: Arc<AtomicBool>,
        async_private_key: bool,
        force_hello_retry_request: bool,
    }

    impl ConnectionHook for TestAsyncCallbackConnectionHook {
        fn create_custom_ssl_context_builder(
            &self, _settings: TlsCertificatePaths<'_>,
        ) -> Option<SslContextBuilder> {
            let mut ssl_ctx_builder =
                SslContextBuilder::new(SslMethod::tls()).ok()?;
            ssl_ctx_builder
                .set_certificate_chain_file(TEST_CERT_FILE)
                .unwrap();

            if self.force_hello_retry_request {
                // The first ClientHello has no P-384 key share.
                ssl_ctx_builder.set_curves_list("P-384").unwrap();
            }

            if self.async_private_key {
                let key = std::fs::read(TEST_KEY_FILE).unwrap();
                let key = PKey::private_key_from_pem(&key).unwrap();
                ssl_ctx_builder
                    .set_async_private_key_method(DelayedPrivateKey(key));
            } else {
                ssl_ctx_builder.set_async_select_certificate_callback(|_| {
                    Ok(Box::pin(async {
                        // Keep the callback pending past the initial send pass.
                        time::sleep(Duration::from_millis(10)).await;
                        Ok(Box::new(|_: ClientHello<'_>| Ok(()))
                            as BoxSelectCertFinish)
                    }))
                });

                ssl_ctx_builder
                    .set_private_key_file(TEST_KEY_FILE, SslFiletype::PEM)
                    .unwrap();
            }

            self.was_called.store(true, Ordering::SeqCst);

            Some(ssl_ctx_builder)
        }
    }

    let hook = Arc::new(TestAsyncCallbackConnectionHook {
        was_called: Arc::new(AtomicBool::new(false)),
        async_private_key,
        force_hello_retry_request,
    });
    let (url, mut audit_stats_rx) = start_server_with_settings(
        QuicSettings::default(),
        Http3Settings::default(),
        hook.clone(),
        handle_connection,
    );

    let url = format!("{url}/1");
    let summary = h3i_fixtures::request(&url, 1)
        .await
        .expect("request failed");

    assert!(received_status_code_on_stream(&summary, 0, 200));
    assert!(hook.was_called.load(Ordering::SeqCst));

    let audit_stats =
        time::timeout(Duration::from_secs(5), audit_stats_rx.recv())
            .await
            .expect("waiting for audit stats timed out")
            .expect("audit stats not received");
    assert_eq!(
        audit_stats.handshake_flights(),
        1 + u64::from(force_hello_retry_request),
    );
}

#[tokio::test]
async fn test_async_callbacks_fail_after_initial_send() {
    // TODO: migrate this to rxtx-h3, copied from examples/client as a simple
    // Hello World to sanity check that the client builder works.
    use h3i::client::ClientError;

    struct TestAsyncCallbackConnectionHook {}

    impl ConnectionHook for TestAsyncCallbackConnectionHook {
        fn create_custom_ssl_context_builder(
            &self, _settings: TlsCertificatePaths<'_>,
        ) -> Option<SslContextBuilder> {
            let mut ssl_ctx_builder =
                SslContextBuilder::new(SslMethod::tls()).ok()?;
            ssl_ctx_builder.set_async_select_certificate_callback(|_| {
                Ok(Box::pin(async {
                    // Calls to `quiche` methods drive tokio-quiche callbacks.
                    // Each `send` or `recv` calls `SSL_do_handshake` once.
                    // Three successful calls must complete before
                    // `wait_for_data_or_handshake` fails from `send`.
                    yield_now().await;
                    yield_now().await;
                    yield_now().await;
                    Err(boring::ssl::AsyncSelectCertError)
                }))
            });

            ssl_ctx_builder
                .set_private_key_file(TEST_KEY_FILE, SslFiletype::PEM)
                .unwrap();

            ssl_ctx_builder
                .set_certificate_chain_file(TEST_CERT_FILE)
                .unwrap();

            Some(ssl_ctx_builder)
        }
    }

    let hook = Arc::new(TestAsyncCallbackConnectionHook {});
    let (url, _) = start_server_with_settings(
        QuicSettings::default(),
        Http3Settings::default(),
        hook.clone(),
        handle_connection,
    );

    let url = format!("{url}/1");
    let client_res = h3i_fixtures::request(&url, 1).await;
    assert!(matches!(client_res, Err(ClientError::HandshakeFail)));
}
