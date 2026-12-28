//! Comprehensive chaos & security test suite for `wovra-relay` (ADR-002 §3.2).
//!
//! Covers:
//! 1. Full-window bidirectional backpressure (zero deadlock, control frames never starved).
//! 2. Slow-peer stall-disconnect strictly under lease window with zero memory/stream leaks.
//! 3. Clean half-close (`FIN`), abrupt truncation (`RST`), and real TLS 1.3 `close_notify` passthrough.
//! 4. Monotonic `stream_gen` enforcement (rejecting stale/out-of-order `OPEN` and stale `DATA`).
//! 5. Single-device revocation killing ONLY the target device while online & offline devices stay unaffected.
//! 6. DO hibernation wake-up recovery gate (hard-rejecting valid & revoked `OPEN` until Ed25519
//!    re-registration AND authoritative `RevocationSync` complete).
//! 7. Ticket redaction (`Display`/`Debug`/server logs) and URL query-string rejection.
//! 8. Pairing ticket strict scope separation, per-pairing-ticket rate limits, and planned `route_gen` rotation.

use bytes::Bytes;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::Instant,
};
use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest};
use wovra_relay::{
    BucketSpec, ControlMessage, Frame, HomeRegistrationKey, MuxConfig, RelayClient, RelayError,
    RelayHomeClient, RelayRateLimitConfig, RelayServer, RelayServerConfig, RelayState, ResetCode,
    TicketIssuer, TicketPurpose, TicketTransport, now_wall_ms, validate_qr_v2_relay_separation,
};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn fast_mux_cfg(window: u32, slice: usize, stall: Duration) -> MuxConfig {
    MuxConfig {
        initial_stream_window: window,
        max_frame_slice: slice,
        max_streams: 64,
        max_total_memory_bytes: (window as usize * 8).max(256 * 1024),
        control_queue_capacity: 128,
        handshake_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        stall_disconnect_timeout: stall,
        stop_line_timeout: None,
    }
}

async fn wait_for_zero_metrics(server: &RelayServer) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let m = server.metrics();
        if m.active_bridged_streams == 0 && m.buffered_memory_bytes == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "relay leaked resources: active_bridged_streams={}, buffered_memory_bytes={}",
            m.active_bridged_streams,
            m.buffered_memory_bytes
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Test 1: Full-window bidirectional backpressure.
///
/// Both Client and Home simultaneously flood 256 KiB through a tiny 4 KiB window across
/// 2 concurrent streams while a 3rd control-plane operation (`issue_ticket`) and stream open
/// succeed without starvation or deadlock.
#[tokio::test]
async fn chaos_full_window_bidirectional_backpressure_and_control_priority() {
    let mux_cfg = fast_mux_cfg(4096, 1024, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-bp", 1, None, 8).unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-bp", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    assert!(
        home.sync_revocations(1, vec![], vec![dev_rec])
            .await
            .unwrap()
    );

    let client = RelayClient::connect_tcp(
        addr,
        "home-bp",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    // Open two concurrent saturated streams to exercise fair round-robin + backpressure.
    let c_stream1 = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
    let h_stream1 = home.accept_stream().await.unwrap().stream;

    let c_stream2 = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
    let h_stream2 = home.accept_stream().await.unwrap().stream;

    let total_bytes: usize = 256 * 1024;
    let payload_c2h: Vec<u8> = (0..total_bytes).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let payload_h2c: Vec<u8> = (0..total_bytes).map(|i| (i.wrapping_mul(17) & 0xff) as u8).collect();

    let run_bidi = |c_stream: wovra_relay::RelayByteStream,
                    h_stream: wovra_relay::RelayByteStream,
                    c2h: Vec<u8>,
                    h2c: Vec<u8>| async move {
        let (mut c_rd, mut c_wr) = tokio::io::split(c_stream);
        let (mut h_rd, mut h_wr) = tokio::io::split(h_stream);

        let t_c_wr = tokio::spawn(async move {
            c_wr.write_all(&c2h).await.unwrap();
            c_wr.shutdown().await.unwrap();
        });
        let t_h_wr = tokio::spawn(async move {
            h_wr.write_all(&h2c).await.unwrap();
            h_wr.shutdown().await.unwrap();
        });
        let t_c_rd = tokio::spawn(async move {
            let mut got = Vec::new();
            c_rd.read_to_end(&mut got).await.unwrap();
            got
        });
        let t_h_rd = tokio::spawn(async move {
            let mut got = Vec::new();
            h_rd.read_to_end(&mut got).await.unwrap();
            got
        });

        t_c_wr.await.unwrap();
        t_h_wr.await.unwrap();
        let got_c = t_c_rd.await.unwrap();
        let got_h = t_h_rd.await.unwrap();
        (got_c, got_h)
    };

    // While both streams are actively saturating their windows, also execute control plane
    // `issue_ticket` to confirm control frames are never starved by full DATA queues.
    let (_, extra_rec) = TicketIssuer::issue_device_ticket("dev-extra", 1, None, 4).unwrap();
    let ctrl_fut = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        home.issue_ticket(extra_rec).await.unwrap();
    };

    let f1 = run_bidi(c_stream1, h_stream1, payload_c2h.clone(), payload_h2c.clone());
    let f2 = run_bidi(c_stream2, h_stream2, payload_c2h.clone(), payload_h2c.clone());

    let ((got_c1, got_h1), (got_c2, got_h2), ()) =
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(f1, f2, ctrl_fut)
        })
        .await
        .expect("bidirectional full-window transfer deadlocked");

    assert_eq!(got_h1, payload_c2h);
    assert_eq!(got_c1, payload_h2c);
    assert_eq!(got_h2, payload_c2h);
    assert_eq!(got_c2, payload_h2c);

    wait_for_zero_metrics(&server).await;
    client.close();
    home.close();
}

/// Test 2: Slow peer stall-disconnect strictly under lease window with zero leaked memory/streams.
#[tokio::test]
async fn chaos_slow_peer_stall_disconnect_reclaims_memory_and_streams() {
    let stall_timeout = Duration::from_millis(350);
    let mux_cfg = fast_mux_cfg(4096, 1024, stall_timeout);
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-stall", 1, None, 4).unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-stall", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec])
        .await
        .unwrap();

    let client = RelayClient::connect_tcp(
        addr,
        "home-stall",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::FirstControlFrame,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    let mut c_stream = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
    // Home accepts the stream but NEVER reads from it (stalled slow peer!).
    let mut h_stream = home.accept_stream().await.unwrap().stream;

    let started = Instant::now();
    // Flood enough ciphertext to saturate both Client->Relay and Relay->Home windows.
    let chunk = vec![0xABu8; 2048];
    let write_err = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match c_stream.write_all(&chunk).await {
                Ok(()) => {}
                Err(e) => return e,
            }
        }
    })
    .await
    .expect("stalled stream must disconnect before timeout");

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "stall disconnect took too long: {elapsed:?}"
    );
    assert_eq!(write_err.kind(), std::io::ErrorKind::ConnectionReset);

    // Home side must also see reset (not hang forever) once it eventually attempts I/O.
    let mut drain = Vec::new();
    let home_res = tokio::time::timeout(Duration::from_secs(2), h_stream.read_to_end(&mut drain))
        .await
        .expect("home read should observe reset");
    assert!(
        home_res.is_err(),
        "stalled peer must observe reset error, not clean EOF"
    );

    drop(c_stream);
    drop(h_stream);
    wait_for_zero_metrics(&server).await;

    client.close();
    home.close();
}

/// Test 3: Clean half-close (`FIN`), abrupt truncation (`RST`), and real TLS 1.3 `close_notify` passthrough.
#[tokio::test]
async fn chaos_half_close_fin_vs_abrupt_rst_and_tls_passthrough() {
    let mux_cfg = fast_mux_cfg(8192, 2048, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-close", 1, None, 8).unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-close", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec])
        .await
        .unwrap();

    let client = RelayClient::connect_tcp(
        addr,
        "home-close",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    // Part A: Half-close (`FIN` in Client->Home direction while Home->Client flushes 32 KiB).
    {
        let mut c_stream = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let mut h_stream = home.accept_stream().await.unwrap().stream;

        let req_bytes = b"hello-half-close-request".to_vec();
        let resp_bytes: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();

        c_stream.write_all(&req_bytes).await.unwrap();
        c_stream.shutdown().await.unwrap(); // Sends clean FIN in C->H direction!

        let mut got_req = Vec::new();
        h_stream.read_to_end(&mut got_req).await.unwrap();
        assert_eq!(got_req, req_bytes);

        // Reverse direction is STILL open after C->H FIN!
        let resp_clone = resp_bytes.clone();
        let h_writer = tokio::spawn(async move {
            h_stream.write_all(&resp_clone).await.unwrap();
            h_stream.shutdown().await.unwrap();
        });

        let mut got_resp = Vec::new();
        c_stream.read_to_end(&mut got_resp).await.unwrap();
        h_writer.await.unwrap();
        assert_eq!(got_resp, resp_bytes);
    }

    // Part B: Abrupt truncation (`RST`) MUST be distinguished from clean EOF (`FIN`).
    {
        let mut c_stream = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let mut h_stream = home.accept_stream().await.unwrap().stream;

        c_stream.write_all(b"partial-ciphertext-").await.unwrap();
        c_stream.flush().await.unwrap();
        // Explicit abrupt RST (no clean FIN!).
        c_stream.reset(ResetCode::Truncated, "abrupt peer abort");

        let mut got = Vec::new();
        let err = h_stream
            .read_to_end(&mut got)
            .await
            .expect_err("RST must produce an IO error, never clean Ok EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    }

    // Part C: Real TLS 1.3 handshake + data + `close_notify` passthrough over `RelayByteStream`.
    {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let c_raw = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let h_raw = home.accept_stream().await.unwrap().stream;

        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let server_name = rustls_pki_types::ServerName::try_from("localhost").unwrap();

        let (c_tls_res, h_tls_res) = tokio::join!(
            connector.connect(server_name, c_raw),
            acceptor.accept(h_raw)
        );
        let mut c_tls = c_tls_res.expect("TLS 1.3 client handshake through blind relay");
        let mut h_tls = h_tls_res.expect("TLS 1.3 server handshake through blind relay");

        let msg = b"end-to-end-tls13-blind-relay-secret-payload".repeat(256);
        let msg_clone = msg.clone();
        let server_task = tokio::spawn(async move {
            let mut recv = Vec::new();
            h_tls.read_to_end(&mut recv).await.unwrap();
            assert_eq!(recv, msg_clone);
            h_tls.write_all(b"tls13-ack-and-close-notify").await.unwrap();
            h_tls.shutdown().await.unwrap();
        });

        c_tls.write_all(&msg).await.unwrap();
        c_tls.shutdown().await.unwrap(); // Sends TLS close_notify + relay FIN!

        let mut reply = Vec::new();
        c_tls.read_to_end(&mut reply).await.unwrap();
        server_task.await.unwrap();
        assert_eq!(reply, b"tls13-ack-and-close-notify");
    }

    wait_for_zero_metrics(&server).await;
    client.close();
    home.close();
}

/// Test 4: Monotonic `stream_gen` enforcement (rejecting stale/out-of-order `OPEN` and stale `DATA`).
#[tokio::test]
async fn chaos_stale_and_out_of_order_stream_gen_rejected() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-gen", 1, None, 8).unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-gen", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec])
        .await
        .unwrap();

    let client = RelayClient::connect_tcp(
        addr,
        "home-gen",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    // Open stream 1 with stream_gen = 5 -> accepted.
    let mut s1 = client
        .open_stream_with_id_gen(1, 5, TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut h1 = home.accept_stream().await.unwrap().stream;

    // Out-of-order OPEN with stream_gen = 3 (< 5) -> MUST be rejected with StaleStreamGen!
    let err_low = client
        .open_stream_with_id_gen(3, 3, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("out-of-order stream_gen < highest must fail");
    assert!(
        matches!(
            err_low,
            RelayError::StreamReset {
                code: ResetCode::StaleStreamGen,
                ..
            }
        ),
        "expected StaleStreamGen, got {err_low:?}"
    );

    // Duplicate OPEN with stream_gen = 5 (== 5) -> MUST be rejected with StaleStreamGen!
    let err_eq = client
        .open_stream_with_id_gen(5, 5, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("duplicate stream_gen == highest must fail");
    assert!(matches!(
        err_eq,
        RelayError::StreamReset {
            code: ResetCode::StaleStreamGen,
            ..
        }
    ));

    // Zero stream_gen -> MUST be rejected with StaleStreamGen!
    let err_zero = client
        .open_stream_with_id_gen(7, 0, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("stream_gen == 0 must fail");
    assert!(matches!(
        err_zero,
        RelayError::StreamReset {
            code: ResetCode::StaleStreamGen,
            ..
        }
    ));

    // Inject a stale DATA frame targeting stream 1 with wrong stream_gen = 4 (current is 5).
    // Relay must reject the stale frame without corrupting stream 1's valid ciphertext!
    client
        .send_raw_frame(Frame::Data {
            stream_id: 1,
            stream_gen: 4,
            payload: Bytes::from_static(b"POISON_STALE_GEN_DATA"),
        })
        .unwrap();

    s1.write_all(b"VALID_GEN_5_DATA").await.unwrap();
    s1.shutdown().await.unwrap();

    let mut got = Vec::new();
    h1.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"VALID_GEN_5_DATA");
    h1.shutdown().await.unwrap();

    // Strictly monotonic stream_gen = 6 still succeeds!
    let mut s2 = client
        .open_stream_with_id_gen(9, 6, TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut h2 = home.accept_stream().await.unwrap().stream;
    s2.write_all(b"gen-6-ok").await.unwrap();
    s2.shutdown().await.unwrap();
    let mut got2 = Vec::new();
    h2.read_to_end(&mut got2).await.unwrap();
    assert_eq!(got2, b"gen-6-ok");
    h2.shutdown().await.unwrap();

    wait_for_zero_metrics(&server).await;
    client.close();
    home.close();
}

/// Test 5: Single-device revocation kills ONLY target device's active stream while second online
/// device AND a third offline device reconnecting later remain completely unaffected!
#[tokio::test]
async fn chaos_single_device_revocation_isolates_target_only() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (revoked_secret, revoked_rec) =
        TicketIssuer::issue_device_ticket("dev-target-revoke", 1, None, 4).unwrap();
    let (online_secret, online_rec) =
        TicketIssuer::issue_device_ticket("dev-online-good", 1, None, 4).unwrap();
    let (offline_secret, offline_rec) =
        TicketIssuer::issue_device_ticket("dev-offline-good", 1, None, 4).unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-rev", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![revoked_rec, online_rec, offline_rec])
        .await
        .unwrap();

    // Connect dev-target-revoke and dev-online-good; leave dev-offline-good disconnected!
    let client_revoked = RelayClient::connect_tcp(
        addr,
        "home-rev",
        &revoked_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    let client_online = RelayClient::connect_tcp(
        addr,
        "home-rev",
        &online_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    let mut s_rev = client_revoked
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut h_rev = home.accept_stream().await.unwrap().stream;

    let mut s_ok = client_online
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut h_ok = home.accept_stream().await.unwrap().stream;

    // Verify both active streams work prior to revocation.
    s_rev.write_all(b"before-revoke").await.unwrap();
    let mut buf = [0u8; 13];
    h_rev.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"before-revoke");

    s_ok.write_all(b"online-part-1").await.unwrap();
    h_ok.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"online-part-1");

    // Revoke ONLY `dev-target-revoke`!
    let killed = home
        .revoke_ticket("dev-target-revoke", Some("device lost".into()))
        .await
        .unwrap();
    assert_eq!(killed, 1);

    // 1. Target device's active stream MUST die immediately with reset!
    let mut sink = Vec::new();
    let rev_err = tokio::time::timeout(Duration::from_secs(2), s_rev.read_to_end(&mut sink))
        .await
        .expect("revoked stream should fail promptly")
        .expect_err("revoked stream must return reset error");
    assert_eq!(rev_err.kind(), std::io::ErrorKind::ConnectionReset);

    // 2. Target device cannot open new streams OR reconnect.
    let reopen_err = client_revoked
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("revoked device OPEN must fail");
    assert!(matches!(
        reopen_err,
        RelayError::StreamReset {
            code: ResetCode::TicketRevoked,
            ..
        }
    ));
    let reconnect_err = RelayClient::connect_tcp(
        addr,
        "home-rev",
        &revoked_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("revoked device reconnect must fail");
    assert!(matches!(reconnect_err, RelayError::TicketRevoked { .. }));

    // 3. Second online device's ALREADY-ACTIVE stream stays 100% unaffected!
    s_ok.write_all(b"online-part-2-still-alive").await.unwrap();
    s_ok.shutdown().await.unwrap();
    let mut got_ok = Vec::new();
    h_ok.read_to_end(&mut got_ok).await.unwrap();
    assert_eq!(got_ok, b"online-part-2-still-alive");
    h_ok.shutdown().await.unwrap();

    // 4. Third device (which was OFFLINE during revocation) connects afterwards and succeeds!
    let client_offline = RelayClient::connect_tcp(
        addr,
        "home-rev",
        &offline_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::FirstControlFrame,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    let mut s_off = client_offline
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut h_off = home.accept_stream().await.unwrap().stream;
    s_off.write_all(b"offline-device-works").await.unwrap();
    s_off.shutdown().await.unwrap();
    let mut got_off = Vec::new();
    h_off.read_to_end(&mut got_off).await.unwrap();
    assert_eq!(got_off, b"offline-device-works");
    h_off.shutdown().await.unwrap();

    drop(s_rev);
    drop(h_rev);
    wait_for_zero_metrics(&server).await;
    client_revoked.close();
    client_online.close();
    client_offline.close();
    home.close();
}

/// Test 6: DO hibernation wake-up recovery gate.
///
/// Verifies that after `simulate_hibernation_wake()`:
/// - All active streams are immediately reset with `RELAY_RECOVERING`.
/// - `OPEN` from BOTH valid AND revoked clients is HARD-REJECTED with `ResetCode::RelayRecovering`.
/// - Even AFTER Home completes Ed25519 re-registration, `OPEN` remains HARD-REJECTED until Home
///   pushes the authoritative `RevocationSync` snapshot.
/// - Once `RevocationSync` completes, valid client succeeds and revoked client remains rejected!
#[tokio::test]
async fn chaos_do_hibernation_wake_blocks_all_opens_until_reregister_and_revocation_sync() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (valid_secret, valid_rec) =
        TicketIssuer::issue_device_ticket("dev-valid", 1, None, 4).unwrap();
    let (revoked_secret, revoked_rec) =
        TicketIssuer::issue_device_ticket("dev-revoked", 1, None, 4).unwrap();

    // Fresh start before Home registers: state is AwaitingHomeReregisterAndRevocationSync.
    assert_eq!(
        server.home_state("home-do"),
        RelayState::AwaitingHomeReregisterAndRevocationSync
    );
    let pre_err = RelayClient::connect_tcp(
        addr,
        "home-do",
        &valid_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("fresh start before Home register must reject client");
    assert!(matches!(pre_err, RelayError::RelayRecovering));

    // Initial Home registration + RevocationSync (both valid and soon-to-be-revoked connect).
    let mut home1 = RelayHomeClient::connect_tcp(addr, "home-do", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    assert_eq!(
        server.home_state("home-do"),
        RelayState::AwaitingRevocationSync
    );
    home1
        .sync_revocations(1, vec![], vec![valid_rec.clone(), revoked_rec.clone()])
        .await
        .unwrap();
    assert_eq!(server.home_state("home-do"), RelayState::Active);

    let client_valid = RelayClient::connect_tcp(
        addr,
        "home-do",
        &valid_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    let client_revoked = RelayClient::connect_tcp(
        addr,
        "home-do",
        &revoked_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    // Open an active stream before hibernation.
    let mut pre_stream = client_valid
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let _pre_home_stream = home1.accept_stream().await.unwrap().stream;

    // Trigger DO hibernation wake-up!
    let killed = server.simulate_hibernation_wake("home-do");
    assert_eq!(killed, 1);
    assert_eq!(
        server.home_state("home-do"),
        RelayState::AwaitingHomeReregisterAndRevocationSync
    );

    // Pre-existing stream MUST be reset with RELAY_RECOVERING.
    let mut tmp = Vec::new();
    let reset_err = tokio::time::timeout(Duration::from_secs(2), pre_stream.read_to_end(&mut tmp))
        .await
        .unwrap()
        .expect_err("hibernation wake must reset pre-existing streams");
    assert!(
        reset_err.to_string().contains("RELAY_RECOVERING")
            || reset_err.kind() == std::io::ErrorKind::ConnectionReset
    );

    // Phase 1 (before Home re-registers): OPEN from BOTH valid and revoked clients MUST fail with RelayRecovering!
    for c in [&client_valid, &client_revoked] {
        let err = c
            .open_stream(TicketPurpose::DeviceStream)
            .await
            .err()
            .expect("OPEN during hibernation wake must be hard-rejected");
        assert!(
            matches!(
                err,
                RelayError::StreamReset {
                    code: ResetCode::RelayRecovering,
                    ..
                }
            ),
            "expected RelayRecovering, got {err:?}"
        );
    }

    // Phase 2 (Home completes Ed25519 re-registration ONLY, BEFORE RevocationSync):
    let mut home2 = RelayHomeClient::connect_tcp(addr, "home-do", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    assert_eq!(
        server.home_state("home-do"),
        RelayState::AwaitingRevocationSync
    );

    // STILL hard-rejected for BOTH valid and revoked clients!
    for c in [&client_valid, &client_revoked] {
        let err = c
            .open_stream(TicketPurpose::DeviceStream)
            .await
            .err()
            .expect("OPEN before RevocationSync must still be hard-rejected");
        assert!(
            matches!(
                err,
                RelayError::StreamReset {
                    code: ResetCode::RelayRecovering,
                    ..
                }
            ),
            "expected RelayRecovering before RevocationSync, got {err:?}"
        );
    }

    // Phase 3 (Home pushes authoritative RevocationSync marking `dev-revoked` revoked):
    let active = home2
        .sync_revocations(
            2,
            vec!["dev-revoked".into()],
            vec![valid_rec, revoked_rec],
        )
        .await
        .unwrap();
    assert!(active);
    assert_eq!(server.home_state("home-do"), RelayState::Active);

    // Valid client OPEN now SUCCEEDS!
    let mut post_stream = client_valid
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .unwrap();
    let mut post_home = home2.accept_stream().await.unwrap().stream;
    post_stream.write_all(b"post-recovery-ok").await.unwrap();
    post_stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    post_home.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"post-recovery-ok");
    post_home.shutdown().await.unwrap();

    // Revoked client OPEN is STILL hard-rejected (TicketRevoked)!
    let rev_open_err = client_revoked
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("revoked client must remain rejected after RevocationSync");
    assert!(
        matches!(
            rev_open_err,
            RelayError::StreamReset {
                code: ResetCode::TicketRevoked,
                ..
            }
        ),
        "expected TicketRevoked, got {rev_open_err:?}"
    );

    // Fresh reconnect by revoked client is also rejected with TicketRevoked!
    let rev_conn_err = RelayClient::connect_tcp(
        addr,
        "home-do",
        &revoked_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("revoked client reconnect must fail");
    assert!(matches!(rev_conn_err, RelayError::TicketRevoked { .. }));

    drop(pre_stream);
    wait_for_zero_metrics(&server).await;
    client_valid.close();
    client_revoked.close();
    home1.close();
    home2.close();
}

/// Test 7: Ticket redaction in Display/Debug/server logs AND URL query-string rejection.
#[tokio::test]
async fn security_ticket_redaction_and_url_query_rejection() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-log", 1, None, 4).unwrap();
    let raw_secret = dev_secret.expose_secret().to_string();

    // 1. Display / Debug of RedactedTicket & ControlMessage::ClientAuth never leak raw ticket.
    let disp = format!("{dev_secret}");
    let dbg = format!("{dev_secret:?}");
    let ctrl_dbg = format!(
        "{:?}",
        ControlMessage::ClientAuth {
            home_route_id: "home-log".into(),
            ticket: raw_secret.clone(),
            purpose: TicketPurpose::DeviceStream,
        }
    );
    for text in [&disp, &dbg, &ctrl_dbg] {
        assert!(!text.contains(&raw_secret), "raw secret leaked in: {text}");
        assert!(
            !text.contains(&raw_secret[8..24]),
            "secret substring leaked in: {text}"
        );
    }

    let mut home = RelayHomeClient::connect_tcp(addr, "home-log", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec])
        .await
        .unwrap();

    // 2. Passing ticket in URL query string MUST be hard-rejected with HTTP 400!
    for query_param in [
        format!("ticket={raw_secret}"),
        format!("device_route_ticket={raw_secret}"),
        format!("pairing_route_ticket={raw_secret}"),
    ] {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/v1/relay/client/home-log?{query_param}");
        let req = url.into_client_request().unwrap();
        let err = client_async(req, tcp)
            .await
            .expect_err("URL query string ticket must be rejected");
        let err_str = err.to_string();
        assert!(
            err_str.contains("400"),
            "expected HTTP 400 rejection for query ticket, got: {err_str}"
        );
    }

    // 3. Connect cleanly via header and first control frame, then verify server diagnostic logs
    // NEVER contain the raw ticket or any secret substring!
    let c_hdr = RelayClient::connect_tcp(
        addr,
        "home-log",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    let c_frm = RelayClient::connect_tcp(
        addr,
        "home-log",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::FirstControlFrame,
        mux_cfg.clone(),
    )
    .await
    .unwrap();

    let logs = server.diagnostic_logs();
    assert!(!logs.is_empty(), "expected sanitized diagnostic log entries");
    for line in &logs {
        assert!(
            !line.contains(&raw_secret),
            "raw secret leaked into relay log: {line}"
        );
        assert!(
            !line.contains(&raw_secret[8..24]),
            "secret substring leaked into relay log: {line}"
        );
    }

    c_hdr.close();
    c_frm.close();
    home.close();
}

/// Test 8: Pairing ticket strict scope separation, per-pairing-ticket rate limits,
/// QR v2 separation validator, and planned `route_gen` rotation with bounded overlap window.
#[tokio::test]
async fn security_pairing_ticket_scope_rate_limit_and_planned_rotation() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            rate_limits: RelayRateLimitConfig {
                pre_handshake: BucketSpec::new(200.0, 100.0),
                global: BucketSpec::new(500.0, 500.0),
                per_home_route: BucketSpec::new(200.0, 100.0),
                // Tight per-pairing-ticket bucket: 2 tokens, zero refill during test!
                per_pairing_ticket: BucketSpec::new(2.0, 0.0),
            },
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let now = now_wall_ms();
    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-rot", 1, None, 4).unwrap();
    let (pair_secret, pair_rec) =
        TicketIssuer::issue_pairing_ticket("pair-1", 1, 60_000, now, 2).unwrap();

    // Validate QR v2 separation: invite_token must never equal pairing_route_ticket.
    let fp = "a".repeat(64);
    assert!(
        validate_qr_v2_relay_separation(&fp, pair_secret.expose_secret(), &pair_secret, now + 60_000, now)
            .is_err()
    );
    assert!(
        validate_qr_v2_relay_separation(&fp, "distinct-inner-invite-token", &pair_secret, now + 60_000, now)
            .is_ok()
    );

    let mut home = RelayHomeClient::connect_tcp(addr, "home-pair", 1, &home_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec, pair_rec])
        .await
        .unwrap();

    // 1. `pairing_route_ticket` MUST NOT be usable as `DeviceStream` auth!
    let wrong_scope = RelayClient::connect_tcp(
        addr,
        "home-pair",
        &pair_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("pairing_route_ticket must be rejected for DeviceStream");
    assert!(matches!(wrong_scope, RelayError::TicketScopeViolation(_)));

    // 2. `pairing_route_ticket` works for `TicketPurpose::Pairing`, but cannot open a `DeviceStream`!
    let pair_client = RelayClient::connect_tcp(
        addr,
        "home-pair",
        &pair_secret,
        TicketPurpose::Pairing,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    let open_wrong_purpose = pair_client
        .open_stream(TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("pairing session must reject DeviceStream OPEN");
    assert!(matches!(
        open_wrong_purpose,
        RelayError::StreamReset {
            code: ResetCode::TicketScopeViolation,
            ..
        }
    ));

    // Token 1 was consumed on connect, Token 2 consumed on first Pairing OPEN -> succeeds.
    let mut ps = pair_client.open_stream(TicketPurpose::Pairing).await.unwrap();
    let mut hs = home.accept_stream().await.unwrap().stream;
    ps.write_all(b"qr-v2-outer-pairing").await.unwrap();
    ps.shutdown().await.unwrap();
    let mut got = Vec::new();
    hs.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"qr-v2-outer-pairing");
    hs.shutdown().await.unwrap();

    // Token 3 on the same pairing_route_ticket MUST be rate limited!
    let rl_err = pair_client
        .open_stream(TicketPurpose::Pairing)
        .await
        .err()
        .expect("pairing_route_ticket must enforce tight rate limit");
    assert!(matches!(
        rl_err,
        RelayError::StreamReset {
            code: ResetCode::RateLimited,
            ..
        }
    ));

    // 3. Planned rotation: gen 1 -> gen 2 with 250ms bounded overlap window.
    let rot = home.rotate_route_gen(2, 250).await.unwrap();
    assert_eq!(rot.active_route_gen, 2);
    assert_eq!(rot.previous_route_gen, Some(1));
    assert!(!rot.durable_ack_id.is_empty());

    // During bounded overlap window, gen-1 device ticket still authenticates cleanly.
    let c_overlap = RelayClient::connect_tcp(
        addr,
        "home-pair",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("gen-1 ticket should work during bounded overlap window");
    c_overlap.close();

    // After overlap window expires, gen-1 device ticket is rejected while new gen-2 ticket succeeds!
    tokio::time::sleep(Duration::from_millis(320)).await;
    let expired_rot_err = RelayClient::connect_tcp(
        addr,
        "home-pair",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("gen-1 ticket must expire after overlap window");
    assert!(matches!(expired_rot_err, RelayError::AuthFailed(_)));

    let (dev_gen2_secret, dev_gen2_rec) =
        TicketIssuer::issue_device_ticket("dev-rot-v2", 2, None, 4).unwrap();
    home.issue_ticket(dev_gen2_rec).await.unwrap();
    let c_gen2 = RelayClient::connect_tcp(
        addr,
        "home-pair",
        &dev_gen2_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("gen-2 ticket must succeed after rotation");

    c_gen2.close();
    pair_client.close();
    home.close();
}

/// Test 9: Distinct timeouts — stop-line abort and idle timeout reclaim all streams & memory.
#[tokio::test]
async fn chaos_stop_line_abort_and_idle_timeout() {
    // Part A: Stop-line abort forces termination of active streams at deadline.
    {
        let mut mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        mux_cfg.stop_line_timeout = Some(Duration::from_millis(250));
        let server = RelayServer::bind(
            loopback(),
            RelayServerConfig {
                mux: mux_cfg.clone(),
                ..RelayServerConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let home_key = HomeRegistrationKey::generate().unwrap();
        let (dev_secret, dev_rec) =
            TicketIssuer::issue_device_ticket("dev-stopline", 1, None, 4).unwrap();

        let mut home = RelayHomeClient::connect_tcp(
            addr,
            "home-stopline",
            1,
            &home_key,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();
        home.sync_revocations(1, vec![], vec![dev_rec])
            .await
            .unwrap();

        let client = RelayClient::connect_tcp(
            addr,
            "home-stopline",
            &dev_secret,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();

        let mut c_stream = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let _h_stream = home.accept_stream().await.unwrap().stream;

        let mut buf = Vec::new();
        let err = tokio::time::timeout(Duration::from_secs(2), c_stream.read_to_end(&mut buf))
            .await
            .expect("stop-line abort should fire promptly")
            .expect_err("stop-line abort must terminate stream with error");
        assert!(
            err.kind() == std::io::ErrorKind::ConnectionReset
                || err.kind() == std::io::ErrorKind::UnexpectedEof
        );

        drop(c_stream);
        drop(_h_stream);
        wait_for_zero_metrics(&server).await;
    }

    // Part B: Idle timeout closes quiet connection cleanly without leaking streams.
    {
        let mut mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        mux_cfg.idle_timeout = Duration::from_millis(250);
        let server = RelayServer::bind(
            loopback(),
            RelayServerConfig {
                mux: mux_cfg.clone(),
                ..RelayServerConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let home_key = HomeRegistrationKey::generate().unwrap();
        let (dev_secret, dev_rec) =
            TicketIssuer::issue_device_ticket("dev-idle", 1, None, 4).unwrap();

        let mut home = RelayHomeClient::connect_tcp(
            addr,
            "home-idle",
            1,
            &home_key,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();
        home.sync_revocations(1, vec![], vec![dev_rec])
            .await
            .unwrap();

        let client = RelayClient::connect_tcp(
            addr,
            "home-idle",
            &dev_secret,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();

        let mut c_stream = client.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let _h_stream = home.accept_stream().await.unwrap().stream;

        // Stay completely idle until server idle timeout fires.
        let mut buf = Vec::new();
        let err = tokio::time::timeout(Duration::from_secs(2), c_stream.read_to_end(&mut buf))
            .await
            .expect("idle timeout should fire promptly")
            .expect_err("idle timeout must terminate stream with error");
        assert!(
            err.kind() == std::io::ErrorKind::ConnectionReset
                || err.kind() == std::io::ErrorKind::UnexpectedEof
        );

        drop(c_stream);
        drop(_h_stream);
        wait_for_zero_metrics(&server).await;
    }
}

/// Test 10: Home Ed25519 pubkey pinning & stale `route_gen` rejection on the live relay server.
#[tokio::test]
async fn security_home_registration_pubkey_pinning_and_stale_route_gen_rejected() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let owner_key = HomeRegistrationKey::generate().unwrap();
    let attacker_key = HomeRegistrationKey::generate().unwrap();

    let mut home = RelayHomeClient::connect_tcp(addr, "home-pin", 2, &owner_key, mux_cfg.clone())
        .await
        .unwrap();
    home.sync_revocations(1, vec![], vec![]).await.unwrap();

    // Different Ed25519 key attempting to hijack `home-pin` MUST be rejected!
    let hijack_err = RelayHomeClient::connect_tcp(addr, "home-pin", 3, &attacker_key, mux_cfg.clone())
        .await
        .err()
        .expect("attacker key must not hijack pinned home_route_id");
    assert!(matches!(hijack_err, RelayError::AuthFailed(_)));

    // Owner presenting stale route_gen (1 < 2) MUST be rejected!
    let stale_err = RelayHomeClient::connect_tcp(addr, "home-pin", 1, &owner_key, mux_cfg.clone())
        .await
        .err()
        .expect("stale route_gen must be rejected");
    assert!(matches!(stale_err, RelayError::AuthFailed(_)));

    home.close();
}
