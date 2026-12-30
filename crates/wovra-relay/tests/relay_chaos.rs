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
use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::Barrier,
    time::Instant,
};
use tokio_tungstenite::{accept_async, client_async, tungstenite::client::IntoClientRequest};
use wovra_relay::{
    BucketSpec, ControlMessage, DurableRouteMetadata, FileRouteMetadataStore, Frame, HomeRegistrationKey,
    InMemoryRouteMetadataStore, MuxConfig, MuxSession, OpenMeta, RelayClient, RelayError, RelayHomeClient,
    RelayRateLimitConfig, RelayServer, RelayServerConfig, RelayState, ResetCode, RouteMetadataStore,
    SharedMemoryTracker, SqliteRouteMetadataStore, TicketIssuer, TicketPurpose, TicketTransport,
    compute_revocation_snapshot_digest, now_wall_ms, validate_qr_v2_relay_separation,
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-bp", 1, None, 8).unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-bp", 1, &home_key, mux_cfg.clone()).await.unwrap();
    assert!(home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap());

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
        tokio::time::timeout(Duration::from_secs(15), async { tokio::join!(f1, f2, ctrl_fut) })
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-stall", 1, None, 4).unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-stall", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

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
    assert!(elapsed < Duration::from_secs(4), "stall disconnect took too long: {elapsed:?}");
    assert_eq!(write_err.kind(), std::io::ErrorKind::ConnectionReset);

    // Home side must also see reset (not hang forever) once it eventually attempts I/O.
    let mut drain = Vec::new();
    let home_res = tokio::time::timeout(Duration::from_secs(2), h_stream.read_to_end(&mut drain))
        .await
        .expect("home read should observe reset");
    assert!(home_res.is_err(), "stalled peer must observe reset error, not clean EOF");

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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-close", 1, None, 8).unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-close", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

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
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));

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

        let (c_tls_res, h_tls_res) =
            tokio::join!(connector.connect(server_name, c_raw), acceptor.accept(h_raw));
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-gen", 1, None, 8).unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-gen", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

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
    let mut s1 = client.open_stream_with_id_gen(1, 5, TicketPurpose::DeviceStream).await.unwrap();
    let mut h1 = home.accept_stream().await.unwrap().stream;

    // Out-of-order OPEN with stream_gen = 3 (< 5) -> MUST be rejected with StaleStreamGen!
    let err_low = client
        .open_stream_with_id_gen(3, 3, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("out-of-order stream_gen < highest must fail");
    assert!(
        matches!(err_low, RelayError::StreamReset { code: ResetCode::StaleStreamGen, .. }),
        "expected StaleStreamGen, got {err_low:?}"
    );

    // Duplicate OPEN with stream_gen = 5 (== 5) -> MUST be rejected with StaleStreamGen!
    let err_eq = client
        .open_stream_with_id_gen(5, 5, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("duplicate stream_gen == highest must fail");
    assert!(matches!(err_eq, RelayError::StreamReset { code: ResetCode::StaleStreamGen, .. }));

    // Zero stream_gen -> MUST be rejected with StaleStreamGen!
    let err_zero = client
        .open_stream_with_id_gen(7, 0, TicketPurpose::DeviceStream)
        .await
        .err()
        .expect("stream_gen == 0 must fail");
    assert!(matches!(err_zero, RelayError::StreamReset { code: ResetCode::StaleStreamGen, .. }));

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
    let mut s2 = client.open_stream_with_id_gen(9, 6, TicketPurpose::DeviceStream).await.unwrap();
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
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

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-rev", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![revoked_rec, online_rec, offline_rec]).await.unwrap();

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

    let mut s_rev = client_revoked.open_stream(TicketPurpose::DeviceStream).await.unwrap();
    let mut h_rev = home.accept_stream().await.unwrap().stream;

    let mut s_ok = client_online.open_stream(TicketPurpose::DeviceStream).await.unwrap();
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
    let killed = home.revoke_ticket("dev-target-revoke", Some("device lost".into())).await.unwrap();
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
    assert!(matches!(reopen_err, RelayError::StreamReset { code: ResetCode::TicketRevoked, .. }));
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
    let mut s_off = client_offline.open_stream(TicketPurpose::DeviceStream).await.unwrap();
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (valid_secret, valid_rec) = TicketIssuer::issue_device_ticket("dev-valid", 1, None, 4).unwrap();
    let (revoked_secret, revoked_rec) = TicketIssuer::issue_device_ticket("dev-revoked", 1, None, 4).unwrap();

    // Fresh start before Home registers: state is AwaitingHomeReregisterAndRevocationSync.
    assert_eq!(server.home_state("home-do"), RelayState::AwaitingHomeReregisterAndRevocationSync);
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
    let mut home1 =
        RelayHomeClient::connect_tcp(addr, "home-do", 1, &home_key, mux_cfg.clone()).await.unwrap();
    assert_eq!(server.home_state("home-do"), RelayState::AwaitingRevocationSync);
    home1.sync_revocations(1, vec![], vec![valid_rec.clone(), revoked_rec.clone()]).await.unwrap();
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
    let mut pre_stream = client_valid.open_stream(TicketPurpose::DeviceStream).await.unwrap();
    let _pre_home_stream = home1.accept_stream().await.unwrap().stream;

    // Trigger DO hibernation wake-up!
    let killed = server.simulate_hibernation_wake("home-do").await;
    assert_eq!(killed, 1);
    assert_eq!(server.home_state("home-do"), RelayState::AwaitingHomeReregisterAndRevocationSync);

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
            matches!(err, RelayError::StreamReset { code: ResetCode::RelayRecovering, .. }),
            "expected RelayRecovering, got {err:?}"
        );
    }

    // Phase 2 (Home completes Ed25519 re-registration ONLY, BEFORE RevocationSync):
    let mut home2 =
        RelayHomeClient::connect_tcp(addr, "home-do", 1, &home_key, mux_cfg.clone()).await.unwrap();
    assert_eq!(server.home_state("home-do"), RelayState::AwaitingRevocationSync);

    // STILL hard-rejected for BOTH valid and revoked clients!
    for c in [&client_valid, &client_revoked] {
        let err = c
            .open_stream(TicketPurpose::DeviceStream)
            .await
            .err()
            .expect("OPEN before RevocationSync must still be hard-rejected");
        assert!(
            matches!(err, RelayError::StreamReset { code: ResetCode::RelayRecovering, .. }),
            "expected RelayRecovering before RevocationSync, got {err:?}"
        );
    }

    // Phase 3 (Home pushes authoritative RevocationSync marking `dev-revoked` revoked):
    let active =
        home2.sync_revocations(2, vec!["dev-revoked".into()], vec![valid_rec, revoked_rec]).await.unwrap();
    assert!(active);
    assert_eq!(server.home_state("home-do"), RelayState::Active);

    // Valid client OPEN now SUCCEEDS!
    let mut post_stream = client_valid.open_stream(TicketPurpose::DeviceStream).await.unwrap();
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
        matches!(rev_open_err, RelayError::StreamReset { code: ResetCode::TicketRevoked, .. }),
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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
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
        assert!(!text.contains(&raw_secret[8..24]), "secret substring leaked in: {text}");
    }

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-log", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

    // 2. Passing ticket in URL query string MUST be hard-rejected with HTTP 400!
    for query_param in [
        format!("ticket={raw_secret}"),
        format!("device_route_ticket={raw_secret}"),
        format!("pairing_route_ticket={raw_secret}"),
    ] {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/v1/relay/client/home-log?{query_param}");
        let req = url.into_client_request().unwrap();
        let err = client_async(req, tcp).await.expect_err("URL query string ticket must be rejected");
        let err_str = err.to_string();
        assert!(err_str.contains("400"), "expected HTTP 400 rejection for query ticket, got: {err_str}");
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
        assert!(!line.contains(&raw_secret), "raw secret leaked into relay log: {line}");
        assert!(!line.contains(&raw_secret[8..24]), "secret substring leaked into relay log: {line}");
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
    let (pair_secret, pair_rec) = TicketIssuer::issue_pairing_ticket("pair-1", 1, 60_000, now, 2).unwrap();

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

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-pair", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec, pair_rec]).await.unwrap();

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
        RelayError::StreamReset { code: ResetCode::TicketScopeViolation, .. }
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
    assert!(matches!(rl_err, RelayError::StreamReset { code: ResetCode::RateLimited, .. }));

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
            RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let home_key = HomeRegistrationKey::generate().unwrap();
        let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-stopline", 1, None, 4).unwrap();

        let mut home = RelayHomeClient::connect_tcp(
            addr,
            "home-stopline",
            1,
            &home_key,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();
        home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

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
            RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let home_key = HomeRegistrationKey::generate().unwrap();
        let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-idle", 1, None, 4).unwrap();

        let mut home = RelayHomeClient::connect_tcp(
            addr,
            "home-idle",
            1,
            &home_key,
            fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10)),
        )
        .await
        .unwrap();
        home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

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
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let owner_key = HomeRegistrationKey::generate().unwrap();
    let attacker_key = HomeRegistrationKey::generate().unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-pin", 2, &owner_key, mux_cfg.clone()).await.unwrap();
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

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wovra-relay-{prefix}-{}-{}",
            std::process::id(),
            now_wall_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The durable metadata store this platform supports: `FileRouteMetadataStore` replaces files
/// atomically on Unix only and refuses to save elsewhere, where `SqliteRouteMetadataStore` is used.
fn durable_store(dir: &std::path::Path) -> Arc<dyn RouteMetadataStore> {
    if cfg!(unix) {
        Arc::new(FileRouteMetadataStore::open(dir).unwrap())
    } else {
        Arc::new(SqliteRouteMetadataStore::open(dir.join("routes.db")).unwrap())
    }
}

/// P1 #1: Durable route metadata store persists rotation & pinned pubkey BEFORE ACK,
/// replays `durable_ack_id` idempotently on lost-ACK retry, survives full server restart &
/// hibernation wake with valid overlap, and rejects expired overlap windows.
#[tokio::test]
async fn p1_1_durable_rotation_metadata_restart_overlap_and_idempotent_retry() {
    let tmp = TempDirGuard::new("durable-rot");
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let owner_key = HomeRegistrationKey::generate().unwrap();
    let attacker_key = HomeRegistrationKey::generate().unwrap();
    let (dev_gen1_secret, dev_gen1_rec) =
        TicketIssuer::issue_device_ticket("dev-dur-gen1", 1, None, 4).unwrap();
    let (dev_gen2_secret, dev_gen2_rec) =
        TicketIssuer::issue_device_ticket("dev-dur-gen2", 2, None, 4).unwrap();

    // Server instance #1 backed by the durable metadata store.
    let store1 = durable_store(&tmp.0);
    let server1 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store1, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr1 = server1.local_addr();

    let mut home1 =
        RelayHomeClient::connect_tcp(addr1, "home-dur", 1, &owner_key, mux_cfg.clone()).await.unwrap();
    home1.sync_revocations(1, vec![], vec![dev_gen1_rec.clone()]).await.unwrap();

    // Rotate 1 -> 2 with a 1500ms bounded overlap window.
    let rot1 = home1.rotate_route_gen(2, 1500).await.unwrap();
    assert_eq!(rot1.active_route_gen, 2);
    assert_eq!(rot1.previous_route_gen, Some(1));

    // Lost-ACK retry with the SAME new_route_gen=2 MUST return the exact same durable_ack_id
    // and overlap_until_ms idempotently!
    let rot_retry = home1.rotate_route_gen(2, 1500).await.unwrap();
    assert_eq!(rot_retry.durable_ack_id, rot1.durable_ack_id);
    assert_eq!(rot_retry.overlap_until_ms, rot1.overlap_until_ms);
    assert_eq!(rot_retry.previous_route_gen, Some(1));

    // Drop Server #1 completely (simulating full process restart!).
    home1.close();
    drop(server1);

    // Server instance #2 opens the SAME durable metadata directory.
    let store2 = durable_store(&tmp.0);
    let server2 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store2, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr2 = server2.local_addr();

    // Attacker key cannot hijack persisted `home-dur` after restart!
    let hijack = RelayHomeClient::connect_tcp(addr2, "home-dur", 2, &attacker_key, mux_cfg.clone())
        .await
        .err()
        .expect("attacker must be rejected by persisted pinned pubkey after restart");
    assert!(matches!(hijack, RelayError::AuthFailed(_)));

    // Owner re-registers with route_gen=2 (stale route_gen=1 rejected after restart).
    let stale = RelayHomeClient::connect_tcp(addr2, "home-dur", 1, &owner_key, mux_cfg.clone())
        .await
        .err()
        .expect("stale route_gen=1 must be rejected after restart");
    assert!(matches!(stale, RelayError::AuthFailed(_)));

    let mut home2 =
        RelayHomeClient::connect_tcp(addr2, "home-dur", 2, &owner_key, mux_cfg.clone()).await.unwrap();
    // Even after restart, lost-ACK retry of rotate_route_gen(2, ..) replays the exact same durable_ack_id!
    let rot_after_restart = home2.rotate_route_gen(2, 1500).await.unwrap();
    assert_eq!(rot_after_restart.durable_ack_id, rot1.durable_ack_id);

    // Push RevocationSync without overriding active_overlap -> persisted overlap (gen 1) still works!
    home2.sync_revocations(2, vec![], vec![dev_gen1_rec.clone(), dev_gen2_rec.clone()]).await.unwrap();
    let c_gen1 = RelayClient::connect_tcp(
        addr2,
        "home-dur",
        &dev_gen1_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("gen-1 ticket must still work during persisted overlap after restart");
    c_gen1.close();

    // Simulate DO hibernation wake -> re-register -> push RevocationSync with explicit expired overlap:
    // expired overlap must NOT revive gen-1!
    server2.simulate_hibernation_wake("home-dur").await;
    let mut home3 =
        RelayHomeClient::connect_tcp(addr2, "home-dur", 2, &owner_key, mux_cfg.clone()).await.unwrap();
    let expired_ts = now_wall_ms().saturating_sub(1_000);
    home3
        .sync_revocations_with_overlap(3, Some((1, expired_ts)), vec![], vec![dev_gen1_rec, dev_gen2_rec])
        .await
        .unwrap();

    let gen1_expired = RelayClient::connect_tcp(
        addr2,
        "home-dur",
        &dev_gen1_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("expired overlap must reject gen-1 ticket");
    assert!(matches!(gen1_expired, RelayError::AuthFailed(_)));

    // Gen-2 ticket succeeds cleanly.
    let c_gen2 = RelayClient::connect_tcp(
        addr2,
        "home-dur",
        &dev_gen2_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("gen-2 ticket must succeed");
    c_gen2.close();
    home2.close();
    home3.close();
}

/// P1 #2: 16 concurrent tasks opening streams simultaneously on ONE `RelayClient` mux
/// experience zero false `StaleStreamGen` errors because `(stream_id, stream_gen)` allocation
/// and `OPEN` enqueue happen atomically under a single lock.
#[tokio::test]
async fn p1_2_concurrent_open_stream_strictly_monotonic_gen() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-conc", 1, None, 32).unwrap();

    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-conc", 1, &home_key, mux_cfg.clone()).await.unwrap();
    home.sync_revocations(1, vec![], vec![dev_rec]).await.unwrap();

    let client = Arc::new(
        RelayClient::connect_tcp(
            addr,
            "home-conc",
            &dev_secret,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux_cfg.clone(),
        )
        .await
        .unwrap(),
    );

    const N: usize = 16;
    let home_echo = tokio::spawn(async move {
        let mut workers = Vec::with_capacity(N);
        for _ in 0..N {
            let mut s = home.accept_stream().await.unwrap().stream;
            workers.push(tokio::spawn(async move {
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
                s.shutdown().await.unwrap();
            }));
        }
        for w in workers {
            w.await.unwrap();
        }
        home
    });

    let barrier = Arc::new(Barrier::new(N));
    let mut tasks = Vec::with_capacity(N);
    for i in 0..N {
        let c = Arc::clone(&client);
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let mut s = c
                .open_stream(TicketPurpose::DeviceStream)
                .await
                .expect("concurrent open_stream must never fail with false StaleStreamGen");
            let msg = format!("concurrent-stream-{i}");
            s.write_all(msg.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, msg.as_bytes());
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }
    let home = home_echo.await.unwrap();
    wait_for_zero_metrics(&server).await;
    client.close();
    home.close();
}

/// P1 #3: RAII `StreamBridgePermit` enforces global & per-ticket stream caps + bridge buffer
/// memory BEFORE awaiting Home `OPEN` ACK, and releases 100% of resources on concurrent overload
/// and mid-handshake cancellation/timeout.
#[tokio::test]
async fn p1_3_raii_bridge_permits_concurrent_admission_and_mid_handshake_cancel() {
    let slice = 2048usize;
    let mut mux_cfg = fast_mux_cfg(8192, slice, Duration::from_secs(10));
    mux_cfg.handshake_timeout = Duration::from_millis(350);

    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            global_max_streams: 2,
            global_memory_cap_bytes: 256 * 1024,
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (s1, r1) = TicketIssuer::issue_device_ticket("dev-cap-1", 1, None, 2).unwrap();
    let (s2, r2) = TicketIssuer::issue_device_ticket("dev-cap-2", 1, None, 2).unwrap();

    // Part A: Concurrent admission across 2 clients racing for global_max_streams=2.
    {
        let mut home =
            RelayHomeClient::connect_tcp(addr, "home-cap", 1, &home_key, mux_cfg.clone()).await.unwrap();
        home.sync_revocations(1, vec![], vec![r1.clone(), r2.clone()]).await.unwrap();

        let c1 = Arc::new(
            RelayClient::connect_tcp(
                addr,
                "home-cap",
                &s1,
                TicketPurpose::DeviceStream,
                TicketTransport::Header,
                mux_cfg.clone(),
            )
            .await
            .unwrap(),
        );
        let c2 = Arc::new(
            RelayClient::connect_tcp(
                addr,
                "home-cap",
                &s2,
                TicketPurpose::DeviceStream,
                TicketTransport::Header,
                mux_cfg.clone(),
            )
            .await
            .unwrap(),
        );

        // Open 2 streams first (filling global_max_streams=2).
        let mut open_a = c1.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let mut home_a = home.accept_stream().await.unwrap().stream;
        let mut open_b = c2.open_stream(TicketPurpose::DeviceStream).await.unwrap();
        let mut home_b = home.accept_stream().await.unwrap().stream;

        // Verify bridge buffer memory (2 * slice per active bridge = 4 * slice) is accounted in global_mem!
        let metrics = server.metrics();
        assert_eq!(metrics.active_bridged_streams, 2);
        assert!(
            metrics.buffered_memory_bytes >= 2 * (2 * slice),
            "expected bridge buffers accounted in global_mem (>= {}), got {}",
            2 * (2 * slice),
            metrics.buffered_memory_bytes
        );

        // 4 concurrent extra OPENs MUST all be rejected with StreamLimitExceeded!
        let barrier = Arc::new(Barrier::new(4));
        let mut rejects = Vec::new();
        for idx in 0..4 {
            let c = if idx % 2 == 0 { Arc::clone(&c1) } else { Arc::clone(&c2) };
            let b = Arc::clone(&barrier);
            rejects.push(tokio::spawn(async move {
                b.wait().await;
                c.open_stream(TicketPurpose::DeviceStream).await
            }));
        }
        for r in rejects {
            let err = r.await.unwrap().err().expect("stream beyond global_max_streams must be rejected");
            assert!(
                matches!(err, RelayError::StreamReset { code: ResetCode::StreamLimitExceeded, .. }),
                "expected StreamLimitExceeded, got {err:?}"
            );
        }

        // Cleanly close the 2 active streams and confirm exact zero leakage.
        open_a.shutdown().await.unwrap();
        home_a.shutdown().await.unwrap();
        open_b.shutdown().await.unwrap();
        home_b.shutdown().await.unwrap();
        drop((open_a, home_a, open_b, home_b));

        wait_for_zero_metrics(&server).await;
        assert_eq!(server.ticket_reserved_stream_count("home-cap", "dev-cap-1"), 0);
        assert_eq!(server.ticket_reserved_stream_count("home-cap", "dev-cap-2"), 0);
        c1.close();
        c2.close();
        home.close();
    }

    // Part B: Mid-handshake cancellation/timeout (raw Home mux that NEVER replies ACK to OPEN!).
    {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/v1/relay/home/home-cap");
        let (ws, _) = client_async(url.into_client_request().unwrap(), tcp).await.unwrap();
        let (home_mux, _never_accepted_opens, mut ctrl_rx) =
            MuxSession::spawn(ws, mux_cfg.clone(), 1, None).unwrap();

        let nonce = match ctrl_rx.recv().await.unwrap() {
            ControlMessage::RegisterHomeChallenge { challenge_nonce, .. } => challenge_nonce,
            other => panic!("unexpected: {other:?}"),
        };
        let proof = home_key.sign_registration("home-cap", 1, now_wall_ms(), nonce);
        home_mux.send_control(ControlMessage::RegisterHome { proof }).unwrap();
        assert!(matches!(ctrl_rx.recv().await.unwrap(), ControlMessage::RegisterHomeAck { .. }));
        home_mux
            .send_control(ControlMessage::RevocationSync {
                home_route_id: "home-cap".into(),
                route_gen: 1,
                sync_seq: 1,
                active_overlap: None,
                revoked_ticket_ids: vec![],
                active_tickets: vec![r1],
            })
            .unwrap();
        assert!(matches!(
            ctrl_rx.recv().await.unwrap(),
            ControlMessage::RevocationSyncAck { active: true, .. }
        ));

        let client = RelayClient::connect_tcp(
            addr,
            "home-cap",
            &s1,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux_cfg.clone(),
        )
        .await
        .unwrap();

        // Trigger OPEN that will hang waiting for Home ACK until handshake_timeout (350ms),
        // then confirm RAII permit releases both stream counts & bridge memory back to 0!
        let res = client.open_stream(TicketPurpose::DeviceStream).await;
        assert!(res.is_err(), "unacked Home OPEN must fail/timeout");

        wait_for_zero_metrics(&server).await;
        assert_eq!(server.ticket_reserved_stream_count("home-cap", "dev-cap-1"), 0);
        client.close();
        home_mux.close();
    }
}

/// P1 #4: Fair shared memory quota wakeups on BOTH connection-level and cross-connection global
/// memory pools prevent `Pending` stall/deadlock when multiple streams share a tight memory cap.
#[tokio::test]
async fn p1_4_fair_shared_memory_quota_wakeups_zero_deadlock() {
    let base_cfg = MuxConfig {
        initial_stream_window: 4096,
        max_frame_slice: 1024,
        max_streams: 16,
        max_total_memory_bytes: 4096,
        control_queue_capacity: 64,
        handshake_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        stall_disconnect_timeout: Duration::from_secs(10),
        stop_line_timeout: None,
    };
    let mut server_cfg = base_cfg.clone();
    server_cfg.max_total_memory_bytes = 32 * 1024;

    // Part A: Connection-level `mem_waiters` — 2 streams on ONE MuxSession sharing a 4096-byte cap.
    {
        let listener = TcpListener::bind(loopback()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_cfg = server_cfg.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = accept_async(tcp).await.unwrap();
            let (mux, mut opens, _ctrl) = MuxSession::spawn(ws, s_cfg, 2, None).unwrap();
            let s_a = opens.recv().await.unwrap().accept().unwrap();
            let s_b = opens.recv().await.unwrap().accept().unwrap();
            (mux, s_a, s_b)
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (ws, _) =
            client_async(format!("ws://{addr}/").into_client_request().unwrap(), tcp).await.unwrap();
        let (client_mux, _c_opens, _c_ctrl) = MuxSession::spawn(ws, base_cfg.clone(), 1, None).unwrap();

        let mut c_a = client_mux
            .open_stream(OpenMeta {
                purpose: TicketPurpose::DeviceStream,
                ticket_id: None,
                route_gen: Some(1),
            })
            .await
            .unwrap();
        let mut c_b = client_mux
            .open_stream(OpenMeta {
                purpose: TicketPurpose::DeviceStream,
                ticket_id: None,
                route_gen: Some(1),
            })
            .await
            .unwrap();
        let (server_mux, mut s_a, mut s_b) = server_task.await.unwrap();

        let payload_a = vec![0xAAu8; 12 * 1024];
        let payload_b = vec![0xBBu8; 12 * 1024];
        let expected_a = payload_a.clone();
        let expected_b = payload_b.clone();

        // Stream A saturates the 4096-byte connection outbound buffer while s_a isn't reading yet.
        let writer_a = tokio::spawn(async move {
            c_a.write_all(&payload_a).await.unwrap();
            c_a.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Stream B writes into the same connection memory pool -> blocks in `mem_waiters`!
        let writer_b = tokio::spawn(async move {
            c_b.write_all(&payload_b).await.unwrap();
            c_b.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let reader_a = tokio::spawn(async move {
            let mut got = Vec::new();
            s_a.read_to_end(&mut got).await.unwrap();
            s_a.shutdown().await.unwrap();
            got
        });
        let reader_b = tokio::spawn(async move {
            let mut got = Vec::new();
            s_b.read_to_end(&mut got).await.unwrap();
            s_b.shutdown().await.unwrap();
            got
        });

        let (got_a, got_b) = tokio::time::timeout(Duration::from_secs(5), async {
            writer_a.await.unwrap();
            writer_b.await.unwrap();
            (reader_a.await.unwrap(), reader_b.await.unwrap())
        })
        .await
        .expect("connection-level mem_waiters deadlocked");

        assert_eq!(got_a, expected_a);
        assert_eq!(got_b, expected_b);
        client_mux.close();
        server_mux.close();
    }

    // Part B: Cross-connection global `SharedMemoryTracker` FIFO wakeups across 2 MuxSessions!
    {
        let listener = TcpListener::bind(loopback()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared_global = Arc::new(SharedMemoryTracker::new(4096));

        let s_cfg = server_cfg.clone();
        let server_task = tokio::spawn(async move {
            let (tcp1, _) = listener.accept().await.unwrap();
            let ws1 = accept_async(tcp1).await.unwrap();
            let (m1, mut o1, _) = MuxSession::spawn(ws1, s_cfg.clone(), 2, None).unwrap();
            let (tcp2, _) = listener.accept().await.unwrap();
            let ws2 = accept_async(tcp2).await.unwrap();
            let (m2, mut o2, _) = MuxSession::spawn(ws2, s_cfg, 2, None).unwrap();
            let s1 = o1.recv().await.unwrap().accept().unwrap();
            let s2 = o2.recv().await.unwrap().accept().unwrap();
            (m1, m2, s1, s2)
        });

        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let (ws1, _) =
            client_async(format!("ws://{addr}/").into_client_request().unwrap(), tcp1).await.unwrap();
        let (c_mux1, _, _) =
            MuxSession::spawn(ws1, server_cfg.clone(), 1, Some(Arc::clone(&shared_global))).unwrap();

        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let (ws2, _) =
            client_async(format!("ws://{addr}/").into_client_request().unwrap(), tcp2).await.unwrap();
        let (c_mux2, _, _) =
            MuxSession::spawn(ws2, server_cfg.clone(), 1, Some(Arc::clone(&shared_global))).unwrap();

        let mut c1 = c_mux1
            .open_stream(OpenMeta {
                purpose: TicketPurpose::DeviceStream,
                ticket_id: None,
                route_gen: Some(1),
            })
            .await
            .unwrap();
        let mut c2 = c_mux2
            .open_stream(OpenMeta {
                purpose: TicketPurpose::DeviceStream,
                ticket_id: None,
                route_gen: Some(1),
            })
            .await
            .unwrap();
        let (s_mux1, s_mux2, mut s1, mut s2) = server_task.await.unwrap();

        let p1 = vec![0x11u8; 12 * 1024];
        let p2 = vec![0x22u8; 12 * 1024];
        let exp1 = p1.clone();
        let exp2 = p2.clone();

        // Client 1 saturates the entire 4096-byte global SharedMemoryTracker.
        let w1 = tokio::spawn(async move {
            c1.write_all(&p1).await.unwrap();
            c1.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Client 2 on a DIFFERENT MuxSession blocks on `shared_global.waiters`!
        let w2 = tokio::spawn(async move {
            c2.write_all(&p2).await.unwrap();
            c2.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let r1 = tokio::spawn(async move {
            let mut got = Vec::new();
            s1.read_to_end(&mut got).await.unwrap();
            s1.shutdown().await.unwrap();
            got
        });
        let r2 = tokio::spawn(async move {
            let mut got = Vec::new();
            s2.read_to_end(&mut got).await.unwrap();
            s2.shutdown().await.unwrap();
            got
        });

        let (g1, g2) = tokio::time::timeout(Duration::from_secs(5), async {
            w1.await.unwrap();
            w2.await.unwrap();
            (r1.await.unwrap(), r2.await.unwrap())
        })
        .await
        .expect("global SharedMemoryTracker waiters deadlocked");

        assert_eq!(g1, exp1);
        assert_eq!(g2, exp2);
        assert_eq!(shared_global.used_bytes(), 0);

        c_mux1.close();
        c_mux2.close();
        s_mux1.close();
        s_mux2.close();
    }
}

/// Controllable `AsyncRead + AsyncWrite` wrapper used to verify P1 #5 wire-completion watermarks.
struct GatedState {
    allow_write: AtomicBool,
    fail_write: AtomicBool,
    write_waker: Mutex<Option<Waker>>,
}

impl GatedState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            allow_write: AtomicBool::new(true),
            fail_write: AtomicBool::new(false),
            write_waker: Mutex::new(None),
        })
    }

    fn pause_writes(&self) {
        self.allow_write.store(false, Ordering::Release);
    }

    fn resume_writes(&self) {
        self.allow_write.store(true, Ordering::Release);
        if let Some(w) = self.write_waker.lock().unwrap().take() {
            w.wake();
        }
    }

    fn inject_write_error(&self) {
        self.fail_write.store(true, Ordering::Release);
        self.allow_write.store(true, Ordering::Release);
        if let Some(w) = self.write_waker.lock().unwrap().take() {
            w.wake();
        }
    }
}

struct GatedDuplex {
    inner: DuplexStream,
    gate: Arc<GatedState>,
}

impl AsyncRead for GatedDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedDuplex {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.gate.fail_write.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected sink write failure",
            )));
        }
        if !self.gate.allow_write.load(Ordering::Acquire) {
            *self.gate.write_waker.lock().unwrap() = Some(cx.waker().clone());
            // Re-check after registering waker to avoid lost wakeup.
            if !self.gate.allow_write.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.gate.fail_write.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected sink flush failure",
            )));
        }
        if !self.gate.allow_write.load(Ordering::Acquire) {
            *self.gate.write_waker.lock().unwrap() = Some(cx.waker().clone());
            if !self.gate.allow_write.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// P1 #5: `poll_flush` and `poll_shutdown` wait until `ws_sink.send(...)` actually completes
/// on the wire (NOT merely when dequeued) and surface sink send errors directly to callers.
#[tokio::test]
async fn p1_5_flush_and_shutdown_wait_for_wire_sink_completion_and_surface_errors() {
    let cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));

    // Part A: Pause sink writes -> confirm `flush()` and `shutdown()` stay Pending until released!
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let gate = GatedState::new();
        let gated_client = GatedDuplex { inner: client_io, gate: Arc::clone(&gate) };

        let (c_ws_res, s_ws_res) = tokio::join!(
            client_async("ws://localhost/".into_client_request().unwrap(), gated_client),
            accept_async(server_io),
        );
        let (c_mux, _c_opens, _c_ctrl) =
            MuxSession::spawn(c_ws_res.unwrap().0, cfg.clone(), 1, None).unwrap();
        let (s_mux, mut s_opens, _s_ctrl) =
            MuxSession::spawn(s_ws_res.unwrap(), cfg.clone(), 2, None).unwrap();

        let accept_fut = async { s_opens.recv().await.unwrap().accept().unwrap() };
        let open_fut = c_mux.open_stream(OpenMeta {
            purpose: TicketPurpose::DeviceStream,
            ticket_id: None,
            route_gen: Some(1),
        });
        let (c_res, mut s_stream) = tokio::join!(open_fut, accept_fut);
        let mut c_stream = c_res.unwrap();

        // Pause underlying transport writes before sending DATA.
        gate.pause_writes();
        c_stream.write_all(b"wire-watermark-payload").await.unwrap();

        // `flush()` MUST stay Pending while `ws_sink.send` is blocked!
        let mut flush_fut = Box::pin(c_stream.flush());
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut flush_fut).await.is_err(),
            "poll_flush returned Ready before ws_sink.send completed!"
        );

        // Release sink -> `flush()` now completes promptly!
        gate.resume_writes();
        tokio::time::timeout(Duration::from_secs(2), flush_fut)
            .await
            .expect("flush should complete after sink resumes")
            .unwrap();

        // Pause sink again before `shutdown()` (`FIN`): MUST stay Pending until FIN hits sink!
        gate.pause_writes();
        let mut shutdown_fut = Box::pin(c_stream.shutdown());
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut shutdown_fut).await.is_err(),
            "poll_shutdown returned Ready before FIN ws_sink.send completed!"
        );

        gate.resume_writes();
        tokio::time::timeout(Duration::from_secs(2), shutdown_fut)
            .await
            .expect("shutdown should complete after sink resumes")
            .unwrap();

        let mut got = Vec::new();
        s_stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"wire-watermark-payload");

        c_mux.close();
        s_mux.close();
    }

    // Part B: Sink write error MUST surface directly to `flush()` / `shutdown()` caller!
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let gate = GatedState::new();
        let gated_client = GatedDuplex { inner: client_io, gate: Arc::clone(&gate) };

        let (c_ws_res, s_ws_res) = tokio::join!(
            client_async("ws://localhost/".into_client_request().unwrap(), gated_client),
            accept_async(server_io),
        );
        let (c_mux, _c_opens, _c_ctrl) =
            MuxSession::spawn(c_ws_res.unwrap().0, cfg.clone(), 1, None).unwrap();
        let (s_mux, mut s_opens, _s_ctrl) =
            MuxSession::spawn(s_ws_res.unwrap(), cfg.clone(), 2, None).unwrap();

        let accept_fut = async { s_opens.recv().await.unwrap().accept().unwrap() };
        let open_fut = c_mux.open_stream(OpenMeta {
            purpose: TicketPurpose::DeviceStream,
            ticket_id: None,
            route_gen: Some(1),
        });
        let (c_res, _s_stream) = tokio::join!(open_fut, accept_fut);
        let mut c_stream = c_res.unwrap();

        gate.inject_write_error();
        let _ = c_stream.write_all(b"will-fail-on-sink").await;
        let flush_err = c_stream.flush().await.expect_err("sink send failure must surface to flush()");
        assert_eq!(flush_err.kind(), io::ErrorKind::BrokenPipe);

        let shutdown_err =
            c_stream.shutdown().await.expect_err("sink send failure must surface to shutdown()");
        assert_eq!(shutdown_err.kind(), io::ErrorKind::BrokenPipe);

        c_mux.close();
        s_mux.close();
    }
}

/// P1 #6: Pre-enqueue oversized control validation, bounded multi-chunk atomic `RevocationSync`
/// exceeding 64 KiB, and bounded ACK timeout + exact `sync_seq` mismatch rejection.
#[tokio::test]
async fn p1_6_chunked_atomic_revocation_sync_pre_enqueue_validation_and_ack_timeout_mismatch() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-chunk", 1, &home_key, mux_cfg.clone()).await.unwrap();

    // Generate 500 tickets (~90 KiB serialized JSON, exceeding single 64 KiB control frame limit!).
    let mut all_records = Vec::with_capacity(500);
    let mut valid_last_secret = None;
    let mut revoked_secret = None;
    for i in 0..500 {
        let tid = format!("dev-bulk-{i:04}");
        let (sec, rec) = TicketIssuer::issue_device_ticket(&tid, 1, None, 2).unwrap();
        if i == 10 {
            revoked_secret = Some(sec);
        } else if i == 499 {
            valid_last_secret = Some(sec);
        }
        all_records.push(rec);
    }
    let valid_last_secret = valid_last_secret.unwrap();
    let revoked_secret = revoked_secret.unwrap();
    let revoked_ids = vec!["dev-bulk-0010".to_string()];

    // Part A: Pre-enqueue validation rejects oversized single-frame RevocationSync synchronously
    // with `RelayError::FrameTooLarge` WITHOUT killing the Home mux connection!
    let oversize_err = home
        .send_control_raw(ControlMessage::RevocationSync {
            home_route_id: "home-chunk".into(),
            route_gen: 1,
            sync_seq: 1,
            active_overlap: None,
            revoked_ticket_ids: revoked_ids.clone(),
            active_tickets: all_records.clone(),
        })
        .expect_err("oversized single-frame control message must fail pre-enqueue");
    assert!(matches!(oversize_err, RelayError::FrameTooLarge { .. }));

    // Part B: Send ONLY chunk 0 of a 2-chunk sync -> relay MUST stay `AwaitingRevocationSync`
    // and keep hard-rejecting client connections until ALL chunks arrive!
    let partial_digest =
        compute_revocation_snapshot_digest("home-chunk", 1, 1, None, &revoked_ids, &all_records[..4]);
    home.send_control_raw(ControlMessage::RevocationSyncChunk {
        home_route_id: "home-chunk".into(),
        route_gen: 1,
        sync_seq: 1,
        chunk_index: 0,
        total_chunks: 2,
        snapshot_digest: partial_digest,
        active_overlap: None,
        revoked_ticket_ids: revoked_ids.clone(),
        active_tickets: all_records[..2].to_vec(),
    })
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.home_state("home-chunk"), RelayState::AwaitingRevocationSync);
    let gated_err = RelayClient::connect_tcp(
        addr,
        "home-chunk",
        &valid_last_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("partial chunked sync must NOT activate relay");
    assert!(matches!(gated_err, RelayError::RelayRecovering));

    // Now push the full 500-ticket (> 64 KiB) snapshot via `sync_revocations` (auto-chunks!).
    let active = home
        .sync_revocations(2, revoked_ids, all_records)
        .await
        .expect("auto-chunked >64 KiB RevocationSync must succeed");
    assert!(active);
    assert_eq!(server.home_state("home-chunk"), RelayState::Active);

    // Valid ticket #499 connects & streams; revoked ticket #10 is rejected with TicketRevoked!
    let c_valid = RelayClient::connect_tcp(
        addr,
        "home-chunk",
        &valid_last_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("ticket #499 from final chunk must authenticate");
    c_valid.close();

    let c_rev = RelayClient::connect_tcp(
        addr,
        "home-chunk",
        &revoked_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("revoked ticket #10 must be rejected");
    assert!(matches!(c_rev, RelayError::TicketRevoked { .. }));
    home.close();

    // Part C: Bounded RevocationSyncAck timeout AND exact `sync_seq` mismatch detection!
    for send_wrong_seq in [false, true] {
        let mock_listener = TcpListener::bind(loopback()).await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mut short_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        short_cfg.handshake_timeout = Duration::from_millis(200);
        let mock_cfg = short_cfg.clone();

        let mock_server = tokio::spawn(async move {
            let (tcp, _) = mock_listener.accept().await.unwrap();
            let ws = accept_async(tcp).await.unwrap();
            let (mux, _opens, mut ctrl_rx) = MuxSession::spawn(ws, mock_cfg, 2, None).unwrap();
            mux.send_control(ControlMessage::RegisterHomeChallenge {
                challenge_nonce: "mock-chal".into(),
                server_time_ms: now_wall_ms(),
            })
            .unwrap();
            let _reg = ctrl_rx.recv().await.unwrap();
            mux.send_control(ControlMessage::RegisterHomeAck {
                home_route_id: "home-mock".into(),
                route_gen: 1,
                requires_revocation_sync: true,
            })
            .unwrap();
            let _sync = ctrl_rx.recv().await.unwrap();
            if send_wrong_seq {
                // Reply with mismatched sync_seq=999 instead of 1!
                mux.send_control(ControlMessage::RevocationSyncAck { sync_seq: 999, active: true }).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            mux.close();
        });

        let mut mock_home =
            RelayHomeClient::connect_tcp(mock_addr, "home-mock", 1, &home_key, short_cfg).await.unwrap();
        let err = mock_home
            .sync_revocations(1, vec![], vec![])
            .await
            .expect_err("mismatch or missing ACK must fail");
        if send_wrong_seq {
            assert!(
                matches!(err, RelayError::Protocol(ref m) if m.contains("sync_seq mismatch")),
                "expected sync_seq mismatch error, got {err:?}"
            );
        } else {
            assert!(
                matches!(err, RelayError::Timeout("RevocationSyncAck")),
                "expected bounded RevocationSyncAck timeout, got {err:?}"
            );
        }
        mock_home.close();
        let _ = mock_server.await;
    }
}

/// Fault-injecting `RouteMetadataStore` wrapper for Round-2 P1 #1 verification.
struct ToggleFailMetadataStore {
    inner: InMemoryRouteMetadataStore,
    fail_saves: AtomicBool,
}

impl ToggleFailMetadataStore {
    fn new() -> Self {
        Self { inner: InMemoryRouteMetadataStore::new(), fail_saves: AtomicBool::new(false) }
    }

    fn set_fail_saves(&self, fail: bool) {
        self.fail_saves.store(fail, Ordering::Release);
    }
}

impl RouteMetadataStore for ToggleFailMetadataStore {
    fn load(&self, home_route_id: &str) -> wovra_relay::Result<Option<DurableRouteMetadata>> {
        self.inner.load(home_route_id)
    }

    fn save(&self, meta: &DurableRouteMetadata) -> wovra_relay::Result<()> {
        if self.fail_saves.load(Ordering::Acquire) {
            return Err(RelayError::Io(io::Error::other("injected durable metadata store failure")));
        }
        self.inner.save(meta)
    }
}

/// Round-2 P1 #1: Failed `RouteMetadataStore::save` during EITHER single-frame OR chunked
/// `RevocationSync` MUST keep the relay non-`Active` (recovery gate closed) and return an error.
#[tokio::test]
async fn r2_p1_1_failing_metadata_store_keeps_relay_non_active_on_single_and_chunked_sync() {
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let store = Arc::new(ToggleFailMetadataStore::new());
    let server = RelayServer::bind(
        loopback(),
        RelayServerConfig {
            mux: mux_cfg.clone(),
            metadata_store: Arc::clone(&store) as Arc<dyn RouteMetadataStore>,
            ..RelayServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let home_key = HomeRegistrationKey::generate().unwrap();
    let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-fail-store", 1, None, 4).unwrap();

    // Registration succeeds while store is healthy; relay enters AwaitingRevocationSync.
    let mut home =
        RelayHomeClient::connect_tcp(addr, "home-fail-store", 1, &home_key, mux_cfg.clone()).await.unwrap();
    assert_eq!(server.home_state("home-fail-store"), RelayState::AwaitingRevocationSync);

    // Inject durable store save failure!
    store.set_fail_saves(true);

    // 1. Single-frame RevocationSync MUST fail and leave relay non-Active!
    let single_err = home
        .sync_revocations(1, vec![], vec![dev_rec.clone()])
        .await
        .expect_err("single-frame RevocationSync must fail when metadata_store.save fails");
    assert!(
        matches!(single_err, RelayError::Protocol(ref m) if m.contains("persist RevocationSync")),
        "unexpected error: {single_err:?}"
    );
    assert_eq!(server.home_state("home-fail-store"), RelayState::AwaitingRevocationSync);
    let gated1 = RelayClient::connect_tcp(
        addr,
        "home-fail-store",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("client must still be rejected while recovery gate is closed");
    assert!(matches!(gated1, RelayError::RelayRecovering));

    // 2. Multi-chunk RevocationSync MUST ALSO fail and leave relay non-Active!
    let chunked_err = home
        .sync_revocations_chunked(2, None, vec![], vec![dev_rec.clone()])
        .await
        .expect_err("chunked RevocationSync must fail when metadata_store.save fails");
    assert!(
        matches!(chunked_err, RelayError::Protocol(ref m) if m.contains("persist chunked RevocationSync")),
        "unexpected error: {chunked_err:?}"
    );
    assert_eq!(server.home_state("home-fail-store"), RelayState::AwaitingRevocationSync);
    let gated2 = RelayClient::connect_tcp(
        addr,
        "home-fail-store",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("client must still be rejected after failed chunked sync persist");
    assert!(matches!(gated2, RelayError::RelayRecovering));

    // 3. Once storage recovers, RevocationSync succeeds and unlocks Active!
    store.set_fail_saves(false);
    assert!(home.sync_revocations(3, vec![], vec![dev_rec]).await.unwrap());
    assert_eq!(server.home_state("home-fail-store"), RelayState::Active);

    let c_ok = RelayClient::connect_tcp(
        addr,
        "home-fail-store",
        &dev_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .expect("client must succeed once durable sync succeeds");
    c_ok.close();
    home.close();
}

/// Round-2 P1 #2: Immutable `RotationReceipt` replays exact `(Some(1), overlap_until_ms,
/// durable_ack_id)` after overlap expiry & server restart WITHOUT reactivating expired gen-1,
/// AND `RelayHomeClient::rotate_route_gen` rejects mismatched `active_route_gen` in ACK.
#[tokio::test]
async fn r2_p1_2_immutable_rotation_receipt_replay_after_expiry_and_ack_gen_mismatch() {
    let tmp = TempDirGuard::new("immutable-receipt");
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let owner_key = HomeRegistrationKey::generate().unwrap();
    let (gen1_secret, gen1_rec) = TicketIssuer::issue_device_ticket("dev-rcpt-g1", 1, None, 4).unwrap();
    let (gen2_secret, gen2_rec) = TicketIssuer::issue_device_ticket("dev-rcpt-g2", 2, None, 4).unwrap();

    // Server #1: rotate 1 -> 2 with short 120ms overlap window, then shut down.
    let store1 = durable_store(&tmp.0);
    let server1 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store1, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let mut home1 =
        RelayHomeClient::connect_tcp(server1.local_addr(), "home-rcpt", 1, &owner_key, mux_cfg.clone())
            .await
            .unwrap();
    home1.sync_revocations(1, vec![], vec![gen1_rec.clone()]).await.unwrap();
    let rot1 = home1.rotate_route_gen(2, 120).await.unwrap();
    assert_eq!(rot1.active_route_gen, 2);
    assert_eq!(rot1.previous_route_gen, Some(1));
    home1.close();
    drop(server1);

    // Wait strictly past overlap deadline before restarting Server #2!
    tokio::time::sleep(Duration::from_millis(200)).await;

    let store2 = durable_store(&tmp.0);
    let server2 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store2, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr2 = server2.local_addr();
    let mut home2 =
        RelayHomeClient::connect_tcp(addr2, "home-rcpt", 2, &owner_key, mux_cfg.clone()).await.unwrap();
    home2.sync_revocations(2, vec![], vec![gen1_rec, gen2_rec]).await.unwrap();

    // Retry rotate_route_gen(2, ..) AFTER overlap expired: MUST return the exact original receipt
    // `(Some(1), rot1.overlap_until_ms, rot1.durable_ack_id)`!
    let replay = home2.rotate_route_gen(2, 60_000).await.unwrap();
    assert_eq!(replay.active_route_gen, 2);
    assert_eq!(replay.previous_route_gen, Some(1));
    assert_eq!(replay.overlap_until_ms, rot1.overlap_until_ms);
    assert_eq!(replay.durable_ack_id, rot1.durable_ack_id);

    // Expired gen-1 ticket MUST remain rejected (replay did NOT reactivate expired overlap)!
    let gen1_err = RelayClient::connect_tcp(
        addr2,
        "home-rcpt",
        &gen1_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .err()
    .expect("expired gen-1 ticket must stay rejected after receipt replay");
    assert!(matches!(gen1_err, RelayError::AuthFailed(_)));

    // Gen-2 ticket succeeds cleanly.
    let c2 = RelayClient::connect_tcp(
        addr2,
        "home-rcpt",
        &gen2_secret,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    c2.close();
    home2.close();

    // Part B: Verify `RelayHomeClient::rotate_route_gen` rejects mismatched `active_route_gen`!
    let mock_listener = TcpListener::bind(loopback()).await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_cfg = mux_cfg.clone();
    let mock_server = tokio::spawn(async move {
        let (tcp, _) = mock_listener.accept().await.unwrap();
        let ws = accept_async(tcp).await.unwrap();
        let (mux, _opens, mut ctrl_rx) = MuxSession::spawn(ws, mock_cfg, 2, None).unwrap();
        mux.send_control(ControlMessage::RegisterHomeChallenge {
            challenge_nonce: "rot-chal".into(),
            server_time_ms: now_wall_ms(),
        })
        .unwrap();
        let _reg = ctrl_rx.recv().await.unwrap();
        mux.send_control(ControlMessage::RegisterHomeAck {
            home_route_id: "home-rot-mismatch".into(),
            route_gen: 1,
            requires_revocation_sync: true,
        })
        .unwrap();
        let _rot = ctrl_rx.recv().await.unwrap();
        // Reply with wrong active_route_gen = 99 instead of requested 2!
        mux.send_control(ControlMessage::RotateRouteGenAck {
            active_route_gen: 99,
            previous_route_gen: Some(1),
            overlap_until_ms: now_wall_ms() + 10_000,
            durable_ack_id: "bad-ack".into(),
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        mux.close();
    });

    let mut mock_home =
        RelayHomeClient::connect_tcp(mock_addr, "home-rot-mismatch", 1, &owner_key, mux_cfg.clone())
            .await
            .unwrap();
    let mismatch_err = mock_home
        .rotate_route_gen(2, 1000)
        .await
        .expect_err("mismatched RotateRouteGenAck active_route_gen must be rejected");
    assert!(
        matches!(mismatch_err, RelayError::Protocol(ref m) if m.contains("active_route_gen mismatch")),
        "expected active_route_gen mismatch error, got {mismatch_err:?}"
    );
    mock_home.close();
    let _ = mock_server.await;
}

/// Round-2 P1 #3: Dropping `open_stream()` mid-handshake right after peer receives `OPEN` and
/// sends `ACK` cleans up BOTH endpoints' slots (`max_streams = 1`), so a subsequent `open_stream()`
/// succeeds cleanly with zero leaked stream slots.
#[tokio::test]
async fn r2_p1_3_open_stream_cancel_drop_guard_releases_slot_on_both_endpoints() {
    let mut cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    cfg.max_streams = 1;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (c_ws_res, s_ws_res) = tokio::join!(
        client_async("ws://localhost/".into_client_request().unwrap(), client_io),
        accept_async(server_io),
    );
    let (c_mux, _c_opens, _c_ctrl) = MuxSession::spawn(c_ws_res.unwrap().0, cfg.clone(), 1, None).unwrap();
    let (s_mux, mut s_opens, _s_ctrl) = MuxSession::spawn(s_ws_res.unwrap(), cfg.clone(), 2, None).unwrap();

    // Start `open_stream()` future, poll it once so `OPEN` is registered & queued onto the wire,
    // wait until server receives `OPEN` and replies `ACK`, THEN drop the future BEFORE polling
    // it to completion!
    let mut open_fut = Box::pin(c_mux.open_stream(OpenMeta {
        purpose: TicketPurpose::DeviceStream,
        ticket_id: None,
        route_gen: Some(1),
    }));

    // Poll once to register pending stream & notify writer to transmit OPEN.
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(open_fut.as_mut().poll(&mut cx), Poll::Pending));

    // Server receives OPEN and accepts (sending ACK back to client!).
    let server_accepted_stream = tokio::time::timeout(Duration::from_secs(2), s_opens.recv())
        .await
        .expect("server should receive OPEN")
        .unwrap()
        .accept()
        .unwrap();
    assert_eq!(s_mux.active_stream_count(), 1);
    assert_eq!(c_mux.active_stream_count(), 1);

    // Give ACK a moment to arrive at client's reader task, then DROP `open_fut` without
    // polling it again — exercising `PendingOpenGuard::drop` racing with peer ACK!
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(open_fut);

    // Wait for client's RST to propagate to server and verify BOTH sides reach active == 0!
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if c_mux.active_stream_count() == 0 && s_mux.active_stream_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "leaked stream slot after open_stream cancel: client={}, server={}",
            c_mux.active_stream_count(),
            s_mux.active_stream_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(server_accepted_stream);

    // Now open a brand-new stream on the SAME `max_streams = 1` connection — MUST succeed!
    let next_accept = tokio::spawn(async move {
        let mut s = s_opens.recv().await.unwrap().accept().unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        s.shutdown().await.unwrap();
        got
    });
    let mut c2 = c_mux
        .open_stream(OpenMeta { purpose: TicketPurpose::DeviceStream, ticket_id: None, route_gen: Some(1) })
        .await
        .expect("subsequent open_stream with max_streams=1 must succeed after cancelled open");
    c2.write_all(b"after-cancel-ok").await.unwrap();
    c2.shutdown().await.unwrap();
    let got = next_accept.await.unwrap();
    assert_eq!(got, b"after-cancel-ok");

    c_mux.close();
    s_mux.close();
}

/// Round-2 P1 #4: In-flight `DATA` frames retain connection & global memory permits until
/// `ws_sink.send(...)` actually completes — a paused 4096-byte `DATA` frame holds counters at
/// 4096 and backpressures a second 4096-byte write until the sink finishes sending.
#[tokio::test]
async fn r2_p1_4_in_flight_data_retains_memory_permits_until_sink_completes() {
    let cfg = MuxConfig {
        initial_stream_window: 4096,
        max_frame_slice: 4096,
        max_streams: 8,
        max_total_memory_bytes: 4096,
        control_queue_capacity: 64,
        handshake_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
        stall_disconnect_timeout: Duration::from_secs(10),
        stop_line_timeout: None,
    };
    let mut server_cfg = cfg.clone();
    server_cfg.max_total_memory_bytes = 32 * 1024;
    let shared_global = Arc::new(SharedMemoryTracker::new(4096));

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let gate = GatedState::new();
    let gated_client = GatedDuplex { inner: client_io, gate: Arc::clone(&gate) };

    let (c_ws_res, s_ws_res) = tokio::join!(
        client_async("ws://localhost/".into_client_request().unwrap(), gated_client),
        accept_async(server_io),
    );
    let (c_mux, _c_opens, _c_ctrl) =
        MuxSession::spawn(c_ws_res.unwrap().0, cfg, 1, Some(Arc::clone(&shared_global))).unwrap();
    let (s_mux, mut s_opens, _s_ctrl) = MuxSession::spawn(s_ws_res.unwrap(), server_cfg, 2, None).unwrap();

    let accept_fut = async { s_opens.recv().await.unwrap().accept().unwrap() };
    let open_fut = c_mux.open_stream(OpenMeta {
        purpose: TicketPurpose::DeviceStream,
        ticket_id: None,
        route_gen: Some(1),
    });
    let (c_res, mut s_stream) = tokio::join!(open_fut, accept_fut);
    let mut c_stream = c_res.unwrap();

    // Pause underlying sink writes BEFORE sending the first 4096-byte DATA frame.
    gate.pause_writes();
    let first_chunk = vec![0x5Au8; 4096];
    let second_chunk = vec![0xA5u8; 4096];
    c_stream.write_all(&first_chunk).await.unwrap();

    // Give writer loop time to dequeue the 4096-byte DATA frame and block inside `ws_sink.send`.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While the 4096-byte DATA frame is in-flight in the paused sink, BOTH connection and global
    // memory counters MUST remain at 4096!
    assert_eq!(
        c_mux.buffered_memory_bytes(),
        4096,
        "connection memory counter must retain in-flight DATA bytes until ws_sink.send completes"
    );
    assert_eq!(
        shared_global.used_bytes(),
        4096,
        "global memory counter must retain in-flight DATA bytes until ws_sink.send completes"
    );

    // A second 4096-byte write MUST stay backpressured (`Pending`) while the first frame is in-flight!
    let second_clone = second_chunk.clone();
    let mut write2 = Box::pin(async move {
        c_stream.write_all(&second_clone).await.unwrap();
        c_stream.shutdown().await.unwrap();
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(80), &mut write2).await.is_err(),
        "second 4096-byte write must remain backpressured while 4096-byte DATA is in-flight"
    );

    // Resume sink AND start server reader so WINDOW credits return for the second chunk!
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        s_stream.read_to_end(&mut got).await.unwrap();
        s_stream.shutdown().await.unwrap();
        got
    });
    gate.resume_writes();

    tokio::time::timeout(Duration::from_secs(5), write2)
        .await
        .expect("second write should complete once in-flight sink finishes");
    let got = tokio::time::timeout(Duration::from_secs(5), reader).await.unwrap().unwrap();
    let mut expected = first_chunk;
    expected.extend_from_slice(&second_chunk);
    assert_eq!(got, expected);

    // Verify zero leaked memory after completion!
    assert_eq!(c_mux.buffered_memory_bytes(), 0);
    assert_eq!(shared_global.used_bytes(), 0);

    c_mux.close();
    s_mux.close();
}

/// Pausable `RouteMetadataStore` wrapper that intercepts a target `durable_rev` save right at
/// store entry, notifies the test, and blocks until explicitly released.
struct PausableSaveStore {
    inner: SqliteRouteMetadataStore,
    pause_on_rev: u64,
    state: Mutex<(bool, bool, Option<DurableRouteMetadata>)>, // (entered, released, captured_meta)
    entered_cv: std::sync::Condvar,
    release_cv: std::sync::Condvar,
}

impl PausableSaveStore {
    fn new(pause_on_rev: u64) -> Self {
        Self {
            inner: SqliteRouteMetadataStore::open_in_memory().unwrap(),
            pause_on_rev,
            state: Mutex::new((false, false, None)),
            entered_cv: std::sync::Condvar::new(),
            release_cv: std::sync::Condvar::new(),
        }
    }

    fn wait_until_paused(&self, timeout: Duration) -> DurableRouteMetadata {
        let mut guard = self.state.lock().unwrap();
        let deadline = std::time::Instant::now() + timeout;
        while !guard.0 {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for store save pause");
            let (g, _) = self.entered_cv.wait_timeout(guard, rem).unwrap();
            guard = g;
        }
        guard.2.clone().expect("captured paused metadata")
    }

    fn resume(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.1 = true;
        self.release_cv.notify_all();
    }
}

impl RouteMetadataStore for PausableSaveStore {
    fn load(&self, home_route_id: &str) -> wovra_relay::Result<Option<DurableRouteMetadata>> {
        self.inner.load(home_route_id)
    }

    fn save(&self, meta: &DurableRouteMetadata) -> wovra_relay::Result<()> {
        if meta.durable_rev == self.pause_on_rev {
            let mut guard = self.state.lock().unwrap();
            if !guard.0 {
                guard.0 = true;
                guard.2 = Some(meta.clone());
                self.entered_cv.notify_all();
                while !guard.1 {
                    guard = self.release_cv.wait(guard).unwrap();
                }
            }
        }
        self.inner.save(meta)
    }
}

/// Round-3 P1 #1: Per-route serialization across registration, single-frame/chunked
/// `RevocationSync`, and `RotateRouteGen` + monotonic `durable_rev` guard ensure an old
/// connection paused at store entry can NEVER overwrite a newer gen-2 rotation & receipt!
#[tokio::test]
async fn r3_p1_1_per_route_serialization_and_monotonic_durable_rev_for_single_and_chunked_sync() {
    for use_chunked in [false, true] {
        let route_id = if use_chunked { "home-r3-chunked" } else { "home-r3-single" };
        let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        // durable_rev=1 is RegisterHome for conn1; durable_rev=2 is conn1's RevocationSync!
        let store = Arc::new(PausableSaveStore::new(2));
        let server = RelayServer::bind(
            loopback(),
            RelayServerConfig {
                mux: mux_cfg.clone(),
                metadata_store: Arc::clone(&store) as Arc<dyn RouteMetadataStore>,
                ..RelayServerConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let owner_key = Arc::new(HomeRegistrationKey::generate().unwrap());
        let (_s1, r1) = TicketIssuer::issue_device_ticket("dev-r3-g1", 1, None, 2).unwrap();
        let (s2, r2) = TicketIssuer::issue_device_ticket("dev-r3-g2", 2, None, 2).unwrap();

        // 1. Old Home connection registers (saves durable_rev=1) and starts RevocationSync
        //    (pauses right at store entry with durable_rev=2!).
        let mut home1 =
            RelayHomeClient::connect_tcp(addr, route_id, 1, &owner_key, mux_cfg.clone()).await.unwrap();
        let r1_for_h1 = r1.clone();
        let h1_sync = tokio::spawn(async move {
            let res = if use_chunked {
                home1.sync_revocations_chunked(1, None, vec![], vec![r1_for_h1]).await
            } else {
                home1.sync_revocations(1, vec![], vec![r1_for_h1]).await
            };
            (home1, res)
        });

        let store_wait = Arc::clone(&store);
        let stale_captured_meta =
            tokio::task::spawn_blocking(move || store_wait.wait_until_paused(Duration::from_secs(3)))
                .await
                .unwrap();
        assert_eq!(stale_captured_meta.durable_rev, 2);
        assert_eq!(stale_captured_meta.current_route_gen, 1);

        // 2. While old conn1 is paused at store entry, reconnect Home (conn2) to register, sync,
        //    and rotate to gen 2. Per-route async mutex cleanly serializes conn2 behind conn1's
        //    in-flight durable save so they never interleave!
        let key_h2 = Arc::clone(&owner_key);
        let cfg_h2 = mux_cfg.clone();
        let route_h2 = route_id.to_string();
        let r1_h2 = r1.clone();
        let r2_h2 = r2.clone();
        let mut h2_task = tokio::spawn(async move {
            let mut home2 = RelayHomeClient::connect_tcp(addr, &route_h2, 1, &key_h2, cfg_h2).await.unwrap();
            assert!(home2.sync_revocations(2, vec![], vec![r1_h2, r2_h2]).await.unwrap());
            let rot = home2.rotate_route_gen(2, 5_000).await.unwrap();
            (home2, rot)
        });

        // Confirm conn2 is serialized behind conn1's paused store save (does not race!).
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut h2_task).await.is_err(),
            "conn2 registration/rotation must serialize behind conn1's in-flight durable save"
        );

        // 3. Resume conn1's paused save -> conn1 completes cleanly, conn2 immediately acquires
        //    the per-route mutex, registers, syncs, and rotates to gen 2!
        store.resume();
        let (home1, h1_res) = tokio::time::timeout(Duration::from_secs(5), h1_sync).await.unwrap().unwrap();
        assert!(h1_res.is_ok());

        let (home2, rot2) = tokio::time::timeout(Duration::from_secs(5), h2_task).await.unwrap().unwrap();
        assert_eq!(rot2.active_route_gen, 2);
        assert_eq!(rot2.previous_route_gen, Some(1));

        // 4. Verify durable metadata in store is strictly at gen 2 with its receipt intact!
        let persisted = store.load(route_id).unwrap().expect("persisted metadata");
        assert_eq!(persisted.current_route_gen, 2);
        let rcpt = persisted.last_rotation_receipt.as_ref().expect("durable rotation receipt must be intact");
        assert_eq!(rcpt.new_route_gen, 2);
        assert_eq!(rcpt.previous_route_gen, Some(1));
        assert_eq!(rcpt.durable_ack_id, rot2.durable_ack_id);

        // 5. Belt-and-suspenders: even if a stale delayed save from conn1 (durable_rev=2, gen=1)
        //    is replayed directly at the store AFTER gen-2 rotation, monotonic `durable_rev` CAS
        //    MUST reject it and preserve gen 2 + receipt!
        let stale_err =
            store.save(&stale_captured_meta).expect_err("stale delayed durable_rev save must be rejected");
        assert!(matches!(stale_err, RelayError::Storage(_)));
        let persisted_after = store.load(route_id).unwrap().unwrap();
        assert_eq!(persisted_after, persisted);

        // Confirm gen-2 client authenticates cleanly against live server.
        let c2 = RelayClient::connect_tcp(
            addr,
            route_id,
            &s2,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux_cfg.clone(),
        )
        .await
        .unwrap();
        c2.close();
        home1.close();
        home2.close();
    }
}

/// Round-3 P1 #2: Cross-platform crash-safe `SqliteRouteMetadataStore` (`PRAGMA synchronous = FULL`,
/// `BEGIN IMMEDIATE`) persists pinned pubkey + rotation receipt across server restarts and rejects
/// stale `durable_rev` / regressed `current_route_gen`.
#[tokio::test]
async fn r3_p1_2_sqlite_route_metadata_store_crash_safe_restart_and_monotonic_rev() {
    let tmp = TempDirGuard::new("sqlite-store");
    let db_path = tmp.0.join("relay-meta.sqlite3");
    let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let owner_key = HomeRegistrationKey::generate().unwrap();
    let attacker_key = HomeRegistrationKey::generate().unwrap();
    let (_s1, r1) = TicketIssuer::issue_device_ticket("dev-sql-g1", 1, None, 2).unwrap();
    let (s2, r2) = TicketIssuer::issue_device_ticket("dev-sql-g2", 2, None, 2).unwrap();

    // Server #1 backed by SQLite durable store.
    let store1 = Arc::new(SqliteRouteMetadataStore::open(&db_path).unwrap());
    let server1 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store1, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let mut home1 =
        RelayHomeClient::connect_tcp(server1.local_addr(), "home-sql", 1, &owner_key, mux_cfg.clone())
            .await
            .unwrap();
    home1.sync_revocations(1, vec![], vec![r1.clone()]).await.unwrap();
    let rot1 = home1.rotate_route_gen(2, 5_000).await.unwrap();
    home1.close();
    drop(server1);

    // Server #2 reopens the exact same SQLite file!
    let store2 = Arc::new(SqliteRouteMetadataStore::open(&db_path).unwrap());
    let loaded = store2.load("home-sql").unwrap().expect("sqlite row persisted");
    assert_eq!(loaded.current_route_gen, 2);
    assert_eq!(
        loaded.last_rotation_receipt.as_ref().map(|r| r.durable_ack_id.as_str()),
        Some(rot1.durable_ack_id.as_str())
    );

    // Verify monotonic durable_rev guard directly in SQLite `BEGIN IMMEDIATE` transaction!
    let mut stale = loaded.clone();
    stale.current_route_gen = 1;
    assert!(matches!(store2.save(&stale), Err(RelayError::Storage(_))));

    let server2 = RelayServer::bind(
        loopback(),
        RelayServerConfig { mux: mux_cfg.clone(), metadata_store: store2, ..RelayServerConfig::default() },
    )
    .await
    .unwrap();
    let addr2 = server2.local_addr();

    // Attacker cannot hijack persisted SQLite route; stale route_gen=1 rejected.
    assert!(matches!(
        RelayHomeClient::connect_tcp(addr2, "home-sql", 2, &attacker_key, mux_cfg.clone()).await,
        Err(RelayError::AuthFailed(_))
    ));
    assert!(matches!(
        RelayHomeClient::connect_tcp(addr2, "home-sql", 1, &owner_key, mux_cfg.clone()).await,
        Err(RelayError::AuthFailed(_))
    ));

    // Owner reconnects, replays lost ACK idempotently, and serves gen-2 clients.
    let mut home2 =
        RelayHomeClient::connect_tcp(addr2, "home-sql", 2, &owner_key, mux_cfg.clone()).await.unwrap();
    let rot_replay = home2.rotate_route_gen(2, 5_000).await.unwrap();
    assert_eq!(rot_replay.durable_ack_id, rot1.durable_ack_id);
    assert_eq!(rot_replay.overlap_until_ms, rot1.overlap_until_ms);

    home2.sync_revocations(2, vec![], vec![r1, r2]).await.unwrap();
    let c2 = RelayClient::connect_tcp(
        addr2,
        "home-sql",
        &s2,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux_cfg.clone(),
    )
    .await
    .unwrap();
    c2.close();
    home2.close();
}

/// Round-3 P1 #3: Dropping `open_stream()` BEFORE the peer ever calls `accept_stream()`
/// delivers a pre-accept `RST(stream_id, stream_gen)` that cancels the queued entry in
/// `pending_inbound_opens` — neither endpoint leaks a slot (`max_streams = 1`), no stale `ACK`
/// is sent, and a subsequent `open_stream()` succeeds cleanly.
#[tokio::test]
async fn r3_p1_3_pre_accept_rst_cancels_pending_inbound_open_with_max_streams_1() {
    let mut cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    cfg.max_streams = 1;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (c_ws_res, s_ws_res) = tokio::join!(
        client_async("ws://localhost/".into_client_request().unwrap(), client_io),
        accept_async(server_io),
    );
    let (c_mux, _c_opens, _c_ctrl) = MuxSession::spawn(c_ws_res.unwrap().0, cfg.clone(), 1, None).unwrap();
    let (s_mux, mut s_opens, _s_ctrl) = MuxSession::spawn(s_ws_res.unwrap(), cfg.clone(), 2, None).unwrap();

    // 1. Client polls `open_stream()` once to enqueue `OPEN(1, 1)` onto the wire.
    let mut open_fut = Box::pin(c_mux.open_stream(OpenMeta {
        purpose: TicketPurpose::DeviceStream,
        ticket_id: None,
        route_gen: Some(1),
    }));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(open_fut.as_mut().poll(&mut cx), Poll::Pending));

    // Give server's reader time to receive `OPEN(1, 1)` into `pending_inbound_opens` and `s_opens`
    // WITHOUT calling `accept_stream()` yet!
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(s_mux.active_stream_count(), 0);

    // 2. Drop `open_fut` BEFORE server ever calls `accept` -> client emits pre-accept `RST(1, 1)`!
    drop(open_fut);

    // Wait for `RST(1, 1)` to arrive and cancel `pending_inbound_opens[1]` on server!
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(c_mux.active_stream_count(), 0);
    assert_eq!(s_mux.active_stream_count(), 0);

    // 3. Server calls `accept_next_stream(&mut s_opens)` while client opens a brand-new stream
    //    on the SAME `max_streams = 1` connection: the cancelled OPEN(1, 1) MUST be skipped
    //    without allocating a live slot or emitting ACK, and stream 2 MUST succeed!
    let server_accept = tokio::spawn(async move {
        let mut s = MuxSession::accept_next_stream(&mut s_opens)
            .await
            .expect("second valid stream must be accepted after skipping cancelled pre-accept OPEN");
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        s.shutdown().await.unwrap();
        got
    });

    let mut c2 = c_mux
        .open_stream(OpenMeta { purpose: TicketPurpose::DeviceStream, ticket_id: None, route_gen: Some(1) })
        .await
        .expect("subsequent open_stream with max_streams=1 must succeed after pre-accept RST");
    c2.write_all(b"pre-accept-rst-skipped-cleanly").await.unwrap();
    c2.shutdown().await.unwrap();
    let got = server_accept.await.unwrap();
    assert_eq!(got, b"pre-accept-rst-skipped-cleanly");

    drop(c2);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if c_mux.active_stream_count() == 0 && s_mux.active_stream_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expected both sides active == 0, got client={}, server={}",
            c_mux.active_stream_count(),
            s_mux.active_stream_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    c_mux.close();
    s_mux.close();
}

/// Round-4 P1 #1: `simulate_hibernation_wake` acquires the per-route mutation mutex and rehydrates
/// `durable_rev`, so waking while a single-frame OR chunked `RevocationSync` save is paused at
/// store entry never races or leaves `durable_rev` stale on subsequent Home re-registration.
#[tokio::test]
async fn r4_p1_1_hibernation_wake_serialized_with_in_flight_sync_save_and_reregister() {
    for use_chunked in [false, true] {
        let route_id = if use_chunked { "home-r4-wake-chunked" } else { "home-r4-wake-single" };
        let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        // durable_rev=1 is RegisterHome; durable_rev=2 is RevocationSync!
        let store = Arc::new(PausableSaveStore::new(2));
        let server = Arc::new(
            RelayServer::bind(
                loopback(),
                RelayServerConfig {
                    mux: mux_cfg.clone(),
                    metadata_store: Arc::clone(&store) as Arc<dyn RouteMetadataStore>,
                    ..RelayServerConfig::default()
                },
            )
            .await
            .unwrap(),
        );
        let addr = server.local_addr();

        let owner_key = HomeRegistrationKey::generate().unwrap();
        let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-r4-wake", 1, None, 4).unwrap();

        let mut home1 =
            RelayHomeClient::connect_tcp(addr, route_id, 1, &owner_key, mux_cfg.clone()).await.unwrap();

        let rec_for_h1 = dev_rec.clone();
        let h1_sync = tokio::spawn(async move {
            let res = if use_chunked {
                home1.sync_revocations_chunked(1, None, vec![], vec![rec_for_h1]).await
            } else {
                home1.sync_revocations(1, vec![], vec![rec_for_h1]).await
            };
            (home1, res)
        });

        // Wait until home1's RevocationSync save (durable_rev=2) is paused right at store entry.
        let store_wait = Arc::clone(&store);
        let paused_meta =
            tokio::task::spawn_blocking(move || store_wait.wait_until_paused(Duration::from_secs(3)))
                .await
                .unwrap();
        assert_eq!(paused_meta.durable_rev, 2);

        // Invoke `simulate_hibernation_wake` while the sync save is paused -> MUST serialize
        // behind the per-route mutex instead of racing!
        let server_wake = Arc::clone(&server);
        let route_wake = route_id.to_string();
        let mut wake_task =
            tokio::spawn(async move { server_wake.simulate_hibernation_wake(&route_wake).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut wake_task).await.is_err(),
            "simulate_hibernation_wake must serialize behind in-flight RevocationSync save"
        );

        // Resume paused save -> sync completes, then wake acquires mutex & resets route cleanly!
        store.resume();
        let (home1, h1_res) = tokio::time::timeout(Duration::from_secs(5), h1_sync).await.unwrap().unwrap();
        assert!(h1_res.is_ok());
        tokio::time::timeout(Duration::from_secs(5), wake_task).await.unwrap().unwrap();
        assert_eq!(server.home_state(route_id), RelayState::AwaitingHomeReregisterAndRevocationSync);

        // Fresh Home Ed25519 re-registration + RevocationSync MUST succeed cleanly (no stale
        // `durable_rev 2 <= existing 2` error)!
        let mut home2 = RelayHomeClient::connect_tcp(addr, route_id, 1, &owner_key, mux_cfg.clone())
            .await
            .expect("fresh Home re-registration after serialized hibernation wake must succeed");
        let active = if use_chunked {
            home2
                .sync_revocations_chunked(2, None, vec![], vec![dev_rec])
                .await
                .expect("chunked RevocationSync after wake must succeed")
        } else {
            home2
                .sync_revocations(2, vec![], vec![dev_rec])
                .await
                .expect("single-frame RevocationSync after wake must succeed")
        };
        assert!(active);
        assert_eq!(server.home_state(route_id), RelayState::Active);

        let c_ok = RelayClient::connect_tcp(
            addr,
            route_id,
            &dev_secret,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux_cfg.clone(),
        )
        .await
        .unwrap();
        c_ok.close();
        home1.close();
        home2.close();
    }
}

/// Round-4 P1 #2: Replacement Home registration is staged WITHOUT mutating `RelayState` until
/// AFTER durable `save` succeeds, and old Home disconnect cleanup acquires the SAME per-route
/// mutex and rechecks `home_conn_id`, so dropping old Home during a paused replacement save
/// NEVER leaves the replacement Home stuck in `AwaitingHomeReregisterAndRevocationSync`!
#[tokio::test]
async fn r4_p1_2_replacement_registration_staged_and_serialized_against_old_home_disconnect() {
    for use_chunked in [false, true] {
        let route_id = if use_chunked { "home-r4-repl-chunked" } else { "home-r4-repl-single" };
        let mux_cfg = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
        // rev 1 = old Home register, rev 2 = old Home sync, rev 3 = replacement Home register!
        let store = Arc::new(PausableSaveStore::new(3));
        let server = RelayServer::bind(
            loopback(),
            RelayServerConfig {
                mux: mux_cfg.clone(),
                metadata_store: Arc::clone(&store) as Arc<dyn RouteMetadataStore>,
                ..RelayServerConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();

        let owner_key = Arc::new(HomeRegistrationKey::generate().unwrap());
        let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-r4-repl", 1, None, 4).unwrap();

        // 1. Old Home registers (rev=1) and syncs (rev=2) -> Active.
        let mut home1 =
            RelayHomeClient::connect_tcp(addr, route_id, 1, &owner_key, mux_cfg.clone()).await.unwrap();
        assert!(home1.sync_revocations(1, vec![], vec![dev_rec.clone()]).await.unwrap());
        assert_eq!(server.home_state(route_id), RelayState::Active);

        // 2. Start replacement Home registration (pauses at store entry with durable_rev=3!).
        let key2 = Arc::clone(&owner_key);
        let cfg2 = mux_cfg.clone();
        let route2 = route_id.to_string();
        let h2_connect =
            tokio::spawn(async move { RelayHomeClient::connect_tcp(addr, &route2, 1, &key2, cfg2).await });

        let store_wait = Arc::clone(&store);
        let paused_reg =
            tokio::task::spawn_blocking(move || store_wait.wait_until_paused(Duration::from_secs(3)))
                .await
                .unwrap();
        assert_eq!(paused_reg.durable_rev, 3);

        // Verify replacement registration has NOT prematurely mutated RelayState before save!
        assert_eq!(server.home_state(route_id), RelayState::Active);

        // 3. Drop/close old Home while replacement registration is paused in durable save, and
        //    give old Home's disconnect handler time to hit `route_lock.lock().await`!
        home1.close();
        drop(home1);
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 4. Release replacement registration save -> commits `home_conn_id` +
        //    `AwaitingRevocationSync` atomically, then old Home's cleanup acquires `route_lock`,
        //    rechecks `home_conn_id` (mismatch!), and leaves replacement Home untouched!
        store.resume();
        let mut home2 = tokio::time::timeout(Duration::from_secs(5), h2_connect)
            .await
            .unwrap()
            .unwrap()
            .expect("replacement Home registration must succeed");

        // Give old Home's serialized disconnect cleanup a chance to run and prove it did NOT
        // clobber `home2`'s `AwaitingRevocationSync` state!
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(server.home_state(route_id), RelayState::AwaitingRevocationSync);

        // Both single-frame AND chunked RevocationSync on replacement Home MUST succeed cleanly!
        let active = if use_chunked {
            home2
                .sync_revocations_chunked(2, None, vec![], vec![dev_rec])
                .await
                .expect("chunked RevocationSync on replacement Home must succeed")
        } else {
            home2
                .sync_revocations(2, vec![], vec![dev_rec])
                .await
                .expect("single-frame RevocationSync on replacement Home must succeed")
        };
        assert!(active);
        assert_eq!(server.home_state(route_id), RelayState::Active);

        let c_ok = RelayClient::connect_tcp(
            addr,
            route_id,
            &dev_secret,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux_cfg.clone(),
        )
        .await
        .unwrap();
        c_ok.close();
        home2.close();
    }
}

/// A Home without devices sends nothing for hours. Its heartbeats keep it registered, and tell
/// it when the relay is no longer there.
#[tokio::test]
async fn heartbeats_keep_a_quiet_home_registered_and_notice_a_silent_relay() {
    let mut mux = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    mux.idle_timeout = Duration::from_millis(600);
    let server = RelayServer::bind(loopback(), RelayServerConfig { mux, ..RelayServerConfig::default() })
        .await
        .unwrap();
    let key = HomeRegistrationKey::generate().unwrap();
    let mux = fast_mux_cfg(16 * 1024, 4096, Duration::from_secs(10));
    let mut home =
        RelayHomeClient::connect_tcp(server.local_addr(), "home-quiet", 1, &key, mux).await.unwrap();
    home.sync_revocations(1, vec![], vec![]).await.unwrap();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        home.heartbeat().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.home_state("home-quiet"), RelayState::Active);
    assert!(home.silent_for() < Duration::from_millis(400), "{:?}", home.silent_for());

    // Without them the relay gives the registration up.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_ne!(server.home_state("home-quiet"), RelayState::Active);
    assert!(home.silent_for() >= Duration::from_millis(400));
}
