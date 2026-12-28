use futures_util::{SinkExt, StreamExt};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use wovra_client::{OpenConfig, WovraClient};
use wovra_core::home::Role;
use wovra_net::{
    HomeServer, HomeServerConfig, NetError, PairedIdentity, PairingRelayEndpoint, QrPayloadV2, RouteSelector,
    SessionAccessSpec, SyncClient, SyncClientOptions, admin_approve_pairing, admin_bind_runner_host,
    admin_create_invite, client::connect_mtls_routed, pair_ack_v2, pair_begin_v2, pair_finish_v2,
    runner_host_binding,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, PROTOCOL_VERSION, decode, encode, envelope,
    v1::{self, envelope::Body},
};
use wovra_relay::{
    BucketSpec, HomeRegistrationKey, MuxConfig, RelayClient, RelayHomeClient, RelayRateLimitConfig,
    RelayServer, RelayServerConfig, TicketIssuer, TicketPurpose, TicketTransport,
};

#[tokio::test]
async fn relay_pairing_v2_requires_inner_invite_and_durable_pickup_then_syncs_over_mtls() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = HomeServerConfig::local(dir.path().join("home"), "ws-relay");
    cfg.project_defaults.default_allowed_paths = vec!["README.md".into()];
    let mut home = HomeServer::start(cfg).await.unwrap();
    let runtime = home.runtime();
    let mux = MuxConfig::default();
    let relay = RelayServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        RelayServerConfig {
            rate_limits: RelayRateLimitConfig {
                per_pairing_ticket: BucketSpec::new(32.0, 0.0),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let relay_addr = relay.local_addr();
    let route = "wovra-home";
    let now = wovra_net::pairing::now_wall_ms();
    let registration = HomeRegistrationKey::generate().unwrap();
    let (pair_ticket, pair_record) =
        TicketIssuer::issue_pairing_ticket("pair-phone", 1, 120_000, now, 16).unwrap();
    let (device_ticket, device_record) = TicketIssuer::issue_device_ticket("phone", 1, None, 16).unwrap();
    let mut relay_home =
        RelayHomeClient::connect_tcp(relay_addr, route, 1, &registration, mux.clone()).await.unwrap();
    assert!(relay_home.sync_revocations(1, vec![], vec![pair_record, device_record]).await.unwrap());
    home.attach_relay(relay_home).unwrap();

    let invite = runtime
        .create_invite_v2(
            Some(120),
            Some((
                PairingRelayEndpoint {
                    relay_url: format!("ws://{relay_addr}"),
                    home_route_id: route.to_owned(),
                },
                &pair_ticket,
            )),
        )
        .unwrap();
    let pair_client = RelayClient::connect_tcp(
        relay_addr,
        route,
        &pair_ticket,
        TicketPurpose::Pairing,
        TicketTransport::Header,
        mux.clone(),
    )
    .await
    .unwrap();
    // Occupy a loopback port without accepting its connections so the LAN handshake times out.
    let dead_lan = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let unavailable_addr = dead_lan.local_addr().unwrap().to_string();
    let pair_router = RouteSelector::new(pair_client, Duration::from_millis(100), Duration::from_secs(15));
    let mut qr: QrPayloadV2 = serde_json::from_str(&invite.qr_payload).unwrap();
    qr.endpoints.pairing_addr = unavailable_addr.clone();
    assert_ne!(qr.invite_token, qr.pairing_route_ticket.as_deref().unwrap());

    let mut invalid = qr.clone();
    invalid.invite_token = pair_ticket.expose_secret().to_owned();
    assert!(invalid.validate(now).is_err());
    invalid.invite_token = "not-the-inner-invite".into();
    assert!(
        pair_begin_v2(&serde_json::to_string(&invalid).unwrap(), "Phone", Some(&pair_router)).await.is_err()
    );
    let mut invalid = qr.clone();
    invalid.pairing_route_ticket = Some(device_ticket.expose_secret().to_owned());
    assert!(matches!(
        pair_begin_v2(&serde_json::to_string(&invalid).unwrap(), "Phone", Some(&pair_router)).await,
        Err(NetError::PairingFailed(message)) if message.contains("does not match")
    ));

    let qr_json = serde_json::to_string(&qr).unwrap();
    let pairing = pair_begin_v2(&qr_json, "Phone", Some(&pair_router)).await.unwrap();
    runtime
        .approve_pairing_with_route_ticket(
            &pairing.pairing_id,
            &pairing.short_code,
            Some("phone"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
            Some(&device_ticket),
        )
        .unwrap();
    assert!(pair_begin_v2(&qr_json, "Second phone", Some(&pair_router)).await.is_err());
    assert!(pair_ack_v2(&pairing, Some(&pair_router)).await.is_err());

    let failed = pair_finish_v2(&pairing, Duration::from_secs(3), Some(&pair_router), |_| {
        Err(NetError::Storage("test callback failed".into()))
    })
    .await;
    assert!(matches!(failed, Err(NetError::Storage(_))));

    let mut credentials = pair_finish_v2(&pairing, Duration::from_secs(3), Some(&pair_router), |creds| {
        assert_eq!(creds.device_route_ticket.as_deref().unwrap(), device_ticket.expose_secret());
        std::fs::write(dir.path().join("paired.json"), serde_json::to_vec(creds)?)?;
        Ok(())
    })
    .await
    .unwrap();
    pair_ack_v2(&pairing, Some(&pair_router)).await.unwrap();
    assert!(
        pair_finish_v2(&pairing, Duration::from_secs(3), Some(&pair_router), |_| panic!("already collected"))
            .await
            .is_err()
    );
    assert!(dir.path().join("paired.json").is_file());

    assert!(
        RelayClient::connect_tcp(
            relay_addr,
            route,
            &pair_ticket,
            TicketPurpose::DeviceStream,
            TicketTransport::Header,
            mux.clone(),
        )
        .await
        .is_err()
    );
    let device = RelayClient::connect_tcp(
        relay_addr,
        route,
        &device_ticket,
        TicketPurpose::DeviceStream,
        TicketTransport::Header,
        mux,
    )
    .await
    .unwrap();
    credentials.identity.sync_addr = unavailable_addr;
    let client = Arc::new(
        WovraClient::open_with(
            dir.path().join("phone.db"),
            OpenConfig { workspace: "ws-relay".into(), ..Default::default() },
        )
        .unwrap(),
    );
    let mut options = SyncClientOptions::mobile(dir.path().join("staging"));
    options.routes =
        Some(Arc::new(RouteSelector::new(device, Duration::from_millis(100), Duration::from_secs(15))));
    runtime.submit_as_operator("relay-task", "main", "synced through the blind relay").unwrap();
    let sync =
        SyncClient::connect_with_options(Arc::clone(&client), credentials.identity, "main".into(), options)
            .await
            .unwrap();
    assert!(sync.status().connected);
    assert!(
        client
            .page("main", None, 20)
            .unwrap()
            .blocks
            .iter()
            .any(|block| block.text == "synced through the blind relay")
    );
    assert!(relay.metrics().active_bridged_streams > 0);
    sync.shutdown().await;
    home.stop().await;
}

#[tokio::test]
async fn configured_home_issues_tls_routes_for_pairing_sync_and_runner_after_restart() {
    const PKI_DIR: &str = "WOVRA_TEST_OUTER_RELAY_PKI";
    let Some(pki) = std::env::var_os(PKI_DIR) else {
        let pki = tempfile::tempdir().unwrap();
        write_test_relay_pki(pki.path());
        // Install the private test CA in an isolated process. Production still uses its default
        // roots when the override is absent, and other tests never see this one.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "configured_home_issues_tls_routes_for_pairing_sync_and_runner_after_restart"])
            .env(PKI_DIR, pki.path())
            .env("WOVRA_RELAY_CA_FILE", pki.path().join("ca.pem"))
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let relay = RelayServer::bind(SocketAddr::from(([127, 0, 0, 1], 0)), Default::default()).await.unwrap();
    let (tls_relay, tls_task) = tls_relay_proxy(Path::new(&pki), relay.local_addr()).await;
    let mut config = HomeServerConfig::local(dir.path().join("home"), "ws-configured-relay");
    config.relay_url = Some(format!("wss://{tls_relay}"));
    config.advertise_host = Some("127.0.0.2".into());
    config.project_defaults.default_allowed_paths = vec!["README.md".into()];
    let first = HomeServer::start(config.clone()).await.unwrap();
    let mut admin = first.runtime().issue_local_operator_identity().unwrap();
    admin.sync_addr = admin.sync_addr.replace("127.0.0.2", "127.0.0.1");
    let invite = admin_create_invite(&admin, Some(120)).await.unwrap();
    let qr: QrPayloadV2 = serde_json::from_str(&invite.qr_payload).unwrap();
    assert!(qr.endpoints.pairing_addr.starts_with("127.0.0.2:"));
    let wrong_ca = RouteSelector::configured(
        qr.relay_credential().unwrap(),
        TicketPurpose::Pairing,
        Some(include_str!("../../../ios/WovraApp/Resources/WovraRelayCA.pem").into()),
    )
    .unwrap();
    assert!(matches!(
        pair_begin_v2(&invite.qr_payload, "relay mobile", Some(&wrong_ca)).await,
        Err(NetError::PairingFailed(message)) if message.contains("outer relay TLS verification failed")
    ));
    let pairing = pair_begin_v2(&invite.qr_payload, "relay mobile", None).await.unwrap();
    admin_approve_pairing(
        &admin,
        &pairing.pairing_id,
        &pairing.short_code,
        Some("relay-mobile"),
        &["Read".into(), "Submit".into(), "Execute".into()],
        SessionAccessSpec::All,
    )
    .await
    .unwrap();
    let saved_path = dir.path().join("paired.json");
    let credentials = pair_finish_v2(&pairing, Duration::from_secs(10), None, |saved| {
        std::fs::write(&saved_path, serde_json::to_vec(&saved.identity)?)?;
        Ok(())
    })
    .await
    .unwrap();
    assert!(credentials.identity.relay.is_some());
    let fingerprint = wovra_store::host_fingerprint(
        "ws-configured-relay",
        &first.runtime().status(false).unwrap().home_id,
        "macos",
        "fixture-runner",
    );
    let binding = admin_bind_runner_host(
        &admin,
        "relay-mobile",
        &fingerprint,
        &wovra_store::HostChoice::New { label: "fixture Runner".into(), os_family: "macos".into() },
    )
    .await
    .unwrap();
    first.stop().await;
    let home = HomeServer::start(config).await.unwrap();
    let mut admin = home.runtime().issue_local_operator_identity().unwrap();
    admin.sync_addr = admin.sync_addr.replace("127.0.0.2", "127.0.0.1");
    // The production invite endpoint waits for the fresh registration and snapshot acknowledgement.
    let fresh = admin_create_invite(&admin, Some(120)).await.unwrap();
    let fresh: QrPayloadV2 = serde_json::from_str(&fresh.qr_payload).unwrap();
    assert_eq!(qr.endpoints.relay, fresh.endpoints.relay);
    let identity: PairedIdentity = serde_json::from_slice(&std::fs::read(saved_path).unwrap()).unwrap();
    let saved_binding = runner_host_binding(&identity).await.unwrap().unwrap();
    assert_eq!(saved_binding, binding);
    let stream = connect_mtls_routed(&identity, None).await.unwrap();
    let request = format!("wss://{}/v1/runner", identity.sync_addr).into_client_request().unwrap();
    let (mut runner, _) = tokio_tungstenite::client_async(request, stream).await.unwrap();
    let hello = envelope(
        &identity.workspace,
        "runner-after-restart",
        Body::Hello(v1::Hello {
            versions: vec![PROTOCOL_VERSION],
            features: vec![wovra_protocol::FEATURE_VERIFICATION_JOB_V2.into()],
            ..Default::default()
        }),
    );
    runner.send(encode(&hello).unwrap().into()).await.unwrap();
    let response =
        tokio::time::timeout(Duration::from_secs(5), runner.next()).await.unwrap().unwrap().unwrap();
    let response = decode(&response.into_data(), DEFAULT_MAX_FRAME).unwrap();
    assert!(
        matches!(response.body, Some(Body::Welcome(w)) if w.features.iter().any(|f| f == wovra_protocol::FEATURE_VERIFICATION_JOB_V2))
    );
    runner.close(None).await.unwrap();
    let client = Arc::new(
        WovraClient::open_with(
            dir.path().join("mobile.db"),
            OpenConfig { workspace: "ws-configured-relay".into(), ..Default::default() },
        )
        .unwrap(),
    );
    home.runtime().submit_as_operator("post-restart", "main", "reconnected over saved relay route").unwrap();
    let sync = SyncClient::connect(Arc::clone(&client), identity, "main".into()).await.unwrap();
    assert!(
        client
            .page("main", None, 20)
            .unwrap()
            .blocks
            .iter()
            .any(|block| block.text == "reconnected over saved relay route")
    );
    sync.shutdown().await;
    home.stop().await;
    tls_task.abort();
}

fn write_test_relay_pki(dir: &Path) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut server = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = server.signed_by(&key, &ca, &ca_key).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
    std::fs::write(dir.join("relay.der"), server.der()).unwrap();
    std::fs::write(dir.join("relay-key.der"), key.serialize_der()).unwrap();
}

async fn tls_relay_proxy(dir: &Path, relay: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let cert = CertificateDer::from(std::fs::read(dir.join("relay.der")).unwrap());
    let key = PrivatePkcs8KeyDer::from(std::fs::read(dir.join("relay-key.der")).unwrap());
    let config = rustls::ServerConfig::builder_with_provider(wovra_net::pki::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let accept = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let accept = accept.clone();
            while connections.try_join_next().is_some() {}
            connections.spawn(async move {
                if let (Ok(mut client), Ok(mut backend)) =
                    (accept.accept(socket).await, tokio::net::TcpStream::connect(relay).await)
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
                }
            });
        }
    });
    (addr, task)
}
