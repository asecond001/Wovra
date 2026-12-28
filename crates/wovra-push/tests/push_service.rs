use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    },
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tempfile::TempDir;
use wovra_push::{
    store::{MAX_BINDINGS_PER_DEVICE, MAX_REGISTRATIONS_PER_DEVICE},
    *,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const TEAM: &str = "TEAM123456";
const KEY: &str = "KEY1234567";
const WALL: u64 = 1_800_000_000_000;

fn new_key() -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    (Zeroizing::new(doc.as_ref().to_vec()), pair.public_key().as_ref().to_vec())
}

fn pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"))
}

/// Verifies an ES256 JWT and returns `(header, claims)`.
fn verify_jwt(jwt: &str, public_key: &[u8]) -> Option<(Value, Value)> {
    let (input, sig) = jwt.rsplit_once('.')?;
    let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key).verify(input.as_bytes(), &sig).ok()?;
    let (header, claims) = input.split_once('.')?;
    let parse = |part: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok();
    Some((parse(header)?, parse(claims)?))
}

fn token(seed: u8) -> RedactedToken {
    RedactedToken::new(format!("{seed:02x}").repeat(32)).unwrap()
}

fn device(id: &str) -> AuthenticatedDevice {
    AuthenticatedDevice::from_authenticated_peer(id).unwrap()
}

fn registration(device_id: &str, workspace: &str, seed: u8) -> PushRegistration {
    PushRegistration {
        authenticated_device_id: device_id.into(),
        app_env: AppEnvironment::Production,
        workspace_id: workspace.into(),
        device_token: Some(token(seed)),
        aps_entitlement_present: true,
        push_enabled: true,
        registered_at_ms: 1_000,
    }
}

fn at(mono_ms: u64) -> PushNow {
    PushNow { mono_ms, wall_ms: WALL + mono_ms }
}

fn config() -> PushConfig {
    PushConfig {
        coalesce_window_ms: 1_000,
        per_device: RateLimit { burst: 100, refill_interval_ms: 1_000 },
        global: RateLimit { burst: 100, refill_interval_ms: 1_000 },
        ..PushConfig::default()
    }
}

fn service(config: PushConfig) -> (TempDir, PushService<InMemoryApnsTransport>) {
    let dir = tempfile::tempdir().unwrap();
    let store = PushStore::open(dir.path().join("push.db")).unwrap();
    let signer = ProviderTokenSigner::new(ApnsCredentials::from_pkcs8_der(TEAM, KEY, new_key().0).unwrap());
    let topic = ApnsTopic::new("dev.wovra.app").unwrap();
    (dir, PushService::new(store, signer, topic, InMemoryApnsTransport::default(), config))
}

// --- provider token ---

#[test]
fn es256_provider_token_verifies_and_is_cached_for_fifty_minutes() {
    let (der, public) = new_key();
    let signer = ProviderTokenSigner::new(ApnsCredentials::from_p8_pem(TEAM, KEY, &pem(&der)).unwrap());
    let first = signer.token(10_000).unwrap();
    let (header, claims) = verify_jwt(&first, &public).unwrap();
    assert_eq!(header, json!({"alg": "ES256", "kid": KEY}));
    assert_eq!(claims, json!({"iss": TEAM, "iat": 10_000}));

    assert_eq!(*signer.token(10_000 + 2_999).unwrap(), *first);
    let refreshed = signer.token(10_000 + 3_000).unwrap();
    assert_eq!(verify_jwt(&refreshed, &public).unwrap().1["iat"], 13_000);
    // Clock set back: a token from the future would be rejected by APNs.
    assert_eq!(verify_jwt(&signer.token(500).unwrap(), &public).unwrap().1["iat"], 500);

    // A different key or altered claims must not verify.
    assert!(verify_jwt(&first, &new_key().1).is_none());
    let parts: Vec<&str> = first.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(r#"{"iss":"EVIL123456","iat":10000}"#);
    assert!(verify_jwt(&format!("{}.{forged}.{}", parts[0], parts[2]), &public).is_none());
}

#[test]
fn provider_token_invalidation_respects_apns_refresh_floor() {
    let (der, public) = new_key();
    let signer = ProviderTokenSigner::new(ApnsCredentials::from_pkcs8_der(TEAM, KEY, der).unwrap());
    let iat = |now| verify_jwt(&signer.token(now).unwrap(), &public).unwrap().1["iat"].as_u64().unwrap();
    assert_eq!(iat(10_000), 10_000);
    signer.invalidate(10_100);
    assert_eq!(iat(10_100), 10_000);
    signer.invalidate(11_200);
    assert_eq!(iat(11_200), 11_200);
}

#[test]
fn bad_credentials_are_rejected() {
    let (der, _) = new_key();
    assert!(matches!(
        ApnsCredentials::from_pkcs8_der("short", KEY, der.clone()),
        Err(PushError::InvalidField("team_id"))
    ));
    assert!(matches!(
        ApnsCredentials::from_pkcs8_der(TEAM, KEY, Zeroizing::new(vec![1, 2, 3])),
        Err(PushError::InvalidSigningKey)
    ));
    for bad in ["", "-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----"] {
        assert!(matches!(ApnsCredentials::from_p8_pem(TEAM, KEY, bad), Err(PushError::InvalidSigningKey)));
    }
}

// --- redaction ---

#[test]
fn tokens_and_keys_never_appear_in_debug_display_or_errors() {
    fn zeroizes<T: ZeroizeOnDrop>(_: &T) {}
    let (der, _) = new_key();
    let raw = "ab".repeat(32);
    let secret = RedactedToken::new(raw.to_uppercase()).unwrap();
    assert_eq!(secret.expose(), raw);
    zeroizes(&secret);
    assert_eq!(format!("{secret}"), "<redacted>");
    let reg = PushRegistration { device_token: Some(secret.clone()), ..registration("a", "w", 1) };
    assert!(!format!("{reg:?}").contains(&raw));

    let credentials = ApnsCredentials::from_pkcs8_der(TEAM, KEY, der.clone()).unwrap();
    zeroizes(&credentials);
    let debug = format!("{credentials:?}");
    assert!(
        debug.contains("<redacted>") && !debug.contains(&format!("{:?}", &der[..8]).replace(['[', ']'], ""))
    );

    let signer = ProviderTokenSigner::new(credentials);
    let jwt = signer.token(1).unwrap();
    assert!(!format!("{signer:?}").contains(jwt.as_str()));
    let request = ApnsRequest::background_wake(
        AppEnvironment::Production,
        secret,
        jwt.clone(),
        &ApnsTopic::new("dev.wovra.app").unwrap(),
        &OpaqueWakePayload::new("w", 1, 1),
    )
    .unwrap();
    let debug = format!("{request:?}");
    assert!(!debug.contains(&raw) && !debug.contains(jwt.as_str()));
    assert!(!format!("{:?}", request.to_http_request().unwrap().headers()).contains(jwt.as_str()));

    let err = serde_json::from_value::<PushRegistration>(json!({
        "authenticated_device_id": "a", "app_env": "production", "workspace_id": "w",
        "device_token": "not-a-token", "aps_entitlement_present": true, "push_enabled": true,
        "registered_at_ms": 1
    }))
    .unwrap_err();
    assert!(!err.to_string().contains("not-a-token"), "{err}");
}

// --- registration ---

#[test]
fn builds_without_aps_environment_are_refused_but_may_opt_out() {
    let (_dir, svc) = service(config());
    let a = device("a");
    let unsigned =
        PushRegistration { app_env: AppEnvironment::UnsignedDisabled, ..registration("a", "w", 1) };
    let no_entitlement = PushRegistration { aps_entitlement_present: false, ..registration("a", "w", 1) };
    for reg in [unsigned, no_entitlement] {
        assert!(matches!(svc.register(&a, &reg), Err(PushError::PushUnavailable)));
        let off = PushRegistration { push_enabled: false, device_token: None, ..reg };
        assert_eq!(svc.register(&a, &off).unwrap(), RegisterOutcome::OptedOut);
    }
    let no_token = PushRegistration { device_token: None, ..registration("a", "w", 1) };
    assert!(matches!(svc.register(&a, &no_token), Err(PushError::InvalidField("device_token"))));
}

#[tokio::test]
async fn another_device_cannot_register_update_or_revoke() {
    let (_dir, svc) = service(config());
    let (a, b) = (device("a"), device("b"));
    let env = AppEnvironment::Production;
    svc.register(&b, &registration("b", "w", 2)).unwrap();

    // A acting as B: update, opt-out and revoke.
    let update = PushRegistration { registered_at_ms: 9_000, ..registration("b", "w", 1) };
    assert!(matches!(svc.register(&a, &update), Err(PushError::UnauthorizedDevice)));
    let opt_out = PushRegistration { push_enabled: false, ..registration("b", "w", 2) };
    assert!(matches!(svc.register(&a, &opt_out), Err(PushError::UnauthorizedDevice)));
    assert!(matches!(svc.revoke(&a, "b", env, "w", 9_000), Err(PushError::UnauthorizedDevice)));
    // A binding B's token to itself.
    assert!(matches!(svc.register(&a, &registration("a", "w", 2)), Err(PushError::UnauthorizedDevice)));

    assert_eq!(svc.deliver_wake("b", "w", at(0)).await, WakeOutcome::Delivered);
    let uri = svc.transport().take_sent()[0].to_http_request().unwrap().uri().to_string();
    assert!(uri.ends_with(token(2).expose()));

    assert!(svc.revoke(&b, "b", env, "w", 2_000).unwrap());
    assert!(!svc.revoke(&b, "b", env, "w", 2_000).unwrap());
    assert_eq!(svc.deliver_wake("b", "w", at(5_000)).await, WakeOutcome::NotRegistered);
}

#[test]
fn registrations_are_durable_and_keyed_by_device_environment_and_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("push.db");
    let a = device("a");
    {
        let mut store = PushStore::open(&path).unwrap();
        assert_eq!(store.synchronous_level().unwrap(), 2);
        store.register(&a, &registration("a", "w1", 1)).unwrap();
        store.register(&a, &registration("a", "w2", 1)).unwrap();
        let dev = PushRegistration { app_env: AppEnvironment::Development, ..registration("a", "w1", 3) };
        store.register(&a, &dev).unwrap();
        // Token rotation is accepted; a delayed older registration is not.
        let rotated = PushRegistration { registered_at_ms: 2_000, ..registration("a", "w1", 4) };
        store.register(&a, &rotated).unwrap();
        assert!(matches!(store.register(&a, &registration("a", "w1", 1)), Err(PushError::StaleRegistration)));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let mut store = PushStore::open(&path).unwrap();
    let w1 = store.active("a", "w1").unwrap();
    assert_eq!(w1.len(), 2);
    assert_eq!((w1[0].app_env, &w1[0].device_token), (AppEnvironment::Development, &token(3)));
    assert_eq!((w1[1].app_env, &w1[1].device_token), (AppEnvironment::Production, &token(4)));

    // Revoking one key leaves the others; the token is wiped from the file.
    assert!(store.revoke(&a, "a", AppEnvironment::Production, "w1", 3_000).unwrap());
    assert_eq!(store.active("a", "w1").unwrap().len(), 1);
    assert_eq!(store.active("a", "w2").unwrap().len(), 1);
    let bytes = std::fs::read(&path).unwrap();
    let contains = |t: RedactedToken| bytes.windows(64).any(|w| w == t.expose().as_bytes());
    assert!(contains(token(3)) && !contains(token(4)));
}

#[test]
fn revoked_device_is_cleared_and_cannot_come_back_until_reinstated() {
    let (_dir, svc) = service(config());
    let (a, b) = (device("a"), device("b"));
    let reg = |w: &str, at| PushRegistration { registered_at_ms: at, ..registration("a", w, 1) };
    svc.register(&a, &reg("w1", 1_000)).unwrap();
    svc.register(&a, &reg("w2", 1_000)).unwrap();
    assert_eq!(svc.revoke_device("a", 5_000).unwrap(), 2);
    assert!(matches!(svc.register(&a, &reg("w1", 9_000)), Err(PushError::UnauthorizedDevice)));
    // The same phone re-paired under a new id can use its token again.
    svc.register(&b, &registration("b", "w1", 1)).unwrap();
    assert!(svc.reinstate_device("a").unwrap());
    // Anything from before the revocation stays dead, even in a workspace never seen before.
    for workspace in ["w2", "w3"] {
        assert!(matches!(svc.register(&a, &reg(workspace, 5_000)), Err(PushError::StaleRegistration)));
    }
    svc.register(&a, &reg("w2", 5_001)).unwrap();
}

#[test]
fn stale_activation_cannot_undo_an_opt_out_or_revocation_even_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("push.db");
    let a = device("a");
    let env = AppEnvironment::Production;
    let on = |w: &str, at| PushRegistration { registered_at_ms: at, ..registration("a", w, 1) };
    let off = |w: &str, at| PushRegistration { push_enabled: false, device_token: None, ..on(w, at) };
    {
        let mut store = PushStore::open(&path).unwrap();
        store.register(&a, &on("opted-out", 1_000)).unwrap();
        store.register(&a, &off("opted-out", 2_000)).unwrap();
        store.register(&a, &on("revoked", 1_000)).unwrap();
        assert!(store.revoke(&a, "a", env, "revoked", 2_000).unwrap());
        // The opt-out overtakes the activation it answers.
        store.register(&a, &off("never-seen", 2_000)).unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(64).any(|w| w == token(1).expose().as_bytes()));

    for workspace in ["opted-out", "revoked", "never-seen"] {
        let mut store = PushStore::open(&path).unwrap();
        for stale in [1_000, 1_500, 2_000] {
            assert!(
                matches!(store.register(&a, &on(workspace, stale)), Err(PushError::StaleRegistration)),
                "{workspace} t={stale}"
            );
        }
        // A delayed older opt-out must not lower the recorded time.
        store.register(&a, &off(workspace, 500)).unwrap();
        assert!(matches!(store.register(&a, &on(workspace, 1_500)), Err(PushError::StaleRegistration)));
        assert!(store.active("a", workspace).unwrap().is_empty());

        assert_eq!(store.register(&a, &on(workspace, 2_001)).unwrap(), RegisterOutcome::Active);
        assert!(matches!(store.register(&a, &off(workspace, 2_000)), Err(PushError::StaleRegistration)));
        assert_eq!(store.active("a", workspace).unwrap().len(), 1);
    }
}

#[test]
fn equal_time_registrations_are_idempotent_or_refused_and_opt_out_wins() {
    let (_dir, svc) = service(config());
    let a = device("a");
    let reg = registration("a", "w", 1);
    svc.register(&a, &reg).unwrap();
    assert_eq!(svc.register(&a, &reg).unwrap(), RegisterOutcome::Active);
    assert!(matches!(svc.register(&a, &registration("a", "w", 2)), Err(PushError::StaleRegistration)));
    let off = PushRegistration { push_enabled: false, ..reg.clone() };
    assert_eq!(svc.register(&a, &off).unwrap(), RegisterOutcome::OptedOut);
    assert!(matches!(svc.register(&a, &reg), Err(PushError::StaleRegistration)));
}

#[test]
fn registrations_per_device_are_bounded() {
    let (_dir, svc) = service(config());
    let a = device("a");
    for i in 0..MAX_REGISTRATIONS_PER_DEVICE {
        svc.register(&a, &registration("a", &format!("w{i}"), 1)).unwrap();
    }
    assert!(matches!(svc.register(&a, &registration("a", "extra", 1)), Err(PushError::RegistrationLimit)));
    svc.register(&a, &registration("a", "w0", 1)).unwrap();
    // Switching one off frees a slot, but remembered bindings are bounded as well.
    let env = AppEnvironment::Production;
    svc.revoke(&a, "a", env, "w0", 2_000).unwrap();
    svc.register(&a, &registration("a", "extra", 1)).unwrap();
    svc.revoke(&a, "a", env, "extra", 2_000).unwrap();
    for i in 0..MAX_BINDINGS_PER_DEVICE {
        svc.revoke(&a, "a", env, &format!("off{i}"), 2_000).unwrap();
    }
    assert!(matches!(svc.register(&a, &registration("a", "new", 1)), Err(PushError::RegistrationLimit)));
}

// --- payload ---

#[test]
fn opaque_payload_rejects_anything_but_the_four_fields() {
    let good = serde_json::to_value(OpaqueWakePayload::new("my-secret-workspace", 7, 9)).unwrap();
    assert_eq!(good.as_object().unwrap().len(), 4);
    assert!(!good.to_string().contains("my-secret-workspace"));
    serde_json::from_value::<OpaqueWakePayload>(good.clone()).unwrap();

    for (field, value) in [
        ("message", json!("hi")),
        ("diff", json!("+secret")),
        ("alert", json!({"title": "x"})),
        ("kind", json!("message")),
        ("workspace_hash_prefix", json!("please read this")),
        ("wake_seq", json!("text")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(serde_json::from_value::<OpaqueWakePayload>(bad).is_err(), "{field}");
    }
}

#[tokio::test]
async fn request_is_a_silent_background_push_without_plaintext() {
    let (_dir, svc) = service(config());
    svc.register(&device("a"), &registration("a", "ws-plain", 1)).unwrap();
    assert_eq!(svc.deliver_wake("a", "ws-plain", at(0)).await, WakeOutcome::Delivered);
    let sent = svc.transport().take_sent();
    let http = sent[0].to_http_request().unwrap();
    assert_eq!(http.method(), "POST");
    assert_eq!(http.version(), http::Version::HTTP_2);
    assert_eq!(http.uri().to_string(), format!("https://api.push.apple.com/3/device/{}", token(1).expose()));
    let header = |name: &str| http.headers()[name].to_str().unwrap();
    assert_eq!(header("apns-push-type"), "background");
    assert_eq!(header("apns-priority"), "5");
    assert_eq!(header("apns-topic"), "dev.wovra.app");
    assert!(header("authorization").starts_with("bearer "));

    let body: Value = serde_json::from_slice(http.body()).unwrap();
    let wake = json!({
        "kind": "wake",
        "workspace_hash_prefix": WorkspaceHashPrefix::of("ws-plain").as_str(),
        "wake_seq": WALL,
        "issued_at_ms": WALL,
    });
    // Exact equality: no alert, title, body, sound or badge.
    assert_eq!(body, json!({"aps": {"content-available": 1}, "wovra": wake}));
}

// --- coalescing and limits ---

#[tokio::test]
async fn rapid_wakes_coalesce_per_device_and_workspace() {
    let (_dir, svc) = service(config());
    for (d, w, t) in [("a", "w1", 1), ("a", "w2", 1), ("b", "w1", 2)] {
        svc.register(&device(d), &registration(d, w, t)).unwrap();
    }
    assert_eq!(svc.deliver_wake("a", "w1", at(0)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("a", "w1", at(1)).await, WakeOutcome::Coalesced);
    assert_eq!(svc.deliver_wake("a", "w1", at(999)).await, WakeOutcome::Coalesced);
    assert_eq!(svc.deliver_wake("a", "w2", at(1)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("b", "w1", at(1)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("a", "w1", at(1_000)).await, WakeOutcome::Delivered);
    assert_eq!(svc.transport().take_sent().len(), 4);
}

#[tokio::test]
async fn device_and_global_token_buckets_limit_and_refill() {
    let (_dir, svc) = service(PushConfig {
        coalesce_window_ms: 0,
        per_device: RateLimit { burst: 2, refill_interval_ms: 1_000 },
        global: RateLimit { burst: 3, refill_interval_ms: 10_000 },
        ..PushConfig::default()
    });
    for (d, t) in [("a", 1), ("b", 2)] {
        svc.register(&device(d), &registration(d, "w", t)).unwrap();
    }
    assert_eq!(svc.deliver_wake("a", "w", at(0)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("a", "w", at(0)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("a", "w", at(999)).await, WakeOutcome::DeviceRateLimited);
    assert_eq!(svc.deliver_wake("a", "w", at(1_000)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("b", "w", at(1_000)).await, WakeOutcome::GlobalRateLimited);
    // The global refusal did not charge B: both of its tokens are still there.
    assert_eq!(svc.deliver_wake("b", "w", at(10_000)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("b", "w", at(20_000)).await, WakeOutcome::Delivered);
}

#[tokio::test]
async fn tracking_maps_stay_bounded_and_ignore_unregistered_devices() {
    let (_dir, svc) = service(PushConfig { max_tracked: 2, ..config() });
    for (i, d) in ["a", "b", "c"].iter().enumerate() {
        svc.register(&device(d), &registration(d, "w", i as u8 + 1)).unwrap();
    }
    for i in 0..100 {
        assert_eq!(svc.deliver_wake(&format!("ghost{i}"), "w", at(0)).await, WakeOutcome::NotRegistered);
    }
    assert_eq!(svc.tracked(), (0, 0));
    assert_eq!(svc.deliver_wake("a", "w", at(0)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("b", "w", at(0)).await, WakeOutcome::Delivered);
    assert_eq!(svc.deliver_wake("c", "w", at(0)).await, WakeOutcome::Saturated);
    // Expired windows and refilled buckets are reclaimed.
    assert_eq!(svc.deliver_wake("c", "w", at(1_000)).await, WakeOutcome::Delivered);
    assert_eq!(svc.tracked(), (1, 1));
}

// --- best-effort delivery ---

#[tokio::test]
async fn opted_out_device_is_skipped_without_error() {
    let (_dir, svc) = service(config());
    let a = device("a");
    svc.register(&a, &registration("a", "w", 1)).unwrap();
    let off = PushRegistration { push_enabled: false, ..registration("a", "w", 1) };
    assert_eq!(svc.register(&a, &off).unwrap(), RegisterOutcome::OptedOut);
    assert_eq!(svc.deliver_wake("a", "w", at(0)).await, WakeOutcome::NotRegistered);
    assert!(svc.transport().take_sent().is_empty());
}

#[tokio::test]
async fn apns_failures_are_reported_and_only_dead_tokens_are_removed() {
    let (_dir, svc) = service(config());
    svc.register(&device("a"), &registration("a", "w", 1)).unwrap();
    let cases = [
        (Err(TransportError), DeliveryFailure::Transport),
        (Ok(ApnsResponse::error(429, "TooManyRequests")), DeliveryFailure::Rejected { status: 429 }),
        (Ok(ApnsResponse::error(400, "DeviceTokenNotForTopic")), DeliveryFailure::Rejected { status: 400 }),
        (Ok(ApnsResponse::error(410, "Unregistered")), DeliveryFailure::Rejected { status: 410 }),
    ];
    for (i, (response, failure)) in cases.into_iter().enumerate() {
        svc.transport().respond_next(response);
        assert_eq!(svc.deliver_wake("a", "w", at(i as u64 * 1_000)).await, WakeOutcome::Failed(failure));
    }
    assert_eq!(svc.deliver_wake("a", "w", at(9_000)).await, WakeOutcome::NotRegistered);
}

/// Never answers, like a black-holed connection.
struct StuckTransport;

impl ApnsTransport for StuckTransport {
    async fn send(&self, _: ApnsRequest) -> std::result::Result<ApnsResponse, TransportError> {
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn stuck_apns_never_blocks_the_caller() {
    let dir = tempfile::tempdir().unwrap();
    let store = PushStore::open(dir.path().join("push.db")).unwrap();
    let signer = ProviderTokenSigner::new(ApnsCredentials::from_pkcs8_der(TEAM, KEY, new_key().0).unwrap());
    let cfg = PushConfig { queue_capacity: 2, max_in_flight: 1, ..config() };
    let svc = PushService::new(store, signer, ApnsTopic::new("dev.wovra.app").unwrap(), StuckTransport, cfg);
    svc.register(&device("a"), &registration("a", "w", 1)).unwrap();
    assert_eq!(svc.deliver_wake("a", "w", at(0)).await, WakeOutcome::Failed(DeliveryFailure::Timeout));

    let (handle, worker) = spawn_worker(Arc::new(svc));
    // The worker cannot run until this task yields, so the queue fills deterministically.
    assert_eq!(handle.request_wake("a", "w"), SubmitOutcome::Queued);
    assert_eq!(handle.request_wake("a", "w"), SubmitOutcome::Queued);
    assert_eq!(handle.request_wake("a", "w"), SubmitOutcome::Dropped);
    let detached = handle.clone();
    drop(handle);
    worker.abort();
    let _ = worker.await;
    assert_eq!(detached.request_wake("a", "w"), SubmitOutcome::Dropped);
}

#[tokio::test(start_paused = true)]
async fn worker_sends_one_trailing_wake_after_a_burst() {
    let (_dir, svc) = service(config());
    svc.register(&device("a"), &registration("a", "w", 1)).unwrap();
    let svc = Arc::new(svc);
    let (handle, worker) = spawn_worker(Arc::clone(&svc));
    for _ in 0..5 {
        assert_eq!(handle.request_wake("a", "w"), SubmitOutcome::Queued);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(svc.transport().take_sent().len(), 1);
    // An event late in the window still reaches the phone, once, when the window closes.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(svc.transport().take_sent().len(), 1);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(svc.transport().take_sent().is_empty());
    drop(handle);
    worker.await.unwrap();
}

/// Records tokens and holds sandbox sends until released.
#[derive(Default)]
struct GatedTransport {
    sent: std::sync::Mutex<Vec<(&'static str, String)>>,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl ApnsTransport for GatedTransport {
    async fn send(&self, request: ApnsRequest) -> std::result::Result<ApnsResponse, TransportError> {
        let uri = request.to_http_request().unwrap().uri().to_string();
        let token = uri.rsplit('/').next().unwrap().to_owned();
        self.sent.lock().unwrap().push((request.host(), token));
        if request.host().contains("sandbox") {
            self.started.notify_one();
            self.release.notified().await;
        }
        Ok(ApnsResponse::ok())
    }
}

/// Runs `change` while the Development send is in flight; returns what Production received.
async fn production_sends_after(change: impl FnOnce(&PushService<GatedTransport>)) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let store = PushStore::open(dir.path().join("push.db")).unwrap();
    let signer = ProviderTokenSigner::new(ApnsCredentials::from_pkcs8_der(TEAM, KEY, new_key().0).unwrap());
    let topic = ApnsTopic::new("dev.wovra.app").unwrap();
    let svc = Arc::new(PushService::new(store, signer, topic, GatedTransport::default(), config()));
    let a = device("a");
    let dev = PushRegistration { app_env: AppEnvironment::Development, ..registration("a", "w", 1) };
    svc.register(&a, &dev).unwrap();
    svc.register(&a, &registration("a", "w", 2)).unwrap();

    let task = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.deliver_wake("a", "w", at(0)).await }
    });
    svc.transport().started.notified().await;
    change(&svc);
    svc.transport().release.notify_one();
    assert_eq!(task.await.unwrap(), WakeOutcome::Delivered);
    let sent = std::mem::take(&mut *svc.transport().sent.lock().unwrap());
    assert_eq!(sent[0], ("api.sandbox.push.apple.com", token(1).expose().to_owned()));
    sent.into_iter().skip(1).map(|(_, token)| token).collect()
}

#[tokio::test]
async fn binding_is_rechecked_before_each_send() {
    let a = device("a");
    let newer = |seed| PushRegistration { registered_at_ms: 2_000, ..registration("a", "w", seed) };

    let sent = production_sends_after(|svc| {
        let off = PushRegistration { push_enabled: false, device_token: None, ..newer(2) };
        assert_eq!(svc.register(&a, &off).unwrap(), RegisterOutcome::OptedOut);
    })
    .await;
    assert!(sent.is_empty(), "sent after opt-out");

    let sent = production_sends_after(|svc| {
        assert_eq!(svc.revoke_device("a", 2_000).unwrap(), 2);
    })
    .await;
    assert!(sent.is_empty(), "sent after device revocation");

    let sent = production_sends_after(|svc| {
        svc.register(&a, &newer(3)).unwrap();
    })
    .await;
    assert_eq!(sent, [token(3).expose()], "only the rotated token may be used");
}
