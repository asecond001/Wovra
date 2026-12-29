//! What the desktop writes about devices and pairing, read by the functions iOS calls.

use wovra_ffi::{
    ffi_find_offering_home, ffi_pair_begin_v2, ffi_parse_device_directory, ffi_parse_pairing_offer,
};
use wovra_net::{
    DeviceDirectory, DeviceEntry, DevicePlatform, DeviceRole, HomeServer, HomeServerConfig, PairingOffer,
    PairingRelayEndpoint, QrPayloadV2, security_code,
};

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn device(id: &str, role: DeviceRole, key: Option<String>) -> DeviceEntry {
    DeviceEntry {
        device_id: id.into(),
        display_name: format!("Gerät {id}"),
        platform: DevicePlatform::Macos,
        role,
        online: true,
        last_seen_ms: Some(1_700_000_000_000),
        lan_addrs: vec!["192.168.1.4:7443".into(), "[fd00::1]:7443".into()],
        relay_ticket_id: None,
        ed25519_pubkey: key,
        revoked: false,
    }
}

#[test]
fn an_offer_of_a_real_home_makes_the_round_trip_and_starts_a_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "w1"))).unwrap();
    let home = srv.runtime();
    let key = home.relay_public_key().unwrap();
    let invite = home.create_invite_v2(Some(120), None).unwrap();
    let qr: QrPayloadV2 = serde_json::from_str(&invite.qr_payload).unwrap();
    let entry = device("desk-1", DeviceRole::EmbeddedHome, Some(key.clone()));
    let offer = PairingOffer::new(Some("acc-1".into()), entry.clone(), qr.clone());
    let text = offer.encode(now_ms()).unwrap();

    let read = ffi_parse_pairing_offer(format!("  {text}\n"), now_ms()).unwrap();
    assert_eq!((read.workspace.as_str(), read.account_id.as_deref()), ("w1", Some("acc-1")));
    assert_eq!((&read.sync_addr, &read.home_cert_fp), (&invite.sync_addr, &invite.home_cert_fp));
    assert_eq!(read.security_code, security_code(&invite.home_cert_fp));
    let shown = read.home.clone().unwrap();
    assert_eq!(
        (shown.role.as_str(), shown.platform.as_str(), shown.is_home),
        ("embedded_home", "macos", true)
    );
    assert_eq!((&shown.display_name, &shown.lan_addrs), (&entry.display_name, &entry.lan_addrs));
    assert!(serde_json::from_str::<QrPayloadV2>(&read.qr_payload).unwrap() == qr, "nothing got lost");

    // The plain QR of the same Home is read as well. It does not say whose it is.
    let plain = ffi_parse_pairing_offer(invite.qr_payload, now_ms()).unwrap();
    assert!(plain.home.is_none() && plain.qr_payload == read.qr_payload);

    let directory =
        |devices: Vec<DeviceEntry>| serde_json::to_string(&DeviceDirectory::new(devices)).unwrap();
    let phone = device("phone", DeviceRole::IosCompanion, None);
    let find_as = |account: &str, offer: &str, dir: String| {
        ffi_find_offering_home(offer.into(), dir, account.into(), now_ms()).unwrap()
    };
    let find = |offer: &str, dir: String| find_as("acc-1", offer, dir);
    let found = find(&text, directory(vec![phone.clone(), entry.clone()])).unwrap();
    assert_eq!(found, shown);
    let impostor = DeviceEntry { ed25519_pubkey: None, ..entry.clone() };
    assert!(find(&text, directory(vec![impostor])).is_none(), "a name says nothing");
    assert!(find_as("acc-2", &text, directory(vec![entry.clone()])).is_none(), "somebody else's directory");
    let revoked = DeviceEntry { revoked: true, ..entry.clone() };
    assert!(find(&text, directory(vec![revoked])).is_none());

    let listed = ffi_parse_device_directory(directory(vec![entry, phone])).unwrap();
    assert_eq!(
        listed.iter().map(|d| d.role.as_str()).collect::<Vec<_>>(),
        ["embedded_home", "ios_companion"]
    );
    assert_eq!(listed[0].ed25519_pubkey.as_deref(), Some(key.as_str()));

    let session = ffi_pair_begin_v2(read.qr_payload, "iPhone".into(), None).unwrap();
    assert_eq!(session.short_code.len(), 6);
    rt.block_on(srv.stop());
}

#[test]
fn offers_that_are_expired_foreign_or_tampered_with_are_refused_without_quoting_them() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(HomeServerConfig::local(dir.path().join("home"), "w1"))).unwrap();
    let key = srv.runtime().relay_public_key().unwrap();
    let invite = srv.runtime().create_invite_v2(Some(120), None).unwrap();
    let mut qr: QrPayloadV2 = serde_json::from_str(&invite.qr_payload).unwrap();
    let entry = device("desk-1", DeviceRole::EmbeddedHome, Some(key));
    let good = PairingOffer::new(None, entry.clone(), qr.clone()).encode(now_ms()).unwrap();
    let late = qr.expires_at_ms + 1;
    assert!(ffi_parse_pairing_offer(good.clone(), late).is_err());
    for bad in [
        good.replace("\"wovra.pairing_offer\"", "\"something.else\""),
        good.replace("embedded_home", "ios_companion"),
        good[..good.len() - 2].to_owned(),
        "https://example.com".into(),
    ] {
        let e = ffi_parse_pairing_offer(bad, now_ms()).err().expect("refused").to_string();
        assert!(!e.contains(&qr.invite_token), "{e}");
    }
    // A route that does not belong to the key of the Home leads to somebody else.
    qr.endpoints.relay =
        Some(PairingRelayEndpoint { relay_url: "wss://relay.example".into(), home_route_id: "0".repeat(64) });
    qr.pairing_route_ticket = Some("route-ticket".into());
    assert!(PairingOffer::new(None, entry, qr).encode(now_ms()).is_err());
    assert!(ffi_parse_device_directory(r#"{"v":2,"devices":[]}"#.into()).is_err());
    rt.block_on(srv.stop());
}
