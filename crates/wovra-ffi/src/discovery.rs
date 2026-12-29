//! Reads the device directory of an account and the pairing offer of a Home, in the one format
//! the desktop writes. Nothing here uses the network.

use crate::FfiError;
use wovra_net::{DeviceDirectory, DeviceEntry, ParsedOffer, security_code};

/// One device of the account. `platform` and `role` are the names used in the directory.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDiscoveredDevice {
    pub device_id: String,
    pub display_name: String,
    pub platform: String,
    pub role: String,
    pub is_home: bool,
    pub online: bool,
    pub last_seen_ms: Option<u64>,
    pub lan_addrs: Vec<String>,
    pub relay_ticket_id: Option<String>,
    pub ed25519_pubkey: Option<String>,
    pub revoked: bool,
}

impl From<DeviceEntry> for FfiDiscoveredDevice {
    fn from(d: DeviceEntry) -> Self {
        Self {
            device_id: d.device_id,
            display_name: d.display_name,
            platform: d.platform.as_str().into(),
            role: d.role.as_str().into(),
            is_home: d.role.is_home(),
            online: d.online,
            last_seen_ms: d.last_seen_ms,
            lan_addrs: d.lan_addrs,
            relay_ticket_id: d.relay_ticket_id,
            ed25519_pubkey: d.ed25519_pubkey,
            revoked: d.revoked,
        }
    }
}

/// A checked offer. `qr_payload` goes to `ffi_pair_begin_v2` and holds one-time tickets, so this
/// has no `Debug` and must not be logged.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPairingOffer {
    pub qr_payload: String,
    pub workspace: String,
    pub account_id: Option<String>,
    /// Missing if the Home showed only the plain QR.
    pub home: Option<FfiDiscoveredDevice>,
    pub pairing_addr: String,
    pub sync_addr: String,
    pub relay_url: Option<String>,
    pub home_cert_fp: String,
    /// Shown on the Home as well, to be compared by eye.
    pub security_code: String,
    pub expires_at_ms: u64,
}

/// Checks the text of a scanned or pasted offer, also a plain v2 QR.
#[uniffi::export]
pub fn ffi_parse_pairing_offer(payload: String, now_ms: u64) -> Result<FfiPairingOffer, FfiError> {
    let offer = ParsedOffer::parse(&payload, now_ms)?;
    Ok(FfiPairingOffer {
        qr_payload: serde_json::to_string(&offer.qr).map_err(wovra_net::NetError::from)?,
        workspace: offer.qr.workspace_id,
        account_id: offer.account_id,
        home: offer.home.map(Into::into),
        pairing_addr: offer.qr.endpoints.pairing_addr,
        sync_addr: offer.qr.endpoints.sync_addr,
        relay_url: offer.qr.endpoints.relay.map(|r| r.relay_url),
        security_code: security_code(&offer.qr.home_cert_fp),
        home_cert_fp: offer.qr.home_cert_fp,
        expires_at_ms: offer.qr.expires_at_ms,
    })
}

/// Reads the devices of the account from what its service answered.
#[uniffi::export]
pub fn ffi_parse_device_directory(payload: String) -> Result<Vec<FfiDiscoveredDevice>, FfiError> {
    Ok(DeviceDirectory::parse(&payload)?.devices.into_iter().map(Into::into).collect())
}

/// The listed Home an offer *says* it comes from, to be shown as "probably this one". Not verified:
/// an offer is not signed and may contain the public key of somebody else's Home. The user still
/// has to compare the six digits of the pairing on both devices.
///
/// `account_id` is the account `directory_payload` was read for. `None` is returned if the offer
/// names another account, if the Home was revoked, or if no listed Home has the key of the offer.
#[uniffi::export]
pub fn ffi_find_offering_home(
    offer_payload: String,
    directory_payload: String,
    account_id: String,
    now_ms: u64,
) -> Result<Option<FfiDiscoveredDevice>, FfiError> {
    let offer = ParsedOffer::parse(&offer_payload, now_ms)?;
    let directory = DeviceDirectory::parse(&directory_payload)?;
    Ok(offer.candidate_in(&directory, &account_id).cloned().map(Into::into))
}
