//! What devices of one account tell each other about themselves, and the offer a Home hands to a
//! new device. Desktop and iOS read and write exactly these types.
//!
//! An offer is the v2 pairing QR plus who is offering. It holds one-time pairing tickets and no
//! private key. Whoever holds it still has to show the same six digits as the Home before
//! anything is granted.

use crate::{
    error::{NetError, Result},
    origin::is_host_port,
    pairing::QrPayloadV2,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use wovra_protocol::{hex, sha256};

const OFFER_KIND: &str = "wovra.pairing_offer";
const VERSION: u32 = 1;
const MAX_TEXT_BYTES: usize = 256 * 1024;
const MAX_LAN_ADDRS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    EmbeddedHome,
    StandaloneHome,
    PairedRemote,
    IosCompanion,
}

impl DeviceRole {
    pub fn is_home(self) -> bool {
        matches!(self, Self::EmbeddedHome | Self::StandaloneHome)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmbeddedHome => "embedded_home",
            Self::StandaloneHome => "standalone_home",
            Self::PairedRemote => "paired_remote",
            Self::IosCompanion => "ios_companion",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    Macos,
    Windows,
    Linux,
    Ios,
    /// Not known here, or newer than this program.
    #[serde(other)]
    Unknown,
}

impl DevicePlatform {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "macos" => Self::Macos,
            "windows" => Self::Windows,
            "linux" => Self::Linux,
            "ios" => Self::Ios,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Ios => "ios",
            Self::Unknown => "unknown",
        }
    }
}

/// One device of an account, as listed in its directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub device_id: String,
    pub display_name: String,
    pub platform: DevicePlatform,
    pub role: DeviceRole,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub last_seen_ms: Option<u64>,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    /// Name of its route ticket at the relay. Not the ticket.
    #[serde(default)]
    pub relay_ticket_id: Option<String>,
    /// Base64url without padding.
    #[serde(default)]
    pub ed25519_pubkey: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

impl DeviceEntry {
    pub fn validate(&self) -> Result<()> {
        let id_ok = |id: &str| {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !id_ok(&self.device_id) || self.relay_ticket_id.as_deref().is_some_and(|t| !id_ok(t)) {
            return Err(NetError::Invalid("invalid device or ticket id".into()));
        }
        if self.display_name.trim().is_empty()
            || self.display_name.len() > 120
            || self.display_name.chars().any(char::is_control)
        {
            return Err(NetError::Invalid("invalid device name".into()));
        }
        if self.lan_addrs.len() > MAX_LAN_ADDRS || !self.lan_addrs.iter().all(|a| is_host_port(a)) {
            return Err(NetError::Invalid("invalid device address".into()));
        }
        if self.ed25519_pubkey.as_deref().is_some_and(|k| pubkey_bytes(k).is_none()) {
            return Err(NetError::Invalid("invalid device key".into()));
        }
        Ok(())
    }
}

fn pubkey_bytes(b64: &str) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(b64).ok()?.try_into().ok()
}

/// The devices of an account, as an account service or a daemon hands them out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDirectory {
    pub v: u32,
    pub devices: Vec<DeviceEntry>,
}

impl DeviceDirectory {
    /// More are refused by the reader.
    pub const MAX_DEVICES: usize = 256;

    pub fn new(devices: Vec<DeviceEntry>) -> Self {
        Self { v: VERSION, devices }
    }

    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(too_large("device directory"));
        }
        let dir: Self = serde_json::from_str(text)?;
        dir.validate()?;
        Ok(dir)
    }

    /// The text of this directory, if [`DeviceDirectory::parse`] is going to accept it.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let text = serde_json::to_string(self)?;
        if text.len() > MAX_TEXT_BYTES {
            return Err(too_large("device directory"));
        }
        Ok(text)
    }

    fn validate(&self) -> Result<()> {
        if self.v != VERSION {
            return Err(NetError::Invalid(format!("unsupported device directory version {}", self.v)));
        }
        if self.devices.len() > Self::MAX_DEVICES {
            return Err(too_large("device directory"));
        }
        self.devices.iter().try_for_each(DeviceEntry::validate)
    }
}

fn too_large(what: &str) -> NetError {
    NetError::Invalid(format!("the {what} is too large"))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOffer {
    pub v: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub home: DeviceEntry,
    pub qr: QrPayloadV2,
}

impl PairingOffer {
    pub fn new(account_id: Option<String>, home: DeviceEntry, qr: QrPayloadV2) -> Self {
        Self { v: VERSION, kind: OFFER_KIND.into(), account_id, home, qr }
    }

    pub fn encode(&self, now_ms: u64) -> Result<String> {
        self.validate(now_ms)?;
        let text = serde_json::to_string(self)?;
        if text.len() > MAX_TEXT_BYTES {
            return Err(too_large("pairing offer"));
        }
        Ok(text)
    }

    fn validate(&self, now_ms: u64) -> Result<()> {
        if self.kind != OFFER_KIND || self.v != VERSION {
            return Err(NetError::PairingFailed(format!("unsupported pairing offer version {}", self.v)));
        }
        self.qr.validate(now_ms)?;
        self.home.validate()?;
        if !self.home.role.is_home() {
            return Err(NetError::PairingFailed("only a Home can offer pairing".into()));
        }
        // The route belongs to the key it was registered with. Another one leads elsewhere.
        if let (Some(relay), Some(key)) = (&self.qr.endpoints.relay, &self.home.ed25519_pubkey)
            && !key_owns_route(key, &relay.home_route_id)
        {
            return Err(NetError::PairingFailed("the relay route is not that of the offering Home".into()));
        }
        Ok(())
    }
}

fn key_owns_route(pubkey: &str, route: &str) -> bool {
    pubkey_bytes(pubkey).is_some_and(|k| hex(&sha256(&k)) == route)
}

/// An offer, or the bare v2 QR of a Home that says nothing about itself.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedOffer {
    pub account_id: Option<String>,
    pub home: Option<DeviceEntry>,
    pub qr: QrPayloadV2,
}

impl ParsedOffer {
    pub fn parse(text: &str, now_ms: u64) -> Result<Self> {
        let text = text.trim();
        if text.len() > MAX_TEXT_BYTES {
            return Err(too_large("pairing offer"));
        }
        // Errors of the parser could quote a ticket.
        let malformed = |_| NetError::PairingFailed("not a Wovra pairing offer".into());
        let value: serde_json::Value = serde_json::from_str(text).map_err(malformed)?;
        if value.get("kind").is_some() {
            let offer: PairingOffer = serde_json::from_value(value).map_err(malformed)?;
            offer.validate(now_ms)?;
            return Ok(Self { account_id: offer.account_id, home: Some(offer.home), qr: offer.qr });
        }
        let qr: QrPayloadV2 = serde_json::from_value(value).map_err(malformed)?;
        qr.validate(now_ms)?;
        Ok(Self { account_id: None, home: None, qr })
    }

    /// The Home in `directory` this offer says it comes from. **Only a hint for the user.** An
    /// offer is not signed: whoever made it may have copied the public key of another Home. What
    /// proves the Home are the six digits both sides show while pairing.
    ///
    /// `account` is the account the directory was read for. An offer that names another one, a
    /// revoked Home, or a key that differs from the listed one gives no hint.
    pub fn candidate_in<'a>(&self, directory: &'a DeviceDirectory, account: &str) -> Option<&'a DeviceEntry> {
        if self.account_id.as_deref().is_some_and(|a| a != account) {
            return None;
        }
        let key = self.home.as_ref()?.ed25519_pubkey.as_deref()?;
        directory
            .devices
            .iter()
            .find(|d| d.role.is_home() && !d.revoked && d.ed25519_pubkey.as_deref() == Some(key))
    }
}

/// The certificate fingerprint of a Home, short enough to compare by eye on two screens.
pub fn security_code(home_cert_fp: &str) -> String {
    let short: Vec<char> = home_cert_fp.trim().to_ascii_uppercase().chars().take(20).collect();
    short.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{PairingEndpoints, PairingRelayEndpoint};

    fn offer() -> PairingOffer {
        let key = [7u8; 32];
        let home = DeviceEntry {
            device_id: "mac-1".into(),
            display_name: "工作室 Mac".into(),
            platform: DevicePlatform::Macos,
            role: DeviceRole::EmbeddedHome,
            online: true,
            last_seen_ms: Some(1),
            lan_addrs: vec!["192.168.1.2:7000".into()],
            relay_ticket_id: None,
            ed25519_pubkey: Some(URL_SAFE_NO_PAD.encode(key)),
            revoked: false,
        };
        let qr = QrPayloadV2 {
            v: 2,
            workspace_id: "w1".into(),
            endpoints: PairingEndpoints {
                pairing_addr: "192.168.1.2:7001".into(),
                sync_addr: "192.168.1.2:7000".into(),
                relay: Some(PairingRelayEndpoint {
                    relay_url: "wss://relay.example".into(),
                    home_route_id: hex(&sha256(&key)),
                }),
            },
            home_cert_fp: "ab".repeat(32),
            invite_token: "invite".into(),
            expires_at_ms: 1_000,
            pairing_route_ticket: Some("ticket".into()),
        };
        PairingOffer::new(Some("acc-1".into()), home, qr)
    }

    #[test]
    fn offers_round_trip_and_a_bare_qr_still_works() {
        let offer = offer();
        let parsed = ParsedOffer::parse(&offer.encode(10).unwrap(), 10).unwrap();
        assert!(parsed.home.as_ref() == Some(&offer.home) && parsed.qr == offer.qr);
        let bare = ParsedOffer::parse(&serde_json::to_string(&offer.qr).unwrap(), 10).unwrap();
        assert!(bare.home.is_none() && bare.qr == offer.qr);

        let mut dir = DeviceDirectory::new(vec![offer.home.clone()]);
        assert_eq!(parsed.candidate_in(&dir, "acc-1").unwrap().device_id, "mac-1");
        assert!(parsed.candidate_in(&dir, "acc-2").is_none(), "an offer of another account");
        assert!(bare.candidate_in(&dir, "acc-1").is_none());
        dir.devices[0].revoked = true;
        assert!(parsed.candidate_in(&dir, "acc-1").is_none(), "a revoked Home");
        dir.devices[0].revoked = false;
        dir.devices[0].ed25519_pubkey = Some(URL_SAFE_NO_PAD.encode([8u8; 32]));
        assert!(parsed.candidate_in(&dir, "acc-1").is_none(), "the same name with another key");
    }

    #[test]
    fn what_does_not_fit_together_is_refused_without_quoting_it() {
        assert!(offer().encode(1_000).is_err(), "expired");
        let broken: [fn(&mut PairingOffer); 6] = [
            |o| o.v = 2,
            |o| o.home.role = DeviceRole::IosCompanion,
            |o| o.home.ed25519_pubkey = Some(URL_SAFE_NO_PAD.encode([8u8; 32])),
            |o| o.home.lan_addrs = vec!["http://evil/".into()],
            |o| o.home.display_name = "a\u{1b}[2J".into(),
            |o| o.qr.endpoints.relay.as_mut().unwrap().relay_url = "ws://relay.example".into(),
        ];
        for (i, f) in broken.into_iter().enumerate() {
            let mut o = offer();
            f(&mut o);
            assert!(ParsedOffer::parse(&serde_json::to_string(&o).unwrap(), 10).is_err(), "case {i}");
        }
        let text = serde_json::to_string(&offer()).unwrap().replace("\"invite\"", "{\"secret-x\":1}");
        let error = ParsedOffer::parse(&text, 10).err().unwrap().to_string();
        assert!(!error.contains("secret-x"), "{error}");
    }

    #[test]
    fn what_is_written_can_be_read_up_to_the_limits() {
        let one = offer().home;
        let mut dir = DeviceDirectory::new(vec![one.clone(); DeviceDirectory::MAX_DEVICES]);
        assert_eq!(
            DeviceDirectory::parse(&dir.encode().unwrap()).unwrap().devices.len(),
            DeviceDirectory::MAX_DEVICES
        );
        dir.devices.push(one.clone());
        assert!(
            dir.encode().is_err() && DeviceDirectory::parse(&serde_json::to_string(&dir).unwrap()).is_err()
        );

        // Few devices, but too much text.
        let long = DeviceEntry { lan_addrs: vec![format!("{}example:1", "a.".repeat(100)); 8], ..one };
        let fits = |n: usize| DeviceDirectory::new(vec![long.clone(); n]).encode();
        let most = (1..=DeviceDirectory::MAX_DEVICES).take_while(|n| fits(*n).is_ok()).last().unwrap();
        assert!(most < DeviceDirectory::MAX_DEVICES && fits(most + 1).is_err());
        assert!(DeviceDirectory::parse(&fits(most).unwrap()).is_ok());

        // Both addresses of a QR code are checked, by the writer and by the reader.
        let set: [fn(&mut PairingOffer, String); 2] =
            [|o, a| o.qr.endpoints.pairing_addr = a, |o, a| o.qr.endpoints.sync_addr = a];
        for f in set {
            for bad in ["x", "http://x:1", "u@x:1", "0.0.0.0:1", "x:0"] {
                let mut o = offer();
                f(&mut o, bad.into());
                assert!(o.encode(10).is_err(), "{bad}");
                assert!(ParsedOffer::parse(&serde_json::to_string(&o).unwrap(), 10).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn codes_and_platforms() {
        assert_eq!(security_code(&"ab12".repeat(16)), "AB12-AB12-AB12-AB12-AB12");
        assert_eq!(serde_json::from_str::<DevicePlatform>("\"visionos\"").unwrap(), DevicePlatform::Unknown);
    }
}
