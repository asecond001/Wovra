//! Zero-plaintext push contracts.

use crate::{PushError, Result};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const MAX_ID_LEN: usize = 128;
/// APNs tokens are 32 bytes today, but Apple documents the length as variable.
const TOKEN_HEX_LEN: std::ops::RangeInclusive<usize> = 64..=200;
const HASH_PREFIX_HEX_LEN: usize = 16;

pub(crate) fn check_id(value: &str, field: &'static str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PushError::InvalidField(field));
    }
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

/// Which APNs environment the app build was signed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEnvironment {
    Development,
    Production,
    /// Self-signed build without `aps-environment`: push is explicitly off.
    UnsignedDisabled,
}

impl AppEnvironment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
            Self::UnsignedDisabled => "unsigned_disabled",
        }
    }

    /// APNs host, or `None` when this build can never receive a push.
    pub fn apns_host(self) -> Option<&'static str> {
        match self {
            Self::Development => Some("api.sandbox.push.apple.com"),
            Self::Production => Some("api.push.apple.com"),
            Self::UnsignedDisabled => None,
        }
    }
}

/// Device identity taken from the authenticated channel (the mTLS peer certificate).
///
/// Never build this from a request body: ownership checks compare the body against it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthenticatedDevice(String);

impl AuthenticatedDevice {
    pub fn from_authenticated_peer(device_id: impl Into<String>) -> Result<Self> {
        let id = device_id.into();
        check_id(&id, "authenticated_device_id")?;
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An APNs device token: normalized hex, redacted in `Debug`/`Display`, zeroized on drop.
///
/// Deliberately not `Serialize`, so it cannot slip into a log or a response.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedToken(Zeroizing<String>);

impl RedactedToken {
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let mut token = Zeroizing::new(token.into());
        if !TOKEN_HEX_LEN.contains(&token.len())
            || token.len() % 2 != 0
            || !token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(PushError::InvalidField("device_token"));
        }
        token.make_ascii_lowercase();
        Ok(Self(token))
    }

    /// The raw token. Only for the APNs request path and the registration store.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedToken(<redacted>)")
    }
}

impl fmt::Display for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl zeroize::ZeroizeOnDrop for RedactedToken {}

impl<'de> Deserialize<'de> for RedactedToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        // `new` reports only the field name, so the token never reaches the error text.
        Self::new(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// What a valid registration asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationIntent {
    Activate,
    OptOut,
}

/// A device's push registration for one app environment and workspace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRegistration {
    /// Claimed by the body; must equal the [`AuthenticatedDevice`] of the channel.
    pub authenticated_device_id: String,
    pub app_env: AppEnvironment,
    pub workspace_id: String,
    /// Absent when the app has no token, which is normal when push is off.
    #[serde(default)]
    pub device_token: Option<RedactedToken>,
    pub aps_entitlement_present: bool,
    pub push_enabled: bool,
    pub registered_at_ms: u64,
}

impl PushRegistration {
    /// Opting out always succeeds, whatever the build. Activating needs a signed APNs
    /// entitlement, a real APNs environment and a token.
    pub fn validate(&self) -> Result<RegistrationIntent> {
        check_id(&self.authenticated_device_id, "authenticated_device_id")?;
        check_id(&self.workspace_id, "workspace_id")?;
        if i64::try_from(self.registered_at_ms).is_err() {
            return Err(PushError::InvalidField("registered_at_ms"));
        }
        if !self.push_enabled {
            return Ok(RegistrationIntent::OptOut);
        }
        if !self.aps_entitlement_present || self.app_env.apns_host().is_none() {
            return Err(PushError::PushUnavailable);
        }
        if self.device_token.is_none() {
            return Err(PushError::InvalidField("device_token"));
        }
        Ok(RegistrationIntent::Activate)
    }
}

/// Truncated, domain-separated SHA-256 of a workspace id.
///
/// The phone matches it against workspaces it already knows. Being fixed-length hex, it cannot
/// smuggle text through the payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct WorkspaceHashPrefix(String);

impl WorkspaceHashPrefix {
    pub fn of(workspace_id: &str) -> Self {
        let digest =
            Sha256::new().chain_update(b"wovra-push/workspace/v1\0").chain_update(workspace_id).finalize();
        Self(hex(&digest[..HASH_PREFIX_HEX_LEN / 2]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for WorkspaceHashPrefix {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() != HASH_PREFIX_HEX_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(D::Error::custom("invalid workspace_hash_prefix"));
        }
        Ok(Self(s))
    }
}

/// The only accepted payload kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeKind {
    #[serde(rename = "wake")]
    Wake,
}

/// Everything a push may say. No field accepts free-form text, and unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueWakePayload {
    pub kind: WakeKind,
    pub workspace_hash_prefix: WorkspaceHashPrefix,
    pub wake_seq: u64,
    pub issued_at_ms: u64,
}

impl OpaqueWakePayload {
    pub fn new(workspace_id: &str, wake_seq: u64, issued_at_ms: u64) -> Self {
        Self {
            kind: WakeKind::Wake,
            workspace_hash_prefix: WorkspaceHashPrefix::of(workspace_id),
            wake_seq,
            issued_at_ms,
        }
    }
}
