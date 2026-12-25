//! Opt-in LAN / Bonjour discovery descriptor (ADR §6.1).
//!
//! Disabled by default. When explicitly enabled, advertises ONLY an opaque ephemeral
//! identifier and ports — never workspace names, account IDs, or pairing secrets.

use crate::{error::Result, pki::random_bytes};
use serde::{Deserialize, Serialize};
use wovra_protocol::hex;

pub const BONJOUR_SERVICE_TYPE: &str = "_wovra._tcp.local.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub enabled: bool,
    pub service_type: String,
    /// Opaque ephemeral random identifier; reveals no workspace or user identity.
    pub ephemeral_id: String,
    pub pairing_port: u16,
    pub sync_port: u16,
    pub protocol_version: u32,
}

impl DiscoveryBeacon {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            service_type: BONJOUR_SERVICE_TYPE.to_owned(),
            ephemeral_id: String::new(),
            pairing_port: 0,
            sync_port: 0,
            protocol_version: wovra_protocol::PROTOCOL_VERSION,
        }
    }

    pub fn enabled(pairing_port: u16, sync_port: u16) -> Result<Self> {
        let ephemeral_id = hex(&random_bytes(16)?);
        Ok(Self {
            enabled: true,
            service_type: BONJOUR_SERVICE_TYPE.to_owned(),
            ephemeral_id,
            pairing_port,
            sync_port,
            protocol_version: wovra_protocol::PROTOCOL_VERSION,
        })
    }

    /// TXT record key/value pairs safe for LAN broadcast (zero sensitive metadata).
    pub fn txt_records(&self) -> Vec<(String, String)> {
        if !self.enabled {
            return vec![];
        }
        vec![
            ("v".into(), self.protocol_version.to_string()),
            ("id".into(), self.ephemeral_id.clone()),
            ("p".into(), self.pairing_port.to_string()),
            ("s".into(), self.sync_port.to_string()),
        ]
    }
}
