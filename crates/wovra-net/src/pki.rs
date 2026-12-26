//! Workspace PKI, Ed25519 Proof-of-Possession, and strict TLS 1.3 mTLS builders.
//!
//! Security invariants:
//! - TLS 1.3 ONLY (TLS 1.2 is disabled both at build-time and runtime).
//! - 0-RTT early data is explicitly disabled on both server (`max_early_data_size = 0`)
//!   and client (`enable_early_data = false`).
//! - Business port requires valid workspace-CA client certificate (`client_auth_mandatory = true`)
//!   with SAN URI `urn:wovra:device:<workspace>:<device_id>` and checks live revocation inside
//!   the TLS handshake.
//! - Pairing and sync clients verify the exact SHA-256 fingerprint of Home's leaf certificate
//!   in constant time to prevent MITM attacks.

use crate::error::{NetError, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SanType,
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey},
};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, PeerIncompatible,
    RootCertStore, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use std::{
    fmt, fs,
    net::IpAddr,
    path::Path,
    sync::Arc,
};
use wovra_core::home::Identity;
use wovra_protocol::{hex, sha256};
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

/// Returns the ring-backed rustls CryptoProvider (pure cross-compilation for macOS + iOS).
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Generates `len` cryptographically secure random bytes.
pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf).map_err(|_| NetError::Invalid("CSPRNG failure".into()))?;
    Ok(buf)
}

/// Lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_fingerprint_der(der: &[u8]) -> String {
    hex(&sha256(der))
}

/// Constant-time byte comparison for fingerprints and short codes.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Formats the canonical SAN URI binding a client certificate to `(workspace, device_id)`.
pub fn device_san_uri(workspace: &str, device_id: &str) -> String {
    format!("urn:wovra:device:{workspace}:{device_id}")
}

/// Discovers the host's primary non-loopback LAN IPv4 address via OS routing table lookup
/// without transmitting any network packets.
pub fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4.to_string()),
        _ => None,
    }
}

/// Parses `(workspace, device_id)` strictly from a verified leaf X.509 certificate's SAN URI.
pub fn extract_device_identity(cert_der: &[u8]) -> Result<Identity> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| NetError::PermissionDenied(format!("malformed client certificate: {e}")))?;
    let mut found: Option<Identity> = None;
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name
                    && let Some(rest) = uri.strip_prefix("urn:wovra:device:")
                {
                    let mut parts = rest.split(':');
                    let ws = parts.next().unwrap_or("");
                    let dev = parts.next().unwrap_or("");
                    if !ws.is_empty() && !dev.is_empty() && parts.next().is_none() {
                        if found.is_some() {
                            return Err(NetError::PermissionDenied(
                                "client certificate has multiple device identities".into(),
                            ));
                        }
                        found = Some(Identity {
                            workspace: ws.to_owned(),
                            device: dev.to_owned(),
                        });
                    }
                }
            }
        }
    }
    found.ok_or_else(|| {
        NetError::PermissionDenied("client certificate missing urn:wovra:device SAN".into())
    })
}

/// Workspace PKI held by Home (workspace CA + Home TLS leaf cert).
pub struct HomePki {
    pub workspace: String,
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_key_pem: String,
    home_cert_pem: String,
    home_cert_der: Vec<u8>,
    home_key_pem: String,
    home_cert_fp: String,
}

impl fmt::Debug for HomePki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomePki")
            .field("workspace", &self.workspace)
            .field("home_cert_fp", &self.home_cert_fp)
            .finish()
    }
}

impl HomePki {
    /// Loads existing PKI from `dir` or generates a new Workspace CA + Home server certificate.
    pub fn load_or_create(
        dir: impl AsRef<Path>,
        workspace: &str,
        extra_sans: &[String],
    ) -> Result<Self> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let ca_cert_path = dir.join("ca.crt");
        let ca_key_path = dir.join("ca.key");
        let home_cert_path = dir.join("home.crt");
        let home_key_path = dir.join("home.key");

        if ca_cert_path.exists()
            && ca_key_path.exists()
            && home_cert_path.exists()
            && home_key_path.exists()
        {
            let ca_cert_pem = fs::read_to_string(&ca_cert_path)?;
            let ca_key_pem = fs::read_to_string(&ca_key_path)?;
            let home_cert_pem = fs::read_to_string(&home_cert_path)?;
            let home_key_pem = fs::read_to_string(&home_key_path)?;
            let ca_cert_der = first_cert_der(&ca_cert_pem)?;
            let home_cert_der = first_cert_der(&home_cert_pem)?;
            let home_cert_fp = cert_fingerprint_der(&home_cert_der);
            return Ok(Self {
                workspace: workspace.to_owned(),
                ca_cert_pem,
                ca_cert_der,
                ca_key_pem,
                home_cert_pem,
                home_cert_der,
                home_key_pem,
                home_cert_fp,
            });
        }

        // Generate Workspace CA (Ed25519)
        let ca_kp = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| NetError::Invalid(format!("ca keygen: {e}")))?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("Wovra Workspace CA ({workspace})"));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params
            .self_signed(&ca_kp)
            .map_err(|e| NetError::Invalid(format!("ca self-sign: {e}")))?;

        // Generate Home server leaf certificate (Ed25519, signed by Workspace CA)
        let home_kp = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| NetError::Invalid(format!("home keygen: {e}")))?;
        let mut home_params = CertificateParams::default();
        home_params.is_ca = IsCa::NoCa;
        home_params
            .distinguished_name
            .push(DnType::CommonName, format!("wovra-home.{workspace}"));
        home_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        home_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        home_params.subject_alt_names.push(SanType::DnsName(
            "localhost".try_into().map_err(|e| NetError::Invalid(format!("san: {e}")))?,
        ));
        home_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        home_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
        for san in extra_sans {
            if let Ok(ip) = san.parse::<IpAddr>() {
                home_params.subject_alt_names.push(SanType::IpAddress(ip));
            } else if let Ok(dns) = san.clone().try_into() {
                home_params.subject_alt_names.push(SanType::DnsName(dns));
            }
        }
        let home_cert = home_params
            .signed_by(&home_kp, &ca_cert, &ca_kp)
            .map_err(|e| NetError::Invalid(format!("home cert sign: {e}")))?;

        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_kp.serialize_pem();
        let home_cert_pem = home_cert.pem();
        let home_key_pem = home_kp.serialize_pem();

        write_private(&ca_key_path, &ca_key_pem)?;
        write_private(&home_key_path, &home_key_pem)?;
        fs::write(&ca_cert_path, &ca_cert_pem)?;
        fs::write(&home_cert_path, &home_cert_pem)?;

        let ca_cert_der = ca_cert.der().to_vec();
        let home_cert_der = home_cert.der().to_vec();
        let home_cert_fp = cert_fingerprint_der(&home_cert_der);

        Ok(Self {
            workspace: workspace.to_owned(),
            ca_cert_pem,
            ca_cert_der,
            ca_key_pem,
            home_cert_pem,
            home_cert_der,
            home_key_pem,
            home_cert_fp,
        })
    }

    pub fn home_cert_fp(&self) -> &str {
        &self.home_cert_fp
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn home_cert_pem(&self) -> &str {
        &self.home_cert_pem
    }

    fn load_ca(&self) -> Result<(Certificate, KeyPair)> {
        let ca_kp = KeyPair::from_pem(&self.ca_key_pem)
            .map_err(|e| NetError::Invalid(format!("ca key load: {e}")))?;
        let ca_params = CertificateParams::from_ca_cert_pem(&self.ca_cert_pem)
            .map_err(|e| NetError::Invalid(format!("ca cert load: {e}")))?;
        // Reconstruct issuer cert matching persisted CA parameters (rcgen uses subject+key for issuer).
        let ca_cert = ca_params
            .self_signed(&ca_kp)
            .map_err(|e| NetError::Invalid(format!("ca issuer build: {e}")))?;
        Ok((ca_cert, ca_kp))
    }

    /// Issues an X.509 client certificate bound strictly to `(self.workspace, device_id)`
    /// for a client-generated CSR. All subject/SAN/EKU fields are server-controlled.
    pub fn issue_client_cert_from_csr(&self, csr_pem: &str, device_id: &str) -> Result<String> {
        let (ca_cert, ca_kp) = self.load_ca()?;
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| NetError::PairingFailed(format!("invalid client CSR: {e}")))?;
        // Override every security-critical field on the server: never trust client-supplied attributes.
        csr.params.is_ca = IsCa::NoCa;
        csr.params.distinguished_name = rcgen::DistinguishedName::new();
        csr.params.distinguished_name.push(DnType::CommonName, device_id);
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let uri = device_san_uri(&self.workspace, device_id);
        csr.params.subject_alt_names = vec![SanType::URI(
            uri.try_into().map_err(|e| NetError::Invalid(format!("device SAN URI: {e}")))?,
        )];
        let cert = csr
            .signed_by(&ca_cert, &ca_kp)
            .map_err(|e| NetError::PairingFailed(format!("client cert signing failed: {e}")))?;
        Ok(cert.pem())
    }

    /// Generates a client keypair and signs a client certificate directly (used for tests or
    /// local trusted devices).
    pub fn issue_local_client_identity(&self, device_id: &str) -> Result<(String, String)> {
        let (key_pem, csr_pem, _) = generate_client_keypair_and_csr(device_id)?;
        let cert_pem = self.issue_client_cert_from_csr(&csr_pem, device_id)?;
        Ok((cert_pem, key_pem))
    }

    /// Issues a cryptographically signed declaration of `(workspace, home_id, epoch, restore_instance_id)`
    /// using the Workspace CA's Ed25519 private key. A superseded old Home ONLY seals itself when
    /// presented with a validly signed declaration carrying a strictly newer incarnation! (P0-2)
    pub fn sign_home_declaration(
        &self,
        home_id: &str,
        epoch: u64,
        restore_instance_id: &str,
    ) -> Result<SignedHomeDeclaration> {
        let (_, ca_kp) = self.load_ca()?;
        let pkcs8 = ca_kp.serialize_der();
        let signing_key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8)
            .map_err(|_| NetError::Invalid("Workspace CA key is not Ed25519 PKCS#8".into()))?;
        let msg =
            home_declaration_signing_bytes(&self.workspace, home_id, epoch, restore_instance_id);
        let sig = signing_key.sign(&msg);
        Ok(SignedHomeDeclaration {
            workspace: self.workspace.clone(),
            home_id: home_id.to_owned(),
            epoch,
            restore_instance_id: restore_instance_id.to_owned(),
            signature_hex: hex(sig.as_ref()),
        })
    }

    /// Verifies a [`SignedHomeDeclaration`] against this workspace's CA public key.
    /// Rejects unsigned, forged, tampered, or cross-workspace declarations.
    pub fn verify_home_declaration(&self, decl: &SignedHomeDeclaration) -> Result<()> {
        if decl.workspace != self.workspace {
            return Err(NetError::PermissionDenied(format!(
                "home declaration workspace mismatch: expected {}, got {}",
                self.workspace, decl.workspace
            )));
        }
        if decl.home_id.is_empty() || decl.signature_hex.len() != 128 {
            return Err(NetError::PermissionDenied(
                "missing or malformed home declaration signature".into(),
            ));
        }
        let sig_bytes = decode_hex_bytes(&decl.signature_hex)?;
        let (_, cert) = X509Certificate::from_der(&self.ca_cert_der)
            .map_err(|e| NetError::Invalid(format!("ca cert der parse: {e}")))?;
        let pub_bytes = cert.public_key().subject_public_key.data.as_ref();
        let msg = home_declaration_signing_bytes(
            &decl.workspace,
            &decl.home_id,
            decl.epoch,
            &decl.restore_instance_id,
        );
        UnparsedPublicKey::new(&ED25519, pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| {
                NetError::PermissionDenied(
                    "invalid cryptographic signature on home declaration".into(),
                )
            })
    }

    /// Issues a Workspace-CA-signed receipt proving that `(old_home_id, sealed_at_epoch)` has
    /// permanently transitioned to `HOME_MODE_SEALED` in favor of one unique successor restore
    /// `(sealed_for_home_id, sealed_for_epoch, sealed_for_restore_instance_id)` (P0-2, P0-7).
    pub fn sign_sealed_receipt(
        &self,
        old_home_id: &str,
        sealed_at_epoch: u64,
        sealed_for_home_id: &str,
        sealed_for_epoch: u64,
        sealed_for_restore_instance_id: &str,
    ) -> Result<SignedSealedReceipt> {
        let (_, ca_kp) = self.load_ca()?;
        let pkcs8 = ca_kp.serialize_der();
        let signing_key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8)
            .map_err(|_| NetError::Invalid("Workspace CA key is not Ed25519 PKCS#8".into()))?;
        let msg = sealed_receipt_signing_bytes(
            &self.workspace,
            old_home_id,
            sealed_at_epoch,
            sealed_for_home_id,
            sealed_for_epoch,
            sealed_for_restore_instance_id,
        );
        let sig = signing_key.sign(&msg);
        Ok(SignedSealedReceipt {
            workspace: self.workspace.clone(),
            old_home_id: old_home_id.to_owned(),
            sealed_at_epoch,
            sealed_for_home_id: sealed_for_home_id.to_owned(),
            sealed_for_epoch,
            sealed_for_restore_instance_id: sealed_for_restore_instance_id.to_owned(),
            signature_hex: hex(sig.as_ref()),
        })
    }

    /// Verifies a [`SignedSealedReceipt`] against this workspace's CA public key (P0-2, P0-7).
    pub fn verify_sealed_receipt(&self, receipt: &SignedSealedReceipt) -> Result<()> {
        if receipt.workspace != self.workspace {
            return Err(NetError::PermissionDenied(format!(
                "sealed receipt workspace mismatch: expected {}, got {}",
                self.workspace, receipt.workspace
            )));
        }
        if receipt.old_home_id.is_empty()
            || receipt.sealed_for_home_id.is_empty()
            || receipt.signature_hex.len() != 128
        {
            return Err(NetError::PermissionDenied(
                "missing or malformed sealed receipt signature".into(),
            ));
        }
        let sig_bytes = decode_hex_bytes(&receipt.signature_hex)?;
        let (_, cert) = X509Certificate::from_der(&self.ca_cert_der)
            .map_err(|e| NetError::Invalid(format!("ca cert der parse: {e}")))?;
        let pub_bytes = cert.public_key().subject_public_key.data.as_ref();
        let msg = sealed_receipt_signing_bytes(
            &receipt.workspace,
            &receipt.old_home_id,
            receipt.sealed_at_epoch,
            &receipt.sealed_for_home_id,
            receipt.sealed_for_epoch,
            &receipt.sealed_for_restore_instance_id,
        );
        UnparsedPublicKey::new(&ED25519, pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| {
                NetError::PermissionDenied(
                    "invalid cryptographic signature on sealed receipt".into(),
                )
            })
    }

    /// Server-Auth TLS 1.3 config for the **pairing port** (no client cert required, 0-RTT off).
    pub fn pairing_server_config(&self) -> Result<Arc<ServerConfig>> {
        let chain = vec![
            CertificateDer::from(self.home_cert_der.clone()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let key = parse_private_key_pem(&self.home_key_pem)?;
        let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| NetError::Invalid(format!("tls13 config: {e}")))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| NetError::Invalid(format!("pairing cert config: {e}")))?;
        // Explicitly disable 0-RTT early data.
        cfg.max_early_data_size = 0;
        Ok(Arc::new(cfg))
    }

    /// Mandatory mTLS 1.3 config for the **business port** (WSS `/v1/sync` + HTTPS `/v1/objects`).
    /// Rejects missing certs, untrusted CAs, wrong workspaces, and revoked devices inside the
    /// TLS 1.3 handshake. 0-RTT is explicitly disabled.
    pub fn business_server_config(
        &self,
        is_device_active: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    ) -> Result<Arc<ServerConfig>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_cert_der.clone()))
            .map_err(|e| NetError::Invalid(format!("ca root store: {e}")))?;
        let webpki = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
            .build()
            .map_err(|e| NetError::Invalid(format!("webpki verifier: {e}")))?;
        let verifier = Arc::new(WovraClientCertVerifier {
            inner: webpki,
            workspace: self.workspace.clone(),
            is_device_active,
        });
        let chain = vec![
            CertificateDer::from(self.home_cert_der.clone()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let key = parse_private_key_pem(&self.home_key_pem)?;
        let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| NetError::Invalid(format!("tls13 business config: {e}")))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| NetError::Invalid(format!("business cert config: {e}")))?;
        // Explicitly disable 0-RTT early data.
        cfg.max_early_data_size = 0;
        Ok(Arc::new(cfg))
    }
}

/// Generates a fresh Ed25519 key pair on the joining client, returning
/// `(private_key_pkcs8_pem, csr_pem, raw_public_key_32_bytes)`.
pub fn generate_client_keypair_and_csr(device_name: &str) -> Result<(String, String, Vec<u8>)> {
    let kp = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| NetError::PairingFailed(format!("client keygen: {e}")))?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, device_name);
    let csr = params
        .serialize_request(&kp)
        .map_err(|e| NetError::PairingFailed(format!("csr build: {e}")))?;
    let csr_pem = csr
        .pem()
        .map_err(|e| NetError::PairingFailed(format!("csr pem: {e}")))?;
    let pubkey_raw = kp.public_key_raw().to_vec();
    let key_pem = kp.serialize_pem();
    Ok((key_pem, csr_pem, pubkey_raw))
}

/// Extracts the raw 32-byte Ed25519 public key from a client CSR PEM.
pub fn csr_public_key_raw(csr_pem: &str) -> Result<Vec<u8>> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|e| NetError::PairingFailed(format!("invalid CSR: {e}")))?;
    Ok(csr.public_key.der_bytes().to_vec())
}

/// Signs arbitrary bytes using an Ed25519 PKCS#8 private key PEM.
pub fn ed25519_sign_pem(key_pem: &str, message: &[u8]) -> Result<Vec<u8>> {
    let kp = KeyPair::from_pem(key_pem)
        .map_err(|e| NetError::PairingFailed(format!("invalid client key pem: {e}")))?;
    let der = kp.serialize_der();
    let ring_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|e| NetError::PairingFailed(format!("ed25519 pkcs8 parse: {e}")))?;
    Ok(ring_kp.sign(message).as_ref().to_vec())
}

/// Returns the raw 32-byte public key for an Ed25519 PKCS#8 private key PEM.
pub fn ed25519_pubkey_from_pem(key_pem: &str) -> Result<Vec<u8>> {
    let kp = KeyPair::from_pem(key_pem)
        .map_err(|e| NetError::PairingFailed(format!("invalid client key pem: {e}")))?;
    let der = kp.serialize_der();
    let ring_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|e| NetError::PairingFailed(format!("ed25519 pkcs8 parse: {e}")))?;
    Ok(ring_kp.public_key().as_ref().to_vec())
}

/// Verifies an Ed25519 signature over `message` against a raw 32-byte public key.
pub fn ed25519_verify(pubkey_raw: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
    let key = UnparsedPublicKey::new(&ED25519, pubkey_raw);
    key.verify(message, sig)
        .map_err(|_| NetError::PairingFailed("proof-of-possession signature invalid".into()))
}

/// Builds a Server-Auth TLS 1.3 client config pinned to `expected_home_cert_fp` (0-RTT disabled).
pub fn pairing_client_config(expected_home_cert_fp: &str) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(PinnedServerVerifier::new(expected_home_cert_fp)?);
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Invalid(format!("tls13 client config: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Builds a mutual TLS 1.3 client config presenting `(client_cert_pem, client_key_pem)` and
/// pinning Home's leaf certificate to `expected_home_cert_fp` (0-RTT disabled).
pub fn mtls_client_config(
    expected_home_cert_fp: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(PinnedServerVerifier::new(expected_home_cert_fp)?);
    let certs = parse_cert_chain_pem(client_cert_pem)?;
    let key = parse_private_key_pem(client_key_pem)?;
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Invalid(format!("tls13 mtls client config: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key)
        .map_err(|e| NetError::Invalid(format!("client auth cert: {e}")))?;
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Extracts `ServerName` for TLS SNI from a `host:port` address.
pub fn server_name_for_addr(addr: &str) -> Result<ServerName<'static>> {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("localhost")
    } else {
        addr.rsplit_once(':').map_or(addr, |(h, _)| h)
    };
    ServerName::try_from(host.to_owned())
        .map_err(|e| NetError::Invalid(format!("invalid server name {host:?}: {e}")))
}

fn first_cert_der(pem: &str) -> Result<Vec<u8>> {
    let certs = parse_cert_chain_pem(pem)?;
    certs
        .into_iter()
        .next()
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| NetError::Invalid("PEM contained no certificate".into()))
}

fn parse_cert_chain_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| NetError::Invalid(format!("cert pem parse: {e}")))?;
    if certs.is_empty() {
        return Err(NetError::Invalid("empty certificate PEM".into()));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| NetError::Invalid(format!("private key pem parse: {e}")))?
        .ok_or_else(|| NetError::Invalid("no private key found in PEM".into()))
}

fn write_private(path: &Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)?;
        Ok(())
    }
}

struct WovraClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    workspace: String,
    is_device_active: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

impl fmt::Debug for WovraClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WovraClientCertVerifier")
            .field("workspace", &self.workspace)
            .finish()
    }
}

impl ClientCertVerifier for WovraClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        let identity = extract_device_identity(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure))?;
        if identity.workspace != self.workspace {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName));
        }
        if !(self.is_device_active)(&identity.device) {
            return Err(TlsError::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

struct PinnedServerVerifier {
    expected_fp: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedServerVerifier")
            .field("expected_fp", &self.expected_fp)
            .finish()
    }
}

impl PinnedServerVerifier {
    fn new(expected_fp: &str) -> Result<Self> {
        let normalized = expected_fp.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetError::PairingFailed(
                "home_cert_fp must be a 64-character hex SHA-256 fingerprint".into(),
            ));
        }
        Ok(Self { expected_fp: normalized, provider: crypto_provider() })
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual_fp = cert_fingerprint_der(end_entity.as_ref());
        if !constant_time_eq(actual_fp.as_bytes(), self.expected_fp.as_bytes()) {
            return Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Cryptographically signed declaration of a Home's `(workspace, home_id, epoch, restore_instance_id)`
/// issued by the Workspace CA. Prevents spoofing `ObservedHome` and binds each backup restore to a
/// unique per-restore instance ID (P0-2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedHomeDeclaration {
    pub workspace: String,
    pub home_id: String,
    pub epoch: u64,
    #[serde(default)]
    pub restore_instance_id: String,
    pub signature_hex: String,
}

/// Cryptographically signed receipt issued by an old Home AFTER it has durably transitioned to
/// `HOME_MODE_SEALED` and permanently bound ONE unique successor restore instance
/// `(sealed_for_home_id, sealed_for_restore_instance_id)` (P0-2, P0-7).
/// `sealed_at_epoch` is the old Home's running epoch at sealing time (`>= backup_epoch`), and
/// `sealed_for_restore_instance_id` survives restarts of the successor Home before `ConfirmIsolation`!
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedSealedReceipt {
    pub workspace: String,
    pub old_home_id: String,
    #[serde(alias = "old_home_epoch")]
    pub sealed_at_epoch: u64,
    pub sealed_for_home_id: String,
    pub sealed_for_epoch: u64,
    #[serde(default)]
    pub sealed_for_restore_instance_id: String,
    pub signature_hex: String,
}

/// Authoritative isolation proof required before activating a `RestoredReadOnly` Home (P0-7).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IsolationProof {
    SealedReceipt { receipt: SignedSealedReceipt },
    ExternalAttestation { operator_reason: String },
}

fn home_declaration_signing_bytes(
    workspace: &str,
    home_id: &str,
    epoch: u64,
    restore_instance_id: &str,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(80 + workspace.len() + home_id.len() + restore_instance_id.len());
    out.extend_from_slice(b"wovra-home-decl-v2\0");
    out.extend_from_slice(workspace.as_bytes());
    out.push(0);
    out.extend_from_slice(home_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(0);
    out.extend_from_slice(restore_instance_id.as_bytes());
    out
}

fn sealed_receipt_signing_bytes(
    workspace: &str,
    old_home_id: &str,
    sealed_at_epoch: u64,
    sealed_for_home_id: &str,
    sealed_for_epoch: u64,
    sealed_for_restore_instance_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        112 + workspace.len()
            + old_home_id.len()
            + sealed_for_home_id.len()
            + sealed_for_restore_instance_id.len(),
    );
    out.extend_from_slice(b"wovra-sealed-receipt-v3\0");
    out.extend_from_slice(workspace.as_bytes());
    out.push(0);
    out.extend_from_slice(old_home_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&sealed_at_epoch.to_be_bytes());
    out.push(0);
    out.extend_from_slice(sealed_for_home_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&sealed_for_epoch.to_be_bytes());
    out.push(0);
    out.extend_from_slice(sealed_for_restore_instance_id.as_bytes());
    out
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>> {
    if !hex_str.len().is_multiple_of(2) {
        return Err(NetError::PermissionDenied("odd hex length".into()));
    }
    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| NetError::PermissionDenied("invalid hex char".into()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| NetError::PermissionDenied("invalid hex char".into()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}
