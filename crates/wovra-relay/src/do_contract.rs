//! Cloudflare Workers Durable Object (DO) Hibernation Recovery Contract (ADR-002 §3.2).
//!
//! This module specifies and implements the exact pure state machine that both the Rust
//! standalone blind relay (`src/server.rs`) and a Cloudflare Workers Durable Object using
//! the WebSocket Hibernation API MUST obey.
//!
//! ## Cloudflare Workers DO Hibernation Semantics
//!
//! In Cloudflare Workers Durable Objects with WebSocket Hibernation:
//! 1. **Durable DO Storage** (`ctx.storage`): persists ONLY non-secret route metadata:
//!    - `home_route_id`
//!    - `pinned_home_ed25519_pubkey` (32 bytes, TOFU on first register or pre-pinned)
//!    - `current_route_gen` (monotonic `u64`)
//!    - `previous_route_gen`, `overlap_expires_at_ms`, `rotation_durable_ack_id`
//!
//!    The DO NEVER stores workspace CA keys, TLS keys, plaintext secrets, or raw tickets.
//! 2. **Volatile In-Memory State** (lost whenever the DO hibernates/evicts and wakes):
//!    - Active Home WebSocket registration session
//!    - Active multiplexed streams & flow-control windows
//!    - Authoritative in-memory ticket hash & revocation set
//!    - Partial staged `RevocationSyncChunk` buffers
//! 3. **Safe Recovery Gate on Fresh Start or Wake-Up**:
//!    - On constructor / wake-up (`on_hibernation_wake`), the DO unconditionally enters
//!      `RelayState::AwaitingHomeReregisterAndRevocationSync` and emits `RST(RELAY_RECOVERING)`
//!      for all prior streams.
//!    - While in `AwaitingHomeReregisterAndRevocationSync` OR `AwaitingRevocationSync`:
//!      * **ALL** client `OPEN` frames — whether from valid OR revoked clients — are
//!        **HARD-REJECTED** with `RST(ResetCode::RelayRecovering, "RELAY_RECOVERING")`.
//!      * No client ticket is trusted until Home completes BOTH:
//!        1. Ed25519 challenge-response `RegisterHome` (transitioning to `AwaitingRevocationSync`), AND
//!        2. Complete authoritative `RevocationSync` (single-frame or all chunks verified against
//!           `snapshot_digest`), transitioning atomically to `Active`.
//!    - Once in `Active`, client `OPEN` frames are authenticated against the freshly synced
//!      revocation set and ticket hashes, preserving any non-expired overlap window.

use crate::{
    auth::{
        DEFAULT_REG_TIMESTAMP_SKEW_MS, DurableRouteMetadata, HomeRegistrationProof,
        HomeRegistrationVerifyContext, IssuedTicketRecord, RedactedTicket, ReplayProtector, TicketPurpose,
        TicketRegistry, compute_revocation_snapshot_digest, verify_home_registration,
    },
    error::{RelayError, Result},
    frame::{MAX_REVOCATION_SYNC_CHUNKS, MAX_REVOCATION_SYNC_ENTRIES, ResetCode},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

/// Explicit recovery state machine for a `home_route_id` slot on the blind relay / DO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayState {
    /// Fresh start or post-DO-hibernation wake-up.
    /// ALL client `OPEN` frames are HARD-REJECTED (`RST: RELAY_RECOVERING`) until Home
    /// completes Ed25519 re-registration AND pushes `RevocationSync`.
    AwaitingHomeReregisterAndRevocationSync,
    /// Home completed Ed25519 re-registration, still awaiting authoritative `RevocationSync`.
    /// ALL client `OPEN` frames remain HARD-REJECTED (`RST: RELAY_RECOVERING`).
    AwaitingRevocationSync,
    /// Home is registered and authoritative revocation state is synchronized.
    Active,
}

/// Decision returned by the DO contract when a client attempts `OPEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenGateDecision {
    Allow { ticket_id: String, purpose: TicketPurpose, route_gen: u64 },
    Reject { code: ResetCode, reason: String },
}

/// Outcome of processing one `RevocationSyncChunk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationSyncChunkOutcome {
    /// Chunk staged; still waiting for remaining chunks before atomic activation.
    Staged { received_chunks: u32, total_chunks: u32 },
    /// All chunks received, digest verified, and snapshot atomically applied.
    Applied { sync_seq: u64, active: bool },
}

/// Parameters for a single incoming chunk of a multi-chunk `RevocationSync`.
#[derive(Debug, Clone)]
pub struct RevocationSyncChunkInput {
    pub route_gen: u64,
    pub sync_seq: u64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub snapshot_digest: String,
    pub active_overlap: Option<(u64, u64)>,
    pub revoked_ticket_ids: Vec<String>,
    pub active_tickets: Vec<IssuedTicketRecord>,
}

#[derive(Debug)]
struct StagedRevocationSync {
    route_gen: u64,
    sync_seq: u64,
    total_chunks: u32,
    snapshot_digest: String,
    active_overlap: Option<(u64, u64)>,
    chunks: BTreeMap<u32, (Vec<String>, Vec<IssuedTicketRecord>)>,
    total_entries: usize,
}

/// Pure, deterministic Durable Object hibernation recovery state machine.
///
/// Mirrors the exact invariants enforced by `RelayServer` so a Cloudflare Workers DO
/// implementation can be verified against identical transitions.
#[derive(Debug)]
pub struct DoHibernationStateMachine {
    pub home_route_id: String,
    /// Persisted in DO durable storage across hibernation.
    pub pinned_home_pubkey: Option<[u8; 32]>,
    /// Persisted in DO durable storage across hibernation.
    pub durable_min_route_gen: u64,
    /// Volatile recovery state.
    pub state: RelayState,
    /// Volatile ticket & revocation registry (cleared on hibernation wake, while durable
    /// rotation metadata is preserved).
    pub tickets: TicketRegistry,
    /// Volatile staging buffer for multi-chunk atomic `RevocationSync`.
    staged_sync: Option<StagedRevocationSync>,
    /// Volatile replay cache for registration nonces.
    replay: ReplayProtector,
}

impl DoHibernationStateMachine {
    pub fn new(home_route_id: impl Into<String>) -> Self {
        Self {
            home_route_id: home_route_id.into(),
            pinned_home_pubkey: None,
            durable_min_route_gen: 1,
            state: RelayState::AwaitingHomeReregisterAndRevocationSync,
            tickets: TicketRegistry::new(),
            staged_sync: None,
            replay: ReplayProtector::new(DEFAULT_REG_TIMESTAMP_SKEW_MS * 2),
        }
    }

    /// Construct a state machine hydrated from durable storage (`RouteMetadataStore`).
    pub fn from_durable_metadata(meta: DurableRouteMetadata, now_ms: u64) -> Result<Self> {
        let mut sm = Self::new(meta.home_route_id);
        if let Some(pk_b64) = meta.pinned_home_pubkey_b64 {
            let pk_vec = URL_SAFE_NO_PAD
                .decode(pk_b64)
                .map_err(|_| RelayError::Protocol("corrupt pinned_home_pubkey_b64".into()))?;
            let pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| RelayError::Protocol("pinned_home_pubkey must be 32 bytes".into()))?;
            sm.pinned_home_pubkey = Some(pk);
        }
        sm.durable_min_route_gen = meta.current_route_gen.max(1);
        sm.tickets.restore_durable_rotation(
            meta.current_route_gen,
            meta.previous_route_gen,
            meta.overlap_expires_at_ms,
            meta.rotation_durable_ack_id,
            now_ms,
        );
        Ok(sm)
    }

    /// Export durable non-secret route metadata for persistence in `RouteMetadataStore`.
    pub fn to_durable_metadata(&self) -> DurableRouteMetadata {
        let (previous_route_gen, overlap_expires_at_ms) = match self.tickets.previous_route_gen() {
            Some((prev, until)) => (Some(prev), Some(until)),
            None => (None, None),
        };
        DurableRouteMetadata {
            home_route_id: self.home_route_id.clone(),
            pinned_home_pubkey_b64: self.pinned_home_pubkey.map(|pk| URL_SAFE_NO_PAD.encode(pk)),
            current_route_gen: self.durable_min_route_gen.max(self.tickets.current_route_gen()),
            previous_route_gen,
            overlap_expires_at_ms,
            rotation_durable_ack_id: self.tickets.rotation_durable_ack_id().map(ToString::to_string),
        }
    }

    /// Simulates a Cloudflare Workers Durable Object hibernation eviction + wake-up.
    ///
    /// Preserves durable identity & rotation metadata (`home_route_id`, `pinned_home_pubkey`,
    /// `durable_min_route_gen`, `previous_route_gen`/`overlap_expires_at_ms`/`rotation_durable_ack_id`),
    /// wipes volatile ticket/revocation state and partial chunk staging, and gates all client
    /// `OPEN` frames behind `AwaitingHomeReregisterAndRevocationSync`.
    pub fn on_hibernation_wake(&mut self) {
        self.state = RelayState::AwaitingHomeReregisterAndRevocationSync;
        self.tickets.clear_for_hibernation();
        self.staged_sync = None;
    }

    /// Step 1 of recovery: verify Home's Ed25519 registration proof.
    ///
    /// Transitions `AwaitingHomeReregisterAndRevocationSync` -> `AwaitingRevocationSync`.
    /// Note: Client `OPEN` remains hard-rejected until Step 2 (`on_revocation_sync`).
    pub fn on_home_register(
        &mut self,
        proof: &HomeRegistrationProof,
        expected_challenge_nonce: &str,
        now_ms: u64,
    ) -> Result<()> {
        let pubkey = verify_home_registration(
            proof,
            &HomeRegistrationVerifyContext {
                expected_home_route_id: &self.home_route_id,
                expected_challenge_nonce,
                pinned_pubkey: self.pinned_home_pubkey.as_ref(),
                min_route_gen: self.durable_min_route_gen,
                now_ms,
                max_skew_ms: DEFAULT_REG_TIMESTAMP_SKEW_MS,
            },
            &mut self.replay,
        )?;
        self.pinned_home_pubkey = Some(pubkey);
        self.durable_min_route_gen = proof.route_gen;
        self.staged_sync = None;
        self.state = RelayState::AwaitingRevocationSync;
        Ok(())
    }

    /// Step 2 of recovery: apply Home's authoritative single-frame `RevocationSync` snapshot.
    ///
    /// Transitions `AwaitingRevocationSync` -> `Active`.
    pub fn on_revocation_sync(
        &mut self,
        route_gen: u64,
        sync_seq: u64,
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
        now_ms: u64,
    ) -> Result<()> {
        if self.state == RelayState::AwaitingHomeReregisterAndRevocationSync {
            return Err(RelayError::AuthFailed(
                "home must complete Ed25519 registration before RevocationSync".into(),
            ));
        }
        if route_gen < self.durable_min_route_gen {
            return Err(RelayError::AuthFailed(
                "RevocationSync route_gen older than registered route_gen".into(),
            ));
        }
        let total_entries = revoked_ticket_ids.len().saturating_add(active_tickets.len());
        if total_entries > MAX_REVOCATION_SYNC_ENTRIES {
            return Err(RelayError::Protocol(format!(
                "RevocationSync entry count {total_entries} exceeds max {MAX_REVOCATION_SYNC_ENTRIES}"
            )));
        }
        self.tickets.apply_revocation_sync(
            route_gen,
            sync_seq,
            active_overlap,
            revoked_ticket_ids,
            active_tickets,
            now_ms,
        )?;
        self.durable_min_route_gen = route_gen;
        self.staged_sync = None;
        self.state = RelayState::Active;
        Ok(())
    }

    /// Step 2 (chunked variant): stage one chunk of a multi-chunk `RevocationSync`.
    ///
    /// The relay remains in its pre-sync state (rejecting client `OPEN` if recovering) until
    /// ALL `total_chunks` arrive and match `snapshot_digest`, at which point the complete
    /// snapshot is applied atomically and transitions to `RelayState::Active`.
    pub fn on_revocation_sync_chunk(
        &mut self,
        chunk: RevocationSyncChunkInput,
        now_ms: u64,
    ) -> Result<RevocationSyncChunkOutcome> {
        if self.state == RelayState::AwaitingHomeReregisterAndRevocationSync {
            return Err(RelayError::AuthFailed(
                "home must complete Ed25519 registration before RevocationSync".into(),
            ));
        }
        if chunk.route_gen < self.durable_min_route_gen {
            return Err(RelayError::AuthFailed(
                "RevocationSyncChunk route_gen older than registered route_gen".into(),
            ));
        }
        if chunk.sync_seq < self.tickets.last_sync_seq() {
            return Err(RelayError::Protocol(format!(
                "stale RevocationSyncChunk seq {} < {}",
                chunk.sync_seq,
                self.tickets.last_sync_seq()
            )));
        }
        if chunk.total_chunks == 0
            || chunk.total_chunks > MAX_REVOCATION_SYNC_CHUNKS
            || chunk.chunk_index >= chunk.total_chunks
        {
            return Err(RelayError::Protocol(format!(
                "invalid RevocationSyncChunk index {}/{} (max {})",
                chunk.chunk_index, chunk.total_chunks, MAX_REVOCATION_SYNC_CHUNKS
            )));
        }
        if chunk.snapshot_digest.len() != 64
            || !chunk.snapshot_digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RelayError::Protocol("invalid RevocationSyncChunk snapshot_digest".into()));
        }

        let replace_staged = match &self.staged_sync {
            None => true,
            Some(existing) if chunk.sync_seq > existing.sync_seq => true,
            Some(existing) if chunk.sync_seq < existing.sync_seq => {
                return Err(RelayError::Protocol(format!(
                    "stale RevocationSyncChunk seq {} < staged {}",
                    chunk.sync_seq, existing.sync_seq
                )));
            }
            Some(existing) => {
                if existing.route_gen != chunk.route_gen
                    || existing.total_chunks != chunk.total_chunks
                    || existing.snapshot_digest != chunk.snapshot_digest
                    || existing.active_overlap != chunk.active_overlap
                {
                    self.staged_sync = None;
                    return Err(RelayError::Protocol(
                        "inconsistent metadata across RevocationSyncChunk frames".into(),
                    ));
                }
                false
            }
        };

        if replace_staged {
            self.staged_sync = Some(StagedRevocationSync {
                route_gen: chunk.route_gen,
                sync_seq: chunk.sync_seq,
                total_chunks: chunk.total_chunks,
                snapshot_digest: chunk.snapshot_digest,
                active_overlap: chunk.active_overlap,
                chunks: BTreeMap::new(),
                total_entries: 0,
            });
        }

        let staged = self.staged_sync.as_mut().expect("staged initialized above");
        let chunk_entries = chunk.revoked_ticket_ids.len().saturating_add(chunk.active_tickets.len());
        if let Some((old_rev, old_act)) = staged.chunks.get(&chunk.chunk_index) {
            let old_entries = old_rev.len().saturating_add(old_act.len());
            staged.total_entries = staged.total_entries.saturating_sub(old_entries);
        }
        let next_entries = staged.total_entries.saturating_add(chunk_entries);
        if next_entries > MAX_REVOCATION_SYNC_ENTRIES {
            self.staged_sync = None;
            return Err(RelayError::Protocol(format!(
                "chunked RevocationSync exceeds max {MAX_REVOCATION_SYNC_ENTRIES} entries"
            )));
        }
        staged.total_entries = next_entries;
        staged.chunks.insert(chunk.chunk_index, (chunk.revoked_ticket_ids, chunk.active_tickets));

        let received_chunks = staged.chunks.len() as u32;
        let total_chunks = staged.total_chunks;
        if received_chunks < total_chunks {
            return Ok(RevocationSyncChunkOutcome::Staged { received_chunks, total_chunks });
        }

        // All chunks received — assemble deterministically in chunk_index order and verify digest.
        let complete = self.staged_sync.take().expect("staged present");
        let mut all_revoked = Vec::new();
        let mut all_active = Vec::new();
        for idx in 0..complete.total_chunks {
            let Some((rev, act)) = complete.chunks.get(&idx) else {
                return Err(RelayError::Protocol(format!("missing RevocationSyncChunk index {idx}")));
            };
            all_revoked.extend(rev.iter().cloned());
            all_active.extend(act.iter().cloned());
        }

        let computed = compute_revocation_snapshot_digest(
            &self.home_route_id,
            complete.route_gen,
            complete.sync_seq,
            complete.active_overlap,
            &all_revoked,
            &all_active,
        );
        if !bool::from(computed.as_bytes().ct_eq(complete.snapshot_digest.as_bytes())) {
            return Err(RelayError::Protocol("RevocationSyncChunk snapshot_digest mismatch".into()));
        }

        self.on_revocation_sync(
            complete.route_gen,
            complete.sync_seq,
            complete.active_overlap,
            all_revoked,
            all_active,
            now_ms,
        )?;
        Ok(RevocationSyncChunkOutcome::Applied {
            sync_seq: complete.sync_seq,
            active: self.state == RelayState::Active,
        })
    }

    /// Evaluate whether a client `OPEN` frame is permitted under the current DO state.
    pub fn evaluate_client_open(
        &self,
        ticket: &RedactedTicket,
        purpose: TicketPurpose,
        now_ms: u64,
    ) -> OpenGateDecision {
        if self.state != RelayState::Active {
            return OpenGateDecision::Reject {
                code: ResetCode::RelayRecovering,
                reason: ResetCode::RelayRecovering.canonical_reason().into(),
            };
        }
        match self.tickets.authenticate(ticket, purpose, now_ms) {
            Ok(auth) => OpenGateDecision::Allow {
                ticket_id: auth.ticket_id,
                purpose: auth.purpose,
                route_gen: auth.route_gen,
            },
            Err(RelayError::TicketRevoked { .. }) => OpenGateDecision::Reject {
                code: ResetCode::TicketRevoked,
                reason: ResetCode::TicketRevoked.canonical_reason().into(),
            },
            Err(RelayError::TicketScopeViolation(reason)) => {
                OpenGateDecision::Reject { code: ResetCode::TicketScopeViolation, reason }
            }
            Err(_) => OpenGateDecision::Reject {
                code: ResetCode::TicketInvalid,
                reason: ResetCode::TicketInvalid.canonical_reason().into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HomeRegistrationKey, TicketIssuer};

    #[test]
    fn do_hibernation_gate_blocks_all_opens_until_reregister_and_revocation_sync() {
        let now = 1_700_000_000_000u64;
        let home_key = HomeRegistrationKey::generate().unwrap();
        let mut sm = DoHibernationStateMachine::new("home-do-1");

        let (valid_secret, valid_rec) = TicketIssuer::issue_device_ticket("dev-valid", 1, None, 4).unwrap();
        let (revoked_secret, revoked_rec) =
            TicketIssuer::issue_device_ticket("dev-revoked", 1, None, 4).unwrap();

        // Fresh start: OPEN rejected with RELAY_RECOVERING.
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now),
            OpenGateDecision::Reject { code: ResetCode::RelayRecovering, reason: "RELAY_RECOVERING".into() }
        );

        // Initial registration + sync.
        let proof1 = home_key.sign_registration("home-do-1", 1, now, "c1");
        sm.on_home_register(&proof1, "c1", now).unwrap();
        assert_eq!(sm.state, RelayState::AwaitingRevocationSync);

        // Still blocked before RevocationSync!
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now),
            OpenGateDecision::Reject { code: ResetCode::RelayRecovering, reason: "RELAY_RECOVERING".into() }
        );

        sm.on_revocation_sync(
            1,
            1,
            None,
            vec!["dev-revoked".into()],
            vec![valid_rec.clone(), revoked_rec.clone()],
            now,
        )
        .unwrap();
        assert_eq!(sm.state, RelayState::Active);

        // Simulate DO hibernation wake!
        sm.on_hibernation_wake();
        assert_eq!(sm.state, RelayState::AwaitingHomeReregisterAndRevocationSync);

        // Both valid and revoked clients hard-rejected with RELAY_RECOVERING.
        for secret in [&valid_secret, &revoked_secret] {
            assert_eq!(
                sm.evaluate_client_open(secret, TicketPurpose::DeviceStream, now + 1000),
                OpenGateDecision::Reject {
                    code: ResetCode::RelayRecovering,
                    reason: "RELAY_RECOVERING".into(),
                }
            );
        }

        // Home re-registers, still awaiting RevocationSync.
        let proof2 = home_key.sign_registration("home-do-1", 1, now + 2000, "c2");
        sm.on_home_register(&proof2, "c2", now + 2000).unwrap();
        assert_eq!(sm.state, RelayState::AwaitingRevocationSync);
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now + 2000),
            OpenGateDecision::Reject { code: ResetCode::RelayRecovering, reason: "RELAY_RECOVERING".into() }
        );

        // Home completes RevocationSync: valid succeeds, revoked stays rejected!
        sm.on_revocation_sync(
            1,
            2,
            None,
            vec!["dev-revoked".into()],
            vec![valid_rec, revoked_rec],
            now + 2100,
        )
        .unwrap();
        assert_eq!(sm.state, RelayState::Active);
        assert!(matches!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now + 2200),
            OpenGateDecision::Allow { ticket_id, .. } if ticket_id == "dev-valid"
        ));
        assert!(matches!(
            sm.evaluate_client_open(&revoked_secret, TicketPurpose::DeviceStream, now + 2200),
            OpenGateDecision::Reject { code: ResetCode::TicketInvalid | ResetCode::TicketRevoked, .. }
        ));
    }
}
