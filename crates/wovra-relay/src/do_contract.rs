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
//!    - `previous_route_gen`, `overlap_expires_at_ms`, immutable `last_rotation_receipt`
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
//!           `snapshot_digest`), durably persisted BEFORE transitioning atomically to `Active`.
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

/// Validated, pre-commit Home registration carrying the candidate `DurableRouteMetadata`
/// that MUST be persisted via `RouteMetadataStore::save(...)` BEFORE transitioning
/// `RelayState` to `AwaitingRevocationSync` or installing the new Home connection owner.
#[derive(Debug, Clone)]
pub struct PreparedHomeRegistration {
    pub pubkey: [u8; 32],
    pub route_gen: u64,
    pub durable_meta: DurableRouteMetadata,
}

/// Validated, pre-commit `RevocationSync` payload carrying the exact `DurableRouteMetadata`
/// that MUST be durably saved via `RouteMetadataStore::save(...)` BEFORE transitioning to `Active`.
#[derive(Debug, Clone)]
pub struct PreparedRevocationSync {
    pub route_gen: u64,
    pub sync_seq: u64,
    pub active_overlap: Option<(u64, u64)>,
    pub revoked_ticket_ids: Vec<String>,
    pub active_tickets: Vec<IssuedTicketRecord>,
    pub durable_meta: DurableRouteMetadata,
}

/// Outcome of staging/preparing one `RevocationSyncChunk` prior to durable persistence.
#[derive(Debug, Clone)]
pub enum PreparedRevocationSyncChunk {
    /// Chunk staged; still waiting for remaining chunks before persistence & activation.
    Staged { received_chunks: u32, total_chunks: u32 },
    /// All chunks received and digest verified; caller MUST persist `durable_meta` BEFORE
    /// calling `commit_revocation_sync(...)`!
    ReadyToCommit(Box<PreparedRevocationSync>),
}

/// Outcome of processing one `RevocationSyncChunk` (in-memory convenience wrapper).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationSyncChunkOutcome {
    Staged { received_chunks: u32, total_chunks: u32 },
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
    /// Strictly monotonic durable revision number persisted with `DurableRouteMetadata`.
    pub durable_rev: u64,
    /// Volatile recovery state.
    pub state: RelayState,
    /// Volatile ticket & revocation registry (cleared on hibernation wake, while durable
    /// rotation metadata & immutable receipt are preserved).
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
            durable_rev: 0,
            state: RelayState::AwaitingHomeReregisterAndRevocationSync,
            tickets: TicketRegistry::new(),
            staged_sync: None,
            replay: ReplayProtector::new(DEFAULT_REG_TIMESTAMP_SKEW_MS * 2),
        }
    }

    /// Construct a state machine hydrated from durable storage (`RouteMetadataStore`).
    pub fn from_durable_metadata(meta: DurableRouteMetadata, now_ms: u64) -> Result<Self> {
        let mut sm = Self::new(meta.home_route_id.clone());
        if let Some(ref pk_b64) = meta.pinned_home_pubkey_b64 {
            let pk_vec = URL_SAFE_NO_PAD
                .decode(pk_b64)
                .map_err(|_| RelayError::Protocol("corrupt pinned_home_pubkey_b64".into()))?;
            let pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| RelayError::Protocol("pinned_home_pubkey must be 32 bytes".into()))?;
            sm.pinned_home_pubkey = Some(pk);
        }
        sm.durable_min_route_gen = meta.current_route_gen.max(1);
        sm.durable_rev = meta.durable_rev;
        sm.tickets.restore_durable_rotation(&meta, now_ms);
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
            durable_rev: self.durable_rev,
            pinned_home_pubkey_b64: self.pinned_home_pubkey.map(|pk| URL_SAFE_NO_PAD.encode(pk)),
            current_route_gen: self.durable_min_route_gen.max(self.tickets.current_route_gen()),
            previous_route_gen,
            overlap_expires_at_ms,
            rotation_durable_ack_id: self.tickets.rotation_durable_ack_id().map(ToString::to_string),
            last_rotation_receipt: self.tickets.last_rotation_receipt().cloned(),
        }
    }

    /// Simulates a Cloudflare Workers Durable Object hibernation eviction + wake-up.
    ///
    /// Preserves durable identity & rotation metadata (including immutable `last_rotation_receipt`),
    /// wipes volatile ticket/revocation state and partial chunk staging, and gates all client
    /// `OPEN` frames behind `AwaitingHomeReregisterAndRevocationSync`.
    pub fn on_hibernation_wake(&mut self) {
        self.state = RelayState::AwaitingHomeReregisterAndRevocationSync;
        self.tickets.clear_for_hibernation();
        self.staged_sync = None;
    }

    /// Phase 1 of Step 1: verify Home's Ed25519 registration proof WITHOUT mutating
    /// `self.state`, `self.pinned_home_pubkey`, `self.durable_min_route_gen`, or `self.durable_rev`,
    /// returning candidate `DurableRouteMetadata` to persist BEFORE committing!
    pub fn prepare_home_register(
        &mut self,
        proof: &HomeRegistrationProof,
        expected_challenge_nonce: &str,
        now_ms: u64,
    ) -> Result<PreparedHomeRegistration> {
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
        let mut durable_meta = self.to_durable_metadata();
        durable_meta.durable_rev = self.durable_rev.saturating_add(1);
        durable_meta.pinned_home_pubkey_b64 = Some(URL_SAFE_NO_PAD.encode(pubkey));
        durable_meta.current_route_gen = proof.route_gen.max(durable_meta.current_route_gen);
        Ok(PreparedHomeRegistration { pubkey, route_gen: proof.route_gen, durable_meta })
    }

    /// Phase 2 of Step 1: atomically commit a previously prepared (and durably persisted!)
    /// Home registration and transition to `RelayState::AwaitingRevocationSync`.
    pub fn commit_home_register(&mut self, prepared: PreparedHomeRegistration) {
        self.pinned_home_pubkey = Some(prepared.pubkey);
        self.durable_min_route_gen = prepared.route_gen;
        self.durable_rev = prepared.durable_meta.durable_rev;
        self.staged_sync = None;
        self.state = RelayState::AwaitingRevocationSync;
    }

    /// Convenience in-memory Step 1 registration (prepare + commit).
    pub fn on_home_register(
        &mut self,
        proof: &HomeRegistrationProof,
        expected_challenge_nonce: &str,
        now_ms: u64,
    ) -> Result<()> {
        let prepared = self.prepare_home_register(proof, expected_challenge_nonce, now_ms)?;
        self.commit_home_register(prepared);
        Ok(())
    }

    /// Phase 1 of Step 2: validate a `RevocationSync` WITHOUT mutating `self.state` or
    /// `self.tickets`, returning the candidate `DurableRouteMetadata` to persist BEFORE commit.
    pub fn prepare_revocation_sync(
        &self,
        route_gen: u64,
        sync_seq: u64,
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
        now_ms: u64,
    ) -> Result<PreparedRevocationSync> {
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
        let validated = self.tickets.validate_revocation_sync(
            route_gen,
            sync_seq,
            active_overlap,
            &active_tickets,
            now_ms,
        )?;
        let (previous_route_gen, overlap_expires_at_ms) = match validated.previous_route_gen {
            Some((prev, until)) => (Some(prev), Some(until)),
            None => (None, None),
        };
        let durable_meta = DurableRouteMetadata {
            home_route_id: self.home_route_id.clone(),
            durable_rev: self.durable_rev.saturating_add(1),
            pinned_home_pubkey_b64: self.pinned_home_pubkey.map(|pk| URL_SAFE_NO_PAD.encode(pk)),
            current_route_gen: route_gen.max(self.durable_min_route_gen),
            previous_route_gen,
            overlap_expires_at_ms,
            rotation_durable_ack_id: validated
                .last_rotation_receipt
                .as_ref()
                .map(|r| r.durable_ack_id.clone()),
            last_rotation_receipt: validated.last_rotation_receipt,
        };
        Ok(PreparedRevocationSync {
            route_gen,
            sync_seq,
            active_overlap,
            revoked_ticket_ids,
            active_tickets,
            durable_meta,
        })
    }

    /// Phase 2 of Step 2: commit a previously prepared (and durably persisted!) `RevocationSync`
    /// and transition atomically to `RelayState::Active`.
    pub fn commit_revocation_sync(&mut self, prepared: PreparedRevocationSync, now_ms: u64) -> Result<()> {
        if self.state == RelayState::AwaitingHomeReregisterAndRevocationSync {
            return Err(RelayError::AuthFailed(
                "home must complete Ed25519 registration before RevocationSync".into(),
            ));
        }
        if prepared.route_gen < self.durable_min_route_gen {
            return Err(RelayError::AuthFailed(
                "RevocationSync route_gen older than registered route_gen".into(),
            ));
        }
        self.tickets.apply_revocation_sync(
            prepared.route_gen,
            prepared.sync_seq,
            prepared.active_overlap,
            prepared.revoked_ticket_ids,
            prepared.active_tickets,
            now_ms,
        )?;
        self.durable_min_route_gen = prepared.route_gen;
        self.durable_rev = prepared.durable_meta.durable_rev;
        self.staged_sync = None;
        self.state = RelayState::Active;
        Ok(())
    }

    /// Convenience in-memory single-frame `RevocationSync` (prepare + commit).
    pub fn on_revocation_sync(
        &mut self,
        route_gen: u64,
        sync_seq: u64,
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
        now_ms: u64,
    ) -> Result<()> {
        let prepared = self.prepare_revocation_sync(
            route_gen,
            sync_seq,
            active_overlap,
            revoked_ticket_ids,
            active_tickets,
            now_ms,
        )?;
        self.commit_revocation_sync(prepared, now_ms)
    }

    /// Phase 1 (chunked variant): stage one chunk of a multi-chunk `RevocationSync`.
    ///
    /// When all `total_chunks` arrive and match `snapshot_digest`, returns
    /// `PreparedRevocationSyncChunk::ReadyToCommit(prepared)` WITHOUT transitioning to `Active`,
    /// so the caller MUST persist `prepared.durable_meta` before calling `commit_revocation_sync`.
    pub fn prepare_revocation_sync_chunk(
        &mut self,
        chunk: RevocationSyncChunkInput,
        now_ms: u64,
    ) -> Result<PreparedRevocationSyncChunk> {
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
            return Ok(PreparedRevocationSyncChunk::Staged { received_chunks, total_chunks });
        }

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

        let prepared = self.prepare_revocation_sync(
            complete.route_gen,
            complete.sync_seq,
            complete.active_overlap,
            all_revoked,
            all_active,
            now_ms,
        )?;
        Ok(PreparedRevocationSyncChunk::ReadyToCommit(Box::new(prepared)))
    }

    /// Convenience in-memory chunked `RevocationSync` (prepare + commit).
    pub fn on_revocation_sync_chunk(
        &mut self,
        chunk: RevocationSyncChunkInput,
        now_ms: u64,
    ) -> Result<RevocationSyncChunkOutcome> {
        match self.prepare_revocation_sync_chunk(chunk, now_ms)? {
            PreparedRevocationSyncChunk::Staged { received_chunks, total_chunks } => {
                Ok(RevocationSyncChunkOutcome::Staged { received_chunks, total_chunks })
            }
            PreparedRevocationSyncChunk::ReadyToCommit(prepared) => {
                let sync_seq = prepared.sync_seq;
                self.commit_revocation_sync(*prepared, now_ms)?;
                Ok(RevocationSyncChunkOutcome::Applied { sync_seq, active: self.state == RelayState::Active })
            }
        }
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

        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now),
            OpenGateDecision::Reject { code: ResetCode::RelayRecovering, reason: "RELAY_RECOVERING".into() }
        );

        let proof1 = home_key.sign_registration("home-do-1", 1, now, "c1");
        sm.on_home_register(&proof1, "c1", now).unwrap();
        assert_eq!(sm.state, RelayState::AwaitingRevocationSync);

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

        sm.on_hibernation_wake();
        assert_eq!(sm.state, RelayState::AwaitingHomeReregisterAndRevocationSync);

        for secret in [&valid_secret, &revoked_secret] {
            assert_eq!(
                sm.evaluate_client_open(secret, TicketPurpose::DeviceStream, now + 1000),
                OpenGateDecision::Reject {
                    code: ResetCode::RelayRecovering,
                    reason: "RELAY_RECOVERING".into(),
                }
            );
        }

        let proof2 = home_key.sign_registration("home-do-1", 1, now + 2000, "c2");
        sm.on_home_register(&proof2, "c2", now + 2000).unwrap();
        assert_eq!(sm.state, RelayState::AwaitingRevocationSync);
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now + 2000),
            OpenGateDecision::Reject { code: ResetCode::RelayRecovering, reason: "RELAY_RECOVERING".into() }
        );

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

    #[test]
    fn immutable_rotation_receipt_survives_expired_overlap_without_reactivating_old_gen() {
        let t0 = 100u64;
        let (gen1_secret, gen1_rec) = TicketIssuer::issue_device_ticket("dev-g1", 1, None, 2).unwrap();
        let (gen2_secret, gen2_rec) = TicketIssuer::issue_device_ticket("dev-g2", 2, None, 2).unwrap();

        let mut sm = DoHibernationStateMachine::new("home-receipt");
        let home_key = HomeRegistrationKey::generate().unwrap();
        let p1 = home_key.sign_registration("home-receipt", 1, t0, "n1");
        sm.on_home_register(&p1, "n1", t0).unwrap();
        sm.on_revocation_sync(1, 1, None, vec![], vec![gen1_rec.clone()], t0).unwrap();

        // Rotate 1 -> 2 at t=100 with overlap_window_ms=100 => deadline = 200.
        let rot = sm.tickets.rotate_route_gen(2, 100, t0).unwrap();
        assert_eq!(rot.active_route_gen, 2);
        assert_eq!(rot.previous_route_gen, Some(1));
        assert_eq!(rot.overlap_until_ms, 200);
        sm.durable_min_route_gen = 2;
        let saved_meta = sm.to_durable_metadata();

        // Restore at t=201 (AFTER overlap deadline 200!).
        let mut restored = DoHibernationStateMachine::from_durable_metadata(saved_meta, 201).unwrap();
        let p2 = home_key.sign_registration("home-receipt", 2, 201, "n2");
        restored.on_home_register(&p2, "n2", 201).unwrap();
        restored.on_revocation_sync(2, 2, None, vec![], vec![gen1_rec, gen2_rec], 201).unwrap();

        // Expired gen-1 ticket MUST be rejected at t=201!
        assert!(matches!(
            restored.evaluate_client_open(&gen1_secret, TicketPurpose::DeviceStream, 201),
            OpenGateDecision::Reject { code: ResetCode::TicketInvalid, .. }
        ));
        assert!(matches!(
            restored.evaluate_client_open(&gen2_secret, TicketPurpose::DeviceStream, 201),
            OpenGateDecision::Allow { route_gen: 2, .. }
        ));

        // Retry rotate_route_gen(2, ..) at t=201: MUST replay exact original receipt
        // (Some(1), 200, same durable_ack_id) WITHOUT reactivating gen-1!
        let (replay, is_replay) = restored.tickets.plan_rotate_route_gen(2, 500, 201).unwrap();
        assert!(is_replay);
        assert_eq!(replay.active_route_gen, 2);
        assert_eq!(replay.previous_route_gen, Some(1));
        assert_eq!(replay.overlap_until_ms, 200);
        assert_eq!(replay.durable_ack_id, rot.durable_ack_id);

        // Gen-1 ticket MUST STILL be rejected after replay!
        assert!(matches!(
            restored.evaluate_client_open(&gen1_secret, TicketPurpose::DeviceStream, 201),
            OpenGateDecision::Reject { code: ResetCode::TicketInvalid, .. }
        ));
    }
}
