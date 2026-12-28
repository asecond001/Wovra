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
//!    - `last_route_gen` (monotonic `u64`)
//!
//!    The DO NEVER stores workspace CA keys, TLS keys, plaintext secrets, or raw tickets.
//! 2. **Volatile In-Memory State** (lost whenever the DO hibernates/evicts and wakes):
//!    - Active Home WebSocket registration session
//!    - Active multiplexed streams & flow-control windows
//!    - Authoritative in-memory ticket hash & revocation set
//! 3. **Safe Recovery Gate on Fresh Start or Wake-Up**:
//!    - On constructor / wake-up (`on_hibernation_wake`), the DO unconditionally enters
//!      `RelayState::AwaitingHomeReregisterAndRevocationSync` and emits `RST(RELAY_RECOVERING)`
//!      for all prior streams.
//!    - While in `AwaitingHomeReregisterAndRevocationSync` OR `AwaitingRevocationSync`:
//!      * **ALL** client `OPEN` frames — whether from valid OR revoked clients — are
//!        **HARD-REJECTED** with `RST(ResetCode::RelayRecovering, "RELAY_RECOVERING")`.
//!      * No client ticket is trusted until Home completes BOTH:
//!        1. Ed25519 challenge-response `RegisterHome` (transitioning to `AwaitingRevocationSync`), AND
//!        2. Authoritative `RevocationSync` snapshot push (transitioning to `Active`).
//!    - Once in `Active`, client `OPEN` frames are authenticated against the freshly synced
//!      revocation set and ticket hashes.

use crate::{
    auth::{
        DEFAULT_REG_TIMESTAMP_SKEW_MS, HomeRegistrationProof, HomeRegistrationVerifyContext,
        IssuedTicketRecord, RedactedTicket, ReplayProtector, TicketPurpose, TicketRegistry,
        verify_home_registration,
    },
    error::{RelayError, Result},
    frame::ResetCode,
};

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
    Allow {
        ticket_id: String,
        purpose: TicketPurpose,
        route_gen: u64,
    },
    Reject {
        code: ResetCode,
        reason: String,
    },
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
    /// Volatile ticket & revocation registry (cleared on hibernation wake).
    pub tickets: TicketRegistry,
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
            replay: ReplayProtector::new(DEFAULT_REG_TIMESTAMP_SKEW_MS * 2),
        }
    }

    /// Simulates a Cloudflare Workers Durable Object hibernation eviction + wake-up.
    ///
    /// Preserves durable identity (`home_route_id`, `pinned_home_pubkey`, `durable_min_route_gen`),
    /// wipes volatile ticket/revocation state, and gates all client `OPEN` frames behind
    /// `AwaitingHomeReregisterAndRevocationSync`.
    pub fn on_hibernation_wake(&mut self) {
        self.state = RelayState::AwaitingHomeReregisterAndRevocationSync;
        self.tickets.clear_for_hibernation();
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
        self.state = RelayState::AwaitingRevocationSync;
        Ok(())
    }

    /// Step 2 of recovery: apply Home's authoritative `RevocationSync` snapshot.
    ///
    /// Transitions `AwaitingRevocationSync` -> `Active`.
    pub fn on_revocation_sync(
        &mut self,
        route_gen: u64,
        sync_seq: u64,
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
        self.tickets.apply_revocation_sync(
            route_gen,
            sync_seq,
            revoked_ticket_ids,
            active_tickets,
            now_ms,
        )?;
        self.durable_min_route_gen = route_gen;
        self.state = RelayState::Active;
        Ok(())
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
            Err(RelayError::TicketScopeViolation(reason)) => OpenGateDecision::Reject {
                code: ResetCode::TicketScopeViolation,
                reason,
            },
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

        let (valid_secret, valid_rec) =
            TicketIssuer::issue_device_ticket("dev-valid", 1, None, 4).unwrap();
        let (revoked_secret, revoked_rec) =
            TicketIssuer::issue_device_ticket("dev-revoked", 1, None, 4).unwrap();

        // Fresh start: OPEN rejected with RELAY_RECOVERING.
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now),
            OpenGateDecision::Reject {
                code: ResetCode::RelayRecovering,
                reason: "RELAY_RECOVERING".into(),
            }
        );

        // Initial registration + sync.
        let proof1 = home_key.sign_registration("home-do-1", 1, now, "c1");
        sm.on_home_register(&proof1, "c1", now).unwrap();
        assert_eq!(sm.state, RelayState::AwaitingRevocationSync);

        // Still blocked before RevocationSync!
        assert_eq!(
            sm.evaluate_client_open(&valid_secret, TicketPurpose::DeviceStream, now),
            OpenGateDecision::Reject {
                code: ResetCode::RelayRecovering,
                reason: "RELAY_RECOVERING".into(),
            }
        );

        sm.on_revocation_sync(
            1,
            1,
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
            OpenGateDecision::Reject {
                code: ResetCode::RelayRecovering,
                reason: "RELAY_RECOVERING".into(),
            }
        );

        // Home completes RevocationSync: valid succeeds, revoked stays rejected!
        sm.on_revocation_sync(
            1,
            2,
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
            OpenGateDecision::Reject {
                code: ResetCode::TicketInvalid | ResetCode::TicketRevoked,
                ..
            }
        ));
    }
}
