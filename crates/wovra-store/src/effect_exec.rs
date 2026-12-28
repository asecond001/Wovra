//! Home's durable external send authority.

use crate::{
    CachedApproval, CachedApprovalV2, HomeDb, ObjectStore, Result, StoreError, home::verify_run_gen,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use wovra_core::{
    Now,
    home::{
        CanonicalEffectRequest, EffectKind, EffectSubject, EffectV2, HomeState, Phase, RemoteOutcome, Role,
        binding_digest,
    },
};
use wovra_protocol::{
    hex,
    v1::{ApprovalState, EffectKindV2, EffectState, HomeMode, TaskState, VerificationTrust},
};

/// Immutable contents of one external send after the approval is consumed.
pub struct ExternalSend {
    pub action_id: String,
    pub intent_key: String,
    pub send_gen: u64,
    pub request: CanonicalEffectRequest,
}

#[derive(Clone, Copy, Default, Deserialize)]
struct ReviewMetadata {
    #[serde(default)]
    diff_complete: bool,
    #[serde(default)]
    verification_trust: Option<i32>,
}

impl ReviewMetadata {
    fn trust(self) -> VerificationTrust {
        self.verification_trust
            .and_then(|value| VerificationTrust::try_from(value).ok())
            .unwrap_or(VerificationTrust::Unspecified)
    }
}

impl HomeDb {
    pub fn list_effect_approvals(&self) -> Result<Vec<CachedApproval>> {
        let mut query = self.conn.prepare_cached(
            "SELECT a.approval_id, e.task_id, e.effect_id, e.session, e.kind, e.params_digest,
                a.policy_generation, a.expires_at_ms, a.state, e.diff_object_sha256, e.test_log_object,
                e.send_gen, a.body, a.decided_by, p.diff_complete, p.verification_trust
             FROM approval_v2 a JOIN effect_v2 e USING (effect_id)
             LEFT JOIN publish_authorization p ON p.effect_id = a.effect_id AND p.send_gen = a.consumed_send_gen
             ORDER BY a.approval_id DESC",
        )?;
        let mut rows = query.query([])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let kind = EffectKindV2::try_from(row.get::<_, i32>(4)?).unwrap_or(EffectKindV2::Unspecified);
            let title = match kind {
                EffectKindV2::GitPublish => "Publish Git changes",
                EffectKindV2::ExternalRemote => "Send external request",
                EffectKindV2::Unspecified => continue,
            };
            let review: ReviewMetadata = serde_json::from_str(&row.get::<_, String>(12)?)?;
            let trust: Option<i32> = row.get(15)?;
            let verification_trust = trust
                .and_then(|trust| VerificationTrust::try_from(trust).ok())
                .unwrap_or_else(|| review.trust());
            let diff_object_sha256: Option<String> = row.get(9)?;
            let diff_complete = row.get::<_, Option<bool>>(14)?.unwrap_or(review.diff_complete)
                && diff_object_sha256.is_some();
            let status = match ApprovalState::try_from(row.get::<_, i32>(8)?) {
                Ok(ApprovalState::Pending) => "pending",
                Ok(ApprovalState::Approved) => "approved",
                Ok(ApprovalState::Refused) => "denied",
                Ok(ApprovalState::Consumed) => "consumed",
                Ok(ApprovalState::Invalidated) => "invalidated",
                _ => continue,
            };
            result.push(CachedApproval {
                approval_id: row.get(0)?,
                task_id: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                action_id: row.get(2)?,
                session: row.get(3)?,
                title: title.to_owned(),
                summary: String::new(),
                diff_preview: String::new(),
                params_digest_hex: hex(&row.get::<_, Vec<u8>>(5)?),
                policy_generation: row
                    .get::<_, i64>(6)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("negative approval policy generation".into()))?,
                expires_at_ms: row
                    .get::<_, i64>(7)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("negative approval expiry".into()))?,
                status: status.to_owned(),
                decided_by: row.get(13)?,
                metadata_v2: Some(CachedApprovalV2 {
                    kind,
                    diff_object_sha256,
                    diff_complete,
                    verification_trust,
                    test_log_object: row.get(10)?,
                    send_gen: row
                        .get::<_, Option<i64>>(11)?
                        .map(u64::try_from)
                        .transpose()
                        .map_err(|_| StoreError::Corrupt("negative effect generation".into()))?,
                }),
            });
        }
        Ok(result)
    }

    /// Ready intents are enumerated only while this Home can perform business operations.
    pub fn authorized_external_effects(&self) -> Result<Vec<String>> {
        if !self.state.workspace.as_ref().is_some_and(|ws| ws.mode == HomeMode::Active) {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare_cached(
            "SELECT e.effect_id FROM effect_v2 e JOIN approval_v2 a USING (effect_id)
             WHERE e.kind = ?1 AND e.state = ?2 AND a.state = ?3
             ORDER BY a.expires_at_ms, e.effect_id",
        )?;
        let effects = statement
            .query_map(
                params![
                    EffectKindV2::ExternalRemote as i32,
                    EffectState::Authorized as i32,
                    ApprovalState::Approved as i32
                ],
                |row| row.get(0),
            )?
            .collect::<std::result::Result<_, _>>()?;
        Ok(effects)
    }

    pub fn external_request(&self, action_id: &str) -> Result<Option<CanonicalEffectRequest>> {
        let request: Option<String> = self
            .conn
            .query_row(
                "SELECT request_object FROM effect_v2 WHERE effect_id = ?1 AND kind = ?2",
                params![action_id, EffectKindV2::ExternalRemote as i32],
                |row| row.get(0),
            )
            .optional()?;
        request.map(|digest| read_request(&self.objects, &digest)).transpose()
    }

    /// Consumes only the authorized, still-current operation that the executor prepared.
    pub fn consume_external_send_tx(
        &mut self,
        action_id: &str,
        expected: &CanonicalEffectRequest,
        now: Now,
    ) -> Result<Option<ExternalSend>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let Some(workspace) = self.state.workspace.as_ref().filter(|ws| ws.mode == HomeMode::Active) else {
            return Ok(None);
        };
        struct Current {
            task: String,
            session: String,
            intent: String,
            digest: Vec<u8>,
            request: String,
            send_gen: i64,
            approval: String,
            approved_by: String,
            policy_generation: i64,
            expires_at_ms: i64,
            binding_digest: Vec<u8>,
            review: String,
        }
        let current = tx.query_row(
            "SELECT e.task_id, e.session, e.intent_key, e.params_digest, e.request_object, e.last_send_gen,
                    a.approval_id, a.decided_by, a.policy_generation, a.expires_at_ms, a.binding_digest, a.body
             FROM effect_v2 e JOIN approval_v2 a USING (effect_id)
             WHERE e.effect_id = ?1 AND e.kind = ?2 AND e.state = ?3 AND a.state = ?4
               AND e.task_id IS NOT NULL AND a.decided_by IS NOT NULL",
            params![action_id, EffectKindV2::ExternalRemote as i32, EffectState::Authorized as i32, ApprovalState::Approved as i32],
            |r| Ok(Current {
                task: r.get(0)?, session: r.get(1)?, intent: r.get(2)?, digest: r.get(3)?, request: r.get(4)?,
                send_gen: r.get(5)?, approval: r.get(6)?, approved_by: r.get(7)?, policy_generation: r.get(8)?,
                expires_at_ms: r.get(9)?, binding_digest: r.get(10)?, review: r.get(11)?,
            }),
        ).optional()?;
        let Some(row) = current else { return Ok(None) };
        let authorized = self.state.devices.get(&row.approved_by).is_some_and(|approver| {
            !approver.revoked
                && approver.roles.contains(&Role::Approve)
                && approver.access.covers(&row.session)
        });
        let Some(task) = self.state.tasks.get(&row.task).filter(|task| {
            task.session == row.session
                && task.state == TaskState::Running
                && !task.cancel_requested
                && !task.pause_requested
                && task.unproven.is_empty()
        }) else {
            return Ok(None);
        };
        let Some(attempt) =
            task.active_attempt.as_ref().and_then(|id| self.state.attempts.get(id)).filter(|attempt| {
                attempt.epoch == workspace.epoch
                    && attempt.phase == Phase::Started
                    && now.mono_ms < attempt.expires_at
            })
        else {
            return Ok(None);
        };
        if !authorized || u64::try_from(row.policy_generation) != Ok(workspace.policy_generation) || u64::try_from(row.expires_at_ms).is_ok_and(|expiry| now.wall_ms >= expiry) || row.expires_at_ms <= 0
            || !self.state.devices.get(&attempt.runner).is_some_and(|runner| !runner.revoked
                && runner.roles.contains(&Role::Execute) && runner.access.covers(&row.session))
            || tx.prepare_cached(
                "SELECT 1 FROM budget_allowance WHERE state = 'cost_unknown'
                 AND (attempt_id = ?1 OR parent_budget_id IN (SELECT parent_budget_id FROM budget_allowance WHERE attempt_id = ?1))
                 UNION ALL SELECT 1 FROM lead_turn WHERE task_id = ?2",
            )?.exists(params![attempt.id, task.id])?
        {
            return Ok(None);
        }
        let request = read_request(&self.objects, &row.request)?;
        let subject = EffectSubject::Task(row.task);
        let digest = request.canonical_params_digest();
        let intent_key = request.intent_key(&subject);
        let review: ReviewMetadata = serde_json::from_str(&row.review)?;
        let effect = EffectV2 {
            action_id: action_id.to_owned(),
            intent_key: intent_key.clone(),
            canonical_request: Some(request.clone()),
            kind: EffectKind::ExternalRemote,
            subject,
            session: row.session,
            target: request.target.clone(),
            expected_old: request.expected_old.clone(),
            params_digest: digest,
            trust: review.trust(),
            publish: None,
            state: EffectState::Authorized,
            approval: Some(row.approval.clone()),
            bound_policy_generation: row.policy_generation as u64,
            bound_expires_at_ms: row.expires_at_ms as u64,
            send_gen: u64::try_from(row.send_gen)
                .map_err(|_| StoreError::Corrupt("negative send generation".into()))?,
            receipt: String::new(),
        };
        if &request != expected
            || request.kind != EffectKind::ExternalRemote
            || digest[..] != row.digest
            || intent_key != row.intent
            || binding_digest(&effect)[..] != row.binding_digest
        {
            return Ok(None);
        }
        let send_gen = row
            .send_gen
            .checked_add(1)
            .ok_or_else(|| StoreError::Corrupt("send generation overflow".into()))?;
        tx.execute(
            "UPDATE effect_v2 SET state = ?2, send_gen = ?3, last_send_gen = ?3, rev = rev + 1 WHERE effect_id = ?1",
            params![action_id, EffectState::Sending as i32, send_gen],
        )?;
        tx.execute(
            "UPDATE approval_v2 SET state = ?2, consumed_send_gen = ?3 WHERE approval_id = ?1",
            params![row.approval, ApprovalState::Consumed as i32, send_gen],
        )?;
        crate::jobs::commit(tx, self.fault)?;
        self.state.unified.effects.insert(
            action_id.to_owned(),
            EffectV2 { state: EffectState::Sending, send_gen: send_gen as u64, ..effect },
        );
        Ok(Some(ExternalSend {
            action_id: action_id.to_owned(),
            intent_key,
            send_gen: send_gen as u64,
            request,
        }))
    }

    /// Accepts an outcome only for the dispatched generation. Unknown preserves the frozen intent.
    pub fn settle_external_send_tx(
        &mut self,
        action_id: &str,
        send_gen: u64,
        outcome: &RemoteOutcome,
    ) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let send_gen = i64::try_from(send_gen)
            .map_err(|_| StoreError::Corrupt("send generation out of range".into()))?;
        let (state, receipt) = match outcome {
            RemoteOutcome::Done { receipt } => (EffectState::Done, Some(receipt.as_str())),
            RemoteOutcome::Refused => (EffectState::RejectedByRemote, None),
            RemoteOutcome::NoResponse => (EffectState::Unknown, None),
        };
        let updated = tx.execute(
            "UPDATE effect_v2 SET state = ?3, receipt = ?4, rev = rev + 1
             WHERE effect_id = ?1 AND send_gen = ?2 AND state = ?5 AND kind = ?6",
            params![
                action_id,
                send_gen,
                state as i32,
                receipt,
                EffectState::Sending as i32,
                EffectKindV2::ExternalRemote as i32
            ],
        )? == 1;
        crate::jobs::commit(tx, self.fault)?;
        if updated && let Some(effect) = self.state.unified.effects.get_mut(action_id) {
            effect.state = state;
            effect.receipt = receipt.unwrap_or_default().to_owned();
        }
        Ok(updated)
    }
}

fn read_request(objects: &ObjectStore, digest: &str) -> Result<CanonicalEffectRequest> {
    Ok(serde_json::from_slice(&objects.get(digest)?)?)
}

/// Rebuilds the blocking runtime view of durable external sends after a restart.
pub(crate) fn restore_external_send_fences(conn: &Connection, state: &mut HomeState) -> Result<()> {
    state.unified.effects.retain(|_, effect| {
        effect.kind != EffectKind::ExternalRemote
            || !matches!(effect.state, EffectState::Sending | EffectState::Unknown)
    });
    let mut query = conn.prepare(
        "SELECT effect_id, intent_key, session, task_id, send_gen FROM effect_v2
         WHERE kind = ?1 AND state IN (?2, ?3) AND task_id IS NOT NULL",
    )?;
    let rows = query.query_map(
        params![
            EffectKindV2::ExternalRemote as i32,
            EffectState::Sending as i32,
            EffectState::Unknown as i32
        ],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        },
    )?;
    for row in rows {
        let (action_id, intent_key, session, task, send_gen) = row?;
        state.unified.effects.insert(
            action_id.clone(),
            EffectV2 {
                action_id,
                intent_key,
                session,
                send_gen: u64::try_from(send_gen)
                    .map_err(|_| StoreError::Corrupt("negative send generation".into()))?,
                subject: EffectSubject::Task(task),
                kind: EffectKind::ExternalRemote,
                canonical_request: None,
                target: String::new(),
                expected_old: String::new(),
                params_digest: [0; 32],
                trust: VerificationTrust::Unspecified,
                publish: None,
                state: EffectState::Unknown,
                approval: None,
                bound_policy_generation: 0,
                bound_expires_at_ms: 0,
                receipt: String::new(),
            },
        );
    }
    Ok(())
}
