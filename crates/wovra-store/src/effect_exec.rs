//! Home's durable external send authority.

use crate::{
    CachedApproval, CachedApprovalV2, HomeDb, ObjectStore, Result, StoreError, home::verify_run_gen,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use wovra_core::{
    Now,
    home::{
        CanonicalEffectRequest, Change, EffectKind, EffectSubject, EffectV2, HomeState, Identity, Input,
        Outcome, Phase, Receipt, Reject, RemoteOutcome, Role, binding_digest,
    },
};
use wovra_protocol::{
    hex, sha256,
    v1::{
        self, ApprovalState, EffectKindV2, EffectState, ErrorCode, HomeMode, TaskState, Verdict,
        VerificationTrust, envelope::Body,
    },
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
    /// Opens one reviewable intent for a canonical request from the current running attempt.
    pub fn request_external_effect_tx(
        &mut self,
        who: &Identity,
        lease: &v1::LeaseRef,
        request: CanonicalEffectRequest,
        last_chunk: u64,
        now: Now,
    ) -> Result<std::result::Result<v1::EffectStatus, Reject>> {
        let refuse = |code, message| Ok(Err(Reject::new(code, message)));
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let workspace = self.state.ws();
        if workspace.mode != HomeMode::Active {
            return refuse(ErrorCode::HomeReadOnly, "this Home cannot accept external effects");
        }
        let Some(task) = self.state.tasks.get(&lease.task).filter(|task| {
            task.state == TaskState::Running
                && task.active_attempt.as_deref() == Some(&lease.attempt)
                && !task.pause_requested
                && !task.cancel_requested
                && task.unproven.is_empty()
        }) else {
            return refuse(ErrorCode::StaleLease, "there is no running attempt for this request");
        };
        if !self.state.active_device(who).is_some_and(|device| {
            device.roles.contains(&Role::Execute) && device.access.covers(&task.session)
        }) {
            return refuse(ErrorCode::PermissionDenied, "the runner may not execute in this session");
        }
        if !self.state.attempts.get(&lease.attempt).is_some_and(|attempt| {
            attempt.phase == Phase::Started
                && attempt.runner == who.device
                && attempt.task == task.id
                && attempt.epoch == lease.epoch
                && attempt.epoch == workspace.epoch
                && attempt.fence == lease.fence
                && now.mono_ms < attempt.expires_at
                && last_chunk == attempt.through_chunk
        }) {
            return refuse(ErrorCode::StaleLease, "the external request does not match the current lease");
        }
        if tx.prepare_cached("SELECT 1 FROM lead_turn WHERE task_id = ?1")?.exists([&task.id])? {
            return refuse(ErrorCode::PermissionDenied, "lead turns cannot request external effects");
        }
        let Ok(call_seq) = i64::try_from(request.durable_call_seq) else {
            return refuse(ErrorCode::InvalidMessage, "external call sequence is out of range");
        };
        if call_seq == 0
            || request.origin_call_id.is_empty()
            || request.canonical_payload.is_empty()
            || request.kind != EffectKind::ExternalRemote
            || request.target.is_empty()
        {
            return refuse(ErrorCode::InvalidMessage, "a canonical ExternalRemote request is required");
        }
        let subject = EffectSubject::Task(task.id.clone());
        let action_id = request.intent_key(&subject);
        let previous = tx.query_row(
            "SELECT e.effect_id, e.state, e.receipt FROM external_effect_origin o JOIN effect_v2 e USING (effect_id)
             WHERE o.task_id = ?1 AND o.origin_call_id = ?2 AND o.durable_call_seq = ?3",
            params![task.id, request.origin_call_id, call_seq],
            |row| Ok(v1::EffectStatus {
                action_id: row.get(0)?, state: row.get(1)?, receipt: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            }),
        ).optional()?;
        if let Some(previous) = previous {
            return if previous.action_id == action_id {
                Ok(Ok(previous))
            } else {
                refuse(ErrorCode::IdReused, "external call identity was used for different parameters")
            };
        }
        let approval = format!("ap/{}", action_id);
        let trust = VerificationTrust::SelfVerifiedSingleHost;
        let expires_at_ms = now.wall_ms.saturating_add(workspace.limits.approval_ttl_ms);
        let effect = EffectV2 {
            action_id: action_id.clone(),
            intent_key: action_id.clone(),
            canonical_request: None,
            kind: EffectKind::ExternalRemote,
            subject,
            session: task.session.clone(),
            target: request.target.clone(),
            expected_old: request.expected_old.clone(),
            params_digest: request.canonical_params_digest(),
            trust,
            publish: None,
            state: EffectState::Proposed,
            approval: Some(approval.clone()),
            bound_policy_generation: workspace.policy_generation,
            bound_expires_at_ms: expires_at_ms,
            send_gen: 0,
            receipt: String::new(),
        };
        let bytes = serde_json::to_vec(&request)?;
        let object = self.objects.put(&bytes)?;
        tx.execute(
            "INSERT OR IGNORE INTO object (digest, size) VALUES (?1, ?2)",
            params![object, bytes.len() as i64],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO object_kind (digest, kind) VALUES (?1, ?2)",
            params![object, crate::ObjectKind::EffectRequest.as_str()],
        )?;
        tx.execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, params_digest, request_object, rev)
             VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
            params![effect.action_id, task.session, task.id, EffectKindV2::ExternalRemote as i32,
                    EffectState::Proposed as i32, &effect.params_digest[..], object],
        )?;
        tx.execute(
            "INSERT INTO external_effect_origin (task_id, origin_call_id, durable_call_seq, effect_id, attempt_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![task.id, request.origin_call_id, call_seq, effect.action_id, lease.attempt],
        )?;
        tx.execute(
            "INSERT INTO approval_v2 (approval_id, effect_id, binding_digest, policy_generation, expires_at_ms, state, body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![approval, effect.action_id, &binding_digest(&effect)[..], workspace.policy_generation as i64,
                    expires_at_ms as i64, ApprovalState::Pending as i32,
                    serde_json::json!({ "verification_trust": trust as i32 }).to_string()],
        )?;
        crate::jobs::commit(tx, self.fault)?;
        Ok(Ok(v1::EffectStatus { action_id, state: EffectState::Proposed as i32, receipt: String::new() }))
    }

    /// Decisions and their original-frame receipts share the authorization transaction.
    pub fn decide_external_effect_tx(
        &mut self,
        who: &Identity,
        frame: &v1::CommandFrame,
        decision: &v1::DecideV2,
        now: Now,
    ) -> Result<Body> {
        let fail = |code, why| Ok(Body::Error(Reject::new(code, why).into_error(&frame.command_id)));
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let workspace = self.state.ws();
        if workspace.mode != HomeMode::Active {
            return fail(ErrorCode::HomeReadOnly, "this Home cannot accept approval decisions");
        }
        let Some(device) = self.state.active_device(who) else {
            return fail(ErrorCode::Revoked, "device is not authorised");
        };
        if self.state.receipts.contains_key(&(who.device.clone(), frame.command_id.clone())) {
            let replay = self
                .state
                .decide(&Input::Message { from: who.clone(), body: Body::Command(frame.clone()) }, now);
            return replay
                .send
                .into_iter()
                .next()
                .map(|(_, body)| body)
                .ok_or_else(|| StoreError::Corrupt("approval receipt produced no reply".into()));
        }
        if !device.roles.contains(&Role::Approve) {
            return fail(ErrorCode::PermissionDenied, "Approve role required");
        }
        if decision.kind != EffectKindV2::ExternalRemote as i32 {
            return fail(ErrorCode::Unsupported, "this Home can decide ExternalRemote approvals");
        }
        let row = tx.query_row(
            "SELECT e.effect_id,e.session,e.task_id,e.state,e.params_digest,e.request_object,e.intent_key,
                    a.state,a.binding_digest,a.policy_generation,a.expires_at_ms,a.body
             FROM approval_v2 a JOIN effect_v2 e USING (effect_id) WHERE a.approval_id = ?1 AND e.kind = ?2",
            params![decision.approval, EffectKindV2::ExternalRemote as i32],
            |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?,
                row.get::<_, i32>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, String>(5)?,
                row.get::<_, String>(6)?, row.get::<_, i32>(7)?, row.get::<_, Vec<u8>>(8)?,
                row.get::<_, i64>(9)? as u64, row.get::<_, i64>(10)? as u64, row.get::<_, String>(11)?,
            )),
        ).optional()?;
        let Some((
            action_id,
            session,
            Some(task_id),
            state,
            digest,
            object,
            intent_key,
            approval_state,
            bound_digest,
            policy_generation,
            expires_at_ms,
            review,
        )) = row
        else {
            return fail(ErrorCode::NotFound, "no such approval");
        };
        if !device.access.covers(&session)
            || !self.state.tasks.get(&task_id).is_some_and(|task| task.session == session)
        {
            return fail(ErrorCode::PermissionDenied, "approval session is unavailable");
        }
        let request = read_request(&self.objects, &object)?;
        let subject = EffectSubject::Task(task_id);
        let trust = serde_json::from_str::<ReviewMetadata>(&review)?.trust();
        let effect = EffectV2 {
            action_id,
            intent_key,
            canonical_request: None,
            kind: EffectKind::ExternalRemote,
            subject,
            session,
            target: request.target.clone(),
            expected_old: request.expected_old.clone(),
            params_digest: request.canonical_params_digest(),
            trust,
            publish: None,
            state: EffectState::Proposed,
            approval: Some(decision.approval.clone()),
            bound_policy_generation: policy_generation,
            bound_expires_at_ms: expires_at_ms,
            send_gen: 0,
            receipt: String::new(),
        };
        if state != EffectState::Proposed as i32
            || approval_state != ApprovalState::Pending as i32
            || decision.action_id != effect.action_id
            || request.kind != EffectKind::ExternalRemote
            || request.intent_key(&effect.subject) != effect.intent_key
            || effect.params_digest[..] != digest
            || decision.params_digest != digest
            || decision.verification_trust != trust as i32
            || decision.expires_at_ms != expires_at_ms
            || expires_at_ms <= now.wall_ms
            || decision.policy_generation != policy_generation
            || policy_generation != workspace.policy_generation
            || binding_digest(&effect)[..] != bound_digest
        {
            return fail(
                ErrorCode::VersionConflict,
                "approval expired, was decided, or differs from the reviewed action",
            );
        }
        let (next_approval, next_effect) = match Verdict::try_from(decision.verdict) {
            Ok(Verdict::Approve) => (ApprovalState::Approved, EffectState::Authorized),
            Ok(Verdict::Deny) => (ApprovalState::Refused, EffectState::Denied),
            _ => return fail(ErrorCode::InvalidMessage, "approval verdict is missing"),
        };
        tx.execute(
            "UPDATE approval_v2 SET state = ?2, decided_by = ?3 WHERE approval_id = ?1",
            params![decision.approval, next_approval as i32, who.device],
        )?;
        tx.execute(
            "UPDATE effect_v2 SET state = ?2, rev = rev + 1 WHERE effect_id = ?1",
            params![decision.action_id, next_effect as i32],
        )?;
        let receipt = Change::Receipt(Receipt {
            device: who.device.clone(),
            command_id: frame.command_id.clone(),
            digest: sha256(&frame.payload),
            session: Some(effect.session),
            outcome: Outcome::Accepted {
                task: String::new(),
                rev: 0,
                state: TaskState::Unspecified,
                block_id: String::new(),
            },
        });
        crate::home::persist(&tx, &receipt, now)?;
        crate::jobs::commit(tx, self.fault)?;
        self.state.apply(&receipt);
        Ok(Body::Accepted(v1::Accepted { command_id: frame.command_id.clone(), ..Default::default() }))
    }

    pub fn list_effect_approvals(&self) -> Result<Vec<CachedApproval>> {
        let mut query = self.conn.prepare_cached(
            "SELECT a.approval_id, e.task_id, e.effect_id, e.session, e.kind, e.params_digest,
                a.policy_generation, a.expires_at_ms, a.state, e.diff_object_sha256, e.test_log_object,
                e.send_gen, a.body, a.decided_by, p.diff_complete, p.verification_trust, e.request_object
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
            let trust: Option<i64> = row.get(15)?;
            let verification_trust = trust
                .map(|trust| crate::jobs::VerificationTrust::from_stored(trust).to_wire())
                .unwrap_or_else(|| review.trust());
            let diff_object_sha256: Option<String> = row.get(9)?;
            let diff_complete = row.get::<_, Option<bool>>(14)?.unwrap_or(review.diff_complete)
                && diff_object_sha256.is_some();
            let params_digest: Vec<u8> = row.get(5)?;
            let (summary, external_request_json) = if kind == EffectKindV2::ExternalRemote {
                let request = read_request(&self.objects, &row.get::<_, String>(16)?)?;
                let details = if request.kind == EffectKind::ExternalRemote
                    && params_digest == request.canonical_params_digest()
                {
                    external_review_json(&request)?
                } else {
                    None
                };
                (request.target, details)
            } else {
                (String::new(), None)
            };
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
                summary,
                diff_preview: String::new(),
                params_digest_hex: hex(&params_digest),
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
                    external_request_json,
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

    /// Only the attempt that asked for the effect receives its unsolicited outcome.
    pub fn external_effect_recipient(&self, action_id: &str) -> Result<Option<String>> {
        let binding: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT task_id, attempt_id FROM external_effect_origin WHERE effect_id = ?1",
                [action_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(binding.and_then(|(task_id, attempt_id)| {
            let task = self.state.tasks.get(&task_id)?;
            let attempt = self.state.attempts.get(&attempt_id)?;
            let runner = self.state.devices.get(&attempt.runner)?;
            (task.active_attempt.as_deref() == Some(&attempt_id)
                && !runner.revoked
                && runner.roles.contains(&Role::Execute)
                && runner.access.covers(&task.session))
            .then(|| attempt.runner.clone())
        }))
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
            originating_attempt: Option<String>,
        }
        let current = tx.query_row(
            "SELECT e.task_id, e.session, e.intent_key, e.params_digest, e.request_object, e.last_send_gen,
                    a.approval_id, a.decided_by, a.policy_generation, a.expires_at_ms, a.binding_digest, a.body,
                    o.attempt_id
             FROM effect_v2 e JOIN approval_v2 a USING (effect_id) LEFT JOIN external_effect_origin o USING (effect_id)
             WHERE e.effect_id = ?1 AND e.kind = ?2 AND e.state = ?3 AND a.state = ?4
               AND e.task_id IS NOT NULL AND a.decided_by IS NOT NULL",
            params![action_id, EffectKindV2::ExternalRemote as i32, EffectState::Authorized as i32, ApprovalState::Approved as i32],
            |r| Ok(Current {
                task: r.get(0)?, session: r.get(1)?, intent: r.get(2)?, digest: r.get(3)?, request: r.get(4)?,
                send_gen: r.get(5)?, approval: r.get(6)?, approved_by: r.get(7)?, policy_generation: r.get(8)?,
                expires_at_ms: r.get(9)?, binding_digest: r.get(10)?, review: r.get(11)?,
                originating_attempt: r.get(12)?,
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
        if row.originating_attempt.as_ref().is_some_and(|id| id != &attempt.id) {
            return Ok(None);
        }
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

fn external_review_json(request: &CanonicalEffectRequest) -> Result<Option<String>> {
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&request.canonical_payload) else {
        return Ok(None);
    };
    let (Some(method), Some(body)) = (payload["method"].as_str(), payload["body"].as_array()) else {
        return Ok(None);
    };
    let body_bytes = body
        .iter()
        .map(|byte| byte.as_u64().and_then(|value| u8::try_from(value).ok()))
        .collect::<Option<Vec<_>>>();
    let Some(body_bytes) = body_bytes else { return Ok(None) };
    let body = String::from_utf8(body_bytes)
        .map_or_else(|error| serde_json::json!(error.into_bytes()), |text| serde_json::json!(text));
    Ok(Some(serde_json::to_string_pretty(&serde_json::json!({
        "method": method,
        "target": request.target,
        "expected_old": request.expected_old,
        "body": body,
        "origin_call_id": request.origin_call_id,
        "durable_call_seq": request.durable_call_seq,
    }))?))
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
