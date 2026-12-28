//! Home: single authority for tasks, budget, leases, approvals and effects.

pub mod budget;
mod client;
mod effects;
mod effects_v2;
mod exec;
mod gate;
mod graph;
mod inputs;
mod jobs;
mod lead;
mod lifecycle;
mod model;
mod restore;
mod tx;
mod unified;

pub use effects_v2::binding_digest;
pub use gate::{TaskSpec, WaitReason};
pub use graph::{
    DEFAULT_MAX_CONCURRENCY, DEFAULT_MAX_DEPTH, PlanCheck, paths_overlap, plan_digest, validate_plan,
};
pub use inputs::{InputRef, InputResolution, ResolveUncertainInput};
pub use jobs::JobMessage;
pub use lead::LeadTurn;
pub use model::*;
pub use restore::{
    IsolationProof, RestoreFacts, RestoreItem, RestoreItemKind, RestorePhase, RestoreResolution, RestoreStage,
};
pub use unified::*;

use budget::{BudgetError, BudgetLedger, BudgetRow};

use crate::Now;
use tx::Tx;
use wovra_protocol::{
    Digest32, Feed,
    v1::{self, ErrorCode, envelope::Body},
};

/// Identity established by the authenticated connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub workspace: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RemoteOutcome {
    Done {
        receipt: String,
    },
    /// The remote definitively refused; nothing changed there.
    Refused,
    /// No usable answer. The write may or may not have happened.
    NoResponse,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ProbeOutcome {
    Found {
        receipt: String,
    },
    /// Proven not to have happened *and* unable to happen later.
    ProvenAbsent,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    /// First input ever: creates the workspace.
    Init {
        workspace: Box<Workspace>,
        devices: Vec<Device>,
    },
    /// Trusted local pairing result.
    AddDevice(Device),
    /// Any message from an authenticated peer.
    Message {
        from: Identity,
        body: Body,
    },
    /// A `Command::Submit` whose frozen `input`, `base`, and `needs` were resolved by Home BEFORE
    /// core dispatch while preserving the client's original `CommandFrame` payload digest for
    /// exact receipt idempotency (P0-4).
    SubmitEnriched {
        from: Identity,
        command_id: String,
        original_digest: Digest32,
        submit: Box<v1::Submit>,
    },
    Tick,
    /// The Home process started again on its own database.
    Restarted,
    /// The database was restored from a backup under a new Home identity.
    Restored {
        home_id: String,
    },
    /// A peer proved that a newer Home exists.
    ObservedHome {
        home_id: String,
        epoch: u64,
    },
    Verified {
        task: String,
        rev: u64,
        passed: bool,
    },
    Remote {
        action_id: String,
        send_gen: u64,
        outcome: RemoteOutcome,
    },
    Probe {
        action_id: String,
        send_gen: u64,
        outcome: ProbeOutcome,
    },
    /// The same, naming the restore, so that proofs and findings of an earlier one never count.
    RestoredAs {
        home_id: String,
        restore_instance_id: String,
    },
    /// Local administrator only, like every step of a restore. See [`RestoreStage`].
    RecordIsolationProof(IsolationProof),
    ReconcileRestoredState {
        restore_instance_id: String,
        /// Devices revoked after the backup was taken.
        revoked: Vec<String>,
        facts: RestoreFacts,
    },
    ResolveRestoredEffect(ResolveRestored),
    ResolveRestoredBilling(ResolveRestored),
    ResolveRestoredPublish(ResolveRestored),
    ResolveRestoredIntent(ResolveRestored),
    ActivateRestoredHome {
        restore_instance_id: String,
    },
    /// Trusted local configuration; none of these ever comes from a client, a plan or a runner.
    SetPolicy(Box<CorePolicy>),
    SetRepoRoot(RepoRoot),
    BindHost(HostBinding),
    /// Work on the unified core outside any graph.
    SubmitTask {
        from: Identity,
        command_id: String,
        spec: Box<TaskSpec>,
    },
    StartLeadTurn {
        from: Identity,
        command_id: String,
        turn: Box<LeadTurn>,
    },
    /// Before a runner hands an input to its engine. It may do so only if this is not refused.
    AssignInput {
        from: Identity,
        input: InputRef,
    },
    /// The engine's answer: applied, refused without effect, or uncertain.
    SettleInput {
        from: Identity,
        input: InputRef,
        outcome: InputDeliveryState,
    },
    /// Online only.
    ResolveUncertainInput {
        from: Identity,
        command_id: String,
        resolution: ResolveUncertainInput,
    },
    /// What an attempt used. Measured by the host, or reported and checked by it.
    Usage {
        attempt: String,
        usage: Usage,
    },
    /// A person or a bill settles what nobody reported. Online only.
    ResolveCost {
        from: Identity,
        command_id: String,
        attempt: String,
        /// Empty: the part no request explains.
        request_id: String,
        units: u64,
    },
    /// From the verifier an assignment was issued to.
    Job {
        from: Identity,
        assignment_id: String,
        job_gen: u64,
        message: JobMessage,
    },
    /// A person isolated the machine a verification may still run on. Online only.
    ConfirmJobStopped {
        from: Identity,
        command_id: String,
        assignment_id: String,
    },
    /// Authoritatively binds a task attempt's validated artifact manifest to its expected result
    /// commit before verification completes (R4 P0 #6).
    BindTaskManifest {
        task: String,
        attempt: String,
        manifest: String,
        expected_result_commit: String,
    },
    /// Typed canonical external effect request (P0 #2): Home persists the request and computes
    /// `params_digest` and durable `intent_key` authoritatively.
    RequestEffectV2 {
        from: Identity,
        lease: v1::LeaseRef,
        request: CanonicalEffectRequest,
        checkpoint: String,
        last_chunk: u64,
        verification_trust: v1::VerificationTrust,
    },
    /// Records tool calls made by an attempt against its command's durable `max_tool_calls` bound (P1 #13).
    RecordToolCall {
        attempt: String,
        count: u32,
    },
    /// The second transaction of an approved publication. The first only authorised it.
    ConsumeAuthorization {
        action_id: String,
    },
    RequestPublish {
        from: Identity,
        command_id: String,
        subject: EffectSubject,
    },
    /// Answers about one send of an [`EffectV2`].
    RemoteV2 {
        action_id: String,
        send_gen: u64,
        outcome: RemoteOutcome,
    },
    ProbeV2 {
        action_id: String,
        send_gen: u64,
        outcome: ProbeOutcome,
    },
    /// From the publisher, about the authorisation it was given.
    PublishReceipt {
        from: Identity,
        action_id: String,
        send_gen: u64,
        binding_digest: Digest32,
        outcome: RemoteOutcome,
    },
    /// Publisher-authenticated reconciliation probe for an `Unknown` `GitPublish` (P0 #7).
    PublishProbe {
        from: Identity,
        action_id: String,
        send_gen: u64,
        binding_digest: Digest32,
        publish_ref: String,
        candidate_sha: String,
        outcome: ProbeOutcome,
    },
    /// Drop events up to `through`; state tables already hold their final values.
    Compact {
        feed: Feed,
        through: u64,
    },
}

/// One item of [`RestoreStage::items`] and what a person found out about it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResolveRestored {
    pub restore_instance_id: String,
    pub id: String,
    pub generation_key: String,
    pub resolution: RestoreResolution,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Usage {
    /// Before a request leaves. It may be sent only if this is not refused.
    Hold { request_id: String, units: u64 },
    /// What it really used. `usage_seq` numbers the reports and has nothing to do with requests.
    Settle { request_id: String, usage_seq: u64, units: u64 },
    /// Nobody can say. The share stays locked, and the task is not retried by itself.
    Unknown,
    /// The total of an attempt that has ended.
    Final { units: u64 },
}

/// Work for the host, to run only after the changes are durable. Every action can
/// be re-derived from persisted state, so losing one in a crash is recoverable.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Verify {
        task: String,
        rev: u64,
        manifest: String,
    },
    /// Perform the external write. The ledger already says `Sending`.
    CallRemote {
        action_id: String,
        send_gen: u64,
    },
    /// Ask the remote what happened. Never repeats the write.
    ProbeRemote {
        action_id: String,
        send_gen: u64,
    },
    /// Close connections, drop push targets, rotate exposed credentials.
    Disconnect {
        device: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Decision {
    pub changes: Vec<Change>,
    pub send: Vec<(String, Body)>,
    pub actions: Vec<Action>,
    /// To be stored in the same transaction as `changes`. See [`HomeState::unified_enabled`].
    pub unified: Vec<UnifiedChange>,
    pub unified_actions: Vec<UnifiedAction>,
    /// Why an input that is not a wire message had no effect.
    pub refused: Option<Reject>,
}

impl HomeState {
    /// Pure transition. Never fails: refusals are replies like any other.
    pub fn decide(&self, input: &Input, now: Now) -> Decision {
        let mut tx = Tx::new(self, now);
        match input {
            Input::Init { workspace, devices } => {
                if self.workspace.is_none() {
                    tx.put_workspace((**workspace).clone());
                    devices.iter().for_each(|d| tx.log(Change::Device(d.clone())));
                }
            }
            Input::AddDevice(d) => {
                // A revoked id never comes back; re-pairing creates a new device.
                if !self.devices.contains_key(&d.id) {
                    tx.log(Change::Device(d.clone()));
                }
            }
            Input::Message { from, body } => return self.on_message(tx, from, body),
            Input::SubmitEnriched { from, command_id, original_digest, submit } => {
                let Some(device) = self.active_device(from) else {
                    return Decision {
                        send: vec![(
                            from.device.clone(),
                            Body::Error(
                                Reject::new(ErrorCode::Revoked, "device is not authorised")
                                    .into_error(command_id),
                            ),
                        )],
                        ..Decision::default()
                    };
                };
                return client::command_enriched(self, tx, device, command_id, *original_digest, submit);
            }
            Input::Tick => {
                lifecycle::expire(&mut tx);
                lifecycle::dispatch(&mut tx);
            }
            Input::Restarted => lifecycle::restarted(&mut tx),
            Input::Restored { home_id } => lifecycle::restored(&mut tx, home_id, None),
            Input::RestoredAs { home_id, restore_instance_id } => {
                lifecycle::restored(&mut tx, home_id, Some(restore_instance_id));
            }
            Input::ObservedHome { home_id, epoch } => lifecycle::observed_home(&mut tx, home_id, *epoch),
            Input::Verified { task, rev, passed } => lifecycle::verified(&mut tx, task, *rev, *passed),
            // Answers to a Home that is no longer active; a person settles those.
            Input::Remote { .. } | Input::Probe { .. } if !tx.active_mode() => {}
            Input::Remote { action_id, send_gen, outcome } => {
                effects::remote(&mut tx, action_id, *send_gen, outcome)
            }
            Input::Probe { action_id, send_gen, outcome } => {
                effects::probed(&mut tx, action_id, *send_gen, outcome)
            }
            Input::Compact { feed, through } => {
                let name = feed.to_string();
                if let Some(mut f) = tx.existing_feed(&name) {
                    let through = (*through).min(f.seq);
                    if through > f.trimmed {
                        f.trimmed = through;
                        tx.put_feed(&name, f);
                        tx.log(Change::TrimEvents { feed: name, through });
                    }
                }
            }
            _ => return self.decide_unified(tx, input),
        }
        tx.finish()
    }

    /// Inputs without a wire message of their own yet.
    fn decide_unified<'a>(&'a self, mut tx: Tx<'a>, input: &Input) -> Decision {
        use RestoreItemKind as Item;
        let restored = |tx: &mut Tx<'_>, kinds: &[Item], r: &ResolveRestored| {
            restore::resolve(tx, &r.restore_instance_id, kinds, &r.generation_key, &r.id, &r.resolution)
        };
        let done = match input {
            // A restore goes on whether or not this host stores the unified rows.
            Input::RecordIsolationProof(p) => restore::record_proof(&mut tx, p),
            Input::ReconcileRestoredState { restore_instance_id, revoked, facts } => {
                restore::reconcile(&mut tx, restore_instance_id, revoked, *facts)
            }
            Input::ResolveRestoredEffect(r) => restored(&mut tx, &[Item::Effect], r),
            Input::ResolveRestoredBilling(r) => {
                restored(&mut tx, &[Item::Billing, Item::BillingAllowance], r)
            }
            Input::ResolveRestoredPublish(r) => restored(&mut tx, &[Item::Publish], r),
            Input::ResolveRestoredIntent(r) => restored(&mut tx, &[Item::Intent], r),
            Input::ActivateRestoredHome { restore_instance_id } => {
                restore::activate(&mut tx, restore_instance_id)
            }
            Input::SubmitTask { from, command_id, spec } => {
                let session = Some(spec.session.clone());
                let run = |tx: &mut Tx<'a>, d: &Device| {
                    gate::submit(tx, d, command_id, spec).map(|(t, block)| (Some(t), block))
                };
                return client::local(tx, from, command_id, spec.digest(), Role::Submit, session, run);
            }
            Input::StartLeadTurn { from, command_id, turn } => {
                let session = Some(turn.session.clone());
                let run = |tx: &mut Tx<'a>, d: &Device| {
                    lead::start(tx, d, command_id, turn).map(|t| (Some(t), String::new()))
                };
                return client::local(tx, from, command_id, turn.digest(), Role::Submit, session, run);
            }
            Input::AssignInput { from, input } => {
                if !tx.active_mode() {
                    Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not act"))
                } else {
                    self.runner(from).and_then(|d| inputs::assign(&mut tx, d, input))
                }
            }
            Input::SettleInput { from, input, outcome } => {
                if !tx.active_mode() {
                    Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not act"))
                } else {
                    self.runner(from).and_then(|d| inputs::settle(&mut tx, d, input, *outcome))
                }
            }
            Input::ResolveUncertainInput { from, command_id, resolution } => {
                let session = tx.task(&resolution.task).map(|t| t.session);
                let run = |tx: &mut Tx<'a>, d: &Device| {
                    inputs::resolve(tx, d, command_id, resolution).map(|t| (Some(t), String::new()))
                };
                let digest = resolution.digest();
                return client::local_input(tx, from, command_id, digest, Role::Approve, session, run);
            }
            Input::ResolveCost { from, command_id, attempt, request_id, units } => {
                let digest =
                    Canon::new("wovra/resolve-cost/v1").str(attempt).str(request_id).num(*units).finish();
                let task = tx.attempt(attempt).map(|a| a.task);
                let session = task
                    .as_ref()
                    .and_then(|t| tx.task(t))
                    .map(|t| t.session)
                    .or_else(|| tx.u().jobs.get(attempt).map(|j| j.session.clone()));
                let run = |tx: &mut Tx<'a>, _: &Device| {
                    jobs::check_cost_resolution(tx, attempt)?;
                    tx.budget(|b| {
                        if request_id.is_empty() {
                            b.resolve_remainder(attempt, *units)
                        } else {
                            b.resolve_request(attempt, request_id, *units)
                        }
                    })
                    .map_err(graph::budget_reject)?;
                    task.iter().for_each(|t| lifecycle::settle(tx, t, command_id));
                    Ok((None, String::new()))
                };
                return client::local(tx, from, command_id, digest, Role::Approve, session, run);
            }
            Input::ConfirmJobStopped { from, command_id, assignment_id } => {
                let digest = Canon::new("wovra/confirm-job-stopped/v1").str(assignment_id).finish();
                let session = tx.u().jobs.get(assignment_id).map(|j| j.session.clone());
                let run = |tx: &mut Tx<'a>, _: &Device| {
                    let j = tx.u().jobs.get(assignment_id).filter(|j| j.state == JobState::StopPending);
                    let j = j.cloned().ok_or_else(|| {
                        Reject::new(ErrorCode::VersionConflict, "nothing waits for this proof")
                    })?;
                    jobs::release(tx, j, v1::ProcessEvidence::Stopped, true);
                    Ok((None, String::new()))
                };
                return client::local(tx, from, command_id, digest, Role::Approve, session, run);
            }
            Input::RequestPublish { from, command_id, subject } => {
                let (domain, id, version) = match subject {
                    EffectSubject::Task(t) => ("task", t, 0),
                    EffectSubject::Graph(g, v) => ("graph", g, *v),
                    EffectSubject::TaskPublish(k) => ("task-publish", k, 0),
                };
                let digest = Canon::new("wovra/request-publish/v1").str(domain).str(id).num(version).finish();
                let session = match subject {
                    EffectSubject::Graph(g, _) => tx.u().graphs.get(g).map(|g| g.session.clone()),
                    EffectSubject::Task(t) => tx.task(t).map(|t| t.session),
                    EffectSubject::TaskPublish(k) => {
                        tx.u().publishes.get(k).and_then(|p| tx.task(&p.task)).map(|t| t.session)
                    }
                };
                let run = |tx: &mut Tx<'a>, _: &Device| {
                    lifecycle::request_publish(tx, subject).map(|()| (None, String::new()))
                };
                return client::local(tx, from, command_id, digest, Role::Submit, session, run);
            }
            _ if !self.unified_enabled => {
                Err(Reject::new(ErrorCode::Unsupported, "this Home does not store such work"))
            }
            Input::Job { from, assignment_id, job_gen, message } => {
                // Proof about an instance is welcome from a Home in any mode; results are not.
                let proof = matches!(message, JobMessage::Release { .. });
                self.runner(from).and_then(|d| {
                    if proof || tx.active_mode() {
                        jobs::message(&mut tx, d, assignment_id, *job_gen, message)
                    } else {
                        Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not accept work"))
                    }
                })
            }
            _ if !tx.active_mode() => Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not act")),
            Input::SetPolicy(p) => {
                if tx.u().policy.as_ref() != Some(&**p) {
                    tx.edit_ws(|w| w.policy_generation += 1);
                    tx.put_u(UnifiedChange::Policy((**p).clone()));
                    lifecycle::policy_changed(&mut tx, "");
                }
                Ok(())
            }
            Input::SetRepoRoot(r) => {
                tx.put_u(UnifiedChange::Repo(r.clone()));
                Ok(())
            }
            Input::BindHost(h) => self.bind_host(&mut tx, h),
            Input::BindTaskManifest { task, attempt, manifest, expected_result_commit } => {
                bind_task_manifest(&mut tx, task, attempt, manifest, expected_result_commit)
            }
            Input::Usage { attempt, usage } => record_usage(&mut tx, attempt, usage),
            Input::RequestEffectV2 { from, lease, request, checkpoint, last_chunk, verification_trust } => {
                self.runner(from).and_then(|d| {
                    let (t, a) = exec::active(&tx, d, lease)?;
                    effects_v2::request_canonical(
                        &mut tx,
                        t,
                        a,
                        request.clone(),
                        checkpoint,
                        *last_chunk,
                        *verification_trust,
                    )
                })
            }
            Input::RecordToolCall { attempt, count } => record_tool_call(&mut tx, attempt, *count),
            Input::ConsumeAuthorization { action_id } => {
                effects_v2::consume(&mut tx, action_id, "").map(|_| ())
            }
            Input::RemoteV2 { action_id, send_gen, outcome } => {
                effects_v2::remote(&mut tx, action_id, *send_gen, outcome)
            }
            Input::ProbeV2 { action_id, send_gen, outcome } => {
                effects_v2::probed(&mut tx, action_id, *send_gen, outcome)
            }
            Input::PublishReceipt { from, action_id, send_gen, binding_digest, outcome } => {
                self.runner(from).and_then(|d| {
                    effects_v2::published(&mut tx, d, action_id, *send_gen, binding_digest, outcome)
                })
            }
            Input::PublishProbe {
                from,
                action_id,
                send_gen,
                binding_digest,
                publish_ref,
                candidate_sha,
                outcome,
            } => self.runner(from).and_then(|d| {
                effects_v2::publish_probed(
                    &mut tx,
                    d,
                    action_id,
                    *send_gen,
                    binding_digest,
                    publish_ref,
                    candidate_sha,
                    outcome,
                )
            }),
            _ => Err(Reject::new(ErrorCode::InvalidMessage, "unexpected input")),
        };
        match done {
            Ok(()) => tx.finish(),
            // A late job message still seals its assignment, so that much is kept.
            Err(r) if matches!(input, Input::Job { .. }) => {
                tx.refused = Some(r);
                tx.finish()
            }
            Err(r) => Decision { refused: Some(r), ..Decision::default() },
        }
    }

    fn runner(&self, from: &Identity) -> Result<&Device, Reject> {
        self.active_device(from)
            .filter(|d| d.roles.contains(&Role::Execute))
            .ok_or_else(|| Reject::new(ErrorCode::Revoked, "device is not authorised"))
    }

    /// Two certificates on one machine are one host, and so are two directories.
    fn bind_host(&self, tx: &mut Tx<'_>, h: &HostBinding) -> Result<(), Reject> {
        if !self.devices.contains_key(&h.device) || h.host_id.is_empty() {
            return Err(Reject::new(ErrorCode::NotFound, "no such device"));
        }
        let before = tx.u().hosts.get(&h.device);
        if before.is_some_and(|b| b.binding_gen >= h.binding_gen && b != h) {
            return Err(Reject::new(ErrorCode::VersionConflict, "a newer binding exists"));
        }
        // What already ran there must not change its host afterwards.
        if before.is_some_and(|b| b.host_id != h.host_id) && tx.occupied_slots(&h.device) > 0 {
            return Err(Reject::new(ErrorCode::VersionConflict, "work is still running there"));
        }
        tx.put_u(UnifiedChange::Host(h.clone()));
        Ok(())
    }

    fn on_message<'a>(&'a self, mut tx: Tx<'a>, from: &Identity, body: &Body) -> Decision {
        let refuse = |code, ref_id: &str, msg: &str| Decision {
            send: vec![(from.device.clone(), Body::Error(Reject::new(code, msg).into_error(ref_id)))],
            ..Decision::default()
        };
        let Some(device) = self.active_device(from) else {
            return refuse(ErrorCode::Revoked, "", "device is not authorised");
        };
        match body {
            Body::Hello(h) => {
                if !h.versions.contains(&wovra_protocol::PROTOCOL_VERSION) {
                    return refuse(ErrorCode::Unsupported, "", "no common protocol version");
                }
                if let Some(k) = &h.known_home {
                    lifecycle::observed_home(&mut tx, &k.home_id, k.epoch);
                }
                let w = tx.ws();
                let max = wovra_protocol::DEFAULT_MAX_FRAME as u32;
                let welcome = v1::Welcome {
                    version: wovra_protocol::PROTOCOL_VERSION,
                    features: wovra_protocol::negotiated_features(
                        wovra_protocol::HOME_ENABLED_FEATURES,
                        &h.features,
                    )
                    .into_iter()
                    .collect(),
                    max_frame_bytes: if h.max_frame_bytes == 0 { max } else { h.max_frame_bytes.min(max) },
                    home: Some(v1::HomeIdentity { home_id: w.home_id.clone(), epoch: w.epoch }),
                    mode: w.mode as i32,
                };
                tx.reply(&device.id, Body::Welcome(welcome));
                tx.finish()
            }
            Body::Command(frame) => client::command(self, tx, device, frame),
            Body::Query(q) => {
                // P0 #1: Refuse old-identity queries whenever Home mode is not Active.
                if !tx.active_mode() {
                    return refuse(
                        ErrorCode::HomeReadOnly,
                        &q.command_id,
                        "restored or sealed Home refuses old-identity queries until activated",
                    );
                }
                let outcome = client::query(self, device, &q.command_id);
                tx.reply(
                    &device.id,
                    Body::QueryResult(v1::QueryResult {
                        command_id: q.command_id.clone(),
                        outcome: Some(outcome),
                    }),
                );
                tx.finish()
            }
            Body::Heartbeat(_)
            | Body::Claimed(_)
            | Body::Started(_)
            | Body::Renew(_)
            | Body::Chunk(_)
            | Body::Wait(_)
            | Body::EffectRequest(_)
            | Body::Complete(_)
            | Body::AttemptReport(_)
            | Body::InputRead(_) => {
                if !device.roles.contains(&Role::Execute) {
                    return refuse(ErrorCode::PermissionDenied, "", "not a runner");
                }
                exec::runner_message(&mut tx, device, body);
                tx.finish()
            }
            Body::EffectRequestV2(_) | Body::LeadOutcomeReport(_) if self.unified_enabled => {
                if !device.roles.contains(&Role::Execute) {
                    return refuse(ErrorCode::PermissionDenied, "", "not a runner");
                }
                exec::runner_message(&mut tx, device, body);
                tx.finish()
            }
            Body::EffectRequestV2(_) | Body::LeadOutcomeReport(_) => {
                refuse(ErrorCode::Unsupported, "", "this Home does not execute this message yet")
            }
            _ => refuse(ErrorCode::InvalidMessage, "", "unexpected message for Home"),
        }
    }

    /// The device behind an authenticated identity, unless revoked or foreign.
    pub fn active_device(&self, id: &Identity) -> Option<&Device> {
        if self.workspace.as_ref()?.id != id.workspace {
            return None;
        }
        self.devices.get(&id.device).filter(|d| !d.revoked)
    }

    /// Read authorisation for a feed; hosts must call it before serving any page.
    /// P0 #1: Refuses old-identity reads whenever Home mode is not Active.
    pub fn authorize_read(&self, id: &Identity, feed: &Feed) -> Result<(), Reject> {
        if !self.may_act() {
            return Err(Reject::new(
                ErrorCode::HomeReadOnly,
                "restored or sealed Home refuses old-identity reads until activated",
            ));
        }
        let ok = self.active_device(id).is_some_and(|d| can_read(d, feed));
        if ok { Ok(()) } else { Err(Reject::new(ErrorCode::Revoked, "feed is not authorised")) }
    }

    /// Actions implied by persisted state, for a host that lost its memory.
    pub fn pending_actions(&self) -> Vec<Action> {
        let mut out = vec![];
        if !self.may_act() {
            return out;
        }
        for id in &self.live_tasks {
            let t = &self.tasks[id];
            if t.state == v1::TaskState::Verifying && !self.unified.tasks.contains_key(id) {
                out.push(Action::Verify { task: t.id.clone(), rev: t.rev, manifest: t.manifest.clone() });
            }
        }
        for e in self.effects.values().filter(|e| e.state == v1::EffectState::Unknown) {
            out.push(Action::ProbeRemote { action_id: e.action_id.clone(), send_gen: u64::from(e.sends) });
        }
        out
    }

    /// The same for the unified core.
    pub fn pending_unified_actions(&self) -> Vec<UnifiedAction> {
        if !self.may_act() {
            return vec![];
        }
        let jobs = self.unified.jobs.values().filter_map(|j| {
            let (device, assignment_id) = (j.verifier_device.clone(), j.assignment_id.clone());
            match j.state {
                JobState::Assigned => Some(UnifiedAction::LeaseJob { device, assignment_id }),
                JobState::StopPending => Some(UnifiedAction::CancelJob { device, assignment_id }),
                _ => None,
            }
        });
        let unknown = self.unified.effects.values().filter(|e| e.state == v1::EffectState::Unknown);
        let probes = unknown
            .map(|e| UnifiedAction::ProbeRemote { action_id: e.action_id.clone(), send_gen: e.send_gen });
        jobs.chain(probes).collect()
    }

    /// Only an active Home reaches out by itself.
    fn may_act(&self) -> bool {
        self.workspace.as_ref().is_some_and(|w| w.mode == v1::HomeMode::Active)
    }
}

fn record_usage(tx: &mut Tx<'_>, attempt: &str, u: &Usage) -> Result<(), Reject> {
    let a = tx.attempt(attempt).ok_or_else(|| Reject::new(ErrorCode::NotFound, "unknown attempt"))?;
    if a.phase == Phase::Closed && matches!(u, Usage::Hold { .. }) {
        return Err(Reject::new(ErrorCode::StaleLease, "the attempt has ended"));
    }
    if a.phase != Phase::Closed && matches!(u, Usage::Final { .. }) {
        return Err(Reject::new(ErrorCode::VersionConflict, "the attempt has not ended"));
    }
    let res = tx.budget(|b| match u {
        Usage::Hold { request_id, units } => b.hold(attempt, request_id, *units),
        Usage::Settle { request_id, usage_seq, units } => {
            b.settle_request(attempt, request_id, *usage_seq, *units)
        }
        Usage::Unknown => b.lock(attempt),
        Usage::Final { units } => b.close(attempt, Some(*units)),
    });
    match res {
        Ok(()) => {}
        // P0 #7: When reported cost exceeds held/granted, ATOMICALLY persist the overrun record
        // AND freeze the allowance to `CostUnknown` EVEN WHILE returning `refused = BudgetExceeded`!
        Err(BudgetError::Overflow) => {
            if let Usage::Settle { request_id, usage_seq, units } = u {
                let _ = tx.budget(|b| b.freeze_overrun(attempt, request_id, *usage_seq, *units));
            } else {
                let _ = tx.budget(|b| b.lock(attempt));
            }
            tx.refused = Some(graph::budget_reject(BudgetError::Overflow));
            return Ok(());
        }
        Err(e) => return Err(graph::budget_reject(e)),
    }
    lifecycle::settle(tx, &a.task, "");
    lifecycle::dispatch(tx);
    Ok(())
}

fn bind_task_manifest(
    tx: &mut Tx<'_>,
    task: &str,
    attempt: &str,
    manifest: &str,
    expected_result_commit: &str,
) -> Result<(), Reject> {
    if attempt.is_empty() || manifest.is_empty() || expected_result_commit.is_empty() {
        return Err(Reject::new(
            ErrorCode::InvalidMessage,
            "attempt, manifest, and expected_result_commit must be non-empty",
        ));
    }
    let Some(mut ext) = tx.u().tasks.get(task).cloned() else {
        return Err(Reject::new(ErrorCode::NotFound, "no such unified task"));
    };
    let a = tx
        .attempt(attempt)
        .filter(|a| a.task == task)
        .ok_or_else(|| Reject::new(ErrorCode::NotFound, "unknown attempt for task"))?;
    if let Some(binding) = ext.attempt_manifest_binding(attempt) {
        if binding == (manifest, expected_result_commit) {
            return Ok(());
        }
        return Err(Reject::new(
            ErrorCode::IdReused,
            "attempt is already bound to a different manifest or result commit",
        ));
    }
    let t = tx.task(task).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such task"))?;
    let current = t.active_attempt.as_deref() == Some(attempt)
        && a.phase != Phase::Closed
        && a.epoch == tx.ws().epoch
        && tx.now.mono_ms < a.expires_at;
    let completed = t.state == v1::TaskState::Verifying && a.closed == Some(CloseReason::Completed);
    if t.last_attempt.as_deref() != Some(attempt) || (!current && !completed) {
        return Err(Reject::new(ErrorCode::StaleLease, "attempt no longer produces the task result"));
    }
    if completed && (a.manifest != manifest || t.manifest != manifest) {
        return Err(Reject::new(ErrorCode::VersionConflict, "manifest does not match completed attempt"));
    }
    // Preserve a legacy active binding before the first write to the attempt history.
    if ext.attempt_manifest_bindings.is_empty()
        && let Some((old_manifest, old_commit)) = ext.attempt_manifest_binding(&ext.bound_attempt)
    {
        ext.attempt_manifest_bindings.insert(
            ext.bound_attempt.clone(),
            ManifestBinding {
                manifest: old_manifest.to_owned(),
                expected_result_commit: old_commit.to_owned(),
            },
        );
    }
    ext.attempt_manifest_bindings.insert(
        attempt.to_owned(),
        ManifestBinding {
            manifest: manifest.to_owned(),
            expected_result_commit: expected_result_commit.to_owned(),
        },
    );
    ext.bound_attempt = attempt.to_owned();
    ext.bound_manifest = manifest.to_owned();
    ext.expected_result_commit = expected_result_commit.to_owned();
    tx.put_u(UnifiedChange::TaskExt(ext));
    let queued: Vec<_> = tx
        .u()
        .jobs
        .values()
        .filter(|j| {
            j.kind == JobKind::NodeVerify
                && j.state == JobState::Queued
                && j.task.as_deref() == Some(task)
                && j.attempt == attempt
                && j.manifest == manifest
        })
        .cloned()
        .collect();
    for mut j in queued {
        j.expected_result_commit = expected_result_commit.to_owned();
        tx.put_u(UnifiedChange::Job(Box::new(j)));
    }
    Ok(())
}

fn record_tool_call(tx: &mut Tx<'_>, attempt: &str, count: u32) -> Result<(), Reject> {
    let a = tx.attempt(attempt).ok_or_else(|| Reject::new(ErrorCode::NotFound, "unknown attempt"))?;
    if a.phase == Phase::Closed {
        return Err(Reject::new(ErrorCode::StaleLease, "the attempt has ended"));
    }
    let Some(ext) = tx.u().tasks.get(&a.task).cloned() else {
        return Err(Reject::new(ErrorCode::NotFound, "task is not on the unified core"));
    };
    let mut ctrl = graph::ensure_control(tx, &ext.parent_budget, "");
    graph::check_duration(tx, &ctrl)?;
    let max_tools =
        tx.u().policy.as_ref().map_or(LeadBounds::default().max_tool_calls, |p| p.lead_bounds.max_tool_calls);
    let next = ctrl.tool_calls.saturating_add(count);
    if next > max_tools {
        return Err(Reject::new(ErrorCode::BudgetExceeded, "maximum tool call limit exceeded"));
    }
    ctrl.tool_calls = next;
    tx.put_u(UnifiedChange::CommandControl(ctrl));
    Ok(())
}

/// Whether a device may see a feed. The single rule for reads and generations.
pub fn can_read(d: &Device, feed: &Feed) -> bool {
    !d.revoked
        && d.roles.contains(&Role::Read)
        && match feed {
            // Both span every session.
            Feed::Directory | Feed::Approvals => d.access == Access::All,
            Feed::Session(s) | Feed::Graph(s) | Feed::ApprovalsSession(s) => d.access.covers(s),
            // Not tied to one session, so a device limited to some sessions gets none of it.
            Feed::MemoryUser | Feed::MemoryProject(_) | Feed::MemoryTask(_) => d.access == Access::All,
        }
}

pub(crate) fn digest32(b: &[u8]) -> Digest32 {
    b.try_into().unwrap_or([0; 32])
}
