use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wovra_protocol::{
    Digest32,
    v1::{ApprovalState, Author, EffectState, ErrorCode, HomeMode, ProcessEvidence, TaskState},
};

/// Tunables. Values are the ADR's provisional ones.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Limits {
    pub lease_ttl_ms: u64,
    pub heartbeat_timeout_ms: u64,
    pub approval_ttl_ms: u64,
    pub max_parallel: usize,
    /// How far a restored Home is on its way back to work. It lives here because it has to be
    /// written together with the mode, by every host that stores the workspace at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<Box<super::RestoreStage>>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            lease_ttl_ms: 45_000,
            heartbeat_timeout_ms: 30_000,
            approval_ttl_ms: 15 * 60_000,
            max_parallel: 3,
            restore: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Workspace {
    pub id: String,
    pub home_id: String,
    pub epoch: u64,
    #[serde(with = "proto_enum")]
    pub mode: HomeMode,
    pub policy_generation: u64,
    pub budget_total: u64,
    pub budget_reserved: u64,
    pub budget_spent: u64,
    pub next_queue_no: u64,
    pub next_approval_no: u64,
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Read,
    Submit,
    Execute,
    Approve,
    Manage,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Access {
    All,
    Only(BTreeSet<String>),
}

impl Access {
    pub fn covers(&self, session: &str) -> bool {
        match self {
            Access::All => true,
            Access::Only(s) => s.contains(session),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub id: String,
    pub user: String,
    pub roles: BTreeSet<Role>,
    pub access: Access,
    pub revoked: bool,
}

/// Liveness is volatile: after a restart Home waits for fresh heartbeats.
#[derive(Debug, Clone, PartialEq)]
pub struct Liveness {
    pub at_mono_ms: u64,
    pub capabilities: BTreeSet<String>,
    pub slots: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Task {
    pub id: String,
    pub rev: u64,
    /// Revision of the last change that matters to a person. Moving through
    /// Queued/Leased/Claimed/Running keeps it, so a follow-up written against
    /// "queued" still applies once the task runs, while anything decided or
    /// finished in between is a conflict.
    pub barrier: u64,
    #[serde(with = "proto_enum")]
    pub state: TaskState,
    pub reason: String,
    pub session: String,
    pub creator: String,
    pub submit_command: String,
    pub input: String,
    pub base: String,
    pub needs: Vec<String>,
    pub pinned_runner: Option<String>,
    pub retry_safe: bool,
    /// Units still reserved from the workspace budget. Zero once terminal.
    pub reserved: u64,
    pub fence: u64,
    /// The one attempt allowed to write. None unless a lease is outstanding.
    pub active_attempt: Option<String>,
    pub last_attempt: Option<String>,
    /// Closed attempts whose process has not been proven stopped. "Cancelled" is
    /// never shown while this is non-empty.
    pub unproven: BTreeSet<String>,
    pub auto_retries: u32,
    pub cancel_requested: bool,
    pub pause_requested: bool,
    /// Set by restore: progress after the backup is unknown, so a person decides.
    pub needs_review: bool,
    pub checkpoint: String,
    pub manifest: String,
    pub queue_no: u64,
    pub next_input: u64,
    /// Inputs applied without a gap from the first. For display; what to deliver next follows
    /// from [`HomeState::input_ledger`].
    pub inputs_read: u64,
}

impl Task {
    pub(super) fn new(id: &str, session: &str, creator: &str) -> Self {
        Self {
            id: id.to_owned(),
            rev: 0,
            barrier: 0,
            state: TaskState::Queued,
            reason: String::new(),
            session: session.to_owned(),
            creator: creator.to_owned(),
            submit_command: String::new(),
            input: String::new(),
            base: String::new(),
            needs: vec![],
            pinned_runner: None,
            retry_safe: false,
            reserved: 0,
            fence: 0,
            active_attempt: None,
            last_attempt: None,
            unproven: BTreeSet::new(),
            auto_retries: 0,
            cancel_requested: false,
            pause_requested: false,
            needs_review: false,
            checkpoint: String::new(),
            manifest: String::new(),
            queue_no: 0,
            next_input: 1,
            inputs_read: 0,
        }
    }
}

pub fn is_terminal(s: TaskState) -> bool {
    matches!(s, TaskState::Succeeded | TaskState::Failed | TaskState::Cancelled)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Phase {
    Leased,
    Claimed,
    Started,
    Closed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CloseReason {
    Completed,
    /// The process exited at a checkpoint before the message was sent.
    Waited,
    /// Home suspended it; the runner still has to report the process gone.
    Suspended,
    Expired,
    HomeRestart,
    Reported,
    Revoked,
    Withdrawn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attempt {
    pub id: String,
    pub task: String,
    pub runner: String,
    pub epoch: u64,
    pub fence: u64,
    pub phase: Phase,
    pub closed: Option<CloseReason>,
    /// Monotonic deadline of the epoch that issued it.
    pub expires_at: u64,
    pub through_chunk: u64,
    /// What is proven about the process after the lease ended.
    #[serde(with = "proto_enum")]
    pub evidence: ProcessEvidence,
    pub manifest: String,
    /// The runner reported a launch, so "never started" is no longer believable.
    #[serde(default)]
    pub started: bool,
    /// The proof is a person's word that the machine was isolated, not the runner's.
    #[serde(default)]
    pub operator_isolated: bool,
    /// What became of each input this attempt was given.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<u64, InputRecord>,
    /// Physical host identity frozen at lease time (re-binding a device later never alters this).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_id: String,
    /// Host binding generation frozen at lease time.
    #[serde(default)]
    pub host_binding_gen: u64,
}

impl Attempt {
    /// It still is, or may be, a process on its machine.
    pub fn occupies_slot(&self) -> bool {
        self.phase != Phase::Closed
            || !matches!(self.evidence, ProcessEvidence::NeverStarted | ProcessEvidence::Stopped)
    }
}

/// Where one input is on its way into an engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InputDeliveryState {
    Pending,
    /// Sent to a runner, not yet registered for a turn.
    Delivered,
    /// Registered before it was handed to the engine; from here on it may have taken effect.
    Assigned,
    Applied,
    /// The engine refused it before doing anything.
    RejectedNotExecuted,
    /// It may or may not have taken effect. Never sent again; a person decides.
    Uncertain,
    Cancelled,
    UserSkipped,
}

impl InputDeliveryState {
    /// Nothing is left to be done about it.
    pub fn settled(self) -> bool {
        use InputDeliveryState::*;
        matches!(self, Applied | Cancelled | UserSkipped)
    }
    /// Whether the engine may have acted on it is open.
    pub fn undecided(self) -> bool {
        matches!(self, InputDeliveryState::Assigned | InputDeliveryState::Uncertain)
    }
}

/// One delivery of an input to one attempt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InputRecord {
    pub state: InputDeliveryState,
    /// Counts deliveries of this input over all attempts. The highest one is current.
    pub delivery_no: u64,
    pub logical_input_id: String,
    #[serde(default)]
    pub turn_id: String,
    #[serde(default)]
    pub steer_id: String,
}

/// One line of a task's input ledger.
#[derive(Debug, Clone, PartialEq)]
pub struct InputEntry {
    pub no: u64,
    pub logical_input_id: String,
    pub state: InputDeliveryState,
    /// Zero until it was delivered.
    pub delivery_no: u64,
    /// The attempt that holds the current delivery.
    pub attempt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Outcome {
    Accepted {
        task: String,
        rev: u64,
        #[serde(with = "proto_enum")]
        state: TaskState,
        block_id: String,
    },
    Rejected(Reject),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Receipt {
    pub device: String,
    pub command_id: String,
    pub digest: Digest32,
    /// Session whose visibility must be re-checked before replaying the receipt.
    pub session: Option<String>,
    pub outcome: Outcome,
}

/// A refusal carrying enough current state for the user to compare.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Reject {
    #[serde(with = "proto_enum")]
    pub code: ErrorCode,
    pub message: String,
    pub entity: String,
    pub current_rev: u64,
    #[serde(with = "proto_enum")]
    pub current_state: TaskState,
}

impl Reject {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            entity: String::new(),
            current_rev: 0,
            current_state: TaskState::Unspecified,
        }
    }
    pub fn conflict(task: &Task, message: impl Into<String>) -> Self {
        Self {
            entity: task.id.clone(),
            current_rev: task.rev,
            current_state: task.state,
            ..Self::new(ErrorCode::VersionConflict, message)
        }
    }
    pub fn into_error(self, ref_id: &str) -> wovra_protocol::v1::Error {
        wovra_protocol::v1::Error {
            code: self.code as i32,
            ref_id: ref_id.to_owned(),
            message: self.message,
            entity: self.entity,
            current_rev: self.current_rev,
            current_state: self.current_state as i32,
        }
    }
}

/// Ledger entry for one external write. `action_id` is stable across attempts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Effect {
    pub action_id: String,
    pub task: String,
    pub kind: String,
    pub target: String,
    pub expected_old: String,
    pub params_digest: Digest32,
    #[serde(with = "proto_enum")]
    pub state: EffectState,
    pub approval: Option<String>,
    /// The last send was proven not to have happened, so the consumed approval
    /// may cover one repeat while it remains valid.
    pub proven_absent: bool,
    pub receipt: String,
    pub sends: u32,
}

pub fn effect_unresolved(s: EffectState) -> bool {
    matches!(s, EffectState::Sending | EffectState::Unknown)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Approval {
    pub id: String,
    pub action_id: String,
    pub task: String,
    pub params_digest: Digest32,
    pub policy_generation: u64,
    pub expires_at_wall_ms: u64,
    #[serde(with = "proto_enum")]
    pub state: ApprovalState,
    pub decided_by: Option<String>,
}

/// Blocks a Submit that was cancelled before Home ever saw it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CancelMark {
    pub task: String,
    pub creator: String,
    pub submit_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InputItem {
    pub task: String,
    pub no: u64,
    pub command_id: String,
    pub text: String,
    /// Stable across attempts. Empty in rows written before inputs were tracked one by one.
    #[serde(default)]
    pub logical_input_id: String,
    /// True for inputs created under the per-input ledger (`inputs::accept`). Pre-M4 migrated rows
    /// default to `false` and are conservatively treated as `Uncertain` regardless of `inputs_read`.
    #[serde(default)]
    pub tracked_by_ledger: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockMeta {
    pub id: String,
    pub session: String,
    pub ord: u64,
    pub rev: u64,
    #[serde(with = "proto_enum")]
    pub author: Author,
    pub attempt: Option<String>,
    pub len: u64,
    pub sealed: bool,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct FeedState {
    pub generation: u64,
    /// Last assigned position. Continues across generations.
    pub seq: u64,
    /// Position at which the current generation began.
    pub generation_start: u64,
    /// Events up to here have been compacted away.
    pub trimmed: u64,
    /// Last assigned block order number (session feeds only).
    pub last_ord: u64,
}

/// Row-level mutations. A decision's changes commit in one transaction or not at
/// all; applying them to the prior state yields the next state.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Workspace(Workspace),
    Device(Device),
    Task(Task),
    Attempt(Attempt),
    Receipt(Receipt),
    Effect(Effect),
    Approval(Approval),
    CancelMark(CancelMark),
    Input(InputItem),
    Feed(String, FeedState),
    Block(BlockMeta),
    BlockText {
        block: String,
        base: u64,
        text: String,
    },
    EraseText {
        block: String,
    },
    Event(wovra_protocol::v1::Event),
    TrimEvents {
        feed: String,
        through: u64,
    },
    Chunk {
        attempt: String,
        no: u64,
        digest: Digest32,
    },
    DropChunks {
        attempt: String,
    },
    /// A result that arrived under a dead lease, kept only as a candidate.
    Quarantine {
        attempt: String,
        manifest: String,
    },
    /// Not persisted.
    Liveness(String, Option<Liveness>),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HomeState {
    pub workspace: Option<Workspace>,
    pub devices: BTreeMap<String, Device>,
    pub tasks: BTreeMap<String, Task>,
    pub attempts: BTreeMap<String, Attempt>,
    pub receipts: BTreeMap<(String, String), Receipt>,
    pub effects: BTreeMap<String, Effect>,
    pub approvals: BTreeMap<String, Approval>,
    pub cancel_marks: BTreeSet<CancelMark>,
    /// Inputs of non-terminal tasks.
    pub inputs: BTreeMap<(String, u64), InputItem>,
    pub feeds: BTreeMap<String, FeedState>,
    pub blocks: BTreeMap<String, BlockMeta>,
    /// Text of unsealed blocks only; sealed text lives in the store.
    pub open_text: BTreeMap<String, String>,
    pub chunks: BTreeMap<(String, u64), Digest32>,
    pub liveness: BTreeMap<String, Liveness>,
    /// Derived: non-terminal tasks.
    pub live_tasks: BTreeSet<String>,
    /// Derived: task -> its effects.
    pub task_effects: BTreeMap<String, BTreeSet<String>>,
    /// Derived: attempts that are or may still be a process on their machine.
    pub slot_attempts: BTreeSet<String>,
    /// Derived: task -> its attempts.
    pub task_attempts: BTreeMap<String, BTreeSet<String>>,
    /// Graphs, jobs, budgets, effects and publications.
    pub unified: super::UnifiedState,
    /// Runtime-only. The host stores [`Decision::unified`](super::Decision) in the same
    /// transaction as the other changes. Until it says so, nothing that needs such rows runs.
    pub unified_enabled: bool,
    /// Runtime-only gate set while Home is draining for an in-app update: blocks handing out
    /// new `Lease`s to `Queued` tasks while allowing active attempts to finish/cancel/pause cleanly.
    pub dispatch_paused: bool,
    /// Runtime-only. What the host found out about the frozen input of each task: the
    /// capabilities a runner has to have for it, or why nobody may run it. Once set, a task
    /// without an entry is not handed out either. `None`: the host has no rules of its own.
    pub clearances: Option<BTreeMap<String, Clearance>>,
}

/// See [`HomeState::clearances`].
pub type Clearance = Result<BTreeSet<String>, String>;

impl HomeState {
    /// Whether a runner with these capabilities may be handed this task.
    pub fn may_run(&self, t: &Task, capabilities: &BTreeSet<String>) -> bool {
        let cleared = match &self.clearances {
            None => true,
            Some(all) => matches!(all.get(&t.id), Some(Ok(needs)) if needs.is_subset(capabilities)),
        };
        cleared && t.needs.iter().all(|n| capabilities.contains(n))
    }

    /// Why nobody may run this task, if that is known.
    pub fn quarantined(&self, task: &str) -> Option<&str> {
        self.clearances.as_ref()?.get(task)?.as_ref().err().map(String::as_str)
    }

    pub fn apply(&mut self, change: &Change) {
        match change.clone() {
            Change::Workspace(w) => self.workspace = Some(w),
            Change::Device(d) => {
                self.devices.insert(d.id.clone(), d);
            }
            Change::Task(t) => {
                if is_terminal(t.state) {
                    self.live_tasks.remove(&t.id);
                    if let Some(all) = &mut self.clearances {
                        all.remove(&t.id);
                    }
                    let keys: Vec<_> = self
                        .inputs
                        .range((t.id.clone(), 0)..=(t.id.clone(), u64::MAX))
                        .map(|(k, _)| k.clone())
                        .collect();
                    keys.iter().for_each(|k| {
                        self.inputs.remove(k);
                    });
                } else {
                    self.live_tasks.insert(t.id.clone());
                }
                self.tasks.insert(t.id.clone(), t);
            }
            Change::Attempt(a) => {
                if a.occupies_slot() {
                    self.slot_attempts.insert(a.id.clone());
                } else {
                    self.slot_attempts.remove(&a.id);
                }
                self.task_attempts.entry(a.task.clone()).or_default().insert(a.id.clone());
                self.attempts.insert(a.id.clone(), a);
            }
            Change::Receipt(r) => {
                self.receipts.insert((r.device.clone(), r.command_id.clone()), r);
            }
            Change::Effect(e) => {
                self.task_effects.entry(e.task.clone()).or_default().insert(e.action_id.clone());
                self.effects.insert(e.action_id.clone(), e);
            }
            Change::Approval(a) => {
                self.approvals.insert(a.id.clone(), a);
            }
            Change::CancelMark(m) => {
                self.cancel_marks.insert(m);
            }
            Change::Input(i) => {
                self.inputs.insert((i.task.clone(), i.no), i);
            }
            Change::Feed(f, s) => {
                self.feeds.insert(f, s);
            }
            Change::Block(b) => {
                if b.sealed || b.deleted {
                    self.open_text.remove(&b.id);
                } else {
                    self.open_text.entry(b.id.clone()).or_default();
                }
                self.blocks.insert(b.id.clone(), b);
            }
            Change::BlockText { block, base, text } => {
                if let Some(t) = self.open_text.get_mut(&block) {
                    debug_assert_eq!(t.len() as u64, base);
                    t.push_str(&text);
                }
            }
            Change::Chunk { attempt, no, digest } => {
                self.chunks.insert((attempt, no), digest);
            }
            Change::DropChunks { attempt } => {
                let keys: Vec<_> = self
                    .chunks
                    .range((attempt.clone(), 0)..=(attempt, u64::MAX))
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.iter().for_each(|k| {
                    self.chunks.remove(k);
                });
            }
            Change::Liveness(d, Some(l)) => {
                self.liveness.insert(d, l);
            }
            Change::Liveness(d, None) => {
                self.liveness.remove(&d);
            }
            Change::EraseText { .. }
            | Change::Event(_)
            | Change::TrimEvents { .. }
            | Change::Quarantine { .. } => {}
        }
    }

    /// Applies everything a decision changed.
    pub fn apply_decision(&mut self, d: &super::Decision) {
        d.changes.iter().for_each(|c| self.apply(c));
        d.unified.iter().for_each(|c| self.unified.apply(c));
    }

    pub fn ws(&self) -> &Workspace {
        self.workspace.as_ref().expect("workspace is initialised before any input")
    }
}

/// Stores protobuf enums by name so persisted rows stay readable.
pub mod proto_enum {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub trait Named: Copy + Sized {
        fn name(&self) -> &'static str;
        fn parse(s: &str) -> Option<Self>;
    }
    macro_rules! named {
        ($($t:ty),*) => {$(impl Named for $t {
            fn name(&self) -> &'static str { self.as_str_name() }
            fn parse(s: &str) -> Option<Self> { <$t>::from_str_name(s) }
        })*};
    }
    use wovra_protocol::v1::*;
    named!(
        HomeMode,
        TaskState,
        ErrorCode,
        EffectState,
        ApprovalState,
        ProcessEvidence,
        Author,
        GraphStatusProto,
        TaskKind,
        ResultKind,
        VerificationTrust
    );

    pub fn serialize<E: Named, S: Serializer>(v: &E, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.name())
    }
    pub fn deserialize<'de, E: Named, D: Deserializer<'de>>(d: D) -> Result<E, D::Error> {
        let s = String::deserialize(d)?;
        E::parse(&s).ok_or_else(|| D::Error::custom(format!("unknown enum value {s}")))
    }
}
