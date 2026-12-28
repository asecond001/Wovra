//! The six fault drills of ADR section 7.2, driven through real SQLite stores and
//! encoded frames. Each takes a seed that varies timing and the crash point.

use crate::{
    WS, check, controller,
    rng::Rng,
    runner,
    trace::{Crash, Line, TraceInput, output, to_input},
    workspace,
};
use std::{collections::BTreeSet, path::PathBuf};
use tempfile::TempDir;
use wovra_core::{
    Now,
    home::*,
    replica::{self, IntentState, REV_FROM_DEPENDENCY, ReplicaTx, SaveError},
    runner::{EffectAsk, Finish, Probe, RunnerInput, RunnerOut, Stage},
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Feed, decode, encode, envelope, freeze_command, hex, sha256,
    v1::{self, EffectState, ErrorCode, ProcessEvidence, TaskState, Verdict, command::Kind, envelope::Body},
};
use wovra_store::{
    Durability, Fault, HomeDb, IsolationProofRecord, ReplicaDb, Resolution, RestoreReconcile,
    RestoreResolution as DurableResolution, RunnerDb, StoreError,
};

type R<T = ()> = Result<T, String>;
pub type Drill = fn(u64) -> R<Lab>;

pub const DRILLS: [(&str, Drill); 6] = [
    ("01-receipt-lost", receipt_lost),
    ("02-crash-after-claim", crash_after_claim),
    ("03-external-unknown", external_unknown),
    ("04-old-page-compaction-revoke", old_page_compaction_revoke),
    ("05-cancel-complete-power-off", cancel_complete_power_off),
    ("06-restore-old-home", restore_old_home),
];

fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn record_durable_restore_step(db: &mut HomeDb, input: &Input, now: Now) -> R {
    let operator = "drill operator";
    match input {
        Input::RecordIsolationProof(proof) => {
            let instance = db.restore_instance_id().map_err(s)?.ok_or("missing restore instance")?;
            let record = IsolationProofRecord {
                old_home_id: proof.old_home_id.clone(),
                old_home_epoch: proof.old_home_epoch,
                proof_kind: "external_attestation".into(),
                proof_json: serde_json::json!({
                    "restore_instance_id": instance,
                    "operator_reason": proof.evidence,
                })
                .to_string(),
                confirmed_at_ms: now.wall_ms,
            };
            db.record_isolation_proof_tx(&instance, &record, false, now).map_err(s)?.map_err(s)?;
        }
        Input::ReconcileRestoredState { revoked, .. } => {
            let instance = db.restore_instance_id().map_err(s)?.ok_or("missing restore instance")?;
            db.reconcile_restored_state_tx(
                &instance,
                &RestoreReconcile {
                    operator: operator.into(),
                    revoked_devices: revoked.iter().cloned().collect(),
                    ..Default::default()
                },
                now,
            )
            .map_err(s)?
            .map_err(s)?;
        }
        Input::ResolveRestoredEffect(resolved) | Input::ResolveRestoredIntent(resolved) => {
            let instance = db.restore_instance_id().map_err(s)?.ok_or("missing restore instance")?;
            let (resolution, evidence) = match &resolved.resolution {
                RestoreResolution::Happened { evidence } => (Resolution::Happened, evidence.clone()),
                RestoreResolution::Absent { evidence } => (Resolution::Absent, evidence.clone()),
                _ => return Err("expected effect or intent reconciliation in this drill".into()),
            };
            let item = db
                .unresolved_restore_items()
                .map_err(s)?
                .into_iter()
                .find(|item| item.item_id == resolved.id && item.generation_key == resolved.generation_key)
                .ok_or("missing durable restore item")?;
            db.record_restore_resolution_tx(
                &instance,
                operator,
                &DurableResolution {
                    item_kind: item.item_kind,
                    item_id: item.item_id,
                    generation_key: item.generation_key,
                    resolution,
                    evidence,
                    charged_units: None,
                },
                now,
            )
            .map_err(s)?
            .map_err(s)?;
        }
        _ => {}
    }
    Ok(())
}

/// A Home under test plus everything needed to record what happened.
pub struct Lab {
    pub dir: TempDir,
    pub rng: Rng,
    name: String,
    home_dir: PathBuf,
    home: Option<HomeDb>,
    pub trace: Vec<Line>,
    mono: u64,
    wall: u64,
    /// Replies of the most recent input.
    replies: Vec<(String, Body)>,
    actions: Vec<Action>,
    /// Every event ever pushed, for feeding replicas.
    pushed: Vec<v1::Event>,
}

impl Lab {
    pub fn new(seed: u64) -> R<Self> {
        let dir = tempfile::tempdir().map_err(s)?;
        let home_dir = dir.path().join("home-a");
        let mut lab = Self {
            rng: Rng::new(seed),
            name: "a".into(),
            home: Some(HomeDb::open(&home_dir, Durability::Off).map_err(s)?),
            home_dir,
            dir,
            trace: vec![],
            mono: 1_000,
            wall: 1_790_000_000_000,
            replies: vec![],
            actions: vec![],
            pushed: vec![],
        };
        lab.input(TraceInput::Init {
            workspace: Box::new(workspace(100)),
            devices: vec![controller("phone"), controller("desk"), runner("mac"), runner("linux")],
        })?;
        Ok(lab)
    }

    fn home(&self) -> &HomeDb {
        self.home.as_ref().expect("home is open")
    }
    pub fn state(&self) -> &HomeState {
        self.home().state()
    }
    fn task(&self, id: &str) -> R<&Task> {
        self.state().tasks.get(id).ok_or_else(|| format!("no task {id}"))
    }
    fn pass(&mut self, ms: u64) {
        self.mono += ms;
        self.wall += ms;
    }

    fn input(&mut self, input: TraceInput) -> R {
        self.input_crash(input, None)
    }

    fn input_crash(&mut self, input: TraceInput, crash: Option<Crash>) -> R {
        self.pass(1);
        let mut line = Line {
            home: self.name.clone(),
            mono_ms: self.mono,
            wall_ms: self.wall,
            input,
            crash,
            output: vec![],
        };
        self.replies.clear();
        self.actions.clear();
        let real = to_input(&line.input)?.ok_or("not an input")?;
        let now = Now { mono_ms: self.mono, wall_ms: self.wall };
        let db = self.home.as_mut().ok_or("home is down")?;
        if let Some(c) = crash {
            db.inject(match c {
                Crash::BeforeCommit => Fault::BeforeCommit,
                Crash::AfterCommit => Fault::AfterCommit,
            });
        }
        let decision = if matches!(real, Input::ActivateRestoredHome { .. }) {
            let decision = db.state().decide(&real, now);
            if decision.refused.is_none() {
                let instance = db.restore_instance_id().map_err(s)?.ok_or("missing restore instance")?;
                db.activate_restored_home_tx(&instance, "drill operator", now).map_err(s)?.map_err(s)?;
            }
            Ok(decision)
        } else {
            db.handle(&real, now)
        };
        match decision {
            Ok(d) => {
                check!(crash.is_none(), "the injected crash did not fire");
                if d.refused.is_none() {
                    record_durable_restore_step(db, &real, now)?;
                }
                line.output = output(&d)?;
                self.pushed.extend(d.changes.iter().filter_map(|c| match c {
                    Change::Event(e) => Some(e.clone()),
                    _ => None,
                }));
                self.replies = d.send;
                self.actions = d.actions;
            }
            Err(StoreError::Crashed(_)) => {
                self.trace.push(line);
                self.home = None;
                return Ok(());
            }
            Err(e) => return Err(s(e)),
        }
        self.trace.push(line);
        Ok(())
    }

    /// Reopens a dead (or live) Home from disk.
    fn restart(&mut self) -> R {
        self.home = None;
        self.home = Some(HomeDb::open(&self.home_dir, Durability::Off).map_err(s)?);
        self.mono = 1 + self.rng.below(500); // the monotonic clock starts over
        self.input(TraceInput::Restarted)
    }

    fn peer_line(&mut self, device: &str, body: Body) -> R<TraceInput> {
        let env = envelope(WS, format!("{device}-{}", self.trace.len()), body);
        let frame = encode(&env).map_err(s)?;
        let env = decode(&frame, DEFAULT_MAX_FRAME).map_err(s)?;
        Ok(TraceInput::Peer { device: device.into(), envelope: Box::new(env), frame: hex(&frame) })
    }

    fn peer(&mut self, device: &str, body: Body) -> R {
        let line = self.peer_line(device, body)?;
        self.input(line)
    }

    fn command(&mut self, device: &str, id: &str, kind: Kind) -> R {
        self.peer(device, Body::Command(freeze_command(id, kind).map_err(s)?))
    }

    fn heartbeat(&mut self, device: &str) -> R {
        let caps = vec![device.to_owned()];
        self.peer(device, Body::Heartbeat(v1::Heartbeat { capabilities: caps, slots: 2 }))
    }

    fn reply_to(&self, device: &str) -> Vec<Body> {
        self.replies.iter().filter(|(d, _)| d == device).map(|(_, b)| b.clone()).collect()
    }
    fn error_to(&self, device: &str) -> Option<ErrorCode> {
        self.reply_to(device).into_iter().find_map(|b| match b {
            Body::Error(e) => ErrorCode::try_from(e.code).ok(),
            _ => None,
        })
    }
    fn lease_for(&self, device: &str) -> Option<v1::Lease> {
        self.reply_to(device).into_iter().find_map(|b| match b {
            Body::Lease(l) => Some(l),
            _ => None,
        })
    }

    fn replica(&self, name: &str) -> R<ReplicaDb> {
        ReplicaDb::open(self.dir.path().join(format!("{name}.db")), Durability::Off).map_err(s)
    }

    /// Runs sync rounds against Home until the replica stops asking for more.
    fn sync(&self, db: &mut ReplicaDb, device: &str, feeds: &[Feed]) -> R {
        let who = Identity { workspace: WS.into(), device: device.into() };
        for _ in 0..50 {
            let reqs = write(db, |t| Ok(replica::sync_requests(t, feeds, 4, 5)?))?;
            let mut progress = false;
            for r in reqs {
                for reply in self.home().serve(&who, &r).map_err(s)? {
                    let next = write(db, |t| Ok(replica::receive(t, &reply)?))?;
                    progress |= !matches!(next, replica::Next::Idle);
                }
            }
            if !progress {
                return Ok(());
            }
        }
        Err("sync did not finish".into())
    }

    fn submit(&mut self, device: &str, cmd: &str, task: &str, pinned: &str, retry_safe: bool) -> R {
        self.command(device, cmd, submit(task, pinned, retry_safe))
    }

    /// Runner replies are fed back until both sides are quiet.
    fn pump(&mut self, r: &mut Machine, first: RunnerOut) -> R {
        let mut queue = vec![first];
        while let Some(out) = queue.pop() {
            r.launches.extend(out.launch.iter().cloned());
            r.kills.extend(out.kill.iter().cloned());
            for body in out.send {
                self.peer(&r.id.clone(), body)?;
                for reply in self.reply_to(&r.id) {
                    queue.push(r.step(RunnerInput::Message(reply), self.mono)?);
                }
            }
        }
        Ok(())
    }

    pub fn jsonl(&self) -> R<String> {
        let mut out = String::new();
        for l in &self.trace {
            out.push_str(&serde_json::to_string(l).map_err(s)?);
            out.push('\n');
        }
        Ok(out)
    }
}

fn submit(task: &str, pinned: &str, retry_safe: bool) -> Kind {
    Kind::Submit(v1::Submit {
        task: task.into(),
        session: "s1".into(),
        text: "只修改接口层".into(),
        input: "obj8".into(),
        base: "b1".into(),
        needs: vec![],
        pinned_runner: pinned.into(),
        budget_units: 10,
        retry_safe,
    })
}

struct E(String);
impl From<StoreError> for E {
    fn from(e: StoreError) -> Self {
        E(e.to_string())
    }
}
impl From<SaveError<StoreError>> for E {
    fn from(e: SaveError<StoreError>) -> Self {
        E(format!("{e:?}"))
    }
}
fn write<T>(db: &mut ReplicaDb, f: impl FnOnce(&mut wovra_store::SqlTx<'_>) -> Result<T, E>) -> R<T> {
    db.write(f).map_err(|e| e.0)
}

struct Machine {
    id: String,
    path: PathBuf,
    db: Option<RunnerDb>,
    launches: Vec<String>,
    kills: Vec<String>,
}

impl Machine {
    fn new(lab: &Lab, id: &str) -> R<Self> {
        let path = lab.dir.path().join(format!("{id}-runner.db"));
        let mut m = Self { id: id.into(), path, db: None, launches: vec![], kills: vec![] };
        m.reopen()?;
        let ws = lab.state().ws();
        let trust = RunnerInput::TrustHome { home_id: ws.home_id.clone(), epoch: ws.epoch };
        m.step(trust, lab.mono)?;
        Ok(m)
    }
    fn reopen(&mut self) -> R {
        self.db = None;
        self.db = Some(RunnerDb::open(&self.path, &self.id, Durability::Off).map_err(s)?);
        Ok(())
    }
    fn step(&mut self, i: RunnerInput, now: u64) -> R<RunnerOut> {
        self.db.as_mut().ok_or("runner is down")?.step(i, now).map_err(s)
    }
    fn stage(&self, attempt: &str) -> Option<Stage> {
        self.db.as_ref()?.state().runs.get(attempt).map(|r| r.stage)
    }
}

fn attempt_of(l: &v1::Lease) -> R<String> {
    l.r#ref.as_ref().map(|r| r.attempt.clone()).ok_or_else(|| "lease without ref".into())
}

/// Leases, claims and launches the queued task on `m`. Returns the attempt.
fn launch(lab: &mut Lab, m: &mut Machine) -> R<String> {
    lab.heartbeat(&m.id.clone())?;
    let lease = lab.lease_for(&m.id).ok_or("no lease offered")?;
    let attempt = attempt_of(&lease)?;
    let out = m.step(RunnerInput::Message(Body::Lease(lease)), lab.mono)?;
    lab.pump(m, out)?;
    check!(m.launches.contains(&attempt), "claim was not acknowledged");
    let out = m.step(RunnerInput::Launched { attempt: attempt.clone() }, lab.mono)?;
    lab.pump(m, out)?;
    Ok(attempt)
}

fn finish(lab: &mut Lab, m: &mut Machine, attempt: &str, manifest: &str) -> R {
    let block_id = format!("{attempt}/b1");
    let a = attempt.to_owned();
    let out =
        m.step(RunnerInput::Output { attempt: a.clone(), block_id, text: "测试通过".into() }, lab.mono)?;
    lab.pump(m, out)?;
    let finish = Some(Finish::Complete { manifest: manifest.into(), cost_units: 3 });
    let out = m.step(RunnerInput::Exited { attempt: a, finish }, lab.mono)?;
    lab.pump(m, out)
}

// ---------------------------------------------------------------- 1

/// A dispatch whose receipt is lost, then the phone restarts and resends.
pub fn receipt_lost(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut phone = lab.replica("phone")?;
    write(&mut phone, |t| {
        t.set_draft("s1", Some("只修改接口层"))?;
        replica::save_intent(t, "c7", "s1", submit("t9", "", false))?;
        // Written underground, before Home has even seen the task.
        replica::save_intent(
            t,
            "c8",
            "s1",
            Kind::FollowUp(v1::FollowUp {
                task: "t9".into(),
                expected_rev: REV_FROM_DEPENDENCY,
                text: "顺便补测试".into(),
            }),
        )?;
        Ok(())
    })?;
    check!(phone.read(|t| t.draft("s1")).map_err(s)?.is_none(), "draft and intent diverged");
    let bubbles = phone.read(|t| replica::pending_bubbles(t, "s1")).map_err(s)?;
    check!(bubbles.len() == 2, "saved messages are not shown");

    let frames = write(&mut phone, |t| Ok(replica::outgoing(t, 8)?))?;
    check!(frames.len() == 1, "the dependent command must wait");
    let resend = frames[0].clone();
    // Lose the receipt in one of four ways.
    let mode = seed % 4;
    let line = lab.peer_line("phone", resend.clone())?;
    match mode {
        0 => {
            lab.input_crash(line, Some(Crash::AfterCommit))?;
            lab.restart()?;
        }
        1 => {
            lab.input_crash(line, Some(Crash::BeforeCommit))?;
            lab.restart()?;
            check!(lab.state().tasks.is_empty(), "uncommitted work survived");
        }
        2 => lab.input(line)?, // reply dropped by the network
        _ => {}                // the request itself was dropped
    }
    // The phone was killed and restarted; the intent is still there.
    drop(phone);
    let mut phone = lab.replica("phone")?;
    for _ in 0..1 + lab.rng.below(4) {
        let again = write(&mut phone, |t| Ok(replica::outgoing(t, 8)?))?;
        check!(again == [resend.clone()], "resend is not byte-identical");
        lab.peer("phone", again[0].clone())?;
    }
    let replies = lab.reply_to("phone");
    check!(matches!(&replies[..], [Body::Accepted(a)] if a.task == "t9" && a.rev == 1), "{replies:?}");
    write(&mut phone, |t| Ok(replica::receive(t, &replies[0])?))?;

    // Now the follow-up goes out, bound to the revision from the receipt, even
    // though the task has moved on to Leased in the meantime.
    lab.heartbeat("linux")?;
    check!(lab.task("t9")?.state == TaskState::Leased, "not dispatched");
    let next = write(&mut phone, |t| Ok(replica::outgoing(t, 8)?))?;
    check!(next.len() == 1, "follow-up did not go out");
    lab.peer("phone", next[0].clone())?;
    let reply = lab.reply_to("phone").pop().ok_or("no reply")?;
    check!(matches!(&reply, Body::Accepted(_)), "{reply:?}");
    write(&mut phone, |t| Ok(replica::receive(t, &reply)?))?;

    let ws = lab.state().ws();
    check!(ws.budget_reserved == 10, "reserved {} units", ws.budget_reserved);
    check!(lab.state().tasks.len() == 1 && lab.state().blocks.len() == 2, "duplicated entities");
    lab.sync(&mut phone, "phone", &[Feed::session("s1")])?;
    let left = phone.read(|t| replica::pending_bubbles(t, "s1")).map_err(s)?;
    check!(left.is_empty(), "bubble shown twice");
    check!(phone.page("s1", None, 10).map_err(s)?.blocks.len() == 2, "formal blocks missing");

    let before = lab.state().clone();
    lab.command("phone", "c7", submit("t9", "", true))?;
    check!(lab.error_to("phone") == Some(ErrorCode::IdReused), "id reuse was not refused");
    check!(*lab.state() == before, "a refused reuse changed state");
    // Another device may use the same command id without clashing.
    lab.command("desk", "c7", submit("t10", "", false))?;
    check!(lab.error_to("desk").is_none(), "command ids leak across devices");
    Ok(lab)
}

// ---------------------------------------------------------------- 2

/// The runner crashes after claiming; its late result meets a newer lease.
pub fn crash_after_claim(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut mac = Machine::new(&lab, "mac")?;
    let mut linux = Machine::new(&lab, "linux")?;
    lab.submit("phone", "c1", "t1", "", true)?;
    lab.heartbeat("mac")?;
    let lease = lab.lease_for("mac").ok_or("no lease")?;
    let old = attempt_of(&lease)?;
    let old_ref = lease.r#ref.clone();
    let claim = mac.step(RunnerInput::Message(Body::Lease(lease.clone())), lab.mono)?;
    check!(claim.launch.is_empty(), "launched before the claim was acknowledged");

    // Crash with the claim recorded only locally, or acknowledged, or running.
    let depth = seed % 3;
    if depth >= 1 {
        lab.pump(&mut mac, claim)?;
        check!(mac.launches == [old.clone()], "not launched");
    }
    if depth == 2 {
        let out = mac.step(RunnerInput::Launched { attempt: old.clone() }, lab.mono)?;
        lab.pump(&mut mac, out)?;
    }
    let launches = mac.launches.len();
    mac.reopen()?;
    // The same lease again must not start anything.
    let again = mac.step(RunnerInput::Message(Body::Lease(lease)), lab.mono)?;
    check!(again.launch.is_empty(), "a repeated lease started work again");

    // Home only learns through silence.
    let ttl = lab.state().ws().limits.lease_ttl_ms;
    lab.pass(ttl + lab.rng.clone().below(5_000));
    lab.input(TraceInput::Tick)?;
    if depth >= 1 {
        // ADR-002 §1.3: retry_safe MUST NOT auto-retry while the previous attempt lacks stop proof.
        check!(lab.task("t1")?.state == TaskState::Reconciling, "retried without stop proof");
        check!(!lab.task("t1")?.unproven.is_empty(), "unproven cleared without stop proof");
        lab.heartbeat("linux")?;
        check!(lab.lease_for("linux").is_none(), "leased to linux while mac attempt unproven");
        // Restart handling reports stop evidence and never relaunches; only then may retry_safe proceed.
        let probes = [(old.clone(), Probe::Gone)].into();
        let out = mac.step(RunnerInput::Restarted { probes }, lab.mono)?;
        lab.pump(&mut mac, out)?;
        check!(mac.stage(&old) == Some(Stage::Done), "evidence not settled");
        check!(lab.state().attempts[&old].evidence == ProcessEvidence::Stopped, "missing stop proof");
        check!(mac.launches.len() == launches, "relaunched after restart");
    }
    let new = launch(&mut lab, &mut linux)?;
    check!(new != old, "same attempt reissued");
    let (fence, state) = (lab.task("t1")?.fence, lab.task("t1")?.state);
    check!(fence == 2 && state == TaskState::Running, "{state:?} fence {fence}");

    // The old machine comes back with output and a result.
    let rev = lab.task("t1")?.rev;
    let blocks = lab.state().blocks.len();
    lab.peer(
        "mac",
        Body::Chunk(v1::Chunk {
            r#ref: old_ref.clone(),
            chunk_no: 1,
            block_id: "late".into(),
            base_offset: 0,
            text: "迟到".into(),
            seal: None,
        }),
    )?;
    check!(lab.error_to("mac") == Some(ErrorCode::StaleLease), "late output accepted");
    let late =
        v1::Complete { r#ref: old_ref.clone(), last_chunk: 0, manifest: "obj-old".into(), cost_units: 1 };
    lab.peer("mac", Body::Complete(late.clone()))?;
    check!(lab.error_to("mac") == Some(ErrorCode::StaleLease), "late result accepted");
    // Raising the fence on one's own does not help.
    let mut forged = late;
    if let Some(r) = &mut forged.r#ref {
        r.fence = 2;
    }
    lab.peer("mac", Body::Complete(forged))?;
    check!(lab.error_to("mac") == Some(ErrorCode::StaleLease), "forged fence accepted");
    check!(lab.task("t1")?.rev == rev && lab.state().blocks.len() == blocks, "late result moved the task");
    let kept = lab.home().quarantined().map_err(s)?;
    check!(kept == [(old.clone(), "obj-old".to_owned())], "candidate not kept: {kept:?}");

    if depth == 0 {
        // Restart handling reports NeverStarted evidence and never relaunches.
        let probes = [(old.clone(), Probe::Gone)].into();
        let out = mac.step(RunnerInput::Restarted { probes }, lab.mono)?;
        lab.pump(&mut mac, out)?;
        check!(mac.stage(&old) == Some(Stage::Done), "evidence not settled");
        check!(
            lab.state().attempts[&old].evidence == ProcessEvidence::NeverStarted,
            "{:?}",
            lab.state().attempts[&old].evidence
        );
        check!(mac.launches.len() == launches, "relaunched after restart");
    }

    finish(&mut lab, &mut linux, &new, "obj-new")?;
    let t = lab.task("t1")?.clone();
    check!(t.state == TaskState::Verifying && t.manifest == "obj-new", "{:?}", t.state);
    lab.input(TraceInput::Verified { task: "t1".into(), rev: t.rev, passed: true })?;
    lab.input(TraceInput::Verified { task: "t1".into(), rev: t.rev, passed: true })?;
    let t = lab.task("t1")?;
    check!(t.state == TaskState::Succeeded && t.rev == rev + 2, "more than one official result");
    let ws = lab.state().ws();
    check!(ws.budget_reserved == 0 && ws.budget_spent == 3, "budget not settled");
    Ok(lab)
}

// ---------------------------------------------------------------- 3

fn ask() -> EffectAsk {
    EffectAsk {
        action_id: "t1/webhook".into(),
        kind: "webhook-post".into(),
        target: "https://api.example.com/hook".into(),
        expected_old: "abc".into(),
        params_digest: sha256(b"diff"),
        checkpoint: "before-hook".into(),
    }
}

fn decide(lab: &mut Lab, device: &str, cmd: &str, verdict: Verdict) -> R<v1::Decide> {
    let a = lab
        .state()
        .approvals
        .values()
        .find(|a| a.state == v1::ApprovalState::Pending)
        .ok_or("nothing to decide")?;
    let d = v1::Decide {
        approval: a.id.clone(),
        action_id: a.action_id.clone(),
        params_digest: a.params_digest.to_vec(),
        policy_generation: a.policy_generation,
        verdict: verdict as i32,
    };
    lab.command(device, cmd, Kind::Decide(d.clone()))?;
    Ok(d)
}

/// Home dies while the remote may or may not have acted.
pub fn external_unknown(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut mac = Machine::new(&lab, "mac")?;
    lab.submit("phone", "c1", "t1", "", false)?;
    let first = launch(&mut lab, &mut mac)?;
    let out = mac.step(RunnerInput::AskEffect { attempt: first.clone(), ask: ask() }, lab.mono)?;
    lab.pump(&mut mac, out)?;
    check!(lab.task("t1")?.state == TaskState::WaitingApproval, "did not wait");
    check!(mac.kills == [first.clone()], "worker kept running without a lease");
    let out = mac.step(RunnerInput::Exited { attempt: first, finish: None }, lab.mono)?;
    lab.pump(&mut mac, out)?;

    // Both devices answer; exactly one counts.
    let d = decide(&mut lab, "phone", "d1", Verdict::Approve)?;
    check!(lab.error_to("phone").is_none(), "approval refused");
    lab.command("desk", "d2", Kind::Decide(v1::Decide { verdict: Verdict::Deny as i32, ..d.clone() }))?;
    check!(lab.error_to("desk") == Some(ErrorCode::VersionConflict), "two decisions took effect");

    let second = launch(&mut lab, &mut mac)?;
    // Changed parameters cannot ride on the approval.
    let mut other = ask();
    other.params_digest = sha256(b"another diff");
    let out = mac.step(RunnerInput::AskEffect { attempt: second.clone(), ask: other }, lab.mono)?;
    lab.pump(&mut mac, out)?;
    check!(lab.state().effects["t1/webhook"].state == EffectState::Authorized, "approval was misused");

    let r#ref = lab.state().attempts[&second].clone();
    let request = Body::EffectRequest(v1::EffectRequest {
        r#ref: Some(v1::LeaseRef {
            task: "t1".into(),
            attempt: second.clone(),
            epoch: r#ref.epoch,
            fence: r#ref.fence,
        }),
        action_id: "t1/webhook".into(),
        kind: "webhook-post".into(),
        target: "https://api.example.com/hook".into(),
        expected_old: "abc".into(),
        params_digest: sha256(b"diff").to_vec(),
        checkpoint: "before-hook".into(),
        last_chunk: 0,
    });
    let line = lab.peer_line("mac", request)?;
    let mut sends = 0;
    if seed.is_multiple_of(5) {
        // Died while committing the send itself: nothing may have left.
        lab.input_crash(line, Some(Crash::AfterCommit))?;
    } else {
        lab.input(line)?;
        check!(
            lab.actions == [Action::CallRemote { action_id: "t1/webhook".into(), send_gen: 1 }],
            "{:?}",
            lab.actions
        );
        sends += 1;
    }
    check!(sends <= 1, "sent twice");
    lab.restart()?;
    check!(lab.state().effects["t1/webhook"].state == EffectState::Unknown, "crash was forgotten");
    let calls = |lab: &Lab| lab.actions.iter().any(|a| matches!(a, Action::CallRemote { .. }));
    check!(!calls(&lab), "blind resend after restart");
    check!(
        lab.actions.contains(&Action::ProbeRemote { action_id: "t1/webhook".into(), send_gen: 1 }),
        "did not check the ledger first"
    );
    check!(lab.task("t1")?.state == TaskState::Reconciling, "kept going with an unknown outcome");

    // Nobody can push past it.
    let rev = lab.task("t1")?.rev;
    lab.command(
        "phone",
        "r1",
        Kind::ResolveTask(v1::ResolveTask {
            task: "t1".into(),
            expected_rev: rev,
            resolution: v1::Resolution::Retry as i32,
        }),
    )?;
    check!(lab.error_to("phone") == Some(ErrorCode::ResultUnknown), "retried over an unknown outcome");

    let probe = |outcome| TraceInput::Probe { action_id: "t1/webhook".into(), send_gen: 1, outcome };
    lab.input(probe(ProbeOutcome::Indeterminate))?;
    check!(lab.state().effects["t1/webhook"].state == EffectState::Unknown && !calls(&lab), "guessed");
    lab.heartbeat("mac")?;
    check!(lab.lease_for("mac").is_none(), "started a new attempt while unknown");

    // An approval that has lapsed must not authorise the repeat.
    let lapse = seed % 3;
    match lapse {
        1 => lab.pass(16 * 60_000),
        2 => lab.command(
            "desk",
            "m1",
            Kind::SetSessionAccess(v1::SetSessionAccess {
                device: "phone".into(),
                all_sessions: false,
                sessions: vec!["s1".into()],
            }),
        )?,
        _ => {}
    }
    if seed.is_multiple_of(2) {
        lab.input(probe(ProbeOutcome::Found { receipt: "sha-9".into() }))?;
        let e = &lab.state().effects["t1/webhook"];
        check!(e.state == EffectState::Done && e.receipt == "sha-9" && e.sends == 1, "{e:?}");
    } else {
        lab.input(probe(ProbeOutcome::ProvenAbsent))?;
        let e = &lab.state().effects["t1/webhook"];
        // ADR-002 §2.5 #2: a consumed approval is NEVER reused even when ProvenAbsent.
        check!(
            e.state == EffectState::Proposed && e.approval.is_none(),
            "lapse {lapse}: consumed approval was reused: {e:?}"
        );
        check!(!calls(&lab), "repeated without a new request");
        // The old answer cannot be replayed under a new command id either.
        lab.command("phone", "d3", Kind::Decide(d))?;
        check!(lab.error_to("phone") == Some(ErrorCode::VersionConflict), "consumed approval reused");
    }
    Ok(lab)
}

// ---------------------------------------------------------------- 4

/// A page requested earlier arrives after deletion, compaction and revocation.
pub fn old_page_compaction_revoke(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut mac = Machine::new(&lab, "mac")?;
    let feed = Feed::session("s1");
    let feeds = [feed.clone()];
    lab.submit("desk", "c1", "t1", "", false)?;
    let attempt = launch(&mut lab, &mut mac)?;
    for n in 0..20 {
        let text = format!("第{n}段 {}", lab.rng.text(40));
        let out = mac.step(
            RunnerInput::Output { attempt: attempt.clone(), block_id: format!("{attempt}/b{n}"), text },
            lab.mono,
        )?;
        lab.pump(&mut mac, out)?;
    }
    // The phone holds only the tail and has asked for older history.
    let who = Identity { workspace: WS.into(), device: "phone".into() };
    let mut phone = lab.replica("phone")?;
    let reqs = write(&mut phone, |t| Ok(replica::sync_requests(t, &feeds, 4, 200)?))?;
    for reply in lab.home().serve(&who, &reqs[0]).map_err(s)? {
        write(&mut phone, |t| Ok(replica::receive(t, &reply)?))?;
    }
    let want = phone.read(|t| replica::next_backfill(t, "s1", 200)).map_err(s)?.ok_or("no gap")?;
    let stale_page = lab.home().serve(&who, &Body::HistoryRequest(want)).map_err(s)?.remove(0);
    let seen = lab.pushed.len();

    // Meanwhile: delete a block that is in the page, then compact everything.
    let victim = format!("{attempt}/b{}", 1 + lab.rng.below(12));
    let meta = lab.state().blocks[&victim].clone();
    let secret = {
        let Body::HistoryPage(p) = &stale_page else { return Err("not a page".into()) };
        p.blocks.iter().find(|b| b.block_id == victim).ok_or("victim not in page")?.text.clone()
    };
    lab.command(
        "desk",
        "x1",
        Kind::DeleteBlock(v1::DeleteBlock {
            session: "s1".into(),
            block_id: victim.clone(),
            expected_rev: meta.rev,
        }),
    )?;
    check!(
        lab.home().events_containing(&feed, &secret).map_err(s)? == 0,
        "deleted text is still in the event log"
    );
    let seq = lab.state().feeds[&feed.to_string()].seq;
    lab.input(TraceInput::Compact { feed: feed.to_string(), through: seq })?;

    // The user has saved something that must survive all of this.
    write(&mut phone, |t| {
        replica::save_intent(t, "keep", "s2", {
            let Kind::Submit(m) = submit("t2", "", false) else { unreachable!() };
            Kind::Submit(v1::Submit { session: "s2".into(), ..m })
        })?;
        replica::save_intent(t, "drop", "s1", submit("t3", "", false))?;
        t.set_draft("s1", Some("草稿"))?;
        Ok(())
    })?;

    let shown = |db: &ReplicaDb| -> R<bool> {
        let p = db.page("s1", None, 200).map_err(s)?;
        Ok(p.blocks.iter().any(|b| b.block_id == victim && !b.deleted))
    };
    if seed.is_multiple_of(2) {
        // The deletion overtakes the page: live event first, gap and all.
        for e in lab.pushed[seen..].iter().filter(|e| e.feed == feed.to_string()) {
            write(&mut phone, |t| Ok(replica::receive(t, &Body::Event(e.clone()))?))?;
        }
        write(&mut phone, |t| Ok(replica::receive(t, &stale_page)?))?;
    } else {
        // The window was rebuilt in between: the page belongs to a dead request.
        write(&mut phone, |t| {
            replica::begin_subscription(t, &feed.to_string())?;
            Ok(())
        })?;
        let reqs = write(&mut phone, |t| Ok(replica::sync_requests(t, &feeds, 4, 200)?))?;
        for reply in lab.home().serve(&who, &reqs[0]).map_err(s)? {
            write(&mut phone, |t| Ok(replica::receive(t, &reply)?))?;
        }
        write(&mut phone, |t| Ok(replica::receive(t, &stale_page)?))?;
    }
    check!(!shown(&phone)?, "deleted block came back");
    lab.sync(&mut phone, "phone", &feeds)?;
    check!(!shown(&phone)?, "deleted block came back after sync");
    let held = phone.page("s1", None, 200).map_err(s)?;
    check!(held.blocks.len() == 21 && held.gaps.is_empty(), "history incomplete");

    // Access is withdrawn while another old page is in flight.
    let generation = lab.state().feeds[&feed.to_string()].generation;
    lab.command(
        "desk",
        "x2",
        Kind::SetSessionAccess(v1::SetSessionAccess {
            device: "phone".into(),
            all_sessions: false,
            sessions: vec!["s2".into()],
        }),
    )?;
    check!(
        lab.state().feeds[&feed.to_string()].generation == generation + 1,
        "feed kept its generation after access changed"
    );
    let reqs = write(&mut phone, |t| Ok(replica::sync_requests(t, &feeds, 4, 200)?))?;
    let refusal = lab.home().serve(&who, &reqs[0]).map_err(s)?.remove(0);
    let next = write(&mut phone, |t| Ok(replica::receive(t, &refusal)?))?;
    check!(next == replica::Next::Locked { feed: feed.to_string() }, "{next:?}");
    write(&mut phone, |t| Ok(replica::receive(t, &stale_page)?))?;
    for e in &lab.pushed {
        write(&mut phone, |t| Ok(replica::receive(t, &Body::Event(e.clone()))?))?;
    }
    check!(phone.page("s1", None, 200).map_err(s)?.blocks.is_empty(), "revoked view is readable");
    check!(phone.residue("s1").map_err(s)? == 0, "revoked data is still stored");
    let saved = write(&mut phone, |t| match replica::save_intent(t, "no", "s1", submit("t4", "", false)) {
        Err(SaveError::Locked) => Ok(false),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(true),
    })?;
    check!(!saved, "could still write to a revoked session");

    // The unrelated intent is intact and still deliverable.
    drop(phone);
    let mut phone = lab.replica("phone")?;
    let out = write(&mut phone, |t| Ok(replica::outgoing(t, 8)?))?;
    check!(matches!(&out[..], [Body::Command(f)] if f.command_id == "keep"), "{out:?}");
    lab.peer("phone", out[0].clone())?;
    check!(lab.state().tasks.contains_key("t2"), "legitimate intent was lost");
    Ok(lab)
}

// ---------------------------------------------------------------- 5

/// Cancellation races completion; then the pinned machine loses power.
pub fn cancel_complete_power_off(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut mac = Machine::new(&lab, "mac")?;
    lab.heartbeat("linux")?; // an idle alternative that must never be used

    // Race: both orders, chosen by seed.
    lab.submit("phone", "c1", "t1", "mac", false)?;
    let a = launch(&mut lab, &mut mac)?;
    let seen = lab.task("t1")?.rev;
    let cancel = |rev| {
        Kind::Cancel(v1::Cancel { task: "t1".into(), expected_rev: rev, submit_command: String::new() })
    };
    if seed.is_multiple_of(2) {
        lab.command("phone", "k1", cancel(seen))?;
        check!(lab.task("t1")?.state == TaskState::CancelRequested, "cancel not recorded");
        // The runner had already finished when the stop order was sent.
        finish(&mut lab, &mut mac, &a, "obj1")?;
        check!(lab.task("t1")?.state == TaskState::Cancelled, "completion beat an earlier cancel");
        check!(lab.home().quarantined().map_err(s)?.len() == 1, "output discarded entirely");
    } else {
        finish(&mut lab, &mut mac, &a, "obj1")?;
        check!(lab.task("t1")?.state == TaskState::Verifying, "completion not accepted");
        lab.command("phone", "k1", cancel(seen))?;
        check!(lab.error_to("phone") == Some(ErrorCode::VersionConflict), "stale cancel took effect");
        let rev = lab.task("t1")?.rev;
        if seed % 4 == 1 {
            // The user looks again and cancels the verification.
            lab.command("phone", "k2", cancel(rev))?;
            check!(lab.task("t1")?.state == TaskState::Cancelled, "cancel refused");
        }
        lab.input(TraceInput::Verified { task: "t1".into(), rev, passed: true })?;
        let want = if seed % 4 == 1 { TaskState::Cancelled } else { TaskState::Succeeded };
        check!(lab.task("t1")?.state == want, "late verification overrode the cancel");
    }

    // Power loss on the pinned machine, before or after a cancel request.
    lab.submit("phone", "c2", "t2", "mac", true)?;
    let b = launch(&mut lab, &mut mac)?;
    let rev = lab.task("t2")?.rev;
    let cancel_first = lab.rng.chance(50);
    let kind = |rev| {
        Kind::Cancel(v1::Cancel { task: "t2".into(), expected_rev: rev, submit_command: String::new() })
    };
    if cancel_first {
        lab.command("phone", "k3", kind(rev))?;
    }
    let ttl = lab.state().ws().limits.lease_ttl_ms;
    let extra = lab.rng.below(20_000);
    lab.pass(ttl + extra);
    lab.heartbeat("linux")?;
    lab.input(TraceInput::Tick)?;
    if !cancel_first {
        // ADR-002 §1.3: retry_safe MUST NOT auto-retry while `b` lacks stop proof.
        let t = lab.task("t2")?;
        check!(t.state == TaskState::Reconciling && !t.unproven.is_empty(), "{:?} {}", t.state, t.reason);
        let rev = t.rev;
        lab.command("phone", "k3", kind(rev))?;
    }
    for _ in 0..3 {
        lab.pass(10_000);
        lab.heartbeat("linux")?;
        check!(lab.lease_for("linux").is_none(), "silently moved to another machine");
        let state = lab.task("t2")?.state;
        check!(state == TaskState::Reconciling, "claims {state:?} without proof");
    }
    // Power returns: the ledger proves the process is gone.
    mac.reopen()?;
    let probes = [(b, Probe::Gone)].into();
    let out = mac.step(RunnerInput::Restarted { probes }, lab.mono)?;
    lab.pump(&mut mac, out)?;
    check!(lab.task("t2")?.state == TaskState::Cancelled, "{:?}", lab.task("t2")?.state);
    check!(lab.state().ws().budget_reserved == 0, "reservation leaked");
    let on_linux = lab.state().attempts.values().filter(|a| a.runner == "linux").count();
    check!(on_linux == 0, "work ran on the wrong machine");
    Ok(lab)
}

// ---------------------------------------------------------------- 6

/// Restore from backup while the previous Home is still able to come back.
pub fn restore_old_home(seed: u64) -> R<Lab> {
    let mut lab = Lab::new(seed)?;
    let mut mac = Machine::new(&lab, "mac")?;
    let mut phone = lab.replica("phone")?;
    let feeds = [Feed::session("s1"), Feed::Approvals];
    let hello = |db: &ReplicaDb| db.read(|t| replica::hello(t)).map_err(s);
    let connect = |lab: &mut Lab, db: &mut ReplicaDb| -> R<replica::Next> {
        lab.peer("phone", hello(db)?)?;
        let w = lab.reply_to("phone").remove(0);
        write(db, |t| Ok(replica::receive(t, &w)?))
    };
    let send_all = |lab: &mut Lab, db: &mut ReplicaDb| -> R {
        for b in write(db, |t| Ok(replica::outgoing(t, 8)?))? {
            lab.peer("phone", b)?;
            for r in lab.reply_to("phone") {
                write(db, |t| Ok(replica::receive(t, &r)?))?;
            }
        }
        Ok(())
    };
    connect(&mut lab, &mut phone)?;
    let digest = lab.home.as_mut().ok_or("down")?.put_object(b"input object").map_err(s)?;

    // Before the backup: one task waiting for approval of an external action.
    write(&mut phone, |t| Ok(replica::save_intent(t, "c1", "s1", submit("t1", "", true))?))?;
    send_all(&mut lab, &mut phone)?;
    let first = launch(&mut lab, &mut mac)?;
    let out = mac.step(RunnerInput::AskEffect { attempt: first.clone(), ask: ask() }, lab.mono)?;
    lab.pump(&mut mac, out)?;
    let out = mac.step(RunnerInput::Exited { attempt: first, finish: None }, lab.mono)?;
    lab.pump(&mut mac, out)?;

    let backup = lab.dir.path().join("home-b");
    lab.home().backup(&backup).map_err(s)?;
    let line = Line {
        home: "a".into(),
        mono_ms: lab.mono,
        wall_ms: lab.wall,
        input: TraceInput::Backup { to: "b".into() },
        crash: None,
        output: vec![],
    };
    lab.trace.push(line);

    // After the backup the old Home approves and performs the action, and
    // accepts another command. The backup knows none of this.
    decide(&mut lab, "phone", "d1", Verdict::Approve)?;
    write(&mut phone, |t| Ok(replica::save_intent(t, "c2", "s1", submit("t2", "", false))?))?;
    send_all(&mut lab, &mut phone)?;
    lab.sync(&mut phone, "phone", &feeds)?;
    check!(lab.state().tasks.contains_key("t2"), "setup");

    // Disaster. The backup is opened as a new Home "b".
    let damaged = seed % 2 == 1;
    let object = backup.join("objects").join(&digest[..2]).join(&digest);
    if damaged {
        std::fs::remove_file(&object).map_err(s)?;
    }
    let old = (lab.home.take(), lab.home_dir.clone());
    lab.name = "b".into();
    lab.home_dir = backup;
    lab.home = Some(HomeDb::open(&lab.home_dir, Durability::Off).map_err(s)?);
    lab.input(TraceInput::Restored { home_id: "home-b".into() })?;
    let ws = lab.state().ws().clone();
    check!(ws.mode == v1::HomeMode::RestoredReadOnly, "restored Home is active");
    check!(ws.epoch > (2 << 32), "epoch did not enter a new incarnation");
    // ADR-002 §3.3 #2: Restore-phase outbound ban — ZERO ProbeRemote / CallRemote / Verify while restored!
    check!(
        !lab.actions.iter().any(|a| !matches!(a, Action::Disconnect { .. })),
        "restored Home emitted outbound action while read-only: {:?}",
        lab.actions
    );
    check!(lab.state().pending_actions().is_empty(), "pending_actions must be empty while restored");
    check!(lab.state().effects["t1/webhook"].state == EffectState::Unknown, "assumed nothing happened");
    // P0 #1: Old-identity reads and queries MUST be refused while Home mode is not Active!
    let phone_id = Identity { workspace: WS.into(), device: "phone".into() };
    check!(
        lab.state().authorize_read(&phone_id, &Feed::session("s1")).is_err(),
        "restored Home allowed old-identity feed read"
    );
    lab.peer("phone", Body::Query(v1::Query { command_id: "c1".into() }))?;
    check!(
        lab.error_to("phone") == Some(ErrorCode::HomeReadOnly),
        "restored Home answered old-identity query"
    );
    lab.heartbeat("mac")?;
    lab.heartbeat("linux")?;
    lab.input(TraceInput::Tick)?;
    check!(lab.lease_for("mac").is_none() && lab.lease_for("linux").is_none(), "leased before isolation");
    lab.submit("desk", "c9", "t9", "", false)?;
    check!(lab.error_to("desk") == Some(ErrorCode::HomeReadOnly), "read-only Home accepted work");

    // P0 #1: Legacy one-step ConfirmIsolation MUST be hard-rejected with Unsupported!
    let confirm =
        Kind::ConfirmIsolation(v1::ConfirmIsolation { evidence: "VPS 已关机并吊销凭据".into() });
    if damaged {
        let missing = lab.home().missing_objects().map_err(s)?;
        check!(!missing.is_empty(), "missing object not detected");
        lab.home().objects.put(b"input object").map_err(s)?;
    }
    lab.command("desk", "iso0", confirm)?;
    check!(lab.error_to("desk") == Some(ErrorCode::Unsupported), "legacy ConfirmIsolation was not refused");
    check!(lab.state().ws().mode == v1::HomeMode::RestoredReadOnly, "legacy ConfirmIsolation activated Home");

    // ADR-002 §3.3 #2: 3-phase restore (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome).
    let stage = lab.state().ws().limits.restore.as_deref().ok_or("missing restore stage")?.clone();
    let ri = stage.restore_instance_id.clone();
    // Phase 1 -> 2: RecordIsolationProof
    lab.input(TraceInput::RecordIsolationProof(IsolationProof {
        restore_instance_id: ri.clone(),
        old_home_id: stage.old_home_id,
        old_home_epoch: stage.old_home_epoch,
        evidence: "VPS 已关机并吊销凭据".into(),
    }))?;
    check!(lab.state().ws().mode == v1::HomeMode::RestoredReadOnly, "activated before reconcile");
    check!(
        lab.state().ws().limits.restore.as_deref().is_some_and(|s| s.phase == RestorePhase::Isolated),
        "did not enter isolated phase"
    );
    check!(lab.actions.is_empty() && lab.state().pending_actions().is_empty(), "outbound while isolated");
    check!(
        lab.state().authorize_read(&phone_id, &Feed::session("s1")).is_err(),
        "isolated Home allowed old-identity feed read"
    );

    // Phase 2: Reconcile scans open/unknown actions into blocking restore items; activation stays blocked.
    let all_facts = RestoreFacts {
        revocations_complete: true,
        invites_cleared: true,
        deletions_checked: true,
        objects_verified: true,
    };
    lab.input(TraceInput::ReconcileRestoredState {
        restore_instance_id: ri.clone(),
        revoked: vec![],
        facts: all_facts,
    })?;
    let stage = lab.state().ws().limits.restore.as_deref().ok_or("missing stage")?.clone();
    check!(stage.items_scanned && !stage.reconcile_stage_committed, "reconciled with unresolved effect");
    let blocking = stage
        .items
        .iter()
        .find(|i| i.id == "t1/webhook")
        .ok_or("t1/webhook not flagged as blocking restore item")?
        .clone();
    lab.input(TraceInput::ActivateRestoredHome { restore_instance_id: ri.clone() })?;
    check!(lab.state().ws().mode == v1::HomeMode::RestoredReadOnly, "activated with unresolved effect");
    check!(lab.actions.is_empty() && lab.state().pending_actions().is_empty(), "outbound while reconciling");

    // Resolve the blocking item with operator evidence, commit reconcile stage, then activate.
    let res = RestoreResolution::Happened { evidence: "confirmed on remote".into() };
    let resolve_item = ResolveRestored {
        restore_instance_id: ri.clone(),
        id: blocking.id,
        generation_key: blocking.generation_key,
        resolution: res,
    };
    lab.input(match blocking.kind {
        RestoreItemKind::Intent => TraceInput::ResolveRestoredIntent(resolve_item),
        _ => TraceInput::ResolveRestoredEffect(resolve_item),
    })?;
    lab.input(TraceInput::ReconcileRestoredState {
        restore_instance_id: ri.clone(),
        revoked: vec![],
        facts: all_facts,
    })?;
    check!(
        lab.state().ws().limits.restore.as_deref().is_some_and(|s| s.reconcile_stage_committed),
        "reconcile stage not committed"
    );
    check!(lab.actions.is_empty() && lab.state().pending_actions().is_empty(), "outbound before activate");

    // Phase 3: ActivateRestoredHome -> Active.
    lab.input(TraceInput::ActivateRestoredHome { restore_instance_id: ri })?;
    check!(lab.state().ws().mode == v1::HomeMode::Active, "could not activate");
    lab.heartbeat("mac")?;
    check!(lab.lease_for("mac").is_none(), "restarted work whose progress is unknown");

    // The phone notices the change and does not silently resend or forget.
    let ahead = phone.read(|t| t.pos("session:s1")).map_err(s)?.ok_or("no cursor")?;
    connect(&mut lab, &mut phone)?;
    for _ in 0..3 {
        send_all(&mut lab, &mut phone)?;
    }
    let state = |db: &ReplicaDb, id: &str| -> R<IntentState> {
        Ok(db.read(|t| t.intent(id)).map_err(s)?.ok_or("intent vanished")?.state)
    };
    check!(state(&phone, "c1")? == IntentState::Accepted, "known command questioned");
    check!(state(&phone, "c2")? == IntentState::NeedsReview, "lost command hidden from the user");
    check!(!lab.state().tasks.contains_key("t2"), "lost command was replayed on its own");
    lab.sync(&mut phone, "phone", &feeds)?;
    let now = phone.read(|t| t.pos("session:s1")).map_err(s)?.ok_or("no cursor")?;
    check!(now.generation > ahead.generation, "kept a timeline from the old Home");
    let who = Identity { workspace: WS.into(), device: "phone".into() };
    let blocks: BTreeSet<_> =
        phone.page("s1", None, 50).map_err(s)?.blocks.into_iter().map(|b| b.block_id).collect();
    let formal: BTreeSet<_> = lab.state().blocks.keys().cloned().collect();
    check!(blocks == formal, "{} still shows blocks from the old Home", who.device);

    // The old Home wakes up. Everyone who has met the new one refuses it.
    let ws_b = lab.state().ws().clone();
    let trust = RunnerInput::TrustHome { home_id: ws_b.home_id.clone(), epoch: ws_b.epoch };
    mac.step(trust, lab.mono)?;
    let new_home = (lab.home.take(), lab.home_dir.clone());
    lab.name = "a".into();
    (lab.home, lab.home_dir) = old;
    lab.heartbeat("mac")?;
    if let Some(l) = lab.lease_for("mac") {
        let out = mac.step(RunnerInput::Message(Body::Lease(l)), lab.mono)?;
        check!(out.send.is_empty() && out.launch.is_empty(), "runner obeyed the old Home");
    } else {
        return Err("setup: the old Home should still try to lease".into());
    }
    let next = connect(&mut lab, &mut phone)?;
    check!(next == replica::Next::OutdatedHome, "phone accepted the old Home: {next:?}");
    // Meeting a peer that knows better, the old Home seals itself for good.
    check!(lab.state().ws().mode == v1::HomeMode::Sealed, "old Home still active");
    lab.submit("desk", "c10", "t10", "", false)?;
    check!(lab.error_to("desk") == Some(ErrorCode::HomeReadOnly), "sealed Home accepted work");
    lab.pass(60_000);
    lab.input(TraceInput::Tick)?;
    lab.heartbeat("linux")?;
    check!(lab.lease_for("linux").is_none(), "sealed Home issued a lease");
    lab.restart()?;
    check!(lab.state().ws().mode == v1::HomeMode::Sealed, "restart unsealed the old Home");
    drop(new_home);
    Ok(lab)
}
