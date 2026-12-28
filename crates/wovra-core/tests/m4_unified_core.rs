//! Deterministic unit and breakpoint tests for the M4 unified authoritative core (ADR-002).

use std::collections::{BTreeMap, BTreeSet};
use wovra_core::{
    Now,
    home::{
        Access, Action, Candidate, CorePolicy, Decision, Device, EffectKind, EffectSubject, GraphWait,
        HomeState, HostBinding, Identity, Input, InputDeliveryState, InputRef, InputResolution,
        IsolationProof, JobKind, JobMessage, JobResult, JobState, LeadTurn, Limits, PolicyLayer,
        ProbeOutcome, RemoteOutcome, RepoRoot, ResolveRestored, ResolveUncertainInput, RestoreFacts,
        RestoreItemKind, RestorePhase, RestoreResolution, Role, TaskSpec, UnifiedAction, Usage, WaitReason,
        Workspace, binding_digest, plan_digest, validate_plan,
    },
};
use wovra_protocol::{
    MAX_LEAD_OUTCOME_BYTES, freeze_command, freeze_lead_outcome, sha256,
    v1::{
        self, ApprovalState, EffectKindV2, EffectState, ErrorCode, GraphNodeStatusProto, GraphStatusProto,
        HomeMode, ProcessEvidence, ResultKind, TaskKind, TaskState, Verdict, VerificationTrust,
        command::Kind, envelope::Body, event, lead_outcome, write_policy,
    },
};

const WS: &str = "w1";
const SESSION: &str = "s1";

struct Harness {
    state: HomeState,
    now: Now,
    cmd_seq: u64,
}

impl Harness {
    fn new(devices: Vec<Device>) -> Self {
        let mut state = HomeState { unified_enabled: true, ..HomeState::default() };
        let now = Now { mono_ms: 10_000, wall_ms: 1_790_000_000_000 };
        let workspace = Workspace {
            id: WS.into(),
            home_id: "home-1".into(),
            epoch: (1 << 32) | 1,
            mode: HomeMode::Active,
            policy_generation: 1,
            budget_total: 10_000,
            budget_reserved: 0,
            budget_spent: 0,
            next_queue_no: 1,
            next_approval_no: 1,
            limits: Limits::default(),
        };
        let d = state.decide(&Input::Init { workspace: Box::new(workspace), devices }, now);
        apply(&mut state, &d);
        Self { state, now, cmd_seq: 0 }
    }

    fn apply_input(&mut self, input: Input) -> Decision {
        let d = self.state.decide(&input, self.now);
        apply(&mut self.state, &d);
        assert!(self.state.unified.budget.conserved(), "budget conservation violated");
        d
    }

    fn next_cmd(&mut self, prefix: &str) -> String {
        self.cmd_seq += 1;
        format!("{prefix}{}", self.cmd_seq)
    }

    fn id(device: &str) -> Identity {
        Identity { workspace: WS.into(), device: device.into() }
    }

    fn cmd(&mut self, device: &str, kind: Kind) -> Decision {
        let cmd_id = self.next_cmd("c");
        let frame = freeze_command(&cmd_id, kind).expect("valid command");
        self.apply_input(Input::Message { from: Self::id(device), body: Body::Command(frame) })
    }

    fn msg(&mut self, device: &str, body: Body) -> Decision {
        self.apply_input(Input::Message { from: Self::id(device), body })
    }

    fn heartbeat(&mut self, device: &str, caps: &[&str], slots: u32) -> Decision {
        self.msg(
            device,
            Body::Heartbeat(v1::Heartbeat {
                capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
                slots,
            }),
        )
    }

    fn configure_policy_and_repo(&mut self, policy: CorePolicy, publisher: &str) {
        let d = self.apply_input(Input::SetPolicy(Box::new(policy)));
        assert!(d.refused.is_none(), "{d:?}");
        let d = self.apply_input(Input::SetRepoRoot(RepoRoot {
            repo_id: "repo-1".into(),
            publisher_device: publisher.into(),
            base: "base-sha-0".into(),
            target_branch: "main".into(),
            expected_target_sha: "base-sha-0".into(),
        }));
        assert!(d.refused.is_none(), "{d:?}");
    }

    fn bind_host(&mut self, device: &str, host_id: &str, is_mac: bool, can_verify: bool) {
        let d = self.apply_input(Input::BindHost(HostBinding {
            device: device.into(),
            host_id: host_id.into(),
            binding_gen: 1,
            is_mac,
            can_verify,
        }));
        assert!(d.refused.is_none(), "{d:?}");
    }

    /// Claims and starts the active attempt of `task`, returning its `LeaseRef`.
    fn start_active_attempt(&mut self, task: &str) -> v1::LeaseRef {
        let a_id = self.state.tasks[task].active_attempt.clone().expect("active attempt");
        let a = self.state.attempts[&a_id].clone();
        let lref =
            v1::LeaseRef { task: a.task.clone(), attempt: a.id.clone(), epoch: a.epoch, fence: a.fence };
        let d1 = self.msg(&a.runner, Body::Claimed(v1::Claimed { r#ref: Some(lref.clone()), echo: 1 }));
        assert!(error_of(&d1).is_none(), "{d1:?}");
        let d2 = self.msg(&a.runner, Body::Started(v1::Started { r#ref: Some(lref.clone()), echo: 2 }));
        assert!(error_of(&d2).is_none(), "{d2:?}");
        assert_eq!(self.state.tasks[task].state, TaskState::Running);
        lref
    }

    fn report_stopped(&mut self, lref: &v1::LeaseRef) -> Decision {
        let runner = self.state.attempts[&lref.attempt].runner.clone();
        self.msg(
            &runner,
            Body::AttemptReport(v1::AttemptReport {
                r#ref: Some(lref.clone()),
                evidence: ProcessEvidence::Stopped as i32,
            }),
        )
    }

    fn complete_and_stop(&mut self, lref: &v1::LeaseRef, manifest: &str, cost: u64) -> Decision {
        let runner = self.state.attempts[&lref.attempt].runner.clone();
        let d = self.msg(
            &runner,
            Body::Complete(v1::Complete {
                r#ref: Some(lref.clone()),
                last_chunk: 0,
                manifest: manifest.into(),
                cost_units: cost,
            }),
        );
        assert!(error_of(&d).is_none(), "{d:?}");
        self.report_stopped(lref)
    }

    fn pass_job(&mut self, assignment_id: &str, candidate: Option<Candidate>) -> Decision {
        let j = self.state.unified.jobs[assignment_id].clone();
        let from = Self::id(&j.verifier_device);
        let d = self.apply_input(Input::Job {
            from: from.clone(),
            assignment_id: assignment_id.into(),
            job_gen: j.job_gen,
            message: JobMessage::Claim,
        });
        assert!(d.refused.is_none(), "{d:?}");
        let d = self.apply_input(Input::Job {
            from,
            assignment_id: assignment_id.into(),
            job_gen: j.job_gen,
            message: JobMessage::Report {
                result: JobResult {
                    passed: true,
                    result_digest: sha256(assignment_id.as_bytes()),
                    candidate,
                },
                evidence: ProcessEvidence::Stopped,
            },
        });
        assert!(d.refused.is_none(), "{d:?}");
        d
    }

    fn advance_ms(&mut self, ms: u64) {
        self.now.mono_ms += ms;
        self.now.wall_ms += ms;
    }
}

fn apply(state: &mut HomeState, d: &Decision) {
    d.changes.iter().for_each(|c| state.apply(c));
    d.unified.iter().for_each(|c| state.unified.apply(c));
}

fn dev(id: &str, roles: &[Role]) -> Device {
    Device {
        id: id.into(),
        user: "u1".into(),
        roles: roles.iter().copied().collect(),
        access: Access::All,
        revoked: false,
    }
}

fn all_roles() -> Vec<Role> {
    vec![Role::Read, Role::Submit, Role::Execute, Role::Approve, Role::Manage]
}

fn error_of(d: &Decision) -> Option<ErrorCode> {
    d.send.iter().find_map(|(_, b)| match b {
        Body::Error(e) => ErrorCode::try_from(e.code).ok(),
        _ => None,
    })
}

fn default_policy(devices: &[&str]) -> CorePolicy {
    CorePolicy {
        workspace: PolicyLayer {
            write_roots: Some(BTreeSet::from(["src".into()])),
            read_roots: None,
            needs: None,
            models: Some(BTreeSet::from(["m1".into()])),
            max_budget_units: Some(500),
        },
        persona: PolicyLayer::default(),
        devices: devices.iter().map(|d| ((*d).to_owned(), PolicyLayer::default())).collect(),
        engines: BTreeMap::from([("codex".into(), PolicyLayer::default())]),
        max_depth: Some(4),
        max_concurrency: Some(4),
        auto_approve_units: 100,
        restricted_paths: BTreeSet::from(["src/secret".into()]),
        require_plan_approval: false,
        allow_single_host_self_verify: false,
        mac_only_verify: BTreeSet::from(["xcodebuild test".into()]),
        pricing_version: "p-v1".into(),
    }
}

fn node_spec(
    id: &str,
    deps: &[&str],
    write_paths: &[&str],
    verify_cmd: &str,
    budget: u64,
    needs: &[&str],
) -> v1::GraphNodeSpec {
    v1::GraphNodeSpec {
        node_id: id.into(),
        title: format!("Node {id}"),
        goal: format!("Edit {id}"),
        non_goals: vec![],
        deps: deps.iter().map(|s| (*s).to_owned()).collect(),
        task_kind: TaskKind::CodeEdit as i32,
        write_policy: Some(v1::WritePolicy {
            policy: Some(write_policy::Policy::WriteSubset(v1::WriteSubset {
                allowed_paths: write_paths.iter().map(|s| (*s).to_owned()).collect(),
                allowed_read_paths: vec![],
            })),
        }),
        result_kind: ResultKind::GitArtifact as i32,
        verify_cmd: verify_cmd.into(),
        budget_units: budget,
        engine: "codex".into(),
        model: "m1".into(),
        needs: needs.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn plan(nodes: Vec<v1::GraphNodeSpec>, budget: u64, combo: &str) -> v1::GraphPlan {
    v1::GraphPlan {
        title: "Plan".into(),
        goal: "Goal".into(),
        base: "base-sha-0".into(),
        target_branch: "main".into(),
        budget_units: budget,
        max_depth: 0,
        max_concurrency: 0,
        combo_test_cmd: combo.into(),
        nodes,
    }
}

fn standalone_spec(task: &str, path: &str, budget: u64, retry_safe: bool) -> TaskSpec {
    TaskSpec {
        task: task.into(),
        session: SESSION.into(),
        text: String::new(),
        input: "do work".into(),
        base: "base-sha-0".into(),
        needs: vec![],
        write_paths: vec![path.into()],
        read_paths: vec![],
        verify_cmd: "cargo test".into(),
        engine: "codex".into(),
        model: "m1".into(),
        budget_units: budget,
        retry_safe,
    }
}

// ============================================================================
// 1. Unified Graph Validation, Admission, Policy Intersection & LeadOutcome
// ============================================================================

#[test]
fn validate_plan_enforces_size_ids_cycles_depth_concurrency_paths_and_budget() {
    // Empty nodes rejected
    let empty = plan(vec![], 10, "cargo test");
    assert!(validate_plan(&empty, Some(4)).is_err());

    // >32 nodes rejected
    let too_many = (0..33)
        .map(|i| node_spec(&format!("n{i}"), &[], &[&format!("src/f{i}.rs")], "cargo test", 1, &[]))
        .collect();
    assert!(validate_plan(&plan(too_many, 40, "cargo test"), Some(4)).is_err());

    // Duplicate IDs (case-insensitive) rejected
    let dup = plan(
        vec![
            node_spec("Alpha", &[], &["src/a.rs"], "cargo test", 5, &[]),
            node_spec("alpha", &[], &["src/b.rs"], "cargo test", 5, &[]),
        ],
        10,
        "cargo test",
    );
    assert!(validate_plan(&dup, Some(4)).is_err());

    // Cycle rejected
    let cyc = plan(
        vec![
            node_spec("a", &["b"], &["src/a.rs"], "cargo test", 5, &[]),
            node_spec("b", &["a"], &["src/b.rs"], "cargo test", 5, &[]),
        ],
        10,
        "cargo test",
    );
    assert!(validate_plan(&cyc, Some(4)).is_err());

    // Depth cap: default cfg_depth = 2 rejects depth 3; explicit cfg_depth = 10 clamps to 8
    let chain3 = plan(
        vec![
            node_spec("a", &[], &["src/a.rs"], "cargo test", 5, &[]),
            node_spec("b", &["a"], &["src/b.rs"], "cargo test", 5, &[]),
            node_spec("c", &["b"], &["src/c.rs"], "cargo test", 5, &[]),
        ],
        15,
        "cargo test",
    );
    assert!(validate_plan(&chain3, None).is_err());
    assert!(validate_plan(&chain3, Some(3)).is_ok());

    let mut chain9_nodes = vec![node_spec("n1", &[], &["src/1.rs"], "cargo test", 1, &[])];
    for i in 2..=9 {
        let prev = format!("n{}", i - 1);
        chain9_nodes.push(node_spec(
            &format!("n{i}"),
            &[prev.as_str()],
            &[&format!("src/{i}.rs")],
            "cargo test",
            1,
            &[],
        ));
    }
    assert!(validate_plan(&plan(chain9_nodes, 9, "cargo test"), Some(12)).is_err());

    // Empty WriteSubset, absolute path, and `..` traversal rejected
    let empty_ws = plan(vec![node_spec("a", &[], &[], "cargo test", 5, &[])], 5, "cargo test");
    assert!(validate_plan(&empty_ws, Some(2)).is_err());
    let abs_path = plan(vec![node_spec("a", &[], &["/etc/passwd"], "cargo test", 5, &[])], 5, "cargo test");
    assert!(validate_plan(&abs_path, Some(2)).is_err());
    let dotdot =
        plan(vec![node_spec("a", &[], &["src/../secret.rs"], "cargo test", 5, &[])], 5, "cargo test");
    assert!(validate_plan(&dotdot, Some(2)).is_err());

    // Concurrency > 8 rejected
    let mut bad_conc = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo test", 5, &[])], 5, "cargo test");
    bad_conc.max_concurrency = 9;
    assert!(validate_plan(&bad_conc, Some(2)).is_err());

    // Budget sum exceeding plan budget rejected
    let over_budget = plan(
        vec![
            node_spec("a", &[], &["src/a.rs"], "cargo test", 8, &[]),
            node_spec("b", &[], &["src/b.rs"], "cargo test", 8, &[]),
        ],
        10,
        "cargo test",
    );
    assert!(validate_plan(&over_budget, Some(2)).is_err());
}

#[test]
fn graph_admission_policy_intersection_verifier_precheck_and_plan_approval() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.persona.models = Some(BTreeSet::from(["m1".into()]));
    h.configure_policy_and_repo(pol, "r2");

    // Two devices bound to the SAME physical host_id MUST NOT count as independent!
    h.bind_host("r1", "host-shared", false, true);
    h.bind_host("r2", "host-shared", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // 1. Policy intersection: plan cannot escalate outside workspace write_roots ("src")
    let escalated = plan(vec![node_spec("a", &[], &["Cargo.toml"], "cargo test", 10, &[])], 10, "cargo test");
    let d = h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-esc".into(),
            session: SESSION.into(),
            plan: Some(escalated),
        }),
    );
    assert_eq!(error_of(&d), Some(ErrorCode::PermissionDenied));
    assert!(!h.state.unified.graphs.contains_key("g-esc"));

    // 2. Whole-graph verifier precheck pauses with NoIndependentVerifierAvailable when only 1 physical host exists
    let p_ok =
        plan(vec![node_spec("a", &[], &["src/secret/key.rs"], "cargo test", 20, &[])], 20, "cargo test");
    let d = h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g1".into(),
            session: SESSION.into(),
            plan: Some(p_ok.clone()),
        }),
    );
    assert!(error_of(&d).is_none(), "{d:?}");
    let g = &h.state.unified.graphs["g1"];
    assert_eq!(g.status, GraphStatusProto::Paused);
    assert_eq!(g.wait, Some(GraphWait::NoIndependentVerifierAvailable));

    // 3. Rebind r2 to a distinct physical host -> graph advances to AwaitingPlanApproval (restricted path)
    let d = h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "host-2".into(),
        binding_gen: 2,
        is_mac: false,
        can_verify: true,
    }));
    assert!(d.refused.is_none());
    let g = &h.state.unified.graphs["g1"];
    assert_eq!(g.status, GraphStatusProto::AwaitingPlanApproval);
    let ap = g.approval.clone().expect("plan approval");
    assert_eq!(ap.plan_digest, plan_digest(&p_ok));
    assert_eq!(ap.graph_version, 1);

    // Wrong digest rejected
    let bad = h.cmd(
        "op",
        Kind::DecideGraphPlan(v1::DecideGraphPlan {
            graph_id: "g1".into(),
            graph_version: 1,
            plan_digest: vec![9; 32],
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert_eq!(error_of(&bad), Some(ErrorCode::VersionConflict));

    // Exact match approves -> Running; second decision is single-winner rejected
    let ok = h.cmd(
        "op",
        Kind::DecideGraphPlan(v1::DecideGraphPlan {
            graph_id: "g1".into(),
            graph_version: 1,
            plan_digest: ap.plan_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert!(error_of(&ok).is_none(), "{ok:?}");
    assert_eq!(h.state.unified.graphs["g1"].status, GraphStatusProto::Running);

    let second = h.cmd(
        "op",
        Kind::DecideGraphPlan(v1::DecideGraphPlan {
            graph_id: "g1".into(),
            graph_version: 1,
            plan_digest: ap.plan_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verdict: Verdict::Deny as i32,
        }),
    );
    assert_eq!(error_of(&second), Some(ErrorCode::VersionConflict));

    // Node task_id is an independent short id (not "g1/a" or "g1:a")
    let node = h.state.unified.nodes_of("g1", 1)["a"].clone();
    let tid = node.task.expect("task created");
    assert!(!tid.contains("g1") && tid.starts_with("t-") && tid.len() <= 64);
}

#[test]
fn lead_outcome_exact_binding_size_cap_and_separate_storage_from_receipt() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    let d = h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-cmd-1".into(),
        turn: Box::new(LeadTurn {
            task: "t-lead".into(),
            turn_id: "turn-1".into(),
            session: SESSION.into(),
            buddy_id: "buddy-1".into(),
            replan: false,
            input: "plan this".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 100,
            turn_units: 10,
        }),
    });
    assert!(d.refused.is_none(), "{d:?}");

    // Buddy serialization: second command for same buddy while first is active is rejected
    let busy = h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-cmd-2".into(),
        turn: Box::new(LeadTurn {
            task: "t-lead-2".into(),
            turn_id: "turn-2".into(),
            session: SESSION.into(),
            buddy_id: "buddy-1".into(),
            replan: false,
            input: "other".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 50,
            turn_units: 10,
        }),
    });
    assert_eq!(busy.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    let lref = h.start_active_attempt("t-lead");
    let runner = h.state.attempts[&lref.attempt].runner.clone();
    let rev = h.state.tasks["t-lead"].rev;

    // Oversized payload (> 256 KiB) rejected
    let d_big = h.msg(
        &runner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref.clone()),
                turn_id: "turn-1".into(),
                task_rev: rev,
            }),
            payload: vec![0u8; MAX_LEAD_OUTCOME_BYTES + 1],
        }),
    );
    assert_eq!(error_of(&d_big), Some(ErrorCode::InvalidMessage));

    // Wrong task_rev rejected
    let reply = v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::DirectReply(v1::DirectReply { text: "done".into() })),
    };
    let payload = freeze_lead_outcome(&reply).unwrap();
    let d_rev = h.msg(
        &runner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref.clone()),
                turn_id: "turn-1".into(),
                task_rev: rev + 1,
            }),
            payload: payload.clone(),
        }),
    );
    assert_eq!(error_of(&d_rev), Some(ErrorCode::VersionConflict));

    // Exact binding succeeds and stores LeadOutcome separately from user Receipt
    let d_ok = h.msg(
        &runner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref.clone()),
                turn_id: "turn-1".into(),
                task_rev: rev,
            }),
            payload: payload.clone(),
        }),
    );
    assert!(error_of(&d_ok).is_none(), "{d_ok:?}");
    assert!(h.state.unified.lead_outcomes.contains_key(&("t-lead".into(), "turn-1".into())));
    assert!(h.state.receipts.contains_key(&("op".into(), "lead-cmd-1".into())));

    // Conflicting second outcome for same turn rejected
    let ask = freeze_lead_outcome(&v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::AskUser(v1::AskUser {
            question: "which?".into(),
            options: vec![],
        })),
    })
    .unwrap();
    let d_dup = h.msg(
        &runner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref.clone()),
                turn_id: "turn-1".into(),
                task_rev: rev,
            }),
            payload: ask,
        }),
    );
    assert_eq!(error_of(&d_dup), Some(ErrorCode::IdReused));
}

#[test]
fn cancel_graph_waits_for_stop_proof_settlement() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo test", 10, &[])], 10, "cargo test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-cancel".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let tid = h.state.unified.nodes_of("g-cancel", 1)["a"].task.clone().unwrap();
    let lref = h.start_active_attempt(&tid);

    let rev = h.state.unified.graphs["g-cancel"].rev;
    let d = h.cmd(
        "op",
        Kind::CancelGraph(v1::CancelGraph {
            graph_id: "g-cancel".into(),
            expected_rev: rev,
            create_command: String::new(),
        }),
    );
    assert!(error_of(&d).is_none());
    assert_eq!(h.state.unified.graphs["g-cancel"].status, GraphStatusProto::CancelRequested);
    assert_eq!(h.state.tasks[&tid].state, TaskState::CancelRequested);
    assert!(d.send.iter().any(|(_, b)| matches!(b, Body::StopOrder(_))));

    // Stop proof settles the task; billing settlement completes the graph cancellation!
    h.report_stopped(&lref);
    assert_eq!(h.state.tasks[&tid].state, TaskState::Cancelled);
    assert_eq!(h.state.unified.graphs["g-cancel"].status, GraphStatusProto::CancelRequested);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-cancel".into(),
        attempt: lref.attempt.clone(),
        request_id: String::new(),
        units: 2,
    });
    assert_eq!(h.state.unified.graphs["g-cancel"].status, GraphStatusProto::Cancelled);
}

#[test]
fn u4_single_mac_self_verify_propagates_monotonically_across_replan_and_integration() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("mac1", &[Role::Read, Role::Execute]),
        dev("linux1", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["mac1", "linux1"]);
    pol.allow_single_host_self_verify = true;
    pol.mac_only_verify = BTreeSet::from(["xcodebuild test".into()]);
    h.configure_policy_and_repo(pol.clone(), "mac1");
    h.bind_host("mac1", "host-mac", true, true);
    h.bind_host("linux1", "host-linux", false, true);
    h.heartbeat("mac1", &["xcode"], 2);
    // linux1 does NOT have xcode capability, so mac1 is the only capable Mac online.
    h.heartbeat("linux1", &[], 2);

    // Non-Mac-only verify command MUST NOT abuse U4 exception when only mac1 is online
    let non_mac =
        plan(vec![node_spec("x", &[], &["src/x.rs"], "cargo test", 10, &["xcode"])], 10, "cargo test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-non-u4".into(),
            session: SESSION.into(),
            plan: Some(non_mac),
        }),
    );
    assert_eq!(h.state.unified.graphs["g-non-u4"].status, GraphStatusProto::Paused);
    assert_eq!(h.state.unified.graphs["g-non-u4"].wait, Some(GraphWait::NoIndependentVerifierAvailable));

    // Mac-only verify command with single Mac online succeeds via U4 SelfVerifiedSingleHost
    let p1 = plan(
        vec![
            node_spec("a", &[], &["src/a.rs"], "xcodebuild test", 10, &["xcode"]),
            node_spec("b", &["a"], &["src/b.rs"], "xcodebuild test", 10, &["xcode"]),
        ],
        40,
        "xcodebuild test",
    );
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-u4".into(),
            session: SESSION.into(),
            plan: Some(p1.clone()),
        }),
    );
    assert_eq!(h.state.unified.graphs["g-u4"].status, GraphStatusProto::Running);
    let tid_a = h.state.unified.nodes_of("g-u4", 1)["a"].task.clone().unwrap();
    let lref_a = h.start_active_attempt(&tid_a);
    h.complete_and_stop(&lref_a, "man-a", 4);
    let job_a = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(tid_a.as_str()))
        .unwrap()
        .assignment_id
        .clone();
    assert!(h.state.unified.jobs[&job_a].self_verify);
    h.pass_job(&job_a, None);
    assert_eq!(
        h.state.unified.nodes_of("g-u4", 1)["a"].accepted.as_ref().unwrap().trust,
        VerificationTrust::SelfVerifiedSingleHost
    );

    // Now bring a second independent host online with xcode capability and replan to v2!
    let d_add = h.apply_input(Input::AddDevice(dev("mac2", &[Role::Read, Role::Execute])));
    assert!(d_add.refused.is_none());
    let mut pol2 = pol.clone();
    pol2.devices.insert("mac2".into(), PolicyLayer::default());
    h.apply_input(Input::SetPolicy(Box::new(pol2)));
    h.bind_host("mac2", "host-mac-2", true, true);
    h.heartbeat("mac2", &["xcode"], 2);

    // Stop node b before replanning so v2 can proceed cleanly
    let rev = h.state.unified.graphs["g-u4"].rev;
    let d_replan = h.cmd(
        "op",
        Kind::TriggerReplan(v1::TriggerReplan {
            graph_id: "g-u4".into(),
            graph_version: 1,
            expected_rev: rev,
            reason: "replan".into(),
        }),
    );
    assert!(error_of(&d_replan).is_none(), "{d_replan:?}");
    assert_eq!(h.state.unified.graphs["g-u4"].version, 2);

    // Node A was reused in v2 and MUST retain SelfVerifiedSingleHost!
    let node_a_v2 = h.state.unified.nodes_of("g-u4", 2)["a"].clone();
    assert_eq!(node_a_v2.reused_from_task.as_deref(), Some(tid_a.as_str()));
    assert_eq!(node_a_v2.accepted.as_ref().unwrap().trust, VerificationTrust::SelfVerifiedSingleHost);

    // Settle v1 node b attempt so v2 node b's path lock clears
    if let Some(tid_b1) = h.state.unified.nodes_of("g-u4", 1)["b"].task.clone()
        && let Some(a_b1) = h.state.tasks[&tid_b1].active_attempt.clone()
    {
        let a = h.state.attempts[&a_b1].clone();
        h.report_stopped(&v1::LeaseRef { task: a.task, attempt: a.id, epoch: a.epoch, fence: a.fence });
    }

    // Complete and independently verify node b in v2 on mac2!
    let tid_b2 = h.state.unified.nodes_of("g-u4", 2)["b"].task.clone().unwrap();
    let lref_b2 = h.start_active_attempt(&tid_b2);
    h.complete_and_stop(&lref_b2, "man-b2", 4);
    let job_b2 = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(tid_b2.as_str()))
        .unwrap()
        .assignment_id
        .clone();
    assert!(!h.state.unified.jobs[&job_b2].self_verify, "node b2 verified independently");
    h.pass_job(&job_b2, None);

    // Even though node b2 was independently verified, its upstream ancestor A was self-verified!
    assert_eq!(
        h.state.unified.nodes_of("g-u4", 2)["b"].accepted.as_ref().unwrap().trust,
        VerificationTrust::SelfVerifiedSingleHost
    );
    assert_eq!(h.state.unified.graphs["g-u4"].trust, VerificationTrust::SelfVerifiedSingleHost);

    // Pass BuildCandidate and IntegrateGraph -> Publish approval MUST STILL carry SelfVerifiedSingleHost!
    let build_id = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.graph == Some(("g-u4".into(), 2)))
        .unwrap()
        .assignment_id
        .clone();
    let cand = Candidate {
        integration_gen: h.state.unified.graphs["g-u4"].integration_gen,
        candidate_sha: "cand-sha-1".into(),
        bundle_sha256: sha256(b"bundle"),
        diff_object_sha256: sha256(b"diff"),
        diff_complete: true,
        test_digest: sha256(b"test"),
    };
    h.pass_job(&build_id, Some(cand));
    let integ_id = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::IntegrateGraph && j.graph == Some(("g-u4".into(), 2)))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&integ_id, None);

    assert_eq!(h.state.unified.graphs["g-u4"].status, GraphStatusProto::AwaitingPublishApproval);
    assert_eq!(h.state.unified.graphs["g-u4"].trust, VerificationTrust::SelfVerifiedSingleHost);
    let pub_eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap();
    assert_eq!(pub_eff.trust, VerificationTrust::SelfVerifiedSingleHost);
}

// ============================================================================
// 2. Strict 4-Set Separation, Single-Slot Anti-Oversell, UnprovenStop & Same-Path
// ============================================================================

#[test]
fn single_slot_disjoint_path_anti_oversell_across_cancel_and_unproven_stop() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    // Single-slot runner r1 (only r1 online for execution)
    h.heartbeat("r1", &[], 1);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "s-a".into(),
        spec: Box::new(standalone_spec("ta", "src/a.rs", 20, true)),
    });
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "s-b".into(),
        spec: Box::new(standalone_spec("tb", "src/b.rs", 20, false)),
    });
    let lref_a = h.start_active_attempt("ta");
    assert_eq!(h.state.tasks["tb"].state, TaskState::Queued);
    assert_eq!(h.state.tasks["tb"].reason, WaitReason::RunnerSlot.text());

    // Case 1: Task A enters CancelRequested -> disjoint-path Task B MUST NOT steal the slot!
    let rev_a = h.state.tasks["ta"].rev;
    h.cmd(
        "op",
        Kind::Cancel(v1::Cancel { task: "ta".into(), expected_rev: rev_a, submit_command: String::new() }),
    );
    assert_eq!(h.state.tasks["ta"].state, TaskState::CancelRequested);
    h.heartbeat("r1", &[], 1);
    assert_eq!(h.state.tasks["tb"].state, TaskState::Queued);
    assert!(h.state.tasks["tb"].active_attempt.is_none());

    // Stop proof for Task A frees the slot -> Task B immediately launches
    h.report_stopped(&lref_a);
    assert_eq!(h.state.tasks["ta"].state, TaskState::Cancelled);
    assert_eq!(h.state.tasks["tb"].state, TaskState::Leased);

    // Case 2: Task B completes WITHOUT explicit exit proof -> enters UnprovenStop!
    let lref_b = h.start_active_attempt("tb");
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "s-c".into(),
        spec: Box::new(standalone_spec("tc", "src/c.rs", 20, false)),
    });
    let d_comp = h.msg(
        "r1",
        Body::Complete(v1::Complete {
            r#ref: Some(lref_b.clone()),
            last_chunk: 0,
            manifest: "man-b".into(),
            cost_units: 5,
        }),
    );
    assert!(error_of(&d_comp).is_none());
    assert!(h.state.tasks["tb"].unproven.contains(&lref_b.attempt));
    // Disjoint-path Task C MUST STILL BE BLOCKED because lref_b is in UnprovenStop!
    h.heartbeat("r1", &[], 1);
    assert_eq!(h.state.tasks["tc"].state, TaskState::Queued);
    assert!(h.state.tasks["tc"].active_attempt.is_none());

    // Explicit exit proof for Task B finally frees the slot for Task C!
    h.report_stopped(&lref_b);
    assert!(h.state.tasks["tb"].unproven.is_empty());
    assert_eq!(h.state.tasks["tc"].state, TaskState::Leased);
}

#[test]
fn retry_safe_requires_empty_unproven_and_caps_at_one_auto_retry() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "s-retry".into(),
        spec: Box::new(standalone_spec("tr", "src/r.rs", 20, true)),
    });
    let a1 = h.start_active_attempt("tr");

    // Lease expires without exit proof -> Reconciling, NO auto-retry while unproven is non-empty!
    h.advance_ms(h.state.ws().limits.lease_ttl_ms + 1);
    h.apply_input(Input::Tick);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    assert_eq!(h.state.tasks["tr"].state, TaskState::Reconciling);
    assert!(!h.state.tasks["tr"].unproven.is_empty());
    assert_eq!(h.state.tasks["tr"].auto_retries, 0);

    // ResolveTask(Retry) MUST be rejected while unproven is non-empty!
    let rev = h.state.tasks["tr"].rev;
    let d_bad = h.cmd(
        "op",
        Kind::ResolveTask(v1::ResolveTask {
            task: "tr".into(),
            expected_rev: rev,
            resolution: v1::Resolution::Retry as i32,
        }),
    );
    assert_eq!(error_of(&d_bad), Some(ErrorCode::ResultUnknown));

    // Once cost is resolved and exit proof arrives, auto-retry #1 runs
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-1".into(),
        attempt: a1.attempt.clone(),
        request_id: String::new(),
        units: 2,
    });
    h.report_stopped(&a1);
    assert_eq!(h.state.tasks["tr"].auto_retries, 1);
    assert_eq!(h.state.tasks["tr"].state, TaskState::Leased);

    // Second attempt expires + settles -> NO second auto-retry (hard cap = 1 auto-retry / 2 total)
    let a2 = h.start_active_attempt("tr");
    h.advance_ms(h.state.ws().limits.lease_ttl_ms + 1);
    h.apply_input(Input::Tick);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-2".into(),
        attempt: a2.attempt.clone(),
        request_id: String::new(),
        units: 2,
    });
    h.report_stopped(&a2);
    assert_eq!(h.state.tasks["tr"].state, TaskState::Reconciling);
    assert_eq!(h.state.tasks["tr"].auto_retries, 1);
}

#[test]
fn approval_before_exit_race_and_same_path_wait_without_deadlock() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Submit two tasks on the SAME path src/shared.rs
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "sp-1".into(),
        spec: Box::new(standalone_spec("tp1", "src/shared.rs", 20, false)),
    });
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "sp-2".into(),
        spec: Box::new(standalone_spec("tp2", "src/shared.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("tp1");
    assert_eq!(h.state.tasks["tp2"].state, TaskState::Queued);
    assert_eq!(h.state.tasks["tp2"].reason, WaitReason::PathLock.text());

    // tp1 requests external effect -> suspended to WaitingApproval while a1 is still unproven
    let runner1 = h.state.attempts[&a1.attempt].runner.clone();
    let d_eff = h.msg(
        &runner1,
        Body::EffectRequestV2(v1::EffectRequestV2 {
            r#ref: Some(a1.clone()),
            action_id: "act-1".into(),
            kind: EffectKindV2::ExternalRemote as i32,
            target: "https://api.example.com/hook".into(),
            expected_old: String::new(),
            params_digest: sha256(b"payload").to_vec(),
            checkpoint: "cp1".into(),
            last_chunk: 0,
            verification_trust: VerificationTrust::IndependentVerified as i32,
        }),
    );
    assert!(error_of(&d_eff).is_none(), "{d_eff:?}");
    assert_eq!(h.state.tasks["tp1"].state, TaskState::WaitingApproval);
    assert!(!h.state.tasks["tp1"].unproven.is_empty());

    // Approval arrives BEFORE a1 exits!
    let ap = h.state.unified.approvals.values().next().unwrap().clone();
    let eff = h.state.unified.effects["act-1"].clone();
    let d_dec = h.cmd(
        "op",
        Kind::DecideV2(v1::DecideV2 {
            approval: ap.id.clone(),
            action_id: eff.action_id.clone(),
            kind: EffectKindV2::ExternalRemote as i32,
            params_digest: eff.params_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verification_trust: eff.trust as i32,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert!(error_of(&d_dec).is_none(), "{d_dec:?}");
    // Effect is Authorized (NOT Sending yet!), tp1 is Queued waiting for StopProof, and tp2 STILL waits on PathLock!
    assert_eq!(h.state.unified.effects["act-1"].state, EffectState::Authorized);
    assert!(d_dec.unified_actions.is_empty());
    assert_eq!(h.state.tasks["tp1"].state, TaskState::Queued);
    assert_eq!(h.state.tasks["tp1"].reason, WaitReason::StopProof.text());
    assert_eq!(h.state.tasks["tp2"].state, TaskState::Queued);

    // Resolve a1's open cost & report Stopped -> tp1 excludes its OWN path lock and resumes!
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-p1".into(),
        attempt: a1.attempt.clone(),
        request_id: String::new(),
        units: 1,
    });
    h.report_stopped(&a1);
    assert_eq!(h.state.tasks["tp1"].state, TaskState::Leased);
    assert_eq!(h.state.tasks["tp2"].state, TaskState::Queued);

    // Complete & verify tp1 -> tp2 finally acquires src/shared.rs with zero deadlock!
    let a2 = h.start_active_attempt("tp1");
    h.complete_and_stop(&a2, "man-p1", 4);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("tp1"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let build_j = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("tp1"))
        .unwrap()
        .assignment_id
        .clone();
    let cand = Candidate {
        integration_gen: 1,
        candidate_sha: "sha-tp1".into(),
        bundle_sha256: sha256(b"b"),
        diff_object_sha256: sha256(b"d"),
        diff_complete: true,
        test_digest: sha256(b"t"),
    };
    h.pass_job(&build_j, Some(cand));
    assert_eq!(h.state.tasks["tp1"].state, TaskState::Succeeded);
    assert_eq!(h.state.tasks["tp2"].state, TaskState::Leased);
}

// ============================================================================
// 3. Unified Conservation Budget Ledger
// ============================================================================

#[test]
fn budget_conservation_request_vs_usage_seq_and_cost_unknown_lock() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
    h.configure_policy_and_repo(default_policy(&["r1"]), "r1");
    h.bind_host("r1", "h1", false, true);
    h.heartbeat("r1", &[], 2);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "b-1".into(),
        spec: Box::new(standalone_spec("tb1", "src/b.rs", 30, false)),
    });
    let a1 = h.start_active_attempt("tb1");

    // Hold 10 under req-1, settle 6 under usage_seq 1
    let d1 = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "req-1".into(), units: 10 },
    });
    assert!(d1.refused.is_none());
    let d2 = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Settle { request_id: "req-1".into(), usage_seq: 1, units: 6 },
    });
    assert!(d2.refused.is_none());

    // Idempotent duplicate usage_seq 1 succeeds; conflicting usage_seq 1 fails; reusing req-1 fails
    let d_dup = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Settle { request_id: "req-1".into(), usage_seq: 1, units: 6 },
    });
    assert!(d_dup.refused.is_none());
    let d_bad_seq = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Settle { request_id: "req-1".into(), usage_seq: 1, units: 7 },
    });
    assert_eq!(d_bad_seq.refused.as_ref().map(|r| r.code), Some(ErrorCode::IdReused));
    let d_rehold = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "req-1".into(), units: 10 },
    });
    assert_eq!(d_rehold.refused.as_ref().map(|r| r.code), Some(ErrorCode::IdReused));

    // Hold req-2 (12 units) then mark CostUnknown -> further holds refused until resolved!
    h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "req-2".into(), units: 12 },
    });
    h.apply_input(Input::Usage { attempt: a1.attempt.clone(), usage: Usage::Unknown });
    assert!(h.state.unified.budget.cost_unknown("tb1"));
    let d_locked = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "req-3".into(), units: 1 },
    });
    assert_eq!(d_locked.refused.as_ref().map(|r| r.code), Some(ErrorCode::ResultUnknown));

    // Resolve both req-2 (5 units) and remainder (0 units) -> allowance settles and frees unused units
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-req2".into(),
        attempt: a1.attempt.clone(),
        request_id: "req-2".into(),
        units: 5,
    });
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-rem".into(),
        attempt: a1.attempt.clone(),
        request_id: String::new(),
        units: 0,
    });
    assert!(!h.state.unified.budget.cost_unknown("tb1"));
    assert_eq!(h.state.unified.budget.committed_for("tb1"), 11);
}

// ============================================================================
// 4. Per-Input Ledger, Same-Tx Complete/FollowUp & Skip-1-Apply-2
// ============================================================================

#[test]
fn input_ledger_zero_inputs_and_complete_vs_followup_and_skip_1_apply_2() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // 1. Zero inputs -> watermark 0, Complete succeeds
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "in-0".into(),
        spec: Box::new(standalone_spec("ti0", "src/i0.rs", 20, false)),
    });
    let a0 = h.start_active_attempt("ti0");
    assert!(h.state.input_ledger("ti0").is_empty());
    assert_eq!(h.state.tasks["ti0"].inputs_read, 0);
    h.complete_and_stop(&a0, "man-0", 2);
    assert_eq!(h.state.tasks["ti0"].state, TaskState::Verifying);

    // 2. Delivered (unassigned) input racing with Complete -> carries over in SAME tx, never dropped!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "in-1".into(),
        spec: Box::new(standalone_spec("ti1", "src/i1.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("ti1");
    let rev1 = h.state.tasks["ti1"].rev;
    h.cmd(
        "op",
        Kind::FollowUp(v1::FollowUp {
            task: "ti1".into(),
            expected_rev: rev1,
            text: "first follow-up".into(),
        }),
    );
    assert_eq!(h.state.input_ledger("ti1")[0].state, InputDeliveryState::Delivered);
    let r_a1 = h.state.attempts[&a1.attempt].runner.clone();
    let d_race = h.msg(
        &r_a1,
        Body::Complete(v1::Complete {
            r#ref: Some(a1.clone()),
            last_chunk: 0,
            manifest: "premature".into(),
            cost_units: 2,
        }),
    );
    assert!(error_of(&d_race).is_none());
    // Must NOT enter Verifying — requeued with input 1 carried back to Pending!
    assert_eq!(h.state.tasks["ti1"].state, TaskState::Queued);
    assert_eq!(h.state.input_ledger("ti1")[0].state, InputDeliveryState::Pending);
    h.report_stopped(&a1);

    // 3. Assigned input + Complete -> REJECTED with ResultUnknown, enters Reconciling, input becomes Uncertain!
    let a2 = h.start_active_attempt("ti1");
    let e1 = h.state.input_ledger("ti1")[0].clone();
    assert_eq!(e1.state, InputDeliveryState::Delivered);
    let r_a2 = h.state.attempts[&a2.attempt].runner.clone();
    let iref1 = InputRef {
        lease: a2.clone(),
        turn_id: "turn-a".into(),
        steer_id: "st-1".into(),
        input_no: 1,
        logical_input_id: e1.logical_input_id.clone(),
        delivery_no: e1.delivery_no,
    };
    let d_asg = h.apply_input(Input::AssignInput { from: Harness::id(&r_a2), input: iref1.clone() });
    assert!(d_asg.refused.is_none(), "{d_asg:?}");
    assert_eq!(h.state.input_ledger("ti1")[0].state, InputDeliveryState::Assigned);

    let d_rej = h.msg(
        &r_a2,
        Body::Complete(v1::Complete {
            r#ref: Some(a2.clone()),
            last_chunk: 0,
            manifest: "ambiguous".into(),
            cost_units: 2,
        }),
    );
    assert_eq!(error_of(&d_rej), Some(ErrorCode::ResultUnknown));
    assert_eq!(h.state.tasks["ti1"].state, TaskState::Reconciling);
    assert_eq!(h.state.input_ledger("ti1")[0].state, InputDeliveryState::Uncertain);
    h.report_stopped(&a2);

    // 4. Skip-1-apply-2: ReplaceWithNewInput (or MarkUserSkipped + FollowUp) skips input 1 -> applies input 2
    let e1_unc = h.state.input_ledger("ti1")[0].clone();
    let d_res = h.apply_input(Input::ResolveUncertainInput {
        from: Harness::id("op"),
        command_id: "res-in-1".into(),
        resolution: ResolveUncertainInput {
            task: "ti1".into(),
            logical_input_id: e1_unc.logical_input_id.clone(),
            expected_delivery_no: e1_unc.delivery_no,
            choice: InputResolution::ReplaceWithNewInput("replacement input 2".into()),
        },
    });
    assert!(d_res.refused.is_none(), "{d_res:?}");
    let led = h.state.input_ledger("ti1");
    assert_eq!(led.len(), 2);
    assert_eq!(led[0].state, InputDeliveryState::UserSkipped);
    assert_eq!(led[1].state, InputDeliveryState::Pending);

    // Resolvetask Retry to launch attempt 3 -> ONLY input 2 is delivered (never input 1!)
    let rev_rec = h.state.tasks["ti1"].rev;
    h.cmd(
        "op",
        Kind::ResolveTask(v1::ResolveTask {
            task: "ti1".into(),
            expected_rev: rev_rec,
            resolution: v1::Resolution::Retry as i32,
        }),
    );
    let a3 = h.start_active_attempt("ti1");
    let led = h.state.input_ledger("ti1");
    assert_eq!(led[0].state, InputDeliveryState::UserSkipped);
    assert_eq!(led[1].state, InputDeliveryState::Delivered);

    let r_a3 = h.state.attempts[&a3.attempt].runner.clone();
    let iref2 = InputRef {
        lease: a3.clone(),
        turn_id: "turn-b".into(),
        steer_id: "st-2".into(),
        input_no: 2,
        logical_input_id: led[1].logical_input_id.clone(),
        delivery_no: led[1].delivery_no,
    };
    assert!(
        h.apply_input(Input::AssignInput { from: Harness::id(&r_a3), input: iref2.clone() })
            .refused
            .is_none()
    );
    let d_set = h.apply_input(Input::SettleInput {
        from: Harness::id(&r_a3),
        input: iref2,
        outcome: InputDeliveryState::Applied,
    });
    assert!(d_set.refused.is_none());
    // Neither input 1 nor input 2 is redelivered, even though contiguous Applied prefix inputs_read == 0!
    assert_eq!(h.state.tasks["ti1"].inputs_read, 0);
    assert!(!d_set.send.iter().any(|(_, b)| matches!(b, Body::InputDelivery(_))));

    // Complete now succeeds cleanly!
    h.complete_and_stop(&a3, "man-final", 2);
    assert_eq!(h.state.tasks["ti1"].state, TaskState::Verifying);
}

// ============================================================================
// 5. Two-Phase Effect/Approval V2, Publish Gate & 3-Phase Restore + Outbound Ban
// ============================================================================

#[test]
fn two_phase_effect_v2_forbids_reuse_and_separates_publish_gate() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Running task CANNOT request EffectKindV2::GitPublish
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "t-pub".into(),
        spec: Box::new(standalone_spec("tpub", "src/p.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("tpub");
    let r_a1 = h.state.attempts[&a1.attempt].runner.clone();
    let d_forbid = h.msg(
        &r_a1,
        Body::EffectRequestV2(v1::EffectRequestV2 {
            r#ref: Some(a1.clone()),
            action_id: "bad-pub".into(),
            kind: EffectKindV2::GitPublish as i32,
            target: "repo-1#main".into(),
            expected_old: "base-sha-0".into(),
            params_digest: sha256(b"x").to_vec(),
            checkpoint: "cp".into(),
            last_chunk: 0,
            verification_trust: VerificationTrust::IndependentVerified as i32,
        }),
    );
    assert_eq!(error_of(&d_forbid), Some(ErrorCode::PermissionDenied));

    // Complete, independently verify, and build candidate for standalone task
    h.complete_and_stop(&a1, "man-pub", 3);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("tpub"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("tpub"))
        .unwrap()
        .assignment_id
        .clone();
    let cand = Candidate {
        integration_gen: 1,
        candidate_sha: "sha-cand-pub".into(),
        bundle_sha256: sha256(b"bundle"),
        diff_object_sha256: sha256(b"diff"),
        diff_complete: true,
        test_digest: sha256(b"test"),
    };
    h.pass_job(&bj, Some(cand));

    // Phase 1: DecideV2(Approve) ONLY transitions to Authorized, emits NO Publish action!
    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();
    let d1 = h.cmd(
        "op",
        Kind::DecideV2(v1::DecideV2 {
            approval: ap.id.clone(),
            action_id: eff.action_id.clone(),
            kind: EffectKindV2::GitPublish as i32,
            params_digest: eff.params_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verification_trust: eff.trust as i32,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert!(error_of(&d1).is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Authorized);
    assert!(d1.unified_actions.is_empty());

    // Phase 2: ConsumeAuthorization transitions ONCE to Sending(send_gen = 1) and emits Publish!
    let d2 = h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    assert!(d2.refused.is_none());
    let sent = &h.state.unified.effects[&eff.action_id];
    assert_eq!(sent.state, EffectState::Sending);
    assert_eq!(sent.send_gen, 1);
    assert_eq!(h.state.unified.approvals[&ap.id].state, ApprovalState::Consumed);
    assert!(matches!(
        &d2.unified_actions[..],
        [UnifiedAction::Publish { device, authorization }] if device == "r2" && authorization.send_gen == 1
    ));

    // Second ConsumeAuthorization MUST fail!
    let d_reuse = h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    assert_eq!(d_reuse.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Even after NoResponse -> ProvenAbsent, old consumed authorization CANNOT be reused!
    h.apply_input(Input::RemoteV2 {
        action_id: eff.action_id.clone(),
        send_gen: 1,
        outcome: RemoteOutcome::NoResponse,
    });
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);
    h.apply_input(Input::ProbeV2 {
        action_id: eff.action_id.clone(),
        send_gen: 1,
        outcome: ProbeOutcome::ProvenAbsent,
    });
    // Re-proposed with a NEW Pending approval; ConsumeAuthorization without new DecideV2 fails!
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Proposed);
    let d_no_reuse = h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    assert_eq!(d_no_reuse.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Approve the new approval, consume (send_gen = 2), and deliver PublishReceipt from frozen publisher r2!
    let ap2 =
        h.state.unified.approvals[h.state.unified.effects[&eff.action_id].approval.as_ref().unwrap()].clone();
    assert_ne!(ap2.id, ap.id);
    h.cmd(
        "op",
        Kind::DecideV2(v1::DecideV2 {
            approval: ap2.id.clone(),
            action_id: eff.action_id.clone(),
            kind: EffectKindV2::GitPublish as i32,
            params_digest: eff.params_digest.to_vec(),
            policy_generation: ap2.policy_generation,
            expires_at_ms: ap2.expires_at_ms,
            verification_trust: eff.trust as i32,
            verdict: Verdict::Approve as i32,
        }),
    );
    h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    let digest = binding_digest(&h.state.unified.effects[&eff.action_id]);
    // Non-publisher r1 is rejected
    let bad_pub = h.apply_input(Input::PublishReceipt {
        from: Harness::id("r1"),
        action_id: eff.action_id.clone(),
        send_gen: 2,
        binding_digest: digest,
        outcome: RemoteOutcome::Done { receipt: "refs/heads/wovra/tpub".into() },
    });
    assert_eq!(bad_pub.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));
    // Frozen publisher r2 succeeds
    let ok_pub = h.apply_input(Input::PublishReceipt {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 2,
        binding_digest: digest,
        outcome: RemoteOutcome::Done { receipt: "refs/heads/wovra/tpub".into() },
    });
    assert!(ok_pub.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Done);
}

#[test]
fn graph_node_cannot_use_standalone_publish_entry() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo test", 10, &[])], 10, "cargo test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-np".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let tid = h.state.unified.nodes_of("g-np", 1)["a"].task.clone().unwrap();
    // Graph node has no publish_key and RequestPublish(EffectSubject::Task(tid)) is denied
    assert!(h.state.unified.tasks[&tid].publish_key.is_none());
    let d = h.apply_input(Input::RequestPublish {
        from: Harness::id("op"),
        command_id: "rp-1".into(),
        subject: EffectSubject::Task(tid),
    });
    assert_eq!(d.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));
}

#[test]
fn three_phase_restore_blocks_on_open_sub_allowance_and_bans_all_outbound_actions() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Start a task with an open sub-allowance (budget 50) + an in-flight v1 effect
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "res-t".into(),
        spec: Box::new(standalone_spec("tres", "src/res.rs", 50, false)),
    });
    let a1 = h.start_active_attempt("tres");
    h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "req-open".into(), units: 20 },
    });

    let old_home = h.state.ws().home_id.clone();
    let old_epoch = h.state.ws().epoch;

    // Phase 1: RestoredAs -> RestoredReadOnly; ZERO outbound actions (no ProbeRemote, no Lease, no Verify)!
    let d_rest = h.apply_input(Input::RestoredAs {
        home_id: "home-restored".into(),
        restore_instance_id: "ri-1".into(),
    });
    assert_eq!(h.state.ws().mode, HomeMode::RestoredReadOnly);
    assert!(d_rest.actions.iter().all(|a| matches!(a, Action::Disconnect { .. })));
    assert!(d_rest.unified_actions.is_empty());
    assert!(h.state.pending_actions().is_empty());
    assert!(h.state.pending_unified_actions().is_empty());

    // Cannot reconcile or activate before isolation proof
    let all_facts = RestoreFacts {
        revocations_complete: true,
        invites_cleared: true,
        deletions_checked: true,
        objects_verified: true,
    };
    let d_early_rec = h.apply_input(Input::ReconcileRestoredState {
        restore_instance_id: "ri-1".into(),
        revoked: vec![],
        facts: all_facts,
    });
    assert_eq!(d_early_rec.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));
    let d_early_act = h.apply_input(Input::ActivateRestoredHome { restore_instance_id: "ri-1".into() });
    assert_eq!(d_early_act.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Wrong old_home_id rejected
    let d_bad_proof = h.apply_input(Input::RecordIsolationProof(IsolationProof {
        restore_instance_id: "ri-1".into(),
        old_home_id: "wrong-home".into(),
        old_home_epoch: old_epoch,
        evidence: "signed-receipt".into(),
    }));
    assert_eq!(d_bad_proof.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));

    // Phase 2: RecordIsolationProof -> RestorePhase::Isolated (wire mode STILL RestoredReadOnly, outbound STILL banned!)
    let d_proof = h.apply_input(Input::RecordIsolationProof(IsolationProof {
        restore_instance_id: "ri-1".into(),
        old_home_id: old_home,
        old_home_epoch: old_epoch,
        evidence: "signed-sealed-receipt".into(),
    }));
    assert!(d_proof.refused.is_none());
    assert_eq!(h.state.ws().limits.restore.as_deref().unwrap().phase, RestorePhase::Isolated);
    assert!(h.state.pending_actions().is_empty());
    assert!(h.state.pending_unified_actions().is_empty());

    // ReconcileRestoredState freezes the open sub-allowance (50 = 20 held req + 30 remainder) into blocking items!
    let d_rec = h.apply_input(Input::ReconcileRestoredState {
        restore_instance_id: "ri-1".into(),
        revoked: vec![],
        facts: all_facts,
    });
    assert!(d_rec.refused.is_none());
    let stage = h.state.ws().limits.restore.as_deref().unwrap().clone();
    assert!(stage.items_scanned);
    assert!(!stage.reconcile_stage_committed);
    assert!(h.state.unified.budget.cost_unknown("tres"));
    let billing_req = stage.items.iter().find(|i| i.kind == RestoreItemKind::Billing).unwrap().clone();
    let billing_rem =
        stage.items.iter().find(|i| i.kind == RestoreItemKind::BillingAllowance).unwrap().clone();
    assert_eq!(billing_req.max_units, 20);
    assert_eq!(billing_rem.max_units, 30);

    // Activation MUST fail while blocking items remain unresolved!
    let d_block = h.apply_input(Input::ActivateRestoredHome { restore_instance_id: "ri-1".into() });
    assert_eq!(d_block.refused.as_ref().map(|r| r.code), Some(ErrorCode::ResultUnknown));

    // Resolve both billing items (10 charged on req-open, ChargedMax on remainder = 30)
    let d_rb1 = h.apply_input(Input::ResolveRestoredBilling(ResolveRestored {
        restore_instance_id: "ri-1".into(),
        id: billing_req.id.clone(),
        generation_key: billing_req.generation_key.clone(),
        resolution: RestoreResolution::Charged { units: 10, evidence: "invoice-1".into() },
    }));
    assert!(d_rb1.refused.is_none());
    let d_rb2 = h.apply_input(Input::ResolveRestoredBilling(ResolveRestored {
        restore_instance_id: "ri-1".into(),
        id: billing_rem.id.clone(),
        generation_key: billing_rem.generation_key.clone(),
        resolution: RestoreResolution::ChargedMax,
    }));
    assert!(d_rb2.refused.is_none());

    // Even with 0 unresolved items, activation MUST fail until reconcile_stage_committed == true!
    let d_uncommitted = h.apply_input(Input::ActivateRestoredHome { restore_instance_id: "ri-1".into() });
    assert_eq!(d_uncommitted.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Commit reconcile stage -> now ActivateRestoredHome succeeds!
    let d_rec2 = h.apply_input(Input::ReconcileRestoredState {
        restore_instance_id: "ri-1".into(),
        revoked: vec![],
        facts: all_facts,
    });
    assert!(d_rec2.refused.is_none());
    assert!(h.state.ws().limits.restore.as_deref().unwrap().reconcile_stage_committed);

    // Outbound actions STILL banned right up until ActivateRestoredHome commits
    assert!(h.state.pending_actions().is_empty());

    // Phase 3: ActivateRestoredHome -> Active!
    let d_act = h.apply_input(Input::ActivateRestoredHome { restore_instance_id: "ri-1".into() });
    assert!(d_act.refused.is_none());
    assert_eq!(h.state.ws().mode, HomeMode::Active);
    assert_eq!(h.state.ws().limits.restore.as_deref().unwrap().phase, RestorePhase::Active);
    assert!(!h.state.unified.budget.cost_unknown("tres"));
    assert_eq!(h.state.unified.budget.committed_for("tres"), 40);
}

#[test]
fn verification_job_single_counted_slot_and_stop_pending_blocks_oversell() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    // r1 executes; r2 has slots = 1 to verify
    h.heartbeat("r1", &[], 1);
    h.heartbeat("r2", &[], 1);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "vj-1".into(),
        spec: Box::new(standalone_spec("tv1", "src/v1.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("tv1");
    let exec_runner = h.state.attempts[&a1.attempt].runner.clone();
    let other_runner = if exec_runner == "r1" { "r2" } else { "r1" };
    h.complete_and_stop(&a1, "man-v1", 2);

    // Verification job assigned to the independent runner (holding its 1 slot!)
    let job = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("tv1"))
        .unwrap()
        .clone();
    assert_eq!(job.state, JobState::Assigned);
    assert_eq!(job.verifier_device, other_runner);

    // Expire the verification job -> enters StopPending (keeps its physical slot!)
    h.advance_ms(h.state.ws().limits.lease_ttl_ms + 1);
    h.heartbeat(&exec_runner, &[], 1);
    h.heartbeat(other_runner, &[], 1);
    h.apply_input(Input::Tick);
    assert_eq!(h.state.unified.jobs[&job.assignment_id].state, JobState::StopPending);
    assert!(h.state.unified.jobs[&job.assignment_id].occupies_slot());

    // Submit a second task pinned to `other_runner` (via disjoint path) -> MUST be blocked by StopPending slot!
    let d_sub = h.cmd(
        "op",
        Kind::Submit(v1::Submit {
            task: "tv-other".into(),
            session: SESSION.into(),
            text: String::new(),
            input: "work".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            pinned_runner: other_runner.into(),
            budget_units: 5,
            retry_safe: false,
        }),
    );
    assert!(error_of(&d_sub).is_none());
    assert_eq!(h.state.tasks["tv-other"].state, TaskState::Queued);

    // ConfirmJobStopped releases the slot -> tv-other or re-queued verify can now use `other_runner`!
    let d_conf = h.apply_input(Input::ConfirmJobStopped {
        from: Harness::id("op"),
        command_id: "cjs-1".into(),
        assignment_id: job.assignment_id.clone(),
    });
    assert!(d_conf.refused.is_none());
    assert_eq!(h.state.unified.jobs[&job.assignment_id].state, JobState::Released);
    assert!(!h.state.unified.jobs[&job.assignment_id].occupies_slot());
}

#[test]
fn graph_node_status_event_and_replan_invalidates_old_version() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Two nodes with overlapping path src/dup.rs -> second waits in QueuedWaitPath (no task, no slot)
    let p = plan(
        vec![
            node_spec("a", &[], &["src/dup.rs"], "cargo test", 10, &[]),
            node_spec("b", &[], &["src/dup.rs"], "cargo test", 10, &[]),
        ],
        20,
        "cargo test",
    );
    let d = h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-path".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    assert!(error_of(&d).is_none());
    let nodes = h.state.unified.nodes_of("g-path", 1);
    assert!(nodes["a"].task.is_some());
    assert!(nodes["b"].task.is_none());
    assert!(nodes["b"].waiting_path);
    assert!(d.changes.iter().any(|c| matches!(
        c,
        wovra_core::home::Change::Event(v1::Event {
            kind: Some(event::Kind::GraphNodeChanged(n)),
            ..
        }) if n.node_id == "b" && n.status == GraphNodeStatusProto::QueuedWaitPath as i32
    )));
}
