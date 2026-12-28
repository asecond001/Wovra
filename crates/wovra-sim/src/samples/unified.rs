//! Samples of the unified core (ADR-002 §1): graphs, shared memory, lead outcomes, the input
//! ledger and version 2 effects.

use super::lease;
use crate::WS;
use wovra_protocol::{
    envelope, freeze_command, freeze_lead_outcome, raw_bytes, sha256,
    v1::{
        self, Envelope, Verdict, VerificationTrust, command::Kind, envelope::Body, event, lead_outcome,
        write_policy::Policy,
    },
};

const EXPIRES: u64 = 1_790_000_900_000;

fn digest(of: &str) -> Vec<u8> {
    sha256(of.as_bytes()).to_vec()
}

fn policy(p: Policy) -> Option<v1::WritePolicy> {
    Some(v1::WritePolicy { policy: Some(p) })
}

fn plan() -> v1::GraphPlan {
    let node = |id: &str, title: &str, deps: &[&str], kind, policy, result| v1::GraphNodeSpec {
        node_id: id.into(),
        title: title.into(),
        goal: "只修改接口层".into(),
        non_goals: vec!["no new dependency".into()],
        deps: deps.iter().map(|d| (*d).into()).collect(),
        task_kind: kind as i32,
        write_policy: policy,
        result_kind: result as i32,
        verify_cmd: "cargo test".into(),
        budget_units: 5,
        engine: "codex".into(),
        model: String::new(),
        needs: vec!["linux".into()],
    };
    let write = |path: &str| {
        policy(Policy::WriteSubset(v1::WriteSubset {
            allowed_paths: vec![path.into()],
            allowed_read_paths: vec![],
        }))
    };
    use v1::{ResultKind as R, TaskKind as K};
    v1::GraphPlan {
        title: "Split the parser".into(),
        goal: "Two crates, same behaviour".into(),
        base: "b1".into(),
        target_branch: "main".into(),
        budget_units: 20,
        max_depth: 4,
        max_concurrency: 2,
        combo_test_cmd: "cargo test --workspace".into(),
        nodes: vec![
            node("api", "API", &[], K::CodeEdit, write("src/api.rs"), R::GitArtifact),
            node("impl", "实现", &["api"], K::CodeEdit, write("src/impl.rs"), R::GitArtifact),
            node(
                "check",
                "Look for gaps",
                &["api", "impl"],
                K::BuildCandidate,
                policy(Policy::DenyAll(v1::DenyAll {})),
                R::CandidateBuildArtifact,
            ),
        ],
    }
}

fn binding() -> Option<v1::LeadOutcomeBinding> {
    Some(v1::LeadOutcomeBinding { r#ref: lease(), turn_id: "turn-1".into(), task_rev: 4 })
}

fn project() -> Option<v1::MemoryScopeRef> {
    Some(v1::MemoryScopeRef {
        scope: v1::MemoryScopeProto::Project as i32,
        project_id: "p1".into(),
        task: String::new(),
    })
}

fn user() -> Option<v1::MemoryScopeRef> {
    Some(v1::MemoryScopeRef { scope: v1::MemoryScopeProto::User as i32, ..Default::default() })
}

fn effect() -> v1::EffectRequestV2 {
    v1::EffectRequestV2 {
        r#ref: lease(),
        action_id: "t9/publish".into(),
        kind: v1::EffectKindV2::GitPublish as i32,
        target: "refs/heads/main".into(),
        expected_old: "abc".into(),
        params_digest: digest("params"),
        verification_trust: VerificationTrust::IndependentVerified as i32,
        checkpoint: "ck1".into(),
        last_chunk: 7,
        ..Default::default()
    }
}

fn commands() -> Vec<(&'static str, Kind)> {
    vec![
        (
            "CreateGraph",
            Kind::CreateGraph(v1::CreateGraph {
                graph_id: "g1".into(),
                session: "s1".into(),
                plan: Some(plan()),
            }),
        ),
        (
            "DecideGraphPlan",
            Kind::DecideGraphPlan(v1::DecideGraphPlan {
                graph_id: "g1".into(),
                graph_version: 1,
                plan_digest: digest("plan"),
                policy_generation: 3,
                expires_at_ms: EXPIRES,
                verdict: Verdict::Approve as i32,
            }),
        ),
        (
            "CancelGraph",
            Kind::CancelGraph(v1::CancelGraph {
                graph_id: "g1".into(),
                expected_rev: 4,
                create_command: String::new(),
            }),
        ),
        (
            "TriggerReplan",
            Kind::TriggerReplan(v1::TriggerReplan {
                graph_id: "g1".into(),
                graph_version: 1,
                expected_rev: 4,
                reason: "node impl failed twice".into(),
            }),
        ),
        (
            "ProposeMemory",
            Kind::ProposeMemory(v1::ProposeMemory {
                proposal_id: "mp1".into(),
                scope: project(),
                title: "Test command".into(),
                content: "用 cargo test 运行测试".into(),
                source: v1::MemorySourceProto::RepoFile as i32,
                allowed_models: vec!["model-a".into()],
                expires_at_ms: EXPIRES,
            }),
        ),
        (
            "DecideMemoryProposal",
            Kind::DecideMemoryProposal(v1::DecideMemoryProposal {
                proposal_id: "mp1".into(),
                expected_version: 1,
                content_digest: digest("memory"),
                verdict: Verdict::Approve as i32,
            }),
        ),
        (
            "DeleteMemory",
            Kind::DeleteMemory(v1::DeleteMemory {
                memory_id: "m1".into(),
                scope: user(),
                expected_version: 2,
            }),
        ),
        (
            "DecideV2",
            Kind::DecideV2(v1::DecideV2 {
                approval: "ap/2.1".into(),
                action_id: "t9/publish".into(),
                kind: v1::EffectKindV2::GitPublish as i32,
                params_digest: digest("params"),
                policy_generation: 3,
                expires_at_ms: EXPIRES,
                verification_trust: VerificationTrust::SelfVerifiedSingleHost as i32,
                verdict: Verdict::Approve as i32,
            }),
        ),
        (
            "ResolveGraphConflict",
            Kind::ResolveGraphConflict(v1::ResolveGraphConflict {
                graph_id: "g1".into(),
                graph_version: 1,
                expected_rev: 9,
                resolution: v1::GraphConflictResolution::RetryIntegration as i32,
            }),
        ),
        (
            "ResolveEffectV2",
            Kind::ResolveEffectV2(v1::ResolveEffectV2 {
                action_id: "t9/publish".into(),
                send_gen: 1,
                happened: true,
                receipt: "main is at def".into(),
            }),
        ),
    ]
}

fn events() -> Vec<(&'static str, &'static str, event::Kind)> {
    let trust = VerificationTrust::IndependentVerified as i32;
    vec![
        (
            "GraphChanged",
            "graph:s1",
            event::Kind::GraphChanged(v1::GraphChanged {
                graph_id: "g1".into(),
                session: "s1".into(),
                graph_version: 1,
                rev: 4,
                status: v1::GraphStatusProto::Running as i32,
                title: "Split the parser".into(),
                plan_digest: digest("plan"),
                verification_trust: 0,
                reason: String::new(),
            }),
        ),
        (
            "GraphNodeChanged",
            "graph:s1",
            event::Kind::GraphNodeChanged(v1::GraphNodeChanged {
                graph_id: "g1".into(),
                graph_version: 1,
                node_id: "impl".into(),
                rev: 5,
                status: v1::GraphNodeStatusProto::Succeeded as i32,
                execution_generation: 1,
                task: "t9".into(),
                title: "实现".into(),
                deps: vec!["api".into()],
                task_kind: v1::TaskKind::CodeEdit as i32,
                verification_trust: trust,
                reason: String::new(),
            }),
        ),
        (
            "GraphNodeDeleted",
            "graph:s1",
            event::Kind::GraphNodeDeleted(v1::GraphNodeDeleted {
                graph_id: "g1".into(),
                graph_version: 1,
                node_id: "check".into(),
                rev: 6,
            }),
        ),
        (
            "MemoryChanged",
            "memory:project:p1",
            event::Kind::MemoryChanged(Box::new(v1::MemoryChanged {
                memory_id: "m1".into(),
                scope: project(),
                version: 1,
                deleted: false,
                title: "Test command".into(),
                content: "用 cargo test 运行测试".into(),
                content_digest: digest("memory"),
                source: v1::MemorySourceProto::RepoFile as i32,
                allowed_models: vec!["model-a".into()],
                expires_at_ms: 0,
            })),
        ),
        (
            "MemoryDeleted",
            "memory:user",
            event::Kind::MemoryChanged(Box::new(v1::MemoryChanged {
                memory_id: "m2".into(),
                scope: user(),
                version: 3,
                deleted: true,
                ..Default::default()
            })),
        ),
        (
            "MemoryProposalChanged",
            "memory:project:p1",
            event::Kind::MemoryProposalChanged(Box::new(v1::MemoryProposalChanged {
                proposal_id: "mp1".into(),
                scope: project(),
                version: 1,
                status: v1::MemoryProposalStatusProto::Pending as i32,
                title: "Test command".into(),
                content: "用 cargo test 运行测试".into(),
                content_digest: digest("memory"),
                source: v1::MemorySourceProto::RepoFile as i32,
                allowed_models: vec![],
                expires_at_ms: EXPIRES,
                linked_memory_id: String::new(),
            })),
        ),
        (
            "LeadOutcome",
            "session:s1",
            event::Kind::LeadOutcome(Box::new(v1::LeadOutcomeEvent {
                binding: binding(),
                outcome: Some(v1::LeadOutcome {
                    outcome: Some(lead_outcome::Outcome::AskUser(v1::AskUser {
                        question: "Which branch?".into(),
                        options: vec!["main".into(), "dev".into()],
                    })),
                }),
            })),
        ),
        (
            "InputAssigned",
            "session:s1",
            event::Kind::InputAssigned(v1::InputAssigned {
                task: "t9".into(),
                input_no: 2,
                attempt_id: "a3".into(),
                turn_id: "turn-1".into(),
                logical_input_id: "t9/in/2".into(),
                steer_id: "steer-1".into(),
            }),
        ),
        (
            "InputSettled",
            "session:s1",
            event::Kind::InputSettled(v1::InputSettled {
                task: "t9".into(),
                input_no: 2,
                logical_input_id: "t9/in/2".into(),
                state: v1::InputSettlementStateProto::Uncertain as i32,
                attempt_id: "a3".into(),
                reason: "engine stopped before it answered".into(),
            }),
        ),
        (
            "EffectV2Changed",
            "approvals:s1",
            event::Kind::EffectV2Changed(v1::EffectV2Changed {
                action_id: "t9/publish".into(),
                task: "t9".into(),
                kind: v1::EffectKindV2::GitPublish as i32,
                state: v1::EffectState::Done as i32,
                send_gen: 1,
                receipt: "main is at def".into(),
            }),
        ),
        (
            "ApprovalV2Changed",
            "approvals:s1",
            event::Kind::ApprovalV2Changed(Box::new(v1::ApprovalV2Changed {
                approval: "ap/2.1".into(),
                action_id: "t9/publish".into(),
                task: String::new(),
                graph_id: "g1".into(),
                graph_version: 1,
                state: v1::ApprovalState::Pending as i32,
                kind: v1::EffectKindV2::GitPublish as i32,
                target: "refs/heads/main".into(),
                expected_old: "abc".into(),
                params_digest: digest("params"),
                policy_generation: 3,
                expires_at_ms: EXPIRES,
                verification_trust: trust,
            })),
        ),
    ]
}

fn event(feed: &str, kind: event::Kind) -> Body {
    Body::Event(v1::Event { feed: feed.into(), generation: 2, seq: 90, cause: "c7".into(), kind: Some(kind) })
}

pub(super) fn bodies() -> Vec<(&'static str, Body, Option<Kind>)> {
    let outcome = v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::ProposeGraph(v1::ProposeGraph {
            graph_id: "g1".into(),
            plan: Some(plan()),
        })),
    };
    let mut out = vec![];
    for (i, (name, kind)) in commands().into_iter().enumerate() {
        let frame = freeze_command(format!("c{}", 40 + i), kind.clone()).expect("sample command is valid");
        out.push((name, Body::Command(frame), Some(kind)));
    }
    out.extend(events().into_iter().map(|(name, feed, kind)| (name, event(feed, kind), None)));
    out.push(("EffectRequestV2", Body::EffectRequestV2(effect()), None));
    let report = v1::LeadOutcomeReport {
        binding: binding(),
        payload: freeze_lead_outcome(&outcome).expect("sample outcome is valid"),
    };
    out.push(("LeadOutcomeReport", Body::LeadOutcomeReport(report), None));
    out
}

/// Name, frame and reason of messages that must be refused.
pub(super) fn invalid() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let raw = |body| raw_bytes(&envelope(WS, "bad", body));
    let outcome =
        |payload| raw(Body::LeadOutcomeReport(v1::LeadOutcomeReport { binding: binding(), payload }));
    let answer = v1::LeadOutcome {
        outcome: Some(lead_outcome::Outcome::DirectReply(v1::DirectReply { text: "done".into() })),
    };
    let mut extended = freeze_lead_outcome(&answer).expect("sample outcome is valid");
    extended.extend([0xe0, 0x03, 0x01]);
    let subscribe = |feed: &str| {
        raw(Body::Subscribe(v1::Subscribe { feed: feed.into(), subscription: 1, ..Default::default() }))
    };
    let forgotten = |body| raw_bytes(&Envelope { required_features: vec![], ..envelope(WS, "bad", body) });
    let filed = |feed: &str, name: &str| {
        let kind = events().into_iter().find(|e| e.0 == name).expect("sample exists").2;
        raw(event(feed, kind))
    };
    vec![
        (
            "effect v2 without its feature",
            forgotten(Body::EffectRequestV2(effect())),
            "missing required_features",
        ),
        (
            "graph event without its feature",
            forgotten(event("graph:s1", events().remove(0).2)),
            "missing required_features",
        ),
        (
            "publish without precondition",
            raw(Body::EffectRequestV2(v1::EffectRequestV2 { expected_old: String::new(), ..effect() })),
            "missing expected_old",
        ),
        ("lead outcome with an unknown field", outcome(extended), "not canonical"),
        ("lead outcome over the limit", outcome(vec![0; 256 * 1024 + 1]), "too large"),
        ("feed of private memory", subscribe("memory:private"), "invalid feed"),
        ("feed of a buddy's private memory", subscribe("memory:buddy_private:b1"), "invalid feed"),
        ("project memory in the user's feed", filed("memory:user", "MemoryChanged"), "wrong feed"),
        ("graph in another session's feed", filed("graph:s2", "GraphChanged"), "wrong feed"),
        ("approval in the feed of all approvals", filed("approvals", "ApprovalV2Changed"), "wrong feed"),
    ]
}
