//! The additive schema of the unified core (ADR-002 §1): what it requires, and what it refuses.

use serde::Deserialize;
use std::collections::BTreeSet;
use wovra_protocol::{
    CLIENT_ENABLED_FEATURES, DEFAULT_MAX_FRAME, FEATURE_COMPACTED_BATCH, FEATURE_EFFECT_V2,
    FEATURE_INPUT_LEDGER_V1, FEATURE_LEAD_OUTCOME_V1, FEATURE_MEMORY_SYNC_V1, FEATURE_UNIFIED_GRAPH_V1,
    FEATURE_VERIFICATION_JOB_V2, HOME_ENABLED_FEATURES, KNOWN_FEATURES, MAX_GRAPH_DEPTH, MAX_GRAPH_NODES,
    MAX_LEAD_OUTCOME_BYTES, ProtocolError, RUNNER_ENABLED_FEATURES, check_negotiated, command_feature,
    decode, encode, freeze_command, freeze_lead_outcome, item_key, negotiated_features, raw_bytes,
    require_feature, thaw_command, thaw_lead_outcome,
    v1::{self, command::Kind, envelope::Body, event, lead_outcome::Outcome, write_policy::Policy},
};

#[derive(Deserialize)]
struct Sample {
    name: String,
    envelope: v1::Envelope,
}

fn sample(name: &str) -> v1::Envelope {
    include_str!("../samples/v1/messages.jsonl")
        .lines()
        .map(|l| serde_json::from_str::<Sample>(l).unwrap())
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no sample {name}"))
        .envelope
}

fn command(name: &str) -> Kind {
    let Some(Body::Command(f)) = sample(name).body else { panic!("{name}") };
    thaw_command(&f.payload).unwrap()
}

fn event_of(name: &str) -> v1::Event {
    let Some(Body::Event(e)) = sample(name).body else { panic!("{name}") };
    e
}

fn plan() -> v1::GraphPlan {
    let Kind::CreateGraph(m) = command("CreateGraph") else { panic!() };
    m.plan.unwrap()
}

/// Whether Home would take a graph with the plan after `change`.
fn accepts(change: impl FnOnce(&mut v1::GraphPlan)) -> bool {
    let mut plan = plan();
    change(&mut plan);
    let create = v1::CreateGraph { graph_id: "g1".into(), session: "s1".into(), plan: Some(plan) };
    freeze_command("c1", Kind::CreateGraph(create)).is_ok()
}

fn refused(kind: Kind) -> bool {
    freeze_command("c1", kind).is_err()
}

const NEW_COMMANDS: [(&str, &str); 10] = [
    ("CreateGraph", FEATURE_UNIFIED_GRAPH_V1),
    ("DecideGraphPlan", FEATURE_UNIFIED_GRAPH_V1),
    ("CancelGraph", FEATURE_UNIFIED_GRAPH_V1),
    ("TriggerReplan", FEATURE_UNIFIED_GRAPH_V1),
    ("ProposeMemory", FEATURE_MEMORY_SYNC_V1),
    ("DecideMemoryProposal", FEATURE_MEMORY_SYNC_V1),
    ("DeleteMemory", FEATURE_MEMORY_SYNC_V1),
    ("DecideV2", FEATURE_EFFECT_V2),
    ("ResolveGraphConflict", FEATURE_EFFECT_V2),
    ("ResolveEffectV2", FEATURE_EFFECT_V2),
];

const NEW_BODIES: [(&str, &str); 13] = [
    ("GraphChanged", FEATURE_UNIFIED_GRAPH_V1),
    ("GraphNodeChanged", FEATURE_UNIFIED_GRAPH_V1),
    ("GraphNodeDeleted", FEATURE_UNIFIED_GRAPH_V1),
    ("MemoryChanged", FEATURE_MEMORY_SYNC_V1),
    ("MemoryDeleted", FEATURE_MEMORY_SYNC_V1),
    ("MemoryProposalChanged", FEATURE_MEMORY_SYNC_V1),
    ("LeadOutcome", FEATURE_LEAD_OUTCOME_V1),
    ("InputAssigned", FEATURE_INPUT_LEDGER_V1),
    ("InputSettled", FEATURE_INPUT_LEDGER_V1),
    ("EffectV2Changed", FEATURE_EFFECT_V2),
    ("ApprovalV2Changed", FEATURE_EFFECT_V2),
    ("EffectRequestV2", FEATURE_EFFECT_V2),
    ("LeadOutcomeReport", FEATURE_LEAD_OUTCOME_V1),
];

#[test]
fn negotiation_keeps_only_what_both_sides_know() {
    let peer = ["effects", "from-the-future", FEATURE_EFFECT_V2].map(str::to_owned);
    let both = negotiated_features(KNOWN_FEATURES, &peer);
    assert_eq!(both, BTreeSet::from(["effects".to_owned(), FEATURE_EFFECT_V2.to_owned()]));
    assert_eq!(require_feature(&both, FEATURE_EFFECT_V2), Ok(()));
    for missing in [FEATURE_MEMORY_SYNC_V1, "from-the-future"] {
        assert_eq!(
            require_feature(&both, missing),
            Err(ProtocolError::UnsupportedFeature(missing.to_owned()))
        );
    }
    assert!(negotiated_features(KNOWN_FEATURES, &[]).is_empty());
}

#[test]
fn new_messages_need_their_feature_and_old_ones_none() {
    let none = BTreeSet::new();
    for (name, feature) in NEW_COMMANDS.into_iter().chain(NEW_BODIES) {
        let envelope = sample(name);
        assert_eq!(
            check_negotiated(&none, &envelope),
            Err(ProtocolError::UnsupportedFeature(feature.to_owned())),
            "{name}"
        );
        let others = KNOWN_FEATURES.iter().filter(|f| **f != feature).map(|f| (*f).to_owned()).collect();
        assert!(check_negotiated(&others, &envelope).is_err(), "{name}");
        assert_eq!(check_negotiated(&BTreeSet::from([feature.to_owned()]), &envelope), Ok(()), "{name}");
    }
    for name in ["Submit", "Cancel", "Decide", "BlockAppended", "Chunk"] {
        assert_eq!(check_negotiated(&none, &sample(name)), Ok(()), "{name}");
    }
    // Without saying so in the envelope: the content alone is enough to refuse it.
    let bare = |body| v1::Envelope { body: Some(body), ..Default::default() };
    let snapshot = |feed: &str| {
        bare(Body::SnapshotRequest(v1::SnapshotRequest {
            feed: feed.into(),
            subscription: 1,
            tail_blocks: 1,
        }))
    };
    for (feed, feature) in [
        ("graph:s1", FEATURE_UNIFIED_GRAPH_V1),
        ("approvals:s1", FEATURE_EFFECT_V2),
        ("memory:user", FEATURE_MEMORY_SYNC_V1),
        ("memory:project:p1", FEATURE_MEMORY_SYNC_V1),
        ("memory:task:t1", FEATURE_MEMORY_SYNC_V1),
    ] {
        assert!(check_negotiated(&none, &snapshot(feed)).is_err(), "{feed}");
        assert!(check_negotiated(&BTreeSet::from([feature.to_owned()]), &snapshot(feed)).is_ok(), "{feed}");
    }
    assert!(check_negotiated(&none, &snapshot("approvals")).is_ok());
}

#[test]
fn every_requirement_of_an_envelope_counts() {
    let nested = |e: v1::Event| {
        [
            Body::Snapshot(v1::Snapshot {
                feed: "session:s1".into(),
                items: vec![e.clone()],
                ..Default::default()
            }),
            Body::CompactedBatch(v1::CompactedBatch {
                feed: "session:s1".into(),
                items: vec![e],
                ..Default::default()
            }),
        ]
    };
    for (name, feature) in NEW_BODIES.into_iter().take(11) {
        for body in nested(event_of(name)) {
            // As a sender would build it, and as one that hides what is inside.
            for declared in [wovra_protocol::envelope("w", "m", body.clone()).required_features, vec![]] {
                let e = v1::Envelope {
                    required_features: declared,
                    body: Some(body.clone()),
                    ..Default::default()
                };
                let others =
                    KNOWN_FEATURES.iter().filter(|f| **f != feature).map(|f| (*f).to_owned()).collect();
                assert!(check_negotiated(&others, &e).is_err(), "{name}");
                let all = KNOWN_FEATURES.iter().map(|f| (*f).to_owned()).collect();
                assert!(check_negotiated(&all, &e).is_ok(), "{name}");
            }
        }
    }
    let mut plain = sample("Submit");
    plain.required_features = vec![FEATURE_EFFECT_V2.into()];
    assert!(check_negotiated(&BTreeSet::new(), &plain).is_err(), "known here, not agreed on");
}

#[test]
fn a_compacted_batch_needs_its_own_feature() {
    let batch = sample("CompactedBatch");
    assert!(batch.required_features.iter().any(|f| f == FEATURE_COMPACTED_BATCH));
    // Peers from before this rule send it undeclared. That stays readable, but not usable
    // without the feature.
    let undeclared = v1::Envelope { required_features: vec![], ..batch.clone() };
    assert_eq!(decode(&encode(&undeclared).unwrap(), DEFAULT_MAX_FRAME), Ok(undeclared.clone()));
    for e in [batch, undeclared] {
        assert_eq!(
            check_negotiated(&BTreeSet::new(), &e),
            Err(ProtocolError::UnsupportedFeature(FEATURE_COMPACTED_BATCH.into()))
        );
        assert_eq!(check_negotiated(&BTreeSet::from([FEATURE_COMPACTED_BATCH.into()]), &e), Ok(()));
    }
}

#[test]
fn nothing_is_announced_before_it_can_be_done() {
    for enabled in [HOME_ENABLED_FEATURES, RUNNER_ENABLED_FEATURES, CLIENT_ENABLED_FEATURES] {
        assert!(!enabled.contains(&FEATURE_LEAD_OUTCOME_V1));
    }
    assert!(!HOME_ENABLED_FEATURES.contains(&FEATURE_EFFECT_V2));
    assert!(RUNNER_ENABLED_FEATURES.contains(&FEATURE_EFFECT_V2));
    for enabled in [HOME_ENABLED_FEATURES, RUNNER_ENABLED_FEATURES] {
        assert!(enabled.iter().all(|f| KNOWN_FEATURES.contains(f)));
        for later in [FEATURE_UNIFIED_GRAPH_V1, FEATURE_VERIFICATION_JOB_V2, FEATURE_MEMORY_SYNC_V1] {
            assert!(!enabled.contains(&later), "{later}");
        }
    }
}

#[test]
fn an_envelope_says_which_feature_its_body_needs() {
    for (name, feature) in NEW_BODIES {
        let mut envelope = sample(name);
        assert_eq!(envelope.required_features, [feature], "{name}");
        envelope.required_features.clear();
        assert!(encode(&envelope).is_err(), "{name}");
    }
    // Whoever does not know the feature refuses the whole message instead of skipping a field.
    let mut envelope = sample("EffectRequestV2");
    envelope.required_features.push("effect_v3".into());
    assert_eq!(
        decode(&raw_bytes(&envelope), DEFAULT_MAX_FRAME),
        Err(ProtocolError::UnsupportedFeature("effect_v3".into()))
    );
}

#[test]
fn new_commands_refuse_unknown_fields() {
    for (name, feature) in NEW_COMMANDS {
        let kind = command(name);
        assert_eq!(command_feature(&kind), Some(feature), "{name}");
        let frame = freeze_command("c1", kind.clone()).unwrap();
        assert_eq!(thaw_command(&frame.payload), Ok(kind), "{name}");
        // Field 60, varint 1: a constraint from the future.
        let mut extended = frame.payload.clone();
        extended.extend([0xe0, 0x03, 0x01]);
        assert_eq!(thaw_command(&extended), Err(ProtocolError::NotCanonical), "{name}");
    }
}

#[test]
fn every_new_event_names_its_item() {
    for (name, key) in [
        ("GraphChanged", "graph:g1"),
        ("GraphNodeChanged", "gnode:g1:v1:impl"),
        ("GraphNodeDeleted", "gnode:g1:v1:check"),
        ("MemoryChanged", "mem:m1"),
        ("MemoryDeleted", "mem:m2"),
        ("MemoryProposalChanged", "mprop:mp1"),
        ("LeadOutcome", "lead:t9:turn-1"),
        ("InputAssigned", "input:t9:00000002"),
        ("InputSettled", "input:t9:00000002"),
        ("EffectV2Changed", "eff:t9/publish"),
        ("ApprovalV2Changed", "appr:ap/2.1"),
    ] {
        assert_eq!(item_key(&event_of(name)).as_deref(), Some(key), "{name}");
    }
    // The same node in another plan version is another item.
    let mut other = event_of("GraphNodeChanged");
    if let Some(event::Kind::GraphNodeChanged(n)) = &mut other.kind {
        n.graph_version = 2;
    }
    assert_eq!(item_key(&other).as_deref(), Some("gnode:g1:v2:impl"));
}

#[test]
fn a_write_subset_is_never_empty() {
    let set = |p: Option<Policy>| {
        move |g: &mut v1::GraphPlan| {
            g.nodes[0].write_policy = p.map(|p| v1::WritePolicy { policy: Some(p) });
        }
    };
    let subset = |paths: &[&str]| {
        Some(Policy::WriteSubset(v1::WriteSubset {
            allowed_paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            allowed_read_paths: vec![],
        }))
    };
    assert!(accepts(set(subset(&["src/api.rs", ".github/workflows/ci.yml"]))));
    assert!(!accepts(set(subset(&[]))));
    assert!(!accepts(set(None)));
    assert!(!accepts(|g| g.nodes[0].write_policy = Some(v1::WritePolicy { policy: None })));
    for path in [
        "",
        ".",
        "..",
        "/etc/passwd",
        "../x",
        "a/../b",
        "a//b",
        "a/",
        "./a",
        "C:/x",
        "a\\b",
        "~/x",
        ".git/config",
        "a/.GIT/hooks",
        "*",
        "src/*.rs",
        "GIT~1/config",
        "nul",
        "a/con.txt",
        "a.",
        "a\n",
        "a\u{202e}b",
    ] {
        assert!(!accepts(set(subset(&["ok.rs", path]))), "{path:?}");
        let read = Policy::ReadOnlySnapshot(v1::ReadOnlySnapshot { allowed_read_paths: vec![path.into()] });
        assert!(!accepts(set(Some(read))), "{path:?}");
    }
}

#[test]
fn a_node_has_one_consistent_kind_policy_and_result() {
    use v1::{ResultKind as R, TaskKind as K};
    let read_only =
        || Some(v1::WritePolicy { policy: Some(Policy::ReadOnlySnapshot(v1::ReadOnlySnapshot::default())) });
    let pairs = [
        (K::CodeEdit, R::GitArtifact),
        (K::LeadPlan, R::StructuredLeadOutcome),
        (K::LeadReplan, R::StructuredLeadOutcome),
        (K::ComposeBaseline, R::ComposedBaselineArtifact),
        (K::BuildCandidate, R::CandidateBuildArtifact),
        (K::IntegrateGraph, R::IntegrationArtifact),
    ];
    for (kind, _) in pairs.iter().copied().chain([(K::Unspecified, R::Unspecified)]) {
        for result in 0..=6 {
            let fits = pairs.contains(&(kind, R::try_from(result).unwrap_or_default()));
            let got = accepts(|g| {
                g.nodes[0].task_kind = kind as i32;
                g.nodes[0].result_kind = result;
                g.nodes[0].write_policy = read_only();
            });
            assert_eq!(got, fits, "{kind:?} {result}");
        }
    }
    assert!(!accepts(|g| g.nodes[0].task_kind = 99));
    // Planning never writes.
    assert!(!accepts(|g| {
        g.nodes[0].task_kind = K::LeadPlan as i32;
        g.nodes[0].result_kind = R::StructuredLeadOutcome as i32;
    }));
}

#[test]
fn a_plan_is_a_bounded_acyclic_graph_within_its_budget() {
    let chain = |n: usize, linked: bool| {
        move |g: &mut v1::GraphPlan| {
            let first = v1::GraphNodeSpec { deps: vec![], budget_units: 1, ..g.nodes[0].clone() };
            g.budget_units = n as u64;
            g.max_depth = 0;
            g.nodes = (0..n)
                .map(|i| v1::GraphNodeSpec {
                    node_id: format!("n{i}"),
                    deps: if linked && i > 0 { vec![format!("n{}", i - 1)] } else { vec![] },
                    ..first.clone()
                })
                .collect();
        }
    };
    assert!(accepts(|_| ()));
    assert!(!accepts(chain(0, false)));
    assert!(accepts(chain(MAX_GRAPH_NODES, false)));
    assert!(!accepts(chain(MAX_GRAPH_NODES + 1, false)));
    assert!(accepts(chain(MAX_GRAPH_DEPTH as usize, true)));
    assert!(!accepts(chain(MAX_GRAPH_DEPTH as usize + 1, true)));

    assert!(!accepts(|g| g.nodes[1].node_id = "API".into()), "same id but for case");
    assert!(!accepts(|g| g.nodes[1].deps = vec!["nowhere".into()]));
    assert!(!accepts(|g| g.nodes[0].deps = vec!["api".into()]), "depends on itself");
    assert!(!accepts(|g| g.nodes[0].deps = vec!["check".into()]), "cycle");
    assert!(!accepts(|g| g.nodes[0].node_id = "a:b".into()));
    assert!(!accepts(|g| g.max_depth = 2), "the plan has three levels");
    assert!(!accepts(|g| g.budget_units = 14));
    assert!(accepts(|g| g.budget_units = 15));
    assert!(!accepts(|g| g.nodes[0].budget_units = 0));
    assert!(!accepts(|g| g.nodes[0].budget_units = u64::MAX));
}

#[test]
fn a_lead_outcome_is_strict_bounded_and_bound_to_its_turn() {
    let reply =
        |text: String| v1::LeadOutcome { outcome: Some(Outcome::DirectReply(v1::DirectReply { text })) };
    let bytes = freeze_lead_outcome(&reply("done".into())).unwrap();
    assert_eq!(thaw_lead_outcome(&bytes), Ok(reply("done".into())));
    assert!(thaw_lead_outcome(&[]).is_err(), "no outcome");
    let mut extended = bytes.clone();
    extended.extend([0xe0, 0x03, 0x01]);
    assert_eq!(thaw_lead_outcome(&extended), Err(ProtocolError::NotCanonical));

    // Tag and length of the outer and the inner field take four bytes each.
    let largest = reply("x".repeat(MAX_LEAD_OUTCOME_BYTES - 8));
    assert_eq!(freeze_lead_outcome(&largest).unwrap().len(), MAX_LEAD_OUTCOME_BYTES);
    assert!(freeze_lead_outcome(&reply("x".repeat(MAX_LEAD_OUTCOME_BYTES - 7))).is_err());

    let empty = v1::ProposeGraph { graph_id: "g1".into(), plan: Some(v1::GraphPlan::default()) };
    assert!(freeze_lead_outcome(&v1::LeadOutcome { outcome: Some(Outcome::ProposeGraph(empty)) }).is_err());

    let report = |change: fn(&mut v1::LeadOutcomeBinding)| {
        let mut e = sample("LeadOutcomeReport");
        let Some(Body::LeadOutcomeReport(r)) = &mut e.body else { panic!() };
        change(r.binding.as_mut().unwrap());
        encode(&e).is_ok()
    };
    assert!(report(|_| ()));
    assert!(!report(|b| b.r#ref = None));
    assert!(!report(|b| b.r#ref.as_mut().unwrap().epoch = 0));
    assert!(!report(|b| b.r#ref.as_mut().unwrap().fence = 0));
    assert!(!report(|b| b.r#ref.as_mut().unwrap().attempt.clear()));
    assert!(!report(|b| b.turn_id.clear()));
    assert!(!report(|b| b.task_rev = 0));
}

#[test]
fn memory_stays_in_a_scope_that_may_be_shared() {
    use v1::{MemoryScopeProto as Scope, MemorySourceProto as Source};
    let propose = |scope: i32, project: &str, task: &str, source: Source| {
        let Kind::ProposeMemory(mut m) = command("ProposeMemory") else { panic!() };
        m.scope = Some(v1::MemoryScopeRef { scope, project_id: project.into(), task: task.into() });
        m.source = source as i32;
        !refused(Kind::ProposeMemory(m))
    };
    let (user, project, task) = (Scope::User as i32, Scope::Project as i32, Scope::Task as i32);
    assert!(propose(user, "", "", Source::UserDirect));
    assert!(propose(project, "p1", "", Source::LeadProposal));
    assert!(propose(task, "", "t1", Source::WorkerProposal));
    assert!(!propose(0, "", "", Source::UserDirect));
    // The next free value: where somebody would put memory private to a Buddy.
    assert!(!propose(4, "", "", Source::UserDirect));
    assert!(!propose(user, "p1", "", Source::UserDirect));
    assert!(!propose(project, "", "", Source::UserDirect));
    assert!(!propose(project, "p1", "t1", Source::UserDirect));
    assert!(!propose(task, "", "", Source::UserDirect));
    for name in ["buddy_private", "BuddyPrivate"] {
        assert!(!propose(project, name, "", Source::UserDirect), "{name}");
        assert!(!propose(task, "", name, Source::UserDirect), "{name}");
    }
    // Text from the web or a repository says nothing about the user.
    for third_party in [Source::WebContent, Source::RepoFile] {
        assert!(propose(project, "p1", "", third_party));
        assert!(!propose(user, "", "", third_party));
        assert!(!propose(task, "", "t1", third_party));
    }
}

#[test]
fn decisions_are_bound_to_all_the_approver_saw() {
    let graph = |change: fn(&mut v1::DecideGraphPlan)| {
        let Kind::DecideGraphPlan(mut m) = command("DecideGraphPlan") else { panic!() };
        change(&mut m);
        !refused(Kind::DecideGraphPlan(m))
    };
    assert!(graph(|_| ()));
    assert!(!graph(|m| m.graph_version = 0));
    assert!(!graph(|m| m.plan_digest.truncate(31)));
    assert!(!graph(|m| m.policy_generation = 0));
    assert!(!graph(|m| m.expires_at_ms = 0));
    assert!(!graph(|m| m.verdict = 0));

    let effect = |change: fn(&mut v1::DecideV2)| {
        let Kind::DecideV2(mut m) = command("DecideV2") else { panic!() };
        change(&mut m);
        !refused(Kind::DecideV2(m))
    };
    assert!(effect(|_| ()));
    assert!(!effect(|m| m.kind = 0));
    assert!(!effect(|m| m.params_digest.clear()));
    assert!(!effect(|m| m.verification_trust = 0));

    let Kind::DecideMemoryProposal(m) = command("DecideMemoryProposal") else { panic!() };
    assert!(refused(Kind::DecideMemoryProposal(v1::DecideMemoryProposal { content_digest: vec![], ..m })));
    let Kind::ResolveEffectV2(m) = command("ResolveEffectV2") else { panic!() };
    assert!(refused(Kind::ResolveEffectV2(v1::ResolveEffectV2 { send_gen: 0, ..m.clone() })));
    assert!(refused(Kind::ResolveEffectV2(v1::ResolveEffectV2 { receipt: String::new(), ..m })));
    let Kind::ResolveGraphConflict(m) = command("ResolveGraphConflict") else { panic!() };
    assert!(refused(Kind::ResolveGraphConflict(v1::ResolveGraphConflict { resolution: 0, ..m })));
    let Kind::TriggerReplan(m) = command("TriggerReplan") else { panic!() };
    assert!(refused(Kind::TriggerReplan(v1::TriggerReplan { reason: " ".into(), ..m })));
    let cancel = |rev, create: &str| {
        !refused(Kind::CancelGraph(v1::CancelGraph {
            graph_id: "g1".into(),
            expected_rev: rev,
            create_command: create.into(),
        }))
    };
    assert!(cancel(1, "") && cancel(0, "c40") && !cancel(0, ""));
}

#[test]
fn erased_text_does_not_come_back() {
    let mut e = sample("MemoryDeleted");
    let Some(Body::Event(v1::Event { kind: Some(event::Kind::MemoryChanged(m)), .. })) = &mut e.body else {
        panic!()
    };
    m.content = "still here".into();
    assert!(encode(&e).is_err());
    let mut e = sample("MemoryProposalChanged");
    let Some(Body::Event(v1::Event { kind: Some(event::Kind::MemoryProposalChanged(m)), .. })) = &mut e.body
    else {
        panic!()
    };
    m.status = v1::MemoryProposalStatusProto::Rejected as i32;
    assert!(encode(&e).is_err(), "a decided proposal with its text");
}

#[test]
fn messages_of_an_older_peer_still_decode() {
    // A `Hello` and a `Submit` as version 1 peers sent them before any of this existed.
    for name in ["Hello", "Submit"] {
        let envelope = sample(name);
        assert!(envelope.required_features.is_empty(), "{name}");
        let bytes = encode(&envelope).unwrap();
        assert_eq!(decode(&bytes, DEFAULT_MAX_FRAME).unwrap(), envelope, "{name}");
    }
}
