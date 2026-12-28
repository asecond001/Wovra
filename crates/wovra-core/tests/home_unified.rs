//! What Home does with the unified core's messages before it can execute them.

use std::collections::BTreeSet;
use wovra_core::{
    Now,
    home::{Access, Device, HomeState, Identity, Input, Limits, Role, Workspace, can_read},
};
use wovra_protocol::{
    Feed, freeze_command,
    v1::{self, command::Kind, envelope::Body},
};

const NOW: Now = Now { mono_ms: 1_000, wall_ms: 1_790_000_000_000 };

fn device(access: Access) -> Device {
    let roles = BTreeSet::from([Role::Read, Role::Submit, Role::Execute, Role::Approve, Role::Manage]);
    Device { id: "d1".into(), user: "u1".into(), roles, access, revoked: false }
}

fn home() -> HomeState {
    let workspace = Workspace {
        id: "w1".into(),
        home_id: "h1".into(),
        epoch: 1 << 32 | 1,
        mode: v1::HomeMode::Active,
        policy_generation: 1,
        budget_total: 100,
        budget_reserved: 0,
        budget_spent: 0,
        next_queue_no: 1,
        next_approval_no: 1,
        limits: Limits::default(),
    };
    let mut home = HomeState::default();
    let init = Input::Init { workspace: Box::new(workspace), devices: vec![device(Access::All)] };
    home.decide(&init, NOW).changes.iter().for_each(|c| home.apply(c));
    home
}

#[test]
fn commands_it_cannot_execute_leave_no_trace() {
    let home = home();
    let send = |kind| {
        let frame = freeze_command("c1", kind).unwrap();
        let from = Identity { workspace: "w1".into(), device: "d1".into() };
        home.decide(&Input::Message { from, body: Body::Command(frame) }, NOW)
    };
    let digest = vec![7; 32];
    for kind in [
        Kind::CancelGraph(v1::CancelGraph {
            graph_id: "g1".into(),
            expected_rev: 1,
            create_command: String::new(),
        }),
        Kind::DeleteMemory(v1::DeleteMemory {
            memory_id: "m1".into(),
            scope: Some(v1::MemoryScopeRef { scope: 1, ..Default::default() }),
            expected_version: 1,
        }),
        Kind::DecideMemoryProposal(v1::DecideMemoryProposal {
            proposal_id: "p1".into(),
            expected_version: 1,
            content_digest: digest,
            verdict: 1,
        }),
        Kind::ResolveEffectV2(v1::ResolveEffectV2 {
            action_id: "e1".into(),
            send_gen: 1,
            happened: false,
            receipt: String::new(),
        }),
    ] {
        let d = send(kind);
        // Not even a receipt: after an update the same command id must still be usable.
        assert!(d.changes.is_empty() && d.actions.is_empty(), "{d:?}");
        let [(to, Body::Error(e))] = &d.send[..] else { panic!("{d:?}") };
        assert_eq!((to.as_str(), e.code, e.ref_id.as_str()), ("d1", v1::ErrorCode::Unsupported as i32, "c1"));
    }
}

#[test]
fn new_feeds_follow_session_access_and_memory_needs_all_of_it() {
    let reads =
        |access: &Access, feed: &str| can_read(&device(access.clone()), &feed.parse::<Feed>().unwrap());
    let only = Access::Only(BTreeSet::from(["s1".to_owned()]));
    for feed in ["graph:s1", "approvals:s1", "graph:s2", "approvals:s2"] {
        assert!(reads(&Access::All, feed), "{feed}");
        assert_eq!(reads(&only, feed), feed.ends_with("s1"), "{feed}");
    }
    for feed in ["memory:user", "memory:project:p1", "memory:task:t1", "approvals"] {
        assert!(reads(&Access::All, feed), "{feed}");
        assert!(!reads(&only, feed), "{feed}");
    }
    let revoked = Device { revoked: true, ..device(Access::All) };
    assert!(!can_read(&revoked, &Feed::MemoryUser));
}
