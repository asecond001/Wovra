//! Generates the golden files under `crates/wovra-protocol/samples/v1`. Other
//! language bindings read the same files; `tests/samples.rs` keeps them current.

mod unified;

use crate::{WS, scenarios::DRILLS};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};
use wovra_protocol::{
    encode, envelope, freeze_command, hex, sha256,
    v1::{self, Envelope, command::Kind, envelope::Body, event, query_result},
    write_frame,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sample {
    pub name: String,
    pub envelope: Envelope,
    /// Decoded form of a command payload, for reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<v1::Command>,
    pub frame: String,
}

/// Bytes every implementation must refuse, and why.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Invalid {
    pub name: String,
    pub frame: String,
    pub reason: String,
}

pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../wovra-protocol/samples/v1")
}

fn lease() -> Option<v1::LeaseRef> {
    Some(v1::LeaseRef { task: "t9".into(), attempt: "a3".into(), epoch: 6, fence: 3 })
}

fn event(seq: u64, cause: &str, kind: event::Kind) -> v1::Event {
    v1::Event { feed: "session:s1".into(), generation: 2, seq, cause: cause.into(), kind: Some(kind) }
}

fn submit() -> Kind {
    Kind::Submit(v1::Submit {
        task: "t9".into(),
        session: "s1".into(),
        text: "只修改接口层".into(),
        input: "obj8".into(),
        base: "b1".into(),
        needs: vec!["linux".into()],
        pinned_runner: String::new(),
        budget_units: 10,
        retry_safe: false,
    })
}

fn bodies() -> Vec<(&'static str, Body, Option<Kind>)> {
    let text = "测试通过";
    let digest = sha256(text.as_bytes()).to_vec();
    let home = Some(v1::HomeIdentity { home_id: "home-a".into(), epoch: (1 << 32) | 6 });
    let accepted = v1::Accepted {
        command_id: "c7".into(),
        task: "t9".into(),
        rev: 1,
        state: v1::TaskState::Queued as i32,
        block_id: "u/phone/c7".into(),
        replayed: false,
    };
    let block = |ord, deleted| v1::Block {
        block_id: format!("m{ord}"),
        ord,
        rev: 2,
        text: if deleted { String::new() } else { text.into() },
        sealed: true,
        deleted,
        author: v1::Author::Agent as i32,
    };
    let task = v1::TaskChanged {
        task: "t9".into(),
        rev: 4,
        state: v1::TaskState::Running as i32,
        session: "s1".into(),
        reason: String::new(),
        runner: "linux2".into(),
    };
    let approval = v1::ApprovalChanged {
        approval: "ap/1.1".into(),
        action_id: "t9/push".into(),
        task: "t9".into(),
        state: v1::ApprovalState::Pending as i32,
        kind: "git-push".into(),
        target: "origin/main".into(),
        expected_old: "abc".into(),
        params_digest: digest.clone(),
        policy_generation: 1,
        expires_at_ms: 1_790_000_900_000,
    };
    let cmd = |id: &str, k: Kind| {
        let f = freeze_command(id, k.clone()).expect("sample command is valid");
        (Body::Command(f), Some(k))
    };
    let mut out = vec![
        (
            "Hello",
            Body::Hello(v1::Hello {
                versions: vec![1],
                features: vec!["compacted-batch".into(), "effects".into()],
                max_frame_bytes: 1 << 20,
                cursors: BTreeMap::from([("session:s1".into(), v1::Cursor { generation: 2, seq: 81 })]),
                known_home: home.clone(),
            }),
            None,
        ),
        (
            "Welcome",
            Body::Welcome(v1::Welcome {
                version: 1,
                features: vec!["compacted-batch".into(), "effects".into()],
                max_frame_bytes: 1 << 20,
                home,
                mode: v1::HomeMode::Active as i32,
            }),
            None,
        ),
    ];
    let mut command = |name, id: &str, k| {
        let (b, k) = cmd(id, k);
        out.push((name, b, k));
    };
    command("Submit", "c7", submit());
    command(
        "FollowUp",
        "c8",
        Kind::FollowUp(v1::FollowUp { task: "t9".into(), expected_rev: 1, text: "顺便补测试".into() }),
    );
    command("Pause", "c9", Kind::Pause(v1::Pause { task: "t9".into(), expected_rev: 4 }));
    command("Resume", "c10", Kind::Resume(v1::Resume { task: "t9".into(), expected_rev: 6 }));
    command(
        "Cancel",
        "c11",
        Kind::Cancel(v1::Cancel { task: "t9".into(), expected_rev: 4, submit_command: String::new() }),
    );
    command(
        "CancelUnseenSubmit",
        "c12",
        Kind::Cancel(v1::Cancel { task: "t9".into(), expected_rev: 0, submit_command: "c7".into() }),
    );
    command(
        "Decide",
        "c13",
        Kind::Decide(v1::Decide {
            approval: "ap/1.1".into(),
            action_id: "t9/push".into(),
            params_digest: digest.clone(),
            policy_generation: 1,
            verdict: v1::Verdict::Approve as i32,
        }),
    );
    command(
        "DeleteBlock",
        "c14",
        Kind::DeleteBlock(v1::DeleteBlock { session: "s1".into(), block_id: "m8".into(), expected_rev: 2 }),
    );
    command(
        "ResolveTask",
        "c15",
        Kind::ResolveTask(v1::ResolveTask {
            task: "t9".into(),
            expected_rev: 7,
            resolution: v1::Resolution::ConfirmStopped as i32,
        }),
    );
    command(
        "ResolveEffect",
        "c16",
        Kind::ResolveEffect(v1::ResolveEffect {
            action_id: "t9/push".into(),
            happened: true,
            receipt: "sha-9".into(),
        }),
    );
    command("RevokeDevice", "c17", Kind::RevokeDevice(v1::RevokeDevice { device: "old-phone".into() }));
    command(
        "SetSessionAccess",
        "c18",
        Kind::SetSessionAccess(v1::SetSessionAccess {
            device: "pad".into(),
            all_sessions: false,
            sessions: vec!["s1".into()],
        }),
    );
    command(
        "ConfirmIsolation",
        "c19",
        Kind::ConfirmIsolation(v1::ConfirmIsolation { evidence: "旧主机已关机".into() }),
    );

    let plain = |name, b| (name, b, None);
    out.extend([
        plain("Accepted", Body::Accepted(accepted.clone())),
        plain("Query", Body::Query(v1::Query { command_id: "c7".into() })),
        plain(
            "QueryResultAccepted",
            Body::QueryResult(v1::QueryResult {
                command_id: "c7".into(),
                outcome: Some(query_result::Outcome::Accepted(v1::Accepted { replayed: true, ..accepted })),
            }),
        ),
        plain(
            "QueryResultUnknown",
            Body::QueryResult(v1::QueryResult {
                command_id: "c99".into(),
                outcome: Some(query_result::Outcome::Unknown(true)),
            }),
        ),
        plain(
            "Heartbeat",
            Body::Heartbeat(v1::Heartbeat {
                capabilities: vec!["linux".into(), "rust-1.89".into()],
                slots: 2,
            }),
        ),
        plain(
            "Lease",
            Body::Lease(v1::Lease {
                r#ref: lease(),
                home_id: "home-a".into(),
                runner: "linux2".into(),
                ttl_ms: 45_000,
                session: "s1".into(),
                input: "obj8".into(),
                base: "b1".into(),
                first_input: 1,
                checkpoint: String::new(),
            }),
        ),
        plain("Claimed", Body::Claimed(v1::Claimed { r#ref: lease(), echo: 120_000 })),
        plain(
            "LeaseAck",
            Body::LeaseAck(v1::LeaseAck {
                r#ref: lease(),
                phase: v1::LeasePhase::Claimed as i32,
                ttl_ms: 45_000,
                echo: 120_000,
            }),
        ),
        plain("Started", Body::Started(v1::Started { r#ref: lease(), echo: 120_300 })),
        plain("Renew", Body::Renew(v1::Renew { r#ref: lease(), echo: 130_300 })),
        plain(
            "Chunk",
            Body::Chunk(v1::Chunk {
                r#ref: lease(),
                chunk_no: 1,
                block_id: "m8".into(),
                base_offset: 0,
                text: text.into(),
                seal: None,
            }),
        ),
        plain(
            "ChunkSealing",
            Body::Chunk(v1::Chunk {
                r#ref: lease(),
                chunk_no: 2,
                block_id: "m8".into(),
                base_offset: 12,
                text: String::new(),
                seal: Some(v1::BlockSeal { total_len: 12, sha256: digest.clone() }),
            }),
        ),
        plain("ChunkAck", Body::ChunkAck(v1::ChunkAck { attempt: "a3".into(), through: 2 })),
        plain(
            "InputDelivery",
            Body::InputDelivery(v1::InputDelivery {
                r#ref: lease(), input_no: 1, text: "顺便补测试".into()
            }),
        ),
        plain("InputRead", Body::InputRead(v1::InputRead { r#ref: lease(), through: 1 })),
        plain(
            "Wait",
            Body::Wait(v1::Wait {
                r#ref: lease(),
                kind: v1::WaitKind::Input as i32,
                checkpoint: "cp1".into(),
                last_chunk: 2,
            }),
        ),
        plain(
            "EffectRequest",
            Body::EffectRequest(v1::EffectRequest {
                r#ref: lease(),
                action_id: "t9/push".into(),
                kind: "git-push".into(),
                target: "origin/main".into(),
                expected_old: "abc".into(),
                params_digest: digest.clone(),
                checkpoint: "before-push".into(),
                last_chunk: 2,
            }),
        ),
        plain(
            "EffectStatus",
            Body::EffectStatus(v1::EffectStatus {
                action_id: "t9/push".into(),
                state: v1::EffectState::Done as i32,
                receipt: "sha-9".into(),
            }),
        ),
        plain(
            "Complete",
            Body::Complete(v1::Complete {
                r#ref: lease(),
                last_chunk: 2,
                manifest: "obj9".into(),
                cost_units: 3,
            }),
        ),
        plain(
            "CompleteAck",
            Body::CompleteAck(v1::CompleteAck { attempt: "a3".into(), accepted: true, through: 2 }),
        ),
        plain("StopOrder", Body::StopOrder(v1::StopOrder { r#ref: lease() })),
        plain(
            "AttemptReport",
            Body::AttemptReport(v1::AttemptReport {
                r#ref: lease(),
                evidence: v1::ProcessEvidence::Stopped as i32,
            }),
        ),
        plain("ReportAck", Body::ReportAck(v1::ReportAck { attempt: "a3".into() })),
        plain(
            "BlockAppended",
            Body::Event(event(
                82,
                "a3",
                event::Kind::BlockAppended(v1::BlockAppended {
                    block_id: "m8".into(),
                    ord: 41,
                    rev: 1,
                    base_offset: 0,
                    text: text.into(),
                    author: v1::Author::Agent as i32,
                }),
            )),
        ),
        plain(
            "BlockSealed",
            Body::Event(event(
                83,
                "a3",
                event::Kind::BlockSealed(v1::BlockSealed {
                    block_id: "m8".into(),
                    ord: 41,
                    rev: 2,
                    total_len: 12,
                    sha256: digest,
                }),
            )),
        ),
        plain(
            "BlockDeleted",
            Body::Event(event(
                84,
                "c14",
                event::Kind::BlockDeleted(v1::BlockDeleted { block_id: "m8".into(), ord: 41, rev: 3 }),
            )),
        ),
        plain("TaskChanged", Body::Event(event(85, "a3", event::Kind::TaskChanged(task.clone())))),
        plain(
            "InputProgress",
            Body::Event(event(
                86,
                "a3",
                event::Kind::InputProgress(v1::InputProgress {
                    task: "t9".into(),
                    input_no: 1,
                    read: true,
                    command_id: "c8".into(),
                }),
            )),
        ),
        plain(
            "ApprovalChanged",
            Body::Event(v1::Event {
                feed: "approvals".into(),
                generation: 1,
                seq: 1,
                cause: "a3".into(),
                kind: Some(event::Kind::ApprovalChanged(approval)),
            }),
        ),
        plain(
            "Subscribe",
            Body::Subscribe(v1::Subscribe {
                feed: "session:s1".into(),
                subscription: 5,
                after: Some(v1::Cursor { generation: 2, seq: 81 }),
            }),
        ),
        plain(
            "SnapshotRequest",
            Body::SnapshotRequest(v1::SnapshotRequest {
                feed: "session:s1".into(),
                subscription: 5,
                tail_blocks: 40,
            }),
        ),
        plain(
            "Snapshot",
            Body::Snapshot(v1::Snapshot {
                feed: "session:s1".into(),
                generation: 2,
                subscription: 5,
                watermark: 86,
                blocks: vec![block(40, true), block(41, false)],
                covers_from: 40,
                covers_to: 41,
                items: vec![event(85, "a3", event::Kind::TaskChanged(task.clone()))],
            }),
        ),
        plain(
            "HistoryRequest",
            Body::HistoryRequest(v1::HistoryRequest {
                feed: "session:s1".into(),
                generation: 2,
                subscription: 5,
                before_ord: 40,
                limit: 2,
            }),
        ),
        plain(
            "HistoryPage",
            Body::HistoryPage(v1::HistoryPage {
                feed: "session:s1".into(),
                generation: 2,
                subscription: 5,
                blocks: vec![block(38, false), block(39, false)],
                covers_from: 38,
                covers_to: 39,
            }),
        ),
        plain(
            "CompactedBatch",
            Body::CompactedBatch(v1::CompactedBatch {
                feed: "session:s1".into(),
                generation: 2,
                subscription: 5,
                from_seq: 82,
                to_seq: 90,
                blocks: vec![block(12, true), block(41, false)],
                items: vec![event(85, "a3", event::Kind::TaskChanged(task))],
            }),
        ),
    ]);
    use v1::ErrorCode::*;
    for (name, code) in [
        ("ErrorVersionConflict", VersionConflict),
        ("ErrorIdReused", IdReused),
        ("ErrorStaleLease", StaleLease),
        ("ErrorRevoked", Revoked),
        ("ErrorCursorExpired", CursorExpired),
        ("ErrorResultUnknown", ResultUnknown),
    ] {
        let conflict = code == VersionConflict;
        let ref_id = match code {
            StaleLease => "a3",
            Revoked | CursorExpired => "session:s1",
            ResultUnknown => "t9/push",
            _ => "c7",
        };
        out.push(plain(
            name,
            Body::Error(v1::Error {
                code: code as i32,
                ref_id: ref_id.into(),
                message: "example".into(),
                entity: if conflict { "t9".into() } else { String::new() },
                current_rev: if conflict { 7 } else { 0 },
                current_state: if conflict { v1::TaskState::Verifying as i32 } else { 0 },
            }),
        ));
    }
    out.extend(unified::bodies());
    out
}

pub fn messages() -> Vec<Sample> {
    bodies()
        .into_iter()
        .map(|(name, body, command)| {
            let mut envelope = envelope(WS, format!("sample-{name}"), body);
            envelope.trace_id = "trace-1".into();
            let frame = hex(&encode(&envelope).expect("sample is valid"));
            Sample {
                name: name.into(),
                envelope,
                command: command.map(|k| v1::Command { kind: Some(k) }),
                frame,
            }
        })
        .collect()
}

pub fn invalid() -> Vec<Invalid> {
    use wovra_protocol::raw_bytes;
    let base = |b| envelope(WS, "bad", b);
    let started = |r| Body::Started(v1::Started { r#ref: r, echo: 1 });
    let mut out = vec![];
    let mut add = |name: &str, frame: Vec<u8>, reason: &str| {
        out.push(Invalid { name: name.into(), frame: hex(&frame), reason: reason.into() })
    };
    add("not protobuf", vec![0xff, 0xff, 0xff], "malformed");
    let good = raw_bytes(&base(started(lease())));
    add("truncated", good[..good.len() - 3].to_vec(), "malformed");
    add(
        "future version",
        raw_bytes(&v1::Envelope { protocol_version: 2, ..base(started(lease())) }),
        "version",
    );
    add(
        "unknown required feature",
        raw_bytes(&v1::Envelope { required_features: vec!["time-travel".into()], ..base(started(lease())) }),
        "feature",
    );
    add("no body", raw_bytes(&v1::Envelope { body: None, ..base(started(None)) }), "missing body");
    add(
        "no workspace",
        raw_bytes(&v1::Envelope { workspace: String::new(), ..base(started(lease())) }),
        "missing workspace",
    );
    add("no lease reference", raw_bytes(&base(started(None))), "missing ref");
    let zero = lease().map(|l| v1::LeaseRef { fence: 0, ..l });
    add("zero fence", raw_bytes(&base(started(zero))), "missing fence");
    let bad = lease().map(|l| v1::LeaseRef { task: "t 9\n".into(), ..l });
    add("control character in id", raw_bytes(&base(started(bad))), "invalid id");
    add(
        "unknown feed",
        raw_bytes(&base(Body::SnapshotRequest(v1::SnapshotRequest {
            feed: "everything".into(),
            subscription: 1,
            tail_blocks: 1,
        }))),
        "invalid feed",
    );
    add(
        "unknown error code",
        raw_bytes(&base(Body::Error(v1::Error { code: 999, ..Default::default() }))),
        "unknown enum",
    );
    let page = |blocks, from, to| {
        Body::HistoryPage(v1::HistoryPage {
            feed: "session:s1".into(),
            generation: 1,
            subscription: 1,
            blocks,
            covers_from: from,
            covers_to: to,
        })
    };
    let block = |ord| v1::Block {
        block_id: format!("m{ord}"),
        ord,
        rev: 1,
        text: "x".into(),
        sealed: true,
        deleted: false,
        author: 2,
    };
    add("page hides a gap", raw_bytes(&base(page(vec![block(1), block(3)], 1, 3))), "undeclared gap");
    add("page out of order", raw_bytes(&base(page(vec![block(2), block(1)], 1, 2))), "not ascending");
    add(
        "deleted block with text",
        raw_bytes(&base(page(vec![v1::Block { deleted: true, ..block(1) }], 1, 1))),
        "text on deleted block",
    );
    let long = Body::Chunk(v1::Chunk {
        r#ref: lease(),
        chunk_no: 1,
        block_id: "m1".into(),
        base_offset: 0,
        text: "x".repeat(4097),
        seal: None,
    });
    add("oversized chunk", raw_bytes(&base(long)), "chunk too large");
    for (name, frame, reason) in unified::invalid() {
        add(name, frame, reason);
    }
    out
}

fn lines<T: Serialize>(items: &[T]) -> Result<String, String> {
    items.iter().map(|i| serde_json::to_string(i).map(|s| s + "\n").map_err(|e| e.to_string())).collect()
}

/// Every golden file, by path relative to [`dir`].
pub fn files() -> Result<BTreeMap<String, Vec<u8>>, String> {
    let messages = messages();
    let mut frames = vec![];
    for m in &messages {
        write_frame(&m.envelope, &mut frames).map_err(|e| e.to_string())?;
    }
    let mut out = BTreeMap::from([
        ("messages.jsonl".to_owned(), lines(&messages)?.into_bytes()),
        ("messages.pb".to_owned(), frames),
        ("invalid.jsonl".to_owned(), lines(&invalid())?.into_bytes()),
    ]);
    for (name, drill) in DRILLS {
        // Two seeds per drill, so both orders of each race are on record.
        for seed in [0, 1] {
            out.insert(format!("scenarios/{name}.{seed}.jsonl"), drill(seed)?.jsonl()?.into_bytes());
        }
    }
    Ok(out)
}

pub fn write() -> Result<usize, String> {
    let files = files()?;
    for (name, bytes) in &files {
        let path = dir().join(name);
        std::fs::create_dir_all(path.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
        std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    }
    Ok(files.len())
}
