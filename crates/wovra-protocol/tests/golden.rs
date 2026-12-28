//! Reads the golden files the way another language would: from disk.

use serde::Deserialize;
use wovra_protocol::{
    DEFAULT_MAX_FRAME, FrameReader, ProtocolError, decode, encode, hex, thaw_command, unhex,
    v1::{self, envelope::Body},
};

#[derive(Deserialize)]
struct Sample {
    name: String,
    envelope: v1::Envelope,
    command: Option<v1::Command>,
    frame: String,
}
#[derive(Deserialize)]
struct Invalid {
    name: String,
    frame: String,
}

fn samples() -> Vec<Sample> {
    include_str!("../samples/v1/messages.jsonl").lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[test]
fn json_and_binary_agree_both_ways() {
    let all = samples();
    for s in &all {
        let bytes = unhex(&s.frame).unwrap();
        assert_eq!(decode(&bytes, DEFAULT_MAX_FRAME).unwrap(), s.envelope, "{}", s.name);
        assert_eq!(hex(&encode(&s.envelope).unwrap()), s.frame, "{}", s.name);
        if let Some(Body::Command(f)) = &s.envelope.body {
            assert_eq!(thaw_command(&f.payload).ok(), s.command.clone().unwrap().kind, "{}", s.name);
        }
    }
    for need in [
        "Hello",
        "Submit",
        "Accepted",
        "Lease",
        "Claimed",
        "Started",
        "Chunk",
        "Complete",
        "Cancel",
        "Decide",
        "BlockAppended",
        "ErrorVersionConflict",
        "ErrorIdReused",
        "ErrorStaleLease",
        "ErrorRevoked",
        "ErrorCursorExpired",
        "ErrorResultUnknown",
        "CreateGraph",
        "DecideGraphPlan",
        "CancelGraph",
        "TriggerReplan",
        "ProposeMemory",
        "DecideMemoryProposal",
        "DeleteMemory",
        "DecideV2",
        "ResolveGraphConflict",
        "ResolveEffectV2",
        "GraphChanged",
        "GraphNodeChanged",
        "GraphNodeDeleted",
        "MemoryChanged",
        "MemoryProposalChanged",
        "LeadOutcome",
        "InputAssigned",
        "InputSettled",
        "EffectV2Changed",
        "ApprovalV2Changed",
        "EffectRequestV2",
        "LeadOutcomeReport",
    ] {
        assert!(all.iter().any(|s| s.name == need), "no sample for {need}");
    }
}

#[test]
fn stream_decodes_at_any_split() {
    let stream = include_bytes!("../samples/v1/messages.pb");
    let expected: Vec<_> = samples().into_iter().map(|s| s.envelope).collect();
    for size in [1, 2, 3, 7, 64, 1000, stream.len()] {
        let mut r = FrameReader::default();
        let mut got = vec![];
        for part in stream.chunks(size) {
            r.push(part);
            while let Some(e) = r.next(DEFAULT_MAX_FRAME).unwrap() {
                got.push(e);
            }
        }
        assert_eq!(got, expected, "split {size}");
        assert_eq!(r.pending(), 0);
    }
}

#[test]
fn invalid_frames_are_refused() {
    for l in include_str!("../samples/v1/invalid.jsonl").lines() {
        let s: Invalid = serde_json::from_str(l).unwrap();
        assert!(decode(&unhex(&s.frame).unwrap(), DEFAULT_MAX_FRAME).is_err(), "{} accepted", s.name);
    }
}

#[test]
fn mutated_frames_never_panic_and_valid_ones_stay_canonical() {
    let mut x = 1u64;
    for s in samples() {
        let good = unhex(&s.frame).unwrap();
        for _ in 0..500 {
            let mut b = good.clone();
            for _ in 0..3 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let i = (x >> 33) as usize % b.len();
                b[i] ^= 1 << (x >> 61);
            }
            if let Ok(e) = decode(&b, DEFAULT_MAX_FRAME) {
                // Whatever is accepted can be passed on.
                assert!(encode(&e).is_ok());
            }
        }
    }
}

#[test]
fn hostile_length_prefix_is_refused_before_buffering() {
    let mut r = FrameReader::default();
    r.push(&[0xff, 0xff, 0xff, 0x7f]);
    assert!(matches!(r.next(DEFAULT_MAX_FRAME), Err(ProtocolError::FrameTooLarge { .. })));
    let mut r = FrameReader::default();
    r.push(&[0x80; 16]);
    assert!(r.next(DEFAULT_MAX_FRAME).is_err());
}

#[test]
fn commands_with_unknown_fields_are_refused() {
    let f = samples().into_iter().find(|s| s.name == "Submit").unwrap();
    let Some(Body::Command(f)) = f.envelope.body else { panic!() };
    assert!(thaw_command(&f.payload).is_ok());
    // Field 60, varint 1: a constraint from the future.
    let mut extended = f.payload.clone();
    extended.extend([0xe0, 0x03, 0x01]);
    assert_eq!(thaw_command(&extended), Err(ProtocolError::NotCanonical));
}

#[test]
fn descriptor_set_is_exported() {
    assert!(wovra_protocol::DESCRIPTOR_SET.windows(9).any(|w| w == b"CommandFr"));
}
