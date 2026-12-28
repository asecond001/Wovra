//! Version 2 of the JSON control frames on `/v1/runner` (ADR-002 §1.1, §1.2, §1.6): what a
//! piece of work is, what it may write, and the leases for verification and internal jobs.
//!
//! Every frame names its schema version and the capabilities it relies on, and unknown
//! fields are refused: a constraint the receiver does not know must not be dropped silently.
//! Version 1 frames ([`RunnerControlFrame`]) carry no version and are read as before.

use crate::runner_proto::RunnerControlFrame;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;
use wovra_protocol::{FEATURE_VERIFICATION_JOB_V2, validate_relative_path};

pub const RUNNER_PROTO_SCHEMA_VERSION_V2: u32 = 2;

pub const ERR_EMPTY_WRITE_SUBSET: &str = "ERR_EMPTY_WRITE_SUBSET";
pub const ERR_UNSAFE_PATH: &str = "ERR_UNSAFE_PATH";
pub const ERR_TASK_KIND_MISMATCH: &str = "ERR_TASK_KIND_MISMATCH";

const MAX_PATHS: usize = 256;
const MAX_CAPABILITIES: usize = 64;
const MAX_SUMMARY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKindSpec {
    CodeEdit,
    LeadPlan,
    LeadReplan,
    ComposeBaseline,
    BuildCandidate,
    IntegrateGraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultKindSpec {
    GitArtifact,
    StructuredLeadOutcome,
    ComposedBaselineArtifact,
    CandidateBuildArtifact,
    IntegrationArtifact,
}

impl TaskKindSpec {
    /// The only kind of result this kind of work may deliver.
    pub fn result_kind(self) -> ResultKindSpec {
        match self {
            TaskKindSpec::CodeEdit => ResultKindSpec::GitArtifact,
            TaskKindSpec::LeadPlan | TaskKindSpec::LeadReplan => ResultKindSpec::StructuredLeadOutcome,
            TaskKindSpec::ComposeBaseline => ResultKindSpec::ComposedBaselineArtifact,
            TaskKindSpec::BuildCandidate => ResultKindSpec::CandidateBuildArtifact,
            TaskKindSpec::IntegrateGraph => ResultKindSpec::IntegrationArtifact,
        }
    }

    /// Checks that kind, policy and result belong together.
    pub fn check(self, policy: &WritePolicySpec, result: ResultKindSpec) -> Result<(), String> {
        policy.validate()?;
        if result != self.result_kind() {
            return Err(format!("{ERR_TASK_KIND_MISMATCH}: {self:?} cannot deliver {result:?}"));
        }
        let planning = matches!(self, TaskKindSpec::LeadPlan | TaskKindSpec::LeadReplan);
        if planning && !matches!(policy, WritePolicySpec::ReadOnlySnapshot { .. }) {
            return Err(format!("{ERR_TASK_KIND_MISMATCH}: {self:?} must be read-only"));
        }
        Ok(())
    }
}

/// What a task may write. There is no "unrestricted": a task that may write names the paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum WritePolicySpec {
    DenyAll {},
    ReadOnlySnapshot {
        /// Empty: everything in the disclosed snapshot.
        #[serde(default)]
        allowed_read_paths: Vec<String>,
    },
    WriteSubset {
        /// Never empty, and required: leaving it out is an error, not a wish for everything.
        allowed_paths: Vec<String>,
        /// Empty: everything in the disclosed snapshot.
        #[serde(default)]
        allowed_read_paths: Vec<String>,
    },
}

impl WritePolicySpec {
    pub fn validate(&self) -> Result<(), String> {
        let check = |list: &[String]| {
            if list.len() > MAX_PATHS {
                return Err(format!("{ERR_UNSAFE_PATH}: more than {MAX_PATHS} paths"));
            }
            list.iter().try_for_each(|p| {
                validate_relative_path(p).map_err(|why| format!("{ERR_UNSAFE_PATH}: {p:?}: {why}"))
            })
        };
        match self {
            WritePolicySpec::DenyAll {} => Ok(()),
            WritePolicySpec::ReadOnlySnapshot { allowed_read_paths } => check(allowed_read_paths),
            WritePolicySpec::WriteSubset { allowed_paths, allowed_read_paths } => {
                if allowed_paths.is_empty() {
                    return Err(format!(
                        "{ERR_EMPTY_WRITE_SUBSET}: a write subset must name at least one path"
                    ));
                }
                check(allowed_paths)?;
                check(allowed_read_paths)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationJobKind {
    NodeVerify,
    ComposeBaseline,
    BuildCandidate,
    IntegrateGraph,
}

impl VerificationJobKind {
    /// What a passed job delivers. `NodeVerify` only judges.
    pub fn result_kind(self) -> Option<ResultKindSpec> {
        match self {
            VerificationJobKind::NodeVerify => None,
            VerificationJobKind::ComposeBaseline => Some(ResultKindSpec::ComposedBaselineArtifact),
            VerificationJobKind::BuildCandidate => Some(ResultKindSpec::CandidateBuildArtifact),
            VerificationJobKind::IntegrateGraph => Some(ResultKindSpec::IntegrationArtifact),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTrustLevel {
    IndependentVerified,
    SelfVerifiedSingleHost,
}

impl VerificationTrustLevel {
    /// Trust in something built from both. The weaker one always wins, so no later
    /// independent step can launder a self-verified ancestor.
    pub fn combine(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::IndependentVerified, Self::IndependentVerified) => Self::IndependentVerified,
            _ => Self::SelfVerifiedSingleHost,
        }
    }

    /// Whether publishing may go ahead without a person having looked at diff and log.
    pub fn allows_unattended_publish(self) -> bool {
        self == Self::IndependentVerified
    }
}

/// What the runner can prove about the processes of a job it gives back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationJobReleaseReason {
    NeverStarted,
    Stopped,
    /// Slot and path locks stay taken until somebody finds out.
    Indeterminate,
}

/// The immutable identity of one assignment. Every message about it repeats all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobIdentity {
    pub home_id: String,
    pub home_epoch: u64,
    pub job_kind: VerificationJobKind,
    /// Absent for a task without a graph. Present together with `graph_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_rev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub job_gen: u64,
    pub assignment_id: String,
    pub verifier_device_id: String,
    pub policy_generation: u64,
    /// SHA-256 of the frozen input object, in hex.
    pub input_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobLease {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub job: VerificationJobIdentity,
    pub session: String,
    /// Counted by the runner from when it receives the lease; clocks are never compared.
    pub ttl_ms: u64,
    pub write_policy: WritePolicySpec,
    /// Trust in the inputs. The result can only be worth as much or less.
    pub input_trust: VerificationTrustLevel,
}

/// Runner -> Home pre-execution claim frame for v2 `NodeVerify` / U4 self-verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobClaim {
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub verifier_device_id: String,
    pub verifier_host_id: String,
    pub binding_generation: u64,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_toolchain_digest: Option<String>,
    pub upstream_execution_nonces: Vec<String>,
    pub verifier_workdir_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Home -> Runner pre-execution confirmation required before running v2 `NodeVerify` / U4 self-verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobClaimAck {
    pub assignment_id: String,
    pub job_kind: VerificationJobKind,
    pub verifier_device_id: String,
    pub verifier_host_id: String,
    pub binding_generation: u64,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_toolchain_digest: Option<String>,
    pub upstream_execution_nonces: Vec<String>,
    pub verifier_workdir_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub approved: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobRenew {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub job: VerificationJobIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobCancel {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub assignment_id: String,
    pub job_gen: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobRelease {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub job: VerificationJobIdentity,
    pub reason: VerificationJobReleaseReason,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReportProof {
    /// The entire typed result covered by result_digest.
    pub result: serde_json::Value,
    pub verifier_workdir_nonce: String,
    pub trusted_toolchain_digest: Option<String>,
    /// The verifier has proved the whole process tree stopped.
    pub stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobReport {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub job: VerificationJobIdentity,
    pub passed: bool,
    pub exit_code: i32,
    /// SHA-256 of the complete result, in hex. A repeated report must match it.
    pub result_digest: String,
    /// Object holding the log. Evidence is required for failures too.
    pub log_object: String,
    /// Present exactly when a job that delivers something has passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_kind: Option<ResultKindSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_object: Option<String>,
    pub trust: VerificationTrustLevel,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<VerificationReportProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationJobReportAck {
    pub schema_version: u32,
    pub required_capabilities: Vec<String>,
    pub assignment_id: String,
    pub job_gen: u64,
    pub result_digest: String,
    pub accepted: bool,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunnerControlFrameV2 {
    /// Home -> Runner.
    VerificationJobLease(Box<VerificationJobLease>),
    /// Runner -> Home.
    VerificationJobRenew(VerificationJobRenew),
    /// Home -> Runner.
    VerificationJobCancel(VerificationJobCancel),
    /// Runner -> Home. Accepted for a withdrawn assignment too, but only as evidence.
    VerificationJobRelease(VerificationJobRelease),
    /// Runner -> Home.
    VerificationJobReport(Box<VerificationJobReport>),
    /// Home -> Runner.
    VerificationJobReportAck(VerificationJobReportAck),
}

impl RunnerControlFrameV2 {
    pub fn schema_version(&self) -> u32 {
        self.header().0
    }

    pub fn required_capabilities(&self) -> &[String] {
        self.header().1
    }

    fn header(&self) -> (u32, &[String]) {
        match self {
            Self::VerificationJobLease(f) => (f.schema_version, &f.required_capabilities),
            Self::VerificationJobRenew(f) => (f.schema_version, &f.required_capabilities),
            Self::VerificationJobCancel(f) => (f.schema_version, &f.required_capabilities),
            Self::VerificationJobRelease(f) => (f.schema_version, &f.required_capabilities),
            Self::VerificationJobReport(f) => (f.schema_version, &f.required_capabilities),
            Self::VerificationJobReportAck(f) => (f.schema_version, &f.required_capabilities),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RunnerFrameError {
    #[error("ERR_UNSUPPORTED_SCHEMA_VERSION: runner frame has schema version {0}")]
    UnsupportedVersion(u64),
    #[error("ERR_UNSUPPORTED_CAPABILITY: {0:?} was not negotiated")]
    UnsupportedCapability(String),
    /// The frame relies on it without saying so.
    #[error("ERR_MISSING_CAPABILITY: frame does not list {0:?} in required_capabilities")]
    UndeclaredCapability(&'static str),
    #[error("ERR_INVALID_RUNNER_FRAME: {0}")]
    Invalid(String),
}

/// A control frame of either version, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerControlMessage {
    V1(Box<RunnerControlFrame>),
    V2(Box<RunnerControlFrameV2>),
}

/// Reads a control frame as it came from the wire. A version this build does not know is
/// reported as such before anything else in the frame is looked at.
pub fn decode_runner_control(
    text: &str,
    supported_caps: &BTreeSet<String>,
) -> Result<RunnerControlMessage, RunnerFrameError> {
    #[derive(Deserialize)]
    struct Head {
        #[serde(default)]
        schema_version: Option<serde_json::Value>,
    }
    let invalid = |e: serde_json::Error| RunnerFrameError::Invalid(e.to_string());
    let Some(version) = serde_json::from_str::<Head>(text).map_err(invalid)?.schema_version else {
        let frame = serde_json::from_str(text).map_err(invalid)?;
        return Ok(RunnerControlMessage::V1(Box::new(frame)));
    };
    let version =
        version.as_u64().ok_or_else(|| RunnerFrameError::Invalid("schema_version is not a number".into()))?;
    if version != u64::from(RUNNER_PROTO_SCHEMA_VERSION_V2) {
        return Err(RunnerFrameError::UnsupportedVersion(version));
    }
    let frame: RunnerControlFrameV2 = serde_json::from_str(text).map_err(invalid)?;
    validate_runner_frame_capabilities(&frame, supported_caps)?;
    Ok(RunnerControlMessage::V2(Box::new(frame)))
}

/// Refuses a frame of another version, one that needs a capability outside `supported_caps`,
/// one that does not declare what it relies on, and one whose content is inconsistent.
pub fn validate_runner_frame_capabilities(
    frame: &RunnerControlFrameV2,
    supported_caps: &BTreeSet<String>,
) -> Result<(), RunnerFrameError> {
    if frame.schema_version() != RUNNER_PROTO_SCHEMA_VERSION_V2 {
        return Err(RunnerFrameError::UnsupportedVersion(frame.schema_version().into()));
    }
    let required = frame.required_capabilities();
    if required.len() > MAX_CAPABILITIES {
        return Err(RunnerFrameError::Invalid("too many required_capabilities".into()));
    }
    if let Some(c) = required.iter().find(|c| !supported_caps.contains(*c)) {
        return Err(RunnerFrameError::UnsupportedCapability(c.clone()));
    }
    if !required.iter().any(|c| c == FEATURE_VERIFICATION_JOB_V2) {
        return Err(RunnerFrameError::UndeclaredCapability(FEATURE_VERIFICATION_JOB_V2));
    }
    validate_content(frame).map_err(RunnerFrameError::Invalid)
}

fn id(name: &str, s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 200
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/#".contains(&b));
    if ok { Ok(()) } else { Err(format!("{name} is not a valid id")) }
}

fn positive(name: &str, v: u64) -> Result<(), String> {
    if v == 0 { Err(format!("{name} is missing")) } else { Ok(()) }
}

fn sha256_hex(name: &str, s: &str) -> Result<(), String> {
    let ok = s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok { Ok(()) } else { Err(format!("{name} is not a lower-case SHA-256 digest")) }
}

fn short_text(name: &str, s: &str) -> Result<(), String> {
    if s.len() > MAX_SUMMARY { Err(format!("{name} is too long")) } else { Ok(()) }
}

fn validate_identity(j: &VerificationJobIdentity) -> Result<(), String> {
    id("home_id", &j.home_id)?;
    positive("home_epoch", j.home_epoch)?;
    positive("job_gen", j.job_gen)?;
    id("assignment_id", &j.assignment_id)?;
    id("verifier_device_id", &j.verifier_device_id)?;
    positive("policy_generation", j.policy_generation)?;
    sha256_hex("input_digest", &j.input_digest)?;
    for (name, v) in [
        ("graph_id", &j.graph_id),
        ("node_id", &j.node_id),
        ("task_id", &j.task_id),
        ("attempt_id", &j.attempt_id),
    ] {
        v.as_deref().map_or(Ok(()), |v| id(name, v))?;
    }
    if j.graph_id.is_some() != j.graph_version.is_some() || j.graph_version == Some(0) {
        return Err("graph_id and graph_version belong together".into());
    }
    if j.node_id.is_some() && j.graph_id.is_none() {
        return Err("node_id without a graph".into());
    }
    match j.job_kind {
        VerificationJobKind::NodeVerify => {
            if j.task_id.is_none() || j.attempt_id.is_none() {
                return Err("node_verify needs task_id and attempt_id".into());
            }
            positive("task_rev", j.task_rev.unwrap_or(0))?;
            sha256_hex("manifest_digest", j.manifest_digest.as_deref().unwrap_or(""))
        }
        // A single task can need a candidate too, before it is published.
        VerificationJobKind::BuildCandidate if j.graph_id.is_none() && j.task_id.is_none() => {
            Err("build_candidate needs a graph or a task".into())
        }
        VerificationJobKind::BuildCandidate => Ok(()),
        VerificationJobKind::ComposeBaseline | VerificationJobKind::IntegrateGraph => {
            if j.graph_id.is_none() { Err("job needs a graph".into()) } else { Ok(()) }
        }
    }
}

fn validate_content(frame: &RunnerControlFrameV2) -> Result<(), String> {
    match frame {
        RunnerControlFrameV2::VerificationJobLease(f) => {
            validate_identity(&f.job)?;
            id("session", &f.session)?;
            positive("ttl_ms", f.ttl_ms)?;
            f.write_policy.validate()
        }
        RunnerControlFrameV2::VerificationJobRenew(f) => validate_identity(&f.job),
        RunnerControlFrameV2::VerificationJobCancel(f) => {
            id("assignment_id", &f.assignment_id)?;
            positive("job_gen", f.job_gen)?;
            short_text("reason", &f.reason)
        }
        RunnerControlFrameV2::VerificationJobRelease(f) => {
            validate_identity(&f.job)?;
            short_text("detail", &f.detail)
        }
        RunnerControlFrameV2::VerificationJobReport(f) => {
            validate_identity(&f.job)?;
            sha256_hex("result_digest", &f.result_digest)?;
            sha256_hex("log_object", &f.log_object)?;
            short_text("summary", &f.summary)?;
            if f.passed && f.exit_code != 0 {
                return Err("passed with a non-zero exit_code".into());
            }
            let expected = f.job.job_kind.result_kind().filter(|_| f.passed);
            if f.result_kind != expected || f.result_object.is_some() != expected.is_some() {
                return Err("result does not fit job_kind and outcome".into());
            }
            f.result_object.as_deref().map_or(Ok(()), |o| sha256_hex("result_object", o))
        }
        RunnerControlFrameV2::VerificationJobReportAck(f) => {
            id("assignment_id", &f.assignment_id)?;
            positive("job_gen", f.job_gen)?;
            sha256_hex("result_digest", &f.result_digest)?;
            short_text("message", &f.message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn caps(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|c| (*c).to_owned()).collect()
    }
    fn supported() -> BTreeSet<String> {
        caps(wovra_protocol::KNOWN_FEATURES)
    }
    fn required() -> Vec<String> {
        vec![FEATURE_VERIFICATION_JOB_V2.to_owned()]
    }
    fn job(kind: VerificationJobKind) -> VerificationJobIdentity {
        VerificationJobIdentity {
            home_id: "home-1".into(),
            home_epoch: 1,
            job_kind: kind,
            graph_id: Some("g1".into()),
            graph_version: Some(2),
            node_id: Some("n1".into()),
            task_id: Some("t1".into()),
            attempt_id: Some("t1/a1".into()),
            task_rev: Some(4),
            manifest_digest: Some("a".repeat(64)),
            job_gen: 1,
            assignment_id: "va-1".into(),
            verifier_device_id: "mac-2".into(),
            policy_generation: 3,
            input_digest: "b".repeat(64),
        }
    }
    fn report(kind: VerificationJobKind) -> VerificationJobReport {
        VerificationJobReport {
            schema_version: 2,
            required_capabilities: required(),
            job: job(kind),
            passed: true,
            exit_code: 0,
            result_digest: "c".repeat(64),
            log_object: "d".repeat(64),
            result_kind: kind.result_kind(),
            result_object: kind.result_kind().map(|_| "e".repeat(64)),
            trust: VerificationTrustLevel::IndependentVerified,
            summary: String::new(),
            proof: None,
        }
    }
    fn lease(write_policy: WritePolicySpec) -> RunnerControlFrameV2 {
        RunnerControlFrameV2::VerificationJobLease(Box::new(VerificationJobLease {
            schema_version: 2,
            required_capabilities: required(),
            job: job(VerificationJobKind::NodeVerify),
            session: "main".into(),
            ttl_ms: 45_000,
            write_policy,
            input_trust: VerificationTrustLevel::IndependentVerified,
        }))
    }
    fn frames() -> Vec<RunnerControlFrameV2> {
        vec![
            lease(WritePolicySpec::ReadOnlySnapshot { allowed_read_paths: vec![] }),
            RunnerControlFrameV2::VerificationJobRenew(VerificationJobRenew {
                schema_version: 2,
                required_capabilities: required(),
                job: job(VerificationJobKind::BuildCandidate),
            }),
            RunnerControlFrameV2::VerificationJobCancel(VerificationJobCancel {
                schema_version: 2,
                required_capabilities: required(),
                assignment_id: "va-1".into(),
                job_gen: 1,
                reason: "cancelled".into(),
            }),
            RunnerControlFrameV2::VerificationJobRelease(VerificationJobRelease {
                schema_version: 2,
                required_capabilities: required(),
                job: job(VerificationJobKind::ComposeBaseline),
                reason: VerificationJobReleaseReason::Indeterminate,
                detail: String::new(),
            }),
            RunnerControlFrameV2::VerificationJobReport(Box::new(report(
                VerificationJobKind::IntegrateGraph,
            ))),
            RunnerControlFrameV2::VerificationJobReportAck(VerificationJobReportAck {
                schema_version: 2,
                required_capabilities: required(),
                assignment_id: "va-1".into(),
                job_gen: 1,
                result_digest: "c".repeat(64),
                accepted: true,
                message: String::new(),
            }),
        ]
    }

    #[test]
    fn every_frame_round_trips_and_fails_closed() {
        for frame in frames() {
            let value = serde_json::to_value(&frame).unwrap();
            let name = value["type"].as_str().unwrap().to_owned();
            assert!(name.starts_with("verification_job_"), "{name}");
            let decode = |v: &Value| decode_runner_control(&v.to_string(), &supported());
            assert_eq!(decode(&value), Ok(RunnerControlMessage::V2(Box::new(frame.clone()))), "{name}");

            let with = |key: &str, v: Value| {
                let mut changed = value.clone();
                changed[key] = v;
                changed
            };
            for version in [0u64, 1, 3, u64::MAX] {
                assert_eq!(
                    decode(&with("schema_version", json!(version))),
                    Err(RunnerFrameError::UnsupportedVersion(version)),
                    "{name}"
                );
            }
            for bad in [json!("2"), json!(2.5), json!(-2)] {
                assert!(matches!(decode(&with("schema_version", bad)), Err(RunnerFrameError::Invalid(_))));
            }
            // Without a version it is no version 1 frame either.
            let mut unversioned = value.clone();
            unversioned.as_object_mut().unwrap().remove("schema_version");
            assert!(matches!(decode(&unversioned), Err(RunnerFrameError::Invalid(_))), "{name}");

            assert!(
                matches!(decode(&with("future_limit", json!(1))), Err(RunnerFrameError::Invalid(_))),
                "{name}"
            );
            if value.get("job").is_some() {
                let mut nested = value.clone();
                nested["job"]["future_limit"] = json!(1);
                assert!(matches!(decode(&nested), Err(RunnerFrameError::Invalid(_))), "{name}");
            }

            assert_eq!(
                decode(&with("required_capabilities", json!([FEATURE_VERIFICATION_JOB_V2, "time_travel"]))),
                Err(RunnerFrameError::UnsupportedCapability("time_travel".into())),
                "{name}"
            );
            assert_eq!(
                decode(&with("required_capabilities", json!([]))),
                Err(RunnerFrameError::UndeclaredCapability(FEATURE_VERIFICATION_JOB_V2)),
                "{name}"
            );
            // The same frame at a peer that never agreed on jobs.
            assert_eq!(
                validate_runner_frame_capabilities(&frame, &caps(&["effects"])),
                Err(RunnerFrameError::UnsupportedCapability(FEATURE_VERIFICATION_JOB_V2.into())),
                "{name}"
            );
        }
    }

    #[test]
    fn version_1_frames_are_read_as_before() {
        let text = json!({
            "type": "verify_cancel", "task_id": "t1", "attempt_id": "a1", "assignment_id": "v1", "reason": "r"
        });
        let got = decode_runner_control(&text.to_string(), &BTreeSet::new()).unwrap();
        let RunnerControlMessage::V1(frame) = got else { panic!("{got:?}") };
        assert!(matches!(*frame, RunnerControlFrame::VerifyCancel { .. }));
        // A version 1 frame cannot be passed off as version 2.
        let mut versioned = text;
        versioned["schema_version"] = json!(2);
        assert!(decode_runner_control(&versioned.to_string(), &supported()).is_err());
    }

    #[test]
    fn write_policies_refuse_empty_subsets_and_unsafe_paths() {
        let subset = |paths: &[&str], read: &[&str]| WritePolicySpec::WriteSubset {
            allowed_paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            allowed_read_paths: read.iter().map(|p| (*p).to_owned()).collect(),
        };
        assert_eq!(subset(&["src/a.rs", ".github/x.yml"], &["docs"]).validate(), Ok(()));
        assert_eq!(WritePolicySpec::DenyAll {}.validate(), Ok(()));
        assert!(subset(&[], &["src"]).validate().unwrap_err().starts_with(ERR_EMPTY_WRITE_SUBSET));
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/../b",
            "a/..",
            "/etc/passwd",
            "~/x",
            "C:/x",
            "a\\b",
            "\\\\srv\\x",
            "a//b",
            "a/",
            "./a",
            "*",
            "src/**",
            "a\u{0}b",
            ".git",
            "sub/.GIT/hooks",
            "GIT~1/config",
            "nul",
            "x/COM1.txt",
            "a. ",
            "a\u{200b}b",
        ] {
            for policy in [
                subset(&["ok", bad], &[]),
                subset(&["ok"], &[bad]),
                WritePolicySpec::ReadOnlySnapshot { allowed_read_paths: vec![bad.into()] },
            ] {
                assert!(policy.validate().unwrap_err().starts_with(ERR_UNSAFE_PATH), "{bad:?}");
            }
        }
        // An invalid policy makes the whole lease invalid.
        assert!(validate_runner_frame_capabilities(&lease(subset(&[], &[])), &supported()).is_err());
        assert!(validate_runner_frame_capabilities(&lease(subset(&["../x"], &[])), &supported()).is_err());
        assert_eq!(validate_runner_frame_capabilities(&lease(subset(&["a"], &[])), &supported()), Ok(()));

        for text in [
            r#"{"mode":"write_subset"}"#,
            r#"{"mode":"write_subset","allowed_paths":null}"#,
            r#"{"mode":"write_subset","allowed_paths":["a"],"unrestricted":true}"#,
            r#"{"mode":"deny_all","allowed_paths":["a"]}"#,
            r#"{"mode":"read_only_snapshot","allowed_paths":["a"]}"#,
            r#"{"mode":"unrestricted"}"#,
            "{}",
        ] {
            assert!(serde_json::from_str::<WritePolicySpec>(text).is_err(), "{text}");
        }
        let policy: WritePolicySpec = serde_json::from_str(r#"{"mode":"deny_all"}"#).unwrap();
        assert_eq!(policy, WritePolicySpec::DenyAll {});
    }

    #[test]
    fn self_verification_is_never_laundered() {
        use VerificationTrustLevel::{IndependentVerified as I, SelfVerifiedSingleHost as S};
        let combine = VerificationTrustLevel::combine;
        assert_eq!(combine(I, I), I);
        for (a, b) in [(I, S), (S, I), (S, S)] {
            assert_eq!(combine(a, b), S);
        }
        for a in [I, S] {
            for b in [I, S] {
                assert_eq!(combine(a, b), combine(b, a));
                for c in [I, S] {
                    assert_eq!(combine(combine(a, b), c), combine(a, combine(b, c)));
                }
            }
        }
        assert_eq!([S, I, I, I].into_iter().reduce(combine), Some(S));
        assert!(I.allows_unattended_publish() && !S.allows_unattended_publish());
    }

    #[test]
    fn kind_policy_and_result_belong_together() {
        use {ResultKindSpec as R, TaskKindSpec as T};
        let read = WritePolicySpec::ReadOnlySnapshot { allowed_read_paths: vec![] };
        let write =
            WritePolicySpec::WriteSubset { allowed_paths: vec!["a".into()], allowed_read_paths: vec![] };
        assert_eq!(T::CodeEdit.check(&write, R::GitArtifact), Ok(()));
        for planning in [T::LeadPlan, T::LeadReplan] {
            assert_eq!(planning.check(&read, R::StructuredLeadOutcome), Ok(()));
            assert!(planning.check(&write, R::StructuredLeadOutcome).is_err());
            assert!(planning.check(&WritePolicySpec::DenyAll {}, R::StructuredLeadOutcome).is_err());
            assert!(planning.check(&read, R::GitArtifact).is_err());
        }
        assert!(T::CodeEdit.check(&write, R::IntegrationArtifact).is_err());
    }

    #[test]
    fn job_identity_and_report_must_be_complete() {
        use VerificationJobKind::*;
        let check = |r: VerificationJobReport| {
            validate_runner_frame_capabilities(
                &RunnerControlFrameV2::VerificationJobReport(Box::new(r)),
                &supported(),
            )
        };
        for kind in [NodeVerify, ComposeBaseline, BuildCandidate, IntegrateGraph] {
            assert_eq!(check(report(kind)), Ok(()), "{kind:?}");
        }
        type Change = fn(&mut VerificationJobReport);
        let bad: [(&str, VerificationJobKind, Change); 15] = [
            ("attempt", NodeVerify, |r| r.job.attempt_id = None),
            ("task", NodeVerify, |r| r.job.task_id = None),
            ("task_rev", NodeVerify, |r| r.job.task_rev = None),
            ("zero task_rev", NodeVerify, |r| r.job.task_rev = Some(0)),
            ("manifest", NodeVerify, |r| r.job.manifest_digest = None),
            ("half a graph", NodeVerify, |r| r.job.graph_version = None),
            ("no graph", IntegrateGraph, |r| {
                (r.job.graph_id, r.job.graph_version, r.job.node_id) = (None, None, None)
            }),
            ("assignment", NodeVerify, |r| r.job.assignment_id.clear()),
            ("job_gen", NodeVerify, |r| r.job.job_gen = 0),
            ("input", NodeVerify, |r| r.job.input_digest = "B".repeat(64)),
            ("no log", NodeVerify, |r| r.log_object.clear()),
            ("no digest", NodeVerify, |r| r.result_digest.clear()),
            ("passed with exit 1", NodeVerify, |r| r.exit_code = 1),
            ("wrong result", BuildCandidate, |r| r.result_kind = Some(ResultKindSpec::GitArtifact)),
            ("result of a failure", BuildCandidate, |r| (r.passed, r.exit_code) = (false, 1)),
        ];
        for (name, kind, change) in bad {
            let mut r = report(kind);
            change(&mut r);
            assert!(matches!(check(r), Err(RunnerFrameError::Invalid(_))), "{name} accepted");
        }
    }
}
