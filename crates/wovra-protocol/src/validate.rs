use crate::{
    FEATURE_COMPACTED_BATCH, Feed, MAX_BLOCK_BYTES, MAX_CHUNK_BYTES, MAX_GRAPH_CONCURRENCY, MAX_GRAPH_DEPTH,
    MAX_GRAPH_NODES, MAX_LEAD_OUTCOME_BYTES, MAX_MEMORY_BYTES, MAX_PAGE_BLOCKS, body_features,
    thaw_lead_outcome,
    v1::{self, command::Kind, envelope::Body, event},
};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("frame of {len} bytes exceeds {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported required feature {0:?}")]
    UnsupportedFeature(String),
    #[error("command payload has unknown fields or a non-canonical encoding")]
    NotCanonical,
    #[error("missing field {0}")]
    Missing(&'static str),
    #[error("invalid field {0}: {1}")]
    Invalid(&'static str, &'static str),
}

impl From<prost::DecodeError> for ProtocolError {
    fn from(e: prost::DecodeError) -> Self {
        ProtocolError::Malformed(e.to_string())
    }
}

type R = Result<(), ProtocolError>;

const MAX_ID: usize = 200;
/// Ids that get embedded in derived ids.
const MAX_SHORT_ID: usize = 64;

fn id_within(name: &'static str, s: &str, max: usize) -> R {
    if s.is_empty() {
        return Err(ProtocolError::Missing(name));
    }
    if s.len() > max {
        return Err(ProtocolError::Invalid(name, "too long"));
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/#".contains(&b)) {
        return Err(ProtocolError::Invalid(name, "unexpected character"));
    }
    Ok(())
}
fn id(name: &'static str, s: &str) -> R {
    id_within(name, s, MAX_ID)
}
fn short_id(name: &'static str, s: &str) -> R {
    id_within(name, s, MAX_SHORT_ID)
}
/// Whether a Home can be called that. No device connects to one with another name.
pub fn is_home_id(s: &str) -> bool {
    short_id("home_id", s).is_ok()
}
/// A short id without ":", for ids that are followed by another part in an item key.
fn key_id(name: &'static str, s: &str) -> R {
    short_id(name, s)?;
    if s.contains(':') { Err(ProtocolError::Invalid(name, "unexpected character")) } else { Ok(()) }
}
fn opt_id(name: &'static str, s: &str) -> R {
    if s.is_empty() { Ok(()) } else { id(name, s) }
}
fn positive(name: &'static str, v: u64) -> R {
    if v == 0 { Err(ProtocolError::Missing(name)) } else { Ok(()) }
}
fn at_most(name: &'static str, len: usize, max: usize) -> R {
    if len > max { Err(ProtocolError::Invalid(name, "too large")) } else { Ok(()) }
}
fn digest(name: &'static str, d: &[u8]) -> R {
    if d.len() == 32 { Ok(()) } else { Err(ProtocolError::Invalid(name, "expected 32 bytes")) }
}
/// Known, and not the zero "unspecified" value.
fn known<E: TryFrom<i32>>(name: &'static str, v: i32) -> R {
    if v == 0 {
        return Err(ProtocolError::Missing(name));
    }
    E::try_from(v).map(|_| ()).map_err(|_| ProtocolError::Invalid(name, "unknown value"))
}
fn feed(s: &str) -> R {
    id("feed", s)?;
    s.parse::<Feed>().map(|_| ()).map_err(|()| ProtocolError::Invalid("feed", "unknown feed"))
}
fn lease(r: &Option<v1::LeaseRef>) -> R {
    let r = r.as_ref().ok_or(ProtocolError::Missing("ref"))?;
    id("ref.task", &r.task)?;
    id("ref.attempt", &r.attempt)?;
    positive("ref.epoch", r.epoch)?;
    positive("ref.fence", r.fence)
}

fn text(name: &'static str, s: &str, max: usize) -> R {
    if s.trim().is_empty() {
        return Err(ProtocolError::Missing(name));
    }
    at_most(name, s.len(), max)
}

const MAX_TITLE: usize = 200;
const MAX_COMMAND_LINE: usize = 4096;
const MAX_PATHS: usize = 256;
const MAX_LIST: usize = 32;

/// Checks one path of a write policy: relative to the repository root and spelled in the one
/// way that means the same on every platform. The runner's JSON frames use the same rule.
pub fn validate_relative_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("empty path");
    }
    if path.len() > 1024 {
        return Err("path too long");
    }
    if path.starts_with(['/', '~']) || path.contains('\\') || path.contains(':') {
        return Err("path is not relative");
    }
    if path.contains(['*', '?']) {
        return Err("wildcard in path");
    }
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    if path.contains(hidden) {
        return Err("invisible character in path");
    }
    for part in path.split('/') {
        if part == ".." {
            return Err("path leaves the repository");
        }
        if part.is_empty() || part == "." {
            return Err("path is not normalised");
        }
        if part.ends_with(['.', ' ']) || part.starts_with(' ') {
            return Err("path component Windows would rename");
        }
        if part.eq_ignore_ascii_case(".git") {
            return Err("path inside .git");
        }
        let stem = part.split('.').next().unwrap_or(part).trim_end().to_ascii_lowercase();
        let device = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
            || ["com", "lpt"].iter().any(|d| {
                stem.strip_prefix(d).is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'))
            });
        if device {
            return Err("path names a Windows device");
        }
        // An 8.3 alias such as `GIT~1` could stand for a protected name.
        if part.len() <= 12 && part.as_bytes().windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit()) {
            return Err("path looks like a Windows short name");
        }
    }
    Ok(())
}

fn paths(name: &'static str, list: &[String]) -> R {
    at_most(name, list.len(), MAX_PATHS)?;
    list.iter().try_for_each(|p| validate_relative_path(p).map_err(|why| ProtocolError::Invalid(name, why)))
}

pub fn validate_write_policy(p: &v1::WritePolicy) -> R {
    use v1::write_policy::Policy;
    match p.policy.as_ref().ok_or(ProtocolError::Missing("write_policy"))? {
        Policy::DenyAll(_) => Ok(()),
        Policy::ReadOnlySnapshot(r) => paths("allowed_read_paths", &r.allowed_read_paths),
        Policy::WriteSubset(w) => {
            if w.allowed_paths.is_empty() {
                return Err(ProtocolError::Invalid("allowed_paths", "empty write subset"));
            }
            paths("allowed_paths", &w.allowed_paths)?;
            paths("allowed_read_paths", &w.allowed_read_paths)
        }
    }
}

/// Kind, policy and result belong together; none may be left out or contradict another.
fn work(kind: i32, policy: &Option<v1::WritePolicy>, result: i32) -> R {
    use v1::{ResultKind, TaskKind, write_policy::Policy};
    known::<TaskKind>("task_kind", kind)?;
    known::<ResultKind>("result_kind", result)?;
    let policy = policy.as_ref().ok_or(ProtocolError::Missing("write_policy"))?;
    validate_write_policy(policy)?;
    let expected = match TaskKind::try_from(kind).unwrap_or_default() {
        TaskKind::Unspecified => return Err(ProtocolError::Missing("task_kind")),
        TaskKind::CodeEdit => ResultKind::GitArtifact,
        TaskKind::LeadPlan | TaskKind::LeadReplan => {
            if !matches!(policy.policy, Some(Policy::ReadOnlySnapshot(_))) {
                return Err(ProtocolError::Invalid("write_policy", "planning must be read-only"));
            }
            ResultKind::StructuredLeadOutcome
        }
        TaskKind::ComposeBaseline => ResultKind::ComposedBaselineArtifact,
        TaskKind::BuildCandidate => ResultKind::CandidateBuildArtifact,
        TaskKind::IntegrateGraph => ResultKind::IntegrationArtifact,
    };
    if result != expected as i32 {
        return Err(ProtocolError::Invalid("result_kind", "does not fit task_kind"));
    }
    Ok(())
}

pub fn validate_graph_plan(p: &v1::GraphPlan) -> R {
    text("title", &p.title, MAX_TITLE)?;
    at_most("goal", p.goal.len(), MAX_BLOCK_BYTES)?;
    opt_id("base", &p.base)?;
    opt_id("target_branch", &p.target_branch)?;
    positive("budget_units", p.budget_units)?;
    at_most("max_depth", p.max_depth as usize, MAX_GRAPH_DEPTH as usize)?;
    at_most("max_concurrency", p.max_concurrency as usize, MAX_GRAPH_CONCURRENCY as usize)?;
    at_most("combo_test_cmd", p.combo_test_cmd.len(), MAX_COMMAND_LINE)?;
    if p.nodes.is_empty() {
        return Err(ProtocolError::Missing("nodes"));
    }
    at_most("nodes", p.nodes.len(), MAX_GRAPH_NODES)?;
    let mut ids = BTreeSet::new();
    let mut budget = 0u64;
    for n in &p.nodes {
        key_id("node_id", &n.node_id)?;
        // Without case, so two nodes can never be confused in logs or references.
        if !ids.insert(n.node_id.to_ascii_lowercase()) {
            return Err(ProtocolError::Invalid("node_id", "duplicate"));
        }
        text("node.title", &n.title, MAX_TITLE)?;
        at_most("node.goal", n.goal.len(), MAX_BLOCK_BYTES)?;
        at_most("non_goals", n.non_goals.len(), MAX_LIST)?;
        n.non_goals.iter().try_for_each(|g| at_most("non_goals", g.len(), 1024))?;
        at_most("deps", n.deps.len(), MAX_GRAPH_NODES)?;
        work(n.task_kind, &n.write_policy, n.result_kind)?;
        at_most("verify_cmd", n.verify_cmd.len(), MAX_COMMAND_LINE)?;
        positive("node.budget_units", n.budget_units)?;
        budget = budget
            .checked_add(n.budget_units)
            .ok_or(ProtocolError::Invalid("budget_units", "nodes exceed the graph budget"))?;
        opt_id("engine", &n.engine)?;
        at_most("model", n.model.len(), MAX_ID)?;
        at_most("needs", n.needs.len(), MAX_LIST)?;
        n.needs.iter().try_for_each(|x| short_id("needs", x))?;
    }
    if budget > p.budget_units {
        return Err(ProtocolError::Invalid("budget_units", "nodes exceed the graph budget"));
    }
    // Relax until every node has a depth; a round without progress means a cycle.
    let known_ids: BTreeSet<&str> = p.nodes.iter().map(|n| n.node_id.as_str()).collect();
    if p.nodes.iter().flat_map(|n| &n.deps).any(|d| !known_ids.contains(d.as_str())) {
        return Err(ProtocolError::Invalid("deps", "unknown node"));
    }
    let mut depths: BTreeMap<&str, u32> = BTreeMap::new();
    while depths.len() < p.nodes.len() {
        let before = depths.len();
        for n in &p.nodes {
            let above: Option<Vec<u32>> = n.deps.iter().map(|d| depths.get(d.as_str()).copied()).collect();
            if let Some(above) = above {
                depths.insert(&n.node_id, 1 + above.into_iter().max().unwrap_or(0));
            }
        }
        if depths.len() == before {
            return Err(ProtocolError::Invalid("deps", "cycle"));
        }
    }
    // Home applies its own default when the plan names no limit; the ceiling always holds.
    let limit = if p.max_depth == 0 { MAX_GRAPH_DEPTH } else { p.max_depth };
    if depths.values().any(|d| *d > limit) {
        return Err(ProtocolError::Invalid("deps", "graph is too deep"));
    }
    Ok(())
}

fn plan(p: &Option<v1::GraphPlan>) -> R {
    validate_graph_plan(p.as_ref().ok_or(ProtocolError::Missing("plan"))?)
}

pub fn validate_lead_outcome(o: &v1::LeadOutcome) -> R {
    use v1::lead_outcome::Outcome;
    at_most("lead_outcome", o.encoded_len(), MAX_LEAD_OUTCOME_BYTES)?;
    match o.outcome.as_ref().ok_or(ProtocolError::Missing("lead_outcome"))? {
        Outcome::DirectReply(m) => text("text", &m.text, MAX_LEAD_OUTCOME_BYTES),
        Outcome::AskUser(m) => {
            text("question", &m.question, MAX_BLOCK_BYTES)?;
            at_most("options", m.options.len(), MAX_LIST)?;
            m.options.iter().try_for_each(|x| text("options", x, 1024))
        }
        Outcome::ProposeGraph(m) => {
            key_id("graph_id", &m.graph_id)?;
            plan(&m.plan)
        }
    }
}

fn lead_binding(b: &Option<v1::LeadOutcomeBinding>) -> R {
    let b = b.as_ref().ok_or(ProtocolError::Missing("binding"))?;
    lease(&b.r#ref)?;
    key_id("turn_id", &b.turn_id)?;
    positive("task_rev", b.task_rev)
}

/// The feed that memory of this scope belongs to.
fn memory_scope(s: &Option<v1::MemoryScopeRef>) -> Result<Feed, ProtocolError> {
    use v1::MemoryScopeProto as Scope;
    let s = s.as_ref().ok_or(ProtocolError::Missing("scope"))?;
    known::<Scope>("scope", s.scope)?;
    let scope = Scope::try_from(s.scope).unwrap_or_default();
    if (scope != Scope::Project && !s.project_id.is_empty()) || (scope != Scope::Task && !s.task.is_empty()) {
        return Err(ProtocolError::Invalid("scope", "names something outside the scope"));
    }
    let feed = match scope {
        Scope::Unspecified => return Err(ProtocolError::Missing("scope")),
        Scope::User => Feed::MemoryUser,
        Scope::Project => {
            short_id("project_id", &s.project_id)?;
            Feed::MemoryProject(s.project_id.clone())
        }
        Scope::Task => {
            short_id("task", &s.task)?;
            Feed::MemoryTask(s.task.clone())
        }
    };
    // Some names are kept from being feeds, and then nothing may be filed under them.
    if feed.to_string().parse() != Ok(feed.clone()) {
        return Err(ProtocolError::Invalid("scope", "not a shareable scope"));
    }
    Ok(feed)
}

fn memory_origin(scope: &Feed, source: i32, models: &[String]) -> R {
    use v1::MemorySourceProto as Source;
    known::<Source>("source", source)?;
    at_most("allowed_models", models.len(), MAX_LIST)?;
    models.iter().try_for_each(|m| text("allowed_models", m, MAX_ID))?;
    let third_party = matches!(Source::try_from(source), Ok(Source::WebContent | Source::RepoFile));
    if third_party && !matches!(scope, Feed::MemoryProject(_)) {
        return Err(ProtocolError::Invalid("source", "may only describe a project"));
    }
    Ok(())
}

fn memory_text(title: &str, content: &str) -> R {
    text("title", title, MAX_TITLE)?;
    text("content", content, MAX_MEMORY_BYTES)
}

/// Known, or not established yet.
fn trust_so_far(v: i32) -> R {
    if v == 0 { Ok(()) } else { known::<v1::VerificationTrust>("verification_trust", v) }
}

fn effect_target(kind: i32, target: &str, expected_old: &str) -> R {
    known::<v1::EffectKindV2>("kind", kind)?;
    text("target", target, 1024)?;
    at_most("expected_old", expected_old.len(), 1024)?;
    if kind == v1::EffectKindV2::GitPublish as i32 && expected_old.is_empty() {
        return Err(ProtocolError::Missing("expected_old"));
    }
    Ok(())
}

pub fn validate_command(cmd: &v1::Command) -> R {
    match cmd.kind.as_ref().ok_or(ProtocolError::Missing("command.kind"))? {
        Kind::Submit(m) => {
            short_id("task", &m.task)?;
            short_id("session", &m.session)?;
            at_most("text", m.text.len(), MAX_BLOCK_BYTES)?;
            if m.text.is_empty() && m.input.is_empty() {
                return Err(ProtocolError::Missing("text or input"));
            }
            opt_id("input", &m.input)?;
            opt_id("base", &m.base)?;
            at_most("needs", m.needs.len(), 32)?;
            m.needs.iter().try_for_each(|n| short_id("needs", n))?;
            if !m.pinned_runner.is_empty() {
                short_id("pinned_runner", &m.pinned_runner)?;
            }
            positive("budget_units", m.budget_units)
        }
        Kind::FollowUp(m) => {
            short_id("task", &m.task)?;
            positive("expected_rev", m.expected_rev)?;
            if m.text.is_empty() {
                return Err(ProtocolError::Missing("text"));
            }
            at_most("text", m.text.len(), MAX_BLOCK_BYTES)
        }
        Kind::Pause(v1::Pause { task, expected_rev }) | Kind::Resume(v1::Resume { task, expected_rev }) => {
            short_id("task", task)?;
            positive("expected_rev", *expected_rev)
        }
        Kind::Cancel(m) => {
            short_id("task", &m.task)?;
            if m.submit_command.is_empty() {
                positive("expected_rev", m.expected_rev)
            } else {
                short_id("submit_command", &m.submit_command)
            }
        }
        Kind::Decide(m) => {
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            known::<v1::Verdict>("verdict", m.verdict)
        }
        Kind::DeleteBlock(m) => {
            short_id("session", &m.session)?;
            id("block_id", &m.block_id)?;
            positive("expected_rev", m.expected_rev)
        }
        Kind::ResolveTask(m) => {
            short_id("task", &m.task)?;
            positive("expected_rev", m.expected_rev)?;
            known::<v1::Resolution>("resolution", m.resolution)
        }
        Kind::ResolveEffect(m) => {
            id("action_id", &m.action_id)?;
            if m.happened && m.receipt.is_empty() {
                return Err(ProtocolError::Missing("receipt"));
            }
            at_most("receipt", m.receipt.len(), 4096)
        }
        Kind::RevokeDevice(m) => short_id("device", &m.device),
        Kind::SetSessionAccess(m) => {
            short_id("device", &m.device)?;
            if m.all_sessions && !m.sessions.is_empty() {
                return Err(ProtocolError::Invalid("sessions", "conflicts with all_sessions"));
            }
            at_most("sessions", m.sessions.len(), 4096)?;
            m.sessions.iter().try_for_each(|s| short_id("sessions", s))
        }
        Kind::ConfirmIsolation(m) => {
            if m.evidence.trim().is_empty() {
                return Err(ProtocolError::Missing("evidence"));
            }
            at_most("evidence", m.evidence.len(), 4096)
        }
        Kind::CreateGraph(m) => {
            key_id("graph_id", &m.graph_id)?;
            short_id("session", &m.session)?;
            plan(&m.plan)
        }
        Kind::DecideGraphPlan(m) => {
            key_id("graph_id", &m.graph_id)?;
            positive("graph_version", m.graph_version)?;
            digest("plan_digest", &m.plan_digest)?;
            positive("policy_generation", m.policy_generation)?;
            positive("expires_at_ms", m.expires_at_ms)?;
            known::<v1::Verdict>("verdict", m.verdict)
        }
        Kind::CancelGraph(m) => {
            key_id("graph_id", &m.graph_id)?;
            if m.create_command.is_empty() {
                positive("expected_rev", m.expected_rev)
            } else {
                short_id("create_command", &m.create_command)
            }
        }
        Kind::TriggerReplan(m) => {
            key_id("graph_id", &m.graph_id)?;
            positive("graph_version", m.graph_version)?;
            positive("expected_rev", m.expected_rev)?;
            text("reason", &m.reason, 4096)
        }
        Kind::ProposeMemory(m) => {
            short_id("proposal_id", &m.proposal_id)?;
            let scope = memory_scope(&m.scope)?;
            memory_text(&m.title, &m.content)?;
            memory_origin(&scope, m.source, &m.allowed_models)
        }
        Kind::DecideMemoryProposal(m) => {
            short_id("proposal_id", &m.proposal_id)?;
            positive("expected_version", m.expected_version)?;
            digest("content_digest", &m.content_digest)?;
            known::<v1::Verdict>("verdict", m.verdict)
        }
        Kind::DeleteMemory(m) => {
            short_id("memory_id", &m.memory_id)?;
            memory_scope(&m.scope)?;
            positive("expected_version", m.expected_version)
        }
        Kind::DecideV2(m) => {
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            known::<v1::EffectKindV2>("kind", m.kind)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            positive("expires_at_ms", m.expires_at_ms)?;
            known::<v1::VerificationTrust>("verification_trust", m.verification_trust)?;
            known::<v1::Verdict>("verdict", m.verdict)
        }
        Kind::ResolveGraphConflict(m) => {
            key_id("graph_id", &m.graph_id)?;
            positive("graph_version", m.graph_version)?;
            positive("expected_rev", m.expected_rev)?;
            known::<v1::GraphConflictResolution>("resolution", m.resolution)
        }
        Kind::ResolveEffectV2(m) => {
            id("action_id", &m.action_id)?;
            positive("send_gen", m.send_gen)?;
            if m.happened && m.receipt.trim().is_empty() {
                return Err(ProtocolError::Missing("receipt"));
            }
            at_most("receipt", m.receipt.len(), 4096)
        }
    }
}

fn blocks(list: &[v1::Block], from: u64, to: u64) -> R {
    at_most("blocks", list.len(), MAX_PAGE_BLOCKS)?;
    let mut prev = 0;
    for b in list {
        block(b)?;
        if b.ord <= prev {
            return Err(ProtocolError::Invalid("blocks", "not ascending by ord"));
        }
        if b.ord < from || b.ord > to {
            return Err(ProtocolError::Invalid("blocks", "outside declared coverage"));
        }
        prev = b.ord;
    }
    if from > to || (from == 0) != (to == 0) {
        return Err(ProtocolError::Invalid("covers", "inconsistent range"));
    }
    // Coverage is a claim that every ord in the range is present.
    if from > 0 && to - from + 1 != list.len() as u64 {
        return Err(ProtocolError::Invalid("covers", "range has unreported gaps"));
    }
    Ok(())
}

fn block(b: &v1::Block) -> R {
    id("block_id", &b.block_id)?;
    positive("ord", b.ord)?;
    positive("rev", b.rev)?;
    at_most("text", b.text.len(), MAX_BLOCK_BYTES)?;
    known::<v1::Author>("author", b.author)?;
    if b.deleted && !b.text.is_empty() {
        return Err(ProtocolError::Invalid("text", "present on a deleted block"));
    }
    Ok(())
}

fn items(list: &[v1::Event], feed: &str, generation: u64) -> R {
    for e in list {
        validate_event(e)?;
        if e.feed != feed || e.generation != generation {
            return Err(ProtocolError::Invalid("items", "belongs to another feed"));
        }
        if matches!(
            e.kind,
            Some(event::Kind::BlockAppended(_) | event::Kind::BlockSealed(_) | event::Kind::BlockDeleted(_))
        ) {
            return Err(ProtocolError::Invalid("items", "block events are not items"));
        }
    }
    Ok(())
}

pub fn validate_event(e: &v1::Event) -> R {
    feed(&e.feed)?;
    positive("generation", e.generation)?;
    positive("seq", e.seq)?;
    opt_id("cause", &e.cause)?;
    // Newer events are tied to the feed whose readers may see them, so that a misfiled one
    // cannot reach anybody else. `feed` has been checked above.
    let filed = e.feed.parse::<Feed>().unwrap_or(Feed::Directory);
    let belongs = |ok: bool| {
        if ok { Ok(()) } else { Err(ProtocolError::Invalid("feed", "wrong feed for this event")) }
    };
    match e.kind.as_ref().ok_or(ProtocolError::Missing("event.kind"))? {
        event::Kind::BlockAppended(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)?;
            known::<v1::Author>("author", m.author)?;
            let end = m.base_offset.saturating_add(m.text.len() as u64);
            at_most("text", end.try_into().unwrap_or(usize::MAX), MAX_BLOCK_BYTES)
        }
        event::Kind::BlockSealed(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)?;
            digest("sha256", &m.sha256)
        }
        event::Kind::BlockDeleted(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)
        }
        event::Kind::TaskChanged(m) => {
            short_id("task", &m.task)?;
            positive("rev", m.rev)?;
            short_id("session", &m.session)?;
            known::<v1::TaskState>("state", m.state)
        }
        event::Kind::ApprovalChanged(m) => {
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            short_id("task", &m.task)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            known::<v1::ApprovalState>("state", m.state)
        }
        event::Kind::InputProgress(m) => {
            short_id("task", &m.task)?;
            positive("input_no", m.input_no)
        }
        event::Kind::GraphChanged(m) => {
            key_id("graph_id", &m.graph_id)?;
            short_id("session", &m.session)?;
            belongs(filed == Feed::Graph(m.session.clone()))?;
            positive("graph_version", m.graph_version)?;
            positive("rev", m.rev)?;
            known::<v1::GraphStatusProto>("status", m.status)?;
            text("title", &m.title, MAX_TITLE)?;
            digest("plan_digest", &m.plan_digest)?;
            trust_so_far(m.verification_trust)?;
            at_most("reason", m.reason.len(), 4096)
        }
        event::Kind::GraphNodeChanged(m) => {
            belongs(matches!(filed, Feed::Graph(_)))?;
            key_id("graph_id", &m.graph_id)?;
            key_id("node_id", &m.node_id)?;
            positive("graph_version", m.graph_version)?;
            positive("rev", m.rev)?;
            known::<v1::GraphNodeStatusProto>("status", m.status)?;
            if !m.task.is_empty() {
                short_id("task", &m.task)?;
                positive("execution_generation", m.execution_generation)?;
            }
            text("title", &m.title, MAX_TITLE)?;
            at_most("deps", m.deps.len(), MAX_GRAPH_NODES)?;
            m.deps.iter().try_for_each(|d| key_id("deps", d))?;
            known::<v1::TaskKind>("task_kind", m.task_kind)?;
            trust_so_far(m.verification_trust)?;
            at_most("reason", m.reason.len(), 4096)
        }
        event::Kind::GraphNodeDeleted(m) => {
            belongs(matches!(filed, Feed::Graph(_)))?;
            key_id("graph_id", &m.graph_id)?;
            key_id("node_id", &m.node_id)?;
            positive("graph_version", m.graph_version)?;
            positive("rev", m.rev)
        }
        event::Kind::MemoryChanged(m) => {
            short_id("memory_id", &m.memory_id)?;
            let scope = memory_scope(&m.scope)?;
            belongs(filed == scope)?;
            positive("version", m.version)?;
            if m.deleted {
                if !(m.title.is_empty() && m.content.is_empty() && m.content_digest.is_empty()) {
                    return Err(ProtocolError::Invalid("content", "present on a deleted memory"));
                }
                return Ok(());
            }
            memory_text(&m.title, &m.content)?;
            digest("content_digest", &m.content_digest)?;
            memory_origin(&scope, m.source, &m.allowed_models)
        }
        event::Kind::MemoryProposalChanged(m) => {
            short_id("proposal_id", &m.proposal_id)?;
            let scope = memory_scope(&m.scope)?;
            belongs(filed == scope)?;
            positive("version", m.version)?;
            known::<v1::MemoryProposalStatusProto>("status", m.status)?;
            opt_id("linked_memory_id", &m.linked_memory_id)?;
            digest("content_digest", &m.content_digest)?;
            if m.status == v1::MemoryProposalStatusProto::Pending as i32 {
                memory_text(&m.title, &m.content)?;
            } else if !(m.title.is_empty() && m.content.is_empty()) {
                return Err(ProtocolError::Invalid("content", "present on a decided proposal"));
            }
            memory_origin(&scope, m.source, &m.allowed_models)
        }
        event::Kind::LeadOutcome(m) => {
            belongs(matches!(filed, Feed::Session(_)))?;
            lead_binding(&m.binding)?;
            validate_lead_outcome(m.outcome.as_ref().ok_or(ProtocolError::Missing("lead_outcome"))?)
        }
        event::Kind::InputAssigned(m) => {
            belongs(matches!(filed, Feed::Session(_)))?;
            short_id("task", &m.task)?;
            positive("input_no", m.input_no)?;
            id("attempt_id", &m.attempt_id)?;
            id("turn_id", &m.turn_id)?;
            id("logical_input_id", &m.logical_input_id)?;
            opt_id("steer_id", &m.steer_id)
        }
        event::Kind::InputSettled(m) => {
            use v1::InputSettlementStateProto as State;
            belongs(matches!(filed, Feed::Session(_)))?;
            short_id("task", &m.task)?;
            positive("input_no", m.input_no)?;
            id("logical_input_id", &m.logical_input_id)?;
            known::<State>("state", m.state)?;
            // Only an engine can apply, refuse or lose an input; the user may drop one before.
            if matches!(State::try_from(m.state), Ok(State::Cancelled | State::UserSkipped)) {
                opt_id("attempt_id", &m.attempt_id)?;
            } else {
                id("attempt_id", &m.attempt_id)?;
            }
            at_most("reason", m.reason.len(), 4096)
        }
        event::Kind::EffectV2Changed(m) => {
            belongs(matches!(filed, Feed::ApprovalsSession(_)))?;
            id("action_id", &m.action_id)?;
            opt_id("task", &m.task)?;
            known::<v1::EffectKindV2>("kind", m.kind)?;
            known::<v1::EffectState>("state", m.state)?;
            let sent = matches!(
                v1::EffectState::try_from(m.state),
                Ok(v1::EffectState::Sending | v1::EffectState::Unknown | v1::EffectState::Done)
            );
            if sent {
                positive("send_gen", m.send_gen)?;
            }
            at_most("receipt", m.receipt.len(), 4096)
        }
        event::Kind::ApprovalV2Changed(m) => {
            belongs(matches!(filed, Feed::ApprovalsSession(_)))?;
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            if m.task.is_empty() && m.graph_id.is_empty() {
                return Err(ProtocolError::Missing("task or graph_id"));
            }
            if !m.task.is_empty() {
                short_id("task", &m.task)?;
            }
            if !m.graph_id.is_empty() {
                key_id("graph_id", &m.graph_id)?;
                positive("graph_version", m.graph_version)?;
            }
            known::<v1::ApprovalState>("state", m.state)?;
            effect_target(m.kind, &m.target, &m.expected_old)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            positive("expires_at_ms", m.expires_at_ms)?;
            known::<v1::VerificationTrust>("verification_trust", m.verification_trust)
        }
    }
}

fn home(h: &Option<v1::HomeIdentity>, required: bool) -> R {
    match h {
        Some(h) => {
            short_id("home_id", &h.home_id)?;
            positive("home.epoch", h.epoch)
        }
        None if required => Err(ProtocolError::Missing("home")),
        None => Ok(()),
    }
}

fn accepted(m: &v1::Accepted) -> R {
    short_id("command_id", &m.command_id)?;
    if m.task.is_empty() {
        return Ok(()); // administrative command
    }
    short_id("task", &m.task)?;
    positive("rev", m.rev)?;
    known::<v1::TaskState>("state", m.state)?;
    opt_id("block_id", &m.block_id)
}

pub fn validate_envelope(env: &v1::Envelope) -> R {
    short_id("workspace", &env.workspace)?;
    id("message_id", &env.message_id)?;
    opt_id("trace_id", &env.trace_id)?;
    let body = env.body.as_ref().ok_or(ProtocolError::Missing("body"))?;
    // Peers from before features were derived from the content send batches without naming the
    // feature. `check_negotiated` still refuses such a batch if the handshake did not allow it.
    let unnamed = |f: &&str| *f != FEATURE_COMPACTED_BATCH && !env.required_features.iter().any(|x| x == f);
    if body_features(body).iter().any(unnamed) {
        return Err(ProtocolError::Missing("required_features"));
    }
    match body {
        Body::Hello(m) => {
            if m.versions.is_empty() {
                return Err(ProtocolError::Missing("versions"));
            }
            for (f, c) in &m.cursors {
                feed(f)?;
                positive("cursor.generation", c.generation)?;
            }
            home(&m.known_home, false)
        }
        Body::Welcome(m) => {
            positive("version", m.version.into())?;
            known::<v1::HomeMode>("mode", m.mode)?;
            home(&m.home, true)
        }
        Body::Error(m) => {
            opt_id("ref_id", &m.ref_id)?;
            known::<v1::ErrorCode>("code", m.code)
        }
        Body::Command(m) => {
            short_id("command_id", &m.command_id)?;
            if m.payload.is_empty() {
                return Err(ProtocolError::Missing("payload"));
            }
            Ok(())
        }
        Body::Query(m) => short_id("command_id", &m.command_id),
        Body::Subscribe(m) => {
            feed(&m.feed)?;
            positive("subscription", m.subscription)?;
            positive("after.generation", m.after.as_ref().ok_or(ProtocolError::Missing("after"))?.generation)
        }
        Body::SnapshotRequest(m) => {
            feed(&m.feed)?;
            positive("subscription", m.subscription)?;
            at_most("tail_blocks", m.tail_blocks as usize, MAX_PAGE_BLOCKS)
        }
        Body::HistoryRequest(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            positive("before_ord", m.before_ord)?;
            positive("limit", m.limit.into())?;
            at_most("limit", m.limit as usize, MAX_PAGE_BLOCKS)
        }
        Body::Accepted(m) => accepted(m),
        Body::QueryResult(m) => {
            short_id("command_id", &m.command_id)?;
            match m.outcome.as_ref().ok_or(ProtocolError::Missing("outcome"))? {
                v1::query_result::Outcome::Accepted(a) => accepted(a),
                v1::query_result::Outcome::Rejected(e) => known::<v1::ErrorCode>("code", e.code),
                v1::query_result::Outcome::Unknown(true) => Ok(()),
                v1::query_result::Outcome::Unknown(false) => {
                    Err(ProtocolError::Invalid("unknown", "must be true"))
                }
            }
        }
        Body::Event(m) => validate_event(m),
        Body::Snapshot(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            blocks(&m.blocks, m.covers_from, m.covers_to)?;
            items(&m.items, &m.feed, m.generation)
        }
        Body::HistoryPage(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            blocks(&m.blocks, m.covers_from, m.covers_to)
        }
        Body::CompactedBatch(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            positive("from_seq", m.from_seq)?;
            if m.to_seq < m.from_seq {
                return Err(ProtocolError::Invalid("to_seq", "before from_seq"));
            }
            m.blocks.iter().try_for_each(block)?;
            items(&m.items, &m.feed, m.generation)
        }
        Body::Heartbeat(m) => {
            at_most("capabilities", m.capabilities.len(), 256)?;
            m.capabilities.iter().try_for_each(|c| short_id("capabilities", c))
        }
        Body::Claimed(v1::Claimed { r#ref, .. })
        | Body::Started(v1::Started { r#ref, .. })
        | Body::Renew(v1::Renew { r#ref, .. })
        | Body::StopOrder(v1::StopOrder { r#ref }) => lease(r#ref),
        Body::Chunk(m) => {
            lease(&m.r#ref)?;
            positive("chunk_no", m.chunk_no)?;
            id("block_id", &m.block_id)?;
            at_most("text", m.text.len(), MAX_CHUNK_BYTES)?;
            if m.text.is_empty() && m.seal.is_none() {
                return Err(ProtocolError::Missing("text or seal"));
            }
            if let Some(s) = &m.seal {
                digest("seal.sha256", &s.sha256)?;
            }
            Ok(())
        }
        Body::Wait(m) => {
            lease(&m.r#ref)?;
            known::<v1::WaitKind>("kind", m.kind)
        }
        Body::EffectRequest(m) => {
            lease(&m.r#ref)?;
            id("action_id", &m.action_id)?;
            short_id("kind", &m.kind)?;
            if m.target.is_empty() {
                return Err(ProtocolError::Missing("target"));
            }
            at_most("target", m.target.len(), 1024)?;
            digest("params_digest", &m.params_digest)
        }
        Body::EffectRequestV2(m) => {
            lease(&m.r#ref)?;
            id("action_id", &m.action_id)?;
            effect_target(m.kind, &m.target, &m.expected_old)?;
            digest("params_digest", &m.params_digest)?;
            known::<v1::VerificationTrust>("verification_trust", m.verification_trust)?;
            if !m.canonical_payload.is_empty() || !m.origin_call_id.is_empty() || m.durable_call_seq != 0 {
                id("origin_call_id", &m.origin_call_id)?;
                positive("durable_call_seq", m.durable_call_seq)?;
                if m.canonical_payload.is_empty() {
                    return Err(ProtocolError::Missing("canonical_payload"));
                }
            }
            opt_id("checkpoint", &m.checkpoint)
        }
        Body::LeadOutcomeReport(m) => {
            lead_binding(&m.binding)?;
            thaw_lead_outcome(&m.payload).map(|_| ())
        }
        Body::Complete(m) => {
            lease(&m.r#ref)?;
            id("manifest", &m.manifest)
        }
        Body::AttemptReport(m) => {
            lease(&m.r#ref)?;
            known::<v1::ProcessEvidence>("evidence", m.evidence)
        }
        Body::InputRead(m) => {
            lease(&m.r#ref)?;
            positive("through", m.through)
        }
        Body::Lease(m) => {
            lease(&m.r#ref)?;
            short_id("home_id", &m.home_id)?;
            short_id("runner", &m.runner)?;
            positive("ttl_ms", m.ttl_ms)
        }
        Body::LeaseAck(m) => {
            lease(&m.r#ref)?;
            positive("ttl_ms", m.ttl_ms)?;
            known::<v1::LeasePhase>("phase", m.phase)
        }
        Body::ChunkAck(m) => id("attempt", &m.attempt),
        Body::CompleteAck(m) => id("attempt", &m.attempt),
        Body::ReportAck(m) => id("attempt", &m.attempt),
        Body::EffectStatus(m) => {
            id("action_id", &m.action_id)?;
            known::<v1::EffectState>("state", m.state)
        }
        Body::InputDelivery(m) => {
            lease(&m.r#ref)?;
            positive("input_no", m.input_no)
        }
    }
}
