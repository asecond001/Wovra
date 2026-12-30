//! What an engine is told when it takes over a conversation (`HandoffContextPacket`).
//!
//! - The provider's own session is never reused; the packet is all the new engine gets.
//! - The engine gets confirmed messages only. Those that wait, were refused or failed are listed
//!   for the user to see and never in the text: nobody has allowed them to be sent anywhere.
//! - What no longer fits is condensed, not cut off. The condensed part is stored and grows as
//!   the conversation does, but only without a hole: it ends before the first message that has
//!   not arrived, is not finished or could not be read, and goes on from there later.
//! - Whatever could not be read is named in `incomplete_sources`.
//! - Every field goes through redaction, whoever added it.
//! - `BuddyPrivate` memory is never read here, for any project.

use crate::{
    import_rpc::ImportedReader,
    redaction::{scrub, scrub_value},
    v2_store::{
        GitWorkspaceSnapshot, HandoffBasis, HistorySummary, NewHandoff, PendingHandoff, ProjectRecord,
        SessionRecord, TurnRecord, V2Store, inspect_git_summary,
    },
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};
use wovra_client::{BlockAuthor, BlockView, BubbleState, PageView, PendingBubble, WovraClient};
use wovra_m1::{AuthenticatedSession, M1Engine, M1Error, MemoryScope, now_wall_ms, util::sha256_hex};

/// Messages passed on word for word.
const RECENT: usize = 8;
const MAX_TURN_CHARS: usize = 2000;
const MAX_SUMMARY_CHARS: usize = 6000;
const PAGE: usize = 200;
/// Bounds one build. The next one goes on where it stopped.
const MAX_PAGES: usize = 50;
const MAX_FILES: usize = 50;
/// Turns looked at. Older ones have long been condensed.
const MAX_TURNS: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoffTurn {
    pub author: String,
    pub ord: u64,
    pub text: String,
}

/// A message no engine has answered. It is shown to the user and never given to an engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnconfirmedInput {
    /// `pending`, `rejected`, `needs_review` or `failed`.
    pub state: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffContextPacket {
    pub schema_version: u32,
    pub handoff_id: String,
    pub session_id: String,
    pub project_id: String,
    pub project_name: String,
    pub project_path: String,
    pub from_harness: String,
    pub from_model: Option<String>,
    pub to_harness: String,
    pub to_model: Option<String>,
    pub to_effort: Option<String>,
    pub fresh_session_required: bool,
    pub boundary_reason: String,
    pub created_at_ms: u64,
    /// All confirmed messages, condensed ones included.
    pub confirmed_messages: u64,
    pub rolling_summary: String,
    pub recent_turns: Vec<HandoffTurn>,
    /// For the user only, see [`UnconfirmedInput`].
    pub unconfirmed_inputs: Vec<UnconfirmedInput>,
    pub workspace: GitWorkspaceSnapshot,
    pub project_memories: Vec<String>,
    pub excluded_private_memory: bool,
    /// Sources that could not be read, with the reason.
    pub incomplete_sources: Vec<String>,
    /// All an engine is told.
    pub rendered_prompt: String,
    pub digest: String,
}

/// Names of our own. Everything else in a packet is text from somewhere.
const OWN_NAMES: &[&str] = &["handoff_id", "session_id", "project_id", "digest", "head_sha", "repo_identity"];

/// Where the messages of a session are read from.
pub trait Timeline {
    /// The last `limit` blocks before `before`, or of all, with what is missing among them.
    fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<PageView, String>;
    fn bubbles(&self, session: &str) -> Result<Vec<PendingBubble>, String>;
}

impl Timeline for WovraClient {
    fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<PageView, String> {
        WovraClient::page(self, session, before, limit).map_err(|e| e.to_string())
    }

    fn bubbles(&self, session: &str) -> Result<Vec<PendingBubble>, String> {
        WovraClient::bubbles(self, session).map_err(|e| e.to_string())
    }
}

/// Where a packet takes its facts from.
pub struct Sources<'a> {
    pub store: &'a V2Store,
    pub client: &'a dyn Timeline,
    pub engine: Option<&'a M1Engine>,
    pub user: &'a AuthenticatedSession,
    /// The scope the user's notes about this project are stored under.
    pub memory_project_id: &'a str,
}

/// Who takes over. `None` for the engine that already has the conversation: each of its
/// processes starts empty, too.
pub struct Successor<'a> {
    pub harness: &'a str,
    pub model: Option<&'a str>,
    pub effort: Option<&'a str>,
}

/// The conversation of a session as far as it is confirmed, and what is not.
struct Conversation {
    summary: String,
    confirmed: u64,
    recent: Vec<HandoffTurn>,
    unconfirmed: Vec<UnconfirmedInput>,
}

/// One turn of the local engine as two messages.
fn exchange(t: &TurnRecord, ord: u64) -> [HandoffTurn; 2] {
    let message = |author: &str, text: &str| HandoffTurn { author: author.into(), ord, text: scrub(text) };
    [message("user", &t.prompt), message("assistant", &t.summary)]
}

const NOT_ARRIVED: &str = "conversation: some messages have not arrived on this device";

/// A block with the local turn that answered it.
struct Message {
    block: BlockView,
    turn: Option<TurnRecord>,
}

impl Message {
    /// Whether nothing about it can change any more.
    fn is_settled(&self) -> bool {
        self.block.sealed && self.turn.as_ref().is_none_or(|t| !t.is_open() && t.status != "staging")
    }

    /// What it says in a conversation: nothing, the block, or question and answer.
    fn texts(&self) -> Vec<HandoffTurn> {
        let b = &self.block;
        match &self.turn {
            Some(t) if t.status == "completed" => exchange(t, b.ord).into(),
            // Not answered; listed among the unconfirmed ones instead.
            Some(_) => vec![],
            None if b.deleted || b.text.trim().is_empty() => vec![],
            None => vec![HandoffTurn {
                author: match b.author {
                    BlockAuthor::User => "user",
                    BlockAuthor::Agent => "assistant",
                    BlockAuthor::Unspecified => "system",
                }
                .into(),
                ord: b.ord,
                text: scrub(&b.text),
            }],
        }
    }
}

/// The conversation after what is condensed already.
#[derive(Default)]
struct Unread {
    /// Follows the condensed part without a hole, and nothing in it can change any more.
    settled: Vec<Message>,
    /// Last block of that part, also if it says nothing.
    through: u64,
    /// The latest messages after that. Something before or among them may be missing.
    rest: Vec<Message>,
}

struct Reader<'a> {
    store: &'a V2Store,
    client: &'a dyn Timeline,
    session: &'a str,
    incomplete: &'a mut Vec<String>,
}

impl Reader<'_> {
    fn missing(&mut self, what: impl Into<String>) {
        let what = what.into();
        if !self.incomplete.contains(&what) {
            self.incomplete.push(what);
        }
    }

    fn page(&mut self, before: Option<u64>) -> Option<PageView> {
        match self.client.page(self.session, before, PAGE) {
            Ok(page) if page.locked => self.missing("conversation: locked on this device"),
            Ok(page) => return Some(page),
            Err(e) => self.missing(format!("conversation: {e}")),
        }
        None
    }

    fn message(&mut self, block: BlockView) -> Option<Message> {
        let turn = match &block.submit_command_id {
            None => None,
            Some(id) => match self.store.find_turn(id) {
                Ok(turn) => turn,
                Err(e) => {
                    self.missing(format!("local turns: {}", e.code()));
                    return None;
                }
            },
        };
        Some(Message { block, turn })
    }

    /// Reads on after `through`, in the order of the conversation, up to the first message that
    /// is missing or not settled. What comes after that is read from the end.
    fn read(&mut self, through: u64) -> Unread {
        let mut out = Unread { through, ..Unread::default() };
        let Some(latest) = self.page(None) else { return out };
        // A hole at the very end is one, too.
        let last = latest.blocks.iter().map(|b| b.ord).chain(latest.gaps.iter().map(|g| g.end)).max();
        let Some(last) = last.filter(|l| *l > through) else { return out };
        // How many pages are left for the messages after the point where this stops.
        let mut left = MAX_PAGES;
        let mut windows = 0;
        while out.through < last {
            if windows == MAX_PAGES {
                self.missing("conversation: some older messages are only taken into account next time");
                left = 1;
                break;
            }
            windows += 1;
            let end = out.through + 1 + PAGE as u64;
            let Some(page) = self.page(Some(end)) else { break };
            let hole =
                page.gaps.iter().filter(|g| g.end > out.through && g.start < end).map(|g| g.start).min();
            let until = hole.unwrap_or(end).min(end);
            let mut blocks: Vec<_> =
                page.blocks.into_iter().filter(|b| b.ord > out.through && b.ord < until).collect();
            blocks.sort_by_key(|b| b.ord);
            let mut stopped = hole.is_some();
            for b in blocks {
                let ord = b.ord;
                match self.message(b).filter(Message::is_settled) {
                    Some(m) => {
                        out.settled.push(m);
                        out.through = ord;
                    }
                    None => {
                        stopped = true;
                        break;
                    }
                }
            }
            if hole.is_some() {
                self.missing(NOT_ARRIVED);
            }
            if stopped {
                break;
            }
            out.through = (until - 1).min(last);
        }
        if out.through >= last {
            return out;
        }
        let (mut rest, mut page) = (Vec::new(), Some(latest));
        while let Some(p) = page.take() {
            if p.gaps.iter().any(|g| g.end > out.through) {
                self.missing(NOT_ARRIVED);
            }
            let oldest = p.blocks.iter().map(|b| b.ord).min();
            rest.extend(p.blocks.into_iter().filter(|b| b.ord > out.through));
            left -= 1;
            match oldest {
                Some(o) if p.has_more && o > out.through + 1 && left > 0 => page = self.page(Some(o)),
                Some(o) if p.has_more && o > out.through + 1 && windows < MAX_PAGES => {
                    self.missing("conversation: messages before the most recent ones were not read");
                }
                _ => {}
            }
        }
        rest.sort_by_key(|b| b.ord);
        rest.dedup_by_key(|b| b.ord);
        out.rest = rest.into_iter().filter_map(|b| self.message(b)).collect();
        out
    }
}

/// Reads the conversation. `current` is the message being answered; it is not history.
fn read_conversation(
    s: &Sources<'_>,
    session: &str,
    current: Option<&str>,
    incomplete: &mut Vec<String>,
) -> Conversation {
    let mut failed = |what: &str, e: &dyn std::fmt::Display| incomplete.push(format!("{what}: {e}"));
    let stored = s.store.history(session).unwrap_or_else(|e| {
        failed("condensed history", &e);
        HistorySummary::default()
    });
    let turns = s.store.list_turns(session, None, MAX_TURNS).unwrap_or_else(|e| {
        failed("local turns", &e);
        vec![]
    });
    // From before the session was imported. What was said here comes after that.
    let imported = imported_history(s.store, session).unwrap_or_else(|e| {
        failed("imported conversation", &e);
        ImportedHistory::default()
    });
    let bubbles = s.client.bubbles(session).unwrap_or_else(|e| {
        failed("unsent messages", &e);
        vec![]
    });
    let mut unread =
        Reader { store: s.store, client: s.client, session, incomplete }.read(stored.through_ord);
    // What was said after the message being answered is not what came before it.
    let is_current = |m: &Message| current.is_some() && m.block.submit_command_id.as_deref() == current;
    if let Some(at) = unread.rest.iter().position(is_current) {
        unread.rest.truncate(at);
    }

    // The replica has the user's words; what the local engine made of them is in its turns.
    let settled: Vec<HandoffTurn> = unread.settled.iter().flat_map(Message::texts).collect();
    let known = settled.len();
    let mut messages = settled;
    messages.extend(unread.rest.iter().flat_map(Message::texts));
    let placed: HashSet<&str> = unread
        .settled
        .iter()
        .chain(&unread.rest)
        .filter_map(|m| Some(m.turn.as_ref()?.turn_id.as_str()))
        .collect();
    // Turns whose message the Home has not confirmed yet were still answered here.
    let last = unread.rest.last().map_or(unread.through, |m| m.block.ord);
    for t in turns.iter().filter(|t| t.status == "completed" && !placed.contains(t.turn_id.as_str())) {
        if bubbles.iter().any(|b| b.command_id == t.turn_id) {
            messages.extend(exchange(t, last + 1));
        }
    }

    let confirmed = imported.messages + stored.blocks + messages.len() as u64;
    let split = messages.len().saturating_sub(RECENT);
    let mut summary = stored.summary.clone();
    // Keep what leaves the verbatim part for good, so the next packet starts from there.
    let durable = known.min(split);
    // A block becomes two messages for a local turn; never split them between the parts.
    let durable = match messages.get(durable) {
        Some(next) if durable > 0 && messages[durable - 1].ord == next.ord => durable - 1,
        _ => durable,
    };
    condense(&mut summary, &messages[..durable]);
    let through =
        if durable == known { unread.through } else { messages[..durable].last().map_or(0, |m| m.ord) };
    if through > stored.through_ord {
        let grown = HistorySummary {
            through_ord: through,
            blocks: stored.blocks + durable as u64,
            summary: summary.clone(),
        };
        if let Err(e) = s.store.save_history(session, &grown) {
            incomplete.push(format!("condensed history: {e}"));
        }
    }
    // While little was said here, the latest imported messages are still passed on word for word.
    let room = if stored.blocks == 0 { RECENT - (messages.len() - split) } else { 0 };
    let (older, latest) = imported.latest.split_at(imported.latest.len().saturating_sub(room));
    let mut before = imported.condensed;
    condense(&mut before, older);
    summary.insert_str(0, &before);
    condense(&mut summary, &messages[durable..split]);

    let mut unconfirmed: Vec<UnconfirmedInput> = Vec::new();
    for b in &bubbles {
        let state = match b.state {
            BubbleState::Rejected => "rejected",
            BubbleState::NeedsReview => "needs_review",
            BubbleState::Withdrawn => continue,
            _ => "pending",
        };
        // The state of a local turn says more than that of its copy.
        let known = Some(b.command_id.as_str()) == current || turns.iter().any(|t| t.turn_id == b.command_id);
        if !known && !b.text.trim().is_empty() {
            unconfirmed
                .push(UnconfirmedInput { state: state.into(), text: clip(&scrub(&b.text), MAX_TURN_CHARS) });
        }
    }
    for t in turns.iter().filter(|t| Some(t.turn_id.as_str()) != current) {
        let state = match t.status.as_str() {
            _ if t.is_open() => "pending",
            "failed" => "failed",
            _ => continue,
        };
        unconfirmed
            .push(UnconfirmedInput { state: state.into(), text: clip(&scrub(&t.prompt), MAX_TURN_CHARS) });
    }
    // Old failures say nothing any more.
    unconfirmed.drain(..unconfirmed.len().saturating_sub(RECENT));

    let recent = latest
        .iter()
        .chain(&messages[split..])
        .map(|m| HandoffTurn { text: clip(&m.text, MAX_TURN_CHARS), ..m.clone() })
        .collect();
    Conversation { summary, confirmed, recent, unconfirmed }
}

/// What was said in a session before it was imported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedHistory {
    /// All of them.
    pub messages: u64,
    /// All but the latest.
    pub condensed: String,
    pub latest: Vec<HandoffTurn>,
}

/// Reads the imported part of a conversation. It is condensed once and kept until more is
/// imported. The database is not locked in between its pages, so what was read counts only if
/// nothing was imported meanwhile.
pub fn imported_history(store: &V2Store, session: &str) -> Result<ImportedHistory, M1Error> {
    for _ in 0..3 {
        let revision = store.import_revision(session)?;
        if revision == 0 {
            return Ok(ImportedHistory::default());
        }
        if let Some(known) = store.condensed_import(session, revision)? {
            return Ok(known);
        }
        let mut out = ImportedHistory::default();
        let mut reader = ImportedReader::default();
        while let Some(messages) = store.next_imported(session, &mut reader)? {
            for m in messages {
                out.messages += 1;
                out.latest.push(HandoffTurn { text: clip(&m.text, MAX_TURN_CHARS), ..m });
            }
            let older = out.latest.len().saturating_sub(RECENT);
            condense(&mut out.condensed, &out.latest[..older]);
            out.latest.drain(..older);
        }
        if store.keep_condensed_import(session, revision, &out)? {
            return Ok(out);
        }
    }
    Err(M1Error::new(wovra_m1::ErrorCode::VersionConflict, "more of it is being imported; try again"))
}

/// Appends messages to a summary, one line each. Older lines get shorter as it fills up; what
/// is finally left out in the middle is counted.
fn condense(summary: &mut String, messages: &[HandoffTurn]) {
    for m in messages {
        let text = m.text.split_whitespace().collect::<Vec<_>>().join(" ");
        if !text.is_empty() {
            summary.push_str(&format!("- [{}] {}\n", m.author, clip(&text, 240)));
        }
    }
    for width in [160, 90, 50] {
        let lines: Vec<&str> = summary.lines().collect();
        if summary.chars().count() <= MAX_SUMMARY_CHARS {
            return;
        }
        let old = lines.len() * 3 / 4;
        *summary = lines
            .iter()
            .enumerate()
            .map(|(i, l)| clip(l, if i < old { width } else { 240 }) + "\n")
            .collect();
    }
    if summary.chars().count() <= MAX_SUMMARY_CHARS {
        return;
    }
    let lines: Vec<&str> = summary.lines().collect();
    let omitted_before: usize =
        lines.iter().filter_map(|l| l.strip_prefix("- (")?.split(' ').next()?.parse::<usize>().ok()).sum();
    let real: Vec<&&str> = lines.iter().filter(|l| !l.starts_with("- (")).collect();
    // How the conversation began usually says what it is about.
    let head = real.len().min(10);
    let (mut size, mut tail) = (real[..head].iter().map(|l| l.chars().count() + 1).sum::<usize>() + 80, 0);
    for l in real[head..].iter().rev() {
        size += l.chars().count() + 1;
        // Leaves room, so that not every new message squeezes the summary again.
        if size > MAX_SUMMARY_CHARS * 3 / 4 {
            break;
        }
        tail += 1;
    }
    let omitted = real.len() - head - tail + omitted_before;
    let mut out: String = real[..head].iter().map(|l| format!("{l}\n")).collect();
    out.push_str(&format!("- ({omitted} messages in between are not listed)\n"));
    out.extend(real[real.len() - tail..].iter().map(|l| format!("{l}\n")));
    *summary = out;
}

/// Builds the context of `session` for `to`, or for the engine it already runs with.
pub fn build_packet(
    s: &Sources<'_>,
    project: &ProjectRecord,
    session: &SessionRecord,
    to: Option<&Successor<'_>>,
    boundary_reason: &str,
    current_turn: Option<&str>,
) -> Result<HandoffContextPacket, M1Error> {
    let now = now_wall_ms();
    let mut incomplete = Vec::new();
    let talk = read_conversation(s, &session.session_id, current_turn, &mut incomplete);

    let dir = session.work_dir(project);
    let mut workspace = inspect_git_summary(&dir);
    if !dir.is_dir() {
        incomplete.push("workspace: the directory of this session is gone".into());
    } else if !workspace.is_git_repo {
        if let Some(err) = &workspace.status_error {
            incomplete.push(format!("workspace: git inspection failed ({err})"));
        } else {
            incomplete.push("workspace: Git reports no repository here".into());
        }
    } else {
        if workspace.head_sha.is_none() {
            if workspace.unborn_head {
                incomplete.push("workspace: there is no commit yet".into());
            } else if workspace.status_error.is_none() {
                incomplete.push("workspace: HEAD could not be determined".into());
            }
        }
        if !workspace.status_ok {
            let reason = workspace.status_error.as_deref().unwrap_or("git status inspection failed");
            incomplete.push(format!("workspace: git status incomplete ({reason})"));
        } else if workspace.truncated {
            incomplete.push(format!(
                "workspace: git status was truncated ({} of {} changed entries listed)",
                workspace.changed_files.len(),
                workspace.total_changed_count
            ));
        }
    }
    workspace.diff_stat = clip(&workspace.diff_stat, 4000);

    let mut project_memories = Vec::new();
    match s.engine {
        None => incomplete.push("project notes: they are kept on another computer".into()),
        Some(engine) => {
            let scope = MemoryScope::Project { project_id: s.memory_project_id.to_owned() };
            let model = to.map_or(session.model.as_deref(), |t| t.model);
            match engine.query_memory(s.user, &scope, model, None) {
                Ok(entries) => project_memories.extend(
                    entries.iter().take(12).map(|e| format!("{}: {}", e.title, clip(&e.content, 240))),
                ),
                Err(e) => incomplete.push(format!("project notes: {}", e.code())),
            }
        }
    }

    let (to_harness, to_model, to_effort) = match to {
        Some(t) => (t.harness, t.model, t.effort),
        None => (session.harness.as_str(), session.model.as_deref(), session.effort.as_deref()),
    };
    let packet = HandoffContextPacket {
        schema_version: 2,
        handoff_id: String::new(),
        session_id: session.session_id.clone(),
        project_id: project.project_id.clone(),
        project_name: project.name.clone(),
        project_path: project.repo_path.clone(),
        from_harness: session.harness.clone(),
        from_model: session.model.clone(),
        to_harness: to_harness.to_owned(),
        to_model: to_model.map(str::to_owned),
        to_effort: to_effort.map(str::to_owned),
        fresh_session_required: true,
        boundary_reason: boundary_reason.to_owned(),
        created_at_ms: now,
        confirmed_messages: talk.confirmed,
        rolling_summary: talk.summary,
        recent_turns: talk.recent,
        unconfirmed_inputs: talk.unconfirmed,
        workspace,
        project_memories,
        excluded_private_memory: true,
        incomplete_sources: incomplete,
        rendered_prompt: String::new(),
        digest: String::new(),
    };
    // All fields at once: one added later cannot be forgotten.
    let mut value = serde_json::to_value(packet)?;
    scrub_value(&mut value, OWN_NAMES);
    let mut packet: HandoffContextPacket = serde_json::from_value(value)?;
    packet.rendered_prompt = render(&packet, to.is_some());
    let digest = sha256_hex(serde_json::to_string(&packet)?.as_bytes());
    packet.handoff_id = format!("hf-{}", &digest[..16]);
    packet.digest = format!("sha256:{digest}");
    Ok(packet)
}

/// What a handoff written now would depend on.
pub fn basis_of(s: &Sources<'_>, project: &ProjectRecord, session: &SessionRecord) -> HandoffBasis {
    HandoffBasis {
        work_dir: session.work_dir(project).display().to_string(),
        memory_revision: s.engine.and_then(|e| e.memory_revision().ok()),
    }
}

/// The handoff `old` as it would be written now, for `current_turn` if one is about to start.
fn rewrite(
    s: &Sources<'_>,
    project: &ProjectRecord,
    session: &SessionRecord,
    old: &PendingHandoff,
    current_turn: Option<&str>,
) -> Result<HandoffContextPacket, M1Error> {
    let before =
        SessionRecord { harness: old.from_harness.clone(), model: old.from_model.clone(), ..session.clone() };
    let field = |name: &str| old.body.get(name).and_then(serde_json::Value::as_str).unwrap_or_default();
    let effort = Some(field("to_effort")).filter(|e| !e.is_empty());
    let to = Successor { harness: &old.to_harness, model: old.to_model.as_deref(), effort };
    build_packet(s, project, &before, Some(&to), field("boundary_reason"), current_turn)
}

/// Stores `packet` in place of `old`. `false` if `old` was taken over or replaced meanwhile.
fn replace(
    s: &Sources<'_>,
    old: &PendingHandoff,
    packet: &HandoffContextPacket,
    made_from: &HandoffBasis,
) -> Result<bool, M1Error> {
    let new = NewHandoff {
        id: &packet.handoff_id,
        digest: &packet.digest,
        body: &serde_json::to_value(packet)?,
        from_harness: &old.from_harness,
        from_model: old.from_model.as_deref(),
        made_from,
    };
    s.store.replace_handoff(&old.handoff_id, &new)
}

/// Writes a handoff again that no engine has taken over, for the directory and the project
/// notes of now. `false` if it was taken over or replaced meanwhile.
pub fn renew_packet(
    s: &Sources<'_>,
    project: &ProjectRecord,
    session: &SessionRecord,
    old: &PendingHandoff,
) -> Result<bool, M1Error> {
    let made_from = basis_of(s, project, session);
    replace(s, old, &rewrite(s, project, session, old, None)?, &made_from)
}

/// The text of a handoff for the turn that takes it over. Always written from everything that
/// is answered by now: messages that waited when the engine was switched were still answered by
/// the one before. What is stored stays what is told. `None` if it was replaced meanwhile.
pub fn text_for_delivery(
    s: &Sources<'_>,
    project: &ProjectRecord,
    session: &SessionRecord,
    old: &PendingHandoff,
    turn: &str,
) -> Result<Option<String>, M1Error> {
    let made_from = basis_of(s, project, session);
    let packet = rewrite(s, project, session, old, Some(turn))?;
    let same = |name: &str, now: serde_json::Value| old.body.get(name) == Some(&now);
    let unchanged = old.made_from == made_from
        && same("rendered_prompt", packet.rendered_prompt.as_str().into())
        && same("confirmed_messages", packet.confirmed_messages.into());
    Ok((unchanged || replace(s, old, &packet, &made_from)?).then_some(packet.rendered_prompt))
}

/// The packet as text, from fields that are already redacted.
fn render(p: &HandoffContextPacket, handoff: bool) -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let model = |m: &Option<String>| m.clone().unwrap_or_else(|| "default".into());
    if handoff {
        line("## Wovra Cross-Harness Handoff".into());
        line(format!("- Previous runtime: {} ({})", p.from_harness, model(&p.from_model)));
        line(format!("- New runtime: {} ({})", p.to_harness, model(&p.to_model)));
    } else {
        line("## Conversation so far".into());
    }
    line(format!("- Project: {} ({})", p.project_name, p.project_path));
    let w = &p.workspace;
    if let Some(branch) = &w.branch {
        let head = w.head_sha.as_deref().map_or("no commit", |h| &h[..h.len().min(10)]);
        let changed_summary = if !w.status_ok {
            "changed files unknown (git status failed)".to_owned()
        } else {
            let total = w.total_changed_count.max(w.changed_files.len());
            if w.truncated {
                format!("{total} changed files, list truncated")
            } else {
                format!("{total} changed files")
            }
        };
        line(format!("- Git branch: {branch} (HEAD {head}, {changed_summary})"));
    }
    if !w.changed_files.is_empty() {
        let shown = w.changed_files.iter().take(MAX_FILES).cloned().collect::<Vec<_>>().join(", ");
        let total = w.total_changed_count.max(w.changed_files.len());
        let more = total.saturating_sub(w.changed_files.len().min(MAX_FILES));
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        line(format!("- Uncommitted changes, which your copy of the files may lack: {shown}{more}"));
    }
    if !p.project_memories.is_empty() {
        line("\n### Project Notes".into());
        p.project_memories.iter().for_each(|m| line(format!("- {m}")));
    }
    if !p.rolling_summary.is_empty() {
        line("\n### Earlier Conversation, Condensed".into());
        line(p.rolling_summary.trim_end().into());
    }
    if !p.recent_turns.is_empty() {
        line("\n### Recent Conversation Turns".into());
        p.recent_turns.iter().for_each(|t| line(format!("[{}]: {}", t.author, t.text)));
    }
    if !p.incomplete_sources.is_empty() {
        line("\n### Missing From This Context".into());
        p.incomplete_sources.iter().for_each(|i| line(format!("- {i}")));
    }
    out
}

/// The ID under which notes about `project` are stored. The workspace the daemon is bound to
/// had notes before there were projects; those are its notes still.
pub fn memory_project_id(project: &ProjectRecord, workspace: &str, workspace_dir: Option<&Path>) -> String {
    if workspace_dir.is_some_and(|d| d == Path::new(&project.repo_path)) {
        workspace.to_owned()
    } else {
        project.project_id.clone()
    }
}

fn clip(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        None => s.to_owned(),
        Some((at, _)) => format!("{}…", &s[..at]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use wovra_client::OrdRange;

    /// A conversation of `len` messages, some of which are not here yet.
    struct Fake {
        len: u64,
        holes: RefCell<Vec<(u64, u64)>>,
        /// Pages from this block on cannot be read.
        broken_from: RefCell<Option<u64>>,
    }

    impl Timeline for Fake {
        fn page(&self, session: &str, before: Option<u64>, limit: usize) -> Result<PageView, String> {
            let end = before.unwrap_or(self.len + 1).min(self.len + 1);
            if self.broken_from.borrow().is_some_and(|b| before.is_some_and(|e| e > b)) {
                return Err("disk error".into());
            }
            let holes = self.holes.borrow();
            let here = |o: &u64| !holes.iter().any(|(a, b)| (a..=b).contains(&o));
            let mut ords: Vec<u64> = (1..end).rev().filter(here).take(limit).collect();
            ords.reverse();
            let lo = ords.first().copied().unwrap_or(1);
            let gaps = holes
                .iter()
                .filter(|(a, b)| *a < end && b + 1 >= lo)
                .map(|&(start, end)| OrdRange { start, end })
                .collect();
            let blocks = ords
                .into_iter()
                .map(|ord| BlockView {
                    session: session.into(),
                    block_id: format!("b{ord}"),
                    ord,
                    rev: 1,
                    text: format!("MSG{ord}."),
                    sealed: true,
                    deleted: false,
                    author: BlockAuthor::User,
                    task_id: None,
                    task_rev: 0,
                    submit_command_id: None,
                })
                .collect();
            Ok(PageView { blocks, gaps, locked: false, has_more: lo > 1 })
        }

        fn bubbles(&self, _: &str) -> Result<Vec<PendingBubble>, String> {
            Ok(vec![])
        }
    }

    struct World {
        _tmp: tempfile::TempDir,
        store: V2Store,
        fake: Fake,
    }

    fn world(len: u64, holes: &[(u64, u64)]) -> World {
        let tmp = tempfile::tempdir().unwrap();
        let store = V2Store::open(&tmp.path().join("db"), Some(tmp.path())).unwrap();
        let fake = Fake { len, holes: RefCell::new(holes.to_vec()), broken_from: RefCell::default() };
        World { _tmp: tmp, store, fake }
    }

    impl World {
        fn read(&self) -> (Conversation, Vec<String>) {
            let user = AuthenticatedSession::User(wovra_m1::UserSession::from_verified_peer(0));
            let s = Sources {
                store: &self.store,
                client: &self.fake,
                engine: None,
                user: &user,
                memory_project_id: "p",
            };
            let mut incomplete = vec![];
            let talk = read_conversation(&s, "main", None, &mut incomplete);
            (talk, incomplete)
        }

        fn condensed(&self) -> (u64, u64) {
            let h = self.store.history("main").unwrap();
            (h.through_ord, h.blocks)
        }
    }

    #[test]
    fn a_conversation_longer_than_one_reading_is_condensed_completely_in_several() {
        let len = (PAGE * MAX_PAGES) as u64 + 750;
        let w = world(len, &[]);
        let (talk, incomplete) = w.read();
        // The latest messages are there, and what was left out in between is said.
        assert_eq!(talk.recent.last().unwrap().text, format!("MSG{len}."));
        assert!(incomplete.iter().any(|i| i.contains("next time")), "{incomplete:?}");
        assert_eq!(w.condensed(), (10_000, 10_000), "nothing beyond what was read in a row");
        let (talk, incomplete) = w.read();
        assert_eq!((talk.confirmed, incomplete.len()), (len, 0), "{incomplete:?}");
        assert_eq!(w.condensed(), (len - 8, len - 8));
        assert!(talk.summary.contains("MSG1.") && talk.summary.contains(&format!("MSG{}.", len - 8)));
        assert_eq!(talk.recent.len(), 8);
    }

    #[test]
    fn a_hole_is_never_condensed_over_and_is_filled_in_when_it_arrives() {
        let w = world(1000, &[(301, 340)]);
        for _ in 0..2 {
            let (talk, incomplete) = w.read();
            assert!(incomplete.iter().any(|i| i == NOT_ARRIVED), "{incomplete:?}");
            assert_eq!(w.condensed(), (300, 300));
            assert_eq!(talk.confirmed, 960);
            assert_eq!(talk.recent.last().unwrap().text, "MSG1000.");
        }
        w.fake.holes.borrow_mut().clear();
        let (talk, incomplete) = w.read();
        assert!(incomplete.is_empty(), "{incomplete:?}");
        assert_eq!((talk.confirmed, w.condensed()), (1000, (992, 992)));
    }

    #[test]
    fn a_page_that_cannot_be_read_stops_the_condensing_there() {
        let w = world(900, &[]);
        *w.fake.broken_from.borrow_mut() = Some(500);
        let (_, incomplete) = w.read();
        assert!(incomplete.iter().any(|i| i.contains("disk error")), "{incomplete:?}");
        assert_eq!(w.condensed(), (400, 400));
        *w.fake.broken_from.borrow_mut() = None;
        let (talk, incomplete) = w.read();
        assert!(incomplete.is_empty(), "{incomplete:?}");
        assert_eq!((talk.confirmed, w.condensed()), (900, (892, 892)));
    }

    #[test]
    fn a_message_still_being_answered_and_all_after_it_stay_out_of_the_condensed_part() {
        let w = world(100, &[]);
        w.store.stage_turn("main", "cmd", "MSG40.").unwrap();
        w.store.activate_turn("cmd").unwrap();
        struct With<'a>(&'a Fake);
        impl Timeline for With<'_> {
            fn page(&self, s: &str, before: Option<u64>, limit: usize) -> Result<PageView, String> {
                let mut p = self.0.page(s, before, limit)?;
                for b in p.blocks.iter_mut().filter(|b| b.ord == 40) {
                    b.submit_command_id = Some("cmd".into());
                }
                Ok(p)
            }
            fn bubbles(&self, _: &str) -> Result<Vec<PendingBubble>, String> {
                Ok(vec![])
            }
        }
        let user = AuthenticatedSession::User(wovra_m1::UserSession::from_verified_peer(0));
        let read = || {
            let with = With(&w.fake);
            let s =
                Sources { store: &w.store, client: &with, engine: None, user: &user, memory_project_id: "p" };
            read_conversation(&s, "main", None, &mut vec![])
        };
        assert_eq!((read().confirmed, w.condensed()), (99, (39, 39)));
        w.store.begin_next_turn("main").unwrap();
        w.store.finish_turn("cmd", "completed", true, "the answer").unwrap();
        let talk = read();
        assert_eq!((talk.confirmed, w.condensed()), (101, (92, 93)));
    }

    #[test]
    fn handoff_render_and_packet_report_truncated_and_failed_git_status_honestly() {
        // 1. Failed git status must NEVER report "0 changed files" in rendered prompt.
        let mut p = HandoffContextPacket {
            schema_version: 2,
            handoff_id: "hf-test".into(),
            session_id: "main".into(),
            project_id: "p".into(),
            project_name: "Demo".into(),
            project_path: "/tmp/demo".into(),
            from_harness: "codex".into(),
            from_model: Some("gpt-5".into()),
            to_harness: "claude".into(),
            to_model: Some("sonnet".into()),
            to_effort: None,
            fresh_session_required: true,
            boundary_reason: "switch".into(),
            created_at_ms: 0,
            confirmed_messages: 0,
            rolling_summary: String::new(),
            recent_turns: Vec::new(),
            unconfirmed_inputs: Vec::new(),
            workspace: crate::v2_store::GitWorkspaceSnapshot {
                is_git_repo: true,
                git_root: Some("/tmp/demo".into()),
                branch: Some("main".into()),
                head_sha: Some("abcdef1234567890".into()),
                unborn_head: false,
                repo_identity: None,
                status_ok: false,
                status_error: Some("git status timed out".into()),
                status_digest: None,
                status_short: Vec::new(),
                diff_stat: String::new(),
                changed_files: Vec::new(),
                untracked_files: Vec::new(),
                total_changed_count: 0,
                total_untracked_count: 0,
                truncated: true,
            },
            project_memories: Vec::new(),
            excluded_private_memory: true,
            incomplete_sources: vec!["workspace: git status incomplete (git status timed out)".into()],
            rendered_prompt: String::new(),
            digest: String::new(),
        };
        let failed_prompt = render(&p, true);
        assert!(failed_prompt.contains("changed files unknown"), "{failed_prompt}");
        assert!(!failed_prompt.contains("0 changed files"), "{failed_prompt}");

        // 2. Truncated git status uses total_changed_count (215), not capped changed_files.len() (200).
        p.workspace.status_ok = true;
        p.workspace.status_error = None;
        p.workspace.changed_files = (0..200).map(|i| format!("f_{i:03}.txt")).collect();
        p.workspace.total_changed_count = 215;
        p.workspace.truncated = true;
        let trunc_prompt = render(&p, true);
        assert!(trunc_prompt.contains("215 changed files, list truncated"), "{trunc_prompt}");
        assert!(trunc_prompt.contains(&format!("and {} more", 215 - MAX_FILES)), "{trunc_prompt}");

        // 3. build_packet on a real repo with >200 untracked files records truncation in incomplete_sources.
        let w = world(2, &[]);
        let repo_dir = w._tmp.path().join("repo-trunc");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git").args(args).current_dir(&repo_dir).status().unwrap();
            assert!(st.success(), "git {args:?}");
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.email", "t@example.com"]);
        run_git(&["config", "user.name", "T"]);
        std::fs::write(repo_dir.join("README.md"), "hi\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "init"]);
        for i in 0..205 {
            std::fs::write(repo_dir.join(format!("u_{i:03}.txt")), "x").unwrap();
        }
        let mut proj = w.store.get_project("proj-default").unwrap();
        proj.repo_path = repo_dir.display().to_string();
        let sess = w.store.get_session("main").unwrap();
        let user = AuthenticatedSession::User(wovra_m1::UserSession::from_verified_peer(0));
        let sources =
            Sources { store: &w.store, client: &w.fake, engine: None, user: &user, memory_project_id: "p" };
        let pkt = build_packet(&sources, &proj, &sess, None, "switch", None).unwrap();
        assert_eq!(pkt.workspace.total_changed_count, 205);
        assert!(pkt.workspace.truncated);
        assert!(
            pkt.incomplete_sources.iter().any(|s| s.contains("truncated") && s.contains("205")),
            "{:?}",
            pkt.incomplete_sources
        );
        assert!(pkt.rendered_prompt.contains("205 changed files, list truncated"), "{}", pkt.rendered_prompt);
    }
}
