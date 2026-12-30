//! Puts sessions together. Every text of a source gets into a session through here, and is
//! redacted on the way.

use crate::{
    ImportedBlock, ImportedSession, ImportedTurn, LocalPath, SourceApp, hex, idempotency_key,
    redact::{scrub, scrub_named, scrub_path},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::Path};
use wovra_m1::util::normalize_windows_drive_path;

const MAX_TEXT: usize = 64_000;
const MAX_THINKING: usize = 8_000;
const MAX_INPUT: usize = 600;
const MAX_OUTPUT: usize = 1_000;
const MAX_EXCERPT: usize = 3_000;
const MAX_PATH: usize = 4_096;
/// Tool calls and changes kept of one turn.
const MAX_STEPS: usize = 300;

/// The first `max` characters of `s`.
pub fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_owned(),
        Some((at, _)) => format!("{}…", &s[..at]),
    }
}

/// The name of a directory, from its path on any system.
pub fn last_part(path: &str) -> String {
    let name = path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or_default();
    if name.is_empty() { path.to_owned() } else { name.to_owned() }
}

/// Not empty, and no stand-in like `<synthetic>` for something the program said itself.
pub fn is_model(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('<')
}

/// The name Wovra has for an engine.
pub fn harness_of(agent: &str, model: Option<&str>) -> String {
    let known = |s: &str| {
        let s = s.to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| s.contains(w));
        if s == "cc" || has(&["claude", "sonnet", "opus", "haiku"]) {
            Some("claude")
        } else if has(&["codex", "gpt", "openai"]) {
            Some("codex")
        } else if has(&["gemini", "antigravity", "agy"]) {
            Some("antigravity")
        } else {
            None
        }
    };
    known(agent).or_else(|| model.and_then(known)).unwrap_or("acp").into()
}

/// All text in a content that is a string, a block or a list of blocks.
pub fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text_of).filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n"),
        Value::Object(o) => ["text", "content", "output", "message", "summary"]
            .iter()
            .find_map(|k| o.get(*k).map(text_of).filter(|s| !s.is_empty()))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// An ID that can be shown and sent back. One that looks like a credential, or like no ID at
/// all, is replaced by its digest.
pub fn safe_id(id: &str) -> String {
    let plain = !id.is_empty()
        && id.len() <= 200
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if plain && scrub(id).1 == 0 {
        id.to_owned()
    } else {
        format!("sha256-{}", &hex(&Sha256::digest(id))[..32])
    }
}

/// What a source knows about a session besides its messages.
#[derive(Default)]
pub struct Meta {
    pub external_id: String,
    pub project_path: Option<String>,
    pub project_name: Option<String>,
    pub title: Option<String>,
    pub created_at_ms: Option<u64>,
    pub updated_at_ms: Option<u64>,
    pub agent: String,
    pub model: Option<String>,
    pub branch: Option<String>,
    pub warnings: Vec<String>,
}

/// A place in a turn.
enum Slot {
    Block(ImportedBlock),
    /// What a call would change. Nobody knows yet whether it did.
    Open(Vec<ImportedBlock>),
    /// What a call did change; nothing if it failed.
    Changed(Vec<ImportedBlock>),
}

#[derive(Default)]
struct Draft {
    external_id: Option<String>,
    created_at_ms: Option<u64>,
    model: Option<String>,
    slots: Vec<Slot>,
    steps: usize,
}

impl Draft {
    fn push(&mut self, block: ImportedBlock) {
        self.slots.push(Slot::Block(block));
    }

    /// Everything that is known to have happened, and how many calls are left out because
    /// nothing says what came of them.
    fn finish(mut self, is_last: bool) -> (Vec<ImportedBlock>, usize) {
        let is_open = |s: &Slot| matches!(s, Slot::Open(_));
        // Tools may still be at work at the end of a conversation. Whatever ran beside one is
        // taken over together with it, so that a turn only grows at its end.
        if is_last && let Some(at) = self.slots.iter().position(is_open) {
            let said = |s: &Slot| {
                use ImportedBlock::{Assistant, Thinking, User};
                matches!(s, Slot::Block(User { .. } | Assistant { .. } | Thinking { .. }))
            };
            if !self.slots[at..].iter().any(said) {
                self.slots.truncate(at);
            }
        }
        let open = self.slots.iter().filter(|s| is_open(s)).count();
        let blocks = self.slots.into_iter().flat_map(|s| match s {
            Slot::Block(b) => vec![b],
            Slot::Changed(all) => all,
            Slot::Open(_) => vec![],
        });
        (blocks.collect(), open)
    }
}

#[derive(Default)]
pub struct Builder {
    turns: Vec<Draft>,
    /// Tool calls by their ID, to add their results.
    calls: HashMap<String, (usize, usize)>,
    first_ms: Option<u64>,
    last_ms: Option<u64>,
    /// Calls that would change files, and of which it will never be known whether they did.
    unknown: usize,
    redacted: u64,
}

impl Builder {
    fn clean(&mut self, text: &str, max: usize) -> String {
        // Cut first where nothing can end up in the result half recognized, then redact, then
        // cut to size.
        let head = match text.char_indices().nth(max * 4 + 4096) {
            None => text,
            Some((at, _)) => text[..at].rsplit_once(char::is_whitespace).map_or("", |(head, _)| head),
        };
        let (out, found) = scrub(head);
        self.redacted += found;
        let out = out.trim();
        if head.len() < text.len() || out.chars().nth(max).is_some() {
            format!("{} [cut]", clip(out, max))
        } else {
            out.to_owned()
        }
    }

    fn seen(&mut self, at: Option<u64>) {
        if let Some(at) = at {
            self.first_ms = Some(self.first_ms.map_or(at, |f| f.min(at)));
            self.last_ms = Some(self.last_ms.map_or(at, |l| l.max(at)));
        }
    }

    fn turn(&mut self, at: Option<u64>) -> &mut Draft {
        self.seen(at);
        if self.turns.is_empty() {
            self.turns.push(Draft { created_at_ms: at, ..Draft::default() });
        }
        self.turns.last_mut().expect("there is one")
    }

    pub fn is_empty(&self) -> bool {
        self.turns.is_empty()
    }

    /// A message of the user. It begins a turn. `id` must stay the same whenever the source is
    /// read again.
    pub fn user(&mut self, text: &str, id: Option<&str>, at: Option<u64>) {
        let text = self.clean(text, MAX_TEXT);
        if text.is_empty() {
            return;
        }
        self.seen(at);
        self.turns.push(Draft {
            external_id: id.map(safe_id),
            created_at_ms: at,
            slots: vec![Slot::Block(ImportedBlock::User { text })],
            ..Draft::default()
        });
    }

    /// Something the user added while the engine was at work.
    pub fn interjection(&mut self, text: &str, at: Option<u64>) {
        let text = self.clean(text, MAX_TEXT);
        if !text.is_empty() {
            self.turn(at).push(ImportedBlock::User { text });
        }
    }

    pub fn assistant(&mut self, text: &str, at: Option<u64>) {
        let text = self.clean(text, MAX_TEXT);
        if !text.is_empty() {
            self.turn(at).push(ImportedBlock::Assistant { text });
        }
    }

    pub fn thinking(&mut self, text: &str, at: Option<u64>) {
        let text = self.clean(text, MAX_THINKING);
        if !text.is_empty() {
            self.turn(at).push(ImportedBlock::Thinking { text });
        }
    }

    /// The model that answers the current turn.
    pub fn model(&mut self, model: &str) {
        let model = clip(&self.clean(model, 160), 160);
        if is_model(&model)
            && let Some(t) = self.turns.last_mut()
        {
            t.model = Some(model);
        }
    }

    /// Room for one more tool call or change.
    fn step(&mut self, at: Option<u64>) -> bool {
        let t = self.turn(at);
        t.steps += 1;
        t.steps <= MAX_STEPS
    }

    fn slot(&mut self, slot: Slot, at: Option<u64>) -> (usize, usize) {
        let t = self.turn(at);
        t.slots.push(slot);
        let place = t.slots.len() - 1;
        (self.turns.len() - 1, place)
    }

    /// Something the engine did. Changes of files are kept as such, once their result is there
    /// and is no failure. Without an `id` none can ever be found, so there is nothing to wait
    /// for: they are only counted.
    pub fn tool(&mut self, id: Option<&str>, name: &str, input: &Value, at: Option<u64>) {
        let mut input = input.clone();
        self.redacted += scrub_named(&mut input);
        let changes = changes_of(name, &input);
        let slot = if changes.is_empty() {
            let tool = clip(&self.clean(name, 100), 100);
            let input = self.clean(&input_summary(&input), MAX_INPUT);
            Slot::Block(ImportedBlock::ToolCallSummary { tool, input, output: None, is_error: None })
        } else if id.is_none() {
            self.unknown += 1;
            return self.seen(at);
        } else {
            let blocks = changes.iter().filter(|_| self.step(at)).collect::<Vec<_>>();
            Slot::Open(blocks.into_iter().map(|c| self.diff(c)).collect())
        };
        if matches!(slot, Slot::Block(_)) && !self.step(at) {
            return;
        }
        let place = self.slot(slot, at);
        if let Some(id) = id {
            self.calls.insert(id.to_owned(), place);
        }
    }

    /// Changes the source itself says were made, as the input of a tool that would make them.
    pub fn changed(&mut self, input: &Value, at: Option<u64>) {
        let mut input = input.clone();
        self.redacted += scrub_named(&mut input);
        changes_of("edit", &input).iter().for_each(|c| self.change(c, at));
    }

    /// What came of a tool call. Not kept for one that is not known.
    pub fn result(&mut self, id: &str, text: &str, failed: Option<bool>, at: Option<u64>) {
        self.seen(at);
        let Some(&(turn, place)) = self.calls.get(id) else { return };
        let text = self.clean(text, MAX_OUTPUT);
        match &mut self.turns[turn].slots[place] {
            Slot::Block(ImportedBlock::ToolCallSummary { output, is_error, .. }) => {
                *output = Some(text).filter(|t| !t.is_empty());
                *is_error = failed;
            }
            slot @ Slot::Open(_) => {
                let Slot::Open(blocks) = std::mem::replace(slot, Slot::Changed(vec![])) else { return };
                if failed != Some(true) {
                    *slot = Slot::Changed(blocks);
                }
            }
            _ => {}
        }
    }

    fn diff(&mut self, c: &Change) -> ImportedBlock {
        let (path, found) = scrub_path(&c.path);
        self.redacted += found;
        let excerpt = self.clean(&c.excerpt, MAX_EXCERPT);
        ImportedBlock::DiffSummary { path: clip(&path, 1000), added: c.added, removed: c.removed, excerpt }
    }

    /// A change that was made.
    pub fn change(&mut self, c: &Change, at: Option<u64>) {
        if self.step(at) {
            let block = self.diff(c);
            self.turn(at).push(block);
        }
    }

    pub fn finish(mut self, app: SourceApp, m: Meta) -> ImportedSession {
        let mut warnings = m.warnings;
        let mut local = m
            .project_path
            .filter(|p| !p.trim().is_empty())
            .map(|p| normalize_windows_drive_path(Path::new(&p)).display().to_string());
        if local.as_ref().is_some_and(|p| p.len() > MAX_PATH) {
            local = None;
            warnings.push("the directory it names is no path; choose a project directory for it".into());
        }
        let project_path = local.as_deref().map(|p| {
            let (path, found) = scrub_path(p);
            self.redacted += found;
            path
        });
        let first = self.turns.iter().flat_map(|t| &t.slots).find_map(|b| match b {
            Slot::Block(ImportedBlock::User { text }) => Some(text.clone()),
            _ => None,
        });
        let title = m.title.filter(|t| !t.trim().is_empty()).or(first).unwrap_or_default();
        let title = self.clean(&title.split_whitespace().take(60).collect::<Vec<_>>().join(" "), 400);
        let project_name = match (&project_path, m.project_name) {
            (_, Some(name)) if !name.trim().is_empty() => clip(&self.clean(&name, 100), 100),
            (Some(path), _) => last_part(path),
            (None, _) => String::new(),
        };
        let short = |s: &mut Self, v: Option<String>| {
            v.map(|v| clip(&s.clean(&v, 200), 200)).filter(|v| !v.is_empty())
        };
        let origin_model = short(&mut self, m.model).filter(|m| is_model(m));
        let branch = short(&mut self, m.branch);
        let left_out: usize = self.turns.iter().map(|t| t.steps.saturating_sub(MAX_STEPS)).sum();
        if left_out > 0 {
            warnings.push(format!("{left_out} tool calls of very long turns are left out"));
        }
        let (count, mut unknown) = (self.turns.len(), self.unknown);
        let mut turns: Vec<ImportedTurn> = vec![];
        for (n, mut t) in self.turns.into_iter().enumerate() {
            let (external_id, model) = (t.external_id.take(), t.model.take());
            let created_at_ms = t.created_at_ms;
            let (blocks, open) = t.finish(n + 1 == count);
            unknown += open;
            if !blocks.is_empty() {
                turns.push(ImportedTurn {
                    ordinal: turns.len() as u64,
                    external_id,
                    created_at_ms,
                    model,
                    content_hash: hash_of(&blocks),
                    blocks,
                });
            }
        }
        if unknown > 0 {
            warnings.push(format!(
                "nothing says what came of {unknown} calls that would change files; they are left out"
            ));
        }
        let external_id = safe_id(&m.external_id);
        let updated = self.last_ms.or(m.updated_at_ms).or(m.created_at_ms).unwrap_or(0);
        ImportedSession {
            source_app: app,
            idempotency_key: idempotency_key(app, &external_id),
            external_id,
            project_path,
            local_path: local.map(LocalPath),
            project_name,
            title: if title.is_empty() { "Untitled".into() } else { clip(&title, 78) },
            created_at_ms: m.created_at_ms.or(self.first_ms).unwrap_or(updated),
            updated_at_ms: updated,
            origin_harness: harness_of(&m.agent, origin_model.as_deref()),
            origin_model,
            branch,
            turns,
            redacted_secrets: self.redacted,
            warnings: warnings.iter().take(20).map(|w| clip(&scrub(&clip(w, 4_000)).0, 400)).collect(),
        }
    }
}

fn hash_of(blocks: &[ImportedBlock]) -> String {
    hex(&Sha256::digest(serde_json::to_vec(blocks).unwrap_or_default()))
}

/// What a tool was asked to do, as shortly as it can be said.
fn input_summary(v: &Value) -> String {
    const TELLING: &[&str] = &[
        "command",
        "cmd",
        "CommandLine",
        "query",
        "pattern",
        "url",
        "file_path",
        "path",
        "Path",
        "prompt",
        "description",
        "message",
    ];
    let Some(o) = v.as_object() else {
        return v
            .as_str()
            .map_or_else(|| if v.is_null() { String::new() } else { v.to_string() }, str::to_owned);
    };
    for key in TELLING {
        match o.get(*key) {
            Some(Value::String(s)) if !s.is_empty() => return s.clone(),
            Some(Value::Array(a)) if !a.is_empty() && a.iter().all(Value::is_string) => {
                return a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
            }
            _ => {}
        }
    }
    if o.is_empty() { String::new() } else { v.to_string() }
}

/// A change of one file.
#[derive(Debug, Default, PartialEq)]
pub struct Change {
    pub path: String,
    pub added: u64,
    pub removed: u64,
    pub excerpt: String,
}

impl Change {
    fn replaced(path: &str, old: &str, new: &str) -> Self {
        let mark = |sign: char, s: &str| s.lines().map(|l| format!("{sign}{l}\n")).collect::<String>();
        Self {
            path: path.into(),
            added: new.lines().count() as u64,
            removed: old.lines().count() as u64,
            excerpt: mark('-', old) + &mark('+', new),
        }
    }

    /// From a diff in the unified format.
    pub fn unified(path: &str, diff: &str) -> Self {
        let count = |sign: char, header: &str| {
            diff.lines().filter(|l| l.starts_with(sign) && !l.starts_with(header)).count() as u64
        };
        Self {
            path: path.into(),
            added: count('+', "+++ "),
            removed: count('-', "--- "),
            excerpt: diff.into(),
        }
    }
}

/// The files a tool call changes, if that is what it is for.
pub fn changes_of(name: &str, input: &Value) -> Vec<Change> {
    let field = |v: &Value, names: &[&str]| {
        names.iter().find_map(|n| v.get(*n)?.as_str().map(str::to_owned)).unwrap_or_default()
    };
    let patch = match input {
        Value::String(s) => s.clone(),
        v => field(v, &["patch", "input", "patchText"]),
    };
    if patch.contains("*** Begin Patch") {
        return patch_changes(&patch);
    }
    // By file, or a list with the file in each entry.
    let one = |path: &str, c: &Value| match field(c, &["unified_diff", "diff"]) {
        d if d.is_empty() => Change::replaced(path, "", &field(c, &["content"])),
        d => Change::unified(path, &d),
    };
    match input.get("changes") {
        Some(Value::Object(o)) => return o.iter().map(|(path, c)| one(path, c)).collect(),
        Some(Value::Array(a)) => return a.iter().map(|c| one(&field(c, &["path"]), c)).collect(),
        _ => {}
    }
    let path = field(input, &["file_path", "path", "Path", "notebook_path", "TargetFile"]);
    if path.is_empty() {
        return vec![];
    }
    let (old, new) = (["old_string", "Target", "TargetContent"], ["new_string", "Replacement", "new_source"]);
    let edits = ["edits", "Edits"].iter().find_map(|k| input.get(*k)?.as_array());
    if let Some(edits) = edits {
        let all: Vec<_> =
            edits.iter().map(|e| Change::replaced(&path, &field(e, &old), &field(e, &new))).collect();
        return vec![Change {
            path,
            added: all.iter().map(|c| c.added).sum(),
            removed: all.iter().map(|c| c.removed).sum(),
            excerpt: all.into_iter().map(|c| c.excerpt).collect(),
        }];
    }
    if new.iter().any(|k| input.get(*k).is_some()) {
        return vec![Change::replaced(&path, &field(input, &old), &field(input, &new))];
    }
    let writes = ["write", "create"].iter().any(|w| name.to_ascii_lowercase().starts_with(w));
    match ["content", "Content", "contents"].iter().find_map(|k| input.get(*k)?.as_str()) {
        Some(content) if writes || input.get("Overwrite").is_some() => {
            vec![Change::replaced(&path, "", content)]
        }
        _ => vec![],
    }
}

fn patch_changes(patch: &str) -> Vec<Change> {
    let mut out: Vec<Change> = vec![];
    for line in patch.lines() {
        let file = ["*** Update File: ", "*** Add File: ", "*** Delete File: "]
            .iter()
            .find_map(|p| line.strip_prefix(p));
        if let Some(path) = file {
            out.push(Change { path: path.trim().into(), ..Change::default() });
        } else if let Some(c) = out.last_mut().filter(|_| !line.starts_with("*** ")) {
            c.added += u64::from(line.starts_with('+'));
            c.removed += u64::from(line.starts_with('-'));
            c.excerpt.push_str(line);
            c.excerpt.push('\n');
        }
    }
    out
}
