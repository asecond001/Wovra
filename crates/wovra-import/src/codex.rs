//! Codex: `sessions/<date>/rollout-*.jsonl` and `archived_sessions`. The same conversation is
//! written down there twice, as what the model got (`response_item`) and as what the user saw
//! (`event_msg`); how much of either differs between versions, also within one log. So all of it
//! is read, and what is there twice is told by its turn, its ID and its text.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Change, Meta, changes_of, safe_id, text_of},
    source::{Root, time_ms},
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

pub fn read(
    source: &Root,
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    report.mapped(&[
        ("session_meta.id", "external_id"),
        ("session_meta.cwd", "project_path"),
        ("session_meta.git.branch", "branch"),
        ("turn_context.model / session_meta.model", "origin_model"),
        ("session_index.thread_name / history.text", "title"),
        ("timestamp", "created_at_ms / updated_at_ms"),
        ("user_message", "user"),
        ("message[assistant]", "assistant"),
        ("reasoning.summary", "thinking"),
        ("function_call / exec_command / apply_patch", "tool_call_summary / diff_summary"),
    ]);
    report.field_mapping.schemas.insert("codex-rollout-jsonl".into());
    let is_log = |n: &str| n.starts_with("rollout-") && n.ends_with(".jsonl");
    let logs = if root.is_file() {
        vec![root.to_owned()]
    } else {
        let mut logs = vec![];
        for part in ["sessions", "archived_sessions"] {
            let dir = root.join(part);
            if source.has(&dir) && !source.is_dir(&dir) {
                report.warn(format!("{part}: it is no directory of this source; links are not followed"));
            }
            logs.extend(source.files(&dir, 6, &is_log));
        }
        if logs.is_empty() { source.files(root, 6, &is_log) } else { logs }
    };
    let packed = source.files(root, 6, &|n| n.starts_with("rollout-") && n.ends_with(".zst")).len();
    if packed > 0 {
        report.warn(format!("{packed} compressed sessions are not read"));
    }
    let titles = titles(source, report);
    for file in logs {
        session(source, &file, &titles, wanted, report, each);
    }
}

/// Names of sessions, and what was typed first in those that have none.
fn titles(source: &Root, report: &mut SourceReport) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (name, id, title) in
        [("session_index.jsonl", "id", "thread_name"), ("history.jsonl", "session_id", "text")]
    {
        let file = source.dir().join(name);
        if !source.has(&file) {
            continue;
        }
        let mut here: HashMap<String, String> = HashMap::new();
        let read = source.lines(&file, |n, line| {
            let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()) else {
                return report.warn(format!("{name}: line {n} cannot be read and is skipped"));
            };
            if let (Some(id), Some(title)) = (v[id].as_str(), v[title].as_str()) {
                // A name is the latest one; of what was typed, the first counts.
                if name == "session_index.jsonl" || !here.contains_key(id) {
                    here.insert(id.into(), title.into());
                }
            }
        });
        if let Err(e) = read {
            report.warn(format!("{name}: {e}"));
        }
        for (id, title) in here {
            out.entry(id).or_insert(title);
        }
    }
    out
}

/// Where something in a log comes from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum From {
    /// `item_completed`, what the newest versions write.
    Item,
    Event,
    Response,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    User,
    Assistant,
    Thinking,
}

enum What {
    /// The text in its parts: some write them down together and some one by one.
    Text(Kind, Vec<String>),
    Call {
        name: String,
        input: Value,
    },
    Result {
        text: String,
        failed: Option<bool>,
    },
    /// Of files. None if the change was refused.
    Changes(Vec<Change>),
    Model(String),
}

/// Something in a log.
struct Entry {
    from: From,
    at: Option<u64>,
    /// The turn it belongs to, if the log gives turns names.
    turn: Option<String>,
    /// Its own name, or that of the call it is about.
    id: Option<String>,
    what: What,
}

impl Entry {
    fn is_text(&self, kind: Kind) -> bool {
        matches!(&self.what, What::Text(k, _) if *k == kind)
    }

    fn is_tool(&self) -> bool {
        matches!(self.what, What::Call { .. } | What::Changes(_))
    }
}

/// A log while it is read.
struct Log<'a> {
    entries: Vec<Entry>,
    turn: Option<String>,
    /// How many entries there were when it began.
    turn_from: usize,
    at: Option<u64>,
    called: HashSet<String>,
    report: &'a mut SourceReport,
}

impl Log<'_> {
    fn add(&mut self, from: From, id: Option<&str>, what: What) {
        if let (What::Call { .. }, Some(id)) = (&what, id) {
            self.called.insert(id.to_owned());
        }
        self.entries.push(Entry {
            from,
            at: self.at,
            turn: self.turn.clone(),
            id: id.map(str::to_owned),
            what,
        });
    }

    fn say(&mut self, from: From, kind: Kind, id: Option<&str>, text: Vec<String>) {
        let text: Vec<_> = text.into_iter().filter(|t| !t.trim().is_empty()).collect();
        if !text.is_empty() {
            self.add(from, id, What::Text(kind, text));
        }
    }
}

/// Texts that were taken over, to recognize them when they come again from another place.
#[derive(Default)]
struct Said {
    ids: HashSet<(Kind, String)>,
    texts: HashMap<(Kind, String), Vec<Once>>,
}

struct Once {
    from: From,
    turn: Option<String>,
    /// Texts can only be the same within one of these.
    part: usize,
    /// Where else it was found.
    again: Vec<From>,
}

/// A text without how it is broken into lines.
fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Said {
    /// Whether `text` was there already, in the same turn and from another place. What the same
    /// place says twice was said twice.
    fn repeats(&mut self, kind: Kind, text: &str, e: &Entry, part: usize) -> bool {
        let all = self.texts.entry((kind, words(text))).or_default();
        let same_turn = |o: &Once| match (&o.turn, &e.turn) {
            (Some(a), Some(b)) => a == b,
            _ => o.part == part,
        };
        let recent = all.iter().rposition(|o| !same_turn(o)).map_or(0, |i| i + 1);
        match all[recent..].iter_mut().find(|o| o.from != e.from && !o.again.contains(&e.from)) {
            Some(o) => {
                o.again.push(e.from);
                true
            }
            None => {
                all.push(Once { from: e.from, turn: e.turn.clone(), part, again: vec![] });
                false
            }
        }
    }
}

/// Takes out what is there more than once, in each turn for itself.
fn once_each(entries: Vec<Entry>, report: &mut SourceReport) -> Vec<Entry> {
    // Turns that have the user's words as they were typed. In those, whatever else is in the
    // user's place for the model was put there by the program.
    let mut typed: HashMap<String, HashSet<String>> = HashMap::new();
    for e in entries.iter().filter(|e| e.from != From::Response) {
        if let (What::Text(Kind::User, parts), Some(turn)) = (&e.what, &e.turn) {
            typed.entry(turn.clone()).or_default().extend(parts.iter().map(|t| words(t)));
        }
    }
    // For every call the best place that has it, and the best one that has its result.
    let mut calls: HashMap<String, From> = HashMap::new();
    let mut results: HashMap<String, From> = HashMap::new();
    for e in &entries {
        let best = match &e.what {
            What::Call { .. } | What::Changes(_) => &mut calls,
            What::Result { text, failed } if !text.trim().is_empty() || failed.is_some() => &mut results,
            _ => continue,
        };
        if let Some(id) = &e.id {
            let best = best.entry(id.clone()).or_insert(e.from);
            *best = (*best).min(e.from);
        }
    }

    let mut said = Said::default();
    // Messages of the user with nothing in between, and what follows such a group.
    let (mut group, mut in_group, mut round) = (0, false, 0);
    let mut out: Vec<(usize, Entry)> = vec![];
    let mut own_tools: HashSet<usize> = HashSet::new();
    for mut e in entries {
        let best = |of: &HashMap<String, From>| {
            e.id.as_ref().is_none_or(|id| of.get(id).is_none_or(|b| *b == e.from))
        };
        let keep = match &e.what {
            What::Model(_) => true,
            What::Call { .. } | What::Changes(_) => best(&calls),
            What::Result { .. } => best(&results),
            What::Text(kind, parts) => {
                let kind = *kind;
                if kind == Kind::User && !in_group {
                    group += 1;
                    in_group = true;
                }
                let part = if kind == Kind::User { group } else { round };
                let turn = e.turn.as_ref().filter(|_| kind == Kind::User && e.from == From::Response);
                let new: Vec<String> = if let Some(typed) = turn.and_then(|t| typed.get(t)) {
                    if parts.iter().any(|t| !typed.contains(&words(t))) {
                        report.ignored("message: user, put in by the program");
                    }
                    vec![]
                } else if e.id.as_ref().is_some_and(|id| !said.ids.insert((kind, id.clone()))) {
                    vec![]
                } else {
                    parts.iter().filter(|t| !said.repeats(kind, t, &e, part)).cloned().collect()
                };
                let keep = !new.is_empty();
                e.what = What::Text(kind, new);
                keep
            }
        };
        if !e.is_text(Kind::User) && !matches!(e.what, What::Model(_)) {
            in_group = false;
        }
        if keep {
            if e.is_text(Kind::User) {
                round = group;
            }
            if e.is_tool() && e.from != From::Response {
                own_tools.insert(round);
            }
            out.push((round, e));
        }
    }
    // The newest versions have the model write a program that calls the tools. If those are
    // there themselves, the program says nothing more.
    let is_program = |e: &Entry| {
        e.from == From::Response
            && matches!(&e.what, What::Call { name, .. } if name == "exec" || name == "wait")
    };
    out.retain(|(round, e)| !(is_program(e) && own_tools.contains(round)));
    out.into_iter().map(|(_, e)| e).collect()
}

fn session(
    source: &Root,
    file: &Path,
    titles: &HashMap<String, String>,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    // `rollout-<time>-<uuid>.jsonl`
    let stem = file.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let named = stem.get(stem.len().saturating_sub(36)..).filter(|id| id.matches('-').count() == 4);
    if named.is_some_and(|id| wanted.excludes(SourceApp::Codex, &safe_id(id))) {
        return;
    }
    let mut meta: Option<Value> = None;
    let mut cwd = None;
    let mut log = Log {
        entries: vec![],
        turn: None,
        turn_from: 0,
        at: None,
        called: HashSet::new(),
        report: &mut *report,
    };
    let mut damaged = vec![];
    let read = source.lines(file, |n, line| {
        let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()).filter(Value::is_object)
        else {
            damaged.push(n);
            return;
        };
        log.at = time_ms(&v["timestamp"]);
        let kind = v["type"].as_str().unwrap_or_default();
        let p = &v["payload"];
        let mark = p["type"].as_str().unwrap_or_default();
        let ended = matches!(mark, "task_complete" | "turn_complete" | "turn_aborted");
        if let Some(turn) = p["turn_id"].as_str().filter(|_| !ended) {
            if log.turn.as_deref() != Some(turn) {
                log.turn = Some(turn.to_owned());
                log.turn_from = log.entries.len();
            }
        } else if ended
            || matches!(mark, "task_started" | "turn_started")
            || kind == "turn_context" && log.entries.len() > log.turn_from
        {
            // Another turn, by a version that gives them no names.
            log.turn = None;
        }
        match (kind, p.is_object()) {
            // Only the first is its own. A session that began as a copy has those of the others.
            ("session_meta", true) => _ = meta.get_or_insert_with(|| p.clone()),
            ("turn_context", true) => {
                cwd = cwd.take().or_else(|| p["cwd"].as_str().map(str::to_owned));
                if let Some(m) = p["model"].as_str() {
                    log.add(From::Item, None, What::Model(m.into()));
                }
            }
            ("response_item", true) => response(p, &mut log),
            ("event_msg", true) => event(p, &mut log),
            // The first versions wrote the items themselves, after a line about the session.
            ("", false) if meta.is_none() && v["id"].is_string() => meta = Some(v),
            (_, false) if !kind.is_empty() => response(&v, &mut log),
            _ => log.report.ignored(&format!("record: {kind}")),
        }
    });
    let entries = log.entries;
    if let Err(e) = read {
        return report.warn(format!("{}: {e}", file.display()));
    }
    let meta = meta.unwrap_or_default();
    // Work an engine gave to another one is part of what that one did.
    if meta["source"].get("subagent").is_some() {
        return report.ignored("session: subagent");
    }
    let mut warnings = vec![];
    if let Some(first) = damaged.first() {
        warnings.push(format!("{} damaged lines are skipped, the first is line {first}", damaged.len()));
        report.warn(format!("{}: {} damaged lines are skipped", file.display(), damaged.len()));
    }

    let field = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let mut b = Builder::default();
    // Not every version says with each turn what answers it.
    let (mut model, mut latest) = (field(&meta["model"]), None);
    for Entry { at, id, what, .. } in once_each(entries, report) {
        match what {
            What::Model(m) => model = Some(m),
            What::Text(Kind::User, text) => b.user(&text.join("\n"), None, at),
            What::Text(Kind::Assistant, text) => {
                b.assistant(&text.join("\n"), at);
                if let Some(m) = &model {
                    b.model(m);
                    latest = Some(m.clone());
                }
            }
            What::Text(Kind::Thinking, text) => b.thinking(&text.join("\n"), at),
            What::Call { name, input } => b.tool(id.as_deref(), &name, &input, at),
            What::Result { text, failed } => b.result(id.as_deref().unwrap_or_default(), &text, failed, at),
            What::Changes(changes) => changes.iter().for_each(|c| b.change(c, at)),
        }
    }
    // The name of the file is what it was chosen by.
    let id = named.map(str::to_owned).or_else(|| field(&meta["id"])).unwrap_or(stem);
    each(b.finish(
        SourceApp::Codex,
        Meta {
            title: titles.get(&id).cloned(),
            external_id: id,
            project_path: field(&meta["cwd"]).or(cwd),
            created_at_ms: time_ms(&meta["timestamp"]),
            updated_at_ms: Some(source.modified_ms(file)),
            agent: "codex".into(),
            model: latest.or(model),
            branch: field(&meta["git"]["branch"]),
            warnings,
            ..Meta::default()
        },
    ));
}

/// Texts Codex puts in the user's place.
fn is_injected(text: &str) -> bool {
    let t = text.trim_start();
    [
        "<environment_context>",
        "<user_instructions>",
        "<permissions",
        "<turn_aborted>",
        "<skill>",
        "<user_shell_command>",
        "<subagent_notification>",
        "# AGENTS.md instructions",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

fn parsed(v: &Value) -> Value {
    match v.as_str() {
        Some(s) => serde_json::from_str(s).unwrap_or_else(|_| v.clone()),
        None => v.clone(),
    }
}

/// The texts of a list, or the one there is.
fn parts_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(text_of).collect(),
        v => vec![text_of(v)],
    }
}

fn response(p: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Response;
    let own = p["id"].as_str();
    let id = p["call_id"].as_str().or(own);
    let call = |log: &mut Log<'_>, name: &str, input: Value| {
        log.add(FROM, id, What::Call { name: name.into(), input });
    };
    match p["type"].as_str().unwrap_or_default() {
        "message" => match p["role"].as_str() {
            Some("user") => {
                let parts = p["content"].as_array().into_iter().flatten().map(text_of);
                let text: Vec<_> = parts.filter(|t| !t.is_empty() && !is_injected(t)).collect();
                log.say(FROM, Kind::User, own, vec![text.join("\n")]);
            }
            Some("assistant") => log.say(FROM, Kind::Assistant, own, vec![text_of(&p["content"])]),
            role => log.report.ignored(&format!("message: {}", role.unwrap_or("?"))),
        },
        "reasoning" => log.say(FROM, Kind::Thinking, own, parts_of(&p["summary"])),
        "function_call" | "custom_tool_call" => {
            let input = if p["input"].is_null() { parsed(&p["arguments"]) } else { p["input"].clone() };
            let name = p["name"].as_str().unwrap_or("tool");
            // Old versions ran `apply_patch` in a shell.
            let command = input["command"].as_array().cloned().unwrap_or_default();
            let patch = command.iter().find(|c| c.as_str().is_some_and(|c| c.contains("*** Begin Patch")));
            match patch.map(|p| changes_of("apply_patch", p)).filter(|c| !c.is_empty()) {
                Some(changes) => log.add(FROM, id, What::Changes(changes)),
                None => call(log, name, input),
            }
        }
        "local_shell_call" => call(log, "shell", p["action"].clone()),
        "web_search_call" => call(log, "web_search", p["action"].clone()),
        "function_call_output" | "custom_tool_call_output" => {
            let output = parsed(&p["output"]);
            let failed = output["metadata"]["exit_code"].as_i64().map(|c| c != 0);
            if id.is_some() {
                log.add(FROM, id, What::Result { text: text_of(&output), failed });
            }
        }
        kind => log.report.ignored(&format!("response_item: {kind}")),
    }
}

fn event(p: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Event;
    let id = p["call_id"].as_str();
    let shell = |input: &Value| What::Call { name: "shell".into(), input: input.clone() };
    match p["type"].as_str().unwrap_or_default() {
        "user_message" => log.say(FROM, Kind::User, None, vec![text_of(&p["message"])]),
        "agent_message" => log.say(FROM, Kind::Assistant, None, vec![text_of(&p["message"])]),
        "agent_reasoning" => log.say(FROM, Kind::Thinking, None, vec![text_of(&p["text"])]),
        "exec_command_begin" => log.add(FROM, id, shell(p)),
        "exec_command_end" => {
            if let Some(call) = id {
                // Some versions only write down the end.
                if !log.called.contains(call) {
                    log.add(FROM, id, shell(p));
                }
                let failed = p["exit_code"].as_i64().map(|c| c != 0);
                log.add(FROM, id, What::Result { text: text_of(&p["aggregated_output"]), failed });
            }
        }
        "patch_apply_end" => {
            let changes = if p["success"] == false { vec![] } else { changes_of("apply_patch", p) };
            if !changes.is_empty() || p["success"] == false {
                log.add(FROM, id, What::Changes(changes));
            }
        }
        "mcp_tool_call_end" => {
            let call = &p["invocation"];
            let name = format!("{}.{}", text_of(&call["server"]), text_of(&call["tool"]));
            log.add(FROM, id, What::Call { name, input: call["arguments"].clone() });
        }
        "item_completed" => item(&p["item"], log),
        kind => log.report.ignored(&format!("event_msg: {kind}")),
    }
}

fn item(item: &Value, log: &mut Log<'_>) {
    const FROM: From = From::Item;
    let id = item["id"].as_str();
    let call = |log: &mut Log<'_>, name: String, input: Value, text: String, failed: Option<bool>| {
        log.add(FROM, id, What::Call { name, input });
        if id.is_some() {
            log.add(FROM, id, What::Result { text, failed });
        }
    };
    match item["type"].as_str().unwrap_or_default() {
        "UserMessage" => log.say(FROM, Kind::User, id, vec![text_of(&item["content"])]),
        "AgentMessage" => log.say(FROM, Kind::Assistant, id, vec![text_of(&item["content"])]),
        "Reasoning" => log.say(FROM, Kind::Thinking, id, parts_of(&item["summary_text"])),
        "CommandExecution" => call(
            log,
            "shell".into(),
            item.clone(),
            text_of(&item["aggregated_output"]),
            item["exit_code"].as_i64().map(|c| c != 0),
        ),
        "McpToolCall" => call(
            log,
            format!("{}.{}", text_of(&item["server"]), text_of(&item["tool"])),
            item["arguments"].clone(),
            text_of(&item["result"]),
            item["result"]["isError"].as_bool(),
        ),
        "FileChange" => {
            let refused = item["status"] == "failed" || item["status"] == "declined";
            let changes = if refused { vec![] } else { changes_of("apply_patch", item) };
            if !changes.is_empty() || refused {
                log.add(FROM, id, What::Changes(changes));
            }
        }
        kind => log.report.ignored(&format!("item: {kind}")),
    }
}
