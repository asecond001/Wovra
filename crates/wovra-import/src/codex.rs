//! Codex: `sessions/<date>/rollout-*.jsonl` and `archived_sessions`. The same conversation is
//! written down there twice, as what the model got (`response_item`) and as what the user saw
//! (`event_msg`); how much of either differs between versions. For each kind of content one of
//! them is used.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Change, Meta, changes_of, safe_id, text_of},
    source::{files, lines, modified_ms, time_ms},
};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
};

pub fn read(
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    report.mapped(&[
        ("session_meta.id", "external_id"),
        ("session_meta.cwd", "project_path"),
        ("session_meta.git.branch", "branch"),
        ("turn_context.model", "origin_model"),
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
            logs.extend(files(&root.join(part), 6, &is_log));
        }
        if logs.is_empty() { files(root, 6, &is_log) } else { logs }
    };
    let packed = files(root, 6, &|n| n.starts_with("rollout-") && n.ends_with(".zst")).len();
    if packed > 0 {
        report.warn(format!("{packed} compressed sessions are not read"));
    }
    let titles = titles(root, report);
    for file in logs {
        session(&file, &titles, wanted, report, each);
    }
}

/// Names of sessions, and what was typed first in those that have none.
fn titles(root: &Path, report: &mut SourceReport) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (name, id, title) in
        [("session_index.jsonl", "id", "thread_name"), ("history.jsonl", "session_id", "text")]
    {
        let file = root.join(name);
        if !file.is_file() {
            continue;
        }
        let mut here: HashMap<String, String> = HashMap::new();
        let read = lines(&file, |n, line| {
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    User,
    Assistant,
    Thinking,
    Tool,
}

enum Entry {
    Text(Kind, String),
    Call { id: Option<String>, name: String, input: Value },
    Result { id: String, text: String, failed: Option<bool> },
    Changes(Vec<Change>),
    Model(String),
}

impl Entry {
    fn kind(&self) -> Option<Kind> {
        match self {
            Self::Text(kind, _) => Some(*kind),
            Self::Call { .. } | Self::Result { .. } | Self::Changes(_) => Some(Kind::Tool),
            Self::Model(_) => None,
        }
    }
}

fn session(
    file: &Path,
    titles: &HashMap<String, String>,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    // `rollout-<time>-<uuid>.jsonl`
    let stem = file.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let named = stem.get(stem.len().saturating_sub(36)..).filter(|id| id.matches('-').count() == 4);
    if named.is_some_and(|id| wanted.excludes(&safe_id(id))) {
        return;
    }
    let mut meta: Option<Value> = None;
    let mut cwd = None;
    let mut entries: Vec<(From, Option<u64>, Entry)> = vec![];
    let mut damaged = vec![];
    let read = lines(file, |n, line| {
        let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()).filter(Value::is_object)
        else {
            damaged.push(n);
            return;
        };
        let at = time_ms(&v["timestamp"]);
        let kind = v["type"].as_str().unwrap_or_default();
        let p = &v["payload"];
        match (kind, p.is_object()) {
            // Only the first is its own. A session that began as a copy has those of the others.
            ("session_meta", true) => _ = meta.get_or_insert_with(|| p.clone()),
            ("turn_context", true) => {
                cwd = cwd.take().or_else(|| p["cwd"].as_str().map(str::to_owned));
                if let Some(m) = p["model"].as_str() {
                    entries.push((From::Item, at, Entry::Model(m.into())));
                }
            }
            ("response_item", true) => response(p, at, &mut entries, report),
            ("event_msg", true) => event(p, at, &mut entries, report),
            // The first versions wrote the items themselves, after a line about the session.
            ("", false) if meta.is_none() && v["id"].is_string() => meta = Some(v),
            (_, false) if !kind.is_empty() => response(&v, at, &mut entries, report),
            _ => report.ignored(&format!("record: {kind}")),
        }
    });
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

    let has: BTreeSet<(Kind, From)> =
        entries.iter().filter_map(|(from, _, e)| Some((e.kind()?, *from))).collect();
    let used = |kind: Kind| {
        let order = match kind {
            // What the model got includes much the user never typed.
            Kind::User | Kind::Tool => [From::Item, From::Event, From::Response],
            Kind::Assistant | Kind::Thinking => [From::Response, From::Item, From::Event],
        };
        order.into_iter().find(|from| has.contains(&(kind, *from)))
    };
    let used = [Kind::User, Kind::Assistant, Kind::Thinking, Kind::Tool].map(|k| (k, used(k)));
    let mut b = Builder::default();
    let (mut model, mut latest) = (None::<String>, None);
    for (from, at, entry) in entries {
        if entry.kind().is_some_and(|k| !used.contains(&(k, Some(from)))) {
            continue;
        }
        match entry {
            Entry::Model(m) => model = Some(m),
            Entry::Text(Kind::User, text) => b.user(&text, None, at),
            Entry::Text(Kind::Assistant, text) => {
                b.assistant(&text, at);
                if let Some(m) = &model {
                    b.model(m);
                    latest = Some(m.clone());
                }
            }
            Entry::Text(_, text) => b.thinking(&text, at),
            Entry::Call { id, name, input } => b.tool(id.as_deref(), &name, &input, at),
            Entry::Result { id, text, failed } => b.result(&id, &text, failed, at),
            Entry::Changes(changes) => changes.iter().for_each(|c| b.change(c, at)),
        }
    }
    let field = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let id = field(&meta["id"]).or_else(|| named.map(str::to_owned)).unwrap_or(stem.clone());
    each(b.finish(
        SourceApp::Codex,
        Meta {
            title: titles.get(&id).cloned(),
            external_id: id,
            project_path: field(&meta["cwd"]).or(cwd),
            created_at_ms: time_ms(&meta["timestamp"]),
            updated_at_ms: Some(modified_ms(file)),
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

fn response(
    p: &Value,
    at: Option<u64>,
    out: &mut Vec<(From, Option<u64>, Entry)>,
    report: &mut SourceReport,
) {
    let mut add = |e: Entry| out.push((From::Response, at, e));
    let id = || p["call_id"].as_str().or(p["id"].as_str()).map(str::to_owned);
    match p["type"].as_str().unwrap_or_default() {
        "message" => match p["role"].as_str() {
            Some("user") => {
                let parts = p["content"].as_array().into_iter().flatten().map(text_of);
                let text: Vec<_> = parts.filter(|t| !t.is_empty() && !is_injected(t)).collect();
                if !text.is_empty() {
                    add(Entry::Text(Kind::User, text.join("\n")));
                }
            }
            Some("assistant") => add(Entry::Text(Kind::Assistant, text_of(&p["content"]))),
            role => report.ignored(&format!("message: {}", role.unwrap_or("?"))),
        },
        "reasoning" => {
            let text = text_of(&p["summary"]);
            if !text.is_empty() {
                add(Entry::Text(Kind::Thinking, text));
            }
        }
        "function_call" | "custom_tool_call" => {
            let input = if p["input"].is_null() { parsed(&p["arguments"]) } else { p["input"].clone() };
            let name = p["name"].as_str().unwrap_or("tool");
            // Old versions ran `apply_patch` in a shell.
            let command = input["command"].as_array().cloned().unwrap_or_default();
            let patch = command.iter().find(|c| c.as_str().is_some_and(|c| c.contains("*** Begin Patch")));
            match patch.map(|p| changes_of("apply_patch", p)).filter(|c| !c.is_empty()) {
                Some(changes) => add(Entry::Changes(changes)),
                None => add(Entry::Call { id: id(), name: name.into(), input }),
            }
        }
        "local_shell_call" => {
            add(Entry::Call { id: id(), name: "shell".into(), input: p["action"].clone() });
        }
        "web_search_call" => {
            add(Entry::Call { id: id(), name: "web_search".into(), input: p["action"].clone() });
        }
        "function_call_output" | "custom_tool_call_output" => {
            let output = parsed(&p["output"]);
            let failed = output["metadata"]["exit_code"].as_i64().map(|c| c != 0);
            if let Some(id) = id() {
                add(Entry::Result { id, text: text_of(&output), failed });
            }
        }
        kind => report.ignored(&format!("response_item: {kind}")),
    }
}

fn event(p: &Value, at: Option<u64>, out: &mut Vec<(From, Option<u64>, Entry)>, report: &mut SourceReport) {
    let mut from = From::Event;
    let mut add = |from: From, e: Entry| out.push((from, at, e));
    let id = || p["call_id"].as_str().map(str::to_owned);
    match p["type"].as_str().unwrap_or_default() {
        "user_message" => add(from, Entry::Text(Kind::User, text_of(&p["message"]))),
        "agent_message" => add(from, Entry::Text(Kind::Assistant, text_of(&p["message"]))),
        "agent_reasoning" => add(from, Entry::Text(Kind::Thinking, text_of(&p["text"]))),
        "exec_command_begin" => add(from, Entry::Call { id: id(), name: "shell".into(), input: p.clone() }),
        "exec_command_end" => {
            if let Some(id) = id() {
                // Some versions only write down the end.
                if !out.iter().rev().any(|(_, _, e)| matches!(e, Entry::Call { id: Some(i), .. } if *i == id))
                {
                    let call = Entry::Call { id: Some(id.clone()), name: "shell".into(), input: p.clone() };
                    out.push((from, at, call));
                }
                let text = text_of(&p["aggregated_output"]);
                let failed = p["exit_code"].as_i64().map(|c| c != 0);
                out.push((from, at, Entry::Result { id, text, failed }));
            }
        }
        "patch_apply_end" if p["success"] != false => {
            let changes = changes_of("apply_patch", p);
            if !changes.is_empty() {
                add(from, Entry::Changes(changes));
            }
        }
        "mcp_tool_call_end" => {
            let call = &p["invocation"];
            let name = format!("{}.{}", text_of(&call["server"]), text_of(&call["tool"]));
            add(from, Entry::Call { id: id(), name, input: call["arguments"].clone() });
        }
        "item_completed" => {
            from = From::Item;
            let item = &p["item"];
            let id = || item["id"].as_str().map(str::to_owned);
            let mut call = |name: String, input: Value, text: String, failed: Option<bool>| {
                add(from, Entry::Call { id: id(), name, input });
                if let Some(id) = id() {
                    add(from, Entry::Result { id, text, failed });
                }
            };
            match item["type"].as_str().unwrap_or_default() {
                "UserMessage" => add(from, Entry::Text(Kind::User, text_of(&item["content"]))),
                "AgentMessage" => add(from, Entry::Text(Kind::Assistant, text_of(&item["content"]))),
                "Reasoning" => {
                    let text = text_of(&item["summary_text"]);
                    if !text.is_empty() {
                        add(from, Entry::Text(Kind::Thinking, text));
                    }
                }
                "CommandExecution" => call(
                    "shell".into(),
                    item.clone(),
                    text_of(&item["aggregated_output"]),
                    item["exit_code"].as_i64().map(|c| c != 0),
                ),
                "McpToolCall" => call(
                    format!("{}.{}", text_of(&item["server"]), text_of(&item["tool"])),
                    item["arguments"].clone(),
                    text_of(&item["result"]),
                    item["result"]["isError"].as_bool(),
                ),
                "FileChange" => {
                    let changes = changes_of("apply_patch", item);
                    if !changes.is_empty() && item["status"] != "failed" && item["status"] != "declined" {
                        add(from, Entry::Changes(changes));
                    }
                }
                kind => report.ignored(&format!("item: {kind}")),
            }
        }
        kind => report.ignored(&format!("event_msg: {kind}")),
    }
}
