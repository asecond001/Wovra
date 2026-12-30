//! Claude Code: `projects/<encoded path>/<session>.jsonl`, where every record names the one it
//! follows. What counts is the chain that ends in the latest message; other branches are what
//! the user went back on.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Meta, is_model, text_of},
    source::{Root, time_ms},
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};
use wovra_m1::util::normalize_windows_drive_path;

/// The fields of a record that are used. Everything else is passed over without being kept.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Record {
    #[serde(rename = "type")]
    kind: String,
    subtype: Option<String>,
    uuid: Option<String>,
    parent_uuid: Option<String>,
    /// Where the conversation went on after it was condensed.
    logical_parent_uuid: Option<String>,
    is_sidechain: bool,
    is_meta: bool,
    is_compact_summary: bool,
    cwd: Option<String>,
    git_branch: Option<String>,
    timestamp: Value,
    message: Option<Message>,
    attachment: Option<Attachment>,
    ai_title: Option<String>,
    custom_title: Option<String>,
    summary: Option<Value>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Message {
    model: Option<String>,
    content: Value,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Attachment {
    #[serde(rename = "type")]
    kind: String,
    prompt: Value,
}

#[derive(Default)]
struct Known {
    title: Option<String>,
    path: Option<String>,
    branch: Option<String>,
    sidechain: bool,
}

pub fn read(
    source: &Root,
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    report.mapped(&[
        ("sessionId", "external_id"),
        ("cwd", "project_path"),
        ("gitBranch", "branch"),
        ("customTitle / aiTitle / summary", "title"),
        ("timestamp", "created_at_ms / updated_at_ms"),
        ("message.model", "origin_model"),
        ("uuid + parentUuid", "turns"),
        ("message.content[text]", "user / assistant"),
        ("message.content[thinking]", "thinking"),
        ("message.content[tool_use + tool_result]", "tool_call_summary / diff_summary"),
    ]);
    report.field_mapping.schemas.insert("claude-code-jsonl".into());
    if root.is_file() {
        let known = index(source, source.dir(), report);
        return session(source, root, &known, &HashMap::new(), wanted, report, each);
    }
    let prompts = prompt_history(source, report);
    let projects = root.join("projects");
    if source.has(&projects) && !source.is_dir(&projects) {
        return report.warn("projects: it is no directory of this source; links are not followed");
    }
    let projects = if source.is_dir(&projects) { projects } else { root.to_owned() };
    let is_log = |n: &str| n.ends_with(".jsonl") && !n.starts_with("agent-") && n != "history.jsonl";
    let mut places = source.dirs(&projects);
    // The directory of one project may be chosen, too.
    if !source.files(&projects, 0, &is_log).is_empty() {
        places = vec![projects];
    }
    for dir in places {
        let known = index(source, &dir, report);
        for file in source.files(&dir, 0, &is_log) {
            session(source, &file, &known, &prompts, wanted, report, each);
        }
    }
}

/// The first prompt and the directory of sessions, from the list of everything typed.
fn prompt_history(source: &Root, report: &mut SourceReport) -> HashMap<String, Known> {
    let mut out: HashMap<String, Known> = HashMap::new();
    let file = source.dir().join("history.jsonl");
    if !source.has(&file) {
        return out;
    }
    let read = source.lines(&file, |n, line| {
        let Some(v) = line.and_then(|l| serde_json::from_str::<Value>(l).ok()) else {
            return report.warn(format!("history.jsonl: line {n} cannot be read and is skipped"));
        };
        let field = |k: &str| v[k].as_str().map(str::to_owned);
        if let Some(id) = field("sessionId") {
            out.entry(id).or_insert_with(|| Known {
                title: field("display"),
                path: field("project"),
                ..Known::default()
            });
        }
    });
    if let Err(e) = read {
        report.warn(format!("history.jsonl: {e}"));
    }
    out
}

fn index(source: &Root, dir: &Path, report: &mut SourceReport) -> HashMap<String, Known> {
    let file = dir.join("sessions-index.json");
    if !source.has(&file) {
        return HashMap::new();
    }
    let index = match source.json(&file) {
        Ok(v) => v,
        Err(e) => {
            report.warn(format!("{}: {e}", file.display()));
            return HashMap::new();
        }
    };
    let entries = index["entries"].as_array().into_iter().flatten();
    entries
        .filter_map(|e| {
            let field =
                |k: &str| e[k].as_str().filter(|s| !s.is_empty() && *s != "No prompt").map(str::to_owned);
            let known = Known {
                title: field("customTitle").or_else(|| field("summary")).or_else(|| field("firstPrompt")),
                path: field("projectPath").or_else(|| index["originalPath"].as_str().map(str::to_owned)),
                branch: field("gitBranch"),
                sidechain: e["isSidechain"] == true,
            };
            Some((field("sessionId")?, known))
        })
        .collect()
}

fn session(
    source: &Root,
    file: &Path,
    index: &HashMap<String, Known>,
    prompts: &HashMap<String, Known>,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    let id = file.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let nothing = Known::default();
    let known = index.get(&id).unwrap_or(&nothing);
    if known.sidechain || wanted.excludes(SourceApp::ClaudeCode, &crate::build::safe_id(&id)) {
        return;
    }
    let mut records: Vec<Record> = vec![];
    let mut titles: [Option<String>; 3] = Default::default();
    let mut damaged = vec![];
    let read = source.lines(file, |n, line| {
        let Some(r) = line.and_then(|l| serde_json::from_str::<Record>(l).ok()) else {
            damaged.push(n);
            return;
        };
        match r.kind.as_str() {
            "user" | "assistant" | "system" | "attachment" | "progress" if r.uuid.is_some() => {
                records.push(r)
            }
            "custom-title" => titles[0] = r.custom_title,
            "ai-title" => titles[1] = r.ai_title,
            "summary" => titles[2] = r.summary.as_ref().and_then(Value::as_str).map(str::to_owned),
            kind => report.ignored(&format!("record: {kind}")),
        }
    });
    if let Err(e) = read {
        return report.warn(format!("{}: {e}", file.display()));
    }
    let mut warnings = vec![];
    if let Some(first) = damaged.first() {
        warnings.push(format!("{} damaged lines are skipped, the first is line {first}", damaged.len()));
        report.warn(format!("{}: {} damaged lines are skipped", file.display(), damaged.len()));
    }
    let chain = main_chain(&records, &mut warnings);
    if chain.is_empty() {
        return;
    }

    let mut b = Builder::default();
    let mut model = None;
    let mut results = HashSet::new();
    for r in chain.iter().map(|&i| &records[i]) {
        let at = time_ms(&r.timestamp);
        match (r.kind.as_str(), &r.message, &r.attachment) {
            // What was said before is there, unless the file begins with this.
            ("user", Some(m), _) if r.is_compact_summary => {
                if b.is_empty() {
                    b.assistant(&text_of(&m.content), at);
                }
            }
            ("user", Some(m), _) if !r.is_meta => {
                let text = said(&m.content);
                if !text.is_empty() {
                    b.user(&text, r.uuid.as_deref(), at);
                }
            }
            ("assistant", Some(m), _) => {
                if let Some(name) = m.model.as_deref().filter(|m| is_model(m)) {
                    model = Some(name.to_owned());
                }
                answer(&mut b, m, at);
                if let Some(m) = &model {
                    b.model(m);
                }
            }
            // Typed while the engine was at work.
            ("attachment", _, Some(a)) if a.kind == "queued_command" => {
                b.interjection(&said(&a.prompt), at);
            }
            _ => {}
        }
    }
    // Tools that ran at the same time have their results on branches of their own.
    for r in records.iter().filter(|r| r.kind == "user" && !r.is_sidechain) {
        let Some(blocks) = r.message.as_ref().and_then(|m| m.content.as_array()) else { continue };
        for c in blocks.iter().filter(|c| c["type"] == "tool_result") {
            if let Some(id) = c["tool_use_id"].as_str().filter(|id| results.insert(id.to_string())) {
                b.result(id, &text_of(&c["content"]), c["is_error"].as_bool(), time_ms(&r.timestamp));
            }
        }
    }

    let prompt = prompts.get(&id).unwrap_or(&nothing);
    let dir_name = file.parent().and_then(Path::file_name).unwrap_or_default().to_string_lossy().into_owned();
    let said_in: Vec<&str> = chain.iter().filter_map(|&i| records[i].cwd.as_deref()).collect();
    // A session may have moved about. The directory it belongs to is the one it was filed under.
    let path = said_in
        .iter()
        .find(|c| encode(c) == without_verbatim(&dir_name))
        .map(|c| (*c).to_owned())
        .or_else(|| known.path.clone())
        .or_else(|| said_in.first().map(|c| (*c).to_owned()))
        .or_else(|| prompt.path.clone())
        .or_else(|| {
            let path = decode(&dir_name)?;
            warnings.push("the directory of the project is guessed from the name of its folder".into());
            Some(path)
        });
    let [custom, ai, summary] = titles;
    let branch = chain.iter().rev().find_map(|&i| records[i].git_branch.clone()).filter(|b| b != "HEAD");
    each(b.finish(
        SourceApp::ClaudeCode,
        Meta {
            external_id: id,
            project_path: path,
            title: custom.or(ai).or_else(|| known.title.clone()).or(summary),
            updated_at_ms: Some(source.modified_ms(file)),
            agent: "claude".into(),
            model,
            branch: branch.or_else(|| known.branch.clone()),
            warnings,
            ..Meta::default()
        },
    ));
}

/// The records from the first to the latest one, following their parents back.
fn main_chain(records: &[Record], warnings: &mut Vec<String>) -> Vec<usize> {
    let by_id: HashMap<&str, usize> =
        records.iter().enumerate().filter_map(|(i, r)| Some((r.uuid.as_deref()?, i))).collect();
    // Both are looked up instead of searched for: a log may miss very many of its messages.
    let mut first_follower: HashMap<&str, usize> = HashMap::new();
    let mut main_before: Vec<Option<usize>> = Vec::with_capacity(records.len());
    let mut latest = None;
    for (i, r) in records.iter().enumerate() {
        for parent in [&r.parent_uuid, &r.logical_parent_uuid].into_iter().flatten() {
            first_follower.entry(parent).or_insert(i);
        }
        main_before.push(latest);
        if !r.is_sidechain {
            latest = Some(i);
        }
    }
    let is_message = |r: &Record| matches!(r.kind.as_str(), "user" | "assistant") && !r.is_sidechain;
    let Some(leaf) = records.iter().rposition(is_message) else { return vec![] };
    let mut chain = vec![];
    let mut on_chain = HashSet::new();
    let mut at = Some(leaf);
    let mut mended = 0;
    while let Some(i) = at.filter(|i| on_chain.insert(*i)) {
        chain.push(i);
        let r = &records[i];
        let parent = r.parent_uuid.as_deref().or(r.logical_parent_uuid.as_deref());
        at = match parent {
            None => None,
            Some(p) => by_id.get(p).copied().or_else(|| {
                // Its line is damaged, or it was condensed away. It came before everything that
                // follows it, so the one before the first of those is the best that is left.
                mended += usize::from(r.parent_uuid.is_some());
                let first = first_follower.get(p).map_or(i, |first| *first.min(&i));
                main_before[first]
            }),
        };
    }
    chain.reverse();
    if mended > 0 {
        warnings.push(format!("the conversation is mended in {mended} places where a message is missing"));
    }
    let left = records
        .iter()
        .enumerate()
        .filter(|(i, r)| {
            let m = r.message.as_ref().filter(|_| r.kind == "user" && is_message(r) && !r.is_meta);
            !on_chain.contains(i) && !r.is_compact_summary && m.is_some_and(|m| !said(&m.content).is_empty())
        })
        .count();
    if left > 0 {
        warnings.push(format!("{left} messages on branches the user left are not imported"));
    }
    chain
}

/// What the user typed: without results of tools and what the program put in itself.
fn said(content: &Value) -> String {
    let own = |s: &str| -> Option<String> {
        let mut s = s.to_owned();
        while let Some(start) = s.find("<system-reminder>") {
            let end = s[start..].find("</system-reminder>").map_or(s.len(), |e| start + e + 18);
            s.replace_range(start..end, "");
        }
        let tag = |name: &str| {
            let (_, rest) = s.split_once(&format!("<{name}>"))?;
            Some(rest.split_once(&format!("</{name}>"))?.0.trim().to_owned())
        };
        if let Some(command) = tag("command-name") {
            return Some(format!("{command} {}", tag("command-args").unwrap_or_default()));
        }
        let t = s.trim();
        (!t.is_empty() && !t.starts_with("<local-command-") && !t.starts_with("Caveat: The messages below"))
            .then(|| t.to_owned())
    };
    match content {
        Value::String(s) => own(s).unwrap_or_default(),
        Value::Array(a) => a
            .iter()
            .filter_map(|c| match c["type"].as_str()? {
                "text" => own(c["text"].as_str()?),
                "image" => Some("[image]".into()),
                "document" => Some("[document]".into()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn answer(b: &mut Builder, m: &Message, at: Option<u64>) {
    let Value::Array(blocks) = &m.content else { return b.assistant(&text_of(&m.content), at) };
    for c in blocks {
        match c["type"].as_str() {
            Some("text") => b.assistant(c["text"].as_str().unwrap_or_default(), at),
            Some("thinking") => b.thinking(c["thinking"].as_str().unwrap_or_default(), at),
            Some("tool_use" | "server_tool_use" | "mcp_tool_use") => {
                b.tool(c["id"].as_str(), c["name"].as_str().unwrap_or("tool"), &c["input"], at);
            }
            _ => {}
        }
    }
}

/// How Claude Code names the folder of a project.
fn encode(path: &str) -> String {
    let path = normalize_windows_drive_path(Path::new(path)).display().to_string();
    path.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect()
}

/// The folder name of the same directory if Claude Code was started with it as `\\?\C:\…`.
fn without_verbatim(name: &str) -> &str {
    match name.strip_prefix("----") {
        Some(rest) if matches!(rest.as_bytes(), [d, b'-', b'-', ..] if d.is_ascii_alphabetic()) => rest,
        _ => name,
    }
}

/// The directory a folder name stands for. `-` may have been any character, so directories that
/// exist decide; what does not exist is taken to have been `/`.
fn decode(name: &str) -> Option<String> {
    let name = without_verbatim(name);
    let (root, rest) = match name.as_bytes() {
        [b'-', _, ..] => ("/".to_owned(), &name[1..]),
        [drive, b'-', b'-', ..] if drive.is_ascii_alphabetic() => {
            (format!("{}:\\", char::from(*drive)), &name[3..])
        }
        _ => return None,
    };
    fn find(dir: &Path, rest: &str) -> Option<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .ok()?
            .flatten()
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| {
                let after = rest.strip_prefix(encode(n).as_str());
                after.is_some_and(|a| a.is_empty() || a.starts_with('-'))
            })
            .collect();
        names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        names.iter().find_map(|n| {
            let (path, rest) = (dir.join(n), &rest[encode(n).len()..]);
            if rest.is_empty() { Some(path.display().to_string()) } else { find(&path, &rest[1..]) }
        })
    }
    let guess = || {
        let sep = if root.starts_with('/') { "/" } else { "\\" };
        format!("{root}{}", rest.replace('-', sep))
    };
    Some(find(Path::new(&root), rest).unwrap_or_else(guess))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wovra_m1::util::canonical_path;

    #[test]
    fn folder_names_are_decoded_by_what_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = canonical_path(tmp.path()).unwrap().join("my-app").join("sub.dir");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.display().to_string();
        assert_eq!(decode(&encode(&path)), Some(path));
        assert_eq!(decode("-nowhere-at-all").as_deref(), Some("/nowhere/at/all"));
        assert_eq!(decode("nothing"), None);
    }

    #[test]
    fn a_verbatim_windows_directory_is_the_same_one() {
        assert_eq!(encode(r"\\?\C:\no such\app"), "C--no-such-app");
        assert_eq!(encode(r"C:\no such\app"), "C--no-such-app");
        for name in ["C--nowhere-app", "----C--nowhere-app"] {
            assert_eq!(decode(name).as_deref(), Some(r"C:\nowhere\app"));
        }
        // A share has no drive, and is what it was.
        assert_eq!(encode(r"\\?\UNC\server\app"), "----UNC-server-app");
    }

    #[test]
    fn a_log_that_misses_every_second_message_is_mended_in_no_time() {
        let n = 200_000;
        let records: Vec<Record> = (0..n)
            .map(|i| Record {
                kind: "user".into(),
                uuid: Some(format!("u{i}")),
                parent_uuid: Some(format!("gone{i}")),
                ..Record::default()
            })
            .collect();
        let started = std::time::Instant::now();
        let mut warnings = vec![];
        assert_eq!(main_chain(&records, &mut warnings), (0..n).collect::<Vec<_>>());
        assert!(warnings[0].contains(&format!("mended in {n}")), "{warnings:?}");
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }
}
