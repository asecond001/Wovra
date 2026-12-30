//! The four sources in the formats their programs write.

use loro::{LoroDoc, LoroMap, ToJson};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use wovra_import::{
    DocumentReader, HostEnv, ImportedBlock, ImportedSession, Limits, Selection, SourceApp, SourceReport,
    SourceRequest, idempotency_key, read, scan,
};

const SECRET: &str = "sk-ant-api03-LEAKLEAKLEAKLEAKLEAK";

fn dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    // As the paths that are read are spelled, on Windows without the verbatim prefix.
    let path = wovra_m1::util::canonical_path(tmp.path()).unwrap();
    (tmp, path)
}

/// No usual places, and a program that unpacks documents.
fn host() -> HostEnv {
    let reader = DocumentReader { program: env!("CARGO_BIN_EXE_wovra-read-document").into(), args: vec![] };
    HostEnv { document_reader: Some(reader), ..HostEnv::default() }
}

fn put(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn jsonl(rows: &[Value]) -> String {
    rows.iter().map(|r| format!("{r}\n")).collect()
}

fn read_at(app: SourceApp, path: &Path, wanted: &Selection) -> (Vec<ImportedSession>, SourceReport) {
    let mut all = vec![];
    let request = SourceRequest { app, path: Some(path.to_owned()) };
    let report = read(&request, &host(), wanted, &mut |s| all.push(s));
    (all, report)
}

fn all_of(app: SourceApp, path: &Path) -> (Vec<ImportedSession>, SourceReport) {
    read_at(app, path, &Selection::everything())
}

/// The blocks of a turn, one line each.
fn shown(s: &ImportedSession, turn: usize) -> Vec<String> {
    s.turns[turn]
        .blocks
        .iter()
        .map(|b| match b {
            ImportedBlock::User { text } => format!("user: {text}"),
            ImportedBlock::Assistant { text } => format!("assistant: {text}"),
            ImportedBlock::Thinking { text } => format!("thinking: {text}"),
            ImportedBlock::ToolCallSummary { tool, input, output, is_error } => {
                format!("{tool}({input}) = {} {is_error:?}", output.as_deref().unwrap_or("?"))
            }
            ImportedBlock::DiffSummary { path, added, removed, .. } => format!("{path} +{added} -{removed}"),
        })
        .collect()
}

/// Everything in a directory with its size, content and time of change.
fn state(dir: &Path) -> Vec<(PathBuf, SystemTime, Vec<u8>)> {
    let mut out = vec![];
    for e in fs::read_dir(dir).unwrap().flatten() {
        let (p, m) = (e.path(), e.metadata().unwrap());
        if m.is_dir() {
            out.extend(state(&p));
            out.push((p, m.modified().unwrap(), vec![]));
        } else {
            out.push((p.clone(), m.modified().unwrap(), fs::read(&p).unwrap()));
        }
    }
    out.sort();
    out
}

fn claude_row(id: &str, parent: Option<&str>, kind: &str, content: Value) -> Value {
    json!({
        "type": kind, "uuid": id, "parentUuid": parent, "isSidechain": false, "sessionId": "s1",
        "cwd": "/work/my-app", "gitBranch": "feature/x", "timestamp": "2026-12-30T05:09:01.250Z",
        "message": { "role": kind, "content": content, "model": if kind == "assistant" { json!("claude-opus-5-6") } else { Value::Null } },
    })
}

fn claude_log() -> Vec<Value> {
    vec![
        json!({ "type": "mode", "sessionId": "s1" }),
        claude_row(
            "u1",
            None,
            "user",
            json!("Fix the login page <system-reminder>not typed</system-reminder>"),
        ),
        claude_row(
            "a1",
            Some("u1"),
            "assistant",
            json!([
                { "type": "thinking", "thinking": "Look first", "signature": "x" },
                { "type": "text", "text": "Reading." },
                { "type": "tool_use", "id": "t1", "name": "Bash", "input": { "command": "ls src" } },
            ]),
        ),
        // Two tools at once: the result of the first is on a branch of its own.
        claude_row(
            "a2",
            Some("a1"),
            "assistant",
            json!([
                { "type": "tool_use", "id": "t2", "name": "Edit", "input": { "file_path": "src/a.rs", "old_string": "a", "new_string": "b\nc" } },
            ]),
        ),
        claude_row(
            "r1",
            Some("a1"),
            "user",
            json!([{ "type": "tool_result", "tool_use_id": "t1", "content": "a.rs", "is_error": false }]),
        ),
        claude_row(
            "r2",
            Some("a2"),
            "user",
            json!([{ "type": "tool_result", "tool_use_id": "t2", "content": "ok" }]),
        ),
        claude_row("a3", Some("r2"), "assistant", json!([{ "type": "text", "text": "Done." }])),
        // The user went back on this one …
        claude_row("u2", Some("a3"), "user", json!("ABANDONED question")),
        claude_row("a4", Some("u2"), "assistant", json!([{ "type": "text", "text": "ABANDONED answer" }])),
        // … and asked something else instead.
        claude_row("u3", Some("a3"), "user", json!([{ "type": "text", "text": "Now add a test" }])),
        claude_row("a5", Some("u3"), "assistant", json!([{ "type": "text", "text": "Added." }])),
        json!({ "type": "ai-title", "aiTitle": "Login page", "sessionId": "s1" }),
    ]
}

#[test]
fn claude_code_follows_the_branch_the_user_stayed_on() {
    let (_tmp, root) = dir();
    let project = root.join("projects/-work-my-app");
    put(&project.join("s1.jsonl"), &jsonl(&claude_log()));
    put(&project.join("agent-1.jsonl"), &jsonl(&claude_log()));
    let (all, report) = all_of(SourceApp::ClaudeCode, &root);
    assert_eq!(all.len(), 1);
    let s = &all[0];
    assert_eq!((s.external_id.as_str(), s.title.as_str()), ("s1", "Login page"));
    assert_eq!(s.idempotency_key, idempotency_key(SourceApp::ClaudeCode, "s1"));
    assert_eq!(s.project_path.as_deref(), Some("/work/my-app"));
    assert_eq!((s.origin_harness.as_str(), s.origin_model.as_deref()), ("claude", Some("claude-opus-5-6")));
    assert_eq!((s.branch.as_deref(), s.created_at_ms), (Some("feature/x"), 1_798_607_341_250));
    assert_eq!(s.turns.len(), 2);
    assert_eq!(
        shown(s, 0),
        [
            "user: Fix the login page",
            "thinking: Look first",
            "assistant: Reading.",
            "Bash(ls src) = a.rs Some(false)",
            "src/a.rs +2 -1",
            "assistant: Done.",
        ]
    );
    assert_eq!(shown(s, 1), ["user: Now add a test", "assistant: Added."]);
    assert_eq!(s.turns[1].external_id.as_deref(), Some("u3"));
    assert!(s.warnings.iter().any(|w| w.contains("1 messages on branches")), "{:?}", s.warnings);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(report.field_mapping.ignored["record: mode"], 1);
    // The folder of one project and a single file can be chosen as well.
    assert_eq!(all_of(SourceApp::ClaudeCode, &project).0, all);
    assert_eq!(all_of(SourceApp::ClaudeCode, &project.join("s1.jsonl")).0, all);
}

#[test]
fn a_damaged_line_costs_that_line_only() {
    let (_tmp, root) = dir();
    let mut lines: Vec<String> = claude_log().iter().map(Value::to_string).collect();
    lines[6] = lines[6][..40].to_owned(); // a3, which u3 follows
    lines.insert(1, "\u{0}\u{1} not json".into());
    put(&root.join("projects/-work-my-app/s1.jsonl"), &lines.join("\n"));
    put(&root.join("projects/-work-my-app/s2.jsonl"), "{{{\n");
    put(&root.join("projects/-work-my-app/s3.jsonl"), &jsonl(&claude_log()));
    let (all, report) = all_of(SourceApp::ClaudeCode, &root);
    assert_eq!(all.iter().map(|s| s.external_id.as_str()).collect::<Vec<_>>(), ["s1", "s3"]);
    let s = &all[0];
    assert_eq!(shown(s, 0)[0], "user: Fix the login page");
    assert_eq!(shown(s, 1)[0], "user: Now add a test");
    assert_eq!(s.turns.len(), 2, "the branch the user left stays out");
    assert!(s.warnings.iter().any(|w| w.starts_with("2 damaged lines")), "{:?}", s.warnings);
    assert!(s.warnings.iter().any(|w| w.contains("mended in 1")), "{:?}", s.warnings);
    assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);
}

#[test]
fn claude_code_falls_back_to_its_index_for_what_the_log_does_not_say() {
    let (_tmp, root) = dir();
    let row = |id: &str| json!({ "type": "user", "uuid": id, "message": { "content": "hello" } });
    let project = root.join("projects/-srv-some-app");
    for id in ["s1", "s2", "s3"] {
        put(&project.join(format!("{id}.jsonl")), &jsonl(&[row("u1")]));
    }
    let entries = json!([
        { "sessionId": "s1", "projectPath": "/srv/some-app", "summary": "From the index", "gitBranch": "dev" },
        { "sessionId": "s3", "isSidechain": true },
    ]);
    put(&project.join("sessions-index.json"), &json!({ "version": 1, "entries": entries }).to_string());
    put(
        &root.join("history.jsonl"),
        &jsonl(&[json!({ "display": "x", "project": "/srv/some.app", "sessionId": "s2" })]),
    );
    let (all, _) = all_of(SourceApp::ClaudeCode, &root);
    let got: Vec<_> = all.iter().map(|s| (s.title.as_str(), s.project_path.as_deref().unwrap())).collect();
    assert_eq!(got, [("From the index", "/srv/some-app"), ("hello", "/srv/some.app")]);
}

fn codex_row(kind: &str, payload: Value) -> Value {
    json!({ "timestamp": "2026-12-30T05:09:01Z", "type": kind, "payload": payload })
}

fn codex_meta() -> Value {
    codex_row(
        "session_meta",
        json!({
            "id": "01a2bd85-49cd-7db0-aedd-6c0b72b77267", "timestamp": "2026-12-29T00:00:00Z", "cwd": "/work/api",
            "source": "cli", "git": { "branch": "main", "commit_hash": "abc" },
        }),
    )
}

const ROLLOUT: &str =
    "sessions/2026/12/29/rollout-2026-12-29T00-39-18-01a2bd85-49cd-7db0-aedd-6c0b72b77267.jsonl";

#[test]
fn codex_logs_of_all_versions_say_the_same() {
    let user = "Add an endpoint";
    let patch = "*** Begin Patch\n*** Update File: src/api.rs\n@@\n-old\n+new\n+more\n*** End Patch\n";
    let common = [
        codex_meta(),
        codex_row("turn_context", json!({ "cwd": "/work/api", "model": "gpt-6.3-astra", "effort": "high" })),
        codex_row(
            "response_item",
            json!({ "type": "message", "role": "developer", "content": [{ "type": "input_text", "text": "rules" }] }),
        ),
        codex_row(
            "response_item",
            json!({ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "<environment_context>x</environment_context>" }] }),
        ),
        codex_row(
            "response_item",
            json!({ "type": "message", "role": "user", "content": [{ "type": "input_text", "text": user }] }),
        ),
    ];
    let thinking = codex_row(
        "response_item",
        json!({ "type": "reasoning", "summary": [{ "type": "summary_text", "text": "Plan it" }], "encrypted_content": "zzz" }),
    );
    let answer = codex_row(
        "response_item",
        json!({ "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": "Done." }] }),
    );
    let item = |i: Value| codex_row("event_msg", json!({ "type": "item_completed", "item": i }));
    let newest = [
        item(json!({ "type": "UserMessage", "id": "i1", "content": [{ "type": "text", "text": user }] })),
        thinking.clone(),
        codex_row(
            "response_item",
            json!({ "type": "custom_tool_call", "call_id": "c0", "name": "exec", "input": "code" }),
        ),
        item(
            json!({ "type": "CommandExecution", "id": "c1", "command": ["cargo", "test"], "aggregated_output": "ok", "exit_code": 0 }),
        ),
        item(
            json!({ "type": "FileChange", "id": "c2", "status": "completed", "changes": { "src/api.rs": { "type": "update", "unified_diff": "@@\n-old\n+new\n+more\n" } } }),
        ),
        item(json!({ "type": "AgentMessage", "id": "i2", "content": [{ "type": "Text", "text": "Done." }] })),
        answer.clone(),
    ];
    let older = [
        codex_row("event_msg", json!({ "type": "user_message", "message": user })),
        codex_row("event_msg", json!({ "type": "agent_reasoning", "text": "Plan it" })),
        thinking.clone(),
        codex_row(
            "event_msg",
            json!({ "type": "exec_command_begin", "call_id": "c1", "command": ["cargo", "test"] }),
        ),
        codex_row(
            "event_msg",
            json!({ "type": "exec_command_end", "call_id": "c1", "aggregated_output": "ok", "exit_code": 0 }),
        ),
        codex_row(
            "event_msg",
            json!({ "type": "patch_apply_end", "call_id": "c2", "success": true, "changes": { "src/api.rs": { "type": "update", "unified_diff": "@@\n-old\n+new\n+more\n" } } }),
        ),
        codex_row("event_msg", json!({ "type": "agent_message", "message": "Done." })),
        answer.clone(),
    ];
    let responses_only = [
        thinking,
        codex_row(
            "response_item",
            json!({ "type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{\"command\":[\"cargo\",\"test\"]}" }),
        ),
        codex_row(
            "response_item",
            json!({ "type": "function_call_output", "call_id": "c1", "output": "{\"output\":\"ok\",\"metadata\":{\"exit_code\":0}}" }),
        ),
        codex_row(
            "response_item",
            json!({ "type": "custom_tool_call", "call_id": "c2", "name": "apply_patch", "input": patch }),
        ),
        codex_row(
            "response_item",
            json!({ "type": "custom_tool_call_output", "call_id": "c2", "output": "Exit code: 0\nWall time: 0 seconds\nOutput:\nSuccess." }),
        ),
        answer,
    ];
    for tail in [newest.to_vec(), older.to_vec(), responses_only.to_vec()] {
        let (_tmp, root) = dir();
        put(&root.join(ROLLOUT), &(jsonl(&common) + "{broken\n" + &jsonl(&tail)));
        put(
            &root.join("session_index.jsonl"),
            &jsonl(&[json!({ "id": "01a2bd85-49cd-7db0-aedd-6c0b72b77267", "thread_name": "Endpoint" })]),
        );
        let (all, report) = all_of(SourceApp::Codex, &root);
        assert_eq!(all.len(), 1);
        let s = &all[0];
        assert_eq!(
            shown(s, 0),
            [
                "user: Add an endpoint",
                "thinking: Plan it",
                "shell(cargo test) = ok Some(false)",
                "src/api.rs +2 -1",
                "assistant: Done."
            ]
        );
        assert_eq!((s.turns.len(), s.title.as_str()), (1, "Endpoint"));
        assert_eq!((s.project_path.as_deref(), s.branch.as_deref()), (Some("/work/api"), Some("main")));
        assert_eq!((s.origin_harness.as_str(), s.origin_model.as_deref()), ("codex", Some("gpt-6.3-astra")));
        assert_eq!(s.turns[0].model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    }
}

#[test]
fn codex_uses_what_was_typed_as_title_and_leaves_out_helpers() {
    let (_tmp, root) = dir();
    let talk = codex_row("event_msg", json!({ "type": "user_message", "message": "a long question" }));
    put(&root.join(ROLLOUT), &jsonl(&[codex_meta(), talk.clone()]));
    let mut helper = codex_meta();
    helper["payload"]["id"] = json!("other");
    helper["payload"]["source"] = json!({ "subagent": { "thread_spawn": {} } });
    put(&root.join("archived_sessions/rollout-x.jsonl"), &jsonl(&[helper, talk]));
    put(
        &root.join("history.jsonl"),
        &jsonl(&[
            json!({ "session_id": "01a2bd85-49cd-7db0-aedd-6c0b72b77267", "ts": 1, "text": "typed first" }),
            json!({ "session_id": "01a2bd85-49cd-7db0-aedd-6c0b72b77267", "ts": 2, "text": "typed later" }),
        ]),
    );
    let (all, report) = all_of(SourceApp::Codex, &root);
    assert_eq!(all.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(), ["typed first"]);
    assert_eq!(report.field_mapping.ignored["session: subagent"], 1);
}

/// A document the way Lody builds it, as a snapshot and one later change.
fn lody_document() -> (Vec<u8>, Vec<u8>) {
    let doc = LoroDoc::new();
    let add = |entry: Value| {
        let map = doc.get_list("history").push_container(LoroMap::new()).unwrap();
        for (k, v) in entry.as_object().unwrap() {
            map.insert(k, loro::LoroValue::from_json(&v.to_string())).unwrap();
        }
        doc.commit();
    };
    let author = json!({ "agentType": "claude", "model": { "id": "sonnet", "name": "Sonnet" } });
    add(
        json!({ "id": "h1", "role": "user", "timestamp": "2026-12-23T00:35:00Z", "author": author, "items": [
        { "type": "text", "text": "Review this" }, { "type": "file", "fileName": "a.md" },
    ] }),
    );
    add(
        json!({ "id": "h2", "role": "assistant", "timestamp": "2026-12-23T00:35:05Z", "author": author, "items": [
        { "type": "thought", "text": "Hm" },
        { "type": "tool_call", "toolCallId": "t1", "toolName": "Bash", "title": "Run ls", "status": "completed", "startedAtMs": 1_798_607_341_250_u64, "content": [
            { "type": "terminal_command", "command": "ls", "args": ["-l"] },
            { "type": "terminal_output", "output": "a.md", "exitStatus": {} },
        ] },
        { "type": "tool_call", "toolCallId": "t2", "kind": "edit", "title": "Edit", "status": "completed", "content": [
            { "type": "diff", "path": "a.md", "oldText": "x", "newText": "y" },
        ] },
        { "type": "text", "text": "Looks good." },
    ] }),
    );
    let shown = json!({ "conversationTitle": "A review", "projectName": "notes" });
    let shown = loro::LoroValue::from_json(&json!(shown).to_string());
    doc.get_map("notification").insert("presentation", shown).unwrap();
    doc.commit();
    let snapshot = doc.export(loro::ExportMode::Snapshot).unwrap();
    let version = doc.oplog_vv();
    add(
        json!({ "id": "h3", "role": "user", "timestamp": "2026-12-23T01:00:00Z", "items": [{ "type": "text", "text": "Thanks" }] }),
    );
    assert!(doc.get_deep_value().to_json().contains("Thanks"));
    (snapshot, doc.export(loro::ExportMode::updates(&version)).unwrap())
}

#[test]
fn lody_documents_are_read_with_their_later_changes() {
    let (_tmp, root) = dir();
    let db = root.join("loro-repo/ws1/repo.sqlite3");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    let (snapshot, update) = lody_document();
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE docs (doc_id TEXT PRIMARY KEY, snapshot BLOB NOT NULL, updated_at INTEGER NOT NULL, snapshot_digest TEXT);
         CREATE TABLE doc_updates (id INTEGER PRIMARY KEY, doc_id TEXT NOT NULL, update_data BLOB NOT NULL, created_at INTEGER NOT NULL);",
    )
    .unwrap();
    for (id, doc) in
        [("session-abc", snapshot.as_slice()), ("session-bad", b"loro no document"), ("other-1", b"x")]
    {
        conn.execute("INSERT INTO docs VALUES (?1, ?2, 1, NULL)", rusqlite::params![id, doc]).unwrap();
    }
    conn.execute("INSERT INTO doc_updates VALUES (1, 'session-abc', ?1, 1)", [update]).unwrap();
    drop(conn);
    let (all, report) = all_of(SourceApp::Lody, &root);
    assert_eq!(all.len(), 1, "{:?}", report.warnings);
    assert!(report.warnings[0].contains("session bad"), "{:?}", report.warnings);
    let s = &all[0];
    assert_eq!(
        (s.external_id.as_str(), s.title.as_str(), s.project_name.as_str()),
        ("abc", "A review", "notes")
    );
    assert_eq!((s.origin_harness.as_str(), s.origin_model.as_deref()), ("claude", Some("sonnet")));
    assert_eq!(s.project_path, None);
    assert_eq!(
        shown(s, 0),
        [
            "user: Review this\n[file: a.md]",
            "thinking: Hm",
            "Bash(ls -l) = a.md Some(false)",
            "a.md +1 -1",
            "assistant: Looks good."
        ]
    );
    assert_eq!(shown(s, 1), ["user: Thanks"]);
    // Its worktree says where it worked, while there is one.
    // Joined one by one, as it is compared as text: Windows would keep a `/`.
    let worktree = root.join("repos").join("github---me---notes").join("worktrees").join("abc");
    fs::create_dir_all(&worktree).unwrap();
    assert_eq!(all_of(SourceApp::Lody, &root).0[0].project_path, Some(worktree.display().to_string()));
}

#[test]
fn lody_tables_are_found_by_their_names() {
    let (_tmp, root) = dir();
    let conn = Connection::open(root.join("lody.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE workspaces (id TEXT, name TEXT, root_path TEXT);
         INSERT INTO workspaces VALUES ('w1', 'Web', '/work/web');
         CREATE TABLE acp_sessions (id TEXT, workspace_id TEXT, title TEXT, agent_type TEXT, model_id TEXT, git_branch TEXT, created_at TEXT);
         INSERT INTO acp_sessions VALUES ('a1', 'w1', 'Styles', 'codex', 'gpt-6', 'css', '2026-12-30T05:09:01Z');
         CREATE TABLE session_messages (id TEXT, session_id TEXT, role TEXT, blocks TEXT, created_at INTEGER);
         INSERT INTO session_messages VALUES ('m1', 'a1', 'user', '[{\"type\":\"text\",\"text\":\"Make it blue\"}]', 1);
         INSERT INTO session_messages VALUES ('m2', 'a1', 'assistant', '[{\"type\":\"text\",\"text\":\"It is blue\"}]', 2);",
    )
    .unwrap();
    drop(conn);
    let (all, report) = all_of(SourceApp::Lody, &root);
    let s = &all[0];
    assert_eq!((s.project_path.as_deref(), s.project_name.as_str()), (Some("/work/web"), "Web"));
    assert_eq!((s.origin_harness.as_str(), s.branch.as_deref()), ("codex", Some("css")));
    assert_eq!(shown(s, 0), ["user: Make it blue", "assistant: It is blue"]);
    assert_eq!(report.field_mapping.mapped["acp_sessions.model_id"], "model");
}

fn cindy(path: &Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT, working_dir TEXT, project_dir TEXT, worktree_path TEXT,
            model TEXT, agent_kind TEXT, status TEXT, remote_host_id TEXT, future_field TEXT, created_at INTEGER, updated_at INTEGER);
         INSERT INTO sessions VALUES ('c1', 'Team work', '/work/app/.wt/x', '/work/app', '/work/app/.wt/x', 'claude-opus-5-6', 'cc', 'active', NULL, 'x', 1798607341250, 1798607341250);
         INSERT INTO sessions VALUES ('c2', 'Deleted', '/work/app', NULL, NULL, 'm', 'cc', 'deleted', NULL, NULL, 1, 1);
         INSERT INTO sessions VALUES ('c3', 'Far away', '/work/app', NULL, NULL, 'gemini-4-neon', 'acp', 'active', 'host', NULL, 1, 1);
         CREATE TABLE custom_providers (id TEXT, auth TEXT);
         INSERT INTO custom_providers VALUES ('p', 'PROVIDERLOGIN');
         CREATE TABLE messages (id TEXT PRIMARY KEY, client_id TEXT, session_id TEXT, role TEXT, content TEXT,
            tool_use_id TEXT, created_at INTEGER, agent_meta TEXT, rewind_at INTEGER, agent_kind TEXT);",
    )
    .unwrap();
    for (n, session, role, content, tool, meta, rewound) in [
        (1, "c1", "user", r#"{"content":"Split the work","orcaSource":"lead"}"#, None, None, None),
        (2, "c1", "thinking", r#"{"text":"Two parts","kind":"thinking","durationMs":1}"#, None, None, None),
        (
            3,
            "c1",
            "tool_use",
            r#"{"toolName":"Bash","toolUseId":"t1","input":{"command":"git status"}}"#,
            Some("t1"),
            None,
            None,
        ),
        (4, "c1", "tool_result", "clean", Some("t1"), Some(r#"{"toolResultIsError":false}"#), None),
        (
            5,
            "c1",
            "tool_use",
            r#"{"toolName":"Edit","toolUseId":"t2","input":{"changes":[{"path":"a.rs","kind":"update","diff":"-a\n+b\n"}]}}"#,
            Some("t2"),
            None,
            None,
        ),
        (
            6,
            "c1",
            "tool_result",
            r#"{"type":"compacted","compactedAt":1.5,"originalBytes":9}"#,
            Some("t2"),
            None,
            None,
        ),
        (7, "c1", "assistant", "All **done** [1]", None, Some(r#"{"model":"claude-sonnet-5-6"}"#), None),
        (8, "c1", "user", "TAKEN BACK", None, None, Some(5)),
        (9, "c3", "user", "hi", None, None, None),
    ] {
        conn.execute(
            "INSERT INTO messages VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'cc')",
            rusqlite::params![
                format!("m{n}"),
                session,
                role,
                content,
                tool,
                1_798_607_341_250_i64 + n,
                meta,
                rewound
            ],
        )
        .unwrap();
    }
    conn
}

#[test]
fn cindy_is_read_while_it_runs_and_leaves_no_trace() {
    let (_tmp, root) = dir();
    // Still open, with everything in the write-ahead log.
    let running = cindy(&root.join("cindy-me.db"));
    put(&root.join("auth.json"), "{}");
    put(&root.join("cindy-token.db"), "not opened");
    assert!(fs::metadata(root.join("cindy-me.db-wal")).unwrap().len() > 0);
    let shm = root.join("cindy-me.db-shm");
    let kept = fs::read(&shm).unwrap();
    let before = state(&root);
    std::thread::sleep(Duration::from_millis(20));
    let (all, report) = all_of(SourceApp::Cindy, &root);
    assert_eq!(state(&root), before);
    assert_eq!(fs::read(&shm).unwrap(), kept);
    drop(running);

    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(all.iter().map(|s| s.external_id.as_str()).collect::<Vec<_>>(), ["c1", "c3"]);
    let s = &all[0];
    assert_eq!(s.project_path.as_deref(), Some("/work/app"));
    assert_eq!((s.origin_harness.as_str(), s.origin_model.as_deref()), ("claude", Some("claude-sonnet-5-6")));
    assert_eq!(s.turns.len(), 1);
    assert_eq!(
        shown(s, 0),
        [
            "user: Split the work",
            "thinking: Two parts",
            "Bash(git status) = clean Some(false)",
            "a.rs +1 -1",
            "assistant: All **done** [1]"
        ]
    );
    assert_eq!((all[1].project_path.as_deref(), all[1].origin_harness.as_str()), (None, "antigravity"));
    assert!(report.field_mapping.ignored.contains_key("sessions.future_field"));
    assert!(!format!("{all:?}{report:?}").contains("PROVIDERLOGIN"));
}

#[test]
fn an_exported_file_is_read_and_a_file_of_logins_is_not() {
    let (_tmp, root) = dir();
    let export = root.join("export.json");
    put(&export, &json!({
        "version": 9,
        "projects": [{ "id": "p1", "name": "App", "path": "/work/app" }],
        "sessions": [
            { "id": "e1", "projectId": "p1", "title": "One", "agentKind": "codex", "unheardOf": 1, "messages": [
                { "id": "m1", "role": "user", "content": "q" }, 7, { "id": "m2", "role": "assistant", "content": "a" },
            ] },
            { "title": "no ID", "messages": [] },
        ],
    }).to_string());
    let (all, report) = all_of(SourceApp::Cindy, &export);
    assert_eq!(all.len(), 1);
    assert_eq!(shown(&all[0], 0), ["user: q", "assistant: a"]);
    assert_eq!((all[0].project_path.as_deref(), all[0].project_name.as_str()), (Some("/work/app"), "App"));
    assert_eq!(all[0].warnings, ["1 damaged messages are skipped"]);
    assert!(
        report.warnings[0].contains("no ID")
            && report.field_mapping.ignored.contains_key("sessions.unheardOf")
    );

    for name in ["auth.json", "credentials.json"] {
        put(&root.join(name), &fs::read_to_string(&export).unwrap());
        let (all, report) = all_of(SourceApp::Cindy, &root.join(name));
        assert!(all.is_empty() && report.warnings[0].contains("credentials"), "{:?}", report.warnings);
    }
}

#[cfg(unix)]
#[test]
fn a_source_that_cannot_be_written_to_is_read_and_stays_as_it_was() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, root) = dir();
    put(&root.join("claude/projects/-work-my-app/s1.jsonl"), &jsonl(&claude_log()));
    put(
        &root.join("codex").join(ROLLOUT),
        &jsonl(&[codex_meta(), codex_row("event_msg", json!({ "type": "user_message", "message": "q" }))]),
    );
    fs::create_dir(root.join("cindy")).unwrap();
    drop(cindy(&root.join("cindy/cindy-me.db"))); // closed: no write-ahead log is left
    let set = |mode_dir: u32, mode_file: u32| {
        for (p, ..) in state(&root) {
            let mode = if p.is_dir() { mode_dir } else { mode_file };
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    set(0o500, 0o400);
    let before = state(&root);
    for (app, name, n) in
        [(SourceApp::ClaudeCode, "claude", 1), (SourceApp::Codex, "codex", 1), (SourceApp::Cindy, "cindy", 2)]
    {
        let (all, report) = all_of(app, &root.join(name));
        assert_eq!((all.len(), report.warnings.len()), (n, 0), "{app}: {:?}", report.warnings);
    }
    assert_eq!(state(&root), before);
    set(0o700, 0o600);
}

#[test]
fn no_credential_gets_out_of_any_part_of_a_session() {
    let (_tmp, root) = dir();
    let refresh = r#"{"refresh_token":"LEAKrefresh1"}"#;
    let pem = "-----BEGIN PRIVATE KEY-----\nLEAKLEAKLEAK\n-----END PRIVATE KEY-----";
    let mut log = vec![
        claude_row("u1", None, "user", json!(format!("my key is {SECRET}"))),
        claude_row(
            "a1",
            Some("u1"),
            "assistant",
            json!([
                { "type": "thinking", "thinking": format!("Authorization: Bearer LEAKbearer123 {refresh}") },
                { "type": "tool_use", "id": "t1", "name": "Bash", "input": { "command": format!("curl -H 'x-api-key: {SECRET}'") } },
                { "type": "tool_use", "id": "t2", "name": "mcp", "input": { "clientSecret": "LEAK", "n": 1 } },
                { "type": "tool_use", "id": "t3", "name": "Write", "input": { "file_path": format!("/x/{SECRET}"), "content": pem } },
                { "type": "text", "text": pem },
            ]),
        ),
        claude_row(
            "r1",
            Some("a1"),
            "user",
            json!([{ "type": "tool_result", "tool_use_id": "t1", "content": format!("{refresh}\n{pem}") }, { "type": "tool_result", "tool_use_id": "t3", "content": "ok" }]),
        ),
        json!({ "type": "ai-title", "aiTitle": format!("Use {SECRET}") }),
    ];
    for r in &mut log[..3] {
        r["cwd"] = json!(format!("/work/{SECRET}"));
        r["gitBranch"] = json!(format!("fix/{SECRET}"));
        r["message"]["model"] = json!(SECRET);
    }
    put(&root.join(format!("projects/-x/{SECRET}.jsonl")), &(jsonl(&log) + "{bad"));
    let (all, report) = all_of(SourceApp::ClaudeCode, &root);
    let summary = scan(
        &SourceRequest { app: SourceApp::ClaudeCode, path: Some(root) },
        &HostEnv::default(),
        &mut |_| {},
    );
    let out = json!([all, report.warnings, report.roots, summary]).to_string();
    assert!(!out.contains("LEAK"), "{out}");
    assert_eq!((all.len(), summary.redacted_secrets), (1, all[0].redacted_secrets));
    assert!(all[0].redacted_secrets >= 12, "{}", all[0].redacted_secrets);
}

#[test]
fn a_conversation_that_went_on_keeps_what_its_turns_are_known_by() {
    let (_tmp, root) = dir();
    let file = root.join("projects/-work-my-app/s1.jsonl");
    let log = claude_log();
    put(&file, &jsonl(&log[..7]));
    let before = all_of(SourceApp::ClaudeCode, &root).0.remove(0);
    put(&file, &jsonl(&log));
    let after = all_of(SourceApp::ClaudeCode, &root).0.remove(0);
    assert_eq!((before.turns.len(), after.turns.len()), (1, 2));
    assert_eq!(before.idempotency_key, after.idempotency_key);
    assert_eq!(before.turns[0], after.turns[0]);
    assert_eq!(after.turns[1].key(), "u3");
    // The same name in another program is another session.
    assert_ne!(idempotency_key(SourceApp::Codex, "s1"), after.idempotency_key);
}

#[test]
fn only_what_was_chosen_is_read_and_usual_places_are_found() {
    let (_tmp, home) = dir();
    for (project, id) in [("-work-a", "s1"), ("-work-b", "s2")] {
        let mut row = claude_row("u1", None, "user", json!("q"));
        row["cwd"] = json!(project.replace('-', "/"));
        put(&home.join(format!(".claude/projects/{project}/{id}.jsonl")), &jsonl(&[row]));
    }
    let app_data = home.join("data");
    fs::create_dir_all(app_data.join("CindyGlobal")).unwrap();
    drop(cindy(&app_data.join("CindyGlobal/cindy-me.db")));
    let env = HostEnv { home: Some(home.clone()), app_data: Some(app_data), ..HostEnv::default() };
    let ids = |app, wanted: Selection| {
        let mut out = vec![];
        read(&SourceRequest { app, path: None }, &env, &wanted, &mut |s| out.push(s.external_id));
        out
    };
    assert_eq!(ids(SourceApp::ClaudeCode, Selection::everything()), ["s1", "s2"]);
    assert_eq!(ids(SourceApp::Cindy, Selection::everything()), ["c1", "c3"]);
    let by_id = Selection { external_ids: ["s2".into()].into(), ..Selection::default() };
    assert_eq!(ids(SourceApp::ClaudeCode, by_id), ["s2"]);
    let by_project = Selection { project_paths: ["/work/a".into()].into(), ..Selection::default() };
    assert_eq!(ids(SourceApp::ClaudeCode, by_project), ["s1"]);
    assert!(ids(SourceApp::ClaudeCode, Selection::default()).is_empty());
    let none = scan(&SourceRequest { app: SourceApp::Codex, path: None }, &env, &mut |_| {});
    assert!(!none.detected && none.projects.is_empty());
}

#[test]
fn a_codex_log_of_mixed_versions_loses_nothing_and_repeats_nothing() {
    let event = |kind: &str, text: &str| codex_row("event_msg", json!({ "type": kind, "message": text }));
    let item = |i: Value| codex_row("event_msg", json!({ "type": "item_completed", "item": i }));
    let model = |role: &str, text: &str| {
        codex_row(
            "response_item",
            json!({ "type": "message", "role": role, "content": [{ "type": "text", "text": text }] }),
        )
    };
    let call = |id: &str, command: &str| {
        codex_row(
            "response_item",
            json!({ "type": "function_call", "call_id": id, "name": "shell", "arguments": json!({ "command": [command] }).to_string() }),
        )
    };
    let output = |id: &str, text: &str| {
        codex_row("response_item", json!({ "type": "function_call_output", "call_id": id, "output": text }))
    };
    let mut meta = codex_meta();
    meta["payload"]["model"] = json!("gpt-6.3-astra");
    let rows = [
        meta,
        // Everything twice, and one call only the model has.
        model("user", "go on"),
        event("user_message", "go on"),
        codex_row(
            "response_item",
            json!({ "type": "reasoning", "summary": [{ "text": "First" }, { "text": "Second" }] }),
        ),
        codex_row("event_msg", json!({ "type": "agent_reasoning", "text": "First" })),
        codex_row("event_msg", json!({ "type": "agent_reasoning", "text": "Second" })),
        call("c1", "ls"),
        codex_row("event_msg", json!({ "type": "exec_command_begin", "call_id": "c1", "command": ["ls"] })),
        codex_row(
            "event_msg",
            json!({ "type": "exec_command_end", "call_id": "c1", "aggregated_output": "a.rs", "exit_code": 0 }),
        ),
        output("c1", "a.rs"),
        call("c2", "pwd"),
        output("c2", "/work"),
        event("agent_message", "Done."),
        model("assistant", "Done."),
        // The same words again, by a version that writes them down for the model only.
        model("user", "go on"),
        model("assistant", "Done."),
        // By the newest version, which names its turns.
        codex_row("event_msg", json!({ "type": "task_started", "turn_id": "T3" })),
        codex_row("turn_context", json!({ "turn_id": "T3", "cwd": "/work/api", "model": "gpt-7" })),
        model("user", "PUT IN by the program"),
        model("user", "and now?"),
        item(
            json!({ "type": "UserMessage", "id": "i1", "content": [{ "type": "text", "text": "and now?" }] }),
        ),
        item(
            json!({ "type": "AgentMessage", "id": "i2", "content": [{ "type": "Text", "text": "Twice." }] }),
        ),
        model("assistant", "Twice."),
        item(
            json!({ "type": "AgentMessage", "id": "i3", "content": [{ "type": "Text", "text": "Twice." }] }),
        ),
        model("assistant", "Twice."),
        codex_row("event_msg", json!({ "type": "task_complete", "turn_id": "T3" })),
        // And by the old one again.
        model("user", "bye"),
        model("assistant", "Bye."),
    ];
    let (_tmp, root) = dir();
    put(&root.join(ROLLOUT), &jsonl(&rows));
    let (all, report) = all_of(SourceApp::Codex, &root);
    let s = &all[0];
    assert_eq!(s.turns.len(), 4, "{:?}", s.turns);
    assert_eq!(
        shown(s, 0),
        [
            "user: go on",
            "thinking: First\nSecond",
            "shell(ls) = a.rs Some(false)",
            "shell(pwd) = /work None",
            "assistant: Done."
        ]
    );
    assert_eq!(shown(s, 1), ["user: go on", "assistant: Done."]);
    assert_eq!(shown(s, 2), ["user: and now?", "assistant: Twice.", "assistant: Twice."]);
    assert_eq!(shown(s, 3), ["user: bye", "assistant: Bye."]);
    let models: Vec<_> = s.turns.iter().map(|t| t.model.as_deref().unwrap()).collect();
    assert_eq!(models, ["gpt-6.3-astra", "gpt-6.3-astra", "gpt-7", "gpt-7"]);
    assert_eq!(report.field_mapping.ignored["message: user, put in by the program"], 1);
}

#[test]
fn a_patch_that_was_refused_changed_nothing() {
    let patch = "*** Begin Patch\n*** Update File: a.rs\n@@\n-old\n+new\n*** End Patch\n";
    let (_tmp, root) = dir();
    let rows = [
        codex_meta(),
        codex_row("event_msg", json!({ "type": "user_message", "message": "change it" })),
        codex_row(
            "response_item",
            json!({ "type": "custom_tool_call", "call_id": "c1", "name": "shell", "input": { "command": ["apply_patch", patch] } }),
        ),
        codex_row("event_msg", json!({ "type": "patch_apply_end", "call_id": "c1", "success": false })),
    ];
    put(&root.join(ROLLOUT), &jsonl(&rows));
    assert_eq!(shown(&all_of(SourceApp::Codex, &root).0[0], 0), ["user: change it"]);
}

#[test]
fn every_condition_of_a_selection_counts() {
    let (_tmp, root) = dir();
    for (project, id) in [("-work-a", "s1"), ("-work-a", "s2"), ("-work-b", "s3")] {
        let mut row = claude_row("u1", None, "user", json!("q"));
        row["cwd"] = json!(project.replace('-', "/"));
        put(&root.join(format!("projects/{project}/{id}.jsonl")), &jsonl(&[row]));
    }
    let key = |id: &str| idempotency_key(SourceApp::ClaudeCode, id);
    let ids = |external: &[&str], projects: &[&str], keys: &[&str]| -> Vec<String> {
        let set = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect();
        let wanted = Selection {
            all: false,
            external_ids: set(external),
            project_paths: set(projects),
            idempotency_keys: keys.iter().map(|k| key(k)).collect(),
        };
        read_at(SourceApp::ClaudeCode, &root, &wanted).0.into_iter().map(|s| s.external_id).collect()
    };
    assert_eq!(ids(&["s1"], &["/work/a"], &[]), ["s1"]);
    assert!(ids(&["s1"], &["/work/b"], &[]).is_empty());
    assert_eq!(ids(&[], &["/work/a"], &[]), ["s1", "s2"]);
    assert_eq!(ids(&[], &["/work/a"], &["s2", "s3"]), ["s2"]);
    assert_eq!(ids(&[], &[], &["s3"]), ["s3"]);
    // What contradicts itself chooses nothing.
    let both = Selection { all: true, external_ids: ["s1".into()].into(), ..Selection::default() };
    assert!(both.check().is_err() && Selection::default().check().is_err());
    assert!(read_at(SourceApp::ClaudeCode, &root, &both).0.is_empty());
}

#[test]
fn messages_beside_their_sessions_are_found_whatever_those_are_called() {
    for (table, link) in [
        ("sessions", "session_id"),
        ("acp_sessions", "acp_session_id"),
        ("conversations", "conversationId"),
        ("threads", "thread_id"),
        ("chats", "chat_id"),
    ] {
        let (_tmp, root) = dir();
        let export = root.join("export.json");
        let message = |id: &str, role: &str, text: &str| json!({ "id": format!("{id}-{role}"), link: id, "role": role, "content": text });
        let v = json!({
            table: [{ "id": "x1", "title": "One" }, { "id": "x2", "title": "Two" }],
            "messages": [message("x1", "user", "q1"), message("x2", "user", "q2"), message("x1", "assistant", "a1"), { "role": "user", "content": "whose?" }],
        });
        put(&export, &v.to_string());
        let (all, report) = all_of(SourceApp::Cindy, &export);
        assert_eq!(all.len(), 2, "{table}: {:?}", report.warnings);
        assert_eq!(shown(&all[0], 0), ["user: q1", "assistant: a1"], "{table}");
        assert_eq!(shown(&all[1], 0), ["user: q2"], "{table}");
        assert_eq!(report.field_mapping.ignored["message: without a session"], 1);
    }
}

/// A repository of Lody with these documents and later changes of them.
fn lody_repository(root: &Path, docs: &[(&str, &[u8])], updates: &[(&str, &[u8])]) -> PathBuf {
    let db = root.join("loro-repo/ws1/repo.sqlite3");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE docs (doc_id TEXT, snapshot BLOB, updated_at INTEGER);
         CREATE TABLE doc_updates (id INTEGER PRIMARY KEY, doc_id TEXT, update_data BLOB);",
    )
    .unwrap();
    for (id, doc) in docs {
        conn.execute("INSERT INTO docs VALUES (?1, ?2, 1)", rusqlite::params![id, doc]).unwrap();
    }
    for (id, doc) in updates {
        conn.execute(
            "INSERT INTO doc_updates (doc_id, update_data) VALUES (?1, ?2)",
            rusqlite::params![id, doc],
        )
        .unwrap();
    }
    db
}

#[test]
fn a_lody_document_is_read_whole_or_not_at_all() {
    let (_tmp, root) = dir();
    let (snapshot, update) = lody_document();
    let mut damaged = update.clone();
    let at = damaged.len() / 2;
    damaged[at] ^= 0xff;
    let docs: [(&str, &[u8]); 3] =
        [("session-a", &snapshot), ("session-half", &snapshot), ("session-z", &snapshot)];
    // One has a damaged change, and one only changes of something that is not there.
    let updates: [(&str, &[u8]); 2] = [("session-half", &damaged), ("session-late", &update)];
    let db = lody_repository(&root, &docs, &updates);
    Connection::open(&db)
        .unwrap()
        .execute_batch("INSERT INTO docs VALUES (CAST('session-' || x'ff' AS TEXT), x'00', 1), ('session-text', 'no blob', 1);")
        .unwrap();
    let (all, report) = all_of(SourceApp::Lody, &root);
    assert_eq!(all.iter().map(|s| s.external_id.as_str()).collect::<Vec<_>>(), ["a", "z"]);
    let warned = report.warnings.join("\n");
    for what in
        ["session half: its document is damaged", "session late: some changes", "session text", "no valid ID"]
    {
        assert!(warned.contains(what), "{what}: {warned}");
    }

    // Nothing larger than allowed is unpacked, and the others are still read.
    let with = |limits: Limits| {
        let mut ids = vec![];
        let env = HostEnv { limits, ..host() };
        let request = SourceRequest { app: SourceApp::Lody, path: Some(root.clone()) };
        let report = read(&request, &env, &Selection::everything(), &mut |s| ids.push(s.external_id));
        (ids, report.warnings.join("\n"))
    };
    Connection::open(&db)
        .unwrap()
        .execute("INSERT INTO doc_updates (doc_id, update_data) VALUES ('session-z', ?1)", [&update])
        .unwrap();
    let (ids, warned) = with(Limits { document_bytes: snapshot.len() as u64, ..Limits::default() });
    assert_eq!(ids, ["a"]);
    assert!(warned.contains("session z: its document is too large"), "{warned}");
    assert_eq!(with(Limits { document_updates: 1, ..Limits::default() }).0, ["a"]);
    for limits in [
        Limits { document_ops: 1, ..Limits::default() },
        Limits { document_values: 5, ..Limits::default() },
        Limits { document_text: 5, ..Limits::default() },
        Limits { document_memory: 1_000, ..Limits::default() },
    ] {
        assert!(with(limits.clone()).0.is_empty(), "{limits:?}");
    }
}

#[test]
fn the_id_of_a_lody_session_cannot_lead_anywhere_else() {
    let (_tmp, root) = dir();
    let (snapshot, _) = lody_document();
    let ids = [
        "session-../../../outside",
        "session-..",
        "session-a/b",
        "session-a\\b",
        "session-/etc",
        "session-ok",
    ];
    let docs: Vec<(&str, &[u8])> = ids.iter().map(|id| (*id, snapshot.as_slice())).collect();
    lody_repository(&root, &docs, &[]);
    for dir in ["repos/r1/worktrees/ok", "repos/r1/outside", "outside"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let (all, report) = all_of(SourceApp::Lody, &root);
    assert_eq!(all.len(), 1, "{:?}", report.warnings);
    let worktree = root.join("repos").join("r1").join("worktrees").join("ok");
    assert_eq!(all[0].project_path, Some(worktree.display().to_string()));
    // One name in two repositories says nothing, and a link is not followed.
    fs::create_dir_all(root.join("repos/r2/worktrees/ok")).unwrap();
    assert_eq!(all_of(SourceApp::Lody, &root).0[0].project_path, None);
    #[cfg(unix)]
    {
        fs::remove_dir_all(root.join("repos/r2")).unwrap();
        fs::rename(root.join("repos/r1/worktrees"), root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("repos/r1/worktrees")).unwrap();
        assert_eq!(all_of(SourceApp::Lody, &root).0[0].project_path, None);
    }
}

#[test]
fn lody_says_what_it_lacks_and_what_a_version_writes_down_is_used() {
    let (_tmp, root) = dir();
    let (snapshot, _) = lody_document();
    let doc = LoroDoc::new();
    doc.import(&snapshot).unwrap();
    doc.get_map("workspace").insert("worktreePath", "/work/notes").unwrap();
    doc.get_map("workspace").insert("gitBranch", "topic/a").unwrap();
    let readable = doc.export(loro::ExportMode::Snapshot).unwrap();
    lody_repository(&root, &[("session-new", &readable), ("session-old", &snapshot)], &[]);
    let (all, report) = all_of(SourceApp::Lody, &root);
    assert_eq!(
        (all[0].project_path.as_deref(), all[0].branch.as_deref()),
        (Some("/work/notes"), Some("topic/a"))
    );
    assert!(all[0].warnings.is_empty(), "{:?}", all[0].warnings);
    assert_eq!((&all[1].project_path, &all[1].branch), (&None, &None));
    let warned = all[1].warnings.join("\n");
    assert!(warned.contains("choose a project directory") && warned.contains("branch"), "{warned}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("1 sessions") && w.contains("choose a project directory"))
    );
    for field in ["sessions: branch", "sessions: project_path"] {
        assert!(report.field_mapping.missing.contains(field), "{:?}", report.field_mapping.missing);
    }
    // An export with the same in words.
    let export = root.join("export.json");
    let v = json!({ "sessions": [{ "id": "e", "workspacePath": "/work/web", "gitBranch": "css", "messages": [{ "role": "user", "content": "q" }] }] });
    put(&export, &v.to_string());
    let s = all_of(SourceApp::Lody, &export).0.remove(0);
    assert_eq!((s.project_path.as_deref(), s.branch.as_deref()), (Some("/work/web"), Some("css")));
}

#[test]
fn a_conversation_that_is_too_large_is_skipped_and_the_next_one_read() {
    let (_tmp, root) = dir();
    let conn = cindy(&root.join("cindy-me.db"));
    conn.execute("UPDATE messages SET content = ?1 WHERE id = 'm7'", ["x".repeat(20_000)]).unwrap();
    let mut log = claude_log();
    put(&root.join("projects/-work-my-app/s1.jsonl"), &jsonl(&log));
    log[1]["message"]["content"] = json!("y".repeat(20_000));
    put(&root.join("projects/-work-my-app/s0.jsonl"), &jsonl(&log));
    let limits = Limits { rows_bytes: 10_000, log_bytes: 10_000, ..Limits::default() };
    let env = HostEnv { limits, ..host() };
    for (app, kept, skipped) in
        [(SourceApp::Cindy, "c3", "session c1"), (SourceApp::ClaudeCode, "s1", "s0.jsonl")]
    {
        let mut ids = vec![];
        let request = SourceRequest { app, path: Some(root.clone()) };
        let report = read(&request, &env, &Selection::everything(), &mut |s| ids.push(s.external_id));
        assert_eq!(ids, [kept]);
        let warned = &report.warnings[0];
        assert!(warned.contains(skipped) && warned.contains("too large"), "{warned}");
    }
}

#[cfg(unix)]
#[test]
fn links_in_a_source_are_not_followed() {
    use std::os::unix::fs::symlink;
    let (_tmp, root) = dir();
    put(&root.join("away/claude/-work-my-app/s1.jsonl"), &jsonl(&claude_log()));
    let talk = [codex_meta(), codex_row("event_msg", json!({ "type": "user_message", "message": "q" }))];
    put(&root.join("away/codex/rollout-x.jsonl"), &jsonl(&talk));
    put(&root.join("away/index.jsonl"), &jsonl(&[json!({ "id": "x", "thread_name": "AWAY" })]));
    for name in ["claude", "codex"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    symlink(root.join("away/claude"), root.join("claude/projects")).unwrap();
    symlink(root.join("away/codex"), root.join("codex/sessions")).unwrap();
    symlink(root.join("away/index.jsonl"), root.join("codex/session_index.jsonl")).unwrap();
    for (app, name) in [(SourceApp::ClaudeCode, "claude"), (SourceApp::Codex, "codex")] {
        let (all, report) = all_of(app, &root.join(name));
        assert!(all.is_empty() && report.warnings[0].contains("link"), "{app}: {:?}", report.warnings);
    }
    // The place itself may be one.
    symlink(root.join("away"), root.join("place")).unwrap();
    assert_eq!(all_of(SourceApp::ClaudeCode, &root.join("place/claude")).0.len(), 1);
}

#[test]
fn a_document_that_unpacks_to_too_much_is_given_up_and_the_next_one_read() {
    let (_tmp, root) = dir();
    let (good, _) = lody_document();
    let with = |fill: &dyn Fn(&LoroDoc)| {
        let doc = LoroDoc::new();
        doc.import(&good).unwrap();
        fill(&doc);
        doc.commit();
        doc.export(loro::ExportMode::Snapshot).unwrap()
    };
    const MB: usize = 1024 * 1024;
    // One operation, and packed as good as nothing.
    let text = with(&|d| d.get_map("m").insert("x", "a".repeat(80 * MB)).unwrap());
    assert!(text.len() < MB, "{}", text.len());
    // Names of fields are text as well, also of those that have none.
    let keys = with(&|d| {
        for n in 0..40 {
            d.get_map("m").insert(&format!("{n}{}", "k".repeat(50_000)), loro::LoroValue::Null).unwrap();
        }
    });
    let deep = with(&|d| {
        let mut v = loro::LoroValue::Null;
        for _ in 0..300 {
            v = loro::LoroValue::List(vec![v].into());
        }
        d.get_map("m").insert("x", v).unwrap();
    });
    let docs: [(&str, &[u8]); 5] = [
        ("session-a", &good),
        ("session-b-text", &text),
        ("session-c-keys", &keys),
        ("session-d-deep", &deep),
        ("session-z", &good),
    ];
    lody_repository(&root, &docs, &[]);
    let request = SourceRequest { app: SourceApp::Lody, path: Some(root) };
    let with = |limits: Limits| {
        let mut ids = vec![];
        let env = HostEnv { limits, ..host() };
        let report = read(&request, &env, &Selection::everything(), &mut |s| ids.push(s.external_id));
        (ids, report.warnings.join("\n"))
    };
    // Ended while it is being unpacked, long before it is there as a whole.
    let memory = 40 * MB as u64;
    let (ids, warned) =
        with(Limits { document_memory: memory, document_text: MB as u64, ..Limits::default() });
    assert_eq!(ids, ["a", "z"], "{warned}");
    assert!(warned.contains("session b-text: its document needs too much memory"), "{warned}");
    assert!(warned.contains("session c-keys: its document is too large"), "{warned}");
    // By what is in it, with memory for all of it.
    let (ids, warned) = with(Limits { document_text: MB as u64, ..Limits::default() });
    assert_eq!(ids, ["a", "z"], "{warned}");
    assert!(warned.contains("session b-text: its document is too large"), "{warned}");
    // By time: the process does not go on for longer.
    let began = std::time::Instant::now();
    let (ids, warned) = with(Limits { document_ms: 0, ..Limits::default() });
    assert!(ids.is_empty() && warned.contains("takes too long"), "{ids:?} {warned}");
    assert!(began.elapsed() < Duration::from_secs(20));
    // Without a program for it nothing is unpacked here instead.
    let mut n = 0;
    let report = read(&request, &HostEnv::default(), &Selection::everything(), &mut |_| n += 1);
    assert!(n == 0 && report.warnings[0].contains("no program"), "{:?}", report.warnings);
}

#[test]
fn one_entry_that_is_too_large_costs_that_entry_only() {
    let (_tmp, root) = dir();
    let conn = cindy(&root.join("cindy-me.db"));
    let titles = |id: &str, bytes: usize| {
        conn.execute("UPDATE sessions SET title = ?1 WHERE id = ?2", rusqlite::params!["t".repeat(bytes), id])
            .unwrap()
    };
    assert_eq!(titles("c1", 3 * 1024 * 1024), 1);
    let request = SourceRequest { app: SourceApp::Cindy, path: Some(root.clone()) };
    let with = |limits: Limits, wanted: Selection| {
        let mut ids = vec![];
        let env = HostEnv { limits, ..host() };
        let report = read(&request, &env, &wanted, &mut |s| ids.push(s.external_id));
        (ids, report.warnings.join("\n"))
    };
    let (ids, warned) = with(Limits::default(), Selection::everything());
    assert_eq!(ids, ["c3"]);
    assert!(warned.contains("session c1") && warned.contains("too large"), "{warned}");
    // One that was asked for is there, whatever is wrong with the others.
    let c3 = Selection { external_ids: ["c3".into()].into(), ..Selection::default() };
    assert_eq!(with(Limits::default(), c3), (vec!["c3".into()], String::new()));

    // Rows without anything in them are not free.
    titles("c1", 3);
    let insert = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
                  INSERT INTO messages (id, session_id, role, content, created_at) SELECT 'n' || i, 'c1', '', '', 1 FROM n";
    conn.execute(insert, []).unwrap();
    let (ids, warned) = with(Limits { rows_bytes: 1_000_000, ..Limits::default() }, Selection::everything());
    assert_eq!(ids, ["c3"]);
    assert!(warned.contains("session c1: it is too large"), "{warned}");
    let (ids, warned) = with(Limits { list_rows: 1, ..Limits::default() }, Selection::everything());
    assert!(ids.len() <= 1 && warned.contains("only its first 1 entries"), "{ids:?} {warned}");
}

#[test]
fn a_lody_id_that_is_too_long_is_not_even_read() {
    let (_tmp, root) = dir();
    let (snapshot, _) = lody_document();
    let long = format!("session-{}", "x".repeat(2 * 1024 * 1024));
    lody_repository(&root, &[(&long, &snapshot), ("session-ok", &snapshot)], &[(&long, &snapshot)]);
    let (all, report) = all_of(SourceApp::Lody, &root);
    assert_eq!(all.iter().map(|s| s.external_id.as_str()).collect::<Vec<_>>(), ["ok"]);
    for table in ["docs", "doc_updates"] {
        let warned = format!("{table}: 1 entries have an ID that is too long");
        assert!(report.warnings.iter().any(|w| w.contains(&warned)), "{:?}", report.warnings);
    }
}

#[test]
fn a_change_of_a_file_counts_once_it_is_known_to_have_happened() {
    let patch =
        |file: &str| format!("*** Begin Patch\n*** Update File: {file}\n@@\n-old\n+new\n*** End Patch\n");
    let response = |v: Value| codex_row("response_item", v);
    let said = |role: &str, text: &str| {
        response(json!({ "type": "message", "role": role, "content": [{ "type": "text", "text": text }] }))
    };
    let shell = |id: &str, file: &str| {
        let command = json!({ "command": ["apply_patch", patch(file)] }).to_string();
        response(json!({ "type": "function_call", "call_id": id, "name": "shell", "arguments": command }))
    };
    let custom = |id: &str, file: &str| {
        response(
            json!({ "type": "custom_tool_call", "call_id": id, "name": "apply_patch", "input": patch(file) }),
        )
    };
    let output = |id: &str, output: Value| {
        response(json!({ "type": "function_call_output", "call_id": id, "output": output }))
    };
    let code = |n: i64| json!(json!({ "output": "x", "metadata": { "exit_code": n } }).to_string());
    let turn = |id: &str| codex_row("event_msg", json!({ "type": "task_started", "turn_id": id }));
    let (_tmp, root) = dir();
    let read = |rows: &[Value]| {
        put(&root.join(ROLLOUT), &jsonl(&[&[codex_meta()], rows].concat()));
        all_of(SourceApp::Codex, &root).0.remove(0)
    };

    // Only what the model got, as old logs have it. All ways to say no.
    let refusals = [
        code(1),
        json!("Exit code: 1\nWall time: 0 seconds\nOutput:\nInvalid patch"),
        json!("Process exited with code 2\nOutput:\nx"),
        json!("apply_patch verification failed: Failed to find expected lines"),
        json!("patch rejected by user"),
        json!("aborted by user after 3.1s"),
        json!({ "success": false, "content": "no" }),
    ];
    for no in refusals {
        for call in [shell("c1", "a.rs"), custom("c1", "a.rs")] {
            let s = read(&[said("user", "q"), call, output("c1", no.clone()), said("assistant", "a")]);
            assert_eq!(shown(&s, 0), ["user: q", "assistant: a"], "{no}");
        }
    }
    for yes in [code(0), json!("Exit code: 0\nOutput:\nExit code: 1"), json!("Done! error: none")] {
        let s = read(&[said("user", "q"), shell("c1", "a.rs"), output("c1", yes), said("assistant", "a")]);
        assert_eq!(shown(&s, 0), ["user: q", "a.rs +1 -1", "assistant: a"]);
    }
    // Another place that knows better, whatever is said first.
    let ended = codex_row(
        "event_msg",
        json!({ "type": "patch_apply_end", "call_id": "c1", "success": true, "changes": { "a.rs": { "content": "x" } } }),
    );
    let s =
        read(&[said("user", "q"), shell("c1", "a.rs"), ended, output("c1", code(1)), said("assistant", "a")]);
    assert_eq!(shown(&s, 0), ["user: q", "assistant: a"]);
    // Nobody knows, and the engine went on.
    let s = read(&[said("user", "q"), shell("c1", "a.rs"), said("assistant", "a")]);
    assert_eq!(shown(&s, 0), ["user: q", "assistant: a"]);
    assert!(s.warnings[0].contains("nothing says what came of 1 calls"), "{:?}", s.warnings);

    // IDs that begin anew in every turn, with names of the turns and without.
    for named in [true, false] {
        let begin = |n: usize| {
            if named {
                turn(&format!("T{n}"))
            } else {
                codex_row("event_msg", json!({ "type": "task_started" }))
            }
        };
        let answer = |text: &str| {
            let mut a = said("assistant", text);
            a["payload"]["id"] = json!("msg_1");
            a
        };
        let s = read(&[
            begin(1),
            said("user", "q1"),
            shell("call_1", "one.rs"),
            output("call_1", code(1)),
            answer("first"),
            begin(2),
            said("user", "q2"),
            shell("call_1", "two.rs"),
            output("call_1", code(0)),
            answer("second"),
            begin(3),
            said("user", "q3"),
            shell("call_1", "three.rs"),
            output("call_1", code(9)),
            answer("third"),
        ]);
        assert_eq!(shown(&s, 0), ["user: q1", "assistant: first"], "{named}");
        assert_eq!(shown(&s, 1), ["user: q2", "two.rs +1 -1", "assistant: second"], "{named}");
        assert_eq!(shown(&s, 2), ["user: q3", "assistant: third"], "{named}");
    }

    // Nothing can say what came of a call without an ID.
    for mut call in [shell("", "a.rs"), custom("", "a.rs")] {
        for is_empty in [true, false] {
            if !is_empty {
                call["payload"].as_object_mut().unwrap().remove("call_id");
            }
            let s = read(&[said("user", "q"), call.clone(), output("", code(0)), said("assistant", "a")]);
            assert_eq!(shown(&s, 0), ["user: q", "assistant: a"]);
            assert!(s.warnings[0].contains("nothing says what came of 1 calls"), "{:?}", s.warnings);
        }
    }
    let ended =
        json!({ "type": "patch_apply_end", "success": true, "changes": { "a.rs": { "content": "x" } } });
    let s = read(&[said("user", "q"), codex_row("event_msg", ended), said("assistant", "a")]);
    assert_eq!(shown(&s, 0), ["user: q", "a.rs +1 -0", "assistant: a"], "said to be done");

    // The same ID in two turns whose results come late, in any order and however they say it.
    let of = |turn: &str, mut v: Value| {
        v["payload"]["internal_chat_message_metadata_passthrough"] = json!({ "turn_id": turn });
        v
    };
    let end = |turn: &str, n: i64| {
        let v = json!({ "type": "exec_command_end", "turn_id": turn, "call_id": "c1", "exit_code": n, "aggregated_output": "x" });
        codex_row("event_msg", v)
    };
    let two = |results: &[Value]| {
        let begin = [
            turn("T1"),
            said("user", "q1"),
            shell("c1", "one.rs"),
            said("assistant", "first"),
            turn("T2"),
            said("user", "q2"),
            shell("c1", "two.rs"),
        ];
        let s = read(&[&begin, results, &[said("assistant", "second")]].concat());
        assert_eq!(s.turns.len(), 2);
        let has = |n: usize, file: &str| shown(&s, n).iter().any(|b| b.starts_with(file));
        assert!(!has(0, "two.rs") && !has(1, "one.rs") && !has(0, "shell") && !has(1, "shell"), "{s:?}");
        assert_eq!(shown(&s, 1).last().unwrap(), "assistant: second");
        (has(0, "one.rs"), has(1, "two.rs"))
    };
    for (one, other) in [(1, 0), (0, 1), (0, 0), (1, 1)] {
        let is = (one == 0, other == 0);
        let (a, b) = (of("T1", output("c1", code(one))), of("T2", output("c1", code(other))));
        assert_eq!(two(&[a.clone(), b.clone()]), is);
        assert_eq!(two(&[b.clone(), a.clone()]), is);
        assert_eq!(two(&[end("T1", one), end("T2", other)]), is);
        assert_eq!(two(&[end("T2", other), end("T1", one)]), is);
        assert_eq!(two(&[end("T1", one), b, a, end("T2", other)]), is);
        // One that does not say which it is about: neither is taken for one that worked.
        let (a, b) = (output("c1", code(one)), output("c1", code(other)));
        assert_eq!(two(&[a, b]), (false, false));
    }
    assert_eq!(two(&[of("T1", output("c1", code(1)))]), (false, false));
    // That of the second is said to be done. What fails after that is the first.
    let done = json!({ "type": "patch_apply_end", "turn_id": "T2", "call_id": "c1", "success": true, "changes": { "two.rs": { "content": "x" } } });
    assert_eq!(two(&[codex_row("event_msg", done), output("c1", code(1))]), (false, true));
    // A result in another part of the log is of a call whose line is missing there, and says
    // nothing about an old one with the same ID. With names of the turns and without.
    let begin = |id: Value| codex_row("event_msg", json!({ "type": "task_started", "turn_id": id }));
    let lost = |s: &ImportedSession| s.warnings.iter().any(|w| w.starts_with("1 results belong to no call"));
    for (first, second) in [
        (Value::Null, json!("T2")),
        (Value::Null, Value::Null),
        (json!("T1"), json!("T2")),
        (json!("T1"), Value::Null),
    ] {
        for n in [0, 1] {
            let named = second.as_str().map_or(output("c1", code(n)), |t| of(t, output("c1", code(n))));
            for result in [output("c1", code(n)), named] {
                let mut rows = vec![
                    begin(first.clone()),
                    said("user", "q1"),
                    shell("c1", "one.rs"),
                    said("assistant", "a1"),
                    begin(second.clone()),
                    said("user", "q2"),
                    result,
                    said("assistant", "a2"),
                ];
                let s = read(&rows);
                assert_eq!(shown(&s, 0), ["user: q1", "assistant: a1"], "{first} {second}");
                assert_eq!(shown(&s, 1), ["user: q2", "assistant: a2"]);
                assert!(
                    lost(&s) && s.warnings.iter().any(|w| w.contains("came of 1 calls")),
                    "{:?}",
                    s.warnings
                );
                // Without any call at all.
                rows.remove(2);
                let s = read(&rows);
                assert!(lost(&s) && s.turns.iter().all(|t| t.blocks.len() == 2), "{s:?}");
            }
        }
    }
    // Beside it in the same part of the log it is the one, if there is only one.
    let rows = [
        begin(Value::Null),
        said("user", "q"),
        shell("c1", "a.rs"),
        of("T1", output("c1", code(0))),
        said("assistant", "a"),
    ];
    assert_eq!(shown(&read(&rows), 0), ["user: q", "a.rs +1 -1", "assistant: a"]);
    let twice = [&rows[..3], &[shell("c1", "b.rs")], &rows[3..]].concat();
    let s = read(&twice);
    assert!(shown(&s, 0) == ["user: q", "assistant: a"] && lost(&s), "{s:?}");

    // The end of a call that is only written down in the next turn belongs to the call.
    let event = json!({ "type": "patch_apply_end", "turn_id": "T1", "call_id": "c1", "success": true, "changes": { "one.rs": { "content": "x" } } });
    let item = json!({ "type": "item_completed", "turn_id": "T1", "item": { "type": "FileChange", "id": "c1", "status": "completed", "changes": [{ "path": "one.rs", "kind": { "type": "add" }, "diff": "x" }] } });
    for late in [event, item] {
        let late = codex_row("event_msg", late);
        let failed = of("T2", output("c1", code(1)));
        for results in [[late.clone(), failed.clone()], [failed, late.clone()]] {
            assert_eq!(two(&results), (true, false));
        }
        assert_eq!(two(&[late.clone(), of("T2", output("c1", code(0)))]), (true, true));
        // Its place is that of the call, also if that is not at the end of the turn, and that of
        // its turn if the call is missing.
        let mut rows = vec![
            turn("T1"),
            said("user", "q1"),
            shell("c1", "one.rs"),
            said("assistant", "first"),
            turn("T2"),
            said("user", "q2"),
            late,
            said("assistant", "second"),
        ];
        let s = read(&rows);
        assert!(shown(&s, 0)[1].starts_with("one.rs") && shown(&s, 0)[2] == "assistant: first", "{s:?}");
        assert_eq!(shown(&s, 1), ["user: q2", "assistant: second"]);
        rows.remove(2);
        let s = read(&rows);
        assert!(shown(&s, 0)[2].starts_with("one.rs"), "{s:?}");
        assert_eq!(shown(&s, 1), ["user: q2", "assistant: second"]);
    }

    // A turn that is only named by the messages in it, and what comes late names it elsewhere.
    let late = |t: &str| {
        let changes = json!({ "one.rs": { "content": "x" } });
        [
            json!({ "type": "patch_apply_end", "turn_id": t, "call_id": "c1", "success": true, "changes": changes }),
            json!({ "type": "item_completed", "turn_id": t, "item": { "type": "FileChange", "id": "c1", "status": "completed", "changes": [{ "path": "one.rs", "kind": { "type": "add" }, "diff": "x" }] } }),
        ]
        .map(|v| codex_row("event_msg", v))
    };
    for end in late("T1") {
        for (has_call, second) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut rows = vec![begin(Value::Null), of("T1", said("user", "q1"))];
            rows.extend(has_call.then(|| shell("c1", "one.rs")));
            rows.push(said("assistant", "first"));
            // The next one may be named in either way too.
            if second {
                rows.extend([turn("T2"), said("user", "q2")]);
            } else {
                rows.push(of("T2", said("user", "q2")));
            }
            rows.extend([end.clone(), said("assistant", "second")]);
            let s = read(&rows);
            assert!(shown(&s, 0).iter().any(|b| b.starts_with("one.rs")), "{s:?}");
            assert_eq!(
                (shown(&s, 0).len(), shown(&s, 1)),
                (3, vec!["user: q2".into(), "assistant: second".into()])
            );
            assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        }
    }
    // One of a turn nobody knows is not of the latest one for that. If there is only one, it is.
    for end in late("T0") {
        for first in [Value::Null, json!("T1")] {
            for second in [Value::Null, json!("T2")] {
                let s = read(&[
                    begin(first.clone()),
                    said("user", "q1"),
                    shell("c1", "one.rs"),
                    said("assistant", "first"),
                    begin(second),
                    said("user", "q2"),
                    end.clone(),
                    said("assistant", "second"),
                ]);
                assert_eq!(shown(&s, 0), ["user: q1", "assistant: first"]);
                assert_eq!(shown(&s, 1), ["user: q2", "assistant: second"]);
                assert!(lost(&s), "{:?}", s.warnings);
            }
        }
        let s = read(&[begin(Value::Null), said("user", "q"), end, said("assistant", "a")]);
        assert!(shown(&s, 0)[1].starts_with("one.rs") && s.warnings.is_empty(), "{s:?}");
    }

    // The next turn may begin with nothing but a message of the user, that names no turn.
    let typed = |text: &str| codex_row("event_msg", json!({ "type": "user_message", "message": text }));
    let q2 = [
        vec![said("user", "q2")],
        vec![typed("q2")],
        vec![said("user", "q2"), typed("q2")],
        vec![typed("q2"), said("user", "q2")],
    ];
    for q2 in &q2 {
        for has_call in [true, false] {
            let rows = |q1: &[Value], end: Value| {
                let call = has_call.then(|| shell("c1", "one.rs"));
                let first = said("assistant", "first");
                [
                    &[begin(Value::Null)],
                    q1,
                    call.as_slice(),
                    &[first],
                    &q2[..],
                    &[end, said("assistant", "second")],
                ]
                .concat()
            };
            for end in late("T1") {
                // Also if the first turn has the message in both places.
                for q1 in
                    [vec![of("T1", said("user", "q1"))], vec![of("T1", said("user", "q1")), typed("q1")]]
                {
                    if q1.len() == 2 && q2.len() == 1 && q2[0] == said("user", "q2") {
                        // What only the model got is by the program then.
                        continue;
                    }
                    let s = read(&rows(&q1, end.clone()));
                    assert!(shown(&s, 0).iter().any(|b| b.starts_with("one.rs")), "{s:?}");
                    assert_eq!((s.turns.len(), shown(&s, 0).len()), (2, 3), "{s:?}");
                    assert_eq!(shown(&s, 1), ["user: q2", "assistant: second"]);
                    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
                }
            }
            for end in late("T0") {
                let s = read(&rows(&[said("user", "q1")], end));
                assert_eq!(shown(&s, 0), ["user: q1", "assistant: first"]);
                assert_eq!(shown(&s, 1), ["user: q2", "assistant: second"]);
                assert!(lost(&s), "{:?}", s.warnings);
            }
        }
    }
    // The same words once more, from the other place: what the engine did in between tells that
    // it was said twice, and does not leave the end of anything to the first one.
    for (one, two) in [(said("user", "go on"), typed("go on")), (typed("go on"), said("user", "go on"))] {
        for mark in [vec![begin(Value::Null)], vec![]] {
            for end in late("T0") {
                let s = read(
                    &[
                        &mark[..],
                        &[
                            one.clone(),
                            said("assistant", "first"),
                            two.clone(),
                            end,
                            said("assistant", "second"),
                        ],
                    ]
                    .concat(),
                );
                assert_eq!(
                    (s.turns.len(), shown(&s, 0)),
                    (2, vec!["user: go on".into(), "assistant: first".into()])
                );
                assert_eq!(shown(&s, 1), ["user: go on", "assistant: second"]);
                assert!(lost(&s), "{:?}", s.warnings);
            }
        }
        // Both places, both times.
        let s = read(&[
            one.clone(),
            two.clone(),
            said("assistant", "first"),
            two,
            one,
            said("assistant", "second"),
        ]);
        assert_eq!((s.turns.len(), shown(&s, 0)), (2, vec!["user: go on".into(), "assistant: first".into()]));
        assert_eq!(shown(&s, 1), ["user: go on", "assistant: second"]);
    }
    // A turn that ended without any answer, and the same words again in the next one.
    let aborted = |t: Value| codex_row("event_msg", json!({ "type": "turn_aborted", "turn_id": t }));
    for (one, two) in [(said("user", "go on"), typed("go on")), (typed("go on"), said("user", "go on"))] {
        for (first, second) in [
            (json!("T1"), json!("T2")),
            (Value::Null, json!("T2")),
            (json!("T1"), Value::Null),
            (Value::Null, Value::Null),
        ] {
            for is_aborted in [true, false] {
                for end in late("T2") {
                    // One that names no turn is of the one it is in.
                    let mut end = end;
                    end["payload"]["turn_id"] = second.clone();
                    let mut rows = vec![begin(first.clone()), one.clone()];
                    rows.extend(is_aborted.then(|| aborted(first.clone())));
                    rows.extend([begin(second.clone()), two.clone(), end, said("assistant", "second")]);
                    let s = read(&rows);
                    assert_eq!((s.turns.len(), shown(&s, 0)), (2, vec!["user: go on".into()]), "{rows:?}");
                    let got = shown(&s, 1);
                    assert!(
                        got.len() == 3 && got[0] == "user: go on" && got[1].starts_with("one.rs"),
                        "{got:?}"
                    );
                    assert_eq!(got[2], "assistant: second");
                    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
                }
            }
        }
        // Within a turn it is still one message, also if the turn gets its name in between.
        let context = codex_row("turn_context", json!({ "turn_id": "T1", "model": "gpt-6.3-astra" }));
        for rows in [
            vec![begin(json!("T1")), context.clone(), one.clone(), two.clone()],
            vec![begin(json!("T1")), one.clone(), context.clone(), two.clone()],
            vec![one.clone(), context, two.clone()],
        ] {
            let s = read(&[&rows[..], &[said("assistant", "a")]].concat());
            assert_eq!(
                (s.turns.len(), shown(&s, 0)),
                (1, vec!["user: go on".into(), "assistant: a".into()]),
                "{rows:?}"
            );
        }
    }
    // The messages say themselves which turn they are of, and the log forgets that in between.
    let context = codex_row("turn_context", json!({ "model": "gpt-6.3-astra" }));
    for (one, two) in [(said("user", "go on"), typed("go on")), (typed("go on"), said("user", "go on"))] {
        for is_aborted in [true, false] {
            // The first one may also have it from the beginning of the turn.
            for start in [vec![of("T1", one.clone())], vec![turn("T1"), one.clone()]] {
                let mut start = start;
                start.push(context.clone());
                start.extend(is_aborted.then(|| aborted(json!("T1"))));
                for end in late("T2") {
                    let s = read(
                        &[&start[..], &[of("T2", two.clone()), end, said("assistant", "second")]].concat(),
                    );
                    assert_eq!((s.turns.len(), shown(&s, 0)), (2, vec!["user: go on".into()]), "{start:?}");
                    let got = shown(&s, 1);
                    assert!(
                        got.len() == 3 && got[0] == "user: go on" && got[1].starts_with("one.rs"),
                        "{got:?}"
                    );
                    assert_eq!(got[2], "assistant: second");
                    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
                }
                // The same turn is the same message.
                for end in late("T1") {
                    let s = read(
                        &[&start[..], &[of("T1", two.clone()), end, said("assistant", "second")]].concat(),
                    );
                    assert_eq!(s.turns.len(), 1, "{start:?}");
                    let got = shown(&s, 0);
                    assert!(
                        got.len() == 3 && got[0] == "user: go on" && got[1].starts_with("one.rs"),
                        "{got:?}"
                    );
                }
            }
        }
        // It gets its name only once, by the second place that has it.
        let s = read(&[
            one.clone(),
            context.clone(),
            of("T1", two.clone()),
            context.clone(),
            of("T2", one.clone()),
            said("assistant", "a"),
        ]);
        assert_eq!((s.turns.len(), shown(&s, 0), shown(&s, 1).len()), (2, vec!["user: go on".into()], 2));
    }
    // What is typed after an answer is of a turn that has no name yet, not of the one before.
    let s = read(&[
        turn("T1"),
        said("user", "q1"),
        said("assistant", "first"),
        typed("q2"),
        of("T2", said("user", "q2")),
        said("assistant", "second"),
    ]);
    assert_eq!((s.turns.len(), shown(&s, 1)), (2, vec!["user: q2".into(), "assistant: second".into()]));
    // The end of a turn that comes after the next message does not part the copies of that.
    let s = read(&[
        turn("T1"),
        said("user", "q1"),
        said("assistant", "first"),
        typed("q2"),
        aborted(json!("T1")),
        said("user", "q2"),
        said("assistant", "second"),
    ]);
    assert_eq!((s.turns.len(), shown(&s, 1)), (2, vec!["user: q2".into(), "assistant: second".into()]));
    // The program may put something in the user's place, and the user may say something while the
    // engine is at work. The turn goes on after either, and nothing in it changes its place.
    let named = |v: Value| of("T1", v);
    let s = read(&[
        turn("T1"),
        typed("q1"),
        said("user", "q1"),
        shell("c1", "one.rs"),
        said("user", "by the program"),
        output("c1", code(0)),
        said("assistant", "first"),
    ]);
    assert_eq!(
        (s.turns.len(), shown(&s, 0)),
        (1, vec!["user: q1".into(), "one.rs +1 -1".into(), "assistant: first".into()])
    );
    let s = read(&[
        turn("T1"),
        named(said("user", "q1")),
        named(said("assistant", "first")),
        typed("and"),
        named(said("user", "and")),
        named(shell("c1", "one.rs")),
        named(output("c1", code(0))),
        named(said("assistant", "second")),
    ]);
    assert_eq!(shown(&s, 0), ["user: q1", "assistant: first"]);
    assert_eq!(shown(&s, 1), ["user: and", "one.rs +1 -1", "assistant: second"]);

    // A command of which only the end is written down is kept, and is not taken for an old one
    // with the same ID that never ended.
    let list = |id: &str| {
        let arguments = json!({ "command": ["ls", "old"] }).to_string();
        response(json!({ "type": "function_call", "call_id": id, "name": "shell", "arguments": arguments }))
    };
    let ran = |turn: Value| {
        codex_row(
            "event_msg",
            json!({ "type": "exec_command_end", "turn_id": turn, "call_id": "c1", "command": ["ls", "new"], "exit_code": 0, "aggregated_output": "x" }),
        )
    };
    for (first, second) in [("", ""), ("", "T2"), ("T1", ""), ("T1", "T2")] {
        let name = |t: &str| if t.is_empty() { Value::Null } else { json!(t) };
        for own in [Value::Null, name(second)] {
            let mut rows = vec![
                begin(name(first)),
                said("user", "q1"),
                list("c1"),
                said("assistant", "first"),
                begin(name(second)),
                said("user", "q2"),
                ran(own),
                said("assistant", "second"),
            ];
            let s = read(&rows);
            assert_eq!(shown(&s, 0), ["user: q1", "shell(ls old) = ? None", "assistant: first"]);
            assert_eq!(shown(&s, 1), ["user: q2", "shell(ls new) = x Some(false)", "assistant: second"]);
            if first.is_empty() && second.is_empty() {
                // The same if nothing but the message of the user begins the second turn.
                let s = read(&[&rows[1..4], &rows[5..]].concat());
                assert_eq!(shown(&s, 0), ["user: q1", "shell(ls old) = ? None", "assistant: first"]);
                assert_eq!(shown(&s, 1), ["user: q2", "shell(ls new) = x Some(false)", "assistant: second"]);
            }
            if first.is_empty() && second.is_empty() {
                // And if that says the same as the first one, from another place.
                let s = read(&[
                    said("user", "go on"),
                    list("c1"),
                    said("assistant", "first"),
                    typed("go on"),
                    ran(Value::Null),
                    said("assistant", "second"),
                ]);
                assert_eq!(shown(&s, 0), ["user: go on", "shell(ls old) = ? None", "assistant: first"]);
                assert_eq!(
                    shown(&s, 1),
                    ["user: go on", "shell(ls new) = x Some(false)", "assistant: second"]
                );
            }
            // With its beginning in the same part it is there once.
            rows.insert(6, list("c1"));
            let s = read(&rows);
            assert_eq!(shown(&s, 0), ["user: q1", "shell(ls old) = ? None", "assistant: first"]);
            assert_eq!(shown(&s, 1).len(), 3, "{s:?}");
            assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        }
    }

    // The last turn waits for calls that may still end, but not for one that nothing can end.
    let done = |id: &str| {
        let v = json!({ "type": "patch_apply_end", "call_id": id, "success": true, "changes": { "b.rs": { "content": "x" } } });
        codex_row("event_msg", v)
    };
    let s = read(&[said("user", "q"), shell("", "a.rs"), done("")]);
    assert_eq!(shown(&s, 0), ["user: q", "b.rs +1 -0"]);
    assert_eq!(s.warnings, ["nothing says what came of 1 calls that would change files; they are left out"]);
    let s = read(&[
        said("user", "q"),
        shell("c1", "a.rs"),
        shell("c1", "c.rs"),
        output("c1", code(0)),
        done("c9"),
    ]);
    assert_eq!(shown(&s, 0), ["user: q", "b.rs +1 -0"]);
    assert!(s.warnings[0].contains("came of 2 calls"), "{:?}", s.warnings);
    assert_eq!(shown(&read(&[said("user", "q"), shell("c1", "a.rs"), done("c9")]), 0), ["user: q"]);

    // Two at once, read while the first is still at work: what is there only grows at its end.
    let ls = response(
        json!({ "type": "function_call", "call_id": "c2", "name": "shell", "arguments": "{\"command\":[\"ls\"]}" }),
    );
    let mut rows = vec![said("user", "q"), shell("c1", "a.rs"), ls, output("c2", code(0))];
    assert_eq!(shown(&read(&rows), 0), ["user: q"]);
    rows.push(output("c1", code(0)));
    assert_eq!(shown(&read(&rows), 0), ["user: q", "a.rs +1 -1", "shell(ls) = x Some(false)"]);
}

#[test]
fn a_failed_edit_changed_nothing_in_any_source() {
    let (_tmp, root) = dir();
    let edit = |id: &str, file: &str| json!({ "type": "tool_use", "id": id, "name": "Edit", "input": { "file_path": file, "old_string": "a", "new_string": "b" } });
    let result = |id: &str, failed: bool| json!({ "type": "tool_result", "tool_use_id": id, "content": "x", "is_error": failed });
    let log = [
        claude_row("u", None, "user", json!("q")),
        claude_row("a", Some("u"), "assistant", json!([edit("t1", "no.rs"), edit("t2", "yes.rs")])),
        claude_row("r", Some("a"), "user", json!([result("t1", true), result("t2", false)])),
        claude_row("z", Some("r"), "assistant", json!([{ "type": "text", "text": "a" }])),
    ];
    put(&root.join("projects/-x/s.jsonl"), &jsonl(&log));
    let s = all_of(SourceApp::ClaudeCode, &root).0.remove(0);
    assert_eq!(shown(&s, 0), ["user: q", "yes.rs +1 -1", "assistant: a"]);

    let diff = |file: &str, status: Value| json!({ "type": "tool_call", "status": status, "content": [{ "type": "diff", "path": file, "oldText": "a", "newText": "b" }] });
    let items = [
        diff("no.rs", json!("failed")),
        diff("yes.rs", json!("completed")),
        diff("old.rs", json!(null)),
        diff("later.rs", json!("in_progress")),
    ];
    let export = root.join("export.json");
    let v = json!({ "sessions": [{ "id": "e", "messages": [{ "role": "user", "content": "q" }, { "role": "assistant", "content": items }] }] });
    put(&export, &v.to_string());
    let shown = shown(&all_of(SourceApp::Lody, &export).0[0], 0).join("\n");
    assert!(shown.contains("yes.rs +1 -1") && shown.contains("old.rs +1 -1"), "{shown}");
    assert!(!shown.contains("no.rs +") && !shown.contains("later.rs"), "{shown}");
}

#[test]
fn very_many_messages_of_the_user_take_no_longer_each() {
    let (_tmp, root) = dir();
    let typed = |text: String| codex_row("event_msg", json!({ "type": "user_message", "message": text }));
    let got = |text: String| {
        let content = [json!({ "type": "text", "text": text })];
        codex_row("response_item", json!({ "type": "message", "role": "user", "content": content }))
    };
    let answer = codex_row("event_msg", json!({ "type": "agent_message", "message": "a" }));
    type Row<'a> = &'a dyn Fn(usize) -> Vec<Value>;
    let kinds: [(&str, Row<'_>); 4] = [
        ("different", &|n| vec![typed(format!("question {n}"))]),
        ("the same", &|_| vec![typed("go on".into())]),
        ("in both places", &|n| vec![got(format!("question {n}")), typed(format!("question {n}"))]),
        ("with answers", &|n| vec![typed(format!("question {n}")), answer.clone()]),
    ];
    for (what, rows) in kinds {
        let time = |n: usize| {
            let all: Vec<Value> = std::iter::once(codex_meta()).chain((0..n).flat_map(rows)).collect();
            put(&root.join(ROLLOUT), &jsonl(&all));
            let began = std::time::Instant::now();
            let s = all_of(SourceApp::Codex, &root).0.remove(0);
            assert_eq!(s.turns.len(), n, "{what}");
            began.elapsed()
        };
        let (few, many) = (time(2_500), time(20_000));
        println!("{what}: {few:?}, {many:?}");
        // Eight times as many: 64 times as long if each was compared with all before it.
        assert!(many < std::time::Duration::from_secs(1) || many < few * 24, "{what}: {few:?}, {many:?}");
    }
}
