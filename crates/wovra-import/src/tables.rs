//! Sessions and messages in the tables of a database, or in the lists of an exported file.
//!
//! Which table and column is which is found out by name, from a list of names that are known.
//! Only those columns are read; the others are named in the report.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Meta, is_model, safe_id, text_of},
    source::{Database, Limits, time_ms},
};
use rusqlite::{Connection, ToSql, types::ValueRef};
use serde_json::{Map, Value};
use std::collections::HashMap;

type Names = &'static [&'static str];

const PROJECT_TABLES: Names = &["projects", "workspaces", "repositories"];
const SESSION_TABLES: Names = &["sessions", "acp_sessions", "conversations", "threads", "chats"];
const MESSAGE_TABLES: Names =
    &["messages", "session_messages", "history", "turns", "message_blocks", "events"];

/// A field of ours and the names it has elsewhere, the best first.
const SESSION: &[(&str, Names)] = &[
    ("external_id", &["id", "session_id", "sessionId", "uuid"]),
    ("title", &["title", "name", "conversationTitle", "summary"]),
    // A session in a worktree belongs to the project it was made from.
    (
        "project_path",
        &[
            "project_dir",
            "projectDir",
            "project_path",
            "projectPath",
            "repo_path",
            "repoPath",
            "workspace_path",
            "workspacePath",
            "working_dir",
            "workingDir",
            "cwd",
            "worktree_path",
            "worktreePath",
            "root_path",
            "directory",
        ],
    ),
    ("project_name", &["project_name", "projectName", "workspace_name", "workspaceName"]),
    ("project", &["project_id", "projectId", "workspace_id", "workspaceId"]),
    (
        "agent",
        &[
            "agent_kind",
            "agentKind",
            "agent_type",
            "agentType",
            "cli_type",
            "cliType",
            "harness",
            "agent",
            "provider",
        ],
    ),
    ("model", &["model", "model_id", "modelId", "model_name"]),
    ("branch", &["branch", "branch_name", "branchName", "git_branch", "gitBranch"]),
    ("created_at_ms", &["created_at", "createdAt", "created_at_ms", "createdAtMs", "started_at"]),
    ("updated_at_ms", &["updated_at", "updatedAt", "updated_at_ms", "updatedAtMs", "last_activity_at"]),
    ("status", &["status", "state"]),
    ("deleted", &["deleted_at", "deletedAt", "is_deleted"]),
    // Its directory is on another computer.
    ("remote", &["remote_host_id", "remoteHostId"]),
];

const MESSAGE: &[(&str, Names)] = &[
    ("id", &["client_id", "clientId", "id", "message_id", "messageId", "uuid"]),
    (
        "session",
        &[
            "session_id",
            "sessionId",
            "acp_session_id",
            "conversation_id",
            "conversationId",
            "thread_id",
            "threadId",
            "chat_id",
            "chatId",
        ],
    ),
    ("role", &["role", "author", "sender", "kind", "type"]),
    ("content", &["content", "items", "blocks", "parts", "body", "text", "payload", "data"]),
    ("created_at_ms", &["created_at", "createdAt", "timestamp", "created_at_ms", "createdAtMs", "ts"]),
    ("tool_use", &["tool_use_id", "toolUseId", "tool_call_id", "toolCallId"]),
    ("model", &["model", "model_id", "modelId", "modelInfo"]),
    ("about", &["agent_meta", "metadata", "meta"]),
    // Messages the user took back.
    ("deleted", &["rewind_at", "deleted_at", "deletedAt"]),
];

const PROJECT: &[(&str, Names)] = &[
    ("id", &["id", "project_id", "projectId", "workspace_id", "workspaceId"]),
    ("name", &["name", "title", "slug"]),
    (
        "path",
        &[
            "path",
            "repo_path",
            "repoPath",
            "root_path",
            "rootPath",
            "local_path",
            "localPath",
            "directory",
            "cwd",
            "working_dir",
        ],
    ),
];

/// A row with our names for its fields.
type Row = HashMap<&'static str, Value>;

fn text(row: &Row, field: &str) -> Option<String> {
    match row.get(field)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        v @ Value::Object(_) => {
            ["id", "modelId", "name", "path", "type"].iter().find_map(|k| v[*k].as_str()).map(str::to_owned)
        }
        _ => None,
    }
}

fn is_set(row: &Row, field: &str) -> bool {
    row.get(field).is_some_and(|v| !v.is_null() && *v != Value::Bool(false) && *v != 0 && *v != "")
}

/// Which of `columns` is which field, and notes the rest.
fn choose(
    table: &str,
    columns: &[String],
    fields: &'static [(&'static str, Names)],
    report: &mut SourceReport,
) -> Vec<(&'static str, String)> {
    let mut chosen = vec![];
    for (field, names) in fields {
        // Several places a value may be in are all read, in order.
        for name in names.iter().filter(|n| columns.iter().any(|c| c == *n)) {
            chosen.push((*field, (*name).to_owned()));
            report.mapped(&[(&format!("{table}.{name}"), field)]);
        }
        if !chosen.iter().any(|(f, _)| f == field) && !["deleted", "about", "remote"].contains(field) {
            report.field_mapping.missing.insert(format!("{table}: {field}"));
        }
    }
    for c in columns.iter().filter(|c| !chosen.iter().any(|(_, n)| n == *c)) {
        let field = format!("{table}.{c}");
        if !report.field_mapping.ignored.contains_key(&field) {
            report.ignored(&field);
        }
    }
    chosen
}

fn put(row: &mut Row, field: &'static str, v: Value) {
    let empty = |v: Option<&Value>| v.is_none_or(|v| v.is_null() || *v == "");
    if empty(row.get(field)) {
        row.insert(field, v);
    }
}

/// Whether a session is not to be offered at all.
fn is_gone(s: &Row) -> bool {
    is_set(s, "deleted") || text(s, "status").is_some_and(|s| s == "deleted")
}

/// Everything of one session that is known, as an [`ImportedSession`].
fn assemble(
    app: SourceApp,
    s: &Row,
    projects: &HashMap<String, Row>,
    messages: Vec<Row>,
) -> Option<ImportedSession> {
    let project = text(s, "project").and_then(|id| projects.get(&id));
    let from_project = |field| project.and_then(|p| text(p, field));
    let mut b = Builder::default();
    let mut model = None;
    for m in messages.iter().filter(|m| !is_set(m, "deleted")) {
        let about = m.get("about").map(nested).unwrap_or_default();
        if let Some(m) =
            text(m, "model").or_else(|| about["model"].as_str().map(str::to_owned)).filter(|m| is_model(m))
        {
            model = Some(m);
        }
        message(&mut b, m, &about, model.as_deref());
    }
    let external_id = text(s, "external_id")?;
    let mut path = text(s, "project_path").or_else(|| from_project("path"));
    let mut warnings = vec![];
    if is_set(s, "remote") {
        path = None;
        warnings.push("this session worked on another computer; choose its project here".into());
    }
    let time = |field| s.get(field).and_then(time_ms);
    Some(b.finish(
        app,
        Meta {
            external_id,
            project_path: path,
            project_name: from_project("name").or_else(|| text(s, "project_name")),
            title: text(s, "title"),
            created_at_ms: time("created_at_ms"),
            updated_at_ms: time("updated_at_ms"),
            agent: text(s, "agent").unwrap_or_default(),
            model: model.or_else(|| text(s, "model")),
            branch: text(s, "branch"),
            warnings,
        },
    ))
}

/// A value that may be JSON in a text.
fn nested(v: &Value) -> Value {
    match v {
        Value::String(s) if s.trim_start().starts_with(['{', '[']) => {
            serde_json::from_str(s).unwrap_or_else(|_| v.clone())
        }
        v => v.clone(),
    }
}

fn message(b: &mut Builder, m: &Row, about: &Value, model: Option<&str>) {
    let at = m.get("created_at_ms").and_then(time_ms);
    let raw = m.get("content").unwrap_or(&Value::Null);
    let content = nested(raw);
    let role = text(m, "role").unwrap_or_default().to_ascii_lowercase();
    let id = text(m, "id");
    let call = text(m, "tool_use");
    match role.as_str() {
        "user" | "human" => {
            // The user's words, or a list of blocks, or an object around either.
            let words = if content["content"].is_null() { &content } else { &content["content"] };
            let is_ours = words.is_array() || !content["content"].is_null() || content["text"].is_string();
            let said = if is_ours { text_of(words) } else { text_of(raw) };
            b.user(&said, id.as_deref(), at);
        }
        "thinking" | "reasoning" => b.thinking(&text_of(&content), at),
        "tool_use" | "tool_call" => {
            let name = ["toolName", "name", "tool", "title"].iter().find_map(|k| content[*k].as_str());
            let input = if content["input"].is_null() { &content["arguments"] } else { &content["input"] };
            let id = call.or_else(|| content["toolUseId"].as_str().map(str::to_owned));
            b.tool(id.as_deref(), name.unwrap_or("tool"), input, at);
        }
        "tool_result" | "tool" => {
            if let Some(id) = call {
                // Long results are removed after a while and only their size is left.
                let removed = content.get("compactedAt").is_some();
                let result = if removed { String::new() } else { text_of(&content) };
                let failed = ["toolResultIsError", "isError"].iter().find_map(|k| about[*k].as_bool());
                b.result(&id, &result, failed, at);
            }
        }
        "assistant" | "agent" | "model" | "ai" => {
            match &content {
                Value::Array(items) => items.iter().for_each(|i| item(b, i, at)),
                Value::Object(o) if o.contains_key("type") || o.contains_key("text") => item(b, &content, at),
                Value::Object(o) if o.get("content").is_some_and(Value::is_array) => {
                    o["content"].as_array().into_iter().flatten().for_each(|i| item(b, i, at));
                }
                _ => b.assistant(&text_of(raw), at),
            }
            if let Some(m) = model {
                b.model(m);
            }
        }
        // System messages and events are no part of what was said.
        _ => {}
    }
}

/// One block of an answer, as Anthropic, the Agent Client Protocol or Lody write it.
pub fn item(b: &mut Builder, i: &Value, at: Option<u64>) {
    let at = time_ms(&i["startedAtMs"]).or(at);
    let named = |names: &[&str]| names.iter().find_map(|n| i[*n].as_str());
    match i["type"].as_str().unwrap_or("text") {
        "text" | "output_text" | "agent_message_chunk" => b.assistant(&text_of(i), at),
        "thinking" | "thought" | "reasoning" | "agent_thought_chunk" => {
            b.thinking(&named(&["thinking"]).map_or_else(|| text_of(i), str::to_owned), at);
        }
        "tool_use" | "tool_call" => {
            let failed = match i["status"].as_str() {
                Some("completed") => Some(false),
                Some("failed" | "cancelled" | "canceled" | "rejected") => Some(true),
                _ => None,
            };
            // Whoever writes a status writes the call and its result in one.
            let is_whole = i["type"] == "tool_call" && (failed.is_some() || i["status"].is_null());
            let id = named(&["toolCallId", "tool_call_id", "id", "toolUseId"]).or(is_whole.then_some("?"));
            let name = named(&["toolName", "name", "title", "kind"]).unwrap_or("tool");
            let parts = || i["content"].as_array().into_iter().flatten();
            let mut changed = false;
            // One that failed changed nothing, and of one at work nobody knows yet.
            for d in parts().filter(|c| c["type"] == "diff" && failed != Some(true)) {
                if !is_whole {
                    return;
                }
                let field = |k: &str| d[k].as_str().unwrap_or_default();
                let edit = serde_json::json!({
                    "path": field("path"), "old_string": field("oldText"), "new_string": field("newText"),
                });
                b.tool(None, "edit", &edit, at);
                changed = true;
            }
            if changed {
                return;
            }
            let input = ["input", "rawInput", "arguments"].iter().map(|k| &i[*k]).find(|v| !v.is_null());
            let input = match (input, parts().find(|c| c["type"] == "terminal_command")) {
                (Some(input), _) => input.clone(),
                (None, Some(c)) => {
                    let args = c["args"].as_array().into_iter().flatten().filter_map(Value::as_str);
                    let command = c["command"].as_str().into_iter().chain(args).collect::<Vec<_>>();
                    Value::String(command.join(" "))
                }
                (None, None) => i["title"].clone(),
            };
            b.tool(id, name, &input, at);
            let outputs = parts().filter(|c| c["type"] != "terminal_command").map(text_of);
            let output = outputs.filter(|t| !t.is_empty()).collect::<Vec<_>>().join("\n");
            if let Some(id) = id.filter(|_| is_whole || failed.is_some() || !output.is_empty()) {
                b.result(id, &output, failed, time_ms(&i["endedAtMs"]));
            }
        }
        "tool_result" => {
            if let Some(id) = named(&["tool_use_id", "toolCallId"]) {
                b.result(id, &text_of(&i["content"]), i["is_error"].as_bool(), at);
            }
        }
        _ => {}
    }
}

// ------------------------------------------------------------------ Databases

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let rows = stmt.query_map([table], |r| r.get(0))?;
    rows.collect()
}

/// The columns of a table that are used, and how to read them.
struct Table {
    name: String,
    fields: Vec<(&'static str, String)>,
}

impl Table {
    fn find(
        conn: &Connection,
        names: Names,
        fields: &'static [(&'static str, Names)],
        needed: &[&str],
        report: &mut SourceReport,
    ) -> rusqlite::Result<Option<Self>> {
        for name in names {
            let columns = columns(conn, name)?;
            let has = |f: &&str| {
                fields
                    .iter()
                    .any(|(field, names)| field == f && names.iter().any(|n| columns.iter().any(|c| c == n)))
            };
            if !columns.is_empty() && needed.iter().all(has) {
                let fields = choose(name, &columns, fields, report);
                return Ok(Some(Self { name: (*name).into(), fields }));
            }
        }
        Ok(None)
    }

    fn column(&self, field: &str) -> Option<String> {
        self.fields.iter().find(|(f, _)| *f == field).map(|(_, c)| quoted(c))
    }

    /// Size of a row, as an expression.
    fn size(&self) -> String {
        let sizes: Vec<_> =
            self.fields.iter().map(|(_, c)| format!("COALESCE(octet_length({}), 0)", quoted(c))).collect();
        format!("({ROW_COST} + {})", sizes.join(" + "))
    }

    /// Takes a row apart. The first field is in column `first`.
    fn row(&self, r: &rusqlite::Row<'_>, first: usize, damaged: &mut usize) -> Row {
        let mut row = Row::new();
        for (i, (field, _)) in self.fields.iter().enumerate() {
            // What cannot be converted costs that field only.
            let v = match r.get_ref(first + i) {
                Ok(ValueRef::Null) => Value::Null,
                Ok(ValueRef::Integer(n)) => n.into(),
                Ok(ValueRef::Real(n)) => n.into(),
                Ok(ValueRef::Text(t)) => String::from_utf8_lossy(t).into_owned().into(),
                Ok(ValueRef::Blob(b)) if std::str::from_utf8(b).is_ok() => {
                    String::from_utf8_lossy(b).into_owned().into()
                }
                Ok(ValueRef::Blob(_)) | Err(_) => {
                    *damaged += 1;
                    Value::Null
                }
            };
            put(&mut row, field, v);
        }
        row
    }

    /// Goes through the table row by row, with the size of each. Nothing of a row is read that is
    /// larger than allowed: such a one is `Err`, with its ID if that can be read. Returns why it
    /// ended before the end of the table, if it did.
    fn each_row(
        &self,
        conn: &Connection,
        limits: &Limits,
        id: &str,
        each: &mut dyn FnMut(Result<(Row, u64), Option<String>>),
    ) -> Result<Option<String>, String> {
        let text = |e: rusqlite::Error| e.to_string();
        let id = self.column(id).unwrap_or_else(|| "NULL".into());
        let columns: Vec<_> = self
            .fields
            .iter()
            .map(|(_, c)| format!("CASE WHEN {} <= ?1 THEN {} END", self.size(), quoted(c)))
            .collect();
        let sql = format!(
            "SELECT {}, CASE WHEN octet_length({id}) <= 200 THEN CAST({id} AS TEXT) END, {} FROM {}",
            self.size(),
            columns.join(", "),
            quoted(&self.name)
        );
        let mut stmt = conn.prepare(&sql).map_err(text)?;
        let mut rows = stmt.query([limits.row_bytes as i64]).map_err(text)?;
        for _ in 0..limits.list_rows {
            match rows.next() {
                Ok(Some(r)) => {
                    let size = r.get::<_, i64>(0).unwrap_or(i64::MAX) as u64;
                    each(if size > limits.row_bytes {
                        Err(r.get(1).unwrap_or(None))
                    } else {
                        Ok((self.row(r, 2, &mut 0), size))
                    });
                }
                Ok(None) => return Ok(None),
                Err(e) => return Ok(Some(format!("some entries cannot be read: {e}"))),
            }
        }
        Ok(match rows.next() {
            Ok(Some(_)) => Some(format!("only its first {} entries are read", limits.list_rows)),
            _ => None,
        })
    }

    /// All rows `condition` is true for. An error if they take more than `max` bytes together,
    /// which is found out before any of them is read. A row without anything in it counts, too.
    fn rows(
        &self,
        conn: &Connection,
        condition: &str,
        params: &[&dyn ToSql],
        max: u64,
    ) -> Result<Rows, String> {
        let text = |e: rusqlite::Error| e.to_string();
        let from = format!("FROM {} {condition}", quoted(&self.name));
        let size: f64 = conn
            .query_row(&format!("SELECT TOTAL({}) {from}", self.size()), params, |r| r.get(0))
            .map_err(text)?;
        if size > max as f64 {
            return Err("it is too large".into());
        }
        let columns: Vec<String> = self.fields.iter().map(|(_, c)| quoted(c)).collect();
        let mut stmt = conn.prepare(&format!("SELECT {} {from}", columns.join(", "))).map_err(text)?;
        let mut rows = stmt.query(params).map_err(text)?;
        let mut out = Rows::default();
        while let Some(r) = rows.next().map_err(text)? {
            let row = self.row(r, 0, &mut out.damaged);
            out.rows.push(row);
        }
        Ok(out)
    }
}

/// What a row takes besides its values, once it is read.
const ROW_COST: u64 = 256;

#[derive(Default)]
struct Rows {
    rows: Vec<Row>,
    /// Fields that cannot be read.
    damaged: usize,
}

/// Reads the sessions of a database. `Ok(false)` if it has none, whatever else is in it.
pub fn read_database(
    app: SourceApp,
    db: &Database,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) -> rusqlite::Result<bool> {
    let (conn, limits) = (&db.conn, &db.limits);
    let mut found = SourceReport::default();
    let Some(sessions) = Table::find(conn, SESSION_TABLES, SESSION, &["external_id"], &mut found)? else {
        return Ok(false);
    };
    let needed = ["session", "role", "content"];
    let Some(messages) = Table::find(conn, MESSAGE_TABLES, MESSAGE, &needed, &mut found)? else {
        return Ok(false);
    };
    let projects = Table::find(conn, PROJECT_TABLES, PROJECT, &["id", "path"], &mut found)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    found
        .field_mapping
        .schemas
        .insert(format!("{app}-sqlite v{version}: {} + {}", sessions.name, messages.name));
    merge(report, found);

    // A list that cannot be read to its end still has what was read of it, and an entry that is
    // too large costs that entry only.
    let (mut by_id, mut left, mut too_large) = (HashMap::new(), limits.rows_bytes, 0);
    if let Some(t) = &projects {
        let ended = t.each_row(conn, limits, "id", &mut |p| match p {
            Ok((p, size)) if size <= left => {
                if let Some(id) = text(&p, "id") {
                    left -= size;
                    by_id.insert(id, p);
                }
            }
            _ => too_large += 1,
        });
        if let Some(why) = ended.unwrap_or_else(Some) {
            report.warn(format!("{}: {why}", t.name));
        }
        if too_large > 0 {
            report.warn(format!("{}: {too_large} entries are too large and are skipped", t.name));
        }
    }
    let session_column = messages.column("session").unwrap_or_default();
    let order = messages.column("created_at_ms").map_or(String::new(), |c| format!("{c}, "));
    let ended = sessions.each_row(conn, limits, "external_id", &mut |s| {
        let s = match s {
            Ok((s, _)) => s,
            Err(id) => {
                let id = id.map(|id| safe_id(&id));
                if id.as_ref().is_none_or(|id| !wanted.excludes(app, id)) {
                    let id = id.unwrap_or_else(|| "without a usable ID".into());
                    report.warn(format!("session {id}: what is known about it is too large; it is skipped"));
                }
                return;
            }
        };
        let Some(id) = text(&s, "external_id") else { return };
        if is_gone(&s) {
            return report.ignored("session: deleted");
        }
        if wanted.excludes(app, &safe_id(&id)) {
            return;
        }
        // One session that cannot be read does not keep the others from it, and is not imported
        // in part.
        let condition = format!("WHERE {session_column} = ?1 ORDER BY {order}rowid");
        match messages.rows(conn, &condition, &[&id], limits.rows_bytes) {
            Ok(found) => {
                if let Some(mut s) = assemble(app, &s, &by_id, found.rows) {
                    if found.damaged > 0 {
                        s.warnings.push(format!("{} damaged fields are skipped", found.damaged));
                    }
                    each(s);
                }
            }
            Err(e) => report.warn(format!("session {}: {e}; it is skipped", safe_id(&id))),
        }
    });
    if let Some(why) = ended.unwrap_or_else(Some) {
        report.warn(format!("{}: {why}", sessions.name));
    }
    Ok(true)
}

fn merge(into: &mut SourceReport, from: SourceReport) {
    let (into, from) = (&mut into.field_mapping, from.field_mapping);
    into.schemas.extend(from.schemas);
    into.mapped.extend(from.mapped);
    into.missing.extend(from.missing);
    for (k, n) in from.ignored {
        *into.ignored.entry(k).or_default() += n;
    }
}

// ------------------------------------------------------------------ Exported files

fn list(v: &Value, names: Names) -> Option<(&'static str, &Vec<Value>)> {
    names.iter().find_map(|n| Some((*n, v.get(*n)?.as_array()?)))
}

fn row_of(o: &Map<String, Value>, chosen: &[(&'static str, String)]) -> Row {
    let mut row = Row::new();
    for (field, name) in chosen {
        if let Some(v) = o.get(name) {
            put(&mut row, field, v.clone());
        }
    }
    row
}

fn rows_of(
    table: &str,
    all: &[Value],
    fields: &'static [(&'static str, Names)],
    report: &mut SourceReport,
) -> Vec<(Row, Value)> {
    let mut names: Vec<String> =
        all.iter().filter_map(Value::as_object).flat_map(|o| o.keys().cloned()).collect();
    names.sort();
    names.dedup();
    let chosen = choose(table, &names, fields, report);
    all.iter().filter_map(|v| Some((row_of(v.as_object()?, &chosen), v.clone()))).collect()
}

/// Reads an exported file: an object with lists of projects, sessions and messages, where the
/// messages may be in their sessions and the sessions in their projects; a list of sessions; or
/// one session. `false` if it is none of these.
pub fn read_export(
    app: SourceApp,
    v: &Value,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) -> bool {
    let mut found = SourceReport::default();
    let mut projects = HashMap::new();
    let mut sessions: Vec<Value> = vec![];
    if let Some((table, all)) = list(v, PROJECT_TABLES) {
        for (row, project) in rows_of(table, all, PROJECT, &mut found) {
            let id = text(&row, "id").or_else(|| text(&row, "path")).unwrap_or_default();
            for s in list(&project, SESSION_TABLES).into_iter().flat_map(|(_, s)| s) {
                let mut s = s.clone();
                if let Some(o) = s.as_object_mut() {
                    o.insert("project_id".into(), id.clone().into());
                }
                sessions.push(s);
            }
            projects.insert(id, row);
        }
    }
    // Whatever the list of sessions is called, their messages may be in a list beside it.
    let has_sessions = !sessions.is_empty() || list(v, SESSION_TABLES).is_some();
    let one = || {
        v.get("session").filter(|s| s.is_object()).or(Some(v)).filter(|s| list(s, MESSAGE_TABLES).is_some())
    };
    match (v.as_array(), list(v, SESSION_TABLES)) {
        (Some(all), _) | (_, Some((_, all))) => sessions.extend(all.iter().cloned()),
        _ if sessions.is_empty() => sessions.extend(one().cloned()),
        _ => {}
    }
    let mut messages: HashMap<String, Vec<Row>> = HashMap::new();
    if let Some((table, all)) = list(v, MESSAGE_TABLES).filter(|_| has_sessions) {
        for (row, _) in rows_of(table, all, MESSAGE, &mut found) {
            match text(&row, "session") {
                Some(id) => messages.entry(id).or_default().push(row),
                None => report.ignored("message: without a session"),
            }
        }
    }
    let of_sessions: Vec<Value> =
        sessions.iter().filter_map(|s| Some(list(s, MESSAGE_TABLES)?.1)).flatten().cloned().collect();
    if of_sessions.is_empty() && messages.is_empty() {
        return false;
    }
    found.field_mapping.schemas.insert(format!("{app}-export-json"));
    let known: Vec<_> = rows_of("sessions", &sessions, SESSION, &mut found);
    // Names of the fields are taken from all messages; the rows are made for each session.
    rows_of("messages", &of_sessions, MESSAGE, &mut found);
    merge(report, found);
    for (n, (row, s)) in known.into_iter().enumerate() {
        let Some(id) = text(&row, "external_id") else {
            report.warn(format!("session {} of the file has no ID and is skipped", n + 1));
            continue;
        };
        if is_gone(&row) {
            report.ignored("session: deleted");
            continue;
        }
        if wanted.excludes(app, &safe_id(&id)) {
            continue;
        }
        let mut damaged = 0;
        let mut all = messages.remove(&id).unwrap_or_default();
        if let Some((_, own)) = list(&s, MESSAGE_TABLES) {
            damaged = own.iter().filter(|m| !m.is_object()).count();
            all.extend(
                rows_of("messages", own, MESSAGE, &mut SourceReport::default()).into_iter().map(|(r, _)| r),
            );
        }
        if let Some(mut s) = assemble(app, &row, &projects, all) {
            if damaged > 0 {
                s.warnings.push(format!("{damaged} damaged messages are skipped"));
            }
            each(s);
        }
    }
    true
}
