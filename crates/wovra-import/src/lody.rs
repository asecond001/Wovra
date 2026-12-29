//! Lody: a Loro document for every session, in `loro-repo/<workspace>/repo.sqlite3`. What it
//! keeps about projects is in a format of its own that is not read here, so the directory of a
//! session is found by its worktree, if that still exists.
//!
//! Databases and exported files with tables of sessions and messages are read as well.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Meta, safe_id, text_of},
    cindy::read_file,
    document::DocumentReader,
    source::{Database, Limits, Root, is_database, is_plain_name, time_ms},
    tables::item,
};
use rusqlite::{Connection, types::ValueRef};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn read(
    source: &Root,
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    let mut found = 0;
    let mut one = |file: &Path, chosen: bool, home: Option<&Path>, report: &mut SourceReport| {
        let mut documents = |report: &mut SourceReport| -> Result<bool, String> {
            let db = source.database(file)?;
            read_documents(&db, source, home.map(|h| source.at(h)).as_ref(), wanted, report, each)
                .map_err(|e| e.to_string())
        };
        let documents = !file.extension().is_some_and(|e| e == "json")
            && documents(report).unwrap_or_else(|e| {
                report.warn(format!("{}: {e}", file.display()));
                true
            });
        if !documents {
            read_file(source, SourceApp::Lody, file, chosen, wanted, report, each);
        }
    };
    if root.is_file() {
        // `<home>/loro-repo/<workspace>/repo.sqlite3`
        let above: Vec<&Path> = root.ancestors().take(4).collect();
        let home = above.get(3).filter(|_| above[2].file_name().is_some_and(|n| n == "loro-repo"));
        return one(root, true, home.copied(), report);
    }
    let homes: Vec<PathBuf> =
        [root.to_owned(), root.join(".lody")].into_iter().filter(|p| source.is_dir(p)).collect();
    for home in homes {
        for file in source.files(&home.join("loro-repo"), 2, &is_database) {
            found += 1;
            one(&file, false, Some(&home), report);
        }
        // Its own stores and exports. What the browser in it keeps is none of these.
        let is_store = |n: &str| {
            let n = n.to_ascii_lowercase();
            let ours = ["lody", "sessions", "history", "export", "store", "data", "repo"];
            (is_database(&n) || n.ends_with(".json")) && ours.iter().any(|w| n.starts_with(w))
        };
        for file in source.files(&home, 0, &is_store) {
            found += 1;
            one(&file, false, Some(&home), report);
        }
    }
    if found == 0 {
        report.warn(format!("{}: no conversations here", root.display()));
    }
}

/// Bytes of the ID of a document.
const MAX_ID: usize = 256;

/// Reads a repository of documents. `Ok(false)` if the database is something else.
fn read_documents(
    db: &Database,
    source: &Root,
    home: Option<&Root>,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) -> rusqlite::Result<bool> {
    let conn = &db.conn;
    let has = |table: &str| {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
    };
    if !has("docs")? || !has("doc_updates")? {
        return Ok(false);
    }
    report.field_mapping.schemas.insert("lody-loro-documents".into());
    report.mapped(&[
        ("doc_id", "external_id"),
        ("history[user].items", "user"),
        ("history[assistant].items[text]", "assistant"),
        ("history[assistant].items[thought]", "thinking"),
        ("history[assistant].items[tool_call]", "tool_call_summary / diff_summary"),
        ("history.author.agentType", "origin_harness"),
        ("history.author.model", "origin_model"),
        ("history.timestamp", "created_at_ms / updated_at_ms"),
        ("notification.presentation", "title / project_name"),
        ("workspacePath / worktreePath / repos/*/worktrees/<session>", "project_path"),
        ("branch / gitBranch", "branch"),
    ]);
    // The length of an ID is looked at before the ID is.
    let ids = |table: &str| {
        format!(
            "SELECT doc_id FROM {table}
             WHERE CASE WHEN octet_length(doc_id) <= {MAX_ID} THEN doc_id LIKE 'session-%' ELSE 0 END"
        )
    };
    for table in ["docs", "doc_updates"] {
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE octet_length(doc_id) > {MAX_ID}");
        let n: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        if n > 0 {
            report.warn(format!("{table}: {n} entries have an ID that is too long; they are skipped"));
        }
    }
    let max = db.limits.list_rows;
    let sql =
        format!("{} UNION {} ORDER BY 1 LIMIT {}", ids("docs"), ids("doc_updates"), max.saturating_add(1));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    let (mut no_project, mut no_branch) = (0, 0);
    loop {
        // One row that cannot be read costs that one only.
        let doc_id = match rows.next() {
            Ok(Some(r)) => match r.get_ref(0) {
                Ok(ValueRef::Text(t)) => String::from_utf8(t.to_vec()).ok(),
                _ => None,
            },
            Ok(None) => break,
            Err(e) => {
                report.warn(format!("some sessions cannot be read: {e}"));
                break;
            }
        };
        count += 1;
        if count > max {
            report.warn(format!("only the first {max} sessions are read"));
            break;
        }
        let Some(id) =
            doc_id.as_deref().and_then(|d| d.strip_prefix("session-")).filter(|id| is_plain_name(id))
        else {
            report.warn("a session has no valid ID; it is skipped");
            continue;
        };
        if wanted.excludes(SourceApp::Lody, &safe_id(id)) {
            continue;
        }
        match document(conn, &format!("session-{id}"), &db.limits, source.reader.as_ref()) {
            Ok(v) => match session(id, &v, home, report) {
                Some(s) => {
                    no_project += usize::from(s.project_path.is_none());
                    no_branch += usize::from(s.branch.is_none());
                    each(s);
                }
                None => report.ignored("session: empty"),
            },
            Err(e) => report.warn(format!("session {}: {e}; it is skipped", safe_id(id))),
        }
    }
    if no_project > 0 {
        report.field_mapping.missing.insert("sessions: project_path".into());
        report.warn(format!(
            "{no_project} sessions do not say in a readable form where they worked; choose a project directory for each of them"
        ));
    }
    if no_branch > 0 {
        report.field_mapping.missing.insert("sessions: branch".into());
        report.warn(format!("{no_branch} sessions do not say on which branch they worked"));
    }
    Ok(true)
}

/// Unpacks a document: all of it, or nothing. One that lacks some of its changes would pass for
/// a conversation that ended earlier.
fn document(
    conn: &Connection,
    doc_id: &str,
    limits: &Limits,
    reader: Option<&DocumentReader>,
) -> Result<Value, String> {
    let reader = reader.ok_or("there is no program here to unpack its document")?;
    let text = |e: rusqlite::Error| e.to_string();
    let (updates, size): (i64, f64) = conn
        .query_row(
            "SELECT COUNT(*), TOTAL(size) FROM (
               SELECT octet_length(snapshot) AS size FROM docs WHERE doc_id = ?1
               UNION ALL SELECT octet_length(update_data) FROM doc_updates WHERE doc_id = ?1)",
            [doc_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(text)?;
    if size > limits.document_bytes as f64 || updates as u64 > limits.document_updates {
        return Err("its document is too large".into());
    }
    reader.read(limits, |parts| {
        for sql in [
            "SELECT snapshot FROM docs WHERE doc_id = ?1",
            "SELECT update_data FROM doc_updates WHERE doc_id = ?1 ORDER BY id",
        ] {
            let mut stmt = conn.prepare(sql).map_err(text)?;
            let mut rows = stmt.query([doc_id]).map_err(text)?;
            while let Some(r) = rows.next().map_err(text)? {
                match r.get_ref(0) {
                    Ok(ValueRef::Blob(b)) => parts.add(b),
                    _ => return Err("its document is damaged".into()),
                }
            }
        }
        Ok(())
    })
}

/// Fields that say where a session worked, in versions that write them down in its document.
const PLACES: &[&str] = &["projectPath", "repoPath", "workspacePath", "worktreePath", "cwd"];
const BRANCHES: &[&str] = &["branch", "branchName", "gitBranch"];
const HOLDERS: &[&str] = &["workspace", "project", "session", "git"];

/// The first of `names` that is written in the document itself or in one of its `HOLDERS`.
fn written(v: &Value, names: &[&str]) -> Option<String> {
    let holders = std::iter::once(v).chain(HOLDERS.iter().map(|h| &v[*h]));
    let mut found = holders.flat_map(|h| names.iter().filter_map(|n| h[*n].as_str()));
    found.find(|s| !s.trim().is_empty()).map(str::to_owned)
}

fn session(id: &str, v: &Value, home: Option<&Root>, report: &mut SourceReport) -> Option<ImportedSession> {
    let is_read = |k: &str| {
        ["history", "notification"].contains(&k)
            || [PLACES, BRANCHES, HOLDERS].iter().any(|names| names.contains(&k))
    };
    for key in v.as_object()?.keys().filter(|k| !is_read(k)) {
        report.ignored(&format!("document.{key}"));
    }
    let mut b = Builder::default();
    let (mut agent, mut model) = (String::new(), None);
    for h in v["history"].as_array()? {
        let at = time_ms(&h["timestamp"]);
        if let Some(a) = h["author"]["agentType"].as_str().or(h["inputConfig"]["agentType"].as_str()) {
            agent = a.into();
        }
        let named = [&h["author"]["model"]["id"], &h["modelInfo"]["modelId"], &h["inputConfig"]["modelId"]];
        if let Some(m) = named.iter().find_map(|m| m.as_str()).filter(|m| !m.is_empty()) {
            model = Some(m.to_owned());
        }
        let items = || h["items"].as_array().into_iter().flatten();
        if h["role"] == "user" {
            let text = |i: &Value| match i["type"].as_str() {
                Some("file" | "image") => format!("[file: {}]", text_of(&i["fileName"])),
                _ => text_of(i),
            };
            let said: Vec<_> = items().map(text).filter(|t| !t.is_empty()).collect();
            b.user(&said.join("\n"), h["id"].as_str(), at);
        } else {
            items().for_each(|i| item(&mut b, i, at));
            for d in h["fileDiff"].as_array().into_iter().flatten() {
                b.tool(None, "edit", &serde_json::json!({ "changes": [d] }), at);
            }
            if let Some(m) = &model {
                b.model(m);
            }
        }
    }
    if b.is_empty() {
        return None;
    }
    let shown = &v["notification"]["presentation"];
    let field = |k: &str| shown[k].as_str().map(str::to_owned);
    // A worktree of its own, unless several repositories have one of that name.
    let worktree = || {
        let home = home?;
        let repositories = home.dirs(&home.dir().join("repos"));
        let mut found = repositories.iter().map(|r| r.join("worktrees").join(id)).filter(|w| home.is_dir(w));
        found.next().filter(|_| found.next().is_none()).map(|w| w.display().to_string())
    };
    let project_path =
        written(v, PLACES).filter(|p| p.starts_with('/') || p.get(1..3) == Some(":\\")).or_else(worktree);
    let branch = written(v, BRANCHES);
    let mut warnings = vec![];
    if project_path.is_none() {
        warnings.push(
            "Lody does not say in a readable form where this session worked; choose a project directory for it"
                .into(),
        );
    }
    if branch.is_none() {
        warnings.push("Lody does not say in a readable form on which branch this session worked".into());
    }
    Some(b.finish(
        SourceApp::Lody,
        Meta {
            external_id: id.into(),
            project_path,
            branch,
            project_name: field("projectName"),
            title: field("conversationTitle"),
            agent,
            model,
            warnings,
            ..Meta::default()
        },
    ))
}
