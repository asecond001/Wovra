//! Lody: a Loro document for every session, in `loro-repo/<workspace>/repo.sqlite3`. What it
//! keeps about projects is in a format of its own that is not read here, so the directory of a
//! session is found by its worktree, if that still exists.
//!
//! Databases and exported files with tables of sessions and messages are read as well.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    build::{Builder, Meta, safe_id, text_of},
    cindy::read_file,
    source::{database, dirs, files, is_database, time_ms},
    tables::item,
};
use loro::LoroDoc;
use rusqlite::Connection;
use serde_json::Value;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
};

const MAX_DOCUMENT: i64 = 256 * 1024 * 1024;

pub fn read(
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    let mut found = 0;
    let mut one = |file: &Path, chosen: bool, home: &Path, report: &mut SourceReport| {
        let documents = !file.extension().is_some_and(|e| e == "json")
            && match database(file) {
                Ok(db) => match read_documents(&db.conn, home, wanted, report, each) {
                    Ok(is_repo) => is_repo,
                    Err(e) => {
                        report.warn(format!("{}: {e}", file.display()));
                        true
                    }
                },
                Err(e) => {
                    report.warn(format!("{}: {e}", file.display()));
                    true
                }
            };
        if !documents {
            read_file(SourceApp::Lody, file, chosen, wanted, report, each);
        }
    };
    if root.is_file() {
        // `<home>/loro-repo/<workspace>/repo.sqlite3`
        let home = root.ancestors().nth(3).unwrap_or(root);
        return one(root, true, home, report);
    }
    let homes: Vec<PathBuf> =
        [root.to_owned(), root.join(".lody")].into_iter().filter(|p| p.is_dir()).collect();
    for home in homes {
        for file in files(&home.join("loro-repo"), 2, &is_database) {
            found += 1;
            one(&file, false, &home, report);
        }
        // Its own stores and exports. What the browser in it keeps is none of these.
        let is_store = |n: &str| {
            let n = n.to_ascii_lowercase();
            let ours = ["lody", "sessions", "history", "export", "store", "data", "repo"];
            (is_database(&n) || n.ends_with(".json")) && ours.iter().any(|w| n.starts_with(w))
        };
        for file in files(&home, 0, &is_store) {
            found += 1;
            one(&file, false, &home, report);
        }
    }
    if found == 0 {
        report.warn(format!("{}: no conversations here", root.display()));
    }
}

/// Reads a repository of documents. `Ok(false)` if the database is something else.
fn read_documents(
    conn: &Connection,
    home: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) -> rusqlite::Result<bool> {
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
        ("repos/*/worktrees/<session>", "project_path"),
    ]);
    report.field_mapping.missing.insert("sessions: branch".into());
    let mut stmt = conn.prepare(
        "SELECT doc_id FROM docs WHERE doc_id LIKE 'session-%'
         UNION SELECT doc_id FROM doc_updates WHERE doc_id LIKE 'session-%' ORDER BY 1",
    )?;
    let ids: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for doc_id in ids {
        let id = doc_id.trim_start_matches("session-");
        if wanted.excludes(&safe_id(id)) {
            continue;
        }
        match document(conn, &doc_id) {
            Ok(v) => match session(id, &v, home, report) {
                Some(s) => each(s),
                None => report.ignored("session: empty"),
            },
            Err(e) => report.warn(format!("session {}: {e}; it is skipped", safe_id(id))),
        }
    }
    Ok(true)
}

fn document(conn: &Connection, doc_id: &str) -> Result<Value, String> {
    let blobs = |sql: &str| -> rusqlite::Result<Vec<Vec<u8>>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params![doc_id, MAX_DOCUMENT], |r| r.get(0))?;
        rows.collect()
    };
    let mut all = blobs("SELECT snapshot FROM docs WHERE doc_id = ?1 AND length(snapshot) <= ?2")
        .map_err(|e| e.to_string())?;
    all.extend(
        blobs(
            "SELECT update_data FROM doc_updates WHERE doc_id = ?1 AND length(update_data) <= ?2 ORDER BY id",
        )
        .map_err(|e| e.to_string())?,
    );
    // A damaged document must not take the whole import down, whatever it does to its reader.
    catch_unwind(AssertUnwindSafe(|| {
        let doc = LoroDoc::new();
        let mut read = 0;
        for blob in &all {
            read += usize::from(doc.import(blob).is_ok());
        }
        if read == 0 {
            return Err("its document is damaged".to_owned());
        }
        serde_json::to_value(doc.get_deep_value()).map_err(|e| e.to_string())
    }))
    .unwrap_or_else(|_| Err("its document is damaged".into()))
}

fn session(id: &str, v: &Value, home: &Path, report: &mut SourceReport) -> Option<ImportedSession> {
    for key in v.as_object()?.keys().filter(|k| *k != "history" && *k != "notification") {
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
    let worktree =
        dirs(&home.join("repos")).iter().map(|r| r.join("worktrees").join(id)).find(|w| w.is_dir());
    let mut warnings = vec![];
    if worktree.is_none() {
        warnings.push(
            "Lody does not say in a readable form where this session worked; choose its project".into(),
        );
    }
    Some(b.finish(
        SourceApp::Lody,
        Meta {
            external_id: id.into(),
            project_path: worktree.map(|w| w.display().to_string()),
            project_name: field("projectName"),
            title: field("conversationTitle"),
            agent,
            model,
            warnings,
            ..Meta::default()
        },
    ))
}
