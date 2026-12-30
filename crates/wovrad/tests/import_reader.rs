//! The daemon as the process that unpacks documents of Lody.

use loro::{LoroDoc, LoroMap};
use std::{fs, process::Command};
use wovra_import::{
    DocumentReader, HostEnv, Limits, READ_DOCUMENT, Selection, SourceApp, SourceRequest, read,
};

const MB: usize = 1024 * 1024;

#[test]
fn the_daemon_unpacks_documents_within_its_limits_and_goes_away() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("loro-repo/ws");
    fs::create_dir_all(&dir).unwrap();
    let conn = rusqlite::Connection::open(dir.join("repo.sqlite3")).unwrap();
    conn.execute_batch(
        "CREATE TABLE docs (doc_id TEXT, snapshot BLOB);
         CREATE TABLE doc_updates (id INTEGER PRIMARY KEY, doc_id TEXT, update_data BLOB);",
    )
    .unwrap();
    for (id, size) in [("session-a", 1), ("session-bomb", 200 * MB), ("session-z", 1)] {
        let doc = LoroDoc::new();
        let message = doc.get_list("history").push_container(LoroMap::new()).unwrap();
        message.insert("role", "user").unwrap();
        let items = message.insert_container("items", loro::LoroList::new()).unwrap();
        let item = items.push_container(LoroMap::new()).unwrap();
        item.insert("type", "text").unwrap();
        item.insert("text", "x".repeat(size)).unwrap();
        let snapshot = doc.export(loro::ExportMode::Snapshot).unwrap();
        assert!(snapshot.len() < 2 * MB);
        conn.execute("INSERT INTO docs VALUES (?1, ?2)", rusqlite::params![id, snapshot]).unwrap();
    }
    let reader =
        DocumentReader { program: env!("CARGO_BIN_EXE_wovrad").into(), args: vec![READ_DOCUMENT.into()] };
    let limits = Limits { document_memory: 100 * MB as u64, ..Limits::default() };
    let env = HostEnv { document_reader: Some(reader), limits, ..HostEnv::default() };
    let request = SourceRequest { app: SourceApp::Lody, path: Some(tmp.path().to_owned()) };
    let mut ids = vec![];
    let report = read(&request, &env, &Selection::everything(), &mut |s| ids.push(s.external_id));
    assert_eq!(ids, ["a", "z"], "{:?}", report.warnings);
    assert!(report.warnings[0].contains("session bomb: its document needs too much memory"), "{report:?}");
    // It says no to anything that is no document, and does not become a daemon.
    let done = Command::new(env!("CARGO_BIN_EXE_wovrad")).arg(READ_DOCUMENT).output().unwrap();
    assert!(done.stdout.starts_with(b"E"), "{done:?}");
}
