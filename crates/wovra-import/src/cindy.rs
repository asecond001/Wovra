//! Cindy: `cindy-<account>.db` in its data directory, or an exported file. Next to it are the
//! files of its engines, plugins and logins; none of those is opened.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    source::{database, files, is_database, json},
    tables::{read_database, read_export},
};
use std::path::Path;

pub fn read(
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    if root.is_dir() {
        // Other databases there are locks and caches.
        for file in files(root, 0, &|n| n.starts_with("cindy") && is_database(n)) {
            read_file(SourceApp::Cindy, &file, false, wanted, report, each);
        }
    } else {
        read_file(SourceApp::Cindy, root, true, wanted, report, each);
    }
}

/// Reads a database or an exported file. `chosen`: the user named this very file.
pub fn read_file(
    app: SourceApp,
    file: &Path,
    chosen: bool,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let found = if name.ends_with(".json") {
        json(file).map(|v| read_export(app, &v, wanted, report, each)).map_err(|e| e.to_string())
    } else {
        database(file)
            .and_then(|db| read_database(app, &db.conn, wanted, report, each).map_err(|e| e.to_string()))
    };
    match found {
        Ok(true) => {}
        Ok(false) if chosen => report.warn(format!("{name}: no conversations of a known format in it")),
        Ok(false) => {}
        Err(e) => report.warn(format!("{name}: {e}")),
    }
}
