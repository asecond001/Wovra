//! Cindy: `cindy-<account>.db` in its data directory, or an exported file. Next to it are the
//! files of its engines, plugins and logins; none of those is opened.

use crate::{
    ImportedSession, Selection, SourceApp, SourceReport,
    source::{Root, is_database},
    tables::{read_database, read_export},
};
use std::path::Path;

pub fn read(
    source: &Root,
    root: &Path,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    if root.is_dir() {
        // Other databases there are locks and caches.
        for file in source.files(root, 0, &|n| n.starts_with("cindy") && is_database(n)) {
            read_file(source, SourceApp::Cindy, &file, false, wanted, report, each);
        }
    } else {
        read_file(source, SourceApp::Cindy, root, true, wanted, report, each);
    }
}

/// Reads a database or an exported file. `chosen`: the user named this very file.
pub fn read_file(
    source: &Root,
    app: SourceApp,
    file: &Path,
    chosen: bool,
    wanted: &Selection,
    report: &mut SourceReport,
    each: &mut dyn FnMut(ImportedSession),
) {
    let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let found = if name.ends_with(".json") {
        source.json(file).map(|v| read_export(app, &v, wanted, report, each)).map_err(|e| e.to_string())
    } else {
        source
            .database(file)
            .and_then(|db| read_database(app, &db, wanted, report, each).map_err(|e| e.to_string()))
    };
    match found {
        Ok(true) => {}
        Ok(false) if chosen => report.warn(format!("{name}: no conversations of a known format in it")),
        Ok(false) => {}
        Err(e) => report.warn(format!("{name}: {e}")),
    }
}
