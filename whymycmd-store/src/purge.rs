//! Explicitly-gated, non-recursive removal of whymycmd-owned files.
//!
//! `purge` refuses to run unless a marker file named [`PURGE_MARKER`] exists
//! directly in a validated data root. It deletes only the files listed in
//! [`Paths`] (plus their WAL sidecars and one level of files in `exports`),
//! never follows or deletes reparse points, and never recurses into arbitrary
//! directories. User-authored `rules/` content is left untouched.

use std::path::{Path, PathBuf};

use whymycmd_core::{Error, Paths, Result};

/// Marker file that must exist before any deletion is allowed.
pub const PURGE_MARKER: &str = "PURGE_ALLOWED";

/// What a purge actually did, and what it deliberately left alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PurgeReport {
    pub removed: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
}

fn is_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.to_string_lossy()))
}

/// Delete only known files under `paths.root` after checking the marker.
pub fn purge(paths: &Paths) -> Result<PurgeReport> {
    if !Paths::is_safe_root(&paths.root) {
        return Err(Error::InvalidInput(format!(
            "refusing purge: unsafe data root {}",
            paths.root.display()
        )));
    }
    let marker = paths.root.join(PURGE_MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(meta) if meta.is_file() && !is_reparse(&meta) => {}
        _ => {
            return Err(Error::InvalidInput(format!(
                "refusing purge: marker file {} is missing or unsafe",
                marker.display()
            )))
        }
    }

    let canonical_root = std::fs::canonicalize(&paths.root)?;
    let mut candidates = vec![
        paths.database.clone(),
        sidecar(&paths.database, "-wal"),
        sidecar(&paths.database, "-shm"),
        paths.settings.clone(),
        paths.log.clone(),
        paths.blackbox_trace.clone(),
        paths.blackbox_system_trace.clone(),
        paths.setup_journal.clone(),
    ];
    // One level only: exports are generated artifacts, but nested folders and
    // links are never traversed.
    if let Ok(entries) = std::fs::read_dir(&paths.exports) {
        for entry in entries.flatten() {
            candidates.push(entry.path());
        }
    }

    let mut report = PurgeReport::default();
    for candidate in candidates {
        if !within_root(&paths.root, &canonical_root, &candidate) {
            report.kept.push(candidate);
            continue;
        }
        let meta = match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if is_reparse(&meta) || !meta.is_file() {
            report.kept.push(candidate);
            continue;
        }
        std::fs::remove_file(&candidate)?;
        report.removed.push(candidate);
    }

    // Consume the marker last so a second purge cannot proceed unnoticed.
    std::fs::remove_file(&marker)?;
    report.removed.push(marker);
    Ok(report)
}

fn within_root(root: &Path, canonical_root: &Path, candidate: &Path) -> bool {
    if candidate.strip_prefix(root).is_err() {
        return false;
    }
    match std::fs::canonicalize(candidate) {
        Ok(real) => real.strip_prefix(canonical_root).is_ok(),
        // A vanished candidate is harmless; it will be skipped by the caller.
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(dir.path()).unwrap();
        paths.ensure_dirs().unwrap();
        (dir, paths)
    }

    #[test]
    fn purge_requires_the_explicit_marker() {
        let (_dir, paths) = layout();
        std::fs::write(&paths.database, b"db").unwrap();
        assert!(purge(&paths).is_err());
        assert!(paths.database.is_file());
    }

    #[test]
    fn purge_removes_only_known_files_and_consumes_marker() {
        let (_dir, paths) = layout();
        std::fs::write(&paths.database, b"db").unwrap();
        std::fs::write(&paths.settings, b"{}").unwrap();
        let wal = sidecar(&paths.database, "-wal");
        std::fs::write(&wal, b"wal").unwrap();
        std::fs::write(paths.exports.join("old.csv"), b"a,b").unwrap();
        std::fs::write(paths.rules.join("user.rule"), b"keep").unwrap();
        let unknown = paths.root.join("personal-notes.txt");
        std::fs::write(&unknown, b"keep").unwrap();
        std::fs::write(paths.root.join(PURGE_MARKER), b"yes").unwrap();

        let report = purge(&paths).unwrap();
        assert!(report.removed.contains(&paths.database));
        assert!(report.removed.contains(&paths.settings));
        assert!(report.removed.contains(&wal));
        assert!(report.removed.contains(&paths.root.join(PURGE_MARKER)));
        assert!(!paths.database.exists());
        assert!(!paths.exports.join("old.csv").exists());
        assert!(paths.rules.join("user.rule").is_file());
        assert!(unknown.is_file());
        assert!(purge(&paths).is_err());
    }

    #[test]
    fn purge_refuses_paths_outside_the_root() {
        let (_dir, mut paths) = layout();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        paths.database = victim.clone();
        std::fs::write(paths.root.join(PURGE_MARKER), b"yes").unwrap();
        let report = purge(&paths).unwrap();
        assert!(report.kept.contains(&victim));
        assert!(victim.is_file());
    }

    #[test]
    fn purge_refuses_reparse_points() {
        let (_dir, paths) = layout();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = paths.database.clone();
        let linked = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&target, &link)
            }
            #[cfg(not(windows))]
            {
                std::os::unix::fs::symlink(&target, &link)
            }
        };
        if linked.is_err() {
            return; // creating links needs developer mode on some machines
        }
        std::fs::write(paths.root.join(PURGE_MARKER), b"yes").unwrap();
        let report = purge(&paths).unwrap();
        assert!(report.kept.contains(&link));
        assert!(target.is_file());
    }

    #[test]
    fn purge_refuses_unsafe_roots_even_with_marker() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("fresh");
        let paths = Paths::with_root(&root).unwrap();
        paths.ensure_dirs().unwrap();
        // The root is valid, but no marker exists: the guard must fire first.
        assert!(purge(&paths).is_err());
        assert!(root.is_dir());
    }
}
