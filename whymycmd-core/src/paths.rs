//! Validated data-directory layout.
//!
//! Resolution order: `WHYMYCMD_HOME`, then `%ProgramData%\whymycmd`, then
//! `%LOCALAPPDATA%\whymycmd`. A configured home is only accepted when it is a
//! dedicated subdirectory: drive roots, user profile roots, UNC share roots and
//! reparse-point paths are refused. This keeps purge/install code from deleting
//! something the user did not intend.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

pub const HOME_ENV: &str = "WHYMYCMD_HOME";
pub const SUBDIR: &str = "whymycmd";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Paths {
    pub root: PathBuf,
    pub database: PathBuf,
    pub rules: PathBuf,
    pub settings: PathBuf,
    pub log: PathBuf,
    pub exports: PathBuf,
    pub blackbox_trace: PathBuf,
    pub blackbox_system_trace: PathBuf,
    pub setup_journal: PathBuf,
}

impl Paths {
    /// Resolve the data root from the environment.
    pub fn resolve() -> Result<Self> {
        if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
            let root = PathBuf::from(home);
            return Self::with_root(&root)
                .map_err(|err| Error::Config(format!("{HOME_ENV} is unsafe: {err}")));
        }

        for var in ["ProgramData", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                let candidate = PathBuf::from(base).join(SUBDIR);
                if Self::is_safe_root(&candidate) {
                    return Self::with_root(candidate);
                }
            }
        }

        Err(Error::Config(
            "no safe data directory: set WHYMYCMD_HOME to a dedicated subdirectory".to_string(),
        ))
    }

    /// Build the layout from an explicit root, applying the same safety rules.
    pub fn with_root(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        if !Self::is_safe_root(&root) {
            return Err(Error::InvalidInput(format!(
                "unsafe data root: {}",
                root.display()
            )));
        }
        Ok(Self {
            root: root.clone(),
            database: root.join("whymycmd.db"),
            rules: root.join("rules"),
            settings: root.join("settings.json"),
            log: root.join("whymycmd.log"),
            exports: root.join("exports"),
            blackbox_trace: root.join("blackbox.etl"),
            blackbox_system_trace: root.join("blackbox-system.etl"),
            setup_journal: root.join("setup-journal.json"),
        })
    }

    /// Create the directories needed before first use (idempotent).
    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(&self.rules)?;
        std::fs::create_dir_all(&self.exports)?;
        Ok(())
    }

    /// A dedicated, non-root, non-profile, non-reparse directory is safe.
    pub fn is_safe_root(path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return false;
        }

        let mut depth = 0usize;
        let mut unc_root_parts = 0usize;
        let mut is_unc = false;
        for component in path.components() {
            match component {
                Component::Normal(_) => {
                    depth += 1;
                    if is_unc && unc_root_parts < 2 {
                        unc_root_parts += 1;
                    }
                }
                Component::ParentDir => return false,
                Component::CurDir | Component::RootDir => {}
                #[cfg(windows)]
                Component::Prefix(prefix) => {
                    use std::path::Prefix;
                    is_unc = matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..));
                }
                #[cfg(not(windows))]
                Component::Prefix(_) => {}
            }
        }

        // `C:\`, `/`, and `\\server\share` are not dedicated subdirectories.
        if depth == 0 || (is_unc && unc_root_parts <= 2) {
            return false;
        }

        if is_reserved_system_root(path) || is_profile_root(path) {
            return false;
        }

        // Symlinks / junctions anywhere in the chain change what purge would touch.
        let mut cursor = Some(path);
        while let Some(current) = cursor {
            if let Ok(meta) = std::fs::symlink_metadata(current) {
                if is_reparse(&meta) || !meta.is_dir() {
                    return false;
                }
            }
            cursor = current.parent();
        }

        true
    }
}

/// Case-insensitive name of the last normal path component.
fn last_name(path: &Path) -> Option<String> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .next_back()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
}

fn normal_depth(path: &Path) -> usize {
    path.components()
        .filter(|part| matches!(part, Component::Normal(_)))
        .count()
}

fn same_path(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy()
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(b.to_string_lossy().trim_end_matches('\\'))
    } else {
        a == b
    }
}

fn is_reserved_system_root(path: &Path) -> bool {
    if normal_depth(path) != 1 {
        return false;
    }
    matches!(
        last_name(path).as_deref(),
        Some("windows")
            | Some("programdata")
            | Some("program files")
            | Some("program files (x86)")
            | Some("users")
    )
}

fn is_profile_root(path: &Path) -> bool {
    // Explicit profile location (USERPROFILE / HOME / HOMEDRIVE+HOMEPATH).
    for var in ["USERPROFILE", "HOME"] {
        if let Some(value) = std::env::var_os(var) {
            if same_path(path, Path::new(&value)) {
                return true;
            }
        }
    }
    if let (Some(drive), Some(home)) = (
        std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
        std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
    ) {
        let mut profile = PathBuf::from(drive);
        profile.push(Path::new(&home));
        if same_path(path, &profile) {
            return true;
        }
    }

    // Any `<drive>:\Users\<name>` shape, even for an account not in env vars.
    if normal_depth(path) == 2 {
        if let Some(parent) = path.parent() {
            if normal_depth(parent) == 1 && last_name(parent).as_deref() == Some("users") {
                return true;
            }
        }
    }
    false
}

fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_root() -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!("whymycmd-path-test-{}-{n}", std::process::id()))
    }

    #[test]
    fn refuses_roots_and_relative_paths() {
        #[cfg(windows)]
        {
            assert!(!Paths::is_safe_root(r"C:\"));
            assert!(!Paths::is_safe_root(r"C:\Users"));
            assert!(!Paths::is_safe_root(r"C:\Users\someone"));
            assert!(!Paths::is_safe_root(r"C:relative"));
            assert!(!Paths::is_safe_root(r"C:\Windows"));
            assert!(!Paths::is_safe_root(r"\\server\share"));
            assert!(Paths::is_safe_root(r"C:\ProgramData\whymycmd"));
        }
        #[cfg(not(windows))]
        {
            assert!(!Paths::is_safe_root("/"));
            assert!(!Paths::is_safe_root("relative/path"));
            assert!(!Paths::is_safe_root("/users/alice"));
            assert!(Paths::is_safe_root("/var/lib/whymycmd"));
        }
        assert!(!Paths::is_safe_root(""));
        assert!(!Paths::is_safe_root(std::env::temp_dir().join("a/../b")));
        if let Some(profile) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
        {
            assert!(!Paths::is_safe_root(Path::new(&profile)));
        }
    }

    #[test]
    fn layout_uses_the_root() {
        let root = unique_root();
        let paths = Paths::with_root(&root).unwrap();
        assert_eq!(paths.root, root);
        assert_eq!(paths.database, root.join("whymycmd.db"));
        assert_eq!(paths.settings, root.join("settings.json"));
        assert_eq!(paths.rules, root.join("rules"));
        assert_eq!(paths.exports, root.join("exports"));
        assert_eq!(paths.blackbox_trace, root.join("blackbox.etl"));
        assert_eq!(
            paths.blackbox_system_trace,
            root.join("blackbox-system.etl")
        );
        assert_eq!(paths.setup_journal, root.join("setup-journal.json"));
        assert!(Paths::with_root(PathBuf::from("relative")).is_err());
        paths.ensure_dirs().unwrap();
        assert!(paths.root.is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_files_and_reparse_points() {
        let root = unique_root();
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("not-a-dir.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(!Paths::is_safe_root(&file));
        assert!(Paths::with_root(&file).is_err());

        let link = root.join("link");
        let link_result = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_dir(&root, &link)
            }
            #[cfg(not(windows))]
            {
                std::os::unix::fs::symlink(&root, &link)
            }
        };
        if link_result.is_ok() {
            assert!(!Paths::is_safe_root(&link));
            assert!(!Paths::is_safe_root(link.join("nested")));
            let _ = std::fs::remove_dir(&link);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn env_override_is_honoured() {
        let root = unique_root();
        std::fs::create_dir_all(&root).unwrap();
        let previous = std::env::var_os(HOME_ENV);
        std::env::set_var(HOME_ENV, &root);
        let resolved = Paths::resolve();
        match previous {
            Some(value) => std::env::set_var(HOME_ENV, value),
            None => std::env::remove_var(HOME_ENV),
        }
        assert!(resolved.is_ok());
        assert_eq!(resolved.unwrap().root, root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
