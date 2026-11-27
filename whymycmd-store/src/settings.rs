//! JSON-backed settings persistence with an atomic write path.
//!
//! The file is replaced with `temp + rename`; a crash can therefore leave an
//! old complete file or the new complete file, never a truncated one. Missing
//! files load as [`Settings::default`].

use std::path::{Path, PathBuf};

use whymycmd_core::{Error, Result, Settings, SettingsStore};

/// Persists [`Settings`] as camelCase JSON at a single known path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSettingsStore {
    path: PathBuf,
}

/// Alternate name for [`FileSettingsStore`].
pub type JsonSettingsStore = FileSettingsStore;

impl FileSettingsStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load settings, returning the documented defaults when the file does
    /// not exist yet. Missing fields inside the JSON also use serde defaults.
    pub fn load_settings(&self) -> Result<Settings> {
        if !self.path.exists() {
            return Ok(Settings::default());
        }
        let text = std::fs::read_to_string(&self.path)?;
        let settings: Settings = serde_json::from_str(&text).map_err(|err| {
            Error::Config(format!(
                "invalid settings file {}: {err}",
                self.path.display()
            ))
        })?;
        Ok(settings)
    }

    /// Write settings atomically via a same-directory temporary file.
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(settings)?;
        let dir = parent.unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(".whymycmd-settings-")
            .suffix(".tmp")
            .tempfile_in(dir)?;
        use std::io::Write;
        temp.write_all(&bytes)?;
        temp.as_file_mut().sync_all()?;
        temp.persist(&self.path)
            .map_err(|err| Error::Io(err.error))?;
        Ok(())
    }

    /// Create the settings file with defaults if it is missing.
    pub fn ensure_default_file(&self) -> Result<Settings> {
        if self.path.exists() {
            return self.load_settings();
        }
        let defaults = Settings::default();
        self.save_settings(&defaults)?;
        Ok(defaults)
    }
}

impl SettingsStore for FileSettingsStore {
    fn load(&self) -> Result<Settings> {
        self.load_settings()
    }

    fn save(&self, settings: &Settings) -> Result<()> {
        self.save_settings(settings)
    }
}

/// Standalone serializer, useful for commands that print settings without
/// touching a file. Stable across releases: camelCase keys, no comments.
pub fn to_json(settings: &Settings) -> Result<String> {
    Ok(serde_json::to_string(settings)?)
}

/// Standalone parser mirroring [`to_json`].
pub fn from_json(text: &str) -> Result<Settings> {
    Ok(serde_json::from_str(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::Language;

    #[test]
    fn missing_file_loads_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSettingsStore::new(dir.path().join("nested").join("settings.json"));
        assert_eq!(store.load().unwrap(), Settings::default());
    }

    #[test]
    fn save_load_roundtrip_and_partial_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let store = FileSettingsStore::new(&path);
        let settings = Settings {
            language: Some(Language::Tr),
            retention_days: 7,
            max_db_mb: 512,
            notifications: false,
            blackbox_size_mb: 128,
        };
        store.save(&settings).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"language\": \"tr\""));
        assert_eq!(store.load().unwrap(), settings);

        std::fs::write(&path, b"{\"notifications\":false}").unwrap();
        let partial = store.load().unwrap();
        assert!(!partial.notifications);
        assert_eq!(partial.retention_days, 30);
    }

    #[test]
    fn atomic_write_replaces_existing_file_without_temp_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let store = FileSettingsStore::new(&path);
        let first = Settings {
            retention_days: 1,
            ..Settings::default()
        };
        store.save(&first).unwrap();
        let mut second = first.clone();
        second.retention_days = 2;
        store.save(&second).unwrap();
        assert_eq!(store.load().unwrap().retention_days, 2);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn malformed_settings_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"{ not json").unwrap();
        let err = FileSettingsStore::new(&path).load().unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn ensure_default_file_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let store = FileSettingsStore::new(&path);
        assert_eq!(store.ensure_default_file().unwrap(), Settings::default());
        assert!(path.is_file());
        assert_eq!(store.ensure_default_file().unwrap(), Settings::default());
        assert_eq!(
            from_json(&to_json(&Settings::default()).unwrap()).unwrap(),
            Settings::default()
        );
    }

    #[test]
    fn settings_store_trait_object() {
        let dir = tempfile::tempdir().unwrap();
        let store: Box<dyn SettingsStore> =
            Box::new(FileSettingsStore::new(dir.path().join("s.json")));
        let mut settings = store.load().unwrap();
        settings.max_db_mb = 1024;
        store.save(&settings).unwrap();
        assert_eq!(store.load().unwrap().max_db_mb, 1024);
    }
}
