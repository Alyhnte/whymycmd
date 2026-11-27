//! User settings and their documented defaults.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Language {
    En,
    Tr,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Tr => "tr",
        }
    }

    /// Parse an `en`/`tr` language tag.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "en" => Some(Self::En),
            "tr" => Some(Self::Tr),
            _ => None,
        }
    }
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Defaults: 30-day retention, 256 MB database, notifications on, 64 MB black box.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub language: Option<Language>,
    pub retention_days: u32,
    pub max_db_mb: u32,
    pub notifications: bool,
    pub blackbox_size_mb: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: None,
            retention_days: 30,
            max_db_mb: 256,
            notifications: true,
            blackbox_size_mb: 64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_defaults() {
        let s = Settings::default();
        assert_eq!(s.language, None);
        assert_eq!(s.retention_days, 30);
        assert_eq!(s.max_db_mb, 256);
        assert!(s.notifications);
        assert_eq!(s.blackbox_size_mb, 64);
    }

    #[test]
    fn serde_defaults_when_fields_missing() {
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, Settings::default());
        let partial: Settings = serde_json::from_str("{\"notifications\":false}").unwrap();
        assert!(!partial.notifications);
        assert_eq!(partial.retention_days, 30);
    }

    #[test]
    fn camel_case_round_trip() {
        let s = Settings {
            language: Some(Language::Tr),
            retention_days: 7,
            max_db_mb: 512,
            notifications: false,
            blackbox_size_mb: 128,
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"language\":\"tr\""));
        assert!(json.contains("\"retentionDays\":7"));
        assert!(json.contains("\"maxDbMb\":512"));
        assert!(json.contains("\"blackboxSizeMb\":128"));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), s);
    }

    #[test]
    fn language_tags() {
        assert_eq!(Language::from_str("tr"), Some(Language::Tr));
        assert_eq!(Language::from_str("EN"), Some(Language::En));
        assert_eq!(Language::from_str("de"), None);
        assert_eq!(Language::Tr.to_string(), "tr");
    }
}
