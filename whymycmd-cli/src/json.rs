//! Stable, versioned JSON envelope.
//!
//! All commands serialize to this envelope. The `result` member is always an
//! `whymycmd-app` (or core) `Serialize` result type with its original
//! camelCase keys; the CLI never renames or invents result fields. Keys of the
//! envelope itself are English and fixed by [`ENVELOPE_VERSION`].
//!
//! See `JSON_SCHEMA.md` in this crate for the full description.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use whymycmd_core::{Error, Language};

pub const ENVELOPE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody {
    /// Core exit code: 0 ok, 2 elevation, 3 disabled source, 4 bad input, 1 other.
    pub code: i32,
    /// Stable English kind, safe for machines to branch on.
    pub kind: String,
    /// English diagnostic from the core error.
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope<T> {
    pub schema_version: u32,
    /// Stable command identifier, e.g. `sources.enable`.
    pub command: String,
    /// Output language tag: `en` or `tr`.
    pub language: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    /// Extra typed view data (for example filtered live events for `watch`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<Value>,
    /// Partial-read notes copied from the typed result.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub warnings: Vec<String>,
}

impl<T> Envelope<T> {
    pub fn success(
        command: impl Into<String>,
        lang: Language,
        result: T,
        warnings: Vec<String>,
    ) -> Self {
        Self {
            schema_version: ENVELOPE_VERSION,
            command: command.into(),
            language: lang.as_str().into(),
            ok: true,
            result: Some(result),
            error: None,
            view: None,
            warnings,
        }
    }

    pub fn failure(
        command: impl Into<String>,
        lang: Language,
        error: &Error,
        warnings: Vec<String>,
    ) -> Self {
        Self {
            schema_version: ENVELOPE_VERSION,
            command: command.into(),
            language: lang.as_str().into(),
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code: error.exit_code(),
                kind: error_kind(error).into(),
                message: error.to_string(),
            }),
            view: None,
            warnings,
        }
    }

    pub fn with_view(mut self, view: Value) -> Self {
        self.view = Some(view);
        self
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error>
    where
        T: Serialize,
    {
        serde_json::to_string(self)
    }
}

pub fn error_kind(error: &Error) -> &'static str {
    match error {
        Error::Io(_) => "io",
        Error::Sql(_) => "sql",
        Error::Json(_) => "json",
        Error::Windows(_) => "windows",
        Error::Config(_) => "config",
        Error::Elevated => "elevated",
        Error::SourceDisabled(_) => "sourceDisabled",
        Error::NotFound => "notFound",
        Error::InvalidInput(_) => "invalidInput",
        Error::Timeout => "timeout",
        Error::Partial(_) => "partial",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_app::KillResult;

    #[test]
    fn success_envelope_is_stable() {
        let result = KillResult {
            pid: 42,
            tree: true,
            terminated: vec![42, 43],
            skipped: vec![44],
            elevated_required: false,
        };
        let json = Envelope::success("kill", Language::En, result, vec![])
            .to_json()
            .unwrap();
        assert_eq!(
            json,
            "{\"schemaVersion\":1,\"command\":\"kill\",\"language\":\"en\",\"ok\":true,\"result\":{\"pid\":42,\"tree\":true,\"terminated\":[42,43],\"skipped\":[44],\"elevatedRequired\":false}}"
        );
    }

    #[test]
    fn failure_envelope_uses_core_exit_code() {
        let error = Error::InvalidInput("bad span".into());
        let env: Envelope<KillResult> = Envelope::failure("kill", Language::Tr, &error, vec![]);
        let json = env.to_json().unwrap();
        assert_eq!(
            json,
            "{\"schemaVersion\":1,\"command\":\"kill\",\"language\":\"tr\",\"ok\":false,\"error\":{\"code\":4,\"kind\":\"invalidInput\",\"message\":\"invalid input: bad span\"}}"
        );
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["error"]["code"], 4);
        assert!(parsed.get("result").is_none());
    }

    #[test]
    fn warnings_and_view_have_fixed_keys() {
        let env = Envelope::success("doctor", Language::En, 1u8, vec!["note".into()])
            .with_view(serde_json::json!({"matched": 2}));
        let value: Value = serde_json::from_str(&env.to_json().unwrap()).unwrap();
        assert_eq!(value["schemaVersion"], 1);
        assert_eq!(value["warnings"][0], "note");
        assert_eq!(value["view"]["matched"], 2);
        assert_eq!(value["result"], 1);
    }
}
