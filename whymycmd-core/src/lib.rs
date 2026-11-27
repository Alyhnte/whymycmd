#![forbid(unsafe_code)]
//! Shared contracts for every `whymycmd` crate.
//!
//! This crate deliberately depends only on `serde`, `serde_json` and `thiserror`
//! so it can be compiled and tested in isolation on any platform. Windows-specific
//! work belongs in the lane crates.
//!
//! Times are Unix **milliseconds** ([`Ms`]). Public data types are camelCase in JSON.

pub mod coverage;
pub mod event;
pub mod evidence;
pub mod filter;
pub mod paths;
pub mod ports;
pub mod settings;
pub mod time;

pub use coverage::{
    CheckState, CoverageReport, CoverageSpan, DoctorCheck, ExportFormat, PowerSpan, WatchKind,
};
pub use event::{
    AmCacheEntry, AncestorLink, DecodedCommand, ExecutionHistory, HistoryEntry, LaunchAttribution,
    LaunchKind, NetworkTouch, ProcEvent, RiskAssessment, RiskFactor, RuleAction, TraitKind,
    Verdict, WindowVisibility,
};
pub use evidence::{
    Confidence, EvidenceKind, EvidenceSet, FieldEvidence, SignatureInfo, SignatureStatus,
};
pub use filter::EventFilter;
pub use paths::Paths;
pub use ports::{EventSink, ProcessSource, SettingsStore, StopFlag};
pub use settings::{Language, Settings};

/// Unix time in milliseconds.
pub type Ms = i64;

/// The one error type shared by all crates.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("database failure: {0}")]
    Sql(String),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Windows API failure: {0}")]
    Windows(String),
    #[error("configuration failure: {0}")]
    Config(String),
    #[error("elevation required")]
    Elevated,
    #[error("required source disabled: {0}")]
    SourceDisabled(String),
    #[error("no match")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("operation timed out")]
    Timeout,
    /// A partial read is data, not a failure: record it in `ProcEvent.partial`.
    #[error("partial result: {0}")]
    Partial(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Process exit code for this failure (0/2/3/4/1 per the shared contract).
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Elevated => 2,
            Error::SourceDisabled(_) => 3,
            Error::NotFound | Error::InvalidInput(_) => 4,
            _ => 1,
        }
    }
}

/// Exit code for a command result: 0 on success, otherwise the error's code.
pub fn exit_code_for<T>(result: &Result<T>) -> i32 {
    match result {
        Ok(_) => 0,
        Err(err) => err.exit_code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_exit_codes() {
        assert_eq!(Error::Elevated.exit_code(), 2);
        assert_eq!(Error::SourceDisabled("etw".into()).exit_code(), 3);
        assert_eq!(Error::NotFound.exit_code(), 4);
        assert_eq!(Error::InvalidInput("bad".into()).exit_code(), 4);
        assert_eq!(Error::Io(std::io::Error::other("x")).exit_code(), 1);
        assert_eq!(Error::Sql("x".into()).exit_code(), 1);
        assert_eq!(
            Error::Json(serde_json::from_str::<i32>("x").unwrap_err()).exit_code(),
            1
        );
        assert_eq!(Error::Windows("x".into()).exit_code(), 1);
        assert_eq!(Error::Config("x".into()).exit_code(), 1);
        assert_eq!(Error::Timeout.exit_code(), 1);
        assert_eq!(Error::Partial("x".into()).exit_code(), 1);
    }

    #[test]
    fn result_exit_codes() {
        let ok: Result<u8> = Ok(1);
        let err: Result<u8> = Err(Error::NotFound);
        assert_eq!(exit_code_for(&ok), 0);
        assert_eq!(exit_code_for(&err), 4);
    }
}
