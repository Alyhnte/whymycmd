//! Health checks and capture-coverage accounting.

use crate::Ms;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckState {
    Ok,
    Degraded,
    Missing,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WatchKind {
    Window,
    Service,
    BlackBox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportFormat {
    Csv,
    Jsonl,
    Report,
    Markdown,
    Ecs,
    JsonLd,
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Report => "report",
            Self::Markdown => "markdown",
            Self::Ecs => "ecs",
            Self::JsonLd => "jsonLd",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Jsonl | Self::Ecs | Self::JsonLd => "json",
            Self::Report | Self::Markdown => "md",
            Self::Csv => "csv",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub state: CheckState,
    pub detail: String,
}

impl DoctorCheck {
    pub fn new(name: impl Into<String>, state: CheckState, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            state,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageSpan {
    pub kind: WatchKind,
    pub started: Ms,
    pub ended: Ms,
}

impl CoverageSpan {
    pub fn new(kind: WatchKind, started: Ms, ended: Ms) -> Self {
        Self {
            kind,
            started,
            ended,
        }
    }

    /// Non-negative span length in milliseconds.
    pub fn duration_ms(&self) -> i64 {
        (self.ended - self.started).max(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerSpan {
    pub started: Ms,
    pub ended: Ms,
}

impl PowerSpan {
    pub fn duration_ms(&self) -> i64 {
        (self.ended - self.started).max(0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub spans: Vec<CoverageSpan>,
    pub watched_ms: i64,
    pub machine_up_ms: i64,
    pub share: f64,
    pub blind_while_up: Vec<CoverageSpan>,
    pub blind_while_off: Vec<CoverageSpan>,
    /// Sources whose log continuity could not be proven.
    pub uncertain: Vec<String>,
}

impl CoverageReport {
    /// Sum spans, subtract machine-off time from the share, and keep blind spots explicit.
    pub fn build(
        spans: Vec<CoverageSpan>,
        machine_up_ms: i64,
        blind_while_up: Vec<CoverageSpan>,
        blind_while_off: Vec<CoverageSpan>,
        uncertain: Vec<String>,
    ) -> Self {
        let watched_ms: i64 = spans.iter().map(CoverageSpan::duration_ms).sum();
        let machine_up_ms = machine_up_ms.max(0);
        let share = if machine_up_ms > 0 {
            (watched_ms as f64 / machine_up_ms as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            spans,
            watched_ms,
            machine_up_ms,
            share,
            blind_while_up,
            blind_while_off,
            uncertain,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_share_and_blind_spots() {
        let spans = vec![
            CoverageSpan::new(WatchKind::Window, 0, 300),
            CoverageSpan::new(WatchKind::Service, 300, 500),
            CoverageSpan::new(WatchKind::BlackBox, 600, 550),
        ];
        let report = CoverageReport::build(
            spans,
            1000,
            vec![CoverageSpan::new(WatchKind::Window, 500, 600)],
            vec![],
            vec!["blackBox gap".into()],
        );
        assert_eq!(report.watched_ms, 500);
        assert_eq!(report.share, 0.5);
        assert_eq!(report.blind_while_up.len(), 1);
        assert_eq!(report.uncertain, vec!["blackBox gap".to_string()]);
    }

    #[test]
    fn zero_uptime_has_zero_share() {
        let report = CoverageReport::build(vec![], 0, vec![], vec![], vec![]);
        assert_eq!(report.share, 0.0);
        assert_eq!(report.watched_ms, 0);
    }

    #[test]
    fn export_format_spellings() {
        assert_eq!(ExportFormat::JsonLd.as_str(), "jsonLd");
        assert_eq!(ExportFormat::Ecs.extension(), "json");
        assert_eq!(ExportFormat::Markdown.extension(), "md");
        assert_eq!(
            serde_json::to_string(&ExportFormat::Jsonl).unwrap(),
            "\"jsonl\""
        );
    }

    #[test]
    fn doctor_check_shape() {
        let check = DoctorCheck::new("etw", CheckState::Degraded, "provider busy");
        let json = serde_json::to_string(&check).unwrap();
        assert!(json.contains("\"state\":\"degraded\""));
        assert_eq!(serde_json::from_str::<DoctorCheck>(&json).unwrap(), check);
    }
}
