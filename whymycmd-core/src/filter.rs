//! A single shared query shape for timeline/list/export commands.

use crate::event::ProcEvent;
use crate::Ms;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EventFilter {
    pub from: Option<Ms>,
    pub to: Option<Ms>,
    pub console_only: bool,
    pub hidden_only: bool,
    pub unsigned_only: bool,
    pub min_risk: Option<u8>,
    pub text: Option<String>,
    /// Rows to return; clamped to 1..=100_000.
    pub limit: usize,
}

impl Default for EventFilter {
    fn default() -> Self {
        Self {
            from: None,
            to: None,
            console_only: false,
            hidden_only: false,
            unsigned_only: false,
            min_risk: None,
            text: None,
            limit: Self::DEFAULT_LIMIT,
        }
    }
}

impl EventFilter {
    pub const MIN_LIMIT: usize = 1;
    pub const MAX_LIMIT: usize = 100_000;
    pub const DEFAULT_LIMIT: usize = 100;

    pub fn clamp_limit(limit: usize) -> usize {
        limit.clamp(Self::MIN_LIMIT, Self::MAX_LIMIT)
    }

    /// Return a copy with the limit clamped to the allowed range.
    pub fn clamped(mut self) -> Self {
        self.limit = Self::clamp_limit(self.limit);
        self
    }

    pub fn normalize(&mut self) {
        self.limit = Self::clamp_limit(self.limit);
    }

    /// Apply every predicate; the `text` term is a case-insensitive substring search.
    pub fn matches(&self, event: &ProcEvent) -> bool {
        if let Some(from) = self.from {
            if event.start_time < from {
                return false;
            }
        }
        if let Some(to) = self.to {
            if event.start_time > to {
                return false;
            }
        }
        if self.console_only && !event.is_console_host() {
            return false;
        }
        if self.hidden_only && event.window != crate::event::WindowVisibility::Hidden {
            return false;
        }
        if self.unsigned_only
            && event.signature.status != crate::evidence::SignatureStatus::Unsigned
        {
            return false;
        }
        if let Some(min) = self.min_risk {
            if event.risk.score < min {
                return false;
            }
        }
        if let Some(needle) = &self.text {
            if !needle.is_empty() && !self.text_matches(event, needle) {
                return false;
            }
        }
        true
    }

    fn text_matches(&self, event: &ProcEvent, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        [
            event.image_name.as_str(),
            event.image_path.as_deref().unwrap_or(""),
            event.command_line.as_deref().unwrap_or(""),
            event.parent_image_name.as_deref().unwrap_or(""),
            event.user_name.as_deref().unwrap_or(""),
        ]
        .iter()
        .any(|field| field.to_ascii_lowercase().contains(&needle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{ProcEvent, RiskAssessment, WindowVisibility};
    use crate::evidence::{Confidence, EvidenceKind, SignatureStatus};

    fn event() -> ProcEvent {
        ProcEvent::builder(7, "cmd.exe", 500)
            .command_line(Some("CMD /c echo hi".to_string()))
            .window(WindowVisibility::Hidden)
            .signature_status(SignatureStatus::Unsigned)
            .source(EvidenceKind::Etw)
            .risk(RiskAssessment::new(45, vec![]))
            .build()
    }

    #[test]
    fn defaults_and_limit_clamping() {
        let filter = EventFilter::default();
        assert_eq!(filter.limit, 100);
        assert!(!filter.console_only);
        assert!(filter.from.is_none());
        assert_eq!(EventFilter::clamp_limit(0), 1);
        assert_eq!(EventFilter::clamp_limit(9_000_000), 100_000);
        assert_eq!(
            EventFilter {
                limit: 0,
                ..Default::default()
            }
            .clamped()
            .limit,
            1
        );
        let mut f = EventFilter {
            limit: 1_000_000,
            ..Default::default()
        };
        f.normalize();
        assert_eq!(f.limit, 100_000);
    }

    #[test]
    fn predicates() {
        let ev = event();
        assert!(EventFilter::default().matches(&ev));
        assert!(EventFilter {
            from: Some(500),
            to: Some(500),
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            from: Some(501),
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            to: Some(499),
            ..Default::default()
        }
        .matches(&ev));
        assert!(EventFilter {
            console_only: true,
            ..Default::default()
        }
        .matches(&ev));
        assert!(EventFilter {
            hidden_only: true,
            ..Default::default()
        }
        .matches(&ev));
        assert!(EventFilter {
            unsigned_only: true,
            ..Default::default()
        }
        .matches(&ev));
        assert!(EventFilter {
            min_risk: Some(45),
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            min_risk: Some(46),
            ..Default::default()
        }
        .matches(&ev));
        assert!(EventFilter {
            text: Some("echo HI".into()),
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            text: Some("nope".into()),
            ..Default::default()
        }
        .matches(&ev));
    }

    #[test]
    fn negative_predicates() {
        let mut ev = event();
        ev.image_name = "notepad.exe".into();
        ev.window = WindowVisibility::Visible;
        ev.signature.status = SignatureStatus::Valid;
        ev.confidence = Confidence::Certain;
        assert!(!EventFilter {
            console_only: true,
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            hidden_only: true,
            ..Default::default()
        }
        .matches(&ev));
        assert!(!EventFilter {
            unsigned_only: true,
            ..Default::default()
        }
        .matches(&ev));
    }

    #[test]
    fn serde_uses_defaults_for_missing_fields() {
        let filter: EventFilter = serde_json::from_str("{\"consoleOnly\":true}").unwrap();
        assert!(filter.console_only);
        assert_eq!(filter.limit, 100);
    }
}
