//! Typed results for every application use case.
//!
//! Nothing here contains a pre-formatted sentence: front ends receive data and
//! own their own EN/TR message tables. All structures use stable camelCase keys.

use serde::{Deserialize, Serialize};
use whymycmd_core::{
    AncestorLink, CheckState, Confidence, DoctorCheck, EvidenceKind, ExecutionHistory,
    ExportFormat, FieldEvidence, Ms, NetworkTouch, ProcEvent, RuleAction, WindowVisibility,
};
use whymycmd_rules::Predicate as WhyPredicate;
use whymycmd_why::AttackTechnique;

/// One rule as exposed to callers (the full rule model is re-exported too).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSummary {
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub action: RuleAction,
    pub predicates: Vec<WhyPredicate>,
    pub note: Option<String>,
}

impl From<&whymycmd_rules::Rule> for RuleSummary {
    fn from(rule: &whymycmd_rules::Rule) -> Self {
        Self {
            name: rule.name.clone(),
            enabled: rule.enabled,
            priority: rule.priority,
            action: rule.action,
            predicates: rule.predicates.clone(),
            note: rule.note.clone(),
        }
    }
}

/// Outcome of evaluating the armed rule set for one enriched event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDecision {
    pub rule: String,
    pub action: RuleAction,
    /// True for actions that a front end must send through the elevated path.
    pub elevated_required: bool,
}

impl From<&whymycmd_rules::Rule> for RuleDecision {
    fn from(rule: &whymycmd_rules::Rule) -> Self {
        Self {
            rule: rule.name.clone(),
            action: rule.action,
            elevated_required: matches!(
                rule.action,
                RuleAction::Suspend | RuleAction::Kill | RuleAction::KillTree
            ),
        }
    }
}

/// A request-bound handover package. The envelope and its hash travel through
/// separate authenticated channels; no predictable temp file is ever created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoverPackage {
    pub envelope_hex: String,
    pub hash_hex: String,
    pub context_hex: String,
}

/// What an event sink hands to CLI/GUI subscribers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedEvent {
    pub at: Ms,
    pub event: ProcEvent,
    pub decision: Option<RuleDecision>,
    pub attack: Vec<AttackTechnique>,
}

/// Termination result shared by the port and the typed command result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillOutcome {
    pub terminated: Vec<u32>,
    pub skipped: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRange {
    pub from: Ms,
    pub to: Ms,
}

impl From<(Ms, Ms)> for TimeRange {
    fn from((from, to): (Ms, Ms)) -> Self {
        Self { from, to }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorResult {
    pub checks: Vec<DoctorCheck>,
    pub ok: usize,
    pub degraded: usize,
    pub missing: usize,
    pub unknown: usize,
}

impl DoctorResult {
    pub fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let mut result = Self {
            checks,
            ok: 0,
            degraded: 0,
            missing: 0,
            unknown: 0,
        };
        for check in &result.checks {
            match check.state {
                CheckState::Ok => result.ok += 1,
                CheckState::Degraded => result.degraded += 1,
                CheckState::Missing => result.missing += 1,
                CheckState::Unknown => result.unknown += 1,
            }
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceState {
    pub name: String,
    pub kind: EvidenceKind,
    pub enabled: bool,
    pub state: CheckState,
    pub detail: String,
    pub lossless: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcesResult {
    pub sources: Vec<SourceState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcesChange {
    pub name: String,
    pub kind: EvidenceKind,
    pub enabled: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxSessionState {
    pub name: String,
    pub running: bool,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxStatusResult {
    pub enabled: bool,
    pub sessions: Vec<BlackBoxSessionState>,
    pub retained: Option<TimeRange>,
    pub detail: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxChange {
    pub enabled: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxReadResult {
    pub events: Vec<ProcEvent>,
    pub count: usize,
    pub unmatched_stops: usize,
    pub partial: Vec<String>,
}

/// Which layer answered a `why` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WhySource {
    Store,
    LiveSnapshot,
    Forensic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhyAnswer {
    pub source: WhySource,
    pub pid: u32,
    pub image_name: String,
    pub event: ProcEvent,
    pub confidence: Confidence,
    pub evidence: Vec<FieldEvidence>,
    pub chain: Vec<AncestorLink>,
    pub history: ExecutionHistory,
    pub network: Vec<NetworkTouch>,
    /// True when the event was rebuilt from a snapshot or retroactive logs
    /// instead of being observed by the live capture pipeline.
    pub reconstructed: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhyResult {
    pub answers: Vec<WhyAnswer>,
    pub partial: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineResult {
    pub events: Vec<ProcEvent>,
    pub count: usize,
    pub from: Option<Ms>,
    pub to: Option<Ms>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListResult {
    pub events: Vec<ProcEvent>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchResult {
    pub started: Ms,
    pub ended: Ms,
    pub events: usize,
    pub source: EvidenceKind,
    pub lossless: bool,
    pub stopped_by_flag: bool,
    pub partial: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapRequest {
    pub name: String,
    pub image: String,
    pub action: RuleAction,
    pub duration_ms: u64,
    pub window: WindowVisibility,
}

impl Default for TrapRequest {
    fn default() -> Self {
        Self {
            name: String::new(),
            image: String::new(),
            action: RuleAction::Notify,
            duration_ms: 30_000,
            window: WindowVisibility::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapResult {
    pub name: String,
    pub action: RuleAction,
    pub deadline: Ms,
    pub armed: bool,
    pub expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeResult {
    pub pid: u32,
    pub chain: Vec<AncestorLink>,
    pub descendants: Vec<u32>,
    pub reconstructed: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillResult {
    pub pid: u32,
    pub tree: bool,
    pub terminated: Vec<u32>,
    pub skipped: Vec<u32>,
    pub elevated_required: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesResult {
    pub name: String,
    pub schema_version: u32,
    pub rules: Vec<RuleSummary>,
    pub enforcement_enabled: bool,
    pub untrusted: Vec<String>,
    pub partial: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMutation {
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub handover: HandoverPackage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleHit {
    pub rule_name: String,
    pub action: RuleAction,
    pub count: usize,
    pub guard_blocked: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestResult {
    pub tested: usize,
    pub hits: Vec<RuleHit>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageResult {
    pub spans: Vec<whymycmd_core::CoverageSpan>,
    pub watched_ms: i64,
    pub machine_up_ms: i64,
    pub machine_off_ms: i64,
    pub share: f64,
    pub blind_while_up: Vec<whymycmd_core::CoverageSpan>,
    pub blind_while_off: Vec<whymycmd_core::CoverageSpan>,
    pub uncertain: Vec<String>,
    pub forensic_uncertain: Vec<String>,
    pub black_box: Option<TimeRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub format: String,
    pub path: Option<String>,
    pub bytes: u64,
    pub events: usize,
    pub schema_version: u32,
    pub harvested: bool,
    pub partial: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    pub install_dir: String,
    pub copied: Vec<String>,
    pub shortcut: Option<String>,
    pub path_updated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallResult {
    pub removed_files: Vec<String>,
    pub removed_dirs: Vec<String>,
    pub service_deleted: bool,
    pub path_cleaned: bool,
    pub purged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneResult {
    pub removed: u64,
    pub reclaimed_bytes: u64,
    pub passes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResult {
    pub name: String,
    pub state: CheckState,
    pub running: bool,
    pub binary: Option<String>,
    pub detail: Vec<String>,
}

/// Options of a single export call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    pub filter: whymycmd_core::EventFilter,
    pub format: ExportFormat,
    /// Harvest forensic events into the export first.
    pub include_forensic: bool,
}

impl Default for ExportRequest {
    fn default() -> Self {
        Self {
            filter: whymycmd_core::EventFilter::default(),
            format: ExportFormat::Jsonl,
            include_forensic: false,
        }
    }
}

/// Settings returned by `App::settings` (a typed view of core `Settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsResult {
    pub language: Option<whymycmd_core::Language>,
    pub retention_days: u32,
    pub max_db_mb: u32,
    pub notifications: bool,
    pub blackbox_size_mb: u32,
}

impl From<&whymycmd_core::Settings> for SettingsResult {
    fn from(settings: &whymycmd_core::Settings) -> Self {
        Self {
            language: settings.language,
            retention_days: settings.retention_days,
            max_db_mb: settings.max_db_mb,
            notifications: settings.notifications,
            blackbox_size_mb: settings.blackbox_size_mb,
        }
    }
}
