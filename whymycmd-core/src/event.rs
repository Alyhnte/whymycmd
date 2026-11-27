//! Process events, attribution, risk and the event builder.

use crate::evidence::{
    Confidence, EvidenceKind, EvidenceSet, FieldEvidence, SignatureInfo, SignatureStatus,
};
use crate::Ms;
use serde::{Deserialize, Serialize};

/// How the window was observed. `Embedded` means hosted by another window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WindowVisibility {
    #[default]
    Unknown,
    Visible,
    Hidden,
    Embedded,
}

/// How the process was launched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LaunchKind {
    #[default]
    Unknown,
    UserShell,
    ScheduledTask,
    RunKey,
    StartupFolder,
    Service,
    WmiSubscription,
    Installer,
    OfficeMacro,
    BrowserOrDownload,
    ImageFileExecutionOptions,
    ActiveSetup,
    LogonScript,
    Terminal,
    DeveloperTool,
    SystemComponent,
    RemoteAccess,
    WinlogonHook,
    ComServer,
}

/// What a rule may do with a matching event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleAction {
    #[default]
    Allow,
    Log,
    Notify,
    Hide,
    Suspend,
    Kill,
    KillTree,
}

/// A decoded command-line trait that can contribute to risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TraitKind {
    EncodedCommand,
    HiddenWindow,
    PolicyBypass,
    Download,
    ScriptFile,
    SelfDeleting,
    LolBin,
    SuspiciousPath,
}

/// Three-level risk band. Score thresholds: 40 (warn) and 70 (alert).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    #[default]
    Calm,
    Warn,
    Alert,
}

impl Verdict {
    pub const WARN_AT: u8 = 40;
    pub const ALERT_AT: u8 = 70;

    /// Inclusive thresholds: 39 = Calm, 40 = Warn, 70 = Alert.
    pub fn from_score(score: u8) -> Self {
        if score >= Self::ALERT_AT {
            Self::Alert
        } else if score >= Self::WARN_AT {
            Self::Warn
        } else {
            Self::Calm
        }
    }
}

/// One explainable contribution to a risk score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskFactor {
    pub key: String,
    pub weight: i16,
    pub detail: String,
}

impl RiskFactor {
    pub fn new(key: impl Into<String>, weight: i16, detail: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            weight,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessment {
    pub score: u8,
    pub factors: Vec<RiskFactor>,
    pub verdict: Verdict,
}

impl RiskAssessment {
    pub fn new(score: u8, factors: Vec<RiskFactor>) -> Self {
        let score = score.min(100);
        Self {
            score,
            factors,
            verdict: Verdict::from_score(score),
        }
    }

    pub fn add_factor(&mut self, factor: RiskFactor) {
        self.factors.push(factor);
        self.recompute();
    }

    /// Keep the score in range and derive the band from it.
    pub fn recompute(&mut self) {
        self.score = self.score.min(100);
        self.verdict = Verdict::from_score(self.score);
    }
}

/// A confidence-labelled explanation of *why* a process started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchAttribution {
    pub kind: LaunchKind,
    pub name: Option<String>,
    pub location: Option<String>,
    pub confidence: Confidence,
    pub found_via: Option<EvidenceKind>,
    /// Key into the CLI's EN/TR sentence tables.
    pub sentence_key: String,
}

impl LaunchAttribution {
    pub fn new(kind: LaunchKind, sentence_key: impl Into<String>) -> Self {
        Self {
            kind,
            name: None,
            location: None,
            confidence: Confidence::Inferred,
            found_via: None,
            sentence_key: sentence_key.into(),
        }
    }
}

/// One link in a reconstructed ancestry chain (closest ancestor first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AncestorLink {
    pub pid: u32,
    pub image_name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub start_time: Option<Ms>,
    pub exit_time: Option<Ms>,
    pub alive: bool,
    pub signature: SignatureStatus,
}

impl AncestorLink {
    pub fn new(pid: u32, image_name: impl Into<String>) -> Self {
        Self {
            pid,
            image_name: image_name.into(),
            image_path: None,
            command_line: None,
            start_time: None,
            exit_time: None,
            alive: false,
            signature: SignatureStatus::Unknown,
        }
    }
}

/// Result of decoding an obfuscated / wrapped command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedCommand {
    pub unwrapped: Option<String>,
    pub script: Option<String>,
    pub traits: Vec<TraitKind>,
    pub from: EvidenceKind,
}

impl DecodedCommand {
    pub fn new(from: EvidenceKind) -> Self {
        Self {
            unwrapped: None,
            script: None,
            traits: Vec::new(),
            from,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTouch {
    pub protocol: String,
    pub destination: String,
    pub resolved: Option<String>,
    pub at: Ms,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub last_run: Option<Ms>,
    pub count: Option<u32>,
    pub runs: Vec<Ms>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmCacheEntry {
    pub first_seen: Option<Ms>,
    pub sha1: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionHistory {
    pub prefetch: Option<HistoryEntry>,
    pub bam: Option<Ms>,
    pub user_assist: Option<HistoryEntry>,
    pub amcache: Option<AmCacheEntry>,
}

/// The normalized event every lane produces and consumes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcEvent {
    pub id: Option<i64>,
    pub pid: u32,
    pub parent_pid: u32,
    pub start_key: Option<u64>,
    pub start_time: Ms,
    pub exit_time: Option<Ms>,
    pub exit_code: Option<u32>,
    pub image_name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub working_dir: Option<String>,
    pub user_name: Option<String>,
    pub user_sid: Option<String>,
    pub session_id: u32,
    pub elevated: bool,
    pub integrity: Option<String>,
    pub parent_image_name: Option<String>,
    pub parent_command_line: Option<String>,
    pub window: WindowVisibility,
    pub signature: SignatureInfo,
    pub sources: EvidenceSet,
    pub confidence: Confidence,
    pub attribution: Option<LaunchAttribution>,
    pub risk: RiskAssessment,
    pub chain: Vec<AncestorLink>,
    pub decoded: Option<DecodedCommand>,
    pub sha256: Option<String>,
    pub network: Vec<NetworkTouch>,
    pub history: ExecutionHistory,
    pub evidence: Vec<FieldEvidence>,
    /// Explicit markers for truncated or unavailable reads.
    pub partial: Vec<String>,
}

/// Console hosts we can explain. `conhost.exe` is deliberately excluded.
const CONSOLE_HOSTS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wt.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "bash.exe",
    "wsl.exe",
    "sh.exe",
];

impl ProcEvent {
    pub fn builder(pid: u32, image_name: impl Into<String>, start_time: Ms) -> Builder {
        Builder::new(pid, image_name, start_time)
    }

    /// True when the image is a known shell/script host (case and path insensitive).
    pub fn is_console_host(&self) -> bool {
        let base = self
            .image_name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&self.image_name);
        let base = base.to_ascii_lowercase();
        CONSOLE_HOSTS.contains(&base.as_str())
    }

    /// Positive lifetime when an exit time is known and follows the start.
    pub fn lifetime_ms(&self) -> Option<i64> {
        match self.exit_time {
            Some(end) if end >= self.start_time => Some(end - self.start_time),
            _ => None,
        }
    }

    /// Identity used to join events across sources (PID alone is not stable).
    pub fn identity_key(&self) -> (u32, Ms, String) {
        (self.pid, self.start_time, self.image_name.clone())
    }

    /// Attach evidence to a field. Marks are appended in arrival order.
    pub fn mark(&mut self, field: impl Into<String>, from: EvidenceKind, confidence: Confidence) {
        self.evidence
            .push(FieldEvidence::new(field, from, confidence));
        self.sources.insert(from);
    }

    /// Merge one field-observation; a stronger confidence replaces a weaker one.
    /// Ties keep the first observation. Returns whether the set changed.
    pub fn merge_field(&mut self, other: FieldEvidence) -> bool {
        if let Some(existing) = self
            .evidence
            .iter_mut()
            .find(|item| item.field == other.field)
        {
            if other.confidence > existing.confidence {
                *existing = other;
                return true;
            }
            return false;
        }
        self.evidence.push(other);
        true
    }

    /// Merge all field observations from another event into this one.
    pub fn merge_evidence_from(&mut self, other: &ProcEvent) {
        for item in &other.evidence {
            self.merge_field(item.clone());
        }
        self.sources = self.sources.union(other.sources);
        self.partial.extend(other.partial.iter().cloned());
    }

    pub fn evidence_for(&self, field: &str) -> Option<&FieldEvidence> {
        self.evidence.iter().find(|item| item.field == field)
    }

    pub fn add_source(&mut self, kind: EvidenceKind) {
        self.sources.insert(kind);
    }
}

/// Fluent builder with sane defaults; `new(pid, image, start_ms)` is enough for tests.
#[derive(Debug, Clone)]
pub struct Builder(ProcEvent);

impl Builder {
    pub fn new(pid: u32, image_name: impl Into<String>, start_time: Ms) -> Self {
        Self(ProcEvent {
            pid,
            image_name: image_name.into(),
            start_time,
            ..ProcEvent::default()
        })
    }

    pub fn id(mut self, value: impl Into<Option<i64>>) -> Self {
        self.0.id = value.into();
        self
    }
    pub fn pid(mut self, value: u32) -> Self {
        self.0.pid = value;
        self
    }
    pub fn parent_pid(mut self, value: u32) -> Self {
        self.0.parent_pid = value;
        self
    }
    pub fn start_key(mut self, value: impl Into<Option<u64>>) -> Self {
        self.0.start_key = value.into();
        self
    }
    pub fn start_time(mut self, value: Ms) -> Self {
        self.0.start_time = value;
        self
    }
    pub fn exit_time(mut self, value: impl Into<Option<Ms>>) -> Self {
        self.0.exit_time = value.into();
        self
    }
    pub fn exit_code(mut self, value: impl Into<Option<u32>>) -> Self {
        self.0.exit_code = value.into();
        self
    }
    pub fn image_name(mut self, value: impl Into<String>) -> Self {
        self.0.image_name = value.into();
        self
    }
    pub fn image_path(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.image_path = value.into();
        self
    }
    pub fn command_line(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.command_line = value.into();
        self
    }
    pub fn working_dir(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.working_dir = value.into();
        self
    }
    pub fn user_name(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.user_name = value.into();
        self
    }
    pub fn user_sid(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.user_sid = value.into();
        self
    }
    pub fn session_id(mut self, value: u32) -> Self {
        self.0.session_id = value;
        self
    }
    pub fn elevated(mut self, value: bool) -> Self {
        self.0.elevated = value;
        self
    }
    pub fn integrity(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.integrity = value.into();
        self
    }
    pub fn parent_image_name(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.parent_image_name = value.into();
        self
    }
    pub fn parent_command_line(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.parent_command_line = value.into();
        self
    }
    pub fn window(mut self, value: WindowVisibility) -> Self {
        self.0.window = value;
        self
    }
    pub fn signature(mut self, value: SignatureInfo) -> Self {
        self.0.signature = value;
        self
    }
    pub fn signature_status(mut self, value: SignatureStatus) -> Self {
        self.0.signature.status = value;
        self
    }
    pub fn sources(mut self, value: EvidenceSet) -> Self {
        self.0.sources = value;
        self
    }
    pub fn source(mut self, value: EvidenceKind) -> Self {
        self.0.sources.insert(value);
        self
    }
    pub fn confidence(mut self, value: Confidence) -> Self {
        self.0.confidence = value;
        self
    }
    pub fn attribution(mut self, value: impl Into<Option<LaunchAttribution>>) -> Self {
        self.0.attribution = value.into();
        self
    }
    pub fn risk(mut self, value: RiskAssessment) -> Self {
        self.0.risk = value;
        self
    }
    pub fn chain(mut self, value: Vec<AncestorLink>) -> Self {
        self.0.chain = value;
        self
    }
    pub fn decoded(mut self, value: impl Into<Option<DecodedCommand>>) -> Self {
        self.0.decoded = value.into();
        self
    }
    pub fn sha256(mut self, value: impl Into<Option<String>>) -> Self {
        self.0.sha256 = value.into();
        self
    }
    pub fn network(mut self, value: Vec<NetworkTouch>) -> Self {
        self.0.network = value;
        self
    }
    pub fn history(mut self, value: ExecutionHistory) -> Self {
        self.0.history = value;
        self
    }
    pub fn evidence(mut self, value: Vec<FieldEvidence>) -> Self {
        self.0.evidence = value;
        self
    }
    pub fn mark(
        mut self,
        field: impl Into<String>,
        from: EvidenceKind,
        confidence: Confidence,
    ) -> Self {
        self.0.mark(field, from, confidence);
        self
    }
    pub fn partial(mut self, value: Vec<String>) -> Self {
        self.0.partial = value;
        self
    }
    pub fn partial_note(mut self, value: impl Into<String>) -> Self {
        self.0.partial.push(value.into());
        self
    }
    pub fn build(self) -> ProcEvent {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ProcEvent {
        ProcEvent::builder(4242, "cmd.exe", 1_700_000_000_000)
            .parent_pid(1)
            .command_line(Some("cmd /c whoami".to_string()))
            .signature_status(SignatureStatus::Unsigned)
            .window(WindowVisibility::Hidden)
            .source(EvidenceKind::Etw)
            .build()
    }

    #[test]
    fn builder_defaults_and_setters() {
        let ev = sample();
        assert_eq!(ev.pid, 4242);
        assert_eq!(ev.parent_pid, 1);
        assert_eq!(ev.start_time, 1_700_000_000_000);
        assert_eq!(ev.command_line.as_deref(), Some("cmd /c whoami"));
        assert_eq!(ev.window, WindowVisibility::Hidden);
        assert_eq!(ev.signature.status, SignatureStatus::Unsigned);
        assert!(ev.sources.contains(EvidenceKind::Etw));
        assert_eq!(ev.confidence, Confidence::Inferred);
        assert_eq!(ev.risk.verdict, Verdict::Calm);
        assert!(ev.chain.is_empty());
        assert!(ev.partial.is_empty());
    }

    #[test]
    fn identity_and_lifetime() {
        let mut ev = sample();
        assert_eq!(
            ev.identity_key(),
            (4242, 1_700_000_000_000, "cmd.exe".to_string())
        );
        assert_eq!(ev.lifetime_ms(), None);
        ev.exit_time = Some(ev.start_time + 2500);
        assert_eq!(ev.lifetime_ms(), Some(2500));
        ev.exit_time = Some(ev.start_time - 1);
        assert_eq!(ev.lifetime_ms(), None);
    }

    #[test]
    fn console_host_detection() {
        for name in [
            "cmd.exe",
            "CMD.EXE",
            "C:\\Windows\\System32\\powershell.exe",
            "pwsh.exe",
            "wt.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "bash.exe",
            "wsl.exe",
            "/usr/bin/sh.exe",
        ] {
            let ev = ProcEvent::builder(1, name, 0).build();
            assert!(ev.is_console_host(), "{name} should be a console host");
        }
        for name in ["conhost.exe", "notepad.exe", "cmd", "cmd.exe.bak"] {
            let ev = ProcEvent::builder(1, name, 0).build();
            assert!(!ev.is_console_host(), "{name} must not be a console host");
        }
    }

    #[test]
    fn mark_and_merge_field_stronger_evidence_wins() {
        let mut ev = sample();
        ev.mark("imagePath", EvidenceKind::Etw, Confidence::Inferred);
        ev.mark("commandLine", EvidenceKind::BlackBox, Confidence::High);

        assert!(ev.merge_field(FieldEvidence::new(
            "imagePath",
            EvidenceKind::Prefetch,
            Confidence::Certain
        )));
        let merged = ev.evidence_for("imagePath").unwrap();
        assert_eq!(merged.from, EvidenceKind::Prefetch);
        assert_eq!(merged.confidence, Confidence::Certain);

        assert!(!ev.merge_field(FieldEvidence::new(
            "imagePath",
            EvidenceKind::Wmi,
            Confidence::High
        )));
        assert!(!ev.merge_field(FieldEvidence::new(
            "imagePath",
            EvidenceKind::Sysmon,
            Confidence::Certain
        )));
        assert_eq!(
            ev.evidence_for("imagePath").unwrap().from,
            EvidenceKind::Prefetch
        );

        assert!(ev.merge_field(FieldEvidence::new(
            "user",
            EvidenceKind::Wmi,
            Confidence::Inferred
        )));
        assert_eq!(ev.evidence.len(), 3);
    }

    #[test]
    fn merge_evidence_from_carries_sources_and_partials() {
        let mut target = sample();
        let mut source = ProcEvent::builder(9, "powershell.exe", 10).build();
        source.mark("commandLine", EvidenceKind::BlackBox, Confidence::High);
        source.add_source(EvidenceKind::Sysmon);
        source.partial.push("evtx truncated".into());
        target.merge_evidence_from(&source);
        assert_eq!(
            target.evidence_for("commandLine").unwrap().confidence,
            Confidence::High
        );
        assert!(target.sources.contains(EvidenceKind::Sysmon));
        assert_eq!(target.partial, vec!["evtx truncated".to_string()]);
    }

    #[test]
    fn verdict_thresholds() {
        assert_eq!(Verdict::from_score(0), Verdict::Calm);
        assert_eq!(Verdict::from_score(39), Verdict::Calm);
        assert_eq!(Verdict::from_score(40), Verdict::Warn);
        assert_eq!(Verdict::from_score(69), Verdict::Warn);
        assert_eq!(Verdict::from_score(70), Verdict::Alert);
        assert_eq!(Verdict::from_score(100), Verdict::Alert);
        assert_eq!(RiskAssessment::new(250, vec![]).score, 100);
        let mut risk = RiskAssessment::default();
        risk.add_factor(RiskFactor::new("encodedCommand", 45, "base64 payload"));
        risk.score = 45;
        risk.recompute();
        assert_eq!(risk.verdict, Verdict::Warn);
    }

    #[test]
    fn event_json_shape_is_camel_case_and_round_trips() {
        let mut ev = sample();
        ev.mark("imagePath", EvidenceKind::Etw, Confidence::High);
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"parentPid\":1"));
        assert!(json.contains("\"startTime\":1700000000000"));
        assert!(json.contains("\"imageName\":\"cmd.exe\""));
        assert!(json.contains("\"confidence\":\"inferred\""));
        assert_eq!(serde_json::from_str::<ProcEvent>(&json).unwrap(), ev);
    }
}
