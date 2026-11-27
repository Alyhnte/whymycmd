//! Versioned rule model, matcher, backtesting and the critical-process guard.

use std::collections::HashSet;

use regex::{Regex, RegexBuilder};
use serde::{de, Deserialize, Deserializer, Serialize};
use whymycmd_core::{Error, ProcEvent, Result, RuleAction, WindowVisibility};

/// Version of the on-disk / on-wire rule schema. Unknown versions are refused.
pub const SCHEMA_VERSION: u32 = 1;

/// Processes that must never be killed, suspended or hidden. Extra entries can
/// only *add* to this list; no rule field can remove or bypass an entry.
pub const BUILTIN_CRITICAL_PROCESSES: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
    "smss.exe",
    "system",
    "registry",
];

/// How a [`Pattern`] compares text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PatternMode {
    #[default]
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

/// A textual matcher. Regexes are compiled when the pattern is deserialized,
/// so an invalid expression fails at parse time rather than on first event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Pattern {
    pub value: String,
    pub mode: PatternMode,
    pub ignore_case: bool,
    #[serde(skip)]
    compiled: Option<Regex>,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
            && self.mode == other.mode
            && self.ignore_case == other.ignore_case
    }
}
impl Eq for Pattern {}

impl Pattern {
    /// Build a case-sensitive pattern; regexes are validated immediately.
    pub fn new(value: impl Into<String>, mode: PatternMode) -> Result<Self> {
        Self::build(value, mode, false)
    }

    /// Build a case-insensitive pattern (Sigma's default semantics).
    pub fn new_ci(value: impl Into<String>, mode: PatternMode) -> Result<Self> {
        Self::build(value, mode, true)
    }

    fn build(value: impl Into<String>, mode: PatternMode, ignore_case: bool) -> Result<Self> {
        let value = value.into();
        let compiled = if mode == PatternMode::Regex {
            Some(
                RegexBuilder::new(&value)
                    .case_insensitive(ignore_case)
                    .build()
                    .map_err(|err| Error::Config(format!("invalid regex {value:?}: {err}")))?,
            )
        } else {
            None
        };
        Ok(Self {
            value,
            mode,
            ignore_case,
            compiled,
        })
    }

    pub fn equals(value: impl Into<String>) -> Self {
        Self::new(value, PatternMode::Equals).expect("literal pattern cannot fail")
    }

    pub fn contains(value: impl Into<String>) -> Self {
        Self::new(value, PatternMode::Contains).expect("literal pattern cannot fail")
    }

    pub fn regex(value: impl Into<String>) -> Result<Self> {
        Self::new(value, PatternMode::Regex)
    }

    /// True when the text satisfies this pattern.
    pub fn matches(&self, text: &str) -> bool {
        match self.mode {
            PatternMode::Regex => self
                .compiled
                .as_ref()
                .expect("regex pattern is compiled at construction and deserialization")
                .is_match(text),
            PatternMode::Equals => {
                if self.ignore_case {
                    text.eq_ignore_ascii_case(&self.value)
                } else {
                    text == self.value
                }
            }
            PatternMode::Contains => {
                if self.ignore_case {
                    text.to_ascii_lowercase()
                        .contains(&self.value.to_ascii_lowercase())
                } else {
                    text.contains(&self.value)
                }
            }
            PatternMode::StartsWith => {
                if self.ignore_case {
                    text.to_ascii_lowercase()
                        .starts_with(&self.value.to_ascii_lowercase())
                } else {
                    text.starts_with(&self.value)
                }
            }
            PatternMode::EndsWith => {
                if self.ignore_case {
                    text.to_ascii_lowercase()
                        .ends_with(&self.value.to_ascii_lowercase())
                } else {
                    text.ends_with(&self.value)
                }
            }
        }
    }
}

impl<'de> Deserialize<'de> for Pattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            value: String,
            #[serde(default)]
            mode: PatternMode,
            #[serde(default)]
            ignore_case: bool,
        }
        let raw = Raw::deserialize(deserializer)?;
        Pattern::build(raw.value, raw.mode, raw.ignore_case).map_err(de::Error::custom)
    }
}

/// Inclusive score band for the `riskScore` predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskScoreFilter {
    #[serde(default)]
    pub min: u8,
    #[serde(default = "default_risk_max")]
    pub max: u8,
}

fn default_risk_max() -> u8 {
    100
}

/// One match predicate. All predicates of a rule must match (AND); `Not`,
/// `AllOf` and `AnyOf` allow expressing the boolean combinations produced by
/// Sigma imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Predicate {
    /// Image name or full image path.
    Image(Pattern),
    /// Full image path only.
    Path(Pattern),
    /// Command line.
    CommandLine(Pattern),
    /// Direct parent image.
    Parent(Pattern),
    /// Direct parent command line.
    ParentCommandLine(Pattern),
    /// Any ancestor in the reconstructed chain (parent included).
    AnyAncestor(Pattern),
    /// Signer publisher or signature status.
    Signer(Pattern),
    /// User name or SID.
    User(Pattern),
    /// Exact session id.
    Session(u32),
    /// Exact observed window state.
    WindowState(WindowVisibility),
    /// Exact elevation state.
    Elevated(bool),
    /// True requires the image path to be inside a temp directory.
    TempPath(bool),
    /// Inclusive risk score band.
    RiskScore(RiskScoreFilter),
    /// Negation of another predicate.
    Not(Box<Predicate>),
    /// All nested predicates must match.
    AllOf(Vec<Predicate>),
    /// At least one nested predicate must match.
    AnyOf(Vec<Predicate>),
}

fn base_name(value: &str) -> String {
    value
        .trim_matches(['"', '\''])
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(value)
        .to_ascii_lowercase()
}

fn signature_status_text(event: &ProcEvent) -> &'static str {
    match event.signature.status {
        whymycmd_core::SignatureStatus::Unknown => "unknown",
        whymycmd_core::SignatureStatus::Unsigned => "unsigned",
        whymycmd_core::SignatureStatus::Valid => "valid",
        whymycmd_core::SignatureStatus::Invalid => "invalid",
        whymycmd_core::SignatureStatus::Expired => "expired",
    }
}

fn temp_roots(extra: &[String]) -> Vec<String> {
    let mut roots = vec![
        "\\appdata\\local\\temp\\".to_string(),
        "\\windows\\temp\\".to_string(),
        "\\temp\\".to_string(),
        "\\tmp\\".to_string(),
    ];
    if let Ok(dir) = std::env::temp_dir().into_os_string().into_string() {
        roots.push(format!("{}\\", dir.replace('/', "\\").to_ascii_lowercase()));
    }
    roots.extend(
        extra
            .iter()
            .map(|root| format!("{}\\", root.replace('/', "\\").to_ascii_lowercase())),
    );
    roots
}

fn is_temp_path(path: &str, extra: &[String]) -> bool {
    let normalized = format!("\\{}", path.replace('/', "\\").to_ascii_lowercase());
    temp_roots(extra)
        .iter()
        .any(|root| normalized.contains(root.as_str()))
}

impl Predicate {
    /// Evaluate this predicate against an event and its owning rule set.
    pub fn matches(&self, event: &ProcEvent, set: &RuleSet) -> bool {
        match self {
            Self::Image(pattern) => {
                let name = base_name(&event.image_name);
                pattern.matches(&name)
                    || pattern.matches(&format!("\\{name}"))
                    || event
                        .image_path
                        .as_deref()
                        .is_some_and(|path| pattern.matches(path))
            }
            Self::Path(pattern) => event
                .image_path
                .as_deref()
                .is_some_and(|path| pattern.matches(path)),
            Self::CommandLine(pattern) => event
                .command_line
                .as_deref()
                .is_some_and(|line| pattern.matches(line)),
            Self::Parent(pattern) => event.parent_image_name.as_deref().is_some_and(|image| {
                let name = base_name(image);
                pattern.matches(&name)
                    || pattern.matches(&format!("\\{name}"))
                    || pattern.matches(image)
            }),
            Self::ParentCommandLine(pattern) => event
                .parent_command_line
                .as_deref()
                .is_some_and(|line| pattern.matches(line)),
            Self::AnyAncestor(pattern) => {
                let parent = event.parent_image_name.as_deref().into_iter();
                parent
                    .chain(event.chain.iter().map(|link| link.image_name.as_str()))
                    .any(|image| pattern.matches(&base_name(image)) || pattern.matches(image))
            }
            Self::Signer(pattern) => {
                event
                    .signature
                    .publisher
                    .as_deref()
                    .is_some_and(|p| pattern.matches(p))
                    || pattern.matches(signature_status_text(event))
            }
            Self::User(pattern) => {
                event
                    .user_name
                    .as_deref()
                    .is_some_and(|u| pattern.matches(u))
                    || event
                        .user_sid
                        .as_deref()
                        .is_some_and(|u| pattern.matches(u))
            }
            Self::Session(id) => event.session_id == *id,
            Self::WindowState(state) => event.window == *state,
            Self::Elevated(value) => event.elevated == *value,
            Self::TempPath(want) => {
                let found = event
                    .image_path
                    .as_deref()
                    .is_some_and(|path| is_temp_path(path, &set.extra_temp_roots));
                found == *want
            }
            Self::RiskScore(range) => {
                event.risk.score >= range.min && event.risk.score <= range.max
            }
            Self::Not(inner) => !inner.matches(event, set),
            Self::AllOf(items) => items.iter().all(|item| item.matches(event, set)),
            Self::AnyOf(items) => items.iter().any(|item| item.matches(event, set)),
        }
    }

    /// True when this predicate actually narrows the event set. A rule built
    /// only from negations and empty groups would match nearly everything.
    fn is_filter(&self) -> bool {
        match self {
            Self::Not(_) => false,
            Self::AllOf(items) | Self::AnyOf(items) => items.iter().any(Predicate::is_filter),
            _ => true,
        }
    }
}

/// A named, ordered rule. `priority` is explicit; ties keep file order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub action: RuleAction,
    pub predicates: Vec<Predicate>,
    pub note: Option<String>,
}

impl Rule {
    pub fn new(name: impl Into<String>, action: RuleAction, predicates: Vec<Predicate>) -> Self {
        Self {
            name: name.into(),
            enabled: true,
            priority: 0,
            action,
            predicates,
            note: None,
        }
    }

    /// Destructive actions are never armed without at least one real filter.
    pub fn is_dangerous(&self) -> bool {
        matches!(
            self.action,
            RuleAction::Hide | RuleAction::Suspend | RuleAction::Kill | RuleAction::KillTree
        )
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(Error::Config("rule name must not be empty".into()));
        }
        if self.is_dangerous() && !self.predicates.iter().any(Predicate::is_filter) {
            return Err(Error::Config(format!(
                "rule '{}': {:?} requires at least one filtering predicate",
                self.name, self.action
            )));
        }
        Ok(())
    }

    pub fn matches(&self, event: &ProcEvent, set: &RuleSet) -> bool {
        self.enabled
            && self
                .predicates
                .iter()
                .all(|predicate| predicate.matches(event, set))
    }
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            name: String,
            #[serde(default = "default_true")]
            enabled: bool,
            #[serde(default)]
            priority: i32,
            action: RuleAction,
            #[serde(default)]
            predicates: Vec<Predicate>,
            #[serde(default)]
            note: Option<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let rule = Rule {
            name: raw.name,
            enabled: raw.enabled,
            priority: raw.priority,
            action: raw.action,
            predicates: raw.predicates,
            note: raw.note,
        };
        rule.validate().map_err(de::Error::custom)?;
        Ok(rule)
    }
}

fn default_true() -> bool {
    true
}

/// A versioned collection of rules. Deserialization checks the version,
/// validates each rule, rejects duplicates and sorts by explicit priority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSet {
    pub schema_version: u32,
    pub name: String,
    /// Highest priority first, then file order. First match wins.
    pub rules: Vec<Rule>,
    /// Extra names that join the unkillable set.
    pub extra_critical_processes: Vec<String>,
    /// Extra roots treated as temporary locations.
    pub extra_temp_roots: Vec<String>,
}

impl RuleSet {
    pub fn new(name: impl Into<String>, rules: Vec<Rule>) -> Self {
        let mut indexed: Vec<(usize, Rule)> = rules.into_iter().enumerate().collect();
        // Enabled rules come first, then explicit priority, then file order.
        indexed.sort_by(|a, b| {
            b.1.enabled
                .cmp(&a.1.enabled)
                .then(b.1.priority.cmp(&a.1.priority))
                .then(a.0.cmp(&b.0))
        });
        Self {
            schema_version: SCHEMA_VERSION,
            name: name.into(),
            rules: indexed.into_iter().map(|(_, rule)| rule).collect(),
            extra_critical_processes: Vec::new(),
            extra_temp_roots: Vec::new(),
        }
    }

    pub fn from_json(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(Error::Config(format!(
                "unsupported schemaVersion {} (expected {})",
                self.schema_version, SCHEMA_VERSION
            )));
        }
        let mut names = HashSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !names.insert(rule.name.to_ascii_lowercase()) {
                return Err(Error::Config(format!("duplicate rule name: {}", rule.name)));
            }
        }
        Ok(())
    }

    /// First enabled rule that matches, with the critical-process guard
    /// applied. Returns `None` for protected images regardless of rule content.
    pub fn evaluate(&self, event: &ProcEvent) -> Option<&Rule> {
        if is_critical_process(&event.image_name, &self.extra_critical_processes) {
            return None;
        }
        self.evaluate_ignoring_guard(event)
    }

    /// Matching without the guard. Used by backtests to report how often a
    /// candidate rule would have fired but was (correctly) suppressed.
    pub fn evaluate_ignoring_guard(&self, event: &ProcEvent) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.matches(event, self))
    }

    /// Dry-run a candidate rule set over historical events.
    pub fn backtest<'a, I>(&self, events: I) -> Vec<Hit>
    where
        I: IntoIterator<Item = &'a ProcEvent>,
    {
        let mut hits: Vec<Hit> = self
            .rules
            .iter()
            .map(|rule| Hit {
                rule_name: rule.name.clone(),
                action: rule.action,
                count: 0,
                indices: Vec::new(),
                guard_blocked: 0,
            })
            .collect();
        for (index, event) in events.into_iter().enumerate() {
            let Some(rule) = self.evaluate_ignoring_guard(event) else {
                continue;
            };
            let hit = hits
                .iter_mut()
                .find(|hit| hit.rule_name == rule.name)
                .expect("hits mirror rules");
            if is_critical_process(&event.image_name, &self.extra_critical_processes) {
                hit.guard_blocked += 1;
            } else {
                hit.count += 1;
                hit.indices.push(index);
            }
        }
        hits
    }
}

impl<'de> Deserialize<'de> for RuleSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Raw {
            #[serde(default)]
            schema_version: u32,
            #[serde(default = "default_ruleset_name")]
            name: String,
            #[serde(default)]
            rules: Vec<Rule>,
            #[serde(default)]
            extra_critical_processes: Vec<String>,
            #[serde(default)]
            extra_temp_roots: Vec<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mut set = Self::new(raw.name, raw.rules);
        set.schema_version = raw.schema_version;
        let set = RuleSet {
            extra_critical_processes: raw.extra_critical_processes,
            extra_temp_roots: raw.extra_temp_roots,
            ..set
        };
        set.validate().map_err(de::Error::custom)?;
        Ok(set)
    }
}

fn default_ruleset_name() -> String {
    "rules".to_string()
}

/// Per-rule result of a backtest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hit {
    pub rule_name: String,
    pub action: RuleAction,
    /// Events the rule would have handled.
    pub count: usize,
    /// Indices of those events in the input order.
    pub indices: Vec<usize>,
    /// Matches suppressed by the critical-process guard.
    pub guard_blocked: usize,
}

/// Backtest a rule set over `events` (free function form).
pub fn backtest<'a, I>(set: &RuleSet, events: I) -> Vec<Hit>
where
    I: IntoIterator<Item = &'a ProcEvent>,
{
    set.backtest(events)
}

/// Full protected-process list for a rule set configuration.
pub fn critical_processes(extra: &[String]) -> Vec<String> {
    BUILTIN_CRITICAL_PROCESSES
        .iter()
        .map(|name| (*name).to_string())
        .chain(extra.iter().cloned())
        .collect()
}

/// True for built-in and configured critical processes. Comparison is on the
/// base name, case-insensitive, so paths and quoting cannot bypass the guard.
pub fn is_critical_process(image: &str, extra: &[String]) -> bool {
    let name = base_name(image);
    BUILTIN_CRITICAL_PROCESSES.iter().any(|item| *item == name)
        || extra.iter().any(|item| base_name(item) == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{AncestorLink, RiskAssessment, SignatureInfo, SignatureStatus};

    fn event(image: &str) -> ProcEvent {
        ProcEvent::builder(10, image, 1_000).build()
    }

    #[test]
    fn image_and_path_predicates() {
        let mut ev = event("C:\\Windows\\System32\\cmd.exe");
        ev.image_path = Some("C:\\Windows\\System32\\cmd.exe".into());
        let set = RuleSet::new("t", vec![]);
        assert!(
            Predicate::Image(Pattern::new_ci("CMD.EXE", PatternMode::Equals).unwrap())
                .matches(&ev, &set)
        );
        assert!(!Predicate::Image(Pattern::equals("powershell.exe")).matches(&ev, &set));
        assert!(
            Predicate::Path(Pattern::new_ci("\\system32\\", PatternMode::Contains).unwrap())
                .matches(&ev, &set)
        );
        assert!(!Predicate::Path(Pattern::equals("cmd.exe")).matches(&ev, &set));
    }

    #[test]
    fn command_line_predicates_and_invalid_regex() {
        let mut ev = event("cmd.exe");
        ev.command_line = Some("powershell -enc AAAA".into());
        let set = RuleSet::new("t", vec![]);
        assert!(Predicate::CommandLine(
            Pattern::new("(?i)-enc\\s+\\w+", PatternMode::Regex).unwrap()
        )
        .matches(&ev, &set));
        assert!(!Predicate::CommandLine(Pattern::contains("whoami")).matches(&ev, &set));
        assert!(Pattern::new("(", PatternMode::Regex).is_err());
        let bad_json = r#"{"schemaVersion":1,"name":"t","rules":[{"name":"r","action":"log","predicates":[{"kind":"commandLine","value":{"value":"(","mode":"regex","ignoreCase":false}}]}]}"#;
        assert!(RuleSet::from_json(bad_json).is_err());
    }

    #[test]
    fn parent_ancestor_signer_user_session_window_elevation() {
        let mut ev = event("cmd.exe");
        ev.parent_image_name = Some("C:\\Office\\WINWORD.EXE".into());
        ev.parent_command_line = Some("winword /automation".into());
        ev.user_name = Some("Alice".into());
        ev.user_sid = Some("S-1-5-21-1001".into());
        ev.session_id = 2;
        ev.elevated = true;
        ev.window = WindowVisibility::Hidden;
        ev.signature = SignatureInfo::new(SignatureStatus::Unsigned);
        ev.chain = vec![AncestorLink::new(9, "explorer.exe")];
        let set = RuleSet::new("t", vec![]);
        assert!(Predicate::Parent(Pattern::equals("winword.exe")).matches(&ev, &set));
        assert!(!Predicate::Parent(Pattern::equals("cmd.exe")).matches(&ev, &set));
        assert!(Predicate::ParentCommandLine(Pattern::contains("automation")).matches(&ev, &set));
        assert!(Predicate::AnyAncestor(
            Pattern::new_ci("EXPLORER.EXE", PatternMode::Equals).unwrap()
        )
        .matches(&ev, &set));
        assert!(Predicate::AnyAncestor(
            Pattern::new_ci("WINWORD.EXE", PatternMode::Equals).unwrap()
        )
        .matches(&ev, &set));
        assert!(Predicate::Signer(Pattern::equals("unsigned")).matches(&ev, &set));
        assert!(!Predicate::User(Pattern::equals("alice")).matches(&ev, &set));
        assert!(
            Predicate::User(Pattern::new_ci("alice", PatternMode::Equals).unwrap())
                .matches(&ev, &set)
        );
        assert!(Predicate::User(Pattern::contains("S-1-5-21")).matches(&ev, &set));
        assert!(Predicate::Session(2).matches(&ev, &set));
        assert!(!Predicate::Session(3).matches(&ev, &set));
        assert!(Predicate::WindowState(WindowVisibility::Hidden).matches(&ev, &set));
        assert!(Predicate::Elevated(true).matches(&ev, &set));
        assert!(!Predicate::Elevated(false).matches(&ev, &set));
    }

    #[test]
    fn temp_path_and_risk_score_predicates() {
        let mut ev = event("cmd.exe");
        ev.image_path = Some("C:\\Users\\Alice\\AppData\\Local\\Temp\\payload.exe".into());
        ev.risk = RiskAssessment::new(72, vec![]);
        let mut set = RuleSet::new("t", vec![]);
        assert!(Predicate::TempPath(true).matches(&ev, &set));
        assert!(!Predicate::TempPath(false).matches(&ev, &set));
        assert!(Predicate::RiskScore(RiskScoreFilter { min: 70, max: 100 }).matches(&ev, &set));
        assert!(!Predicate::RiskScore(RiskScoreFilter { min: 80, max: 100 }).matches(&ev, &set));
        set.extra_temp_roots.push("D:\\sandbox".into());
        ev.image_path = Some("D:\\sandbox\\payload.exe".into());
        assert!(Predicate::TempPath(true).matches(&ev, &set));
    }

    #[test]
    fn negation_and_combinators() {
        let ev = event("cmd.exe");
        let set = RuleSet::new("t", vec![]);
        let not_powershell = Predicate::Not(Box::new(Predicate::Image(Pattern::equals(
            "powershell.exe",
        ))));
        assert!(not_powershell.matches(&ev, &set));
        let group = Predicate::AllOf(vec![
            Predicate::Image(Pattern::equals("cmd.exe")),
            Predicate::AnyOf(vec![Predicate::Session(1), Predicate::Session(0)]),
        ]);
        assert!(group.matches(&ev, &set));
        assert!(!Predicate::AnyOf(vec![]).matches(&ev, &set));
    }

    #[test]
    fn priority_ordering_and_enable_disable() {
        let filter = vec![Predicate::Image(Pattern::equals("cmd.exe"))];
        let mut low = Rule::new("low", RuleAction::Notify, filter.clone());
        low.priority = 1;
        let mut high = Rule::new("high", RuleAction::Kill, filter.clone());
        high.priority = 10;
        let mut disabled = Rule::new("disabled", RuleAction::Log, filter);
        disabled.enabled = false;
        disabled.priority = 100;
        let set = RuleSet::new("order", vec![low, disabled, high]);
        assert_eq!(set.rules[0].name, "high");
        assert_eq!(set.evaluate(&event("cmd.exe")).unwrap().name, "high");
        assert!(set.evaluate(&event("notepad.exe")).is_none());
    }

    #[test]
    fn unconditional_dangerous_rules_are_refused() {
        for action in [
            RuleAction::Hide,
            RuleAction::Suspend,
            RuleAction::Kill,
            RuleAction::KillTree,
        ] {
            let action_text = format!("{action:?}").to_ascii_lowercase();
            let json = format!(
                r#"{{"schemaVersion":1,"name":"t","rules":[{{"name":"bad","action":"{action_text}","predicates":[]}}]}}"#
            );
            assert!(
                RuleSet::from_json(&json).is_err(),
                "action {action:?} must be refused"
            );
            let rule = Rule::new(
                "good",
                action,
                vec![Predicate::Image(Pattern::equals("cmd.exe"))],
            );
            assert!(rule.validate().is_ok());
        }
        let negation_only = Rule::new(
            "still bad",
            RuleAction::Kill,
            vec![Predicate::Not(Box::new(Predicate::Image(Pattern::equals(
                "a.exe",
            ))))],
        );
        assert!(negation_only.validate().is_err());
    }

    #[test]
    fn schema_version_is_checked_and_json_round_trips() {
        let set = RuleSet::new(
            "baseline",
            vec![Rule::new(
                "log cmd",
                RuleAction::Log,
                vec![Predicate::CommandLine(
                    Pattern::new("whoami", PatternMode::Contains).unwrap(),
                )],
            )],
        );
        let json = set.to_json().unwrap();
        assert!(json.contains("\"schemaVersion\": 1"));
        assert_eq!(RuleSet::from_json(&json).unwrap(), set);
        let wrong = json.replace("\"schemaVersion\": 1", "\"schemaVersion\": 99");
        assert!(RuleSet::from_json(&wrong).is_err());
    }

    #[test]
    fn critical_guard_cannot_be_bypassed_by_rules_or_extra_fields() {
        let json = r#"{
            "schemaVersion":1,"name":"guard","rules":[
              {"name":"kill everything","action":"kill","predicates":[{"kind":"image","value":{"value":".*","mode":"regex"}}],"ignoreGuard":true,"allowCritical":true}
            ],
            "extraCriticalProcesses":["cmd.exe"]
        }"#;
        let set = RuleSet::from_json(json).unwrap();
        for name in [
            "csrss.exe",
            "C:\\Windows\\System32\\lsass.exe",
            "services.exe",
            "winlogon.exe",
            "smss.exe",
            "System",
            "Registry",
            "cmd.exe",
        ] {
            assert!(
                is_critical_process(name, &set.extra_critical_processes),
                "{name}"
            );
            assert!(
                set.evaluate(&event(name)).is_none(),
                "guard failed for {name}"
            );
        }
        assert!(critical_processes(&set.extra_critical_processes).contains(&"cmd.exe".to_string()));
        assert!(!is_critical_process("powershell.exe", &[]));
    }

    #[test]
    fn backtest_counts_and_guard_suppression() {
        let rule = Rule::new(
            "all shells",
            RuleAction::Kill,
            vec![Predicate::Image(
                Pattern::new(".*\\.exe", PatternMode::Regex).unwrap(),
            )],
        );
        let set = RuleSet::new("dry run", vec![rule]);
        let events = [
            event("cmd.exe"),
            event("lsass.exe"),
            event("cmd.exe"),
            event("notepad.exe"),
        ];
        let hits = set.backtest(events.iter());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 3);
        assert_eq!(hits[0].indices, vec![0, 2, 3]);
        assert_eq!(hits[0].guard_blocked, 1);
        assert_eq!(backtest(&set, events.iter()), hits);
    }
}
