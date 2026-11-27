//! Confidence-labelled launch attribution.
//!
//! The application supplies a [`LaunchIndex`] backed by Task Scheduler / registry
//! / service records. This crate defines the port and the decision rules. A
//! parent image alone never yields `Certain`: only an exact task-launch record
//! with action-name agreement does.

use serde::{Deserialize, Serialize};
use whymycmd_core::{Confidence, EvidenceKind, LaunchAttribution, LaunchKind, Ms, ProcEvent};

/// Matching window around an event start for a task launch record.
pub const TASK_MATCH_WINDOW_MS: Ms = 15_000;

pub const KEY_TASK_CERTAIN: &str = "attribution.taskExact";
pub const KEY_TASK_REGISTERED: &str = "attribution.taskRegistered";
pub const KEY_PARENT_PREFIX: &str = "attribution.parent.";
pub const KEY_INDEX_INFERRED: &str = "attribution.indexInferred";
pub const KEY_UNKNOWN: &str = "attribution.unknown";

/// A task-scheduler launch record supplied by the application's index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskLaunch {
    pub pid: u32,
    pub parent_pid: u32,
    /// When the task action actually started the process.
    pub start_time: Ms,
    /// Name/path of the action's executable; compared against the event image.
    pub action_name: String,
    pub task_name: Option<String>,
    pub location: Option<String>,
    /// Where this task record came from.
    pub from: EvidenceKind,
}

impl TaskLaunch {
    pub fn new(
        pid: u32,
        parent_pid: u32,
        start_time: Ms,
        action_name: impl Into<String>,
        from: EvidenceKind,
    ) -> Self {
        Self {
            pid,
            parent_pid,
            start_time,
            action_name: action_name.into(),
            task_name: None,
            location: None,
            from,
        }
    }

    pub fn with_task_name(mut self, name: impl Into<String>) -> Self {
        self.task_name = Some(name.into());
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }
}

/// A weaker, indexed hint (run key, service, WMI subscription, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchHint {
    pub kind: LaunchKind,
    pub name: Option<String>,
    pub location: Option<String>,
    pub from: EvidenceKind,
}

impl LaunchHint {
    pub fn new(kind: LaunchKind, from: EvidenceKind) -> Self {
        Self {
            kind,
            name: None,
            location: None,
            from,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }
}

/// Read-only port over external launch indexes. All methods have safe defaults
/// so an index may implement only the parts it actually has.
pub trait LaunchIndex: Send + Sync {
    /// Exact task launch record for a `(pid, parent_pid)` pair.
    fn task_launch(&self, pid: u32, parent_pid: u32, start_time: Ms) -> Option<TaskLaunch> {
        let _ = (pid, parent_pid, start_time);
        None
    }

    /// True when a registered task action matches this image at this time.
    fn registered_task_matches(&self, action_name: &str, start_time: Ms) -> bool {
        let _ = (action_name, start_time);
        false
    }

    /// Generic indexed hint used only when no stronger rule applies.
    fn hint(&self, pid: u32, parent_pid: u32, start_time: Ms) -> Option<LaunchHint> {
        let _ = (pid, parent_pid, start_time);
        None
    }
}

/// Empty index: produces Unknown attribution with no guessing.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyIndex;

impl LaunchIndex for EmptyIndex {}

const SCHEDULER: &[&str] = &["taskeng.exe", "taskhost.exe", "taskhostw.exe"];
const SERVICES: &[&str] = &["services.exe"];
const WMI: &[&str] = &["wmiprvse.exe"];
const LOGON: &[&str] = &["userinit.exe", "winlogon.exe"];
const SHELL: &[&str] = &["explorer.exe", "shell.exe", "startmenu.exe"];
const INSTALLER: &[&str] = &[
    "msiexec.exe",
    "setup.exe",
    "setupinst.exe",
    "installutil.exe",
];
const OFFICE: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "soffice.bin",
    "soffice.exe",
];
const BROWSER: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "opera.exe",
    "brave.exe",
];
const REMOTE: &[&str] = &[
    "ssh.exe",
    "plink.exe",
    "mstsc.exe",
    "rdpclip.exe",
    "vnc.exe",
];
const TERMINAL: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wt.exe",
    "bash.exe",
    "wsl.exe",
    "sh.exe",
    "conhost.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];
const DEVELOPER: &[&str] = &[
    "code.exe",
    "devenv.exe",
    "rustc.exe",
    "cargo.exe",
    "python.exe",
    "python3.exe",
    "node.exe",
    "dotnet.exe",
    "java.exe",
    "csc.exe",
    "msbuild.exe",
    "git.exe",
    "idea64.exe",
];
const SYSTEM: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "lsass.exe",
    "svchost.exe",
    "wininit.exe",
    "services.exe",
    "system",
    "registry",
];
const COM: &[&str] = &["dllhost.exe", "rundll32.exe"];

/// Map a parent image to a launch kind, or `None` when it is not evidence.
pub fn parent_kind(image_name: &str) -> Option<LaunchKind> {
    let name = normalise_image(image_name)?;
    let groups: &[(&[&str], LaunchKind)] = &[
        (SCHEDULER, LaunchKind::ScheduledTask),
        (SERVICES, LaunchKind::Service),
        (WMI, LaunchKind::WmiSubscription),
        (LOGON, LaunchKind::WinlogonHook),
        (SHELL, LaunchKind::UserShell),
        (INSTALLER, LaunchKind::Installer),
        (OFFICE, LaunchKind::OfficeMacro),
        (BROWSER, LaunchKind::BrowserOrDownload),
        (REMOTE, LaunchKind::RemoteAccess),
        (TERMINAL, LaunchKind::Terminal),
        (DEVELOPER, LaunchKind::DeveloperTool),
        (COM, LaunchKind::ComServer),
        (SYSTEM, LaunchKind::SystemComponent),
    ];
    groups
        .iter()
        .find(|(names, _)| names.contains(&name.as_str()))
        .map(|(_, kind)| *kind)
}

/// Stable sentence key for a parent-image attribution.
pub fn parent_sentence_key(kind: LaunchKind) -> &'static str {
    match kind {
        LaunchKind::ScheduledTask => "attribution.parent.scheduledTask",
        LaunchKind::RunKey => "attribution.parent.runKey",
        LaunchKind::StartupFolder => "attribution.parent.startupFolder",
        LaunchKind::Service => "attribution.parent.service",
        LaunchKind::WmiSubscription => "attribution.parent.wmi",
        LaunchKind::Installer => "attribution.parent.installer",
        LaunchKind::OfficeMacro => "attribution.parent.office",
        LaunchKind::BrowserOrDownload => "attribution.parent.browser",
        LaunchKind::ImageFileExecutionOptions => "attribution.parent.ifeo",
        LaunchKind::ActiveSetup => "attribution.parent.activeSetup",
        LaunchKind::LogonScript => "attribution.parent.logonScript",
        LaunchKind::Terminal => "attribution.parent.terminal",
        LaunchKind::DeveloperTool => "attribution.parent.developer",
        LaunchKind::SystemComponent => "attribution.parent.systemComponent",
        LaunchKind::RemoteAccess => "attribution.parent.remote",
        LaunchKind::WinlogonHook => "attribution.parent.winlogon",
        LaunchKind::ComServer => "attribution.parent.comServer",
        LaunchKind::UserShell => "attribution.parent.userShell",
        LaunchKind::Unknown => KEY_UNKNOWN,
    }
}

/// The decision engine. Stateless apart from the matching window.
#[derive(Debug, Clone)]
pub struct AttributionEngine {
    window_ms: Ms,
}

impl Default for AttributionEngine {
    fn default() -> Self {
        Self {
            window_ms: TASK_MATCH_WINDOW_MS,
        }
    }
}

impl AttributionEngine {
    pub fn new(window_ms: Ms) -> Self {
        Self {
            window_ms: window_ms.max(0),
        }
    }

    pub fn window_ms(&self) -> Ms {
        self.window_ms
    }

    pub fn attribute(&self, event: &ProcEvent, index: &dyn LaunchIndex) -> LaunchAttribution {
        // 1. Exact task launch record: pid + parent + time window + action name.
        if let Some(task) = index.task_launch(event.pid, event.parent_pid, event.start_time) {
            let in_window = task
                .start_time
                .saturating_sub(event.start_time)
                .unsigned_abs()
                <= self.window_ms as u64;
            if task.pid == event.pid
                && task.parent_pid == event.parent_pid
                && in_window
                && action_agrees(&task.action_name, event)
            {
                let mut attribution =
                    LaunchAttribution::new(LaunchKind::ScheduledTask, KEY_TASK_CERTAIN);
                attribution.name = task.task_name.or_else(|| Some(task.action_name.clone()));
                attribution.location = task.location;
                attribution.confidence = Confidence::Certain;
                attribution.found_via = Some(task.from);
                return attribution;
            }
        }

        let parent_name = event.parent_image_name.as_deref().unwrap_or("");
        let parent = normalise_image(parent_name).unwrap_or_default();
        let found_via = attribution_source(event);

        // 2. svchost -k netsvcs: only a matching registered task justifies a
        //    scheduled-task attribution; otherwise this is just a system parent.
        let is_netsvcs = parent == "svchost.exe"
            && event
                .parent_command_line
                .as_deref()
                .map(|line| line.to_ascii_lowercase().contains("netsvcs"))
                .unwrap_or(false);
        if is_netsvcs && index.registered_task_matches(&event.image_name, event.start_time) {
            let mut attribution =
                LaunchAttribution::new(LaunchKind::ScheduledTask, KEY_TASK_REGISTERED);
            attribution.name =
                Some(normalise_image(&event.image_name).unwrap_or(event.image_name.clone()));
            attribution.confidence = Confidence::High;
            attribution.found_via = found_via;
            return attribution;
        }

        // 3. Known parent image sets: High, not Certain.
        if let Some(kind) = parent_kind(parent_name) {
            let mut attribution = LaunchAttribution::new(kind, parent_sentence_key(kind));
            attribution.name = if parent.is_empty() {
                None
            } else {
                Some(parent.clone())
            };
            attribution.confidence = Confidence::High;
            attribution.found_via = found_via;
            return attribution;
        }

        // 4. Generic index hint, explicitly labelled inferred.
        if let Some(hint) = index.hint(event.pid, event.parent_pid, event.start_time) {
            if hint.kind != LaunchKind::Unknown {
                let mut attribution = LaunchAttribution::new(hint.kind, KEY_INDEX_INFERRED);
                attribution.name = hint.name;
                attribution.location = hint.location;
                attribution.confidence = Confidence::Inferred;
                attribution.found_via = Some(hint.from);
                return attribution;
            }
        }

        // 5. No evidence, no cause.
        LaunchAttribution::new(LaunchKind::Unknown, KEY_UNKNOWN)
    }
}

fn normalise_image(image: &str) -> Option<String> {
    let trimmed = image.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    Some(name.to_ascii_lowercase())
}

fn action_agrees(action_name: &str, event: &ProcEvent) -> bool {
    let Some(action) = normalise_image(action_name) else {
        return false;
    };
    let action = action.split_whitespace().next().unwrap_or(&action);
    let action = action.trim_start_matches('"').trim_end_matches('"');
    let action_stem = action.strip_suffix(".exe").unwrap_or(action);

    let mut candidates = vec![event.image_name.clone()];
    if let Some(line) = &event.command_line {
        if let Some(first) = crate::decode::image_from_command_line(line) {
            candidates.push(first);
        }
    }
    candidates
        .iter()
        .filter_map(|candidate| normalise_image(candidate))
        .any(|candidate| {
            let stem = candidate.strip_suffix(".exe").unwrap_or(&candidate);
            stem == action_stem || stem.ends_with(action_stem) || action_stem.ends_with(stem)
        })
}

fn attribution_source(event: &ProcEvent) -> Option<EvidenceKind> {
    event
        .evidence
        .iter()
        .find(|item| {
            item.field.eq_ignore_ascii_case("parentImageName")
                || item.field.eq_ignore_ascii_case("parent_image_name")
        })
        .map(|item| item.from)
        .or_else(|| event.sources.iter().next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fixture {
        task: Option<TaskLaunch>,
        registered: bool,
        hint: Option<LaunchHint>,
    }

    impl LaunchIndex for Mutex<Fixture> {
        fn task_launch(&self, _pid: u32, _parent: u32, _start: Ms) -> Option<TaskLaunch> {
            self.lock().unwrap().task.clone()
        }
        fn registered_task_matches(&self, _action: &str, _start: Ms) -> bool {
            self.lock().unwrap().registered
        }
        fn hint(&self, _pid: u32, _parent: u32, _start: Ms) -> Option<LaunchHint> {
            self.lock().unwrap().hint.clone()
        }
    }

    fn event(parent: &str, image: &str) -> ProcEvent {
        ProcEvent::builder(100, image, 10_000)
            .parent_pid(7)
            .parent_image_name(Some(parent.to_string()))
            .build()
    }

    #[test]
    fn exact_task_within_window_and_action_agreement_is_certain() {
        let task = TaskLaunch::new(
            100,
            7,
            10_010,
            "C:\\Windows\\System32\\cmd.exe",
            EvidenceKind::TaskLog,
        )
        .with_task_name("\\Auto\\Demo")
        .with_location("C:\\Windows\\System32\\Tasks\\Demo");
        let index = Mutex::new(Fixture {
            task: Some(task),
            registered: false,
            hint: None,
        });
        let result =
            AttributionEngine::default().attribute(&event("explorer.exe", "cmd.exe"), &index);
        assert_eq!(result.kind, LaunchKind::ScheduledTask);
        assert_eq!(result.confidence, Confidence::Certain);
        assert_eq!(result.sentence_key, KEY_TASK_CERTAIN);
        assert_eq!(result.found_via, Some(EvidenceKind::TaskLog));
        assert_eq!(result.name.as_deref(), Some("\\Auto\\Demo"));
    }

    #[test]
    fn task_precedence_requires_pid_parent_time_and_name() {
        let engine = AttributionEngine::default();
        let index = Mutex::new(Fixture {
            task: None,
            registered: false,
            hint: None,
        });
        let ev = event("explorer.exe", "cmd.exe");

        for bad in [
            TaskLaunch::new(999, 7, 10_000, "cmd.exe", EvidenceKind::TaskLog),
            TaskLaunch::new(100, 8, 10_000, "cmd.exe", EvidenceKind::TaskLog),
            TaskLaunch::new(
                100,
                7,
                10_000 + TASK_MATCH_WINDOW_MS + 1,
                "cmd.exe",
                EvidenceKind::TaskLog,
            ),
            TaskLaunch::new(100, 7, 10_000, "notepad.exe", EvidenceKind::TaskLog),
        ] {
            index.lock().unwrap().task = Some(bad);
            let result = engine.attribute(&ev, &index);
            assert_eq!(result.kind, LaunchKind::UserShell, "{result:?}");
            assert_eq!(result.confidence, Confidence::High);
        }
        index.lock().unwrap().task = None;
        assert_eq!(engine.attribute(&ev, &index).confidence, Confidence::High);
    }

    #[test]
    fn svchost_netsvcs_only_becomes_a_task_when_registered() {
        let engine = AttributionEngine::default();
        let mut ev = event("svchost.exe", "cmd.exe");
        ev.parent_command_line = Some("svchost.exe -k netsvcs -p".to_string());
        let index = Mutex::new(Fixture {
            task: None,
            registered: false,
            hint: None,
        });
        let result = engine.attribute(&ev, &index);
        assert_eq!(result.kind, LaunchKind::SystemComponent);
        assert_ne!(result.sentence_key, KEY_TASK_REGISTERED);

        index.lock().unwrap().registered = true;
        let result = engine.attribute(&ev, &index);
        assert_eq!(result.kind, LaunchKind::ScheduledTask);
        assert_eq!(result.confidence, Confidence::High);
        assert_eq!(result.sentence_key, KEY_TASK_REGISTERED);
    }

    #[test]
    fn image_sets_are_high_and_unknown_parents_are_not_guessed() {
        let engine = AttributionEngine::default();
        let empty = EmptyIndex;
        let cases = [
            ("taskeng.exe", LaunchKind::ScheduledTask),
            ("services.exe", LaunchKind::Service),
            ("wmiprvse.exe", LaunchKind::WmiSubscription),
            ("userinit.exe", LaunchKind::WinlogonHook),
            ("explorer.exe", LaunchKind::UserShell),
            ("msiexec.exe", LaunchKind::Installer),
            ("WINWORD.EXE", LaunchKind::OfficeMacro),
            (
                "C:\\Program Files\\Google\\Chrome\\chrome.exe",
                LaunchKind::BrowserOrDownload,
            ),
            ("ssh.exe", LaunchKind::RemoteAccess),
            ("powershell.exe", LaunchKind::Terminal),
            ("code.exe", LaunchKind::DeveloperTool),
            ("smss.exe", LaunchKind::SystemComponent),
        ];
        for (parent, expected) in cases {
            let result = engine.attribute(&event(parent, "cmd.exe"), &empty);
            assert_eq!(result.kind, expected, "{parent}");
            assert_eq!(result.confidence, Confidence::High, "{parent}");
            assert_eq!(result.sentence_key, parent_sentence_key(expected));
        }

        let unknown = engine.attribute(&event("weird-vendor.exe", "cmd.exe"), &empty);
        assert_eq!(unknown.kind, LaunchKind::Unknown);
        assert_eq!(unknown.confidence, Confidence::Inferred);
        assert_eq!(unknown.sentence_key, KEY_UNKNOWN);
        assert_eq!(unknown.found_via, None);
    }

    #[test]
    fn index_hint_is_inferred_with_a_distinct_sentence_key() {
        let engine = AttributionEngine::default();
        let index = Mutex::new(Fixture {
            task: None,
            registered: false,
            hint: Some(
                LaunchHint::new(LaunchKind::RunKey, EvidenceKind::SecurityLog).with_name("Updater"),
            ),
        });
        let result = engine.attribute(&event("weird-vendor.exe", "cmd.exe"), &index);
        assert_eq!(result.kind, LaunchKind::RunKey);
        assert_eq!(result.confidence, Confidence::Inferred);
        assert_eq!(result.sentence_key, KEY_INDEX_INFERRED);
        assert_eq!(result.found_via, Some(EvidenceKind::SecurityLog));
    }
}
