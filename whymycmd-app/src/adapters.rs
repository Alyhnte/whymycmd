//! Adapters over the real R1 crates. No use case talks to these directly.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use whymycmd_capture::{
    BlackBoxRead, BlackBoxStatus, CaptureConfig, ProcessSnapshot, SnapshotProvider,
};
use whymycmd_core::{
    AncestorLink, CoverageSpan, DoctorCheck, Error, EventFilter, Ms, PowerSpan, ProcEvent, Result,
    Settings, WatchKind,
};
use whymycmd_forensic::{ExecutionHarvester, ExecutionHistory, NetworkTouch, PowerReport};
use whymycmd_rules::{Rule, RuleSet};
use whymycmd_store::{
    EventStore, FileSettingsStore, PruneReport, StoreStats, WatchLedger, WatchSession,
};
use whymycmd_why::tree::{ProcessRecord, ProcessTree};

use crate::ports::{
    BlackBoxPort, EventRepository, EvidenceHarvester, MachineAccess, ProcessObserver, RuleEnforcer,
    SettingsPort,
};
use crate::types::{InstallResult, KillOutcome, RuleDecision, ServiceResult, UninstallResult};

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// SQLite event store plus the shared watch/power ledger.
#[derive(Debug, Clone)]
pub struct SqlEventRepository {
    store: EventStore,
    ledger: WatchLedger,
}

impl SqlEventRepository {
    pub fn new(store: EventStore) -> Self {
        let ledger = WatchLedger::new(store.clone());
        Self { store, ledger }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(EventStore::open(path)?))
    }

    pub fn store(&self) -> &EventStore {
        &self.store
    }
}

impl EventRepository for SqlEventRepository {
    fn upsert(&self, event: &ProcEvent) -> Result<i64> {
        self.store.upsert(event)
    }

    fn query(&self, filter: &EventFilter) -> Result<Vec<ProcEvent>> {
        self.store.query(filter)
    }

    fn latest(&self) -> Result<Option<ProcEvent>> {
        self.store.latest()
    }

    fn by_pid(&self, pid: u32) -> Result<Vec<ProcEvent>> {
        self.store.by_pid(pid)
    }

    fn by_id(&self, id: i64) -> Result<Option<ProcEvent>> {
        self.store.by_id(id)
    }

    fn stats(&self) -> Result<StoreStats> {
        self.store.stats()
    }

    fn prune_at(&self, now: Ms, days: u32, max_mb: u32) -> Result<PruneReport> {
        self.store.prune_at(now, days, max_mb)
    }

    fn begin_watch(&self, kind: WatchKind, started: Ms) -> Result<WatchSession> {
        self.ledger.begin(kind, started)
    }

    fn beat_watch(&self, id: i64, at: Ms) -> Result<()> {
        self.ledger.beat(id, at)
    }

    fn end_watch(&self, id: i64, ended: Ms) -> Result<()> {
        self.ledger.end(id, ended)
    }

    fn close_stale_watches(&self, now: Ms, stale_after_ms: i64) -> Result<u64> {
        self.ledger.close_stale(now, stale_after_ms)
    }

    fn spans(&self) -> Result<Vec<CoverageSpan>> {
        self.ledger.spans(None)
    }

    fn power_spans(&self) -> Result<Vec<PowerSpan>> {
        self.ledger.power_spans()
    }

    fn upsert_power_span(&self, started: Ms, ended: Ms) -> Result<()> {
        self.ledger.upsert_power_span(started, ended)
    }
}

/// JSON settings file under the validated data root.
#[derive(Debug, Clone)]
pub struct JsonSettingsAdapter(FileSettingsStore);

impl JsonSettingsAdapter {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(FileSettingsStore::new(path))
    }
}

impl SettingsPort for JsonSettingsAdapter {
    fn load(&self) -> Result<Settings> {
        self.0.load_settings()
    }

    fn save(&self, settings: &Settings) -> Result<()> {
        self.0.save_settings(settings)
    }
}

// ---------------------------------------------------------------------------
// Forensic evidence
// ---------------------------------------------------------------------------

/// Wraps `ExecutionHarvester`; all reads are bounded and report partial data.
#[derive(Debug)]
pub struct ForensicEvidenceAdapter {
    inner: ExecutionHarvester,
}

impl ForensicEvidenceAdapter {
    pub fn new(inner: ExecutionHarvester) -> Self {
        Self { inner }
    }

    pub fn with_fixtures(fixtures: whymycmd_forensic::Fixtures) -> Self {
        Self::new(ExecutionHarvester::with_fixtures(fixtures))
    }
}

impl EvidenceHarvester for ForensicEvidenceAdapter {
    fn harvest(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>> {
        self.inner.harvest(from, to)
    }

    fn around(&self, moment: Ms, radius: Ms) -> Result<Vec<ProcEvent>> {
        self.inner.around(moment, radius)
    }

    fn power_report(&self, from: Ms, to: Ms) -> Result<PowerReport> {
        self.inner.power_report(from, to)
    }

    fn network_touches(&self, pid: u32, from: Ms, to: Ms) -> Result<Vec<NetworkTouch>> {
        self.inner.network_touches(pid, from, to)
    }

    fn execution_history(&self, image_path: &str) -> Result<ExecutionHistory> {
        self.inner.execution_history(image_path)
    }

    fn notes(&self) -> Vec<String> {
        self.inner.last_notes()
    }
}

// ---------------------------------------------------------------------------
// Live process observer / SnapshotProvider
// ---------------------------------------------------------------------------

/// Maps `whymycmd_system::snapshot()` into the capture crate's snapshot port.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessObserver;

impl SystemProcessObserver {
    fn all(&self) -> Result<Vec<ProcessSnapshot>> {
        Ok(whymycmd_system::snapshot()?
            .into_iter()
            .map(|info| ProcessSnapshot {
                pid: info.pid,
                parent_pid: info.parent_pid,
                image_name: info.image_name,
                image_path: info.image_path,
                command_line: info.command_line,
                start_time: Some(info.start_time),
                session_id: info.session_id,
                user_name: info.user_name,
                user_sid: info.user_sid,
            })
            .collect())
    }
}

impl SnapshotProvider for SystemProcessObserver {
    fn snapshot(&self, pid: u32) -> Option<ProcessSnapshot> {
        self.all().ok()?.into_iter().find(|item| item.pid == pid)
    }

    fn ancestors(&self, pid: u32, max_depth: usize) -> Vec<AncestorLink> {
        let Ok(snapshots) = self.all() else {
            return Vec::new();
        };
        let at = snapshots
            .iter()
            .find(|item| item.pid == pid)
            .and_then(|item| item.start_time)
            .unwrap_or_else(whymycmd_core::time::now_ms);
        let records: Vec<ProcessRecord> = snapshots
            .iter()
            .map(|item| {
                let mut record = ProcessRecord::new(item.pid, item.image_name.clone(), at);
                if item.parent_pid != 0 {
                    record = record.with_parent(item.parent_pid);
                }
                if let Some(path) = &item.image_path {
                    record = record.with_image_path(path.clone());
                }
                if let Some(line) = &item.command_line {
                    record = record.with_command_line(line.clone());
                }
                if let Some(start) = item.start_time {
                    record.start_time = start;
                }
                record
            })
            .collect();
        let mut tree = ProcessTree::new();
        tree.seed(records);
        let mut chain = tree.build_chain(pid, at, max_depth);
        if chain.first().is_some_and(|link| link.pid == pid) {
            chain.remove(0);
        }
        chain
    }
}

impl ProcessObserver for SystemProcessObserver {
    fn snapshot_all(&self) -> Result<Vec<ProcessSnapshot>> {
        self.all()
    }

    fn by_pid(&self, pid: u32) -> Option<ProcessSnapshot> {
        SnapshotProvider::snapshot(self, pid)
    }

    fn terminate_verified(&self, pid: u32, expected_start: Ms, tree: bool) -> Result<KillOutcome> {
        if !whymycmd_system::is_elevated() {
            return Err(Error::Elevated);
        }
        let report = whymycmd_system::terminate_verified(pid, expected_start, tree)?;
        Ok(KillOutcome {
            terminated: report.terminated,
            skipped: report.skipped,
        })
    }

    fn is_elevated(&self) -> bool {
        whymycmd_system::is_elevated()
    }
}

/// Adapter that lets `CaptureEngine` use any [`ProcessObserver`] fake in tests.
#[derive(Clone)]
pub struct ObserverSnapshots(pub std::sync::Arc<dyn ProcessObserver>);

impl std::fmt::Debug for ObserverSnapshots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObserverSnapshots").finish_non_exhaustive()
    }
}

impl SnapshotProvider for ObserverSnapshots {
    fn snapshot(&self, pid: u32) -> Option<ProcessSnapshot> {
        self.0.by_pid(pid)
    }

    fn ancestors(&self, pid: u32, max_depth: usize) -> Vec<AncestorLink> {
        <dyn ProcessObserver>::ancestors(self.0.as_ref(), pid, max_depth)
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// Loads and saves the rule file. On an elevated service it uses the R1
/// trusted ACL check; a per-user client uses a local regular-file check.
#[derive(Debug)]
pub struct FileRuleEnforcer {
    path: PathBuf,
    trusted: bool,
    enforcement: Mutex<bool>,
    rules: Mutex<Option<RuleSet>>,
    untrusted: Mutex<Vec<String>>,
}

impl FileRuleEnforcer {
    pub fn new(path: impl Into<PathBuf>, trusted: bool, enforcement: bool) -> Self {
        Self {
            path: path.into(),
            trusted,
            enforcement: Mutex::new(enforcement),
            rules: Mutex::new(None),
            untrusted: Mutex::new(Vec::new()),
        }
    }

    fn note_untrusted(&self, note: impl Into<String>) {
        let note = note.into();
        let mut notes = self.untrusted.lock().expect("rule notes lock poisoned");
        if !notes.contains(&note) {
            notes.push(note);
        }
    }

    fn read(&self) -> Result<RuleSet> {
        if !self.path.exists() {
            return Ok(RuleSet::new("rules", Vec::new()));
        }
        let text = if self.trusted {
            let set = whymycmd_rules::load_trusted(&self.path)?;
            return Ok(set);
        } else {
            let meta = std::fs::symlink_metadata(&self.path)?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(Error::Config(format!(
                    "rules file {} is not a regular file",
                    self.path.display()
                )));
            }
            std::fs::read_to_string(&self.path)?
        };
        RuleSet::from_json(&text)
    }

    fn replace(&self, set: RuleSet) -> Result<()> {
        let mut slot = self.rules.lock().expect("rule set lock poisoned");
        *slot = Some(set);
        drop(slot);
        self.persist_current()
    }

    fn persist_current(&self) -> Result<()> {
        let set = self
            .rules
            .lock()
            .expect("rule set lock poisoned")
            .clone()
            .ok_or_else(|| Error::Config("rule set is not loaded".into()))?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let bytes = serde_json::to_vec_pretty(&set)?;
        // Random, `create_new` temp name in the destination directory. A
        // planted symlink at a predictable name cannot be followed.
        let mut temp = tempfile::Builder::new()
            .prefix(".whymycmd-rules-")
            .suffix(".tmp")
            .tempfile_in(parent)?;
        use std::io::Write;
        temp.write_all(&bytes)?;
        temp.as_file_mut().sync_all()?;
        temp.persist(&self.path)
            .map_err(|err| Error::Io(err.error))?;
        Ok(())
    }
}

impl RuleEnforcer for FileRuleEnforcer {
    fn load(&self) -> Result<RuleSet> {
        if let Some(cached) = self.rules.lock().expect("rule set lock poisoned").clone() {
            return Ok(cached);
        }
        match self.read() {
            Ok(set) => {
                *self.rules.lock().expect("rule set lock poisoned") = Some(set.clone());
                Ok(set)
            }
            Err(err) => {
                self.note_untrusted(format!("rules file rejected: {err}"));
                Err(err)
            }
        }
    }

    fn save(&self, set: &RuleSet) -> Result<()> {
        set.validate()?;
        self.replace(set.clone())
    }

    fn add(&self, rule: &Rule) -> Result<()> {
        rule.validate()?;
        let mut set = self.load()?;
        if set.rules.iter().any(|item| item.name == rule.name) {
            return Err(Error::Config(format!("rule already exists: {}", rule.name)));
        }
        set.rules.push(rule.clone());
        let set = RuleSet::new(set.name.clone(), set.rules);
        self.replace(set)
    }

    fn remove(&self, name: &str) -> Result<()> {
        let set = self.load()?;
        let kept: Vec<Rule> = set
            .rules
            .into_iter()
            .filter(|rule| rule.name != name)
            .collect();
        self.replace(RuleSet::new(set.name, kept))
    }

    fn toggle(&self, name: &str, enabled: bool) -> Result<()> {
        let set = self.load()?;
        let mut found = false;
        let rules: Vec<Rule> = set
            .rules
            .into_iter()
            .map(|mut rule| {
                if rule.name == name {
                    found = true;
                    rule.enabled = enabled;
                }
                rule
            })
            .collect();
        if !found {
            return Err(Error::NotFound);
        }
        self.replace(RuleSet::new(set.name, rules))
    }

    fn decision(&self, event: &ProcEvent) -> Option<RuleDecision> {
        if !self.enforcement_enabled() {
            return None;
        }
        self.load().ok()?.evaluate(event).map(RuleDecision::from)
    }

    fn enforcement_enabled(&self) -> bool {
        *self.enforcement.lock().expect("enforcement lock poisoned")
    }

    fn set_enforcement(&self, enabled: bool) {
        *self.enforcement.lock().expect("enforcement lock poisoned") = enabled;
    }

    fn untrusted(&self) -> Vec<String> {
        self.untrusted
            .lock()
            .expect("rule notes lock poisoned")
            .clone()
    }
}

// ---------------------------------------------------------------------------
// Machine access
// ---------------------------------------------------------------------------

/// Wraps the per-user installer, uninstaller and read-only doctor survey.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemMachine;

fn display_paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

impl MachineAccess for SystemMachine {
    fn doctor(&self) -> Vec<DoctorCheck> {
        whymycmd_system::doctor()
    }

    fn install(&self, sources: &[PathBuf], with_shortcut: bool) -> Result<InstallResult> {
        let paths = whymycmd_system::InstallPaths::new(sources.iter().cloned());
        let report = whymycmd_system::install(&paths, with_shortcut)?;
        Ok(InstallResult {
            install_dir: report.install_dir.to_string_lossy().into_owned(),
            copied: display_paths(&report.copied),
            shortcut: report
                .shortcut
                .map(|path| path.to_string_lossy().into_owned()),
            path_updated: report.path_updated,
        })
    }

    fn uninstall(&self, purge: bool, data_root: Option<PathBuf>) -> Result<UninstallResult> {
        // The marker-based data purge is performed by the facade through
        // `whymycmd_store::purge`; never let the installer recurse here.
        let paths = whymycmd_system::UninstallPaths {
            install_dir: None,
            data_root,
            service_name: None,
            shortcut_name: None,
        };
        let report = whymycmd_system::uninstall(&paths, purge)?;
        Ok(UninstallResult {
            removed_files: display_paths(&report.removed_files),
            removed_dirs: display_paths(&report.removed_dirs),
            service_deleted: report.service_deleted,
            path_cleaned: report.path_cleaned,
            purged: purge,
        })
    }

    fn service_status(&self, running: bool) -> Result<ServiceResult> {
        let binary = whymycmd_system::default_install_dir()?.join("whymycmd-service.exe");
        let installed = binary.is_file();
        Ok(ServiceResult {
            name: "whymycmd".to_string(),
            state: if running && installed {
                whymycmd_core::CheckState::Ok
            } else if installed {
                whymycmd_core::CheckState::Degraded
            } else {
                whymycmd_core::CheckState::Missing
            },
            running,
            binary: installed.then(|| binary.to_string_lossy().into_owned()),
            detail: vec![format!("binary={}", binary.display())],
        })
    }
}

// ---------------------------------------------------------------------------
// Black box
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsBlackBox(whymycmd_capture::BlackBox);

#[cfg(windows)]
impl WindowsBlackBox {
    pub fn new(paths: whymycmd_core::Paths, config: CaptureConfig) -> Self {
        Self(whymycmd_capture::BlackBox::new(paths, config))
    }
}

#[cfg(windows)]
impl BlackBoxPort for WindowsBlackBox {
    fn on(&self) -> Result<()> {
        self.0.on()
    }

    fn off(&self) -> Result<()> {
        self.0.off()
    }

    fn status(&self) -> Result<BlackBoxStatus> {
        self.0.status()
    }

    fn read(&self) -> Result<BlackBoxRead> {
        self.0.read()
    }

    fn retained_range(&self) -> Result<Option<(Ms, Ms)>> {
        self.0.retained_range()
    }
}

/// Non-Windows stub: the facade still compiles, but recording is unavailable.
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableBlackBox;

#[cfg(not(windows))]
impl BlackBoxPort for UnavailableBlackBox {
    fn on(&self) -> Result<()> {
        Err(Error::Windows("black box requires Windows".into()))
    }
    fn off(&self) -> Result<()> {
        Err(Error::Windows("black box requires Windows".into()))
    }
    fn status(&self) -> Result<BlackBoxStatus> {
        Err(Error::Windows("black box requires Windows".into()))
    }
    fn read(&self) -> Result<BlackBoxRead> {
        Err(Error::Windows("black box requires Windows".into()))
    }
    fn retained_range(&self) -> Result<Option<(Ms, Ms)>> {
        Err(Error::Windows("black box requires Windows".into()))
    }
}
