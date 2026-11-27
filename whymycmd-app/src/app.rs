//! The `App` facade: one stable API for CLI, GUI and service.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(not(windows))]
use crate::adapters::UnavailableBlackBox;
#[cfg(windows)]
use crate::adapters::WindowsBlackBox;
use crate::adapters::{
    FileRuleEnforcer, ForensicEvidenceAdapter, JsonSettingsAdapter, ObserverSnapshots,
    SqlEventRepository, SystemMachine, SystemProcessObserver,
};
use crate::config::AppConfig;
use crate::index::ForensicLaunchIndex;
use crate::pipeline::PipelineSink;
use crate::ports::{
    BlackBoxPort, EventNotifier, EventRepository, EvidenceHarvester, MachineAccess,
    ProcessObserver, RuleEnforcer, SettingsPort,
};
use crate::types::*;
use whymycmd_capture::{CaptureConfig, CaptureEngine};
use whymycmd_core::{
    Confidence, CoverageSpan, DoctorCheck, EventFilter, EvidenceKind, EvidenceSet, ExportFormat,
    Ms, Paths, PowerSpan, ProcEvent, ProcessSource, Result, RuleAction, Settings, StopFlag,
    WatchKind,
};
use whymycmd_forensic::ExecutionHarvester;
use whymycmd_rules::{
    apply_handover, encode_handover_with_context, handover_hash, handover_hash_hex, Pattern,
    Predicate, Rule, RuleSet,
};

#[cfg(windows)]
fn default_blackbox(paths: &Paths) -> Arc<dyn BlackBoxPort> {
    Arc::new(WindowsBlackBox::new(
        paths.clone(),
        CaptureConfig::default(),
    ))
}

#[cfg(not(windows))]
fn default_blackbox(_paths: &Paths) -> Arc<dyn BlackBoxPort> {
    Arc::new(UnavailableBlackBox)
}

/// Everything the facade needs. Tests supply fakes through this struct.
pub struct Ports {
    pub repository: Arc<dyn EventRepository>,
    pub harvester: Arc<dyn EvidenceHarvester>,
    pub observer: Arc<dyn ProcessObserver>,
    pub enforcer: Arc<dyn RuleEnforcer>,
    pub machine: Arc<dyn MachineAccess>,
    pub blackbox: Arc<dyn BlackBoxPort>,
    pub settings: Arc<dyn SettingsPort>,
    pub source: Option<Arc<dyn ProcessSource>>,
    pub notifiers: Vec<Arc<dyn EventNotifier>>,
}

impl Ports {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        repository: Arc<dyn EventRepository>,
        harvester: Arc<dyn EvidenceHarvester>,
        observer: Arc<dyn ProcessObserver>,
        enforcer: Arc<dyn RuleEnforcer>,
        machine: Arc<dyn MachineAccess>,
        blackbox: Arc<dyn BlackBoxPort>,
        settings: Arc<dyn SettingsPort>,
    ) -> Self {
        Self {
            repository,
            harvester,
            observer,
            enforcer,
            machine,
            blackbox,
            settings,
            source: None,
            notifiers: Vec::new(),
        }
    }

    pub fn with_source(mut self, source: Arc<dyn ProcessSource>) -> Self {
        self.source = Some(source);
        self
    }

    pub fn with_notifier(mut self, notifier: Arc<dyn EventNotifier>) -> Self {
        self.notifiers.push(notifier);
        self
    }
}

/// Which events a `why` query should explain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Pid(u32),
    Last,
    All,
}

/// The application facade. Held by one CLI invocation, GUI instance or the
/// long-running service. All methods are deterministic given their ports.
pub struct App {
    paths: Paths,
    config: AppConfig,
    repository: Arc<dyn EventRepository>,
    harvester: Arc<dyn EvidenceHarvester>,
    observer: Arc<dyn ProcessObserver>,
    enforcer: Arc<dyn RuleEnforcer>,
    machine: Arc<dyn MachineAccess>,
    blackbox: Arc<dyn BlackBoxPort>,
    settings_port: Arc<dyn SettingsPort>,
    source: Arc<dyn ProcessSource>,
    sink: Arc<PipelineSink>,
    index: Arc<ForensicLaunchIndex>,
    settings: Mutex<Settings>,
    enabled_sources: Mutex<EvidenceSet>,
    traps: Arc<Mutex<HashMap<String, TrapResult>>>,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("root", &self.paths.root)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Build the real adapters over the R1 crates.
    pub fn new(paths: &Paths) -> Result<Self> {
        paths.ensure_dirs()?;
        let config = AppConfig::default();
        let settings_port: Arc<dyn SettingsPort> =
            Arc::new(JsonSettingsAdapter::new(paths.settings.clone()));
        let repository: Arc<dyn EventRepository> =
            Arc::new(SqlEventRepository::open(&paths.database)?);
        let harvester: Arc<dyn EvidenceHarvester> =
            Arc::new(ForensicEvidenceAdapter::new(ExecutionHarvester::new()));
        let observer: Arc<dyn ProcessObserver> = Arc::new(SystemProcessObserver);
        let enforcer: Arc<dyn RuleEnforcer> = Arc::new(FileRuleEnforcer::new(
            paths.rules.join("rules.json"),
            whymycmd_system::is_elevated(),
            config.enforcement_enabled,
        ));
        let machine: Arc<dyn MachineAccess> = Arc::new(SystemMachine);
        let blackbox = default_blackbox(paths);
        let ports = Ports {
            repository,
            harvester,
            observer,
            enforcer,
            machine,
            blackbox,
            settings: settings_port,
            source: None,
            notifiers: Vec::new(),
        };
        let source: Arc<dyn ProcessSource> = Arc::new(
            CaptureEngine::new(CaptureConfig::default())
                .with_snapshots(Arc::new(ObserverSnapshots(ports.observer.clone()))),
        );
        let ports = ports.with_source(source);
        Self::with_ports(paths, config, ports)
    }

    /// Build the facade entirely from ports (unit/integration tests, replay).
    pub fn with_ports(paths: &Paths, config: AppConfig, ports: Ports) -> Result<Self> {
        paths.ensure_dirs()?;
        let settings = ports.settings.load()?;
        let index = Arc::new(ForensicLaunchIndex::new(
            ports.harvester.clone(),
            config.index_radius_ms,
        ));
        let sink = Arc::new(PipelineSink::new(
            ports.repository.clone(),
            index.clone(),
            ports.enforcer.clone(),
            ports.notifiers.clone(),
        ));
        let source = ports.source.clone().unwrap_or_else(|| {
            Arc::new(
                CaptureEngine::new(CaptureConfig::default())
                    .with_snapshots(Arc::new(ObserverSnapshots(ports.observer.clone()))),
            )
        });
        ports.enforcer.set_enforcement(config.enforcement_enabled);
        let enabled_sources = config.enabled_sources;
        Ok(Self {
            paths: paths.clone(),
            config,
            repository: ports.repository,
            harvester: ports.harvester,
            observer: ports.observer,
            enforcer: ports.enforcer,
            machine: ports.machine,
            blackbox: ports.blackbox,
            settings_port: ports.settings,
            source,
            sink,
            index,
            settings: Mutex::new(settings),
            enabled_sources: Mutex::new(enabled_sources),
            traps: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn subscribe(&self, notifier: Arc<dyn EventNotifier>) {
        self.sink.subscribe(notifier);
    }

    pub fn settings(&self) -> Result<SettingsResult> {
        Ok(SettingsResult::from(
            &*self.settings.lock().expect("settings lock poisoned"),
        ))
    }

    pub fn set_language(&self, language: Option<whymycmd_core::Language>) -> Result<()> {
        let mut settings = self.settings.lock().expect("settings lock poisoned");
        settings.language = language;
        self.settings_port.save(&settings)?;
        Ok(())
    }

    fn require_source(&self, kind: EvidenceKind) -> Result<()> {
        if self.is_source_enabled(kind) {
            Ok(())
        } else {
            Err(whymycmd_core::Error::SourceDisabled(kind.as_str().into()))
        }
    }

    // -----------------------------------------------------------------------
    // doctor / sources / black box
    // -----------------------------------------------------------------------

    pub fn doctor(&self) -> Result<DoctorResult> {
        let mut checks = self.machine.doctor();
        let stats = self.repository.stats()?;
        checks.push(DoctorCheck::new(
            "database",
            whymycmd_core::CheckState::Ok,
            format!(
                "events={}, schema={}, bytes={}",
                stats.events, stats.schema_version, stats.database_bytes
            ),
        ));
        match self.enforcer.load() {
            Ok(set) if set.rules.is_empty() && self.enforcer.enforcement_enabled() => {
                checks.push(DoctorCheck::new(
                    "rules",
                    whymycmd_core::CheckState::Degraded,
                    "enforcement is enabled but no rules are armed",
                ));
            }
            Ok(set) => checks.push(DoctorCheck::new(
                "rules",
                whymycmd_core::CheckState::Ok,
                format!("rules={}", set.rules.len()),
            )),
            Err(err) => checks.push(DoctorCheck::new(
                "rules",
                whymycmd_core::CheckState::Missing,
                format!("rule set rejected: {err}"),
            )),
        }
        for note in self.enforcer.untrusted() {
            checks.push(DoctorCheck::new(
                "ruleTrust",
                whymycmd_core::CheckState::Missing,
                note,
            ));
        }
        match self.blackbox.status() {
            Ok(status) => checks.push(DoctorCheck::new(
                "blackBoxRecorder",
                if status.enabled {
                    whymycmd_core::CheckState::Ok
                } else {
                    whymycmd_core::CheckState::Degraded
                },
                format!("sessions={}", status.sessions.len()),
            )),
            Err(err) => checks.push(DoctorCheck::new(
                "blackBoxRecorder",
                whymycmd_core::CheckState::Unknown,
                format!("status unavailable: {err}"),
            )),
        }
        Ok(DoctorResult::from_checks(checks))
    }

    fn is_source_enabled(&self, kind: EvidenceKind) -> bool {
        self.enabled_sources
            .lock()
            .expect("source switch lock poisoned")
            .contains(kind)
    }

    pub fn sources_status(&self) -> SourcesResult {
        let checks = self.machine.doctor();
        let sources = EvidenceKind::ALL
            .into_iter()
            .map(|kind| {
                let check_name = doctor_check_name(kind);
                let check = checks
                    .iter()
                    .find(|item| item.name == check_name)
                    .map(|item| item.state)
                    .unwrap_or(whymycmd_core::CheckState::Unknown);
                let detail = checks
                    .iter()
                    .find(|item| item.name == check_name)
                    .map(|item| item.detail.clone())
                    .unwrap_or_else(|| "no dedicated health check".into());
                SourceState {
                    name: kind.as_str().to_string(),
                    kind,
                    enabled: self.is_source_enabled(kind),
                    state: check,
                    detail,
                    lossless: matches!(
                        kind,
                        EvidenceKind::Etw
                            | EvidenceKind::BlackBox
                            | EvidenceKind::LiveSnapshot
                            | EvidenceKind::SecurityLog
                            | EvidenceKind::Sysmon
                            | EvidenceKind::TaskLog
                    ),
                }
            })
            .collect();
        SourcesResult { sources }
    }

    pub fn sources_enable(&self, kind: EvidenceKind) -> SourcesChange {
        let mut enabled = self
            .enabled_sources
            .lock()
            .expect("source switch lock poisoned");
        enabled.insert(kind);
        SourcesChange {
            name: kind.as_str().into(),
            kind,
            enabled: true,
            detail: "source enabled for this session".into(),
        }
    }

    pub fn sources_disable(&self, kind: EvidenceKind) -> SourcesChange {
        let mut enabled = self
            .enabled_sources
            .lock()
            .expect("source switch lock poisoned");
        *enabled = EvidenceSet::from_bits(enabled.bits() & !kind.bit());
        SourcesChange {
            name: kind.as_str().into(),
            kind,
            enabled: false,
            detail: "source disabled for this session".into(),
        }
    }

    pub fn blackbox_on(&self) -> Result<BlackBoxChange> {
        self.require_source(EvidenceKind::BlackBox)?;
        self.blackbox.on()?;
        Ok(BlackBoxChange {
            enabled: true,
            detail: "circular recording enabled".into(),
        })
    }

    pub fn blackbox_off(&self) -> Result<BlackBoxChange> {
        self.require_source(EvidenceKind::BlackBox)?;
        self.blackbox.off()?;
        Ok(BlackBoxChange {
            enabled: false,
            detail: "circular recording disabled".into(),
        })
    }

    pub fn blackbox_status(&self) -> Result<BlackBoxStatusResult> {
        self.require_source(EvidenceKind::BlackBox)?;
        let status = self.blackbox.status()?;
        Ok(BlackBoxStatusResult {
            enabled: status.enabled,
            sessions: status
                .sessions
                .into_iter()
                .map(|session| BlackBoxSessionState {
                    name: session.name,
                    running: session.running,
                    path: session.path.to_string_lossy().into_owned(),
                    size_bytes: session.size_bytes,
                })
                .collect(),
            retained: status.retained.map(TimeRange::from),
            detail: status.detail,
        })
    }

    pub fn blackbox_read(&self) -> Result<BlackBoxReadResult> {
        self.require_source(EvidenceKind::BlackBox)?;
        let read = self.blackbox.read()?;
        Ok(BlackBoxReadResult {
            count: read.events.len(),
            events: read.events,
            unmatched_stops: read.unmatched_stops,
            partial: read.partial,
        })
    }

    // -----------------------------------------------------------------------
    // why / timeline / list / tree
    // -----------------------------------------------------------------------

    /// Resolve a process with the documented order: store, live rebuild,
    /// forensic harvest. Every answer is labelled with its source.
    pub fn why(&self, target: Target) -> Result<WhyResult> {
        let now = whymycmd_core::time::now_ms();
        let mut partial = self.index.partial_notes();
        match target {
            Target::Pid(pid) => {
                let stored = self.repository.by_pid(pid)?;
                if let Some(event) = stored.into_iter().next() {
                    return Ok(WhyResult {
                        answers: vec![self.answer(event, WhySource::Store, false, None)?],
                        partial,
                    });
                }
                if let Some(snapshot) = self.observer.by_pid(pid) {
                    let mut event = event_from_snapshot(&snapshot, self.observer.as_ref(), now);
                    partial.extend(self.enrich_reconstructed(&mut event));
                    return Ok(WhyResult {
                        answers: vec![self.answer(
                            event,
                            WhySource::LiveSnapshot,
                            true,
                            Some("reconstructed from a live process snapshot; no launch was observed".into()),
                        )?],
                        partial,
                    });
                }
                let anchor = self
                    .repository
                    .latest()?
                    .map(|event| event.start_time)
                    .unwrap_or(now);
                let from = anchor.saturating_sub(self.config.history_window_ms);
                let to = anchor.saturating_add(60_000);
                let harvested = self.harvester.harvest(from, to)?;
                partial.extend(self.harvester.notes());
                let found = harvested
                    .into_iter()
                    .find(|event| event.pid == pid)
                    .ok_or(whymycmd_core::Error::NotFound)?;
                let mut found = found;
                partial.extend(self.enrich_reconstructed(&mut found));
                Ok(WhyResult {
                    answers: vec![self.answer(
                        found,
                        WhySource::Forensic,
                        true,
                        Some(
                            "reconstructed from forensic logs; the launch was not observed live"
                                .into(),
                        ),
                    )?],
                    partial,
                })
            }
            Target::Last => {
                if let Some(event) = self.repository.latest()? {
                    return Ok(WhyResult {
                        answers: vec![self.answer(event, WhySource::Store, false, None)?],
                        partial,
                    });
                }
                let mut snapshots = self.observer.snapshot_all()?;
                snapshots.sort_by_key(|snapshot| std::cmp::Reverse(snapshot.start_time));
                if let Some(snapshot) = snapshots.into_iter().next() {
                    let mut event = event_from_snapshot(&snapshot, self.observer.as_ref(), now);
                    partial.extend(self.enrich_reconstructed(&mut event));
                    return Ok(WhyResult {
                        answers: vec![self.answer(
                            event,
                            WhySource::LiveSnapshot,
                            true,
                            Some("reconstructed from a live process snapshot; no launch was observed".into()),
                        )?],
                        partial,
                    });
                }
                let from = now.saturating_sub(self.config.history_window_ms);
                let harvested = self.harvester.harvest(from, now)?;
                partial.extend(self.harvester.notes());
                let mut found = harvested
                    .into_iter()
                    .max_by_key(|event| (event.start_time, event.pid))
                    .ok_or(whymycmd_core::Error::NotFound)?;
                partial.extend(self.enrich_reconstructed(&mut found));
                Ok(WhyResult {
                    answers: vec![self.answer(
                        found,
                        WhySource::Forensic,
                        true,
                        Some(
                            "reconstructed from forensic logs; the launch was not observed live"
                                .into(),
                        ),
                    )?],
                    partial,
                })
            }
            Target::All => {
                let mut events = self.repository.query(&EventFilter {
                    limit: 10_000,
                    ..EventFilter::default()
                })?;
                let mut seen: HashSet<(u32, Ms, String)> =
                    events.iter().map(ProcEvent::identity_key).collect();
                let mut answers = Vec::new();
                for event in events.drain(..) {
                    answers.push(self.answer(event, WhySource::Store, false, None)?);
                }
                let mut snapshots = self.observer.snapshot_all()?;
                snapshots.sort_by_key(|snapshot| std::cmp::Reverse(snapshot.start_time));
                for snapshot in snapshots {
                    let event = event_from_snapshot(&snapshot, self.observer.as_ref(), now);
                    if seen.insert(event.identity_key()) {
                        answers.push(self.answer(
                            event,
                            WhySource::LiveSnapshot,
                            true,
                            Some("reconstructed from a live process snapshot".into()),
                        )?);
                    }
                }
                let from = now.saturating_sub(self.config.history_window_ms);
                for mut event in self.harvester.harvest(from, now)? {
                    if seen.insert(event.identity_key()) {
                        partial.extend(self.enrich_reconstructed(&mut event));
                        answers.push(self.answer(
                            event,
                            WhySource::Forensic,
                            true,
                            Some("reconstructed from forensic logs".into()),
                        )?);
                    }
                }
                partial.extend(self.harvester.notes());
                if answers.is_empty() {
                    return Err(whymycmd_core::Error::NotFound);
                }
                Ok(WhyResult { answers, partial })
            }
        }
    }

    /// Best-effort network/history enrichment for a rebuilt event.
    fn enrich_reconstructed(&self, event: &mut ProcEvent) -> Vec<String> {
        let mut notes = Vec::new();
        whymycmd_why::enrich(event, self.index.as_ref());
        notes.extend(self.index.partial_notes());
        let from = event.start_time.saturating_sub(300_000);
        let to = event.start_time.saturating_add(300_000);
        match self.harvester.network_touches(event.pid, from, to) {
            Ok(touches) if !touches.is_empty() => {
                event.network = touches;
                event.mark(
                    "network",
                    EvidenceKind::Sysmon,
                    whymycmd_core::Confidence::High,
                );
            }
            Ok(_) => {}
            Err(err) => notes.push(format!("network touches unavailable: {err}")),
        }
        if let Some(path) = &event.image_path {
            match self.harvester.execution_history(path) {
                Ok(history) => event.history = history,
                Err(err) => notes.push(format!("execution history unavailable: {err}")),
            }
        }
        notes
    }

    fn answer(
        &self,
        event: ProcEvent,
        source: WhySource,
        reconstructed: bool,
        note: Option<String>,
    ) -> Result<WhyAnswer> {
        Ok(WhyAnswer {
            source,
            pid: event.pid,
            image_name: event.image_name.clone(),
            confidence: event.confidence,
            evidence: event.evidence.clone(),
            chain: event.chain.clone(),
            history: event.history.clone(),
            network: event.network.clone(),
            event,
            reconstructed,
            note,
        })
    }

    pub fn timeline(&self, filter: &EventFilter) -> Result<TimelineResult> {
        let events = self.repository.query(filter)?;
        Ok(TimelineResult {
            count: events.len(),
            from: filter.from,
            to: filter.to,
            events,
        })
    }

    pub fn list(&self, filter: &EventFilter) -> Result<ListResult> {
        let events = self.repository.query(filter)?;
        Ok(ListResult {
            count: events.len(),
            events,
        })
    }

    pub fn tree(&self, pid: u32) -> Result<TreeResult> {
        let mut records = Vec::new();
        let events = self.repository.query(&EventFilter {
            limit: 10_000,
            ..EventFilter::default()
        })?;
        for event in &events {
            records.push(whymycmd_why::ProcessRecord::from_event(event));
        }
        let mut snapshots = self.observer.snapshot_all()?;
        for snapshot in &mut snapshots {
            let mut event = event_from_snapshot(
                snapshot,
                self.observer.as_ref(),
                whymycmd_core::time::now_ms(),
            );
            event.pid = snapshot.pid;
            records.push(whymycmd_why::ProcessRecord::from_event(&event));
        }
        let at = events
            .iter()
            .find(|event| event.pid == pid)
            .map(|event| event.start_time)
            .or_else(|| {
                snapshots
                    .iter()
                    .find(|snapshot| snapshot.pid == pid)
                    .and_then(|snapshot| snapshot.start_time)
            })
            .ok_or(whymycmd_core::Error::NotFound)?;
        let mut tree = whymycmd_why::ProcessTree::new();
        tree.seed(records);
        let mut chain = tree.build_chain(pid, at, whymycmd_why::tree::MAX_CHAIN_DEPTH);
        if chain.first().is_some_and(|link| link.pid == pid) {
            chain.remove(0);
        }
        let reconstructed = !events.iter().any(|event| event.pid == pid);
        let descendants = tree
            .live_descendants_at(pid, at)
            .into_iter()
            .filter(|candidate| *candidate != pid)
            .collect();
        Ok(TreeResult {
            pid,
            chain,
            descendants,
            reconstructed,
            note: reconstructed
                .then(|| "chain reconstructed from a live snapshot, not observed at launch".into()),
        })
    }

    // -----------------------------------------------------------------------
    // watch / trap / kill
    // -----------------------------------------------------------------------

    /// Run the capture source until `stop` is set, heartbeating the ledger.
    pub fn watch(&self, stop: &StopFlag) -> Result<WatchResult> {
        let kind = self.source.kind();
        self.require_source(kind)?;
        let started = whymycmd_core::time::now_ms();
        let session = self.repository.begin_watch(WatchKind::Window, started)?;
        let before = self.sink.accepted();
        let done = Arc::new(AtomicBool::new(false));
        let heartbeat = {
            let repository = self.repository.clone();
            let stop = stop.clone();
            let done = done.clone();
            let interval = Duration::from_millis(self.config.heartbeat_ms.max(1));
            let id = session.id;
            std::thread::spawn(move || {
                while !stop.is_set() && !done.load(Ordering::Relaxed) {
                    std::thread::sleep(interval);
                    if !stop.is_set() && !done.load(Ordering::Relaxed) {
                        let _ = repository.beat_watch(id, whymycmd_core::time::now_ms());
                    }
                }
            })
        };
        let run = self.source.run(self.sink.as_ref(), stop);
        done.store(true, Ordering::Relaxed);
        let _ = heartbeat.join();
        let ended = whymycmd_core::time::now_ms();
        self.repository.end_watch(session.id, ended)?;
        run?;
        Ok(WatchResult {
            started,
            ended,
            events: (self.sink.accepted() - before) as usize,
            source: kind,
            lossless: self.source.is_lossless(),
            stopped_by_flag: stop.is_set(),
            partial: self.index.partial_notes(),
        })
    }

    /// Arm a temporary rule that closes itself at the deadline.
    pub fn trap(&self, request: TrapRequest) -> Result<TrapResult> {
        let name = if request.name.trim().is_empty() {
            format!("trap-{}", whymycmd_core::time::now_ms().unsigned_abs())
        } else {
            request.name.clone()
        };
        let mut predicates = vec![Predicate::Image(Pattern::new_ci(
            &request.image,
            whymycmd_rules::PatternMode::Equals,
        )?)];
        if request.window != whymycmd_core::WindowVisibility::Unknown {
            predicates.push(Predicate::WindowState(request.window));
        }
        if matches!(
            request.action,
            RuleAction::Hide | RuleAction::Suspend | RuleAction::Kill | RuleAction::KillTree
        ) {
            return Err(whymycmd_core::Error::InvalidInput(
                "a temporary trap cannot use a destructive action".into(),
            ));
        }
        let rule = Rule::new(name.clone(), request.action, predicates);
        let mut set = self.enforcer.load()?;
        if set.rules.iter().any(|item| item.name == name) {
            return Err(whymycmd_core::Error::Config(format!(
                "rule already exists: {name}"
            )));
        }
        set.rules.push(rule);
        save_via_handover(self.enforcer.as_ref(), &set, &self.config.handover_context)?;
        let deadline = whymycmd_core::time::now_ms().saturating_add(request.duration_ms as Ms);
        let trap = TrapResult {
            name: name.clone(),
            action: request.action,
            deadline,
            armed: true,
            expired: false,
        };
        self.traps
            .lock()
            .expect("trap lock poisoned")
            .insert(name.clone(), trap.clone());
        let enforcer = self.enforcer.clone();
        let traps = self.traps.clone();
        let rule_name = name.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(request.duration_ms));
            expire_trap(enforcer.as_ref(), &traps, &rule_name);
        });
        Ok(trap)
    }

    pub fn trap_status(&self, name: &str) -> Option<TrapResult> {
        self.traps
            .lock()
            .expect("trap lock poisoned")
            .get(name)
            .cloned()
    }

    /// Explicit expiry, useful for deterministic shutdown or replay tools.
    pub fn trap_expire(&self, name: &str) -> Result<TrapResult> {
        expire_trap(self.enforcer.as_ref(), &self.traps, name).ok_or(whymycmd_core::Error::NotFound)
    }

    pub fn kill(&self, pid: u32, tree: bool) -> Result<KillResult> {
        if !self.observer.is_elevated() {
            return Err(whymycmd_core::Error::Elevated);
        }
        let snapshot = self
            .observer
            .by_pid(pid)
            .ok_or(whymycmd_core::Error::NotFound)?;
        let expected = snapshot
            .start_time
            .ok_or_else(|| whymycmd_core::Error::InvalidInput("start time unknown".into()))?;
        let outcome = self.observer.terminate_verified(pid, expected, tree)?;
        Ok(KillResult {
            pid,
            tree,
            terminated: outcome.terminated,
            skipped: outcome.skipped,
            elevated_required: false,
        })
    }

    // -----------------------------------------------------------------------
    // rules
    // -----------------------------------------------------------------------

    pub fn rules_list(&self) -> Result<RulesResult> {
        let set = self.enforcer.load()?;
        Ok(RulesResult {
            name: set.name,
            schema_version: set.schema_version,
            rules: set.rules.iter().map(RuleSummary::from).collect(),
            enforcement_enabled: self.enforcer.enforcement_enabled(),
            untrusted: self.enforcer.untrusted(),
            partial: self.index.partial_notes(),
        })
    }

    /// Add a rule. The mutation is returned as a request-bound handover
    /// package so the caller can deliver envelope and hash over separate
    /// authenticated channels. The local save is performed here through the
    /// same encode/verify/apply path.
    pub fn rules_add(&self, rule: Rule) -> Result<RuleMutation> {
        rule.validate()?;
        let mut set = self.enforcer.load()?;
        if set.rules.iter().any(|item| item.name == rule.name) {
            return Err(whymycmd_core::Error::Config(format!(
                "rule already exists: {}",
                rule.name
            )));
        }
        set.rules.push(rule.clone());
        let package =
            save_via_handover(self.enforcer.as_ref(), &set, &self.config.handover_context)?;
        Ok(RuleMutation {
            name: rule.name,
            enabled: rule.enabled,
            action: rule.action,
            handover: package,
        })
    }

    pub fn rules_remove(&self, name: &str) -> Result<RuleMutation> {
        let set = self.enforcer.load()?;
        let removed = set
            .rules
            .iter()
            .find(|rule| rule.name == name)
            .ok_or(whymycmd_core::Error::NotFound)?
            .clone();
        let kept: Vec<Rule> = set
            .rules
            .into_iter()
            .filter(|rule| rule.name != name)
            .collect();
        let package = save_via_handover(
            self.enforcer.as_ref(),
            &RuleSet::new(set.name, kept),
            &self.config.handover_context,
        )?;
        Ok(RuleMutation {
            name: removed.name,
            enabled: removed.enabled,
            action: removed.action,
            handover: package,
        })
    }

    pub fn rules_toggle(&self, name: &str, enabled: bool) -> Result<RuleMutation> {
        let set = self.enforcer.load()?;
        let mut found = None;
        let mut rules = Vec::new();
        for mut rule in set.rules {
            if rule.name == name {
                rule.enabled = enabled;
                found = Some(rule.clone());
            }
            rules.push(rule);
        }
        let mut rule = found.ok_or(whymycmd_core::Error::NotFound)?;
        rule.enabled = enabled;
        let package = save_via_handover(
            self.enforcer.as_ref(),
            &RuleSet::new(set.name, rules),
            &self.config.handover_context,
        )?;
        Ok(RuleMutation {
            name: rule.name,
            enabled: rule.enabled,
            action: rule.action,
            handover: package,
        })
    }

    pub fn rules_set_enforcement(&self, enabled: bool) {
        self.enforcer.set_enforcement(enabled);
    }

    /// Apply a handover package whose hash arrived over a trusted channel.
    /// A swapped envelope or a wrong hash is rejected before parsing.
    pub fn rules_apply_handover(&self, envelope_hex: &str, hash_hex: &str) -> Result<RulesResult> {
        let bytes = hex_decode(envelope_hex)?;
        let verified = apply_handover(&bytes, &hex_decode(hash_hex)?)?;
        self.enforcer.save(&verified)?;
        self.rules_list()
    }

    pub fn rules_test(&self, filter: &EventFilter) -> Result<RuleTestResult> {
        let set = self.enforcer.load()?;
        let events = self.repository.query(filter)?;
        let hits = set.backtest(events.iter());
        Ok(RuleTestResult {
            tested: events.len(),
            hits: hits
                .into_iter()
                .map(|hit| RuleHit {
                    rule_name: hit.rule_name,
                    action: hit.action,
                    count: hit.count,
                    guard_blocked: hit.guard_blocked,
                })
                .collect(),
        })
    }

    // -----------------------------------------------------------------------
    // coverage / export / maintenance / installation
    // -----------------------------------------------------------------------

    /// Combine the watch ledger, forensic power report and black-box retained
    /// range. Machine-off time is never reported as a blind spot.
    pub fn coverage(&self, from: Ms, to: Ms) -> Result<CoverageResult> {
        self.require_source(EvidenceKind::PowerLog)?;
        let mut spans = self.repository.spans()?;
        let black_box = if self.is_source_enabled(EvidenceKind::BlackBox) {
            self.blackbox
                .retained_range()
                .ok()
                .flatten()
                .map(TimeRange::from)
        } else {
            None
        };
        if let Some(range) = &black_box {
            spans.push(CoverageSpan::new(WatchKind::BlackBox, range.from, range.to));
        }
        let mut power = self.repository.power_spans()?;
        let report = self.harvester.power_report(from, to)?;
        power.extend(report.spans.iter().cloned());
        let power = merge_power(&power);
        let machine_up_ms: i64 = if power.is_empty() {
            spans.iter().map(CoverageSpan::duration_ms).sum()
        } else {
            power.iter().map(PowerSpan::duration_ms).sum()
        };
        let mut blind_while_up = Vec::new();
        let watch_intervals: Vec<(Ms, Ms)> = spans
            .iter()
            .map(|span| (span.started, span.ended))
            .collect();
        for on in &power {
            for (start, end) in uncovered(on.started, on.ended, &watch_intervals) {
                blind_while_up.push(CoverageSpan::new(WatchKind::Window, start, end));
            }
        }
        let mut blind_while_off = Vec::new();
        let mut machine_off_ms = 0i64;
        for pair in power.windows(2) {
            if pair[1].started > pair[0].ended {
                let span = CoverageSpan::new(WatchKind::Window, pair[0].ended, pair[1].started);
                machine_off_ms += span.duration_ms();
                blind_while_off.push(span);
            }
        }
        let mut uncertain = report.uncertain.clone();
        uncertain.extend(self.harvester.notes().into_iter().filter(|note| {
            note.to_ascii_lowercase().contains("power") || note.contains("truncated")
        }));
        if power.is_empty() {
            uncertain.push("machine state could not be established from power logs".into());
            blind_while_up.clear();
        }
        let watched_ms: i64 = spans.iter().map(CoverageSpan::duration_ms).sum();
        let share = if machine_up_ms > 0 {
            (watched_ms as f64 / machine_up_ms as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Ok(CoverageResult {
            spans,
            watched_ms,
            machine_up_ms,
            machine_off_ms,
            share,
            blind_while_up,
            blind_while_off,
            uncertain,
            forensic_uncertain: report.uncertain,
            black_box,
        })
    }

    /// Export to any `Write`, optionally harvesting forensic events first.
    pub fn export_to_writer<W: Write>(
        &self,
        request: &ExportRequest,
        writer: &mut W,
    ) -> Result<ExportResult> {
        let mut events = self.repository.query(&request.filter)?;
        let mut seen: HashSet<(u32, Ms, String)> =
            events.iter().map(ProcEvent::identity_key).collect();
        let mut partial = Vec::new();
        if request.include_forensic {
            self.require_source(EvidenceKind::SecurityLog)?;
            let now = whymycmd_core::time::now_ms();
            let from = request
                .filter
                .from
                .unwrap_or_else(|| now.saturating_sub(self.config.history_window_ms));
            let to = request.filter.to.unwrap_or(now);
            for mut event in self.harvester.harvest(from, to)? {
                self.enrich_reconstructed(&mut event);
                self.repository.upsert(&event)?;
                if seen.insert(event.identity_key()) {
                    events.push(event);
                }
            }
            partial.extend(self.harvester.notes());
        }
        events.sort_by_key(|event| (event.start_time, event.pid));
        let count = events.len();
        let bytes_written = {
            let mut buffer = Vec::new();
            whymycmd_store::export(&events, request.format, &mut buffer)?;
            writer.write_all(&buffer)?;
            buffer.len() as u64
        };
        let schema_version = matches!(
            request.format,
            ExportFormat::Jsonl | ExportFormat::Ecs | ExportFormat::JsonLd
        )
        .then_some(whymycmd_store::JSON_SCHEMA_VERSION)
        .unwrap_or(0);
        Ok(ExportResult {
            format: request.format.as_str().into(),
            path: None,
            bytes: bytes_written,
            events: count,
            schema_version,
            harvested: request.include_forensic,
            partial,
        })
    }

    /// Export to a validated file under the configured exports directory.
    pub fn export_to_file(&self, request: &ExportRequest, name: &str) -> Result<ExportResult> {
        if !whymycmd_system::valid_temp_component(name) {
            return Err(whymycmd_core::Error::InvalidInput(
                "export name must be a plain file name".into(),
            ));
        }
        let path = self.paths.exports.join(name);
        std::fs::create_dir_all(&self.paths.exports)?;
        let mut temp = tempfile::Builder::new()
            .prefix(".whymycmd-export-")
            .suffix(".tmp")
            .tempfile_in(&self.paths.exports)?;
        let result = self.export_to_writer(request, &mut temp)?;
        temp.as_file_mut().sync_all()?;
        temp.persist(&path)
            .map_err(|err| whymycmd_core::Error::Io(err.error))?;
        Ok(ExportResult {
            path: Some(path.to_string_lossy().into_owned()),
            ..result
        })
    }

    pub fn install(&self, sources: &[PathBuf], with_shortcut: bool) -> Result<InstallResult> {
        self.machine.install(sources, with_shortcut)
    }

    /// Per-user uninstall, with marker-gated data purge as a separate step.
    pub fn uninstall(&self, purge: bool) -> Result<UninstallResult> {
        let mut result = self
            .machine
            .uninstall(false, Some(self.paths.root.clone()))?;
        if purge {
            let marker = self.paths.root.join(whymycmd_store::PURGE_MARKER);
            if !marker.is_file() {
                return Err(whymycmd_core::Error::InvalidInput(format!(
                    "refusing data purge: marker {} is missing",
                    marker.display()
                )));
            }
            let report = whymycmd_store::purge(&self.paths)?;
            result.removed_files.extend(
                report
                    .removed
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned()),
            );
            result.purged = true;
        }
        Ok(result)
    }

    pub fn prune(&self) -> Result<PruneResult> {
        let settings = self
            .settings
            .lock()
            .expect("settings lock poisoned")
            .clone();
        let report = self.repository.prune_at(
            whymycmd_core::time::now_ms(),
            settings.retention_days,
            settings.max_db_mb,
        )?;
        Ok(PruneResult {
            removed: report.removed,
            reclaimed_bytes: report.reclaimed_bytes,
            passes: report.passes,
        })
    }

    pub fn service_status(&self) -> Result<ServiceResult> {
        let running = self.observer.snapshot_all()?.iter().any(|snapshot| {
            snapshot
                .image_name
                .eq_ignore_ascii_case("whymycmd-service.exe")
        });
        self.machine.service_status(running)
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn doctor_check_name(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::Etw => "etw",
        EvidenceKind::BlackBox => "blackBox",
        EvidenceKind::Sysmon => "sysmon",
        EvidenceKind::SecurityLog => "securityAudit",
        EvidenceKind::ScriptBlockLog => "scriptBlockAudit",
        EvidenceKind::TaskLog => "taskLog",
        EvidenceKind::Prefetch => "prefetch",
        _ => "",
    }
}

/// `system::snapshot()` facts adapted into a core event with live provenance.
fn event_from_snapshot(
    snapshot: &whymycmd_capture::ProcessSnapshot,
    observer: &dyn ProcessObserver,
    now: Ms,
) -> ProcEvent {
    let start = snapshot.start_time.unwrap_or(now);
    let mut event = ProcEvent::builder(snapshot.pid, snapshot.image_name.clone(), start)
        .parent_pid(snapshot.parent_pid)
        .image_path(snapshot.image_path.clone())
        .command_line(snapshot.command_line.clone())
        .user_name(snapshot.user_name.clone())
        .user_sid(snapshot.user_sid.clone())
        .session_id(snapshot.session_id)
        .source(EvidenceKind::LiveSnapshot)
        .confidence(Confidence::High)
        .build();
    event.mark("pid", EvidenceKind::LiveSnapshot, Confidence::Certain);
    event.mark("startTime", EvidenceKind::LiveSnapshot, Confidence::High);
    event.mark("imageName", EvidenceKind::LiveSnapshot, Confidence::Certain);
    let parents = observer.snapshot_all().ok();
    if let Some(parent) = parents
        .as_ref()
        .and_then(|items| items.iter().find(|item| item.pid == snapshot.parent_pid))
    {
        event.parent_image_name = Some(parent.image_name.clone());
        event.parent_command_line = parent.command_line.clone();
        event.mark(
            "parentImageName",
            EvidenceKind::LiveSnapshot,
            Confidence::High,
        );
    }
    let mut chain = observer.ancestors(snapshot.pid, whymycmd_why::tree::MAX_CHAIN_DEPTH);
    if chain.first().is_some_and(|link| link.pid == snapshot.pid) {
        chain.remove(0);
    }
    event.chain = chain;
    event
}

fn save_via_handover(
    enforcer: &dyn RuleEnforcer,
    set: &RuleSet,
    context: &[u8],
) -> Result<HandoverPackage> {
    let envelope = encode_handover_with_context(set, context)?;
    let hash = handover_hash(&envelope)?;
    let verified = apply_handover(&envelope, &hash)?;
    enforcer.save(&verified)?;
    Ok(HandoverPackage {
        envelope_hex: hex_encode(&envelope),
        hash_hex: handover_hash_hex(&envelope)?,
        context_hex: hex_encode(context),
    })
}

fn expire_trap(
    enforcer: &dyn RuleEnforcer,
    traps: &Mutex<HashMap<String, TrapResult>>,
    name: &str,
) -> Option<TrapResult> {
    let current = traps
        .lock()
        .expect("trap lock poisoned")
        .get(name)
        .cloned()?;
    if current.expired {
        return Some(current);
    }
    let mut set = enforcer.load().ok()?;
    set.rules.retain(|rule| rule.name != name);
    let _ = enforcer.save(&set);
    let expired = TrapResult {
        expired: true,
        armed: false,
        ..current
    };
    traps
        .lock()
        .expect("trap lock poisoned")
        .insert(name.to_string(), expired.clone());
    Some(expired)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(whymycmd_core::Error::InvalidInput(
            "hex string has an odd length".into(),
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16).ok_or_else(|| {
            whymycmd_core::Error::InvalidInput("hex string is not hexadecimal".into())
        })?;
        let low = (pair[1] as char).to_digit(16).ok_or_else(|| {
            whymycmd_core::Error::InvalidInput("hex string is not hexadecimal".into())
        })?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

fn merge_power(spans: &[PowerSpan]) -> Vec<PowerSpan> {
    let mut sorted: Vec<PowerSpan> = spans.to_vec();
    sorted.sort_by_key(|span| (span.started, span.ended));
    let mut out: Vec<PowerSpan> = Vec::new();
    for span in sorted {
        if let Some(last) = out.last_mut() {
            if span.started <= last.ended {
                last.ended = last.ended.max(span.ended);
                continue;
            }
        }
        out.push(span);
    }
    out
}

fn uncovered(start: Ms, end: Ms, intervals: &[(Ms, Ms)]) -> Vec<(Ms, Ms)> {
    if end <= start {
        return Vec::new();
    }
    let mut covered: Vec<(Ms, Ms)> = intervals
        .iter()
        .filter_map(|&(a, b)| {
            let a = a.max(start);
            let b = b.min(end);
            (b > a).then_some((a, b))
        })
        .collect();
    covered.sort_by_key(|interval| (interval.0, interval.1));
    let mut out = Vec::new();
    let mut cursor = start;
    for (a, b) in covered {
        if a > cursor {
            out.push((cursor, a));
        }
        cursor = cursor.max(b);
    }
    if cursor < end {
        out.push((cursor, end));
    }
    out
}
