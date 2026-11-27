//! Facade integration tests: fakes only, no elevation, ETW or network.

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use whymycmd_app::adapters::ObserverSnapshots;
use whymycmd_app::ports::{
    BlackBoxPort, CollectingNotifier, EventRepository, EvidenceHarvester, MachineAccess,
    ProcessObserver, RuleEnforcer, ScriptedSource, SettingsPort,
};
use whymycmd_app::{App, AppConfig, ExportRequest, Ports, Target};
use whymycmd_capture::{
    BlackBoxRead, BlackBoxSessionStatus, BlackBoxStatus, CaptureConfig, CaptureEngine,
    ProcessSnapshot, SnapshotProvider,
};
use whymycmd_core::{
    AncestorLink, CheckState, CoverageSpan, DoctorCheck, EventFilter, EvidenceKind, EvidenceSet,
    ExecutionHistory, ExportFormat, Ms, NetworkTouch, Paths, PowerSpan, ProcEvent, ProcessSource,
    Result, RuleAction, Settings, StopFlag, WatchKind,
};
use whymycmd_forensic::PowerReport;
use whymycmd_rules::{Pattern, Predicate, Rule, RuleSet};
use whymycmd_store::{PruneReport, StoreStats, WatchSession};

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FakeRepo {
    events: Mutex<Vec<ProcEvent>>,
    spans: Mutex<Vec<CoverageSpan>>,
    power: Mutex<Vec<PowerSpan>>,
    sessions: Mutex<Vec<(i64, WatchKind, Ms, Ms)>>,
    next_id: AtomicI64,
}

impl FakeRepo {
    fn seed(&self, event: ProcEvent) {
        self.events.lock().unwrap().push(event);
    }

    fn set_spans(&self, spans: Vec<CoverageSpan>) {
        *self.spans.lock().unwrap() = spans;
    }

    fn set_power(&self, spans: Vec<PowerSpan>) {
        *self.power.lock().unwrap() = spans;
    }
}

impl EventRepository for FakeRepo {
    fn upsert(&self, event: &ProcEvent) -> Result<i64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut event = event.clone();
        event.id = Some(id);
        self.events.lock().unwrap().push(event);
        Ok(id)
    }

    fn query(&self, filter: &EventFilter) -> Result<Vec<ProcEvent>> {
        let limit = EventFilter::clamp_limit(filter.limit);
        let mut out: Vec<_> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| filter.matches(event))
            .take(limit)
            .cloned()
            .collect();
        out.sort_by_key(|event| std::cmp::Reverse(event.start_time));
        Ok(out)
    }

    fn latest(&self) -> Result<Option<ProcEvent>> {
        Ok(self
            .events
            .lock()
            .unwrap()
            .iter()
            .max_by_key(|e| e.start_time)
            .cloned())
    }

    fn by_pid(&self, pid: u32) -> Result<Vec<ProcEvent>> {
        Ok(self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.pid == pid)
            .cloned()
            .collect())
    }

    fn by_id(&self, id: i64) -> Result<Option<ProcEvent>> {
        Ok(self
            .events
            .lock()
            .unwrap()
            .iter()
            .find(|event| event.id == Some(id))
            .cloned())
    }

    fn stats(&self) -> Result<StoreStats> {
        Ok(StoreStats {
            events: self.events.lock().unwrap().len() as u64,
            earliest_ms: None,
            latest_ms: None,
            database_bytes: 4096,
            schema_version: 3,
        })
    }

    fn prune_at(&self, _now: Ms, _days: u32, _max_mb: u32) -> Result<PruneReport> {
        Ok(PruneReport {
            removed: 2,
            reclaimed_bytes: 8192,
            passes: 1,
        })
    }

    fn begin_watch(&self, kind: WatchKind, started: Ms) -> Result<WatchSession> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        self.sessions
            .lock()
            .unwrap()
            .push((id, kind, started, started));
        Ok(WatchSession {
            id,
            kind,
            started,
            last_beat: started,
            ended: None,
        })
    }

    fn beat_watch(&self, id: i64, at: Ms) -> Result<()> {
        for session in self.sessions.lock().unwrap().iter_mut() {
            if session.0 == id {
                session.3 = session.3.max(at);
            }
        }
        Ok(())
    }

    fn end_watch(&self, id: i64, ended: Ms) -> Result<()> {
        for session in self.sessions.lock().unwrap().iter_mut() {
            if session.0 == id {
                session.3 = session.3.max(ended);
            }
        }
        Ok(())
    }

    fn close_stale_watches(&self, _now: Ms, _stale_after_ms: i64) -> Result<u64> {
        Ok(0)
    }

    fn spans(&self) -> Result<Vec<CoverageSpan>> {
        Ok(self.spans.lock().unwrap().clone())
    }

    fn power_spans(&self) -> Result<Vec<PowerSpan>> {
        Ok(self.power.lock().unwrap().clone())
    }

    fn upsert_power_span(&self, started: Ms, ended: Ms) -> Result<()> {
        self.power
            .lock()
            .unwrap()
            .push(PowerSpan { started, ended });
        Ok(())
    }
}

#[derive(Debug, Default)]
struct FakeHarvester {
    events: Mutex<Vec<ProcEvent>>,
    power: Mutex<PowerReport>,
    touches: Mutex<Vec<NetworkTouch>>,
    notes: Mutex<Vec<String>>,
    fail_index: Mutex<bool>,
}

impl FakeHarvester {
    fn seed(&self, event: ProcEvent) {
        self.events.lock().unwrap().push(event);
    }

    fn set_power(&self, report: PowerReport) {
        *self.power.lock().unwrap() = report;
    }
}

impl EvidenceHarvester for FakeHarvester {
    fn harvest(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>> {
        Ok(self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.start_time >= from && event.start_time <= to)
            .cloned()
            .collect())
    }

    fn around(&self, moment: Ms, radius: Ms) -> Result<Vec<ProcEvent>> {
        if *self.fail_index.lock().unwrap() {
            return Err(whymycmd_core::Error::Windows("no task log".into()));
        }
        self.harvest(moment.saturating_sub(radius), moment.saturating_add(radius))
    }

    fn power_report(&self, _from: Ms, _to: Ms) -> Result<PowerReport> {
        Ok(self.power.lock().unwrap().clone())
    }

    fn network_touches(&self, pid: u32, from: Ms, to: Ms) -> Result<Vec<NetworkTouch>> {
        Ok(self
            .touches
            .lock()
            .unwrap()
            .iter()
            .filter(|touch| touch.pid_placeholder() == pid && touch.at >= from && touch.at <= to)
            .cloned()
            .collect())
    }

    fn execution_history(&self, _image_path: &str) -> Result<ExecutionHistory> {
        Ok(ExecutionHistory::default())
    }

    fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap().clone()
    }
}

// `NetworkTouch` has no pid; the fake stores touches with the pid encoded in
// the destination for the purpose of this test.
trait TouchPid {
    fn pid_placeholder(&self) -> u32;
}

impl TouchPid for NetworkTouch {
    fn pid_placeholder(&self) -> u32 {
        self.destination
            .split(':')
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    }
}

#[derive(Debug, Default)]
struct FakeObserver {
    snapshots: Mutex<Vec<ProcessSnapshot>>,
    elevated: Mutex<bool>,
    ancestors: Mutex<Vec<AncestorLink>>,
    kills: Mutex<whymycmd_app::KillOutcome>,
}

impl FakeObserver {
    fn seed(&self, snapshot: ProcessSnapshot) {
        self.snapshots.lock().unwrap().push(snapshot);
    }
}

impl SnapshotProvider for FakeObserver {
    fn snapshot(&self, pid: u32) -> Option<ProcessSnapshot> {
        self.snapshots
            .lock()
            .unwrap()
            .iter()
            .find(|item| item.pid == pid)
            .cloned()
    }

    fn ancestors(&self, _pid: u32, _max_depth: usize) -> Vec<AncestorLink> {
        self.ancestors.lock().unwrap().clone()
    }
}

impl ProcessObserver for FakeObserver {
    fn snapshot_all(&self) -> Result<Vec<ProcessSnapshot>> {
        Ok(self.snapshots.lock().unwrap().clone())
    }

    fn by_pid(&self, pid: u32) -> Option<ProcessSnapshot> {
        SnapshotProvider::snapshot(self, pid)
    }

    fn terminate_verified(
        &self,
        _pid: u32,
        _expected_start: Ms,
        _tree: bool,
    ) -> Result<whymycmd_app::KillOutcome> {
        Ok(self.kills.lock().unwrap().clone())
    }

    fn is_elevated(&self) -> bool {
        *self.elevated.lock().unwrap()
    }
}

#[derive(Debug)]
struct FakeRules {
    set: Mutex<RuleSet>,
    enforcement: Mutex<bool>,
    untrusted: Mutex<Vec<String>>,
}

impl FakeRules {
    fn new(set: RuleSet, enforcement: bool) -> Self {
        Self {
            set: Mutex::new(set),
            enforcement: Mutex::new(enforcement),
            untrusted: Mutex::new(Vec::new()),
        }
    }

    fn has(&self, name: &str) -> bool {
        self.set
            .lock()
            .unwrap()
            .rules
            .iter()
            .any(|r| r.name == name)
    }
}

impl RuleEnforcer for FakeRules {
    fn load(&self) -> Result<RuleSet> {
        Ok(self.set.lock().unwrap().clone())
    }

    fn save(&self, set: &RuleSet) -> Result<()> {
        *self.set.lock().unwrap() = set.clone();
        Ok(())
    }

    fn add(&self, rule: &Rule) -> Result<()> {
        self.set.lock().unwrap().rules.push(rule.clone());
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<()> {
        self.set.lock().unwrap().rules.retain(|r| r.name != name);
        Ok(())
    }

    fn toggle(&self, name: &str, enabled: bool) -> Result<()> {
        for rule in self.set.lock().unwrap().rules.iter_mut() {
            if rule.name == name {
                rule.enabled = enabled;
            }
        }
        Ok(())
    }

    fn decision(&self, event: &ProcEvent) -> Option<whymycmd_app::RuleDecision> {
        self.set
            .lock()
            .unwrap()
            .evaluate(event)
            .map(whymycmd_app::RuleDecision::from)
    }

    fn enforcement_enabled(&self) -> bool {
        *self.enforcement.lock().unwrap()
    }

    fn set_enforcement(&self, enabled: bool) {
        *self.enforcement.lock().unwrap() = enabled;
    }

    fn untrusted(&self) -> Vec<String> {
        self.untrusted.lock().unwrap().clone()
    }
}

#[derive(Debug, Default)]
struct FakeMachine {
    checks: Mutex<Vec<DoctorCheck>>,
    installs: AtomicUsize,
    uninstalls: AtomicUsize,
}

impl MachineAccess for FakeMachine {
    fn doctor(&self) -> Vec<DoctorCheck> {
        self.checks.lock().unwrap().clone()
    }

    fn install(
        &self,
        _sources: &[PathBuf],
        _with_shortcut: bool,
    ) -> Result<whymycmd_app::InstallResult> {
        self.installs.fetch_add(1, Ordering::Relaxed);
        Ok(whymycmd_app::InstallResult {
            install_dir: "C:\\Users\\test\\Programs\\whymycmd".into(),
            copied: vec![],
            shortcut: None,
            path_updated: true,
        })
    }

    fn uninstall(
        &self,
        _purge: bool,
        _data_root: Option<PathBuf>,
    ) -> Result<whymycmd_app::UninstallResult> {
        self.uninstalls.fetch_add(1, Ordering::Relaxed);
        Ok(whymycmd_app::UninstallResult::default())
    }

    fn service_status(&self, running: bool) -> Result<whymycmd_app::ServiceResult> {
        Ok(whymycmd_app::ServiceResult {
            name: "whymycmd".into(),
            state: if running {
                CheckState::Ok
            } else {
                CheckState::Missing
            },
            running,
            binary: None,
            detail: vec!["fake service".into()],
        })
    }
}

#[derive(Debug)]
struct FakeBlackBox {
    enabled: Mutex<bool>,
    retained: Mutex<Option<(Ms, Ms)>>,
    deny_elevation: bool,
}

impl FakeBlackBox {
    fn new(retained: Option<(Ms, Ms)>) -> Self {
        Self {
            enabled: Mutex::new(false),
            retained: Mutex::new(retained),
            deny_elevation: false,
        }
    }
}

impl BlackBoxPort for FakeBlackBox {
    fn on(&self) -> Result<()> {
        if self.deny_elevation {
            return Err(whymycmd_core::Error::Elevated);
        }
        *self.enabled.lock().unwrap() = true;
        Ok(())
    }

    fn off(&self) -> Result<()> {
        if self.deny_elevation {
            return Err(whymycmd_core::Error::Elevated);
        }
        *self.enabled.lock().unwrap() = false;
        Ok(())
    }

    fn status(&self) -> Result<BlackBoxStatus> {
        Ok(BlackBoxStatus {
            enabled: *self.enabled.lock().unwrap(),
            sessions: vec![BlackBoxSessionStatus {
                name: "bbproc".into(),
                running: false,
                path: PathBuf::from("trace.etl"),
                size_bytes: 0,
            }],
            retained: *self.retained.lock().unwrap(),
            detail: vec![],
        })
    }

    fn read(&self) -> Result<BlackBoxRead> {
        Ok(BlackBoxRead::default())
    }

    fn retained_range(&self) -> Result<Option<(Ms, Ms)>> {
        Ok(*self.retained.lock().unwrap())
    }
}

#[derive(Debug, Default)]
struct FakeSettings(Mutex<Settings>);

impl SettingsPort for FakeSettings {
    fn load(&self) -> Result<Settings> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, settings: &Settings) -> Result<()> {
        *self.0.lock().unwrap() = settings.clone();
        Ok(())
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    paths: Paths,
    repo: Arc<FakeRepo>,
    harvester: Arc<FakeHarvester>,
    observer: Arc<FakeObserver>,
    rules: Arc<FakeRules>,
    machine: Arc<FakeMachine>,
    notifier: Arc<CollectingNotifier>,
    app: App,
}

impl Rig {
    fn new() -> Self {
        Self::with_config(AppConfig::default())
    }

    fn with_blackbox_range(config: AppConfig, retained: Option<(Ms, Ms)>) -> Self {
        let dir = tempfile::tempdir_in("C:/Users/kngal/AppData/Local/Temp/opencode").unwrap();
        let paths = Paths::with_root(dir.path().join("home")).unwrap();
        let repo = Arc::new(FakeRepo::default());
        let harvester = Arc::new(FakeHarvester::default());
        let observer = Arc::new(FakeObserver::default());
        let rules = Arc::new(FakeRules::new(
            RuleSet::new("rules", vec![]),
            config.enforcement_enabled,
        ));
        let machine = Arc::new(FakeMachine::default());
        let notifier = Arc::new(CollectingNotifier::new());
        let ports = Ports::new(
            repo.clone(),
            harvester.clone(),
            observer.clone(),
            rules.clone(),
            machine.clone(),
            Arc::new(FakeBlackBox::new(retained)),
            Arc::new(FakeSettings::default()),
        )
        .with_notifier(notifier.clone());
        let app = App::with_ports(&paths, config, ports).unwrap();
        Self {
            _dir: dir,
            paths,
            repo,
            harvester,
            observer,
            rules,
            machine,
            notifier,
            app,
        }
    }

    fn with_config(config: AppConfig) -> Self {
        Self::with_blackbox_range(config, Some((1_200, 2_200)))
    }
}

fn event(pid: u32, image: &str, start: Ms) -> ProcEvent {
    ProcEvent::builder(pid, image, start)
        .source(EvidenceKind::Etw)
        .build()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn why_fallback_order_store_live_forensic() {
    let rig = Rig::new();

    rig.repo.seed(event(100, "cmd.exe", 1_000));
    let answer = rig.app.why(Target::Pid(100)).unwrap().answers.remove(0);
    assert_eq!(answer.source, whymycmd_app::WhySource::Store);
    assert!(!answer.reconstructed);
    assert_eq!(answer.pid, 100);

    rig.observer.seed(ProcessSnapshot {
        pid: 200,
        parent_pid: 4,
        image_name: "powershell.exe".into(),
        image_path: Some("C:\\Windows\\System32\\powershell.exe".into()),
        command_line: Some("powershell -enc AAAA".into()),
        start_time: Some(2_000),
        session_id: 1,
        user_name: Some("alice".into()),
        user_sid: None,
    });
    let answer = rig.app.why(Target::Pid(200)).unwrap().answers.remove(0);
    assert_eq!(answer.source, whymycmd_app::WhySource::LiveSnapshot);
    assert!(answer.reconstructed);
    assert!(answer.note.unwrap().contains("reconstructed"));
    assert!(answer.event.decoded.is_some());
    assert!(answer.event.attribution.is_some());

    rig.harvester.seed(event(300, "pwsh.exe", 3_000));
    let answer = rig.app.why(Target::Pid(300)).unwrap().answers.remove(0);
    assert_eq!(answer.source, whymycmd_app::WhySource::Forensic);
    assert!(answer.reconstructed);

    match rig.app.why(Target::Pid(999)) {
        Err(whymycmd_core::Error::NotFound) => {}
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[test]
fn why_last_and_all_are_typed_and_labelled() {
    let rig = Rig::new();
    rig.repo.seed(event(41, "cmd.exe", 1_000));
    rig.repo.seed(event(42, "cmd.exe", 2_000));
    let last = rig.app.why(Target::Last).unwrap();
    assert_eq!(last.answers[0].pid, 42);

    let all = rig.app.why(Target::All).unwrap();
    assert_eq!(all.answers.len(), 2);
    let json = serde_json::to_string(&all).unwrap();
    assert!(json.contains("\"source\":\"store\""));
    assert!(json.contains("\"reconstructed\":false"));
    assert!(json.contains("\"confidence\":"));
    assert!(json.contains("\"network\":"));
    assert!(json.contains("\"history\":"));
}

#[test]
fn enrichment_rules_and_handover_are_enforced() {
    let rule = Rule::new(
        "log whoami",
        RuleAction::Log,
        vec![Predicate::CommandLine(Pattern::contains("whoami"))],
    );
    let rig = Rig::with_config(AppConfig {
        enforcement_enabled: true,
        ..AppConfig::default()
    });
    rig.rules
        .save(&RuleSet::new("rules", vec![rule.clone()]))
        .unwrap();

    let stop = StopFlag::new();
    let watcher = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            stop.set();
        })
    };
    let mut observed = event(7, "cmd.exe", 1_000);
    observed.command_line = Some("cmd /c whoami".into());
    let source: Arc<dyn ProcessSource> = Arc::new(ScriptedSource::new(vec![observed]));
    let result = {
        // The facade's source is fixed at construction; drive the same
        // pipeline through a second App sharing its ports and notifier.
        let ports = Ports::new(
            rig.repo.clone(),
            rig.harvester.clone(),
            rig.observer.clone(),
            rig.rules.clone(),
            rig.machine.clone(),
            Arc::new(FakeBlackBox::new(None)),
            Arc::new(FakeSettings::default()),
        )
        .with_source(source)
        .with_notifier(rig.notifier.clone());
        let app = App::with_ports(&rig.paths, AppConfig::default(), ports).unwrap();
        app.watch(&stop).unwrap()
    };
    watcher.join().unwrap();
    assert_eq!(result.events, 1);
    assert_eq!(result.source, EvidenceKind::Etw);
    let published = rig.notifier.events();
    assert_eq!(published.len(), 1);
    assert!(published[0].event.decoded.is_some());
    assert!(published[0].event.attribution.is_some());
    let decision = published[0].decision.as_ref().unwrap();
    assert_eq!(decision.rule, "log whoami");
    assert_eq!(decision.action, RuleAction::Log);
    assert!(!decision.elevated_required);

    // Enabling/disabling enforcement changes the decision, not the event.
    rig.rules.set_enforcement(false);
    let stop = StopFlag::new();
    let watcher = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            stop.set();
        })
    };
    let source: Arc<dyn ProcessSource> =
        Arc::new(ScriptedSource::new(vec![event(8, "cmd.exe", 2_000)]));
    let ports = Ports::new(
        rig.repo.clone(),
        rig.harvester.clone(),
        rig.observer.clone(),
        rig.rules.clone(),
        rig.machine.clone(),
        Arc::new(FakeBlackBox::new(None)),
        Arc::new(FakeSettings::default()),
    )
    .with_source(source)
    .with_notifier(rig.notifier.clone());
    let app = App::with_ports(
        &rig.paths,
        AppConfig {
            enforcement_enabled: false,
            ..AppConfig::default()
        },
        ports,
    )
    .unwrap();
    app.watch(&stop).unwrap();
    watcher.join().unwrap();
    let published = rig.notifier.events();
    assert_eq!(published.len(), 2);
    assert!(published.last().unwrap().decision.is_none());

    // Rule saves are request-bound: tampering and wrong hashes are refused.
    let mutation = app
        .rules_add(Rule::new(
            "blocked",
            RuleAction::Notify,
            vec![Predicate::Image(Pattern::equals("cmd.exe"))],
        ))
        .unwrap();
    assert_eq!(mutation.handover.hash_hex.len(), 64);
    app.rules_apply_handover(&mutation.handover.envelope_hex, &mutation.handover.hash_hex)
        .unwrap();
    let mut tampered = mutation.handover.envelope_hex.clone();
    tampered.replace_range(0..2, "zz");
    assert!(app
        .rules_apply_handover(&tampered, &mutation.handover.hash_hex)
        .is_err());
    assert!(app
        .rules_apply_handover(&mutation.handover.envelope_hex, &"00".repeat(32))
        .is_err());
}

#[test]
fn watch_stops_on_flag_and_trap_closes_itself() {
    let rig = Rig::new();
    let stop = StopFlag::new();
    let watcher = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            stop.set();
        })
    };
    let source: Arc<dyn ProcessSource> = Arc::new(ScriptedSource::new(vec![
        event(11, "cmd.exe", 1_000),
        event(12, "cmd.exe", 1_100),
        event(13, "cmd.exe", 1_200),
    ]));
    let ports = Ports::new(
        rig.repo.clone(),
        rig.harvester.clone(),
        rig.observer.clone(),
        rig.rules.clone(),
        rig.machine.clone(),
        Arc::new(FakeBlackBox::new(None)),
        Arc::new(FakeSettings::default()),
    )
    .with_source(source);
    let app = App::with_ports(&rig.paths, AppConfig::default(), ports).unwrap();
    let result = app.watch(&stop).unwrap();
    watcher.join().unwrap();
    assert!(result.stopped_by_flag);
    assert!(result.events >= 1);
    assert!(result.lossless);

    let trap = rig
        .app
        .trap(whymycmd_app::TrapRequest {
            name: "temporary".into(),
            image: "cmd.exe".into(),
            action: RuleAction::Notify,
            duration_ms: 1_000,
            window: whymycmd_core::WindowVisibility::Unknown,
        })
        .unwrap();
    assert!(trap.armed);
    assert!(rig.rules.has("temporary"));
    let expired = rig.app.trap_expire("temporary").unwrap();
    assert!(expired.expired);
    assert!(!rig.rules.has("temporary"));

    let auto = rig
        .app
        .trap(whymycmd_app::TrapRequest {
            name: "auto".into(),
            image: "powershell.exe".into(),
            action: RuleAction::Log,
            duration_ms: 20,
            ..Default::default()
        })
        .unwrap();
    assert!(auto.armed);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if rig
            .app
            .trap_status("auto")
            .is_some_and(|state| state.expired)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(rig.app.trap_status("auto").unwrap().expired);
    assert!(!rig.rules.has("auto"));
}

#[test]
fn coverage_composition_excludes_machine_off_time() {
    let rig = Rig::new();
    rig.repo.set_spans(vec![
        CoverageSpan::new(WatchKind::Window, 1_000, 1_500),
        CoverageSpan::new(WatchKind::Service, 2_000, 2_500),
    ]);
    rig.repo.set_power(vec![
        PowerSpan {
            started: 1_000,
            ended: 1_800,
        },
        PowerSpan {
            started: 2_000,
            ended: 3_000,
        },
    ]);
    rig.harvester.set_power(PowerReport {
        spans: vec![
            PowerSpan {
                started: 1_000,
                ended: 1_800,
            },
            PowerSpan {
                started: 2_000,
                ended: 3_000,
            },
        ],
        uncertain: vec!["power coverage uncertain: shutdown not observed".into()],
        ..PowerReport::default()
    });
    *rig.harvester.notes.lock().unwrap() = vec!["power log read was truncated".into()];

    let report = rig.app.coverage(0, 4_000).unwrap();
    assert_eq!(report.machine_up_ms, 1_800);
    assert_eq!(report.machine_off_ms, 200);
    assert_eq!(report.blind_while_off.len(), 1);
    assert_eq!(report.blind_while_off[0].started, 1_800);
    assert_eq!(report.blind_while_off[0].ended, 2_000);
    assert!(report
        .spans
        .iter()
        .any(|span| span.kind == WatchKind::BlackBox));
    assert_eq!(report.black_box.as_ref().unwrap().from, 1_200);
    assert!(report
        .uncertain
        .iter()
        .any(|note| note.contains("uncertain")));
    assert!(report
        .uncertain
        .iter()
        .any(|note| note.contains("truncated")));
    assert!(report
        .blind_while_up
        .iter()
        .any(|span| span.started == 2_500 && span.ended == 3_000));
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"machineOffMs\":200"));
}

#[test]
fn coverage_admits_unknown_power_state() {
    let rig = Rig::with_blackbox_range(AppConfig::default(), None);
    rig.repo
        .set_spans(vec![CoverageSpan::new(WatchKind::Window, 5_000, 6_000)]);
    rig.harvester.set_power(PowerReport {
        uncertain: vec!["no power transitions in range; machine state is unknown".into()],
        ..PowerReport::default()
    });
    let report = rig.app.coverage(0, 10_000).unwrap();
    assert!(report.blind_while_up.is_empty());
    assert!(report.blind_while_off.is_empty());
    assert_eq!(report.machine_up_ms, 1_000);
    assert!(report.uncertain.iter().any(|note| note.contains("unknown")));
}

#[test]
fn export_writes_a_versioned_envelope() {
    let rig = Rig::new();
    let now = whymycmd_core::time::now_ms();
    rig.repo.seed(event(77, "cmd.exe", now - 2_000));
    rig.harvester.seed(event(78, "pwsh.exe", now - 1_000));
    *rig.harvester.notes.lock().unwrap() = vec!["security log partially read".into()];

    let mut buffer = Vec::new();
    let request = ExportRequest::default();
    let result = rig.app.export_to_writer(&request, &mut buffer).unwrap();
    assert_eq!(result.schema_version, 1);
    assert_eq!(result.events, 1);
    let line = std::str::from_utf8(&buffer).unwrap();
    let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(value["schemaVersion"], 1);
    assert_eq!(value["event"]["pid"], 77);

    let request = ExportRequest {
        format: ExportFormat::Jsonl,
        include_forensic: true,
        ..ExportRequest::default()
    };
    let file = rig.app.export_to_file(&request, "timeline.jsonl").unwrap();
    assert!(file.harvested);
    assert_eq!(file.events, 2);
    assert!(!file.partial.is_empty());
    let text = std::fs::read_to_string(file.path.unwrap()).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains("\"schemaVersion\":1"));

    let csv = ExportRequest {
        format: ExportFormat::Csv,
        ..ExportRequest::default()
    };
    let mut csv_buffer = Vec::new();
    let csv_result = rig.app.export_to_writer(&csv, &mut csv_buffer).unwrap();
    assert_eq!(csv_result.schema_version, 0);
    assert!(String::from_utf8(csv_buffer)
        .unwrap()
        .starts_with("id,pid,parentPid"));
}

#[test]
fn install_and_uninstall_use_markers_and_known_files() {
    let rig = Rig::new();
    rig.paths.ensure_dirs().unwrap();
    std::fs::write(&rig.paths.database, b"db").unwrap();
    let rule_file = rig.paths.rules.join("user.rule");
    std::fs::write(&rule_file, b"keep").unwrap();
    let unknown = rig.paths.root.join("personal.txt");
    std::fs::write(&unknown, b"keep").unwrap();

    let installed = rig.app.install(&[], false).unwrap();
    assert!(installed.path_updated);
    assert_eq!(rig.machine.installs.load(Ordering::Relaxed), 1);

    let without_purge = rig.app.uninstall(false).unwrap();
    assert!(!without_purge.purged);
    assert!(rig.paths.database.is_file());

    assert!(rig.app.uninstall(true).is_err());
    assert!(rig.paths.database.is_file());

    std::fs::write(rig.paths.root.join(whymycmd_store::PURGE_MARKER), b"yes").unwrap();
    let purged = rig.app.uninstall(true).unwrap();
    assert!(purged.purged);
    assert!(!rig.paths.database.exists());
    assert!(rule_file.is_file());
    assert!(unknown.is_file());
    assert_eq!(rig.machine.uninstalls.load(Ordering::Relaxed), 3);
    assert_eq!(whymycmd_core::Error::Elevated.exit_code(), 2);
}

#[test]
fn launch_index_degrades_honestly_when_forensics_are_unavailable() {
    let rig = Rig::new();
    *rig.harvester.fail_index.lock().unwrap() = true;
    rig.observer.seed(ProcessSnapshot {
        pid: 55,
        parent_pid: 4,
        image_name: "cmd.exe".into(),
        image_path: None,
        command_line: Some("cmd /c whoami".into()),
        start_time: Some(9_000),
        session_id: 1,
        user_name: None,
        user_sid: None,
    });
    let answer = rig.app.why(Target::Pid(55)).unwrap();
    assert!(answer
        .partial
        .iter()
        .any(|note| note.contains("launch index unavailable")));
    assert!(answer.answers[0].reconstructed);
    assert!(serde_json::to_string(&answer)
        .unwrap()
        .contains("\"partial\":"));
}

#[test]
fn elevated_operations_fail_with_exit_code_two() {
    let rig = Rig::new();
    // The fake observer is not elevated by default.
    match rig.app.kill(123, false) {
        Err(whymycmd_core::Error::Elevated) => {}
        other => panic!("expected Elevated, got {other:?}"),
    }
    let blackbox = FakeBlackBox {
        deny_elevation: true,
        ..FakeBlackBox::new(None)
    };
    let ports = Ports::new(
        rig.repo.clone(),
        rig.harvester.clone(),
        rig.observer.clone(),
        rig.rules.clone(),
        rig.machine.clone(),
        Arc::new(blackbox),
        Arc::new(FakeSettings::default()),
    );
    let app = App::with_ports(&rig.paths, AppConfig::default(), ports).unwrap();
    match app.blackbox_on() {
        Err(err) => assert_eq!(err.exit_code(), 2),
        other => panic!("expected Elevated, got {other:?}"),
    }
}

#[test]
fn doctor_maps_checks_without_formatting_strings() {
    let rig = Rig::new();
    *rig.machine.checks.lock().unwrap() = vec![
        DoctorCheck::new("admin", CheckState::Degraded, "not elevated"),
        DoctorCheck::new("etw", CheckState::Missing, "channel off"),
    ];
    rig.rules
        .untrusted
        .lock()
        .unwrap()
        .push("owner is not an administrator".into());
    let report = rig.app.doctor().unwrap();
    assert_eq!(
        report.checks.len(),
        report.ok + report.degraded + report.missing + report.unknown
    );
    assert_eq!(report.missing, 2);
    assert!(report.checks.iter().any(|check| check.name == "database"));
    assert!(report
        .checks
        .iter()
        .any(|check| check.name == "ruleTrust" && check.state == CheckState::Missing));
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"state\":\"missing\""));
    assert!(json.contains("\"degraded\":3"));
}

#[test]
fn snapshot_provider_adapts_observer_without_elevation() {
    let rig = Rig::new();
    rig.observer.seed(ProcessSnapshot {
        pid: 321,
        parent_pid: 4,
        image_name: "cmd.exe".into(),
        image_path: None,
        command_line: None,
        start_time: Some(5_000),
        session_id: 1,
        user_name: None,
        user_sid: None,
    });
    let engine = CaptureEngine::new(CaptureConfig::default())
        .with_snapshots(Arc::new(ObserverSnapshots(rig.observer.clone())));
    let snapshots = engine.snapshots().unwrap();
    assert_eq!(snapshots.snapshot(321).unwrap().image_name, "cmd.exe");
    assert!(snapshots.snapshot(999).is_none());
    assert_eq!(snapshots.ancestors(321, 4).len(), 0);

    // Source state is data, including the explicit lossless flag.
    let sources = rig.app.sources_status();
    assert!(sources
        .sources
        .iter()
        .any(|item| item.kind == EvidenceKind::Etw && item.lossless));
    let change = rig.app.sources_disable(EvidenceKind::BlackBox);
    assert!(!change.enabled);
    assert!(rig.app.blackbox_status().is_err()); // exit code 3 via SourceDisabled
    rig.app.sources_enable(EvidenceKind::BlackBox);
    assert!(rig.app.blackbox_status().is_ok());
    assert!(EvidenceSet::ALL.contains(EvidenceKind::BlackBox));
}
