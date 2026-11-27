//! Small ports owned by the facade.
//!
//! Every use case depends on these traits, never on a concrete Windows crate,
//! so tests can run with fakes, without elevation, ETW, or a network socket.
//! The adapters in [`crate::adapters`] wrap the real R1 crates.

use std::path::PathBuf;

use whymycmd_capture::{
    ObservedEvent as RawObservedEvent, SnapshotProvider,
    {BlackBoxRead, BlackBoxStatus, ProcessSnapshot},
};
use whymycmd_core::{
    CoverageSpan, DoctorCheck, EventFilter, EvidenceKind, Ms, PowerSpan, ProcEvent, Result,
    Settings, StopFlag,
};
use whymycmd_forensic::{ExecutionHistory, NetworkTouch, PowerReport};
use whymycmd_rules::RuleSet;
use whymycmd_store::{PruneReport, StoreStats, WatchSession};

use crate::types::{
    InstallResult, KillOutcome, ObservedEvent, RuleDecision, ServiceResult, UninstallResult,
};

/// Persistence for events, settings-independent watch ledger and retention.
pub trait EventRepository: Send + Sync {
    fn upsert(&self, event: &ProcEvent) -> Result<i64>;
    fn query(&self, filter: &EventFilter) -> Result<Vec<ProcEvent>>;
    fn latest(&self) -> Result<Option<ProcEvent>>;
    fn by_pid(&self, pid: u32) -> Result<Vec<ProcEvent>>;
    fn by_id(&self, id: i64) -> Result<Option<ProcEvent>>;
    fn stats(&self) -> Result<StoreStats>;
    fn prune_at(&self, now: Ms, days: u32, max_mb: u32) -> Result<PruneReport>;

    fn begin_watch(&self, kind: whymycmd_core::WatchKind, started: Ms) -> Result<WatchSession>;
    fn beat_watch(&self, id: i64, at: Ms) -> Result<()>;
    fn end_watch(&self, id: i64, ended: Ms) -> Result<()>;
    fn close_stale_watches(&self, now: Ms, stale_after_ms: i64) -> Result<u64>;
    fn spans(&self) -> Result<Vec<CoverageSpan>>;
    fn power_spans(&self) -> Result<Vec<PowerSpan>>;
    fn upsert_power_span(&self, started: Ms, ended: Ms) -> Result<()>;
}

/// Retroactive evidence. The real adapter wraps `whymycmd_forensic`.
pub trait EvidenceHarvester: Send + Sync {
    fn harvest(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>>;
    fn around(&self, moment: Ms, radius: Ms) -> Result<Vec<ProcEvent>>;
    fn power_report(&self, from: Ms, to: Ms) -> Result<PowerReport>;
    fn network_touches(&self, pid: u32, from: Ms, to: Ms) -> Result<Vec<NetworkTouch>>;
    fn execution_history(&self, image_path: &str) -> Result<ExecutionHistory>;
    fn notes(&self) -> Vec<String>;
}

/// Live process view. The real adapter maps `whymycmd_system::snapshot()` into
/// the capture crate's [`SnapshotProvider`] contract.
pub trait ProcessObserver: Send + Sync + SnapshotProvider {
    fn snapshot_all(&self) -> Result<Vec<ProcessSnapshot>>;
    fn by_pid(&self, pid: u32) -> Option<ProcessSnapshot>;
    fn terminate_verified(&self, pid: u32, expected_start: Ms, tree: bool) -> Result<KillOutcome>;
    fn is_elevated(&self) -> bool;
}

/// Rule lookup, evaluation and persistence. Saves are only ever called with a
/// rule set that has passed `rules::apply_handover`.
pub trait RuleEnforcer: Send + Sync {
    fn load(&self) -> Result<RuleSet>;
    fn save(&self, set: &RuleSet) -> Result<()>;
    fn add(&self, rule: &whymycmd_rules::Rule) -> Result<()>;
    fn remove(&self, name: &str) -> Result<()>;
    fn toggle(&self, name: &str, enabled: bool) -> Result<()>;
    fn decision(&self, event: &ProcEvent) -> Option<RuleDecision>;
    fn enforcement_enabled(&self) -> bool;
    fn set_enforcement(&self, enabled: bool);
    fn untrusted(&self) -> Vec<String>;
}

/// Privileged / per-user machine operations.
pub trait MachineAccess: Send + Sync {
    fn doctor(&self) -> Vec<DoctorCheck>;
    fn install(&self, sources: &[PathBuf], with_shortcut: bool) -> Result<InstallResult>;
    fn uninstall(&self, purge: bool, data_root: Option<PathBuf>) -> Result<UninstallResult>;
    fn service_status(&self, running: bool) -> Result<ServiceResult>;
}

/// Circular black-box recorder. `on`/`off` are elevation-gated by the adapter.
pub trait BlackBoxPort: Send + Sync {
    fn on(&self) -> Result<()>;
    fn off(&self) -> Result<()>;
    fn status(&self) -> Result<BlackBoxStatus>;
    fn read(&self) -> Result<BlackBoxRead>;
    fn retained_range(&self) -> Result<Option<(Ms, Ms)>>;
}

/// Persistence for user settings.
pub trait SettingsPort: Send + Sync {
    fn load(&self) -> Result<Settings>;
    fn save(&self, settings: &Settings) -> Result<()>;
}

/// Fan-out of enriched events to CLI/GUI/service subscribers.
pub trait EventNotifier: Send + Sync {
    fn publish(&self, event: ObservedEvent);
}

/// In-memory notifier used by tests and one-shot commands.
#[derive(Debug, Default)]
pub struct CollectingNotifier(std::sync::Mutex<Vec<ObservedEvent>>);

impl CollectingNotifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<ObservedEvent> {
        self.0.lock().expect("notifier lock poisoned").clone()
    }

    pub fn len(&self) -> usize {
        self.0.lock().expect("notifier lock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EventNotifier for CollectingNotifier {
    fn publish(&self, event: ObservedEvent) {
        self.0.lock().expect("notifier lock poisoned").push(event);
    }
}

/// A replayable source used by `watch` fakes in tests.
#[derive(Debug, Default)]
pub struct ScriptedSource {
    events: std::sync::Mutex<Vec<ProcEvent>>,
}

impl ScriptedSource {
    pub fn new(events: Vec<ProcEvent>) -> Self {
        Self {
            events: std::sync::Mutex::new(events),
        }
    }
}

impl whymycmd_core::ProcessSource for ScriptedSource {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Etw
    }

    fn is_lossless(&self) -> bool {
        true
    }

    fn run(&self, sink: &dyn whymycmd_core::EventSink, stop: &StopFlag) -> Result<()> {
        while !stop.is_set() {
            let next = self.events.lock().expect("source lock poisoned").pop();
            match next {
                Some(event) => sink.accept(event)?,
                None => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
        Ok(())
    }
}

/// `RawObservedEvent` is named here so consumers of this module can see the
/// exact capture type that the normalization pipeline produces.
pub type RawEvent = RawObservedEvent;
