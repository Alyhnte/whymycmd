//! The single event pipeline used by live capture and retroactive replay.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use whymycmd_core::{EventSink, Ms, ProcEvent, Result};
use whymycmd_why::{AttackTechnique, LaunchIndex};

use crate::ports::{EventNotifier, EventRepository, RuleEnforcer};
use crate::types::ObservedEvent;

/// Enrich -> enforce -> persist -> publish. This is the `EventSink` that the
/// capture engine receives and the only place where events enter the facade.
pub struct PipelineSink {
    repository: Arc<dyn EventRepository>,
    index: Arc<dyn LaunchIndex>,
    enforcer: Arc<dyn RuleEnforcer>,
    notifiers: Mutex<Vec<Arc<dyn EventNotifier>>>,
    accepted: AtomicU64,
}

impl std::fmt::Debug for PipelineSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineSink")
            .field(
                "notifiers",
                &self.notifiers.lock().expect("notifier lock poisoned").len(),
            )
            .field("accepted", &self.accepted.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl PipelineSink {
    pub fn new(
        repository: Arc<dyn EventRepository>,
        index: Arc<dyn LaunchIndex>,
        enforcer: Arc<dyn RuleEnforcer>,
        notifiers: Vec<Arc<dyn EventNotifier>>,
    ) -> Self {
        Self {
            repository,
            index,
            enforcer,
            notifiers: Mutex::new(notifiers),
            accepted: AtomicU64::new(0),
        }
    }

    /// Add a subscriber after construction (CLI/GUI attach at runtime).
    pub fn subscribe(&self, notifier: Arc<dyn EventNotifier>) {
        self.notifiers
            .lock()
            .expect("notifier lock poisoned")
            .push(notifier);
    }

    pub fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::Relaxed)
    }
}

impl EventSink for PipelineSink {
    fn accept(&self, event: ProcEvent) -> Result<()> {
        let mut enriched = event;
        // `why::enrich` fills decoded command line, risk, attribution and
        // MITRE ATT&CK mappings with explicit provenance.
        let attack: Vec<AttackTechnique> = whymycmd_why::enrich(&mut enriched, self.index.as_ref());
        // Enforcement is opt-in: the port owns the switch and the critical
        // process guard, so a disabled service never silently runs unarmed.
        let decision = if self.enforcer.enforcement_enabled() {
            self.enforcer.decision(&enriched)
        } else {
            None
        };
        self.repository.upsert(&enriched)?;
        let notice = ObservedEvent {
            at: now_ms(),
            event: enriched,
            decision,
            attack,
        };
        let subscribers = self
            .notifiers
            .lock()
            .expect("notifier lock poisoned")
            .clone();
        for notifier in &subscribers {
            notifier.publish(notice.clone());
        }
        self.accepted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn now_ms() -> Ms {
    whymycmd_core::time::now_ms()
}
