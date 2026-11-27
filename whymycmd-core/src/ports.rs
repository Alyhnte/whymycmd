//! Ports implemented by lane crates and a cheap thread-safe stop signal.

use crate::event::ProcEvent;
use crate::evidence::EvidenceKind;
use crate::settings::Settings;
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Sink that normalizes and persists incoming events.
pub trait EventSink: Send + Sync {
    fn accept(&self, event: ProcEvent) -> Result<()>;
}

/// One live or replayed evidence source.
pub trait ProcessSource: Send + Sync {
    fn kind(&self) -> EvidenceKind;
    /// True when the source sees every event (rather than sampling).
    fn is_lossless(&self) -> bool;
    fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()>;
}

/// Persistence for [`Settings`].
pub trait SettingsStore: Send + Sync {
    fn load(&self) -> Result<Settings>;
    fn save(&self, settings: &Settings) -> Result<()>;
}

/// Cloneable cancellation flag shared by source threads and their controller.
#[derive(Debug, Clone, Default)]
pub struct StopFlag {
    inner: Arc<AtomicBool>,
}

impl StopFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_set(&self) -> bool {
        self.inner.load(Ordering::SeqCst)
    }

    pub fn set(&self) {
        self.inner.store(true, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        self.inner.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Collector(Mutex<Vec<ProcEvent>>);

    impl EventSink for Collector {
        fn accept(&self, event: ProcEvent) -> Result<()> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    struct EmptySource;

    impl ProcessSource for EmptySource {
        fn kind(&self) -> EvidenceKind {
            EvidenceKind::Etw
        }
        fn is_lossless(&self) -> bool {
            true
        }
        fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()> {
            if !stop.is_set() {
                sink.accept(ProcEvent::builder(1, "cmd.exe", 0).build())?;
            }
            Ok(())
        }
    }

    #[test]
    fn stop_flag_clones_share_state() {
        let flag = StopFlag::new();
        let clone = flag.clone();
        assert!(!flag.is_set());
        clone.set();
        assert!(flag.is_set());
        flag.reset();
        assert!(!clone.is_set());
    }

    #[test]
    fn ports_are_usable() {
        let collector = Collector::default();
        let source = EmptySource;
        let stop = StopFlag::new();
        assert_eq!(source.kind(), EvidenceKind::Etw);
        assert!(source.is_lossless());
        source.run(&collector, &stop).unwrap();
        assert_eq!(collector.0.lock().unwrap().len(), 1);
        stop.set();
        source.run(&collector, &stop).unwrap();
        assert_eq!(collector.0.lock().unwrap().len(), 1);
    }
}
