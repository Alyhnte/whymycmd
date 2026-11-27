//! Application-facing capture engine.
//!
//! [`CaptureEngine`] is the `ProcessSource` that `whymycmd-app` plugs into its
//! sink pipeline. It prefers lossless live ETW and, when elevation is absent,
//! falls back to the documented lossy WMI poller. An optional
//! [`SnapshotProvider`] supplies parent/user context and ancestry chains.

use crate::clock::ClockOffset;
use crate::etw::EtwSource;
use crate::normalize::NormalizingSink;
use crate::types::{CaptureConfig, SnapshotProvider};
use crate::wmi::WmiSource;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::{Error, EventSink, ProcessSource, Result, StopFlag};

const MODE_ETW: u8 = 0;
const MODE_WMI: u8 = 1;

/// Combined live capture source with identity-safe normalization.
#[derive(Clone)]
pub struct CaptureEngine {
    config: CaptureConfig,
    snapshots: Option<Arc<dyn SnapshotProvider>>,
    mode: Arc<AtomicU8>,
}

impl std::fmt::Debug for CaptureEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureEngine")
            .field("config", &self.config)
            .field("has_snapshots", &self.snapshots.is_some())
            .field("active_kind", &self.active_kind())
            .finish()
    }
}

impl CaptureEngine {
    pub fn new(config: CaptureConfig) -> Self {
        Self {
            config,
            snapshots: None,
            mode: Arc::new(AtomicU8::new(MODE_ETW)),
        }
    }

    /// Attach the application's process-snapshot provider for parent/user data.
    pub fn with_snapshots(mut self, snapshots: Arc<dyn SnapshotProvider>) -> Self {
        self.snapshots = Some(snapshots);
        self
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    /// Which source produced the most recent run (`Etw` unless fallback fired).
    pub fn active_kind(&self) -> EvidenceKind {
        if self.mode.load(Ordering::SeqCst) == MODE_WMI {
            EvidenceKind::Wmi
        } else {
            EvidenceKind::Etw
        }
    }

    /// True when the most recent run used a lossless source.
    pub fn lossless(&self) -> bool {
        self.mode.load(Ordering::SeqCst) != MODE_WMI
    }

    pub fn snapshots(&self) -> Option<&dyn SnapshotProvider> {
        self.snapshots.as_deref()
    }
}

impl ProcessSource for CaptureEngine {
    fn kind(&self) -> EvidenceKind {
        self.active_kind()
    }

    fn is_lossless(&self) -> bool {
        self.lossless()
    }

    fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()> {
        self.mode.store(MODE_ETW, Ordering::SeqCst);
        let clock = Arc::new(Mutex::new(ClockOffset::default()));
        let observer = NormalizingSink::new(
            sink,
            self.snapshots.as_deref(),
            self.config.clone(),
            clock.clone(),
        );

        let etw = EtwSource::new(self.config.clone());
        match etw.run_observed(&observer, stop, clock.clone()) {
            Ok(()) => Ok(()),
            Err(Error::Elevated) if self.config.wmi_fallback => {
                self.mode.store(MODE_WMI, Ordering::SeqCst);
                WmiSource::new(self.config.clone()).run_observed(&observer, stop, clock)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NoSnapshots;

    #[test]
    fn engine_defaults_to_lossless_etw() {
        let engine = CaptureEngine::new(CaptureConfig::default());
        assert_eq!(engine.kind(), EvidenceKind::Etw);
        assert!(engine.is_lossless());
        assert!(engine.snapshots().is_none());
    }

    #[test]
    fn snapshots_provider_is_held_by_the_engine() {
        let engine =
            CaptureEngine::new(CaptureConfig::default()).with_snapshots(Arc::new(NoSnapshots));
        assert!(engine.snapshots().is_some());
        assert_eq!(engine.active_kind(), EvidenceKind::Etw);
        assert!(engine.lossless());
    }

    #[test]
    fn wmi_fallback_can_be_disabled_in_config() {
        let config = CaptureConfig {
            wmi_fallback: false,
            ..CaptureConfig::default()
        };
        assert!(!CaptureEngine::new(config).config().wmi_fallback);
    }
}
