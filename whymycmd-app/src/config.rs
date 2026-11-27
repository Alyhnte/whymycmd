//! Facade configuration that is not part of the R1 `Settings` contract.

use whymycmd_core::{EvidenceKind, EvidenceSet, Ms};

/// Conservative defaults. `Settings` in core has no fields for source switches
/// or live enforcement, so the facade owns these two bits explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub enabled_sources: EvidenceSet,
    pub enforcement_enabled: bool,
    /// Range used by the forensic fallback of `why`.
    pub history_window_ms: Ms,
    /// Radius used when the launch index asks the harvester for nearby events.
    pub index_radius_ms: Ms,
    /// Close watch sessions whose heartbeat is older than this.
    pub stale_after_ms: i64,
    /// Heartbeat interval of a running watch.
    pub heartbeat_ms: u64,
    /// Context bound into every rule handover envelope.
    pub handover_context: Vec<u8>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            enabled_sources: EvidenceSet::ALL,
            enforcement_enabled: true,
            history_window_ms: 30 * 86_400_000,
            index_radius_ms: 60_000,
            stale_after_ms: 10 * 60_000,
            heartbeat_ms: 2_000,
            handover_context: b"whymycmd-app".to_vec(),
        }
    }
}

impl AppConfig {
    pub fn is_enabled(&self, kind: EvidenceKind) -> bool {
        self.enabled_sources.contains(kind)
    }

    pub fn set_enabled(&mut self, kind: EvidenceKind, enabled: bool) {
        if enabled {
            self.enabled_sources.insert(kind);
        } else {
            self.enabled_sources =
                EvidenceSet::from_bits(self.enabled_sources.bits() & !kind.bit());
        }
    }
}
