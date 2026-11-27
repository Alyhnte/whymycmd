//! Retroactive Windows execution evidence for `whymycmd`.
//!
//! This crate reads process launches that happened while no live capture was
//! running: Security/Sysmon/Task Scheduler/PowerShell/WMI-Activity/System
//! event logs (offline EVTX files or live channels), Prefetch, BAM,
//! UserAssist and AmCache. All facts are normalized into core [`ProcEvent`]s
//! with an [`EvidenceKind`], a [`Confidence`], and explicit partial-result
//! markers whenever a bounded read was truncated.
//!
//! ```no_run
//! use whymycmd_forensic::{ExecutionHarvester, OfflineLogPaths};
//! use std::path::PathBuf;
//!
//! let harvester = ExecutionHarvester::with_paths(OfflineLogPaths {
//!     security: Some(PathBuf::from(r"D:\evidence\Security.evtx")),
//!     ..Default::default()
//! });
//! let events = harvester.harvest(0, i64::MAX)?;
//! for event in events {
//!     println!("{} {}", event.pid, event.image_name);
//! }
//! # Ok::<(), whymycmd_core::Error>(())
//! ```
//!
//! Unsafe code is confined to the documented native decompression call in
//! [`artifacts::prefetch`] and the registry/EventLog wrappers.

pub mod artifacts;
pub mod events;
pub mod harvest;
pub mod xml;

pub use artifacts::{
    parse_amcache_values, parse_bam_value, parse_prefetch, parse_prefetch_with, parse_scca,
    parse_user_assist_value, rot13, AmCacheHit, AmCacheReader, BamEntry, BamReader, Decompressor,
    DeviceMap, HiveSnapshot, NativeDecompressor, PassthroughDecompressor, PrefetchInfo, RegValue,
    UserAssistEntry, UserAssistReader, VolumeInfo,
};
pub use events::{
    explicit_hidden_window, parse_4688, parse_4689, parse_5861, parse_network, parse_observation,
    parse_transition, PowerReader, PowerReport, PowerShellReader, PowerTransition, ProcessExit,
    ReadOptions, ReadOutcome, ScriptBlock, SecurityLogReader, SysmonReader, TaskNameObservation,
    TaskSchedulerReader, TimeBudget, WmiActivity, WmiActivityReader, DEFAULT_BUDGET,
    DEFAULT_MAX_RECORDS,
};
pub use harvest::{ArtifactPaths, ExecutionHarvester, Fixtures, OfflineLogPaths};
pub use whymycmd_core::{
    AmCacheEntry, Error, EvidenceKind, ExecutionHistory, HistoryEntry, Ms, NetworkTouch, PowerSpan,
    ProcEvent, Result,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_reexports_are_usable() {
        let budget = TimeBudget::with_max_records(3);
        assert_eq!(budget.seen(), 0);
        let _: Result<Vec<ProcEvent>> = Ok(Vec::new());
        let _: Ms = 0;
        let _: EvidenceKind = EvidenceKind::Sysmon;
    }
}
