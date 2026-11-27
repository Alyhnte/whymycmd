//! Retroactive Windows event-log readers.
//!
//! Every reader takes an optional offline EVTX path; with no path it queries
//! the corresponding live channel through the Windows Event Log API.

pub mod common;
pub mod power;
pub mod powershell;
pub mod security;
pub mod sysmon;
pub mod task;
pub mod wmi;

pub use common::{
    explicit_hidden_window, merge_order, source_confidence, ReadOptions, ReadOutcome, TimeBudget,
    DEFAULT_BUDGET, DEFAULT_MAX_RECORDS,
};
pub use power::{build_report, parse_transition, PowerReader, PowerReport, PowerTransition};
pub use powershell::{PowerShellReader, ScriptBlock};
pub use security::{parse_4688, parse_4689, ProcessExit, SecurityLogReader};
pub use sysmon::{guid_join_key, parse_1, parse_network, NetworkObservation, SysmonReader};
pub use task::{parse_observation, TaskNameObservation, TaskSchedulerReader};
pub use wmi::{parse_5861, WmiActivity, WmiActivityReader};
