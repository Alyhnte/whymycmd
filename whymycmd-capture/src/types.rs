//! Plain data types shared by the live, fallback and replay paths.
//!
//! Nothing in this module touches Windows APIs, so it is safe to unit test
//! without elevation or an ETW session.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use whymycmd_core::event::AncestorLink;
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::Ms;

/// A kernel process-start event after payload decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawStart {
    pub pid: u32,
    pub parent_pid: u32,
    /// Real ETW process start key from the extended data, when present.
    pub start_key: Option<u64>,
    pub start_time: Ms,
    pub image_path: String,
    pub command_line: Option<String>,
}

/// A kernel process-stop event after payload decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawStop {
    pub pid: u32,
    pub start_key: Option<u64>,
    pub time: Ms,
    pub exit_code: u32,
}

/// Direction of an observed process event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ObservedKind {
    Start,
    Stop,
}

/// One observed process event, normalized across ETW, black-box replay and WMI.
///
/// A stop may carry an image (WMI/black-box knows it); an ETW stop normally does
/// not. Matching refuses `(pid)` alone: it needs a matching start key or image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedEvent {
    pub kind: ObservedKind,
    pub pid: u32,
    pub parent_pid: u32,
    pub start_key: Option<u64>,
    pub time: Ms,
    pub exit_code: Option<u32>,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub source: EvidenceKind,
}

impl ObservedEvent {
    pub fn start(raw: &RawStart, source: EvidenceKind) -> Self {
        Self {
            kind: ObservedKind::Start,
            pid: raw.pid,
            parent_pid: raw.parent_pid,
            start_key: raw.start_key,
            time: raw.start_time,
            exit_code: None,
            image_path: Some(raw.image_path.clone()),
            command_line: raw.command_line.clone(),
            source,
        }
    }

    pub fn stop(raw: &RawStop, source: EvidenceKind) -> Self {
        Self {
            kind: ObservedKind::Stop,
            pid: raw.pid,
            parent_pid: 0,
            start_key: raw.start_key,
            time: raw.time,
            exit_code: Some(raw.exit_code),
            image_path: None,
            command_line: None,
            source,
        }
    }

    /// Normalized basename used as part of a process identity.
    pub fn image_key(&self) -> String {
        image_key(self.image_path.as_deref())
    }

    /// Image name suitable for `ProcEvent::image_name`.
    pub fn image_name(&self) -> String {
        self.image_path
            .as_deref()
            .and_then(image_basename)
            .unwrap_or_default()
            .to_string()
    }
}

/// Case-insensitive basename of an image path, with `/` accepted as separator.
pub fn image_basename(path: &str) -> Option<&str> {
    path.rsplit(['\\', '/']).next().filter(|s| !s.is_empty())
}

/// Identity component derived from an image path (empty when unknown).
pub fn image_key(path: Option<&str>) -> String {
    path.and_then(image_basename)
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Live process facts supplied by the embedding application.
///
/// `whymycmd-app` implements this trait with a Toolhelp/PSAPI snapshot so the
/// capture crate never has to guess parent images or user context.
pub trait SnapshotProvider: Send + Sync {
    /// Point-in-time view of a still-running process.
    fn snapshot(&self, pid: u32) -> Option<ProcessSnapshot>;

    /// Ancestor chain, closest ancestor first (never includes `pid` itself).
    fn ancestors(&self, pid: u32, max_depth: usize) -> Vec<AncestorLink>;
}

/// Minimal process snapshot used to enrich a captured event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub start_time: Option<Ms>,
    pub session_id: u32,
    pub user_name: Option<String>,
    pub user_sid: Option<String>,
}

/// Default no-op snapshot source for callers without enumeration support.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSnapshots;

impl SnapshotProvider for NoSnapshots {
    fn snapshot(&self, _pid: u32) -> Option<ProcessSnapshot> {
        None
    }
    fn ancestors(&self, _pid: u32, _max_depth: usize) -> Vec<AncestorLink> {
        Vec::new()
    }
}

/// Tunables for live capture. All fields have conservative defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    /// Prefix for ETW session and AutoLogger instance names.
    pub session_prefix: String,
    /// Poll interval of the WMI fallback source.
    pub poll_interval: Duration,
    /// Initial delay before restarting a failed live session.
    pub restart_backoff: Duration,
    /// Maximum consecutive restarts before `run` reports the failure.
    pub max_restarts: u32,
    /// Largest time gap accepted when pairing a stop with a start whose
    /// identity is weak (no start key on both sides).
    pub stop_window_ms: Ms,
    /// Upper bound on a process lifetime when a real start key is available.
    /// Bounded, but long enough for ordinary long-lived processes.
    pub max_lifetime_ms: Ms,
    /// Maximum ancestor links copied from the snapshot provider.
    pub chain_depth: usize,
    /// Whether a failed ETW session may fall back to WMI polling.
    pub wmi_fallback: bool,
    /// Maximum number of buffered, unmatched stop events.
    pub max_pending_stops: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            session_prefix: "whymycmd".to_string(),
            poll_interval: Duration::from_millis(750),
            restart_backoff: Duration::from_millis(250),
            max_restarts: 6,
            stop_window_ms: 30_000,
            max_lifetime_ms: 7 * 24 * 60 * 60 * 1_000,
            chain_depth: 12,
            wmi_fallback: true,
            max_pending_stops: 4096,
        }
    }
}

/// Status of one circular black-box trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxSessionStatus {
    pub name: String,
    pub running: bool,
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// Result of `BlackBox::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxStatus {
    pub enabled: bool,
    pub sessions: Vec<BlackBoxSessionStatus>,
    pub retained: Option<(Ms, Ms)>,
    pub detail: Vec<String>,
}

/// Result of `BlackBox::read`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlackBoxRead {
    pub events: Vec<whymycmd_core::ProcEvent>,
    /// Stops that could not be paired identity-safely.
    pub unmatched_stops: usize,
    /// Explicit notes for degraded/truncated reads.
    pub partial: Vec<String>,
}
