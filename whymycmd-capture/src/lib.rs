//! Windows process-capture engine for `whymycmd`.
//!
//! The crate has three layers:
//!
//! * pure decoders and merge logic ([`parser`], [`matcher`], [`merge`],
//!   [`clock`], [`ring`]) that are unit-testable with byte fixtures and never
//!   need elevation;
//! * a live ETW source and a lossy WMI polling fallback (Windows only);
//! * a circular black-box recorder driven by two AutoLogger sessions.
//!
//! No network calls, telemetry or auto-update are performed.

pub mod clock;
pub mod matcher;
pub mod merge;
pub mod normalize;
pub mod parser;
pub mod ring;
pub mod types;

#[cfg(windows)]
pub mod blackbox;
#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
pub mod etw;
#[cfg(windows)]
pub mod wmi;

pub use types::{
    BlackBoxRead, BlackBoxSessionStatus, BlackBoxStatus, CaptureConfig, NoSnapshots, ObservedEvent,
    ObservedKind, ProcessSnapshot, RawStart, RawStop, SnapshotProvider,
};

#[cfg(windows)]
pub use blackbox::{
    guid_string, parse_blackbox_fixture, BlackBox, BlackBoxSession, DETAIL_KEYWORD,
};
#[cfg(windows)]
pub use capture::CaptureEngine;
#[cfg(windows)]
pub use etw::{
    cleanup_stale_session, is_elevated, live_session_name, stop_session_by_name, EtwSource,
};
#[cfg(windows)]
pub use wmi::{diff_polls, parse_dmtf_datetime, WmiRow, WmiSource};
