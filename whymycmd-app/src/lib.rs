#![forbid(unsafe_code)]
//! `whymycmd-app` — the single stable facade used by the CLI, GUI and service.
//!
//! Every use case returns a typed, camelCase JSON-serializable result; no
//! caller ever has to parse a formatted sentence. All I/O sits behind the
//! ports in [`ports`], so the whole surface can be exercised with fakes and
//! without elevation, a live ETW session or network access.
//!
//! ```no_run
//! use whymycmd_app::App;
//! let paths = whymycmd_core::Paths::with_root("C:/ProgramData/whymycmd")?;
//! let app = App::new(&paths)?;
//! let report = app.doctor()?;
//! # Ok::<(), whymycmd_core::Error>(())
//! ```

pub mod adapters;
pub mod app;
pub mod config;
pub mod index;
pub mod pipeline;
pub mod ports;
pub mod types;

pub use app::{App, Ports, Target};
pub use config::AppConfig;
pub use index::ForensicLaunchIndex;
pub use pipeline::PipelineSink;
pub use types::*;

/// Convenient re-exports for front ends that only depend on this crate.
pub use whymycmd_core as core;
pub use whymycmd_rules::{Pattern, PatternMode, Predicate, Rule, RuleSet};
