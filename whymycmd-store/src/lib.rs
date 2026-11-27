#![forbid(unsafe_code)]
//! Storage, retention, coverage accounting and exporters for whymycmd.
//!
//! All persistence is local: SQLite with a bundled build, a JSON settings
//! file, and text exporters. Nothing in this crate opens a socket or calls a
//! network API. Events are stored with identity `(pid, start_time, image_name,
//! start_key, image_path)` so PID reuse in the same millisecond is preserved.
//!
//! ```
//! use whymycmd_core::{EventFilter, ProcEvent};
//! use whymycmd_store::EventStore;
//!
//! let store = EventStore::open(":memory:").unwrap();
//! store.upsert(&ProcEvent::builder(42, "cmd.exe", 1).build()).unwrap();
//! assert_eq!(store.query(&EventFilter::default()).unwrap().len(), 1);
//! ```

pub mod db;
pub mod export;
pub mod purge;
pub mod retention;
pub mod settings;
pub mod watch;

pub use db::{EventStore, StoreStats, SCHEMA_VERSION};
pub use export::{export, export_to_string, JSON_SCHEMA_VERSION};
pub use purge::{purge, PurgeReport, PURGE_MARKER};
pub use retention::PruneReport;
pub use settings::{FileSettingsStore, JsonSettingsStore};
pub use watch::{merge_spans, WatchLedger, WatchSession, WatchSessionRecord};
