//! Windows system integration for `whymycmd`.
//!
//! This crate owns every privileged or unsafe OS interaction: live process
//! snapshots, identity-checked termination, Authenticode verification,
//! elevation, opt-in audit setup with a sealed revert journal, secure temp
//! files and per-user install/uninstall. All other lanes consume plain data
//! types from `whymycmd-core`.

pub mod elevation;
pub mod process;
pub mod secure;
pub mod setup;
pub mod signature;
pub mod win;

pub use elevation::{doctor, is_elevated, quote_arg, relaunch_elevated};
pub use process::{
    decode_unicode_string_bytes, descendants, query_identity, snapshot, terminate,
    terminate_verified, KillGuard, ProcessInfo, TerminateReport,
};
pub use secure::{
    classify_purge_path, default_install_dir, install, install_service, secure_temp_path,
    uninstall, valid_temp_component, InstallPaths, InstallReport, PurgeAction, ServiceInstallPaths,
    ServiceInstallReport, UninstallPaths, UninstallReport,
};
pub use setup::{
    apply_setup, journal_path, revert, JournalEntry, SetupJournal, SetupReport, ValueSnapshot,
    JOURNAL_VERSION,
};
pub use signature::{
    sha256_file, signature_cache_key, verify, verify_detailed, SignatureVerification,
};
