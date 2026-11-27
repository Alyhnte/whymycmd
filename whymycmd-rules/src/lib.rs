//! Rules, backtesting, trusted loading, Sigma import and elevated handover.
//!
//! The crate is deliberately independent of any CLI: callers get a plain
//! [`RuleSet`] and decide how to present matches. Every public operation is
//! fallible with [`whymycmd_core::Error`] so the service can fail loudly.

pub mod handover;
pub mod model;
pub mod sigma;
pub mod trusted;

pub use handover::{
    apply_handover, apply_handover_hex, encode_handover, encode_handover_with_context,
    handover_hash, handover_hash_hex,
};
pub use model::{
    backtest, critical_processes, is_critical_process, Hit, Pattern, PatternMode, Predicate,
    RiskScoreFilter, Rule, RuleSet, SCHEMA_VERSION,
};
pub use sigma::from_sigma_yaml;
pub use trusted::{
    acl_allows_untrusted_write, is_allowed_owner_sid, load_trusted, verify_trusted_file,
    AceSummary, RuleWatcher, WATCH_INTERVAL,
};
