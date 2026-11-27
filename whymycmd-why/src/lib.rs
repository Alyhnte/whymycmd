#![forbid(unsafe_code)]
//! Explain *why* a console process started.
//!
//! This crate is platform independent: it consumes normalized [`ProcEvent`]s and
//! produces decoded command lines, ancestry chains, attribution, risk and
//! ATT&CK mappings. Windows-specific acquisition belongs to other crates.
//!
//! Every inference is labelled with the evidence it came from. Nothing in here
//! guesses a cause from a bare parent image when no evidence supports it.

pub mod attack;
pub mod attribution;
pub mod decode;
pub mod risk;
pub mod tree;

pub use attack::{AttackMap, AttackTechnique};
pub use attribution::{
    parent_kind, parent_sentence_key, AttributionEngine, EmptyIndex, LaunchHint, LaunchIndex,
    TaskLaunch, KEY_INDEX_INFERRED, KEY_PARENT_PREFIX, KEY_TASK_CERTAIN, KEY_TASK_REGISTERED,
    KEY_UNKNOWN, TASK_MATCH_WINDOW_MS,
};
pub use decode::{
    decode, decode_detailed, image_from_command_line, image_name_from_command_line, tokenize,
    CommandLineDecoder, DecodedDetail, TraitObservation, MAX_UNWRAP_DEPTH, MIN_ENCODED_CHARS,
};
pub use risk::{has_factor, RiskScorer, SHORT_LIFETIME_MS};
pub use tree::{ProcessRecord, ProcessTree, CLOCK_SLACK_MS, MAX_CHAIN_DEPTH};

/// Convenience pipeline for the application layer: decode a command line if
/// needed, then fill in risk and attribution and return ATT&CK mappings.
/// Existing `risk` / `attribution` values are replaced.
pub fn enrich(
    event: &mut whymycmd_core::ProcEvent,
    index: &dyn LaunchIndex,
) -> Vec<AttackTechnique> {
    if event.decoded.is_none() {
        if let Some(line) = event.command_line.clone() {
            let from = event
                .sources
                .iter()
                .next()
                .unwrap_or(whymycmd_core::EvidenceKind::LiveSnapshot);
            let detail = CommandLineDecoder::new(from).decode_detailed(&line);
            event.decoded = Some(detail.decoded);
            event.mark("decodedCommand", from, whymycmd_core::Confidence::High);
        }
    }
    event.risk = RiskScorer.score(event);
    event.attribution = Some(AttributionEngine::default().attribute(event, index));
    AttackMap::new().map(event)
}

pub use whymycmd_core as core;
