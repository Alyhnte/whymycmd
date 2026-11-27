//! Small CLI-owned result wrappers. They only contain `whymycmd-app` typed
//! results; no formatted sentences are stored here.

use serde::{Deserialize, Serialize};
use whymycmd_app::{ObservedEvent, RuleMutation, TrapResult};

use crate::json::ENVELOPE_VERSION;

/// `trap` either uses the facade's self-expiring trap (simple selector) or a
/// richer temporary rule (multiple predicates). At most one member is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapCommandResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap: Option<TrapResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleMutation>,
}

/// Extra, typed view data for a watch session (filtered live notifications).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchView {
    pub observed: usize,
    pub matched: usize,
    pub events: Vec<ObservedEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionResult {
    pub name: String,
    pub version: String,
    pub envelope_version: u32,
}

impl Default for VersionResult {
    fn default() -> Self {
        Self {
            name: "whymycmd".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            envelope_version: ENVELOPE_VERSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelpResult {
    pub commands: Vec<String>,
}
