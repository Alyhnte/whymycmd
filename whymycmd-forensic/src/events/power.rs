//! Power transitions from the System channel.
//!
//! Up: 12 / 107 / 1 / 6005. Down: 13 / 42 / 6006 / 6008.
//! If no transitions are found we do **not** claim the machine was up: the
//! returned [`PowerReport`] carries an `uncertain` note and no spans.

use super::common::{collect_from_xmls, collect_xml, ReadOptions, ReadOutcome, TimeBudget};
use crate::xml::EventXml;
use serde::{Deserialize, Serialize};
use whymycmd_core::{Ms, PowerSpan};

const UP_IDS: [u16; 4] = [12, 107, 1, 6005];
const DOWN_IDS: [u16; 4] = [13, 42, 6006, 6008];
const IDS: [u16; 8] = [12, 107, 1, 6005, 13, 42, 6006, 6008];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerTransition {
    pub at: Ms,
    pub up: bool,
    pub event_id: u16,
}

/// Power data with explicit uncertainty. Consumers that need coverage
/// accounting should prefer this over bare spans.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerReport {
    pub spans: Vec<PowerSpan>,
    /// Why any span end is only an assumption, or why there are no spans.
    pub uncertain: Vec<String>,
    pub notes: Vec<String>,
    pub transitions: Vec<PowerTransition>,
    pub truncated: bool,
}

impl PowerReport {
    pub fn total_up_ms(&self) -> i64 {
        self.spans.iter().map(PowerSpan::duration_ms).sum()
    }
}

#[derive(Debug, Clone)]
pub struct PowerReader {
    options: ReadOptions,
}

impl Default for PowerReader {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("System"),
        }
    }

    pub fn with_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("System", path),
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.options.budget = budget;
        self
    }

    pub fn read(&self, from: Ms, to: Ms) -> crate::Result<Vec<PowerTransition>> {
        Ok(self.read_with_report(from, to)?.into_items())
    }

    pub fn read_with_report(
        &self,
        from: Ms,
        to: Ms,
    ) -> crate::Result<ReadOutcome<PowerTransition>> {
        collect_xml(&self.options, from, to, &IDS, |xml| {
            Ok(parse_transition(xml))
        })
    }

    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<PowerTransition> {
        collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            Ok(parse_transition(xml))
        })
    }

    /// Pair transitions into uptime spans, clamping to `[from, to]`.
    pub fn report(&self, from: Ms, to: Ms) -> crate::Result<PowerReport> {
        let read = self.read_with_report(from, to)?;
        Ok(build_report(read, from, to))
    }
}

/// Convert one System event into an up/down transition.
pub fn parse_transition(xml: &EventXml) -> Option<PowerTransition> {
    let at = xml.time?;
    let id = xml.event_id;
    if UP_IDS.contains(&id) {
        Some(PowerTransition {
            at,
            up: true,
            event_id: id,
        })
    } else if DOWN_IDS.contains(&id) {
        Some(PowerTransition {
            at,
            up: false,
            event_id: id,
        })
    } else {
        None
    }
}

/// Build spans from transitions. `from > to` yields an empty report.
pub fn build_report(read: ReadOutcome<PowerTransition>, from: Ms, to: Ms) -> PowerReport {
    let mut transitions = read.items;
    transitions.sort_by_key(|transition| transition.at);
    let mut spans = Vec::new();
    let mut uncertain = Vec::new();
    let mut started: Option<Ms> = None;

    for transition in &transitions {
        if transition.up {
            if started.is_none() {
                started = Some(transition.at);
            }
        } else if let Some(start) = started.take() {
            let end = transition.at.max(start).min(to);
            let start = start.max(from);
            if end >= start {
                spans.push(PowerSpan {
                    started: start,
                    ended: end,
                });
            }
        } else {
            uncertain.push(format!(
                "power-off event {} at {} has no matching boot in range",
                transition.event_id, transition.at
            ));
        }
    }
    if let Some(start) = started {
        if to >= start.max(from) {
            spans.push(PowerSpan {
                started: start.max(from),
                ended: to,
            });
        }
        uncertain
            .push("no shutdown transition after last boot; span end is the query bound".into());
    }
    if transitions.is_empty() {
        uncertain.push("no power transitions in range; machine state is unknown".into());
    }
    if read.truncated {
        uncertain.push("power log read truncated; uptime may be under-reported".into());
    }

    PowerReport {
        spans,
        uncertain,
        notes: read.notes,
        transitions,
        truncated: read.truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: u16, time: &str) -> String {
        format!(
            r#"<Event><System><EventID>{id}</EventID><TimeCreated SystemTime="{time}"/></System><EventData/></Event>"#
        )
    }

    #[test]
    fn known_ids_map_to_up_and_down() {
        for id in UP_IDS {
            let xml = crate::xml::parse_event_xml(&event(id, "2025-01-01T00:00:00Z")).unwrap();
            assert!(parse_transition(&xml).unwrap().up);
        }
        for id in DOWN_IDS {
            let xml = crate::xml::parse_event_xml(&event(id, "2025-01-01T00:00:00Z")).unwrap();
            assert!(!parse_transition(&xml).unwrap().up);
        }
    }

    #[test]
    fn pairs_boot_and_shutdown_and_clamps_to_range() {
        let reader = PowerReader::new();
        let xmls = vec![
            event(6005, "2025-01-01T01:00:00Z"),
            event(6006, "2025-01-01T02:00:00Z"),
            event(6005, "2025-01-01T03:00:00Z"),
        ];
        let read = reader.read_xmls(&xmls, 0, i64::MAX);
        let from = crate::xml::parse_system_time("2025-01-01T00:30:00Z").unwrap();
        let to = crate::xml::parse_system_time("2025-01-01T03:30:00Z").unwrap();
        let report = build_report(read, from, to);
        assert_eq!(report.spans.len(), 2);
        assert_eq!(
            report.spans[0].started,
            crate::xml::parse_system_time("2025-01-01T01:00:00Z").unwrap()
        );
        assert_eq!(report.spans[1].ended, to);
        assert_eq!(
            report.total_up_ms(),
            report.spans[0].duration_ms() + report.spans[1].duration_ms()
        );
        assert!(report
            .uncertain
            .iter()
            .any(|note| note.contains("no shutdown")));
    }

    #[test]
    fn no_transitions_is_uncertain_not_full_uptime() {
        let report = build_report(ReadOutcome::default(), 100, 200);
        assert!(report.spans.is_empty());
        assert_eq!(report.total_up_ms(), 0);
        assert!(report.uncertain.iter().any(|note| note.contains("unknown")));
    }
}
