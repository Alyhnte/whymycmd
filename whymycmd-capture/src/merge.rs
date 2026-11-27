//! Pure merge of process events from two circular traces.
//!
//! The old failure mode is grouping by `(pid, second)`: two different images
//! reusing a PID inside one second collapse into one event. Here the grouping
//! key also carries the ETW start key and the image basename, and stops are
//! only attached inside a bounded time window.

use crate::matcher::{can_match, identity_of};
use crate::types::{ObservedEvent, ObservedKind};
use whymycmd_core::evidence::{Confidence, EvidenceKind, EvidenceSet};
use whymycmd_core::{Error, ProcEvent, Result};

/// Grouping key used when merging independently captured traces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeKey {
    pub pid: u32,
    pub start_key: Option<u64>,
    pub image: String,
    pub second: i64,
}

impl MergeKey {
    pub fn from_event(event: &ObservedEvent) -> Self {
        Self {
            pid: event.pid,
            start_key: event.start_key,
            image: event.image_key(),
            second: event.time.div_euclid(1_000),
        }
    }
}

/// Outcome of a merge.
#[derive(Debug, Clone, PartialEq)]
pub struct MergeOutcome {
    pub events: Vec<ProcEvent>,
    pub unmatched_stops: Vec<ObservedEvent>,
    pub duplicate_starts: usize,
}

#[derive(Debug, Clone)]
struct StartGroup {
    key: MergeKey,
    first: ObservedEvent,
    sources: EvidenceSet,
    command_line: Option<String>,
    start_time: i64,
}

/// Merge observed events into identity-correct process events.
///
/// `window_ms` bounds stop pairing; a stop whose identity is only a PID is
/// reported in `unmatched_stops` instead of being guessed.
pub fn merge_observed(events: &[ObservedEvent], window_ms: i64) -> Result<MergeOutcome> {
    let mut groups: Vec<StartGroup> = Vec::new();
    let mut stops: Vec<ObservedEvent> = Vec::new();
    let mut duplicate_starts = 0usize;

    for event in events {
        match event.kind {
            ObservedKind::Start => {
                let key = MergeKey::from_event(event);
                if let Some(existing) = groups.iter_mut().find(|group| group.key == key) {
                    duplicate_starts += 1;
                    existing.sources.insert(event.source);
                    if existing.command_line.is_none() && event.command_line.is_some() {
                        existing.command_line = event.command_line.clone();
                    }
                    existing.start_time = existing.start_time.min(event.time);
                } else {
                    groups.push(StartGroup {
                        key,
                        first: event.clone(),
                        sources: EvidenceSet::EMPTY.with(event.source),
                        command_line: event.command_line.clone(),
                        start_time: event.time,
                    });
                }
            }
            ObservedKind::Stop => stops.push(event.clone()),
        }
    }

    let mut assigned = vec![false; stops.len()];
    let mut events_out = Vec::with_capacity(groups.len());
    for group in groups {
        let mut best: Option<(i64, usize)> = None;
        for (index, stop) in stops.iter().enumerate() {
            if assigned[index] || !can_match(&group.first, stop, window_ms) {
                continue;
            }
            let distance = (group.first.time - stop.time).abs();
            if best.is_none_or(|(current, _)| distance < current) {
                best = Some((distance, index));
            }
        }
        let stop = best.map(|(_, index)| {
            assigned[index] = true;
            &stops[index]
        });
        events_out.push(build_event(&group, stop));
    }

    let unmatched = stops
        .into_iter()
        .enumerate()
        .filter_map(|(index, stop)| (!assigned[index]).then_some(stop))
        .collect();
    Ok(MergeOutcome {
        events: events_out,
        unmatched_stops: unmatched,
        duplicate_starts,
    })
}

fn build_event(group: &StartGroup, stop: Option<&ObservedEvent>) -> ProcEvent {
    let start = &group.first;
    let confidence = Confidence::High;
    let mut builder = ProcEvent::builder(start.pid, start.image_name(), group.start_time)
        .parent_pid(start.parent_pid)
        .start_key(group.key.start_key)
        .image_path(start.image_path.clone())
        .command_line(group.command_line.clone())
        .sources(group.sources)
        .confidence(confidence);

    if let Some(stop) = stop {
        builder = builder.exit_time(stop.time).exit_code(stop.exit_code);
    }

    for source in group.sources.iter() {
        builder = builder.mark("startTime", source, confidence);
    }
    if group.command_line.is_some() {
        builder = builder.mark("commandLine", EvidenceKind::BlackBox, Confidence::High);
    }
    let mut event = builder.build();
    if let Some(stop) = stop {
        event.add_source(stop.source);
        event.mark("exitTime", stop.source, Confidence::High);
    }
    event
}

/// Identity of an event as seen by the merge step (exposed for diagnostics).
pub fn merge_identity(event: &ObservedEvent) -> crate::matcher::Identity {
    identity_of(event)
}

/// Validate that two events belong to the same second-level merge bucket.
pub fn same_second(left: &ObservedEvent, right: &ObservedEvent) -> bool {
    MergeKey::from_event(left).second == MergeKey::from_event(right).second
}

/// Convert an empty-image stop into an error-friendly note.
pub fn describe_unmatched(events: &[ObservedEvent]) -> String {
    let pids: Vec<String> = events.iter().map(|e| e.pid.to_string()).collect();
    format!("unmatched stops (pid only): {}", pids.join(", "))
}

/// Parse a fixture and merge it, returning a single result for tests and replay.
pub fn merge_fixture(bytes: &[u8], source: EvidenceKind, window_ms: i64) -> Result<MergeOutcome> {
    let events = crate::parser::parse_etl_fixture(bytes, source)?;
    if events.is_empty() {
        return Err(Error::InvalidInput("fixture has no process events".into()));
    }
    merge_observed(&events, window_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ObservedKind;
    use whymycmd_core::evidence::EvidenceKind;

    fn observed(
        kind: ObservedKind,
        pid: u32,
        key: Option<u64>,
        image: &str,
        time: i64,
    ) -> ObservedEvent {
        ObservedEvent {
            kind,
            pid,
            parent_pid: 4,
            start_key: key,
            time,
            exit_code: if kind == ObservedKind::Stop {
                Some(0)
            } else {
                None
            },
            image_path: if image.is_empty() {
                None
            } else {
                Some(image.into())
            },
            command_line: None,
            source: EvidenceKind::BlackBox,
        }
    }

    #[test]
    fn merge_key_includes_image_and_start_key() {
        let a = observed(ObservedKind::Start, 7, Some(1), "C:\\a.exe", 1_000);
        let b = observed(ObservedKind::Start, 7, Some(2), "C:\\a.exe", 1_500);
        let c = observed(ObservedKind::Start, 7, Some(1), "C:\\b.exe", 1_700);
        assert_ne!(MergeKey::from_event(&a), MergeKey::from_event(&b));
        assert_ne!(MergeKey::from_event(&a), MergeKey::from_event(&c));
        assert!(same_second(&a, &b));
    }

    #[test]
    fn same_pid_same_second_different_images_stay_separate() {
        let events = vec![
            observed(ObservedKind::Start, 7, Some(1), "C:\\a.exe", 1_000),
            observed(ObservedKind::Start, 7, Some(2), "C:\\b.exe", 1_100),
            observed(ObservedKind::Stop, 7, Some(2), "", 1_200),
        ];
        let merged = merge_observed(&events, 5_000).unwrap();
        assert_eq!(merged.events.len(), 2);
        assert_eq!(merged.unmatched_stops.len(), 0);
        let b = merged
            .events
            .iter()
            .find(|e| e.image_name == "b.exe")
            .unwrap();
        assert_eq!(b.exit_time, Some(1_200));
        let a = merged
            .events
            .iter()
            .find(|e| e.image_name == "a.exe")
            .unwrap();
        assert_eq!(a.exit_time, None);
    }

    #[test]
    fn stop_matching_is_bounded_in_time() {
        let events = vec![
            observed(ObservedKind::Start, 9, Some(5), "C:\\cmd.exe", 1_000),
            observed(ObservedKind::Stop, 9, Some(5), "", 61_000),
        ];
        let merged = merge_observed(&events, 10_000).unwrap();
        assert_eq!(merged.events.len(), 1);
        assert_eq!(merged.events[0].exit_time, None);
        assert_eq!(merged.unmatched_stops.len(), 1);
    }

    #[test]
    fn stop_before_start_within_window_is_accepted() {
        let events = vec![
            observed(ObservedKind::Stop, 9, Some(5), "", 1_050),
            observed(ObservedKind::Start, 9, Some(5), "C:\\cmd.exe", 1_100),
        ];
        let merged = merge_observed(&events, 1_000).unwrap();
        assert_eq!(merged.events.len(), 1);
        assert_eq!(merged.events[0].exit_time, Some(1_050));
        assert!(merged.events[0].sources.contains(EvidenceKind::BlackBox));
    }

    #[test]
    fn stop_without_identity_is_reported_not_guessed() {
        let events = vec![
            observed(ObservedKind::Start, 11, None, "C:\\cmd.exe", 0),
            observed(ObservedKind::Stop, 11, None, "", 100),
        ];
        let merged = merge_observed(&events, 10_000).unwrap();
        assert_eq!(merged.events[0].exit_time, None);
        assert_eq!(merged.unmatched_stops.len(), 1);
        assert!(describe_unmatched(&merged.unmatched_stops).contains('1'));
    }

    #[test]
    fn duplicate_starts_are_counted_and_enriched() {
        let mut first = observed(ObservedKind::Start, 12, Some(8), "C:\\wt.exe", 500);
        first.command_line = None;
        let mut second = first.clone();
        second.source = EvidenceKind::Etw;
        second.command_line = Some("wt -p PowerShell".into());
        let merged = merge_observed(&[first, second], 1_000).unwrap();
        assert_eq!(merged.duplicate_starts, 1);
        assert_eq!(merged.events.len(), 1);
        assert_eq!(
            merged.events[0].command_line.as_deref(),
            Some("wt -p PowerShell")
        );
    }

    #[test]
    fn merge_fixture_rejects_empty_input() {
        assert!(merge_fixture(&[], EvidenceKind::BlackBox, 1_000).is_err());
    }
}
