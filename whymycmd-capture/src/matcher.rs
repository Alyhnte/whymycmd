//! Identity-safe pairing of process stops with starts.
//!
//! A PID is reusable within seconds, and ETW sessions can deliver a stop
//! before the corresponding start (different buffers / replay order). Every
//! pairing therefore requires the full `(pid, start key, image)` identity:
//! a stop with neither a start key nor an image is never attached by PID.

use crate::types::{ObservedEvent, ObservedKind};
use std::collections::HashMap;
use whymycmd_core::Ms;

/// Stable identity tuple used for matching starts and stops.
pub type Identity = (u32, Option<u64>, String);

pub fn identity_of(event: &ObservedEvent) -> Identity {
    (event.pid, event.start_key, event.image_key())
}

/// A start retained until its stop arrives or ages out.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingStart {
    pub event: ObservedEvent,
    pub seen_at: Ms,
}

/// A matched start/stop pair.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchedPair {
    pub start: ObservedEvent,
    pub stop: Option<ObservedEvent>,
}

/// Can `stop` be safely attached to `start`?
///
/// Requires the same PID, a matching start key when either side has one, a
/// matching image when the stop knows it, and a bounded time distance.
/// A stop with no identity beyond PID always fails.
pub fn can_match(start: &ObservedEvent, stop: &ObservedEvent, window_ms: Ms) -> bool {
    if start.pid != stop.pid {
        return false;
    }
    if start.kind != ObservedKind::Start || stop.kind != ObservedKind::Stop {
        return false;
    }
    let start_image = start.image_key();
    let stop_image = stop.image_key();
    if !stop_image.is_empty() && stop_image != start_image {
        return false;
    }
    match (start.start_key, stop.start_key) {
        (Some(a), Some(b)) if a != b => return false,
        (Some(_), None) | (None, Some(_)) => return false,
        (None, None) if stop_image.is_empty() => return false,
        _ => {}
    }
    (start.time - stop.time).abs() <= window_ms
}

/// Index of the best matching start, or `None` when no safe match exists.
pub fn match_stop_index(
    starts: &[PendingStart],
    stop: &ObservedEvent,
    window_ms: Ms,
) -> Option<usize> {
    match_stop_index_with_windows(starts, stop, window_ms, window_ms)
}

/// Same as [`match_stop_index`] but with a wider window for strong identities.
pub fn match_stop_index_with_windows(
    starts: &[PendingStart],
    stop: &ObservedEvent,
    weak_window_ms: Ms,
    strong_window_ms: Ms,
) -> Option<usize> {
    let mut best: Option<(i64, usize)> = None;
    for (index, pending) in starts.iter().enumerate() {
        let window = matching_window(&pending.event, stop, weak_window_ms, strong_window_ms);
        if can_match(&pending.event, stop, window) {
            let distance = (pending.event.time - stop.time).abs();
            if best.is_none_or(|(current, _)| distance < current) {
                best = Some((distance, index));
            }
        }
    }
    best.map(|(_, index)| index)
}

/// A real start key on both sides is a strong identity: the window only caps
/// implausible lifetimes. Without it, pairing must stay inside the short
/// observation window.
pub fn matching_window(start: &ObservedEvent, stop: &ObservedEvent, weak: Ms, strong: Ms) -> Ms {
    if start.start_key.is_some() && stop.start_key.is_some() {
        strong
    } else {
        weak
    }
}

/// Stateful tracker that buffers out-of-order stops and reuses starts safely.
#[derive(Debug, Clone)]
pub struct IdentityTracker {
    starts: HashMap<u32, Vec<PendingStart>>,
    pending_stops: Vec<ObservedEvent>,
    window_ms: Ms,
    strong_window_ms: Ms,
    max_pending_stops: usize,
    pub unmatched_stops: usize,
}

impl IdentityTracker {
    pub fn new(window_ms: Ms, max_pending_stops: usize) -> Self {
        Self::new_with_windows(window_ms, window_ms, max_pending_stops)
    }

    pub fn new_with_windows(weak_ms: Ms, strong_ms: Ms, max_pending_stops: usize) -> Self {
        Self {
            starts: HashMap::new(),
            pending_stops: Vec::new(),
            window_ms: weak_ms,
            strong_window_ms: strong_ms,
            max_pending_stops,
            unmatched_stops: 0,
        }
    }

    /// Register a start and consume any stop that arrived earlier.
    pub fn on_start(&mut self, event: ObservedEvent, now: Ms) -> MatchedPair {
        self.prune(now);
        let stop_index = self.pending_stops.iter().position(|stop| {
            let window = matching_window(&event, stop, self.window_ms, self.strong_window_ms);
            can_match(&event, stop, window)
        });
        let stop = stop_index.map(|i| self.pending_stops.remove(i));
        self.starts
            .entry(event.pid)
            .or_default()
            .push(PendingStart {
                event: event.clone(),
                seen_at: now,
            });
        MatchedPair { start: event, stop }
    }

    /// Register a stop, pairing it with a previously seen start when possible.
    pub fn on_stop(&mut self, event: ObservedEvent, now: Ms) -> Option<MatchedPair> {
        self.prune(now);
        if let Some(starts) = self.starts.get_mut(&event.pid) {
            if let Some(index) =
                match_stop_index_with_windows(starts, &event, self.window_ms, self.strong_window_ms)
            {
                let pending = starts.remove(index);
                if starts.is_empty() {
                    self.starts.remove(&event.pid);
                }
                return Some(MatchedPair {
                    start: pending.event,
                    stop: Some(event),
                });
            }
        }
        if self.pending_stops.len() < self.max_pending_stops {
            self.pending_stops.push(event);
        } else {
            self.unmatched_stops += 1;
        }
        None
    }

    /// Drop starts and stops older than the pairing window.
    pub fn prune(&mut self, now: Ms) {
        let stop_cutoff = now.saturating_sub(self.window_ms);
        let start_cutoff = now.saturating_sub(self.strong_window_ms);
        for starts in self.starts.values_mut() {
            starts.retain(|item| item.seen_at >= start_cutoff);
        }
        self.starts.retain(|_, starts| !starts.is_empty());
        let before = self.pending_stops.len();
        self.pending_stops.retain(|stop| stop.time >= stop_cutoff);
        self.unmatched_stops += before - self.pending_stops.len();
    }

    pub fn pending_stops(&self) -> usize {
        self.pending_stops.len()
    }

    pub fn active_starts(&self) -> usize {
        self.starts.values().map(Vec::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ObservedKind;
    use whymycmd_core::evidence::EvidenceKind;

    fn start(pid: u32, key: Option<u64>, image: &str, time: Ms) -> ObservedEvent {
        ObservedEvent {
            kind: ObservedKind::Start,
            pid,
            parent_pid: 4,
            start_key: key,
            time,
            exit_code: None,
            image_path: Some(format!("C:\\bin\\{image}")),
            command_line: None,
            source: EvidenceKind::Etw,
        }
    }

    fn stop(pid: u32, key: Option<u64>, image: Option<&str>, time: Ms) -> ObservedEvent {
        ObservedEvent {
            kind: ObservedKind::Stop,
            pid,
            parent_pid: 0,
            start_key: key,
            time,
            exit_code: Some(0),
            image_path: image.map(|s| format!("C:\\bin\\{s}")),
            command_line: None,
            source: EvidenceKind::Etw,
        }
    }

    #[test]
    fn pid_alone_is_never_enough() {
        assert!(!can_match(
            &start(10, None, "a.exe", 0),
            &stop(10, None, None, 5),
            1000
        ));
        assert!(!can_match(
            &start(10, Some(7), "a.exe", 0),
            &stop(10, None, None, 5),
            1000
        ));
    }

    #[test]
    fn key_and_image_identity_distinguishes_pid_reuse() {
        let old = PendingStart {
            event: start(10, Some(1), "a.exe", 0),
            seen_at: 0,
        };
        let new = PendingStart {
            event: start(10, Some(2), "b.exe", 5_000),
            seen_at: 5_000,
        };
        let starts = [old, new];
        let index = match_stop_index(&starts, &stop(10, Some(2), Some("b.exe"), 5_100), 1_000);
        assert_eq!(index, Some(1));
        let index = match_stop_index(&starts, &stop(10, Some(1), Some("a.exe"), 100), 1_000);
        assert_eq!(index, Some(0));
        assert_eq!(
            match_stop_index(&starts, &stop(10, Some(3), Some("b.exe"), 5_100), 1_000),
            None
        );
    }

    #[test]
    fn stop_before_start_is_buffered_then_paired() {
        let mut tracker = IdentityTracker::new(1_000, 16);
        assert!(tracker.on_stop(stop(20, Some(9), None, 100), 100).is_none());
        assert_eq!(tracker.pending_stops(), 1);
        let pair = tracker.on_start(start(20, Some(9), "cmd.exe", 90), 110);
        assert_eq!(pair.stop.unwrap().exit_code, Some(0));
        assert_eq!(pair.start.image_key(), "cmd.exe");
        assert_eq!(tracker.pending_stops(), 0);
    }

    #[test]
    fn stops_outside_window_are_not_matched() {
        let mut tracker = IdentityTracker::new(1_000, 16);
        tracker.on_start(start(30, Some(3), "cmd.exe", 0), 0);
        assert!(tracker
            .on_stop(stop(30, Some(3), None, 9_000), 9_000)
            .is_none());
        assert_eq!(tracker.unmatched_stops, 0);
        assert_eq!(tracker.pending_stops(), 1);
        tracker.prune(12_000);
        assert_eq!(tracker.unmatched_stops, 1);
    }

    #[test]
    fn long_lived_process_pairs_when_start_key_is_present() {
        let mut tracker = IdentityTracker::new_with_windows(1_000, 100_000, 16);
        tracker.on_start(start(50, Some(11), "powershell.exe", 0), 0);
        let pair = tracker.on_stop(stop(50, Some(11), None, 60_000), 60_000);
        assert!(pair.is_some(), "strong identity survives a long lifetime");

        let mut weak = IdentityTracker::new_with_windows(1_000, 100_000, 16);
        weak.on_start(start(51, None, "powershell.exe", 0), 0);
        assert!(weak
            .on_stop(stop(51, None, Some("powershell.exe"), 60_000), 60_000)
            .is_none());
    }

    #[test]
    fn duplicate_start_keys_are_not_overwritten_by_pid() {
        let mut tracker = IdentityTracker::new(10_000, 16);
        tracker.on_start(start(40, Some(1), "old.exe", 0), 0);
        tracker.on_start(start(40, Some(2), "new.exe", 1_000), 1_000);
        assert_eq!(tracker.active_starts(), 2);
        let pair = tracker.on_stop(stop(40, Some(1), None, 100), 100).unwrap();
        assert_eq!(pair.start.image_key(), "old.exe");
        assert_eq!(tracker.active_starts(), 1);
    }
}
