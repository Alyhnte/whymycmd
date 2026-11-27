//! Turning observed process events into `ProcEvent`s with evidence and chains.

use crate::clock::ClockOffset;
use crate::matcher::{IdentityTracker, MatchedPair};
use crate::types::{CaptureConfig, ObservedEvent, ObservedKind, SnapshotProvider};
use std::sync::{Arc, Mutex};
use whymycmd_core::event::AncestorLink;
use whymycmd_core::evidence::{Confidence, EvidenceKind};
use whymycmd_core::{EventSink, ProcEvent, Result};

fn confidence_for(kind: EvidenceKind) -> Confidence {
    match kind {
        EvidenceKind::Etw | EvidenceKind::BlackBox => Confidence::High,
        EvidenceKind::Wmi => Confidence::Inferred,
        _ => Confidence::Inferred,
    }
}

/// Build a `ProcEvent` from a (possibly completed) start/stop pair.
///
/// The chain comes exclusively from the supplied [`SnapshotProvider`]; no
/// ancestry is fabricated by guessing from a PID alone.
pub fn build_proc_event(
    start: &ObservedEvent,
    stop: Option<&ObservedEvent>,
    snapshots: Option<&dyn SnapshotProvider>,
    chain_depth: usize,
) -> ProcEvent {
    let from = start.source;
    let confidence = confidence_for(from);
    let mut builder = ProcEvent::builder(start.pid, start.image_name(), start.time)
        .parent_pid(start.parent_pid)
        .start_key(start.start_key)
        .image_path(start.image_path.clone())
        .command_line(start.command_line.clone())
        .confidence(confidence)
        .source(from)
        .mark("startTime", from, confidence)
        .mark("imageName", from, confidence)
        .mark("parentPid", from, confidence);

    if let Some(path) = start.image_path.as_deref() {
        builder = builder.mark("imagePath", from, confidence);
        let _ = path;
    }
    if start.command_line.is_some() {
        builder = builder.mark("commandLine", from, confidence);
    }

    if let Some(stop) = stop {
        builder = builder
            .exit_time(stop.time)
            .exit_code(stop.exit_code)
            .source(stop.source)
            .mark("exitTime", stop.source, confidence_for(stop.source))
            .mark("exitCode", stop.source, confidence_for(stop.source));
    }

    let mut event = builder.build();

    if let Some(provider) = snapshots {
        if let Some(snapshot) = provider.snapshot(start.pid) {
            event.session_id = snapshot.session_id;
            event.user_name = snapshot.user_name.clone();
            event.user_sid = snapshot.user_sid.clone();
            if event.command_line.is_none() {
                event.command_line = snapshot.command_line.clone();
                event.mark("commandLine", EvidenceKind::LiveSnapshot, Confidence::High);
            }
        }
        let ancestors = provider.ancestors(start.parent_pid, chain_depth);
        if let Some(first) = ancestors.first() {
            event.parent_image_name = Some(first.image_name.clone());
            event.parent_command_line = first.command_line.clone();
        }
        event.chain = ancestors;
        event.add_source(EvidenceKind::LiveSnapshot);
    }
    event
}

/// Sink for already-decoded but not yet normalized process observations.
pub trait ObservedSink: Send + Sync {
    fn on_observed(&self, event: ObservedEvent) -> Result<()>;
}

/// Adapter that turns observed events into evidence-marked `ProcEvent`s and
/// forwards them to the application's [`EventSink`].
pub struct NormalizingSink<'a> {
    normalizer: Mutex<EventNormalizer<'a>>,
}

impl<'a> NormalizingSink<'a> {
    pub fn new(
        sink: &'a dyn EventSink,
        snapshots: Option<&'a dyn SnapshotProvider>,
        config: CaptureConfig,
        clock: Arc<Mutex<ClockOffset>>,
    ) -> Self {
        Self {
            normalizer: Mutex::new(EventNormalizer::new(sink, snapshots, config, clock)),
        }
    }

    pub fn unmatched_stops(&self) -> usize {
        self.normalizer
            .lock()
            .expect("normalizer mutex poisoned")
            .unmatched_stops()
    }
}

impl ObservedSink for NormalizingSink<'_> {
    fn on_observed(&self, event: ObservedEvent) -> Result<()> {
        self.normalizer
            .lock()
            .expect("normalizer mutex poisoned")
            .on_event(event)
    }
}

/// Convert a matched pair into an event (stop-only pairs are never emitted).
pub fn event_from_pair(
    pair: &MatchedPair,
    snapshots: Option<&dyn SnapshotProvider>,
    chain_depth: usize,
) -> Option<ProcEvent> {
    Some(build_proc_event(
        &pair.start,
        pair.stop.as_ref(),
        snapshots,
        chain_depth,
    ))
}

/// Feeding pipe shared by the ETW pump, WMI poller and trace replay.
///
/// It borrows its sink/provider for the duration of a `run` call, so callers
/// do not need `'static` implementations or extra `Arc` wrappers.
pub struct EventNormalizer<'a> {
    tracker: IdentityTracker,
    sink: &'a dyn EventSink,
    snapshots: Option<&'a dyn SnapshotProvider>,
    config: CaptureConfig,
    clock: Arc<Mutex<ClockOffset>>,
}

impl<'a> EventNormalizer<'a> {
    pub fn new(
        sink: &'a dyn EventSink,
        snapshots: Option<&'a dyn SnapshotProvider>,
        config: CaptureConfig,
        clock: Arc<Mutex<ClockOffset>>,
    ) -> Self {
        Self {
            tracker: IdentityTracker::new_with_windows(
                config.stop_window_ms,
                config.max_lifetime_ms,
                config.max_pending_stops,
            ),
            sink,
            snapshots,
            config,
            clock,
        }
    }

    /// Observe one decoded event; emits an event when a start arrives or when
    /// a late stop completes a previously emitted start.
    pub fn on_event(&mut self, mut event: ObservedEvent) -> Result<()> {
        {
            let clock = self.clock.lock().expect("clock mutex poisoned");
            event.time = clock.adjust(event.time);
        }
        // Event time is the correct "now" for live sources and replay alike:
        // using wall-clock time would prune old replay fixtures immediately.
        let now = event.time;
        match event.kind {
            ObservedKind::Start => {
                let pair = self.tracker.on_start(event, now);
                self.emit(&pair)
            }
            ObservedKind::Stop => match self.tracker.on_stop(event, now) {
                Some(pair) => self.emit(&pair),
                None => Ok(()),
            },
        }
    }

    fn emit(&self, pair: &MatchedPair) -> Result<()> {
        let event = build_proc_event(
            &pair.start,
            pair.stop.as_ref(),
            self.snapshots,
            self.config.chain_depth,
        );
        self.sink.accept(event)
    }

    pub fn unmatched_stops(&self) -> usize {
        self.tracker.unmatched_stops
    }
}

/// Helper used by snapshot providers that expose only a flat process list.
pub fn ancestor_from_snapshot(snapshot: &crate::types::ProcessSnapshot) -> AncestorLink {
    let mut link = AncestorLink::new(snapshot.pid, snapshot.image_name.clone());
    link.image_path = snapshot.image_path.clone();
    link.command_line = snapshot.command_line.clone();
    link.start_time = snapshot.start_time;
    link.alive = true;
    link
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{NoSnapshots, ProcessSnapshot};
    use std::sync::Mutex as StdMutex;
    use whymycmd_core::evidence::EvidenceSet;
    use whymycmd_core::evidence::SignatureStatus;

    #[derive(Default)]
    struct Collector(StdMutex<Vec<ProcEvent>>);

    impl EventSink for Collector {
        fn accept(&self, event: ProcEvent) -> Result<()> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    struct TestSnapshots;

    impl SnapshotProvider for TestSnapshots {
        fn snapshot(&self, pid: u32) -> Option<ProcessSnapshot> {
            (pid == 100).then(|| ProcessSnapshot {
                pid,
                parent_pid: 4,
                image_name: "cmd.exe".into(),
                session_id: 1,
                user_name: Some("alice".into()),
                ..ProcessSnapshot::default()
            })
        }
        fn ancestors(&self, _pid: u32, _max: usize) -> Vec<AncestorLink> {
            let mut parent = AncestorLink::new(4, "explorer.exe");
            parent.command_line = Some("C:\\Windows\\explorer.exe".into());
            vec![parent, AncestorLink::new(1, "wininit.exe")]
        }
    }

    fn observed(kind: ObservedKind, time: i64, key: Option<u64>) -> ObservedEvent {
        ObservedEvent {
            kind,
            pid: 100,
            parent_pid: 4,
            start_key: key,
            time,
            exit_code: (kind == ObservedKind::Stop).then_some(3),
            image_path: Some("C:\\Windows\\System32\\cmd.exe".into()),
            command_line: Some("cmd /c whoami".into()),
            source: EvidenceKind::Etw,
        }
    }

    #[test]
    fn builds_event_with_evidence_and_snapshot_chain() {
        let event = build_proc_event(
            &observed(ObservedKind::Start, 10, Some(9)),
            None,
            Some(&TestSnapshots),
            4,
        );
        assert_eq!(event.pid, 100);
        assert_eq!(event.image_name, "cmd.exe");
        assert_eq!(event.parent_pid, 4);
        assert_eq!(event.chain.len(), 2);
        assert_eq!(event.parent_image_name.as_deref(), Some("explorer.exe"));
        assert_eq!(event.user_name.as_deref(), Some("alice"));
        assert!(event.sources.contains(EvidenceKind::LiveSnapshot));
        assert!(event.evidence_for("commandLine").is_some());
        assert_eq!(event.confidence, Confidence::High);
    }

    #[test]
    fn no_snapshots_means_no_fabricated_ancestors() {
        let event = build_proc_event(
            &observed(ObservedKind::Start, 10, None),
            None,
            Some(&NoSnapshots),
            4,
        );
        assert!(event.chain.is_empty());
        assert_eq!(event.parent_image_name, None);
        assert_eq!(event.signature.status, SignatureStatus::Unknown);
        assert!(event.sources.contains(EvidenceKind::Etw));
    }

    #[test]
    fn normalizer_emits_start_then_completion() {
        let collector = Arc::new(Collector::default());
        let clock = Arc::new(Mutex::new(ClockOffset::new(0, 0)));
        let mut normalizer =
            EventNormalizer::new(&*collector, None, CaptureConfig::default(), clock);
        normalizer
            .on_event(observed(ObservedKind::Stop, 20, Some(7)))
            .unwrap();
        normalizer
            .on_event(observed(ObservedKind::Start, 10, Some(7)))
            .unwrap();
        let events = collector.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].exit_time, Some(20));
        assert_eq!(events[0].exit_code, Some(3));
        assert!(events[0].sources.contains(EvidenceKind::Etw));
    }

    #[test]
    fn wmi_events_are_inferred_and_marked() {
        let mut event = observed(ObservedKind::Start, 0, None);
        event.source = EvidenceKind::Wmi;
        let built = build_proc_event(&event, None, None, 4);
        assert_eq!(built.confidence, Confidence::Inferred);
        assert_eq!(built.sources, EvidenceSet::EMPTY.with(EvidenceKind::Wmi));
    }
}
