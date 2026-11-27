//! `why::LaunchIndex` backed by forensic task-launch and autostart evidence.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use whymycmd_core::{EvidenceKind, LaunchKind, Ms, ProcEvent};
use whymycmd_why::{LaunchHint, LaunchIndex, TaskLaunch, TASK_MATCH_WINDOW_MS};

use crate::ports::EvidenceHarvester;

const BUCKET_MS: Ms = 60_000;

#[derive(Debug, Default)]
struct IndexData {
    tasks: Vec<TaskLaunch>,
    registered: Vec<(String, Ms)>,
    hints: Vec<(u32, u32, Ms, LaunchHint)>,
}

fn build_data(events: &[ProcEvent]) -> IndexData {
    let mut data = IndexData::default();
    for event in events {
        let Some(attribution) = &event.attribution else {
            continue;
        };
        let from = event.sources.iter().next().unwrap_or(EvidenceKind::TaskLog);
        match attribution.kind {
            LaunchKind::ScheduledTask => {
                let name = attribution
                    .name
                    .clone()
                    .unwrap_or_else(|| event.image_name.clone());
                data.tasks.push(TaskLaunch {
                    pid: event.pid,
                    parent_pid: event.parent_pid,
                    start_time: event.start_time,
                    action_name: event.image_name.clone(),
                    task_name: Some(name.clone()),
                    location: attribution.location.clone(),
                    from,
                });
                data.registered
                    .push((event.image_name.to_ascii_lowercase(), event.start_time));
                data.registered
                    .push((name.to_ascii_lowercase(), event.start_time));
            }
            LaunchKind::RunKey
            | LaunchKind::StartupFolder
            | LaunchKind::Service
            | LaunchKind::WmiSubscription
            | LaunchKind::Installer
            | LaunchKind::ActiveSetup
            | LaunchKind::LogonScript
            | LaunchKind::ImageFileExecutionOptions => {
                let mut hint = LaunchHint::new(attribution.kind, from);
                hint.name = attribution.name.clone();
                hint.location = attribution.location.clone();
                data.hints
                    .push((event.pid, event.parent_pid, event.start_time, hint));
            }
            _ => {}
        }
    }
    data
}

/// A bounded, lazily populated index. If the underlying harvester fails, the
/// index degrades to [`whymycmd_why::EmptyIndex`] behaviour and records an
/// honest partial note instead of inventing a cause.
pub struct ForensicLaunchIndex {
    harvester: Arc<dyn EvidenceHarvester>,
    radius: Ms,
    buckets: Mutex<HashMap<i64, IndexData>>,
    partial: Mutex<Vec<String>>,
}

impl std::fmt::Debug for ForensicLaunchIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForensicLaunchIndex")
            .field("radius", &self.radius)
            .finish_non_exhaustive()
    }
}

impl ForensicLaunchIndex {
    pub fn new(harvester: Arc<dyn EvidenceHarvester>, radius: Ms) -> Self {
        Self {
            harvester,
            radius: radius.max(0),
            buckets: Mutex::new(HashMap::new()),
            partial: Mutex::new(Vec::new()),
        }
    }

    pub fn partial_notes(&self) -> Vec<String> {
        self.partial
            .lock()
            .expect("index notes lock poisoned")
            .clone()
    }

    fn data_at(
        &self,
        start_time: Ms,
    ) -> Option<std::sync::MutexGuard<'_, HashMap<i64, IndexData>>> {
        let bucket = start_time.div_euclid(BUCKET_MS);
        let mut buckets = self.buckets.lock().expect("index lock poisoned");
        if let std::collections::hash_map::Entry::Vacant(entry) = buckets.entry(bucket) {
            let data = match self.harvester.around(start_time, self.radius) {
                Ok(events) => build_data(&events),
                Err(err) => {
                    let note = format!("launch index unavailable for {start_time}: {err}");
                    let mut notes = self.partial.lock().expect("index notes lock poisoned");
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                    IndexData::default()
                }
            };
            entry.insert(data);
        }
        Some(buckets)
    }
}

impl LaunchIndex for ForensicLaunchIndex {
    fn task_launch(&self, pid: u32, parent_pid: u32, start_time: Ms) -> Option<TaskLaunch> {
        let buckets = self.data_at(start_time)?;
        let data = buckets.get(&start_time.div_euclid(BUCKET_MS))?;
        data.tasks
            .iter()
            .find(|task| task.pid == pid && task.parent_pid == parent_pid)
            .cloned()
    }

    fn registered_task_matches(&self, action_name: &str, start_time: Ms) -> bool {
        let Some(buckets) = self.data_at(start_time) else {
            return false;
        };
        let Some(data) = buckets.get(&start_time.div_euclid(BUCKET_MS)) else {
            return false;
        };
        data.registered.iter().any(|(name, at)| {
            name.eq_ignore_ascii_case(&action_name.to_ascii_lowercase())
                && at.saturating_sub(start_time).unsigned_abs() <= TASK_MATCH_WINDOW_MS as u64
        })
    }

    fn hint(&self, pid: u32, parent_pid: u32, start_time: Ms) -> Option<LaunchHint> {
        let buckets = self.data_at(start_time)?;
        let data = buckets.get(&start_time.div_euclid(BUCKET_MS))?;
        data.hints
            .iter()
            .find(|(candidate_pid, candidate_parent, at, _)| {
                *candidate_pid == pid
                    && *candidate_parent == parent_pid
                    && at.saturating_sub(start_time).unsigned_abs() <= 60_000
            })
            .map(|(_, _, _, hint)| hint.clone())
    }
}
