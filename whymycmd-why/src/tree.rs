//! Process ancestry reconstruction that survives PID reuse.
//!
//! A pid is an identity only together with a start time (and optionally a
//! start key). Every lookup therefore resolves a pid *at a particular time* and
//! rejects tenants that had already exited or had not yet started.

use serde::{Deserialize, Serialize};
use whymycmd_core::{AncestorLink, Ms, ProcEvent, SignatureStatus};

/// Tolerance for clock skew between event sources. Deliberately small so an
/// earlier tenant that exited before its child started is still rejected.
pub const CLOCK_SLACK_MS: Ms = 500;
/// Hard upper bound on ancestry traversal.
pub const MAX_CHAIN_DEPTH: usize = 24;

/// One tenant of a pid. Several records may share a pid when it is reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRecord {
    pub pid: u32,
    /// Parent pid as observed at this tenant's start. Kept explicit so ancestry
    /// can be rebuilt without relying on a single global parent mapping.
    #[serde(default)]
    pub parent_pid: Option<u32>,
    pub image_name: String,
    #[serde(default)]
    pub image_path: Option<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    pub start_time: Ms,
    #[serde(default)]
    pub exit_time: Option<Ms>,
    #[serde(default)]
    pub start_key: Option<u64>,
    #[serde(default)]
    pub signature: SignatureStatus,
}

impl ProcessRecord {
    pub fn new(pid: u32, image_name: impl Into<String>, start_time: Ms) -> Self {
        Self {
            pid,
            parent_pid: None,
            image_name: image_name.into(),
            image_path: None,
            command_line: None,
            start_time,
            exit_time: None,
            start_key: None,
            signature: SignatureStatus::Unknown,
        }
    }

    pub fn child(pid: u32, parent_pid: u32, image_name: impl Into<String>, start_time: Ms) -> Self {
        Self::new(pid, image_name, start_time).with_parent(parent_pid)
    }

    pub fn from_event(event: &ProcEvent) -> Self {
        Self {
            pid: event.pid,
            parent_pid: (event.parent_pid != 0).then_some(event.parent_pid),
            image_name: event.image_name.clone(),
            image_path: event.image_path.clone(),
            command_line: event.command_line.clone(),
            start_time: event.start_time,
            exit_time: event.exit_time,
            start_key: event.start_key,
            signature: event.signature.status,
        }
    }

    pub fn with_parent(mut self, pid: u32) -> Self {
        self.parent_pid = Some(pid);
        self
    }

    pub fn with_image_path(mut self, path: impl Into<String>) -> Self {
        self.image_path = Some(path.into());
        self
    }

    pub fn with_command_line(mut self, line: impl Into<String>) -> Self {
        self.command_line = Some(line.into());
        self
    }

    pub fn with_exit_time(mut self, time: Ms) -> Self {
        self.exit_time = Some(time);
        self
    }

    pub fn with_start_key(mut self, key: u64) -> Self {
        self.start_key = Some(key);
        self
    }

    pub fn with_signature(mut self, status: SignatureStatus) -> Self {
        self.signature = status;
        self
    }

    /// True when this tenant could exist at `at`, allowing clock skew.
    pub fn is_alive_at(&self, at: Ms) -> bool {
        self.start_time <= at.saturating_add(CLOCK_SLACK_MS)
            && self
                .exit_time
                .is_none_or(|end| end >= at.saturating_sub(CLOCK_SLACK_MS))
    }

    /// True when this tenant could be the parent of a child that started at
    /// `child_start`. A parent that started later, or exited earlier, is invalid.
    pub fn can_be_parent_of(&self, child_start: Ms) -> bool {
        self.start_time <= child_start.saturating_add(CLOCK_SLACK_MS)
            && self
                .exit_time
                .is_none_or(|end| end >= child_start.saturating_sub(CLOCK_SLACK_MS))
    }

    pub fn identity(&self) -> (u32, Ms) {
        (self.pid, self.start_time)
    }
}

/// An in-memory process table. Insert all known tenants, including dead ones.
#[derive(Debug, Clone, Default)]
pub struct ProcessTree {
    records: Vec<ProcessRecord>,
}

impl ProcessTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add records (duplicates are allowed; resolution is deterministic).
    pub fn seed(&mut self, records: impl IntoIterator<Item = ProcessRecord>) -> &mut Self {
        self.records.extend(records);
        self
    }

    /// Convenience constructor from normalized events.
    pub fn from_events<'a>(events: impl IntoIterator<Item = &'a ProcEvent>) -> Self {
        let mut tree = Self::new();
        tree.seed(events.into_iter().map(ProcessRecord::from_event));
        tree
    }

    pub fn records(&self) -> &[ProcessRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Resolve `pid` as it existed at `at`. Records that had already exited,
    /// or that started in the future, are rejected. The most recent valid
    /// tenant wins; ties break on insertion order.
    pub fn resolve(&self, pid: u32, at: Ms) -> Option<&ProcessRecord> {
        let mut best: Option<(usize, &ProcessRecord)> = None;
        for (index, record) in self.records.iter().enumerate() {
            if record.pid != pid || !record.is_alive_at(at) {
                continue;
            }
            let better = best.is_none_or(|(best_index, current)| {
                record.start_time > current.start_time
                    || (record.start_time == current.start_time && index > best_index)
            });
            if better {
                best = Some((index, record));
            }
        }
        best.map(|(_, record)| record)
    }

    /// Ancestor chain starting with `pid` itself, closest ancestor first.
    /// Depth is clamped to [`MAX_CHAIN_DEPTH`]; cycles and PID reuse loops stop
    /// the walk. A parent that started after its child is never inserted.
    pub fn build_chain(&self, pid: u32, at: Ms, depth: usize) -> Vec<AncestorLink> {
        let mut chain = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut current_pid = Some(pid);
        let mut child_start = at;

        for _ in 0..depth.clamp(1, MAX_CHAIN_DEPTH) {
            let Some(candidate_pid) = current_pid else {
                break;
            };
            if !visited.insert(candidate_pid) {
                break;
            }
            let Some(record) = self.resolve(candidate_pid, child_start) else {
                break;
            };
            if !record.can_be_parent_of(child_start) && record.pid != pid {
                break;
            }

            chain.push(link_from(record, at));
            current_pid = record.parent_pid;
            child_start = record.start_time;
        }
        chain
    }

    /// Live descendants now (uses the wall clock; prefer `live_descendants_at`
    /// in deterministic code and tests).
    pub fn live_descendants(&self, pid: u32) -> Vec<u32> {
        self.live_descendants_at(pid, whymycmd_core::time::now_ms())
    }

    /// Breadth-first list of live descendants of the tenant of `pid` at `at`.
    pub fn live_descendants_at(&self, pid: u32, at: Ms) -> Vec<u32> {
        let mut out = Vec::new();
        let mut emitted = std::collections::HashSet::new();
        let mut visited = std::collections::HashSet::new();
        let Some(root) = self.resolve(pid, at) else {
            return out;
        };
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((root.pid, root.start_time));

        while let Some((parent_pid, parent_start)) = queue.pop_front() {
            let parent_exit = self
                .records
                .iter()
                .find(|record| record.identity() == (parent_pid, parent_start))
                .and_then(|record| record.exit_time);
            for record in &self.records {
                if record.parent_pid != Some(parent_pid) {
                    continue;
                }
                if let Some(end) = parent_exit {
                    if record.start_time > end.saturating_add(CLOCK_SLACK_MS) {
                        continue; // born after its parent died
                    }
                }
                // Child must be born during the parent's lifetime, and still
                // be alive at the query time.
                if record.start_time < parent_start.saturating_sub(CLOCK_SLACK_MS) {
                    continue;
                }
                if parent_start > record.start_time.saturating_add(CLOCK_SLACK_MS) {
                    continue;
                }
                if !record.is_alive_at(at) {
                    continue;
                }
                let identity = record.identity();
                if !visited.insert(identity) {
                    continue;
                }
                if emitted.insert(record.pid) {
                    out.push(record.pid);
                }
                queue.push_back(identity);
            }
        }
        out
    }

    /// Drop tenants that ended before `older_than`. Still-running processes are
    /// kept because they may be needed as ancestors.
    pub fn prune(&mut self, older_than: Ms) -> usize {
        let before = self.records.len();
        self.records
            .retain(|record| record.exit_time.is_none_or(|end| end >= older_than));
        before - self.records.len()
    }
}

fn link_from(record: &ProcessRecord, at: Ms) -> AncestorLink {
    AncestorLink {
        pid: record.pid,
        image_name: record.image_name.clone(),
        image_path: record.image_path.clone(),
        command_line: record.command_line.clone(),
        start_time: Some(record.start_time),
        exit_time: record.exit_time,
        alive: record.is_alive_at(at),
        signature: record.signature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_rejects_the_dead_earlier_tenant_of_a_reused_pid() {
        let mut tree = ProcessTree::new();
        tree.seed([
            ProcessRecord::child(42, 1, "old.exe", 1_000).with_exit_time(4_000),
            ProcessRecord::child(42, 7, "new.exe", 20_000),
        ]);

        assert_eq!(tree.resolve(42, 2_000).unwrap().image_name, "old.exe");
        assert_eq!(tree.resolve(42, 21_000).unwrap().image_name, "new.exe");
        // At 30 000 the old tenant is gone even though its start is earlier.
        assert_eq!(tree.resolve(42, 30_000).unwrap().image_name, "new.exe");
        assert!(tree.resolve(99, 20_000).is_none());
    }

    #[test]
    fn chain_uses_the_tenant_alive_at_the_child_start() {
        let mut tree = ProcessTree::new();
        tree.seed([
            ProcessRecord::new(1, "system", 0),
            ProcessRecord::child(8, 1, "old-parent.exe", 1_000).with_exit_time(2_000),
            ProcessRecord::child(8, 1, "live-parent.exe", 20_000),
            ProcessRecord::child(99, 8, "cmd.exe", 21_000),
        ]);

        let chain = tree.build_chain(99, 21_000, 24);
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].image_name, "cmd.exe");
        assert_eq!(chain[1].image_name, "live-parent.exe");
        assert_eq!(chain[2].image_name, "system");
        assert!(chain.iter().all(|link| link.alive));

        // A parent that started after the child cannot be inserted.
        let mut bad = ProcessTree::new();
        bad.seed([
            ProcessRecord::child(5, 6, "cmd.exe", 1_000),
            ProcessRecord::new(6, "future.exe", 9_000),
        ]);
        let chain = bad.build_chain(5, 1_000, 24);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn cycle_guard_and_depth_cap() {
        let mut tree = ProcessTree::new();
        tree.seed([
            ProcessRecord::child(10, 11, "a.exe", 1_000),
            ProcessRecord::child(11, 10, "b.exe", 900),
        ]);
        let chain = tree.build_chain(10, 1_000, 24);
        assert_eq!(chain.len(), 2);

        let mut long = ProcessTree::new();
        for pid in 1..=40u32 {
            long.seed([ProcessRecord::child(
                pid,
                pid - 1,
                format!("p{pid}.exe"),
                pid as Ms * 100,
            )]);
        }
        assert_eq!(long.build_chain(40, 4_000, 24).len(), MAX_CHAIN_DEPTH);
    }

    #[test]
    fn live_descendants_bfs_and_prune() {
        let mut tree = ProcessTree::new();
        let now = 50_000;
        tree.seed([
            ProcessRecord::child(1, 0, "root.exe", 1_000),
            ProcessRecord::child(2, 1, "a.exe", 2_000),
            ProcessRecord::child(3, 1, "b.exe", 3_000).with_exit_time(10_000),
            ProcessRecord::child(4, 2, "c.exe", 4_000),
            ProcessRecord::child(5, 4, "d.exe", 5_000),
        ]);
        assert_eq!(tree.live_descendants_at(1, now), vec![2, 4, 5]);
        assert_eq!(tree.prune(20_000), 1);
        assert_eq!(tree.len(), 4);
        assert_eq!(tree.live_descendants_at(1, now), vec![2, 4, 5]);
    }

    #[test]
    fn record_from_event_keeps_provenance_fields() {
        let event = ProcEvent::builder(77, "powershell.exe", 5_000)
            .parent_pid(8)
            .image_path(Some("C:\\Windows\\powershell.exe".to_string()))
            .start_key(42)
            .signature_status(SignatureStatus::Valid)
            .build();
        let record = ProcessRecord::from_event(&event);
        assert_eq!(record.parent_pid, Some(8));
        assert_eq!(record.start_key, Some(42));
        assert_eq!(record.signature, SignatureStatus::Valid);
        assert_eq!(record.identity(), (77, 5_000));
    }
}
