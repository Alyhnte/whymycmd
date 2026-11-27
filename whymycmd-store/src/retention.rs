//! Age- and size-bounded retention for the event store.

use rusqlite::params;

use whymycmd_core::{Error, Ms, Result};

use crate::db::EventStore;

const DAY_MS: Ms = 86_400_000;
const BATCH_ROWS: i64 = 500;
const MAX_PASSES: u32 = 10_000;

/// Outcome of a retention run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneReport {
    /// Rows removed from all managed tables.
    pub removed: u64,
    /// Approximate database bytes reclaimed (page count delta).
    pub reclaimed_bytes: u64,
    /// Number of bounded delete passes executed.
    pub passes: u32,
}

fn sql_err(err: rusqlite::Error) -> Error {
    Error::Sql(err.to_string())
}

fn database_bytes(conn: &rusqlite::Connection) -> Result<u64> {
    let pages: i64 = conn
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(sql_err)?;
    let page_size: i64 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(sql_err)?;
    Ok((pages.max(0) as u64).saturating_mul(page_size.max(0) as u64))
}

impl EventStore {
    /// Delete events older than `days` days and then oldest-first rows until
    /// the database fits in `max_mb` megabytes. Uses the current wall clock.
    pub fn prune(&self, days: u32, max_mb: u32) -> Result<PruneReport> {
        self.prune_at(whymycmd_core::time::now_ms(), days, max_mb)
    }

    /// Deterministic variant of [`Self::prune`] for tests and replay tools.
    ///
    /// `max_mb == 0` disables the size limit (age pruning still runs). Each
    /// pass deletes at most [`BATCH_ROWS`] rows so a large database cannot
    /// create one huge transaction or lock the WAL for long.
    pub fn prune_at(&self, now: Ms, days: u32, max_mb: u32) -> Result<PruneReport> {
        let conn = self.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("event store lock poisoned".into()))?;
        let before = database_bytes(&conn)?;
        let cutoff = now.saturating_sub((days as i64).saturating_mul(DAY_MS));
        let mut removed = 0u64;
        let mut passes = 0u32;

        // Age pass: drop stale events and stale ledger rows in bounded steps.
        loop {
            if passes >= MAX_PASSES {
                break;
            }
            let deleted = conn
                .execute(
                    "DELETE FROM events WHERE id IN (
                        SELECT id FROM events WHERE start_time < ?1
                        ORDER BY start_time, id LIMIT ?2
                     )",
                    params![cutoff, BATCH_ROWS],
                )
                .map_err(sql_err)?;
            passes += 1;
            removed += deleted as u64;
            if deleted == 0 {
                break;
            }
        }
        for table in ["watch_sessions", "power_spans"] {
            // Table names come from this fixed list, never from caller input.
            let deleted = conn
                .execute(
                    &format!("DELETE FROM {table} WHERE started < ?1"),
                    params![cutoff],
                )
                .map_err(sql_err)?;
            removed += deleted as u64;
        }

        // Size pass: only when a budget was supplied.
        if max_mb > 0 {
            let budget = (max_mb as u64).saturating_mul(1024 * 1024);
            loop {
                if passes >= MAX_PASSES {
                    break;
                }
                let bytes = database_bytes(&conn)?;
                if bytes <= budget {
                    break;
                }
                let deleted = conn
                    .execute(
                        "DELETE FROM events WHERE id IN (
                            SELECT id FROM events ORDER BY start_time, id LIMIT ?1
                         )",
                        params![BATCH_ROWS],
                    )
                    .map_err(sql_err)?;
                passes += 1;
                if deleted == 0 {
                    break;
                }
                removed += deleted as u64;
                conn.execute_batch("PRAGMA incremental_vacuum;")
                    .map_err(sql_err)?;
            }
        }
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sql_err)?;
        let after = database_bytes(&conn)?;
        Ok(PruneReport {
            removed,
            reclaimed_bytes: before.saturating_sub(after),
            passes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::EventStore;
    use whymycmd_core::{EvidenceKind, ProcEvent};

    fn event(pid: u32, start: Ms) -> ProcEvent {
        ProcEvent::builder(pid, "cmd.exe", start)
            .source(EvidenceKind::Etw)
            .build()
    }

    #[test]
    fn age_prune_removes_only_old_rows() {
        let store = EventStore::open(":memory:").unwrap();
        store.upsert(&event(1, 1_699_000_000_000)).unwrap();
        store.upsert(&event(2, 1_700_000_000_000)).unwrap();
        let report = store.prune_at(1_700_000_000_000, 1, 0).unwrap();
        assert_eq!(report.removed, 1);
        assert!(report.passes >= 1);
        assert_eq!(store.stats().unwrap().events, 1);
        assert_eq!(store.latest().unwrap().unwrap().pid, 2);
    }

    #[test]
    fn size_prune_deletes_oldest_in_bounded_passes() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::open(dir.path().join("retention.db")).unwrap();
        let payload = "x".repeat(4000);
        for i in 0..600 {
            let mut ev = event(i % 10, 1_000 + i as Ms);
            ev.command_line = Some(format!("cmd /c echo {i} {payload}"));
            store.upsert(&ev).unwrap();
        }
        assert_eq!(store.stats().unwrap().events, 600);
        let report = store.prune_at(2_000, 365, 1).unwrap();
        assert!(report.removed > 0);
        assert!(report.passes > 0);
        let remaining = store.stats().unwrap().events;
        assert!(remaining < 600);
        assert_eq!(remaining + report.removed, 600);
    }

    #[test]
    fn prune_is_idempotent_after_first_run() {
        let store = EventStore::open(":memory:").unwrap();
        store.upsert(&event(1, 1)).unwrap();
        let first = store.prune_at(10, 0, 0).unwrap();
        let second = store.prune_at(10, 0, 0).unwrap();
        assert_eq!(first.removed, 1);
        assert_eq!(second.removed, 0);
        assert_eq!(store.stats().unwrap().events, 0);
    }
}
