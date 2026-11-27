//! Capture-coverage ledger: watch sessions, heartbeats and power spans.
//!
//! Sessions are persisted in SQLite so a service restart does not lose the
//! fact that a watcher was running. A session whose heartbeat is older than a
//! caller-supplied threshold is closed at its last heartbeat, never at "now":
//! coverage must not claim time that cannot be proven. Overlapping spans from
//! restarted watchers are merged before a report is produced.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{params, Connection, OptionalExtension};

use whymycmd_core::{CoverageReport, CoverageSpan, Error, Ms, PowerSpan, Result, WatchKind};

use crate::db::EventStore;

fn sql_err(err: rusqlite::Error) -> Error {
    Error::Sql(err.to_string())
}

fn kind_str(kind: WatchKind) -> &'static str {
    match kind {
        WatchKind::Window => "window",
        WatchKind::Service => "service",
        WatchKind::BlackBox => "blackBox",
    }
}

fn kind_from(value: &str) -> Result<WatchKind> {
    match value {
        "window" => Ok(WatchKind::Window),
        "service" => Ok(WatchKind::Service),
        "blackBox" => Ok(WatchKind::BlackBox),
        _ => Err(Error::Sql(format!(
            "unknown watch kind in database: {value}"
        ))),
    }
}

static SESSION_NONCE: AtomicU64 = AtomicU64::new(0);

/// One persisted watcher session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchSession {
    pub id: i64,
    pub kind: WatchKind,
    pub started: Ms,
    pub last_beat: Ms,
    pub ended: Option<Ms>,
}

/// Full record including how a session was closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSessionRecord {
    pub session: WatchSession,
    pub closed_reason: Option<String>,
}

/// Persistent coverage ledger sharing a database with [`EventStore`].
#[derive(Debug, Clone)]
pub struct WatchLedger {
    store: EventStore,
}

impl WatchLedger {
    pub fn new(store: EventStore) -> Self {
        Self { store }
    }

    /// Open a ledger directly from a database path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(EventStore::open(path)?))
    }

    /// Start a session at `started` (Unix milliseconds).
    pub fn begin(&self, kind: WatchKind, started: Ms) -> Result<WatchSession> {
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let nonce = SESSION_NONCE.fetch_add(1, Ordering::SeqCst);
        let key = format!(
            "{}|{}|{}|{nonce}",
            kind_str(kind),
            started,
            std::process::id()
        );
        conn.execute(
            "INSERT INTO watch_sessions (session_key, kind, started, last_beat, ended, closed_reason)
             VALUES (?1, ?2, ?3, ?3, NULL, NULL)",
            params![key, kind_str(kind), started],
        )
        .map_err(sql_err)?;
        Ok(WatchSession {
            id: conn.last_insert_rowid(),
            kind,
            started,
            last_beat: started,
            ended: None,
        })
    }

    /// Record a heartbeat. Older beats cannot move the clock backwards.
    pub fn beat(&self, id: i64, at: Ms) -> Result<()> {
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let changes = conn
            .execute(
                "UPDATE watch_sessions SET last_beat = MAX(last_beat, ?2)
                 WHERE id = ?1 AND ended IS NULL",
                params![id, at],
            )
            .map_err(sql_err)?;
        if changes == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Close a session. Ending earlier than the start is clamped to the start.
    pub fn end(&self, id: i64, ended: Ms) -> Result<()> {
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let changes = conn
            .execute(
                "UPDATE watch_sessions
                 SET ended = MAX(started, ?2), last_beat = MAX(last_beat, ?2), closed_reason = 'end'
                 WHERE id = ?1 AND ended IS NULL",
                params![id, ended],
            )
            .map_err(sql_err)?;
        if changes == 0 {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM watch_sessions WHERE id = ?1",
                    params![id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            if exists.is_none() {
                return Err(Error::NotFound);
            }
        }
        Ok(())
    }

    /// Close every open session whose last heartbeat is older than
    /// `stale_after_ms`. Returns the number of sessions closed.
    #[allow(clippy::let_and_return)]
    pub fn close_stale(&self, now: Ms, stale_after_ms: i64) -> Result<u64> {
        let threshold = stale_after_ms.max(0);
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let stale: Vec<(i64, Ms)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id, last_beat FROM watch_sessions
                     WHERE ended IS NULL AND last_beat + ?1 < ?2 ORDER BY id",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![threshold, now], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Ms>(1)?))
                })
                .map_err(sql_err)?;
            let collected = rows
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sql_err)?;
            collected
        };
        for (id, last_beat) in &stale {
            conn.execute(
                "UPDATE watch_sessions SET ended = ?2, closed_reason = 'stale' WHERE id = ?1",
                params![id, last_beat],
            )
            .map_err(sql_err)?;
        }
        Ok(stale.len() as u64)
    }

    /// Insert or extend a machine-on interval. Overlapping and touching
    /// observations collapse into a single span.
    pub fn upsert_power_span(&self, started: Ms, ended: Ms) -> Result<()> {
        let ended = ended.max(started);
        let conn = self.store.connection();
        let mut conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let tx = conn.transaction().map_err(sql_err)?;
        let spans = read_power_spans(&tx)?;
        let mut merged_start = started;
        let mut merged_end = ended;
        let mut overlapping = Vec::new();
        for span in &spans {
            if span.started <= merged_end && span.ended >= merged_start {
                merged_start = merged_start.min(span.started);
                merged_end = merged_end.max(span.ended);
                overlapping.push(span.started);
            }
        }
        for start in overlapping {
            tx.execute("DELETE FROM power_spans WHERE started = ?1", params![start])
                .map_err(sql_err)?;
        }
        tx.execute(
            "INSERT INTO power_spans (started, ended) VALUES (?1, ?2)",
            params![merged_start, merged_end],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(())
    }

    /// All sessions, oldest first.
    pub fn sessions(&self) -> Result<Vec<WatchSessionRecord>> {
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, started, last_beat, ended, closed_reason
                 FROM watch_sessions ORDER BY started, id",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Ms>(2)?,
                    row.get::<_, Ms>(3)?,
                    row.get::<_, Option<Ms>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, started, last_beat, ended, closed_reason) = row.map_err(sql_err)?;
            out.push(WatchSessionRecord {
                session: WatchSession {
                    id,
                    kind: kind_from(&kind)?,
                    started,
                    last_beat,
                    ended,
                },
                closed_reason,
            });
        }
        Ok(out)
    }

    /// Coverage spans after merging overlapping watches. `None` means all
    /// watcher kinds; open sessions end at their last heartbeat.
    pub fn spans(&self, kind: Option<WatchKind>) -> Result<Vec<CoverageSpan>> {
        let sessions = self.sessions()?;
        let mut spans = Vec::new();
        for record in sessions {
            if let Some(wanted) = kind {
                if record.session.kind != wanted {
                    continue;
                }
            }
            let end = record.session.ended.unwrap_or(record.session.last_beat);
            if end >= record.session.started {
                spans.push(CoverageSpan::new(
                    record.session.kind,
                    record.session.started,
                    end,
                ));
            }
        }
        Ok(merge_spans(&spans))
    }

    /// Merged machine-on intervals.
    pub fn power_spans(&self) -> Result<Vec<PowerSpan>> {
        let conn = self.store.connection();
        let conn = conn
            .lock()
            .map_err(|_| Error::Sql("watch ledger lock poisoned".into()))?;
        read_power_spans(&conn)
    }

    /// Build a coverage report. Open sessions are closed by heartbeat first,
    /// and machine-off time is excluded from the watched share.
    pub fn coverage(&self, now: Ms, stale_after_ms: i64) -> Result<CoverageReport> {
        self.close_stale(now, stale_after_ms)?;
        let spans = self.spans(None)?;
        let power = self.power_spans()?;
        let machine_up_ms: i64 = if power.is_empty() {
            match (
                spans.iter().map(|s| s.started).min(),
                spans.iter().map(|s| s.ended).max(),
            ) {
                (Some(first), Some(last)) => (last - first).max(0),
                _ => 0,
            }
        } else {
            power.iter().map(PowerSpan::duration_ms).sum()
        };

        let intervals: Vec<(Ms, Ms)> = spans
            .iter()
            .map(|span| (span.started, span.ended))
            .collect();
        let mut blind_while_up = Vec::new();
        for on in &power {
            for (start, end) in uncovered(on.started, on.ended, &intervals) {
                blind_while_up.push(CoverageSpan::new(WatchKind::Window, start, end));
            }
        }
        let mut blind_while_off = Vec::new();
        for pair in power.windows(2) {
            if pair[1].started > pair[0].ended {
                blind_while_off.push(CoverageSpan::new(
                    WatchKind::Window,
                    pair[0].ended,
                    pair[1].started,
                ));
            }
        }

        let uncertain: Vec<String> = self
            .sessions()?
            .into_iter()
            .filter(|record| record.closed_reason.as_deref() == Some("stale"))
            .map(|record| {
                format!(
                    "stale {} session {}",
                    kind_str(record.session.kind),
                    record.session.id
                )
            })
            .collect();

        Ok(CoverageReport::build(
            spans,
            machine_up_ms,
            blind_while_up,
            blind_while_off,
            uncertain,
        ))
    }

    /// Coverage using the current wall clock.
    pub fn coverage_now(&self, stale_after_ms: i64) -> Result<CoverageReport> {
        self.coverage(whymycmd_core::time::now_ms(), stale_after_ms)
    }
}

fn read_power_spans(conn: &Connection) -> Result<Vec<PowerSpan>> {
    let mut stmt = conn
        .prepare("SELECT started, ended FROM power_spans ORDER BY started, id")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(PowerSpan {
                started: row.get(0)?,
                ended: row.get(1)?,
            })
        })
        .map_err(sql_err)?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_err)
}

/// Merge overlapping or touching spans of each watcher kind.
pub fn merge_spans(spans: &[CoverageSpan]) -> Vec<CoverageSpan> {
    let mut groups: Vec<(WatchKind, Vec<(Ms, Ms)>)> = Vec::new();
    for span in spans {
        if let Some(group) = groups.iter_mut().find(|(kind, _)| *kind == span.kind) {
            group.1.push((span.started, span.ended));
        } else {
            groups.push((span.kind, vec![(span.started, span.ended)]));
        }
    }
    let mut out: Vec<CoverageSpan> = Vec::new();
    for (kind, mut intervals) in groups {
        intervals.sort_by_key(|interval| (interval.0, interval.1));
        for (start, end) in intervals {
            if let Some(last) = out.iter_mut().rev().find(|item| item.kind == kind) {
                if start <= last.ended {
                    last.ended = last.ended.max(end);
                    continue;
                }
            }
            out.push(CoverageSpan::new(kind, start, end));
        }
    }
    out.sort_by_key(|span| span.started);
    out
}

/// Portions of `[start, end]` not covered by any interval.
fn uncovered(start: Ms, end: Ms, intervals: &[(Ms, Ms)]) -> Vec<(Ms, Ms)> {
    if end <= start {
        return Vec::new();
    }
    let mut covered: Vec<(Ms, Ms)> = intervals
        .iter()
        .filter_map(|&(a, b)| {
            let a = a.max(start);
            let b = b.min(end);
            (b > a).then_some((a, b))
        })
        .collect();
    covered.sort_by_key(|interval| (interval.0, interval.1));
    let mut out = Vec::new();
    let mut cursor = start;
    for (a, b) in covered {
        if a > cursor {
            out.push((cursor, a));
        }
        cursor = cursor.max(b);
    }
    if cursor < end {
        out.push((cursor, end));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_beat_end_and_merge_overlapping_spans() {
        let ledger = WatchLedger::open(":memory:").unwrap();
        let first = ledger.begin(WatchKind::Window, 100).unwrap();
        ledger.beat(first.id, 150).unwrap();
        ledger.end(first.id, 200).unwrap();
        let second = ledger.begin(WatchKind::Window, 200).unwrap();
        ledger.end(second.id, 300).unwrap();

        let spans = ledger.spans(Some(WatchKind::Window)).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!((spans[0].started, spans[0].ended), (100, 300));
        assert!(ledger.spans(Some(WatchKind::Service)).unwrap().is_empty());
        assert_eq!(ledger.sessions().unwrap().len(), 2);
        assert!(ledger.beat(first.id, 400).is_err());
    }

    #[test]
    fn stale_sessions_close_at_last_heartbeat() {
        let ledger = WatchLedger::open(":memory:").unwrap();
        let session = ledger.begin(WatchKind::Service, 0).unwrap();
        ledger.beat(session.id, 500).unwrap();
        assert_eq!(ledger.close_stale(1000, 100).unwrap(), 1);
        assert_eq!(ledger.close_stale(1000, 100).unwrap(), 0);

        let record = &ledger.sessions().unwrap()[0];
        assert_eq!(record.session.ended, Some(500));
        assert_eq!(record.closed_reason.as_deref(), Some("stale"));
        let spans = ledger.spans(Some(WatchKind::Service)).unwrap();
        assert_eq!((spans[0].started, spans[0].ended), (0, 500));
    }

    #[test]
    fn power_spans_are_upserted_and_merged() {
        let ledger = WatchLedger::open(":memory:").unwrap();
        ledger.upsert_power_span(0, 1000).unwrap();
        ledger.upsert_power_span(900, 2000).unwrap();
        ledger.upsert_power_span(5000, 6000).unwrap();
        let power = ledger.power_spans().unwrap();
        assert_eq!(power.len(), 2);
        assert_eq!((power[0].started, power[0].ended), (0, 2000));
        assert_eq!((power[1].started, power[1].ended), (5000, 6000));
    }

    #[test]
    fn coverage_subtracts_machine_off_time_and_reports_blind_spots() {
        let ledger = WatchLedger::open(":memory:").unwrap();
        ledger.upsert_power_span(0, 1000).unwrap();
        ledger.upsert_power_span(1500, 2000).unwrap();
        let first = ledger.begin(WatchKind::Window, 0).unwrap();
        ledger.end(first.id, 500).unwrap();
        let second = ledger.begin(WatchKind::Service, 500).unwrap();
        ledger.end(second.id, 1000).unwrap();
        let stale = ledger.begin(WatchKind::BlackBox, 1500).unwrap();
        ledger.beat(stale.id, 1600).unwrap();

        let report = ledger.coverage(3000, 100).unwrap();
        assert_eq!(report.watched_ms, 1100);
        assert_eq!(report.machine_up_ms, 1500);
        assert!((report.share - 1100.0 / 1500.0).abs() < 1e-9);
        assert_eq!(report.spans.len(), 3);
        assert_eq!(
            report.blind_while_up,
            vec![CoverageSpan::new(WatchKind::Window, 1600, 2000)]
        );
        assert_eq!(
            report.blind_while_off,
            vec![CoverageSpan::new(WatchKind::Window, 1000, 1500)]
        );
        assert!(report.uncertain[0].starts_with("stale blackBox session"));
    }

    #[test]
    fn merge_spans_helper_is_order_independent() {
        let spans = vec![
            CoverageSpan::new(WatchKind::Window, 500, 600),
            CoverageSpan::new(WatchKind::Window, 0, 400),
            CoverageSpan::new(WatchKind::Window, 400, 500),
            CoverageSpan::new(WatchKind::Service, 100, 200),
        ];
        let merged = merge_spans(&spans);
        assert_eq!(merged.len(), 2);
        let window = merged
            .iter()
            .find(|span| span.kind == WatchKind::Window)
            .unwrap();
        assert_eq!((window.started, window.ended), (0, 600));
    }

    #[test]
    fn ledger_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("watch.db");
        let ledger = WatchLedger::open(&path).unwrap();
        let session = ledger.begin(WatchKind::BlackBox, 10).unwrap();
        ledger.end(session.id, 50).unwrap();
        drop(ledger);
        let reopened = WatchLedger::open(&path).unwrap();
        assert_eq!(reopened.spans(None).unwrap().len(), 1);
    }
}
