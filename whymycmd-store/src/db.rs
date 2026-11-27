//! SQLite persistence for normalized process events.
//!
//! Schema versions are applied in order through `PRAGMA user_version`. Every
//! migration is idempotent (`CREATE ... IF NOT EXISTS`) so opening an older
//! database upgrades it in place, and opening a current database is a no-op.
//! Enum values are bound as their stable lowerCamelCase spellings, never as
//! numeric ordinals.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::types::FromSql;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::de::DeserializeOwned;
use serde::Serialize;

use whymycmd_core::{
    Confidence, Error, EventFilter, EventSink, EvidenceSet, FieldEvidence, Ms, ProcEvent, Result,
    RiskAssessment, SignatureInfo, SignatureStatus, Verdict, WindowVisibility,
};

/// Highest schema version applied by [`EventStore::open`].
pub const SCHEMA_VERSION: u32 = 3;

fn sql_err(err: rusqlite::Error) -> Error {
    Error::Sql(err.to_string())
}

fn to_json<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    Ok(serde_json::to_string(value)?)
}

fn from_json<T: DeserializeOwned>(text: &str) -> Result<T> {
    Ok(serde_json::from_str(text)?)
}

fn col<T: FromSql>(row: &Row<'_>, name: &str) -> Result<T> {
    row.get(name)
        .map_err(|err| Error::Sql(format!("{name}: {err}")))
}

// Stable string spellings. These mirror the serde spellings in whymycmd-core;
// using strings (instead of `enum as i32`) keeps databases portable if an enum
// gains a variant in a future release.
fn window_str(value: WindowVisibility) -> &'static str {
    match value {
        WindowVisibility::Unknown => "unknown",
        WindowVisibility::Visible => "visible",
        WindowVisibility::Hidden => "hidden",
        WindowVisibility::Embedded => "embedded",
    }
}

fn window_from(value: &str) -> Result<WindowVisibility> {
    match value {
        "unknown" => Ok(WindowVisibility::Unknown),
        "visible" => Ok(WindowVisibility::Visible),
        "hidden" => Ok(WindowVisibility::Hidden),
        "embedded" => Ok(WindowVisibility::Embedded),
        _ => Err(Error::Sql(format!(
            "unknown window state in database: {value}"
        ))),
    }
}

fn confidence_str(value: Confidence) -> &'static str {
    match value {
        Confidence::Inferred => "inferred",
        Confidence::High => "high",
        Confidence::Certain => "certain",
    }
}

fn confidence_from(value: &str) -> Result<Confidence> {
    match value {
        "inferred" => Ok(Confidence::Inferred),
        "high" => Ok(Confidence::High),
        "certain" => Ok(Confidence::Certain),
        _ => Err(Error::Sql(format!(
            "unknown confidence in database: {value}"
        ))),
    }
}

fn verdict_str(value: Verdict) -> &'static str {
    match value {
        Verdict::Calm => "calm",
        Verdict::Warn => "warn",
        Verdict::Alert => "alert",
    }
}

fn verdict_from(value: &str) -> Result<Verdict> {
    match value {
        "calm" => Ok(Verdict::Calm),
        "warn" => Ok(Verdict::Warn),
        "alert" => Ok(Verdict::Alert),
        _ => Err(Error::Sql(format!("unknown verdict in database: {value}"))),
    }
}

fn signature_str(value: SignatureStatus) -> &'static str {
    match value {
        SignatureStatus::Unknown => "unknown",
        SignatureStatus::Unsigned => "unsigned",
        SignatureStatus::Valid => "valid",
        SignatureStatus::Invalid => "invalid",
        SignatureStatus::Expired => "expired",
    }
}

fn signature_from(value: &str) -> Result<SignatureStatus> {
    match value {
        "unknown" => Ok(SignatureStatus::Unknown),
        "unsigned" => Ok(SignatureStatus::Unsigned),
        "valid" => Ok(SignatureStatus::Valid),
        "invalid" => Ok(SignatureStatus::Invalid),
        "expired" => Ok(SignatureStatus::Expired),
        _ => Err(Error::Sql(format!(
            "unknown signature status in database: {value}"
        ))),
    }
}

/// Migration steps, indexed by version number minus one.
const MIGRATIONS: &[&str] = &[
    // v1: the full event row plus the two most common access paths.
    "CREATE TABLE IF NOT EXISTS events (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,
        dedupe_key           TEXT    NOT NULL UNIQUE,
        pid                  INTEGER NOT NULL,
        parent_pid           INTEGER NOT NULL,
        start_key            TEXT,
        start_time           INTEGER NOT NULL,
        exit_time            INTEGER,
        exit_code            INTEGER,
        image_name           TEXT    NOT NULL,
        image_path           TEXT,
        command_line         TEXT,
        working_dir          TEXT,
        user_name            TEXT,
        user_sid             TEXT,
        session_id           INTEGER NOT NULL,
        elevated             INTEGER NOT NULL,
        integrity            TEXT,
        parent_image_name    TEXT,
        parent_command_line  TEXT,
        window               TEXT    NOT NULL,
        signature_status     TEXT    NOT NULL,
        signature_publisher  TEXT,
        signature_thumbprint TEXT,
        sources              INTEGER NOT NULL,
        confidence           TEXT    NOT NULL,
        risk_score           INTEGER NOT NULL,
        risk_verdict         TEXT    NOT NULL,
        risk_factors         TEXT    NOT NULL,
        attribution          TEXT,
        chain                TEXT    NOT NULL,
        decoded              TEXT,
        sha256               TEXT,
        network              TEXT    NOT NULL,
        history              TEXT    NOT NULL,
        evidence             TEXT    NOT NULL,
        partial              TEXT    NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_events_start_time ON events(start_time DESC);
    CREATE INDEX IF NOT EXISTS idx_events_image_name ON events(image_name);",
    // v2: risk queries and the capture-coverage ledgers.
    "CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk_score DESC);
    CREATE TABLE IF NOT EXISTS watch_sessions (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        session_key   TEXT    NOT NULL UNIQUE,
        kind          TEXT    NOT NULL,
        started       INTEGER NOT NULL,
        last_beat     INTEGER NOT NULL,
        ended         INTEGER,
        closed_reason TEXT
    );
    CREATE TABLE IF NOT EXISTS power_spans (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        started INTEGER NOT NULL,
        ended   INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_power_spans_started ON power_spans(started);",
    // v3: identity lookup for exit/window updates by (pid, start, image).
    "CREATE INDEX IF NOT EXISTS idx_events_identity ON events(pid, start_time, image_name);
    CREATE INDEX IF NOT EXISTS idx_events_exit_time ON events(exit_time);",
];

fn apply_migrations(conn: &mut Connection) -> Result<()> {
    let mut version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(sql_err)?;
    if version > SCHEMA_VERSION {
        return Err(Error::Config(format!(
            "database schema version {version} is newer than supported version {SCHEMA_VERSION}"
        )));
    }
    while version < SCHEMA_VERSION {
        let next = version + 1;
        let script = MIGRATIONS[(next - 1) as usize];
        let tx = conn.transaction().map_err(sql_err)?;
        tx.execute_batch(script).map_err(sql_err)?;
        // `version` comes from our own counter, so a literal is safe here;
        // SQLite does not accept bound parameters in PRAGMA statements.
        tx.execute_batch(&format!("PRAGMA user_version = {next};"))
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        version = next;
    }
    Ok(())
}

/// A cloneable handle to one SQLite database. All methods take `&self`; the
/// connection is behind a mutex so the store can be shared as an [`EventSink`].
#[derive(Clone)]
pub struct EventStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for EventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStore").finish_non_exhaustive()
    }
}

impl EventStore {
    /// Open (and, if needed, create and migrate) a database. `":memory:"` is
    /// supported for tests and shares one connection across clones.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path != Path::new(":memory:") {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(path).map_err(sql_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA auto_vacuum=INCREMENTAL;
             PRAGMA busy_timeout=5000;",
        )
        .map_err(sql_err)?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Current schema version of the open database.
    pub fn schema_version(&self) -> Result<u32> {
        let conn = self.lock()?;
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(sql_err)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Sql("event store connection lock poisoned".into()))
    }

    /// Insert a new event or merge it into an existing launch.
    ///
    /// The dedupe identity is `(pid, start_time, image_name, start_key,
    /// image_path)`. Two launches in the same millisecond stay separate when
    /// they carry different start keys or image paths. An observation with
    /// *more* identity information is merged into a compatible earlier row
    /// rather than creating a duplicate.
    ///
    /// Returns the row id (existing or new).
    pub fn upsert(&self, event: &ProcEvent) -> Result<i64> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(sql_err)?;
        let key = dedupe_key(event);
        let existing = find_identity(&tx, &key, event)?;
        let id = match existing {
            Some(mut found) => {
                let row_id = found
                    .id
                    .ok_or_else(|| Error::Sql("stored event has no id".into()))?;
                merge_event(&mut found, event);
                let merged_key = dedupe_key(&found);
                update_row(&tx, row_id, &found, &merged_key)?;
                row_id
            }
            None => insert_row(&tx, event, &key)?,
        };
        tx.commit().map_err(sql_err)?;
        Ok(id)
    }

    /// Query events newest first. All predicates are applied through
    /// [`EventFilter::matches`] so the store and in-memory callers agree.
    pub fn query(&self, filter: &EventFilter) -> Result<Vec<ProcEvent>> {
        let limit = EventFilter::clamp_limit(filter.limit);
        let mut sql = String::from("SELECT * FROM events");
        // Only typed integers are interpolated; no user text reaches SQL.
        let mut where_clauses = Vec::new();
        if let Some(from) = filter.from {
            where_clauses.push(format!("start_time >= {from}"));
        }
        if let Some(to) = filter.to {
            where_clauses.push(format!("start_time <= {to}"));
        }
        if !where_clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&where_clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY start_time DESC, id DESC");

        let conn = self.lock()?;
        let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
        let rows = stmt.query_map([], event_from_row).map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let event = row.map_err(sql_err)?;
            if filter.matches(&event) {
                out.push(event);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Most recent event by start time (ties broken by row id), if any.
    pub fn latest(&self) -> Result<Option<ProcEvent>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT * FROM events ORDER BY start_time DESC, id DESC LIMIT 1",
            [],
            event_from_row,
        )
        .optional()
        .map_err(sql_err)
    }

    /// All events for a PID, newest first. PID reuse is preserved as separate
    /// rows when start keys or image paths differ.
    pub fn by_pid(&self, pid: u32) -> Result<Vec<ProcEvent>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT * FROM events WHERE pid = ?1 ORDER BY start_time DESC, id DESC")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![pid as i64], event_from_row)
            .map_err(sql_err)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_err)
    }

    /// Fetch one event by row id.
    pub fn by_id(&self, id: i64) -> Result<Option<ProcEvent>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT * FROM events WHERE id = ?1",
            params![id],
            event_from_row,
        )
        .optional()
        .map_err(sql_err)
    }

    /// Store an exit observation. `None` leaves that column untouched.
    ///
    /// The `(pid, start_time)` pair must identify exactly one row; if PID
    /// reuse produced several launches at the same millisecond this returns
    /// `InvalidInput` instead of guessing. Use [`Self::update_exit_for`] or
    /// [`Self::update_exit_by_id`] to supply full identity in that case.
    pub fn update_exit(
        &self,
        pid: u32,
        start_time: Ms,
        exit_time: Option<Ms>,
        exit_code: Option<u32>,
    ) -> Result<()> {
        let conn = self.lock()?;
        let ids = identity_candidates(&conn, pid as i64, start_time)?;
        match ids.as_slice() {
            [id] => set_exit(&conn, *id, exit_time, exit_code),
            [] => Err(Error::NotFound),
            _ => Err(Error::InvalidInput(format!(
                "ambiguous exit update for pid {pid} at {start_time}; provide image identity"
            ))),
        }
    }

    /// Identity-safe exit update including image name and optional start key.
    pub fn update_exit_for(
        &self,
        pid: u32,
        start_time: Ms,
        image_name: &str,
        start_key: Option<u64>,
        exit_time: Option<Ms>,
        exit_code: Option<u32>,
    ) -> Result<()> {
        let conn = self.lock()?;
        let id = resolve_identity(&conn, pid as i64, start_time, image_name, start_key)?;
        set_exit(&conn, id, exit_time, exit_code)
    }

    /// Exit update by stable database row id.
    pub fn update_exit_by_id(
        &self,
        id: i64,
        exit_time: Option<Ms>,
        exit_code: Option<u32>,
    ) -> Result<()> {
        let conn = self.lock()?;
        set_exit(&conn, id, exit_time, exit_code)
    }

    /// Store a window observation plus its risk and evidence. Same ambiguity
    /// rule as [`Self::update_exit`].
    pub fn update_window(
        &self,
        pid: u32,
        start_time: Ms,
        window: WindowVisibility,
        risk: &RiskAssessment,
        evidence: &[FieldEvidence],
    ) -> Result<()> {
        let conn = self.lock()?;
        let ids = identity_candidates(&conn, pid as i64, start_time)?;
        match ids.as_slice() {
            [id] => set_window(&conn, *id, window, risk, evidence),
            [] => Err(Error::NotFound),
            _ => Err(Error::InvalidInput(format!(
                "ambiguous window update for pid {pid} at {start_time}; provide image identity"
            ))),
        }
    }

    /// Identity-safe window/risk/evidence update.
    #[allow(clippy::too_many_arguments)]
    pub fn update_window_for(
        &self,
        pid: u32,
        start_time: Ms,
        image_name: &str,
        start_key: Option<u64>,
        window: WindowVisibility,
        risk: &RiskAssessment,
        evidence: &[FieldEvidence],
    ) -> Result<()> {
        let conn = self.lock()?;
        let id = resolve_identity(&conn, pid as i64, start_time, image_name, start_key)?;
        set_window(&conn, id, window, risk, evidence)
    }

    /// Window/risk/evidence update by row id.
    pub fn update_window_by_id(
        &self,
        id: i64,
        window: WindowVisibility,
        risk: &RiskAssessment,
        evidence: &[FieldEvidence],
    ) -> Result<()> {
        let conn = self.lock()?;
        set_window(&conn, id, window, risk, evidence)
    }

    /// Counters and size information for the current database.
    pub fn stats(&self) -> Result<StoreStats> {
        let conn = self.lock()?;
        let (events, earliest, latest) = conn
            .query_row(
                "SELECT COUNT(*), MIN(start_time), MAX(start_time) FROM events",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                },
            )
            .map_err(sql_err)?;
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(sql_err)?;
        let page_size: i64 = conn
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(sql_err)?;
        Ok(StoreStats {
            events: events as u64,
            earliest_ms: earliest,
            latest_ms: latest,
            database_bytes: (pages.max(0) as u64).saturating_mul(page_size.max(0) as u64),
            schema_version: SCHEMA_VERSION,
        })
    }

    /// Checkpoint the write-ahead log so readers see a compact database.
    pub fn flush(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sql_err)
    }

    /// Access the shared connection, for the ledger and retention engines.
    pub(crate) fn connection(&self) -> Arc<Mutex<Connection>> {
        self.conn.clone()
    }
}

impl EventSink for EventStore {
    fn accept(&self, event: ProcEvent) -> Result<()> {
        self.upsert(&event).map(|_| ())
    }
}

/// Summary returned by [`EventStore::stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStats {
    pub events: u64,
    pub earliest_ms: Option<Ms>,
    pub latest_ms: Option<Ms>,
    pub database_bytes: u64,
    pub schema_version: u32,
}

/// Lower-cased tuple of the fields that distinguish two launches.
fn dedupe_key(event: &ProcEvent) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        event.pid,
        event.start_time,
        event.image_name.to_ascii_lowercase(),
        event
            .start_key
            .map(|key| key.to_string())
            .unwrap_or_default(),
        event
            .image_path
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
    )
}

fn find_identity(tx: &Transaction<'_>, key: &str, event: &ProcEvent) -> Result<Option<ProcEvent>> {
    let exact = tx
        .query_row(
            "SELECT * FROM events WHERE dedupe_key = ?1",
            params![key],
            event_from_row,
        )
        .optional()
        .map_err(sql_err)?;
    if exact.is_some() {
        return Ok(exact);
    }

    // A later source may add the start key / image path that the first
    // observation lacked. Merge into a compatible row instead of splitting
    // one launch into two. Two events that both carry *different* non-null
    // keys never reach this branch as a match.
    let start_key = event.start_key.map(|key| key.to_string());
    let image_path = event.image_path.clone().unwrap_or_default();
    let compatible = tx
        .query_row(
            "SELECT * FROM events
             WHERE pid = ?1 AND start_time = ?2 AND lower(image_name) = lower(?3)
               AND (start_key IS NULL OR start_key = ?4)
               AND (image_path IS NULL OR image_path = '' OR image_path = ?5)
             ORDER BY id ASC LIMIT 1",
            params![
                event.pid as i64,
                event.start_time,
                event.image_name,
                start_key,
                image_path,
            ],
            event_from_row,
        )
        .optional()
        .map_err(sql_err)?;
    Ok(compatible)
}

/// Merge observations of one launch. Existing values win ties; missing or
/// weaker values are enriched from the incoming observation.
fn merge_event(existing: &mut ProcEvent, incoming: &ProcEvent) {
    // Capture evidence strength before merging: the incoming observation may
    // carry a stronger source for a field the older row already has.
    let strength = |event: &ProcEvent, field: &str| {
        event
            .evidence_for(field)
            .map(|item| item.confidence)
            .unwrap_or(Confidence::Inferred)
    };
    let command_line_stronger =
        strength(incoming, "commandLine") > strength(existing, "commandLine");
    let image_path_stronger = strength(incoming, "imagePath") > strength(existing, "imagePath");
    let user_name_stronger = strength(incoming, "userName") > strength(existing, "userName");
    let parent_command_stronger =
        strength(incoming, "parentCommandLine") > strength(existing, "parentCommandLine");

    existing.merge_evidence_from(incoming);
    let mut seen = HashSet::new();
    existing.partial.retain(|note| seen.insert(note.clone()));

    if existing.start_key.is_none() {
        existing.start_key = incoming.start_key;
    }
    if existing.image_path.is_none() || (image_path_stronger && incoming.image_path.is_some()) {
        existing.image_path = incoming.image_path.clone();
    }
    if existing.command_line.is_none() || (command_line_stronger && incoming.command_line.is_some())
    {
        existing.command_line = incoming.command_line.clone();
    }
    if existing.working_dir.is_none() {
        existing.working_dir = incoming.working_dir.clone();
    }
    if existing.user_name.is_none() || (user_name_stronger && incoming.user_name.is_some()) {
        existing.user_name = incoming.user_name.clone();
    }
    if existing.user_sid.is_none() {
        existing.user_sid = incoming.user_sid.clone();
    }
    if existing.integrity.is_none() {
        existing.integrity = incoming.integrity.clone();
    }
    if existing.parent_image_name.is_none() {
        existing.parent_image_name = incoming.parent_image_name.clone();
    }
    if existing.parent_command_line.is_none()
        || (parent_command_stronger && incoming.parent_command_line.is_some())
    {
        existing.parent_command_line = incoming.parent_command_line.clone();
    }
    if existing.sha256.is_none() {
        existing.sha256 = incoming.sha256.clone();
    }
    if existing.exit_time.is_none() {
        existing.exit_time = incoming.exit_time;
    }
    if existing.exit_code.is_none() {
        existing.exit_code = incoming.exit_code;
    }
    if existing.window == WindowVisibility::Unknown {
        existing.window = incoming.window;
    }
    if existing.signature.status == SignatureStatus::Unknown {
        existing.signature = incoming.signature.clone();
    }
    if existing.attribution.is_none() {
        existing.attribution = incoming.attribution.clone();
    }
    if existing.decoded.is_none() {
        existing.decoded = incoming.decoded.clone();
    }
    if existing.chain.is_empty() {
        existing.chain = incoming.chain.clone();
    }
    if existing.confidence < incoming.confidence {
        existing.confidence = incoming.confidence;
    }
    for touch in &incoming.network {
        if !existing.network.contains(touch) {
            existing.network.push(touch.clone());
        }
    }
    if existing.history.prefetch.is_none() {
        existing.history.prefetch = incoming.history.prefetch.clone();
    }
    if existing.history.bam.is_none() {
        existing.history.bam = incoming.history.bam;
    }
    if existing.history.user_assist.is_none() {
        existing.history.user_assist = incoming.history.user_assist.clone();
    }
    if existing.history.amcache.is_none() {
        existing.history.amcache = incoming.history.amcache.clone();
    }
    if incoming.risk.score > existing.risk.score {
        existing.risk = incoming.risk.clone();
    } else {
        for factor in &incoming.risk.factors {
            if !existing
                .risk
                .factors
                .iter()
                .any(|item| item.key == factor.key)
            {
                existing.risk.factors.push(factor.clone());
            }
        }
        existing.risk.recompute();
    }
}

fn insert_row(tx: &Transaction<'_>, event: &ProcEvent, key: &str) -> Result<i64> {
    let risk_factors = to_json(&event.risk.factors)?;
    let attribution = event.attribution.as_ref().map(to_json).transpose()?;
    let chain = to_json(&event.chain)?;
    let decoded = event.decoded.as_ref().map(to_json).transpose()?;
    let network = to_json(&event.network)?;
    let history = to_json(&event.history)?;
    let evidence = to_json(&event.evidence)?;
    let partial = to_json(&event.partial)?;
    let start_key = event.start_key.map(|key| key.to_string());
    tx.execute(
        "INSERT INTO events (
            dedupe_key, pid, parent_pid, start_key, start_time, exit_time, exit_code,
            image_name, image_path, command_line, working_dir, user_name, user_sid,
            session_id, elevated, integrity, parent_image_name, parent_command_line,
            window, signature_status, signature_publisher, signature_thumbprint,
            sources, confidence, risk_score, risk_verdict, risk_factors, attribution,
            chain, decoded, sha256, network, history, evidence, partial
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30,
            ?31, ?32, ?33, ?34, ?35
         )",
        params![
            key,
            event.pid as i64,
            event.parent_pid as i64,
            start_key,
            event.start_time,
            event.exit_time,
            event.exit_code.map(|code| code as i64),
            event.image_name,
            event.image_path,
            event.command_line,
            event.working_dir,
            event.user_name,
            event.user_sid,
            event.session_id as i64,
            i64::from(event.elevated),
            event.integrity,
            event.parent_image_name,
            event.parent_command_line,
            window_str(event.window),
            signature_str(event.signature.status),
            event.signature.publisher,
            event.signature.thumbprint,
            event.sources.bits() as i64,
            confidence_str(event.confidence),
            event.risk.score as i64,
            verdict_str(event.risk.verdict),
            risk_factors,
            attribution,
            chain,
            decoded,
            event.sha256,
            network,
            history,
            evidence,
            partial,
        ],
    )
    .map_err(sql_err)?;
    Ok(tx.last_insert_rowid())
}

fn update_row(tx: &Transaction<'_>, id: i64, event: &ProcEvent, key: &str) -> Result<()> {
    let risk_factors = to_json(&event.risk.factors)?;
    let attribution = event.attribution.as_ref().map(to_json).transpose()?;
    let chain = to_json(&event.chain)?;
    let decoded = event.decoded.as_ref().map(to_json).transpose()?;
    let network = to_json(&event.network)?;
    let history = to_json(&event.history)?;
    let evidence = to_json(&event.evidence)?;
    let partial = to_json(&event.partial)?;
    let start_key = event.start_key.map(|key| key.to_string());
    tx.execute(
        "UPDATE events SET
            dedupe_key=?2, pid=?3, parent_pid=?4, start_key=?5, start_time=?6,
            exit_time=?7, exit_code=?8, image_name=?9, image_path=?10,
            command_line=?11, working_dir=?12, user_name=?13, user_sid=?14,
            session_id=?15, elevated=?16, integrity=?17, parent_image_name=?18,
            parent_command_line=?19, window=?20, signature_status=?21,
            signature_publisher=?22, signature_thumbprint=?23, sources=?24,
            confidence=?25, risk_score=?26, risk_verdict=?27, risk_factors=?28,
            attribution=?29, chain=?30, decoded=?31, sha256=?32, network=?33,
            history=?34, evidence=?35, partial=?36
         WHERE id=?1",
        params![
            id,
            key,
            event.pid as i64,
            event.parent_pid as i64,
            start_key,
            event.start_time,
            event.exit_time,
            event.exit_code.map(|code| code as i64),
            event.image_name,
            event.image_path,
            event.command_line,
            event.working_dir,
            event.user_name,
            event.user_sid,
            event.session_id as i64,
            i64::from(event.elevated),
            event.integrity,
            event.parent_image_name,
            event.parent_command_line,
            window_str(event.window),
            signature_str(event.signature.status),
            event.signature.publisher,
            event.signature.thumbprint,
            event.sources.bits() as i64,
            confidence_str(event.confidence),
            event.risk.score as i64,
            verdict_str(event.risk.verdict),
            risk_factors,
            attribution,
            chain,
            decoded,
            event.sha256,
            network,
            history,
            evidence,
            partial,
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn event_from_row(row: &Row<'_>) -> rusqlite::Result<ProcEvent> {
    event_from_row_inner(row).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
    })
}

fn event_from_row_inner(row: &Row<'_>) -> Result<ProcEvent> {
    let start_key: Option<String> = col(row, "start_key")?;
    let risk_factors: String = col(row, "risk_factors")?;
    let chain: String = col(row, "chain")?;
    let network: String = col(row, "network")?;
    let history: String = col(row, "history")?;
    let evidence: String = col(row, "evidence")?;
    let partial: String = col(row, "partial")?;
    let attribution: Option<String> = col(row, "attribution")?;
    let decoded: Option<String> = col(row, "decoded")?;
    let signature = SignatureInfo {
        status: signature_from(&col::<String>(row, "signature_status")?)?,
        publisher: col(row, "signature_publisher")?,
        thumbprint: col(row, "signature_thumbprint")?,
    };
    Ok(ProcEvent {
        id: Some(col(row, "id")?),
        pid: col::<i64>(row, "pid")? as u32,
        parent_pid: col::<i64>(row, "parent_pid")? as u32,
        start_key: start_key
            .map(|text| text.parse::<u64>())
            .transpose()
            .map_err(|err| Error::Sql(format!("invalid start_key in database: {err}")))?,
        start_time: col(row, "start_time")?,
        exit_time: col(row, "exit_time")?,
        exit_code: col::<Option<i64>>(row, "exit_code")?.map(|code| code as u32),
        image_name: col(row, "image_name")?,
        image_path: col(row, "image_path")?,
        command_line: col(row, "command_line")?,
        working_dir: col(row, "working_dir")?,
        user_name: col(row, "user_name")?,
        user_sid: col(row, "user_sid")?,
        session_id: col::<i64>(row, "session_id")? as u32,
        elevated: col::<i64>(row, "elevated")? != 0,
        integrity: col(row, "integrity")?,
        parent_image_name: col(row, "parent_image_name")?,
        parent_command_line: col(row, "parent_command_line")?,
        window: window_from(&col::<String>(row, "window")?)?,
        signature,
        sources: EvidenceSet::from_bits(col::<i64>(row, "sources")? as u32),
        confidence: confidence_from(&col::<String>(row, "confidence")?)?,
        attribution: attribution.as_deref().map(from_json).transpose()?,
        risk: RiskAssessment {
            score: col::<i64>(row, "risk_score")? as u8,
            factors: from_json(&risk_factors)?,
            verdict: verdict_from(&col::<String>(row, "risk_verdict")?)?,
        },
        chain: from_json(&chain)?,
        decoded: decoded.as_deref().map(from_json).transpose()?,
        sha256: col(row, "sha256")?,
        network: from_json(&network)?,
        history: from_json(&history)?,
        evidence: from_json(&evidence)?,
        partial: from_json(&partial)?,
    })
}

// The `let` bindings below keep the borrowed `MappedRows` temporary from
// outliving its statement at the end of the block.
#[allow(clippy::let_and_return)]
fn identity_candidates(conn: &Connection, pid: i64, start_time: Ms) -> Result<Vec<i64>> {
    let mut stmt = conn
        .prepare("SELECT id FROM events WHERE pid = ?1 AND start_time = ?2 ORDER BY id")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![pid, start_time], |row| row.get::<_, i64>(0))
        .map_err(sql_err)?;
    let collected = rows
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_err);
    collected
}

#[allow(clippy::let_and_return)]
fn resolve_identity(
    conn: &Connection,
    pid: i64,
    start_time: Ms,
    image_name: &str,
    start_key: Option<u64>,
) -> Result<i64> {
    let start_key = start_key.map(|key| key.to_string());
    let rows: Vec<i64> = {
        let mut stmt = conn
            .prepare(
                "SELECT id FROM events
                 WHERE pid = ?1 AND start_time = ?2 AND lower(image_name) = lower(?3)
                   AND ((?4 IS NULL AND start_key IS NULL) OR start_key = ?4)
                 ORDER BY id",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![pid, start_time, image_name, start_key], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(sql_err)?;
        let collected = rows
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_err)?;
        collected
    };
    match rows.as_slice() {
        [id] => Ok(*id),
        [] => Err(Error::NotFound),
        _ => Err(Error::InvalidInput(format!(
            "ambiguous event identity for pid {pid} at {start_time}; use by_id"
        ))),
    }
}

fn set_exit(
    conn: &Connection,
    id: i64,
    exit_time: Option<Ms>,
    exit_code: Option<u32>,
) -> Result<()> {
    if let Some(time) = exit_time {
        conn.execute(
            "UPDATE events SET exit_time = ?2 WHERE id = ?1",
            params![id, time],
        )
        .map_err(sql_err)?;
    }
    if let Some(code) = exit_code {
        conn.execute(
            "UPDATE events SET exit_code = ?2 WHERE id = ?1",
            params![id, code as i64],
        )
        .map_err(sql_err)?;
    }
    Ok(())
}

fn set_window(
    conn: &Connection,
    id: i64,
    window: WindowVisibility,
    risk: &RiskAssessment,
    evidence: &[FieldEvidence],
) -> Result<()> {
    let factors = to_json(&risk.factors)?;
    let marks = to_json(evidence)?;
    let changes = conn
        .execute(
            "UPDATE events SET window = ?2, risk_score = ?3, risk_verdict = ?4,
                    risk_factors = ?5, evidence = ?6 WHERE id = ?1",
            params![
                id,
                window_str(window),
                risk.score as i64,
                verdict_str(risk.verdict),
                factors,
                marks,
            ],
        )
        .map_err(sql_err)?;
    if changes == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{
        AncestorLink, EvidenceKind, HistoryEntry, LaunchAttribution, LaunchKind, NetworkTouch,
        RiskFactor, SignatureStatus,
    };

    fn event(pid: u32, start: Ms, image: &str) -> ProcEvent {
        ProcEvent::builder(pid, image, start)
            .parent_pid(1)
            .start_key(11_u64)
            .image_path(format!("C:\\Windows\\System32\\{image}"))
            .command_line(Some(format!("{image} /c echo hi")))
            .window(WindowVisibility::Hidden)
            .signature_status(SignatureStatus::Unsigned)
            .source(EvidenceKind::Etw)
            .mark("imagePath", EvidenceKind::Etw, Confidence::Inferred)
            .chain(vec![AncestorLink::new(1, "explorer.exe")])
            .network(vec![NetworkTouch {
                protocol: "tcp".into(),
                destination: "10.0.0.1:443".into(),
                resolved: None,
                at: start,
            }])
            .history(whymycmd_core::ExecutionHistory {
                prefetch: Some(HistoryEntry {
                    last_run: Some(start - 10),
                    count: Some(2),
                    runs: vec![start - 10],
                }),
                ..Default::default()
            })
            .attribution(Some(LaunchAttribution::new(
                LaunchKind::UserShell,
                "launchedByUser",
            )))
            .risk(RiskAssessment::new(
                42,
                vec![RiskFactor::new("bypass", 42, "flag")],
            ))
            .build()
    }

    #[test]
    fn migrations_are_ordered_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = EventStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(store.stats().unwrap().schema_version, SCHEMA_VERSION);
        drop(store);

        // Reopening an up-to-date database changes nothing.
        let store = EventStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        drop(store);

        // A version-1 database is upgraded in place by the remaining steps.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        drop(conn);
        let store = EventStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        let names: Vec<String> = {
            let conn = store.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|row| row.unwrap())
                .collect()
        };
        assert!(names.contains(&"idx_events_start_time".to_string()));
        assert!(names.contains(&"idx_events_image_name".to_string()));
        assert!(names.contains(&"idx_events_risk".to_string()));
        assert!(names.contains(&"idx_events_identity".to_string()));
    }

    #[test]
    fn future_schema_version_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("future.db");
        let store = EventStore::open(&path).unwrap();
        drop(store);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!("PRAGMA user_version = {};", SCHEMA_VERSION + 1))
            .unwrap();
        drop(conn);
        assert!(EventStore::open(&path).is_err());
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let store = EventStore::open(":memory:").unwrap();
        let original = event(4242, 1_700_000_000_000, "cmd.exe");
        let id = store.upsert(&original).unwrap();
        let loaded = store.by_id(id).unwrap().unwrap();

        assert_eq!(loaded.id, Some(id));
        assert_eq!(loaded.pid, 4242);
        assert_eq!(loaded.parent_pid, 1);
        assert_eq!(loaded.start_key, Some(11));
        assert_eq!(loaded.start_time, original.start_time);
        assert_eq!(loaded.image_name, "cmd.exe");
        assert_eq!(loaded.image_path, original.image_path);
        assert_eq!(loaded.command_line, original.command_line);
        assert_eq!(loaded.window, WindowVisibility::Hidden);
        assert_eq!(loaded.signature.status, SignatureStatus::Unsigned);
        assert_eq!(loaded.sources, original.sources);
        assert_eq!(loaded.confidence, Confidence::Inferred);
        assert_eq!(loaded.risk, original.risk);
        assert_eq!(loaded.chain, original.chain);
        assert_eq!(loaded.network, original.network);
        assert_eq!(loaded.history, original.history);
        assert_eq!(loaded.evidence, original.evidence);
        assert!(loaded.partial.is_empty());
        assert!(loaded.attribution.is_some());
        assert_eq!(
            loaded.attribution.as_ref().unwrap().kind,
            LaunchKind::UserShell
        );
    }

    #[test]
    fn query_filters_and_limit() {
        let store = EventStore::open(":memory:").unwrap();
        store.upsert(&event(1, 100, "cmd.exe")).unwrap();
        let mut hidden = event(2, 200, "powershell.exe");
        hidden.window = WindowVisibility::Visible;
        hidden.signature.status = SignatureStatus::Valid;
        store.upsert(&hidden).unwrap();
        let mut risky = event(3, 300, "pwsh.exe");
        risky.risk = RiskAssessment::new(75, vec![]);
        store.upsert(&risky).unwrap();

        let all = store.query(&EventFilter::default()).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].start_time, 300);
        assert_eq!(all[2].start_time, 100);

        let from = EventFilter {
            from: Some(200),
            ..Default::default()
        };
        assert_eq!(store.query(&from).unwrap().len(), 2);
        let hidden_filter = EventFilter {
            hidden_only: true,
            ..Default::default()
        };
        assert_eq!(store.query(&hidden_filter).unwrap().len(), 2);
        let unsigned = EventFilter {
            unsigned_only: true,
            ..Default::default()
        };
        assert_eq!(store.query(&unsigned).unwrap().len(), 2);
        let min_risk = EventFilter {
            min_risk: Some(70),
            ..Default::default()
        };
        assert_eq!(store.query(&min_risk).unwrap().len(), 1);
        let text = EventFilter {
            text: Some("POWERSHELL".into()),
            ..Default::default()
        };
        assert_eq!(store.query(&text).unwrap().len(), 1);
        let limited = EventFilter {
            limit: 1,
            ..Default::default()
        };
        assert_eq!(store.query(&limited).unwrap().len(), 1);
        let clamped = EventFilter {
            limit: 0,
            ..Default::default()
        };
        assert_eq!(store.query(&clamped).unwrap().len(), 1);
    }

    #[test]
    fn dedupe_keeps_distinct_launches_and_merges_enrichment() {
        let store = EventStore::open(":memory:").unwrap();
        let mut first = event(7, 500, "cmd.exe");
        first.start_key = Some(1);
        first.image_path = Some("C:\\a\\cmd.exe".into());
        let mut second = event(7, 500, "cmd.exe");
        second.start_key = Some(2);
        second.image_path = Some("C:\\b\\cmd.exe".into());
        let id1 = store.upsert(&first).unwrap();
        let id2 = store.upsert(&second).unwrap();
        assert_ne!(id1, id2);
        assert_eq!(store.stats().unwrap().events, 2);

        // Same start key, richer observation: one row, enriched in place.
        let mut enriched = first.clone();
        enriched.command_line = Some("cmd /c echo enriched".into());
        enriched.mark("commandLine", EvidenceKind::BlackBox, Confidence::High);
        enriched.partial.push("evtx truncated".into());
        let id3 = store.upsert(&enriched).unwrap();
        assert_eq!(id3, id1);
        assert_eq!(store.stats().unwrap().events, 2);
        let merged = store.by_id(id1).unwrap().unwrap();
        assert_eq!(merged.command_line.as_deref(), Some("cmd /c echo enriched"));
        assert_eq!(merged.partial, vec!["evtx truncated".to_string()]);
        assert!(merged.sources.contains(EvidenceKind::BlackBox));
    }

    #[test]
    fn same_millisecond_different_image_path_stays_separate() {
        let store = EventStore::open(":memory:").unwrap();
        let mut a = event(9, 1000, "cmd.exe");
        a.start_key = None;
        a.image_path = Some("C:\\one\\cmd.exe".into());
        let mut b = a.clone();
        b.image_path = Some("C:\\two\\cmd.exe".into());
        assert_ne!(store.upsert(&a).unwrap(), store.upsert(&b).unwrap());
        assert_eq!(store.by_pid(9).unwrap().len(), 2);
    }

    #[test]
    fn exit_and_window_updates_are_identity_safe() {
        let store = EventStore::open(":memory:").unwrap();
        let first = event(10, 700, "cmd.exe");
        let mut reused = first.clone();
        reused.start_key = Some(99);
        reused.image_path = Some("C:\\other\\cmd.exe".into());
        let id1 = store.upsert(&first).unwrap();
        let id2 = store.upsert(&reused).unwrap();

        // Ambiguous shorthand must refuse to guess.
        assert!(store.update_exit(10, 700, Some(800), Some(1)).is_err());
        assert_eq!(store.by_id(id1).unwrap().unwrap().exit_time, None);
        assert_eq!(store.by_id(id2).unwrap().unwrap().exit_time, None);

        store
            .update_exit_for(10, 700, "cmd.exe", Some(99), Some(900), Some(3))
            .unwrap();
        assert_eq!(store.by_id(id2).unwrap().unwrap().exit_time, Some(900));
        assert_eq!(store.by_id(id2).unwrap().unwrap().exit_code, Some(3));
        assert_eq!(store.by_id(id1).unwrap().unwrap().exit_time, None);

        let risk = RiskAssessment::new(88, vec![RiskFactor::new("trait", 88, "encoded")]);
        let marks = vec![FieldEvidence::new(
            "commandLine",
            EvidenceKind::SecurityLog,
            Confidence::Certain,
        )];
        store
            .update_window_for(
                10,
                700,
                "cmd.exe",
                Some(11),
                WindowVisibility::Visible,
                &risk,
                &marks,
            )
            .unwrap();
        let updated = store.by_id(id1).unwrap().unwrap();
        assert_eq!(updated.window, WindowVisibility::Visible);
        assert_eq!(updated.risk.score, 88);
        assert_eq!(updated.evidence, marks);
        assert_eq!(
            store.by_id(id2).unwrap().unwrap().window,
            WindowVisibility::Hidden
        );

        assert!(store.update_exit(999, 700, Some(1), None).is_err());
    }

    #[test]
    fn latest_by_pid_and_flush() {
        let store = EventStore::open(":memory:").unwrap();
        assert!(store.latest().unwrap().is_none());
        store.upsert(&event(3, 100, "cmd.exe")).unwrap();
        store.upsert(&event(4, 300, "pwsh.exe")).unwrap();
        store.flush().unwrap();
        assert_eq!(store.latest().unwrap().unwrap().start_time, 300);
        assert_eq!(store.by_pid(3).unwrap().len(), 1);
        assert_eq!(store.stats().unwrap().events, 2);
        assert!(store.stats().unwrap().database_bytes > 0);
    }

    #[test]
    fn event_sink_accepts_events() {
        let store = EventStore::open(":memory:").unwrap();
        let sink: &dyn EventSink = &store;
        sink.accept(event(1, 1, "cmd.exe")).unwrap();
        assert_eq!(store.stats().unwrap().events, 1);
    }
}
