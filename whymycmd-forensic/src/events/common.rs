//! Shared record-reading machinery for every retroactive source.
//!
//! Each reader accepts an optional `PathBuf`: `Some(path)` selects the offline
//! EVTX parser (cross-machine import), `None` queries the live Windows Event
//! Log channel. Every read is bounded by both a wall-clock deadline and a
//! record cap; hitting either limit produces an explicit note that callers
//! copy into `ProcEvent.partial`. Nothing is ever silently truncated.

use crate::xml::{parse_event_xml, EventXml};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use whymycmd_core::{Confidence, EvidenceKind, Ms, ProcEvent, StopFlag};

/// Default wall-clock allowance for one log read.
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(5);
/// Default maximum number of records inspected for one log read.
pub const DEFAULT_MAX_RECORDS: usize = 100_000;

/// A bounded read budget. Cloneable so the harvester gives every source the
/// same allowance while each source tracks its own consumption.
#[derive(Debug, Clone)]
pub struct TimeBudget {
    deadline: Option<Instant>,
    max_records: usize,
    seen: usize,
    truncated: bool,
    notes: Vec<String>,
}

impl Default for TimeBudget {
    fn default() -> Self {
        Self::new(DEFAULT_BUDGET, DEFAULT_MAX_RECORDS)
    }
}

impl TimeBudget {
    pub fn new(duration: Duration, max_records: usize) -> Self {
        Self {
            deadline: Some(Instant::now() + duration),
            max_records: max_records.max(1),
            seen: 0,
            truncated: false,
            notes: Vec::new(),
        }
    }

    /// A budget with no wall-clock deadline (still capped by record count).
    /// Mostly useful for deterministic tests.
    pub fn with_max_records(max_records: usize) -> Self {
        Self {
            deadline: None,
            max_records: max_records.max(1),
            seen: 0,
            truncated: false,
            notes: Vec::new(),
        }
    }

    pub fn seen(&self) -> usize {
        self.seen
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Reserve one record. Returns `false` once the budget is exhausted and
    /// records the reason exactly once.
    pub fn take(&mut self, source: &str) -> bool {
        let out_of_records = self.seen >= self.max_records;
        let out_of_time = self
            .deadline
            .map(|deadline| Instant::now() >= deadline)
            .unwrap_or(false);
        if out_of_records || out_of_time {
            self.truncated = true;
            let reason = if out_of_time {
                "time budget"
            } else {
                "record limit"
            };
            self.note(format!(
                "{source} read truncated after {} records ({reason})",
                self.seen
            ));
            return false;
        }
        self.seen += 1;
        true
    }

    /// Append a note unless it is already present.
    pub fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.iter().any(|item| item == &note) {
            self.notes.push(note);
        }
    }

    pub fn into_parts(self) -> (Vec<String>, bool, usize) {
        (self.notes, self.truncated, self.seen)
    }
}

/// Result of one log read, including the truncation notes even when no events
/// were produced (so an empty result is never mistaken for full coverage).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadOutcome<T> {
    pub items: Vec<T>,
    pub notes: Vec<String>,
    pub records_seen: usize,
    pub truncated: bool,
}

impl<T> ReadOutcome<T> {
    pub fn new(items: Vec<T>, budget: TimeBudget) -> Self {
        let (notes, truncated, records_seen) = budget.into_parts();
        Self {
            items,
            notes,
            records_seen,
            truncated,
        }
    }

    pub fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.iter().any(|item| item == &note) {
            self.notes.push(note);
        }
    }

    pub fn into_items(self) -> Vec<T> {
        self.items
    }
}

impl ReadOutcome<ProcEvent> {
    /// Copy every read-level note into each event's `partial` list.
    pub fn mark_events(&mut self) {
        for event in &mut self.items {
            for note in &self.notes {
                if !event.partial.iter().any(|item| item == note) {
                    event.partial.push(note.clone());
                }
            }
        }
    }
}

/// Configuration shared by all log readers.
#[derive(Debug, Clone)]
pub struct ReadOptions {
    /// Offline EVTX file. `None` means the live channel named by `channel`.
    pub path: Option<PathBuf>,
    pub channel: &'static str,
    pub budget: TimeBudget,
    pub stop: Option<StopFlag>,
}

impl ReadOptions {
    pub fn live(channel: &'static str) -> Self {
        Self {
            path: None,
            channel,
            budget: TimeBudget::default(),
            stop: None,
        }
    }

    pub fn offline(channel: &'static str, path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            channel,
            budget: TimeBudget::default(),
            stop: None,
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_stop(mut self, stop: StopFlag) -> Self {
        self.stop = Some(stop);
        self
    }
}

/// Read and normalize rendered XML records selected by event id and time.
pub(crate) fn collect_xml<T, F>(
    options: &ReadOptions,
    from: Ms,
    to: Ms,
    ids: &[u16],
    mut parse: F,
) -> Result<ReadOutcome<T>>
where
    F: FnMut(&EventXml) -> Result<Option<T>>,
{
    let mut budget = options.budget.clone();
    let mut items = Vec::new();
    let mut notes = Vec::new();
    let mut visit = |text: &str| -> Result<()> {
        let xml = parse_event_xml(text)?;
        if !ids.contains(&xml.event_id) {
            return Ok(());
        }
        match xml.time {
            Some(at) if at < from || at > to => return Ok(()),
            None => notes.push("event with unparseable timestamp was included".to_string()),
            Some(_) => {}
        }
        if let Some(item) = parse(&xml)? {
            items.push(item);
        }
        Ok(())
    };

    if let Some(path) = &options.path {
        read_offline(path, &mut budget, options.stop.as_ref(), &mut visit)?;
    } else {
        read_live_channel(options, ids, &mut budget, &mut visit)?;
    }
    for note in notes {
        budget.note(note);
    }

    Ok(ReadOutcome::new(items, budget))
}

/// Run a parser over synthetic XML strings. Used by unit tests and by offline
/// fixtures that already contain rendered XML instead of a binary EVTX file.
pub(crate) fn collect_from_xmls<T, F>(
    xmls: &[String],
    from: Ms,
    to: Ms,
    ids: &[u16],
    budget: &TimeBudget,
    mut parse: F,
) -> ReadOutcome<T>
where
    F: FnMut(&EventXml) -> Result<Option<T>>,
{
    let mut budget = budget.clone();
    let mut items = Vec::new();
    for text in xmls {
        if options_stopped(&budget, None) || !budget.take("xml fixture") {
            break;
        }
        match parse_event_xml(text) {
            Ok(xml) if ids.contains(&xml.event_id) => {
                let in_range = match xml.time {
                    Some(at) => at >= from && at <= to,
                    None => {
                        budget.note("event with unparseable timestamp was included");
                        true
                    }
                };
                if in_range {
                    match parse(&xml) {
                        Ok(Some(item)) => items.push(item),
                        Ok(None) => {}
                        Err(err) => budget.note(format!("skipped event: {err}")),
                    }
                }
            }
            Ok(_) => {}
            Err(err) => budget.note(format!("skipped malformed event XML: {err}")),
        }
    }
    ReadOutcome::new(items, budget)
}

fn options_stopped(_budget: &TimeBudget, stop: Option<&StopFlag>) -> bool {
    stop.map(StopFlag::is_set).unwrap_or(false)
}

fn read_offline<F>(
    path: &std::path::Path,
    budget: &mut TimeBudget,
    stop: Option<&StopFlag>,
    mut visit: F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<()>,
{
    let parser = evtx::EvtxParser::from_path(path)
        .map_err(|err| Error::Windows(format!("cannot open EVTX {}: {err}", path.display())))?;
    let mut parser = parser.with_configuration(evtx::ParserSettings::new().indent(false));
    for record in parser.records() {
        if options_stopped(budget, stop) {
            budget.note("read cancelled by stop flag");
            break;
        }
        if !budget.take("EVTX") {
            break;
        }
        let record = match record {
            Ok(record) => record,
            Err(err) => {
                budget.note(format!("skipped corrupt EVTX record: {err}"));
                continue;
            }
        };
        visit(&record.data)?;
    }
    Ok(())
}

/// Safe wrapper that closes an `EVT_HANDLE` on every exit path.
#[cfg(windows)]
struct EvtHandle(windows::Win32::System::EventLog::EVT_HANDLE);

#[cfg(windows)]
impl EvtHandle {
    fn new(handle: windows::Win32::System::EventLog::EVT_HANDLE) -> Self {
        Self(handle)
    }

    fn as_raw(&self) -> windows::Win32::System::EventLog::EVT_HANDLE {
        self.0
    }
}

#[cfg(windows)]
impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            // EvtClose only releases the handle; no state outside it is touched.
            unsafe {
                let _ = windows::Win32::System::EventLog::EvtClose(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn id_query(ids: &[u16]) -> String {
    let clauses: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
    format!("*[System[({})]]", clauses.join(" or "))
}

/// Live-channel implementation using the Windows Event Log API.
#[cfg(windows)]
pub(crate) fn read_live_channel<F>(
    options: &ReadOptions,
    ids: &[u16],
    budget: &mut TimeBudget,
    mut visit: F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<()>,
{
    use windows::core::{HRESULT, PCWSTR};
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::EventLog::{
        EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EVT_HANDLE,
    };

    let channel = wide(options.channel);
    let query = wide(&id_query(ids));
    // SAFETY: `EvtQuery` borrows the two null-terminated wide strings only for
    // the duration of the call, and the returned handle is immediately owned
    // by an RAII wrapper.
    let flags = windows::Win32::System::EventLog::EVT_QUERY_FLAGS(
        EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
    );
    let raw = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(query.as_ptr()),
            flags.0,
        )
    }
    .map_err(|err| Error::Windows(format!("EvtQuery({}) failed: {err}", options.channel)))?;
    let result = EvtHandle::new(raw);

    let mut batch = [0isize; 64];
    loop {
        if options_stopped(budget, options.stop.as_ref()) {
            budget.note("read cancelled by stop flag");
            break;
        }
        let remaining_ms = match budget.deadline_remaining_ms() {
            Some(0) => {
                budget.note("live event read truncated (time budget)");
                budget.truncated = true;
                break;
            }
            Some(ms) => ms.min(1000),
            None => 1000,
        };
        let mut returned = 0u32;
        // SAFETY: `batch` is a valid writable slice of `EVT_HANDLE` backing
        // storage; `returned` is a valid out parameter. The handles written
        // are closed after rendering below.
        let status =
            unsafe { EvtNext(result.as_raw(), &mut batch, remaining_ms, 0, &mut returned) };
        if let Err(err) = status {
            if err.code() == HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) {
                break;
            }
            // A timeout means we hit the budget rather than the end of the log.
            budget.truncated = true;
            budget.note(format!("live event read stopped early: {err}"));
            break;
        }

        for handle in batch.iter().take(returned as usize).copied() {
            if handle == 0 {
                continue;
            }
            // Wrap immediately so even skipped handles are closed on drop.
            let event = EvtHandle::new(EVT_HANDLE(handle));
            if !budget.take("live channel") {
                break;
            }
            match render_evt_xml(event.as_raw()) {
                Ok(text) => visit(&text)?,
                Err(err) => budget.note(format!("skipped unrenderable event: {err}")),
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn render_evt_xml(event: windows::Win32::System::EventLog::EVT_HANDLE) -> Result<String> {
    use windows::Win32::System::EventLog::EvtRender;
    use windows::Win32::System::EventLog::EvtRenderEventXml;

    let mut needed = 0u32;
    let mut count = 0u32;
    // SAFETY: null buffer with size zero is the documented size-query form;
    // `needed` and `count` are valid out parameters.
    let result = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut needed,
            &mut count,
        )
    };
    if let Err(err) = result {
        if err.code()
            != windows::core::HRESULT::from_win32(
                windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER.0,
            )
        {
            return Err(Error::Windows(format!(
                "EvtRender size query failed: {err}"
            )));
        }
    }
    if needed == 0 {
        return Ok(String::new());
    }
    let mut buffer = vec![0u16; needed as usize / 2 + 1];
    // SAFETY: `buffer` is a live allocation of `needed` bytes and outlives the
    // call; `needed`/`count` remain valid out parameters.
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            needed,
            Some(buffer.as_mut_ptr() as *mut core::ffi::c_void),
            &mut needed,
            &mut count,
        )
    }
    .map_err(|err| Error::Windows(format!("EvtRender failed: {err}")))?;
    let end = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..end]))
}

#[cfg(not(windows))]
pub(crate) fn read_live_channel<F>(
    _options: &ReadOptions,
    _ids: &[u16],
    _budget: &mut TimeBudget,
    _visit: F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<()>,
{
    Err(Error::Windows(
        "live Windows Event Log channels require Windows".into(),
    ))
}

impl TimeBudget {
    fn deadline_remaining_ms(&self) -> Option<u32> {
        let deadline = self.deadline?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        Some(u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX))
    }
}

fn unquote(value: &str) -> &str {
    value.trim_matches(|c| c == '"' || c == '\'')
}

/// Infer a hidden window *only* from an explicit PowerShell window flag.
///
/// Absence of a visibility field, a hidden parent, or a script-looking command
/// line must never be read as "hidden". Supported spellings: `-w hidden`,
/// `-window hidden`, `-windowstyle hidden` and their `=`/`:` forms, quoted or not.
pub fn explicit_hidden_window(command_line: Option<&str>) -> bool {
    let Some(command_line) = command_line else {
        return false;
    };
    let lower = command_line.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    for (index, token) in tokens.iter().enumerate() {
        let token = unquote(token);
        for flag in ["-w", "-window", "-windowstyle", "--window-style"] {
            if token == flag {
                if tokens.get(index + 1).map(|next| unquote(next)) == Some("hidden") {
                    return true;
                }
            } else if let Some(rest) = token.strip_prefix(flag) {
                if let Some(value) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) {
                    if unquote(value) == "hidden" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Confidence attached to a source's observations when merging events.
pub fn source_confidence(kind: EvidenceKind) -> Confidence {
    match kind {
        EvidenceKind::Sysmon | EvidenceKind::Prefetch => Confidence::Certain,
        EvidenceKind::SecurityLog | EvidenceKind::ScriptBlockLog | EvidenceKind::AmCache => {
            Confidence::High
        }
        _ => Confidence::Inferred,
    }
}

/// Weakest sources are merged first so that a later, stronger observation wins
/// on every field it describes (ties keep the earlier value).
pub fn merge_order() -> [EvidenceKind; 10] {
    [
        EvidenceKind::TaskLog,
        EvidenceKind::WmiActivityLog,
        EvidenceKind::UserAssist,
        EvidenceKind::Bam,
        EvidenceKind::SecurityLog,
        EvidenceKind::ScriptBlockLog,
        EvidenceKind::Sysmon,
        EvidenceKind::Prefetch,
        EvidenceKind::AmCache,
        EvidenceKind::PowerLog,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_caps_records_and_records_a_note() {
        let mut budget = TimeBudget::with_max_records(2);
        assert!(budget.take("test"));
        assert!(budget.take("test"));
        assert!(!budget.take("test"));
        let (notes, truncated, seen) = budget.into_parts();
        assert!(truncated);
        assert_eq!(seen, 2);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("truncated"));
    }

    #[test]
    fn notes_are_copied_into_events() {
        let mut outcome: ReadOutcome<ProcEvent> = ReadOutcome {
            items: vec![ProcEvent::builder(1, "cmd.exe", 0).build()],
            notes: vec!["evtx truncated".into()],
            records_seen: 10,
            truncated: true,
        };
        outcome.mark_events();
        assert_eq!(outcome.items[0].partial, vec!["evtx truncated".to_string()]);
    }

    #[test]
    fn hidden_window_requires_an_explicit_flag() {
        assert!(explicit_hidden_window(Some("powershell -w hidden -c x")));
        assert!(explicit_hidden_window(Some(
            "powershell -WindowStyle=HIDDEN -File a.ps1"
        )));
        assert!(explicit_hidden_window(Some(
            "pwsh --window-style \"hidden\" -c x"
        )));
        assert!(!explicit_hidden_window(Some(
            "powershell -WindowStyle normal -c x"
        )));
        assert!(!explicit_hidden_window(Some("cmd /c echo hidden")));
        assert!(!explicit_hidden_window(None));
    }

    #[test]
    fn merge_order_starts_with_the_weakest_sources() {
        let order = merge_order();
        assert_eq!(order[0], EvidenceKind::TaskLog);
        assert_eq!(source_confidence(order[0]), Confidence::Inferred);
        assert_eq!(source_confidence(EvidenceKind::Sysmon), Confidence::Certain);
    }
}
