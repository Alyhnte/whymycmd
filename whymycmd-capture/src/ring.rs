//! Circular black-box helpers: session naming and incremental range reads.
//!
//! `retained_range` never copies a trace: it opens the file, reads a bounded
//! prefix (a few KiB) and searches only that prefix for the ETL
//! `TRACE_LOGFILE_HEADER`, whose `StartTime`/`EndTime` already describe the
//! retained span of a circular session.

use crate::clock::filetime_to_ms;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use whymycmd_core::{Error, Ms, Result};

/// Default upper bound for the incremental header read (bytes).
pub const HEADER_READ_BYTES: usize = 8 * 1024;

/// Byte offsets of the two FILETIME fields inside `TRACE_LOGFILE_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceHeaderOffsets {
    pub end_time: usize,
    pub start_time: usize,
}

/// Offsets from the actual windows-rs struct on Windows; documented layout
/// constants elsewhere so this module can be compiled in isolation.
#[cfg(windows)]
pub fn trace_header_offsets() -> TraceHeaderOffsets {
    use windows::Win32::System::Diagnostics::Etw::TRACE_LOGFILE_HEADER;
    TraceHeaderOffsets {
        end_time: std::mem::offset_of!(TRACE_LOGFILE_HEADER, EndTime),
        start_time: std::mem::offset_of!(TRACE_LOGFILE_HEADER, StartTime),
    }
}

#[cfg(not(windows))]
pub fn trace_header_offsets() -> TraceHeaderOffsets {
    TraceHeaderOffsets {
        end_time: 16,
        start_time: 324,
    }
}

/// Read a little-endian `i64` at `offset` without panicking.
fn i64_at(bytes: &[u8], offset: usize) -> Option<i64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(i64::from_le_bytes(raw.try_into().ok()?))
}

/// Plausibility check for a decoded FILETIME range.
fn plausible(filetime: i64) -> bool {
    let ms = filetime_to_ms(filetime);
    // 2000-01-01 .. 2200-01-01 in Unix ms.
    (946_684_800_000..7_259_668_800_000).contains(&ms)
}

/// Find the retained `(start, end)` range in a bounded ETL prefix.
///
/// Returns `None` when no plausible header is present (for example, a fixture
/// or a partially written trace). Only the supplied byte slice is inspected.
pub fn parse_logfile_header_range(bytes: &[u8], offsets: TraceHeaderOffsets) -> Option<(Ms, Ms)> {
    let max_offset = offsets.start_time.max(offsets.end_time);
    if bytes.len() < max_offset + 8 {
        return None;
    }
    // ETL begins with a 48-byte EVENT_TRACE_HEADER holding the logfile header.
    // Scan a small window around it to tolerate alignment/padding differences.
    for base in 40..bytes.len().saturating_sub(max_offset + 8) {
        let end = i64_at(bytes, base + offsets.end_time)?;
        let start = i64_at(bytes, base + offsets.start_time)?;
        if !plausible(end) || !plausible(start) {
            continue;
        }
        let (start_ms, end_ms) = (filetime_to_ms(start), filetime_to_ms(end));
        if start_ms <= end_ms {
            return Some((start_ms, end_ms));
        }
    }
    None
}

/// Read only the first `limit` bytes of a trace and return its retained range.
pub fn retained_range_from_file(path: &Path, limit: usize) -> Result<Option<(Ms, Ms)>> {
    let mut file = File::open(path)?;
    let mut prefix = vec![0u8; limit.min(HEADER_READ_BYTES)];
    let read = file.read(&mut prefix)?;
    prefix.truncate(read);
    Ok(parse_logfile_header_range(&prefix, trace_header_offsets()))
}

/// Sanitize a caller-supplied prefix for use in an ETW/AutoLogger name.
pub fn sanitize_name_part(part: &str, max_len: usize) -> String {
    let cleaned: String = part
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(max_len)
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '_');
    if trimmed.is_empty() {
        "whymycmd".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Generate a bounded, unique session name for one black-box trace.
pub fn session_name(prefix: &str, kind: &str, id: u64) -> String {
    let prefix = sanitize_name_part(prefix, 16);
    let kind = sanitize_name_part(kind, 12);
    format!("{prefix}-{kind}-{id:016x}")
}

/// Generate a process-local session id without external dependencies.
pub fn new_session_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    let pid = std::process::id() as u64;
    let counter = NEXT.fetch_add(1, Ordering::Relaxed);
    nanos ^ (pid << 32) ^ counter.rotate_left(17)
}

/// Convert a retained range into a conservative "partial" note.
pub fn retention_note(path: &Path, range: Option<(Ms, Ms)>) -> String {
    match range {
        Some((start, end)) => format!(
            "black-box {} retains {}..{} ms",
            path.to_string_lossy(),
            start,
            end
        ),
        None => format!(
            "black-box {} header unavailable; range unknown",
            path.to_string_lossy()
        ),
    }
}

/// Cap a requested size in MB into a per-session FILETIME-safe value.
pub fn capped_mb(requested: u32, sessions: u32, min_mb: u32, max_mb: u32) -> u32 {
    let count = sessions.max(1);
    (requested / count).clamp(min_mb, max_mb)
}

/// Validate a session name before passing it to ETW APIs.
pub fn validate_session_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(Error::InvalidInput(
            "invalid ETW session name length".into(),
        ));
    }
    if name
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ')))
    {
        return Err(Error::InvalidInput(
            "invalid character in ETW session name".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ms_to_filetime;
    use std::io::Write;

    fn synthetic_header(start_ms: Ms, end_ms: Ms, offsets: TraceHeaderOffsets) -> Vec<u8> {
        let mut bytes = vec![0u8; 48 + offsets.start_time.max(offsets.end_time) + 16];
        // EVENT_TRACE_HEADER.Size = 48, Version = 1
        bytes[0..2].copy_from_slice(&48u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        let base = 48;
        bytes[base + offsets.end_time..base + offsets.end_time + 8]
            .copy_from_slice(&ms_to_filetime(end_ms).to_le_bytes());
        bytes[base + offsets.start_time..base + offsets.start_time + 8]
            .copy_from_slice(&ms_to_filetime(start_ms).to_le_bytes());
        bytes
    }

    #[test]
    fn session_names_are_bounded_and_unique() {
        let a = session_name("whymycmd", "live", 0x1234);
        let b = session_name("whymycmd", "detail", 0x1235);
        assert!(a.starts_with("whymycmd-live-"));
        assert_ne!(a, b);
        assert!(a.len() <= 64);
        assert_eq!(
            session_name("bad name!", "live", 1),
            "bad-name-live-0000000000000001"
        );
    }

    #[test]
    fn session_name_validation() {
        assert!(validate_session_name(&session_name("whymycmd", "live", 1)).is_ok());
        assert!(validate_session_name("").is_err());
        assert!(validate_session_name("a/b").is_err());
    }

    #[test]
    fn incremental_header_range_from_bytes() {
        let offsets = trace_header_offsets();
        let bytes = synthetic_header(1_700_000_000_000, 1_700_000_060_000, offsets);
        assert_eq!(
            parse_logfile_header_range(&bytes, offsets),
            Some((1_700_000_000_000, 1_700_000_060_000))
        );
    }

    #[test]
    fn incremental_range_never_needs_the_whole_file() {
        let offsets = trace_header_offsets();
        let dir = std::env::temp_dir().join(format!("whymycmd-range-test-{}", new_session_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trace.etl");
        let mut file = File::create(&path).unwrap();
        let prefix = synthetic_header(1_600_000_000_000, 1_600_000_010_000, offsets);
        file.write_all(&prefix).unwrap();
        // Add a large tail that must never be read by the range check.
        file.write_all(&vec![0xCCu8; 256 * 1024]).unwrap();
        drop(file);
        let range = retained_range_from_file(&path, 4096).unwrap();
        assert_eq!(range, Some((1_600_000_000_000, 1_600_000_010_000)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capped_mb_respects_bounds() {
        assert_eq!(capped_mb(64, 2, 1, 32), 32);
        assert_eq!(capped_mb(1, 2, 1, 32), 1);
    }
}
