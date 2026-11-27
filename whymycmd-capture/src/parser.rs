//! Pure decoders for ETW process payloads and byte fixtures.
//!
//! The live ETW pump and the black-box replay path both hand the raw payload
//! bytes of a kernel process event to [`decode_process_record`]. Unit tests
//! feed the very same function with deterministic fixtures, so no elevation or
//! real session is needed to exercise the decoding logic.

use crate::types::{ObservedEvent, ObservedKind};
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::{Error, Ms, Result};

/// Provider id of `Microsoft-Windows-Kernel-Process` (`22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716`).
pub const KERNEL_PROCESS_PROVIDER_U128: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
/// Event id of `ProcessStart` in the kernel process provider.
pub const PROCESS_START_ID: u16 = 1;
/// Event id of `ProcessStop` in the kernel process provider.
pub const PROCESS_STOP_ID: u16 = 2;
/// `KERNEL_PROCESS_KEYWORD_PROCESS`.
pub const KERNEL_PROCESS_KEYWORD_PROCESS: u64 = 0x10;
/// Trace level at which process start/stop events are emitted.
pub const PROCESS_TRACE_LEVEL: u8 = 5;

/// One decoded ETW record, independent of how it was obtained.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessRecord<'a> {
    pub id: u16,
    pub version: u8,
    /// Unix milliseconds already corrected by [`crate::clock::ClockOffset`].
    pub timestamp: Ms,
    /// Process start key from the `EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY`
    /// extended item, when ETW supplied one.
    pub start_key: Option<u64>,
    pub payload: &'a [u8],
    pub source: EvidenceKind,
}

fn u16_at(bytes: &[u8], pos: usize) -> Result<u16> {
    let tail = bytes
        .get(pos..pos + 2)
        .ok_or_else(|| Error::InvalidInput("ETW payload truncated at u16".into()))?;
    Ok(u16::from_le_bytes([tail[0], tail[1]]))
}

fn u32_at(bytes: &[u8], pos: usize) -> Result<u32> {
    let tail = bytes
        .get(pos..pos + 4)
        .ok_or_else(|| Error::InvalidInput("ETW payload truncated at u32".into()))?;
    Ok(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]))
}

/// Decode a length-prefixed UTF-16 string as used by ETW `UnicodeString`.
pub fn read_unicode_string(bytes: &[u8], pos: &mut usize) -> Result<String> {
    let len = u16_at(bytes, *pos)? as usize;
    *pos += 2;
    if !len.is_multiple_of(2) {
        return Err(Error::InvalidInput(
            "ETW UnicodeString has odd byte length".into(),
        ));
    }
    let end = pos.saturating_add(len);
    let raw = bytes
        .get(*pos..end)
        .ok_or_else(|| Error::InvalidInput("ETW UnicodeString out of bounds".into()))?;
    *pos = end;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

/// Decode a `ProcessStart` payload: pid, parent pid, image and optional command line.
pub fn decode_start_payload(payload: &[u8]) -> Result<(u32, u32, String, Option<String>)> {
    let pid = u32_at(payload, 0)?;
    let parent_pid = u32_at(payload, 4)?;
    let mut pos = 8usize;
    let image_path = read_unicode_string(payload, &mut pos)?;
    let command_line = if pos < payload.len() {
        match read_unicode_string(payload, &mut pos) {
            Ok(text) if !text.is_empty() => Some(text),
            _ => None,
        }
    } else {
        None
    };
    Ok((pid, parent_pid, image_path, command_line))
}

/// Decode a `ProcessStop` payload: pid and exit status.
pub fn decode_stop_payload(payload: &[u8]) -> Result<(u32, u32)> {
    Ok((u32_at(payload, 0)?, u32_at(payload, 4)?))
}

/// Decode a kernel process record into the shared observed-event shape.
///
/// Unknown event ids return `None`. A malformed payload returns an error so the
/// caller can record a `partial` note instead of silently dropping evidence.
pub fn decode_process_record(record: &ProcessRecord<'_>) -> Result<Option<ObservedEvent>> {
    match record.id {
        PROCESS_START_ID => {
            let (pid, parent_pid, image_path, command_line) = decode_start_payload(record.payload)?;
            if image_path.is_empty() {
                return Err(Error::InvalidInput("ETW ProcessStart has no image".into()));
            }
            let mut event = ObservedEvent::start(
                &crate::types::RawStart {
                    pid,
                    parent_pid,
                    start_key: record.start_key,
                    start_time: record.timestamp,
                    image_path,
                    command_line,
                },
                record.source,
            );
            event.start_key = record.start_key;
            Ok(Some(event))
        }
        PROCESS_STOP_ID => {
            let (pid, exit_code) = decode_stop_payload(record.payload)?;
            let raw = crate::types::RawStop {
                pid,
                start_key: record.start_key,
                time: record.timestamp,
                exit_code,
            };
            Ok(Some(ObservedEvent::stop(&raw, record.source)))
        }
        _ => Ok(None),
    }
}

/// Magic marker of the test fixture format (`WYET`).
pub const FIXTURE_MAGIC: &[u8; 4] = b"WYET";

/// Append one record to a byte fixture.
///
/// Layout: magic (4), record length (4 LE), kind (1: 1=start, 2=stop),
/// version (1), reserved (2), time ms (8 LE), pid (4), parent pid (4),
/// start key (8), exit code (4), image byte length (2), command byte length (2),
/// image bytes, command bytes. `image` and `command` are UTF-8 in the fixture;
/// the decoder converts them to the UTF-16 payload form used by real ETW.
#[allow(clippy::too_many_arguments)]
pub fn push_fixture_record(
    out: &mut Vec<u8>,
    kind: ObservedKind,
    version: u8,
    timestamp: Ms,
    pid: u32,
    parent_pid: u32,
    start_key: Option<u64>,
    exit_code: u32,
    image: &str,
    command_line: Option<&str>,
) {
    let command_bytes = command_line.unwrap_or_default().as_bytes();
    let payload_len = 8 + 2 + image.len() * 2 + 2 + command_bytes.len() * 2;
    let record_len = 40 + payload_len;
    out.extend_from_slice(FIXTURE_MAGIC);
    out.extend_from_slice(&(record_len as u32).to_le_bytes());
    out.push(match kind {
        ObservedKind::Start => PROCESS_START_ID as u8,
        ObservedKind::Stop => PROCESS_STOP_ID as u8,
    });
    out.push(version);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(&parent_pid.to_le_bytes());
    out.extend_from_slice(&start_key.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&exit_code.to_le_bytes());
    // Payload mirrors the real event: pid, parent/exit, then two
    // length-prefixed UTF-16 strings.
    out.extend_from_slice(&pid.to_le_bytes());
    let second = if kind == ObservedKind::Start {
        parent_pid
    } else {
        exit_code
    };
    out.extend_from_slice(&second.to_le_bytes());
    out.extend_from_slice(&((image.len() * 2) as u16).to_le_bytes());
    for unit in image.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&((command_bytes.len() * 2) as u16).to_le_bytes());
    for unit in command_line.unwrap_or_default().encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

/// Parse all records in a fixture, using the same payload decoder as live ETW.
pub fn parse_etl_fixture(bytes: &[u8], source: EvidenceKind) -> Result<Vec<ObservedEvent>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        if bytes[pos..pos + 4] != *FIXTURE_MAGIC {
            return Err(Error::InvalidInput(format!(
                "bad fixture magic at offset {pos}"
            )));
        }
        let len = u32_at(bytes, pos + 4)? as usize;
        if len < 52 || pos.saturating_add(len) > bytes.len() {
            return Err(Error::InvalidInput(format!("bad fixture record at {pos}")));
        }
        let id = bytes[pos + 8] as u16;
        let version = bytes[pos + 9];
        let timestamp = i64::from_le_bytes(
            bytes[pos + 12..pos + 20]
                .try_into()
                .map_err(|_| Error::InvalidInput("bad fixture timestamp".into()))?,
        );
        let parent_pid = u32_at(bytes, pos + 24)?;
        let key = u64::from_le_bytes(
            bytes[pos + 28..pos + 36]
                .try_into()
                .map_err(|_| Error::InvalidInput("bad fixture start key".into()))?,
        );
        let exit_code = u32_at(bytes, pos + 36)?;
        let start_key = if key == 0 { None } else { Some(key) };
        let payload = &bytes[pos + 40..pos + len];
        let record = ProcessRecord {
            id,
            version,
            timestamp,
            start_key,
            payload,
            source,
        };
        if let Some(event) = decode_process_record(&record)? {
            let mut event = event;
            event.parent_pid = parent_pid;
            if let Some(code) = event.exit_code.as_mut() {
                *code = exit_code;
            }
            out.push(event);
        }
        pos += len;
    }
    Ok(out)
}

/// Build a payload fixture for a process start (u32 pid, u32 parent,
/// length-prefixed UTF-16 image and command line).
pub fn start_payload_fixture(image: &str, command_line: Option<&str>) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1234u32.to_le_bytes());
    bytes.extend_from_slice(&4321u32.to_le_bytes());
    bytes.extend_from_slice(&((image.len() * 2) as u16).to_le_bytes());
    for unit in image.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let command = command_line.unwrap_or_default();
    bytes.extend_from_slice(&((command.len() * 2) as u16).to_le_bytes());
    for unit in command.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Build a payload fixture for a process stop (u32 pid, u32 exit code).
pub fn stop_payload_fixture(pid: u32, exit_code: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pid.to_le_bytes());
    bytes.extend_from_slice(&exit_code.to_le_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_start_payload_with_and_without_command_line() {
        let payload =
            start_payload_fixture("C:\\Windows\\System32\\cmd.exe", Some("cmd /c whoami"));
        let (pid, parent, image, command) = decode_start_payload(&payload).unwrap();
        assert_eq!(pid, 1234);
        assert_eq!(parent, 4321);
        assert_eq!(image, "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(command.as_deref(), Some("cmd /c whoami"));

        let bare = start_payload_fixture("powershell.exe", None);
        assert_eq!(decode_start_payload(&bare).unwrap().3, None);
    }

    #[test]
    fn decodes_stop_payload() {
        assert_eq!(
            decode_stop_payload(&stop_payload_fixture(7, 42)).unwrap(),
            (7, 42)
        );
    }

    #[test]
    fn malformed_payloads_are_errors_not_panics() {
        assert!(decode_start_payload(&[1, 2, 3]).is_err());
        assert!(decode_stop_payload(&[]).is_err());
        let mut odd = vec![0u8; 12];
        odd[0..2].copy_from_slice(&3u16.to_le_bytes()); // odd UnicodeString length
        assert!(read_unicode_string(&odd, &mut 0usize).is_err());
    }

    #[test]
    fn full_fixture_round_trip_preserves_start_key_and_source() {
        let mut bytes = Vec::new();
        push_fixture_record(
            &mut bytes,
            ObservedKind::Start,
            2,
            1_700_000_000_000,
            100,
            4,
            Some(0xABCD),
            0,
            "C:\\Windows\\System32\\cmd.exe",
            Some("cmd /c echo hi"),
        );
        push_fixture_record(
            &mut bytes,
            ObservedKind::Stop,
            0,
            1_700_000_003_000,
            100,
            0,
            Some(0xABCD),
            1,
            "",
            None,
        );
        let events = parse_etl_fixture(&bytes, EvidenceKind::BlackBox).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, ObservedKind::Start);
        assert_eq!(events[0].start_key, Some(0xABCD));
        assert_eq!(events[0].image_name(), "cmd.exe");
        assert_eq!(events[1].kind, ObservedKind::Stop);
        assert_eq!(events[1].exit_code, Some(1));
        assert_eq!(events[1].source, EvidenceKind::BlackBox);
    }

    #[test]
    fn unknown_ids_are_ignored() {
        let mut bytes = Vec::new();
        push_fixture_record(
            &mut bytes,
            ObservedKind::Start,
            0,
            1,
            1,
            1,
            None,
            0,
            "x.exe",
            None,
        );
        bytes[8] = 99;
        let events = parse_etl_fixture(&bytes, EvidenceKind::Etw).unwrap();
        assert!(events.is_empty());
    }
}
