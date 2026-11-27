//! Versioned JSON-lines framing for the watchdog pipe.
//!
//! Every frame is one line of UTF-8 JSON with a mandatory `schemaVersion`
//! field. Frames are bounded in size and checked for a supported version before
//! anything touches the application layer, so a malformed or hostile client
//! cannot allocate unbounded memory or smuggle an unknown schema past a
//! subscriber.

use std::io::{BufRead, ErrorKind, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use whymycmd_core::{Error, Result};

/// Schema spoken by this build. Bump deliberately and update [`VersionPolicy`].
pub const SCHEMA_VERSION: u32 = 1;

/// Hard ceiling for a single frame, including the newline.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Range of schema versions this build accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionPolicy {
    pub min: u32,
    pub max: u32,
}

impl Default for VersionPolicy {
    fn default() -> Self {
        Self {
            min: SCHEMA_VERSION,
            max: SCHEMA_VERSION,
        }
    }
}

/// Pure result of comparing a frame version with a [`VersionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionOutcome {
    Compatible,
    TooOld,
    TooNew,
}

impl VersionPolicy {
    pub fn classify(&self, version: u32) -> VersionOutcome {
        if version < self.min {
            VersionOutcome::TooOld
        } else if version > self.max {
            VersionOutcome::TooNew
        } else {
            VersionOutcome::Compatible
        }
    }

    /// Reject version skew with a clear configuration error.
    pub fn check(&self, version: u32) -> Result<()> {
        match self.classify(version) {
            VersionOutcome::Compatible => Ok(()),
            VersionOutcome::TooOld => Err(Error::Config(format!(
                "pipe frame schemaVersion {version} is older than supported range {}..={}",
                self.min, self.max
            ))),
            VersionOutcome::TooNew => Err(Error::Config(format!(
                "pipe frame schemaVersion {version} is newer than supported range {}..={}",
                self.min, self.max
            ))),
        }
    }
}

/// A framed message. `payload` defaults to `null` so a bare version-only frame
/// is still a valid handshake/heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope<T> {
    pub schema_version: u32,
    #[serde(default)]
    pub payload: T,
}

impl<T> Envelope<T> {
    /// Build an envelope using this build's schema version.
    pub fn new(payload: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            payload,
        }
    }
}

/// Serialize one newline-terminated frame without performing I/O.
pub fn encode_frame<T: Serialize>(envelope: &Envelope<T>) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(envelope)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Write one frame. The writer is flushed so subscribers see complete lines.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, envelope: &Envelope<T>) -> Result<()> {
    let bytes = encode_frame(envelope)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Write one frame, refusing to emit a line larger than `max_bytes`.
pub fn write_frame_bounded<W: Write, T: Serialize>(
    writer: &mut W,
    envelope: &Envelope<T>,
    max_bytes: usize,
) -> Result<()> {
    let bytes = encode_frame(envelope)?;
    if bytes.len() > max_bytes {
        return Err(Error::InvalidInput(format!(
            "frame is {} bytes, limit is {max_bytes}",
            bytes.len()
        )));
    }
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Read one frame with the default schema policy and size limit.
pub fn read_frame<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Envelope<Value>> {
    read_frame_with_policy(reader, max_bytes, &VersionPolicy::default())
}

/// Read one bounded frame, validating JSON shape and schema version.
///
/// Reading is incremental and leaves any bytes belonging to the next frame in
/// the `BufRead` buffer: a client that never sends a newline cannot make the
/// server allocate more than `max_bytes + 1` bytes.
pub fn read_frame_with_policy<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    policy: &VersionPolicy,
) -> Result<Envelope<Value>> {
    let mut line = Vec::with_capacity(256);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Err(Error::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "pipe closed before a frame was received",
                )));
            }
            return decode_line(&line, policy);
        }
        if let Some(index) = available.iter().position(|&byte| byte == b'\n') {
            if line.len() + index > max_bytes {
                return Err(Error::InvalidInput(format!(
                    "pipe frame exceeds {max_bytes} bytes"
                )));
            }
            line.extend_from_slice(&available[..index]);
            reader.consume(index + 1);
            return decode_line(&line, policy);
        }
        if line.len() + available.len() > max_bytes {
            return Err(Error::InvalidInput(format!(
                "pipe frame exceeds {max_bytes} bytes"
            )));
        }
        line.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn decode_line(line: &[u8], policy: &VersionPolicy) -> Result<Envelope<Value>> {
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    if trimmed.is_empty() {
        return Err(Error::InvalidInput("empty pipe frame".into()));
    }
    if trimmed.contains(&0) {
        return Err(Error::InvalidInput("pipe frame contains a NUL byte".into()));
    }
    let value: Value = serde_json::from_slice(trimmed)?;
    let version = value
        .as_object()
        .and_then(|object| object.get("schemaVersion"))
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::InvalidInput("pipe frame lacks a numeric schemaVersion".into()))?;
    if version > u32::MAX as u64 {
        return Err(Error::Config(format!(
            "pipe frame schemaVersion {version} is out of range"
        )));
    }
    policy.check(version as u32)?;
    Ok(serde_json::from_value(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_frame_has_camel_case_version_field() {
        let envelope = Envelope::new(serde_json::json!({ "pid": 42 }));
        let bytes = encode_frame(&envelope).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("\"schemaVersion\":1"), "{text}");
        assert!(text.ends_with('\n'));
        let decoded = read_frame(&mut Cursor::new(bytes), DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn write_and_read_multiple_frames_from_one_stream() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &Envelope::new(serde_json::json!(1))).unwrap();
        write_frame(&mut buffer, &Envelope::new(serde_json::json!(2))).unwrap();
        let mut cursor = Cursor::new(buffer);
        assert_eq!(
            read_frame(&mut cursor, DEFAULT_MAX_FRAME_BYTES)
                .unwrap()
                .payload,
            serde_json::json!(1)
        );
        assert_eq!(
            read_frame(&mut cursor, DEFAULT_MAX_FRAME_BYTES)
                .unwrap()
                .payload,
            serde_json::json!(2)
        );
        assert!(read_frame(&mut cursor, DEFAULT_MAX_FRAME_BYTES).is_err());
    }

    #[test]
    fn version_only_frame_defaults_to_null_payload() {
        let frame = br#"{"schemaVersion":1}"#;
        let decoded = read_frame(&mut Cursor::new(frame), DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert_eq!(decoded.schema_version, SCHEMA_VERSION);
        assert_eq!(decoded.payload, Value::Null);
    }

    #[test]
    fn malformed_frames_are_rejected() {
        for raw in [
            &b"\n"[..],
            &b"not json\n"[..],
            &b"[]\n"[..],
            &b"{}\n"[..],
            &b"{\"schemaVersion\":\"1\"}\n"[..],
            &b"{\"schemaVersion\":1}\0\n"[..],
        ] {
            assert!(
                read_frame(&mut Cursor::new(raw), DEFAULT_MAX_FRAME_BYTES).is_err(),
                "accepted malformed frame: {raw:?}"
            );
        }
    }

    #[test]
    fn oversized_frames_are_rejected_without_buffering_forever() {
        let raw: Vec<u8> = b"{\"schemaVersion\":1,\"payload\":\""
            .iter()
            .copied()
            .chain(std::iter::repeat_n(b'x', 600))
            .chain(b"\"}\n".iter().copied())
            .collect();
        assert!(read_frame(&mut Cursor::new(raw.clone()), 128).is_err());
        assert!(read_frame(&mut Cursor::new(raw), 4096).is_ok());

        let never_ends = vec![b'x'; 4096];
        assert!(read_frame(&mut Cursor::new(never_ends), 64).is_err());
    }

    #[test]
    fn version_skew_is_detected_and_explained() {
        let policy = VersionPolicy::default();
        assert_eq!(policy.classify(1), VersionOutcome::Compatible);
        assert_eq!(policy.classify(0), VersionOutcome::TooOld);
        assert_eq!(policy.classify(2), VersionOutcome::TooNew);
        assert!(policy.check(1).is_ok());
        assert!(policy.check(0).unwrap_err().to_string().contains("older"));
        assert!(policy.check(9).unwrap_err().to_string().contains("newer"));

        let raw = br#"{"schemaVersion":99,"payload":{}}"#;
        assert!(read_frame(&mut Cursor::new(raw), DEFAULT_MAX_FRAME_BYTES).is_err());
    }

    #[test]
    fn bounded_writer_refuses_oversized_frame() {
        let mut buffer = Vec::new();
        let envelope = Envelope::new(serde_json::json!({ "data": "abcdefgh" }));
        assert!(write_frame_bounded(&mut buffer, &envelope, 8).is_err());
        assert!(buffer.is_empty());
        assert!(write_frame_bounded(&mut buffer, &envelope, 256).is_ok());
    }
}
