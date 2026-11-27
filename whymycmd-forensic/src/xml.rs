//! Small, namespace-agnostic helpers for the XML rendered from EVTX records.
//!
//! Both the offline `evtx` crate and the live Windows Event Log API render the
//! same `<Event>` shape. We deliberately match on the local tag name so that
//! the `http://schemas.microsoft.com/win/2004/08/events/event` namespace does
//! not have to be repeated in every query.

use crate::{Error, Result};
use chrono::DateTime;
use std::collections::HashMap;
use whymycmd_core::Ms;

/// Windows FILETIME ticks (100 ns) between 1601-01-01 and the Unix epoch.
const EPOCH_DELTA_MS: i64 = 11_644_473_600_000;

/// Convert a Windows FILETIME (100 ns ticks since 1601) to Unix milliseconds.
/// Zero and implausible values map to `None` instead of a date in 1601.
pub fn filetime_to_ms(filetime: i64) -> Option<Ms> {
    if filetime <= 0 {
        return None;
    }
    let ms = filetime / 10_000;
    let unix = ms.checked_sub(EPOCH_DELTA_MS)?;
    // Anything before 1970 or past year ~5138 is not a useful forensic timestamp;
    // this rejects FILETIME sentinels such as `0x7fff_ffff_ffff_ffff`.
    const MAX_MS: i64 = 100_000_000_000_000;
    if !(0..=MAX_MS).contains(&unix) {
        None
    } else {
        Some(unix)
    }
}

/// Convert Unix milliseconds to a Windows FILETIME, saturating on overflow.
pub fn ms_to_filetime(ms: Ms) -> i64 {
    ms.saturating_add(EPOCH_DELTA_MS).saturating_mul(10_000)
}

/// Parse a `SystemTime` attribute as rendered in an EVTX record.
pub fn parse_system_time(text: &str) -> Option<Ms> {
    let parsed = DateTime::parse_from_rfc3339(text.trim()).ok()?;
    Some(parsed.timestamp_millis())
}

/// Parse the hexadecimal PIDs used by the Security log (`0x000005B4`).
///
/// Decimal digits are accepted for providers that render PIDs in base ten.
/// Anything else (including overflow) is rejected rather than guessed.
pub fn parse_pid(text: &str) -> Option<u32> {
    let value = text.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse::<u32>().ok()
    } else {
        None
    }
}

/// Parse an optional unsigned integer field.
pub fn parse_u32(text: Option<&str>) -> Option<u32> {
    text.and_then(|value| value.trim().parse::<u32>().ok())
}

/// Parse an optional 64-bit signed integer field (FILETIMEs, record ids).
pub fn parse_i64(text: Option<&str>) -> Option<i64> {
    text.and_then(|value| value.trim().parse::<i64>().ok())
}

/// Parse a `Hashes=` field of the form `SHA1=...,MD5=...,SHA256=...`.
pub fn parse_hashes(text: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(text) = text {
        for part in text.split(',') {
            if let Some((name, value)) = part.split_once('=') {
                let name = name.trim().to_ascii_uppercase();
                let value = value.trim();
                if !name.is_empty() && !value.is_empty() {
                    out.insert(name, value.to_string());
                }
            }
        }
    }
    out
}

/// A normalized view of one rendered event record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventXml {
    pub event_id: u16,
    pub time: Option<Ms>,
    pub record_id: Option<u64>,
    pub channel: String,
    pub provider: String,
    pub computer: String,
    pub user_sid: Option<String>,
    /// `EventData/Data[@Name]` values, lower-case field name as key.
    pub named: HashMap<String, String>,
    /// Unnamed `Data` values in document order (older Task Scheduler events).
    pub positional: Vec<String>,
}

impl EventXml {
    /// Look up a named field case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.named
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Look up the first field present from a list of candidate names.
    pub fn get_any(&self, names: &[&str]) -> Option<&str> {
        names.iter().find_map(|name| self.get(name))
    }

    /// Named field first, then a positional index for legacy events.
    pub fn get_or_index(&self, names: &[&str], index: usize) -> Option<&str> {
        self.get_any(names)
            .or_else(|| self.positional.get(index).map(String::as_str))
    }
}

/// Parse rendered event XML. Malformed XML is an input error, not a panic.
pub fn parse_event_xml(xml: &str) -> Result<EventXml> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|err| Error::InvalidInput(format!("malformed event XML: {err}")))?;
    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return Err(Error::InvalidInput("event XML root is not <Event>".into()));
    }
    let mut event = EventXml::default();

    for node in root.children().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "System" => {
                for child in node.children().filter(|n| n.is_element()) {
                    match child.tag_name().name() {
                        "EventID" => {
                            event.event_id = child
                                .text()
                                .and_then(|t| t.trim().parse::<u16>().ok())
                                .unwrap_or(0);
                        }
                        "TimeCreated" => {
                            event.time = child.attribute("SystemTime").and_then(parse_system_time);
                        }
                        "EventRecordID" => {
                            event.record_id =
                                child.text().and_then(|t| t.trim().parse::<u64>().ok());
                        }
                        "Channel" => {
                            event.channel = child.text().unwrap_or_default().trim().to_string();
                        }
                        "Provider" => {
                            event.provider = child
                                .attribute("Name")
                                .unwrap_or_default()
                                .trim()
                                .to_string();
                        }
                        "Computer" => {
                            event.computer = child.text().unwrap_or_default().trim().to_string();
                        }
                        "Security" => {
                            event.user_sid = child.attribute("UserID").map(str::to_string);
                        }
                        _ => {}
                    }
                }
            }
            "EventData" | "UserData" | "RenderingInfo" => collect_data(node, &mut event),
            _ => {}
        }
    }
    Ok(event)
}

fn collect_data(node: roxmltree::Node<'_, '_>, event: &mut EventXml) {
    for child in node.descendants().filter(|n| n.is_element()) {
        if child.tag_name().name() != "Data" {
            continue;
        }
        let value = child.text().unwrap_or_default().trim().to_string();
        match child.attribute("Name") {
            Some(name) if !name.is_empty() => {
                event.named.insert(name.to_ascii_lowercase(), value);
            }
            _ => event.positional.push(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVT: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f}"/>
  <EventID Qualifiers="0">1</EventID>
  <Version>5</Version>
  <TimeCreated SystemTime="2025-03-04T05:06:07.1234567Z"/>
  <EventRecordID>42</EventRecordID>
  <Execution ProcessID="4" ThreadID="8"/>
  <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
  <Computer>HOST</Computer>
  <Security UserID="S-1-5-18"/>
</System>
<EventData>
  <Data Name="ProcessId">4242</Data>
  <Data Name="Image">C:\Windows\System32\cmd.exe</Data>
  <Data Name="Hashes">SHA1=ABC,SHA256=DEF</Data>
  <Data>legacy one</Data>
  <Data>legacy two</Data>
</EventData>
</Event>"#;

    #[test]
    fn parses_named_and_positional_data() {
        let event = parse_event_xml(EVT).unwrap();
        assert_eq!(event.event_id, 1);
        assert_eq!(
            event.time,
            parse_system_time("2025-03-04T05:06:07.1234567Z")
        );
        assert_eq!(event.record_id, Some(42));
        assert_eq!(event.provider, "Microsoft-Windows-Sysmon");
        assert_eq!(event.channel, "Microsoft-Windows-Sysmon/Operational");
        assert_eq!(event.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(event.get("processid"), Some("4242"));
        assert_eq!(event.get("IMAGE"), Some("C:\\Windows\\System32\\cmd.exe"));
        assert_eq!(event.get_or_index(&["missing"], 1), Some("legacy two"));
        assert_eq!(event.positional.len(), 2);
        let hashes = parse_hashes(event.get("hashes"));
        assert_eq!(hashes.get("SHA1").map(String::as_str), Some("ABC"));
        assert_eq!(hashes.get("sha256").map(String::as_str), None);
        assert_eq!(hashes.len(), 2);
    }

    #[test]
    fn hex_pids_and_bad_input() {
        assert_eq!(parse_pid("0x000005B4"), Some(1460));
        assert_eq!(parse_pid("0X1f"), Some(31));
        assert_eq!(parse_pid("4242"), Some(4242));
        assert_eq!(parse_pid(" 42 "), Some(42));
        assert_eq!(parse_pid("0x"), None);
        assert_eq!(parse_pid("0xGG"), None);
        assert_eq!(parse_pid("0xFFFFFFFFFFFFFFFF"), None);
        assert_eq!(parse_pid("-1"), None);
    }

    #[test]
    fn filetime_round_trip_uses_unix_milliseconds() {
        let unix = 1_700_000_000_000i64;
        let ft = ms_to_filetime(unix);
        assert_eq!(filetime_to_ms(ft), Some(unix));
        assert_eq!(filetime_to_ms(0), None);
        assert_eq!(filetime_to_ms(i64::MAX), None);
    }

    #[test]
    fn rejects_non_event_xml() {
        assert!(parse_event_xml("<nope/>").is_err());
        assert!(parse_event_xml("<Event>").is_err());
    }
}
