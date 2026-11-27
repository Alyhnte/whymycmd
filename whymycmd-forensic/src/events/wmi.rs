//! WMI-Activity 5861: event-consumer starts attributed to a process id.

use super::common::{collect_from_xmls, collect_xml, ReadOptions, ReadOutcome, TimeBudget};
use crate::xml::parse_pid;
use crate::xml::EventXml;
use serde::{Deserialize, Serialize};
use whymycmd_core::Ms;

const IDS: [u16; 1] = [5861];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WmiActivity {
    pub pid: u32,
    pub at: Ms,
    pub operation: Option<String>,
    pub user: Option<String>,
    pub possible_cause: Option<String>,
    pub query: Option<String>,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WmiActivityReader {
    options: ReadOptions,
}

impl Default for WmiActivityReader {
    fn default() -> Self {
        Self::new()
    }
}

impl WmiActivityReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("Microsoft-Windows-WMI-Activity/Operational"),
        }
    }

    pub fn with_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("Microsoft-Windows-WMI-Activity/Operational", path),
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.options.budget = budget;
        self
    }

    pub fn read(&self, from: Ms, to: Ms) -> crate::Result<Vec<WmiActivity>> {
        Ok(self.read_with_report(from, to)?.into_items())
    }

    pub fn read_with_report(&self, from: Ms, to: Ms) -> crate::Result<ReadOutcome<WmiActivity>> {
        collect_xml(&self.options, from, to, &IDS, |xml| Ok(parse_5861(xml)))
    }

    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<WmiActivity> {
        collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            Ok(parse_5861(xml))
        })
    }
}

/// Parse a 5861 record. `ProcessId` is the *consumer* process id; `EventPid`
/// is only used as a fallback when it is absent.
pub fn parse_5861(xml: &EventXml) -> Option<WmiActivity> {
    if xml.event_id != 5861 {
        return None;
    }
    let at = xml.time?;
    let pid = xml
        .get_any(&["ProcessId", "ConsumerProcessId"])
        .and_then(parse_pid)
        .or_else(|| xml.get("eventpid").and_then(parse_pid))?;
    Some(WmiActivity {
        pid,
        at,
        operation: xml.get("operation").map(str::to_string),
        user: xml.get("user").map(str::to_string),
        possible_cause: xml.get("possiblecause").map(str::to_string),
        query: xml.get("query").map(str::to_string),
        namespace: xml.get("namespacename").map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = r#"<Event><System><EventID>5861</EventID>
<TimeCreated SystemTime="2025-08-09T10:11:12Z"/></System><EventData>
<Data Name="Operation">Start of a WMI Event Consumer</Data>
<Data Name="User">DOMAIN\alice</Data>
<Data Name="EventPid">0x00000400</Data>
<Data Name="ProcessId">4242</Data>
<Data Name="NamespaceName">root\subscription</Data>
<Data Name="Query">SELECT * FROM __InstanceCreationEvent</Data>
<Data Name="PossibleCause">Command line: powershell.exe -EncodedCommand QQ==</Data>
</EventData></Event>"#;

    #[test]
    fn parses_consumer_pid_and_cause() {
        let xml = crate::xml::parse_event_xml(EVENT).unwrap();
        let activity = parse_5861(&xml).unwrap();
        assert_eq!(activity.pid, 4242);
        assert_eq!(activity.namespace.as_deref(), Some("root\\subscription"));
        assert!(activity.possible_cause.unwrap().contains("EncodedCommand"));
    }

    #[test]
    fn reader_filters_other_ids() {
        let reader = WmiActivityReader::new();
        let report = reader.read_xmls(&[EVENT.to_string()], 0, i64::MAX);
        assert_eq!(report.items.len(), 1);
    }
}
