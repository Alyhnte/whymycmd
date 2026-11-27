//! Sysmon events 1, 3, 11 and 22: process creation, network and DNS.
//!
//! Hashes are taken from the `Hashes=` field, parent command lines from
//! `ParentCommandLine`, and integrity from `IntegrityLevel`. A stable 64-bit
//! join key is derived from `ProcessGuid` so that PID reuse does not collapse
//! two different processes into one event.

use super::common::{
    collect_from_xmls, collect_xml, explicit_hidden_window, ReadOptions, ReadOutcome, TimeBudget,
};
use super::security::base_name;
use crate::xml::{parse_hashes, parse_pid, parse_u32, EventXml};
use crate::{Error, Result};
use std::path::PathBuf;
use whymycmd_core::{
    Confidence, EvidenceKind, Ms, NetworkTouch, ProcEvent, StopFlag, WindowVisibility,
};

const IDS: [u16; 4] = [1, 3, 11, 22];

/// A network observation still carrying its owning PID for later attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkObservation {
    pub pid: u32,
    pub image_name: Option<String>,
    pub touch: NetworkTouch,
}

// Kept inline for the same reason as `SecurityRecord`: one allocation less per event.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
enum SysmonRecord {
    Start(ProcEvent),
    Network(NetworkObservation),
}

/// Reader for the Sysmon operational channel (or an offline copy of it).
#[derive(Debug, Clone)]
pub struct SysmonReader {
    options: ReadOptions,
}

impl Default for SysmonReader {
    fn default() -> Self {
        Self::new()
    }
}

impl SysmonReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("Microsoft-Windows-Sysmon/Operational"),
        }
    }

    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("Microsoft-Windows-Sysmon/Operational", path),
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.options.budget = budget;
        self
    }

    pub fn with_stop(mut self, stop: StopFlag) -> Self {
        self.options.stop = Some(stop);
        self
    }

    pub fn read(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>> {
        let mut report = self.read_starts_with_report(from, to)?;
        report.mark_events();
        Ok(report.into_items())
    }

    fn records(&self, from: Ms, to: Ms) -> Result<ReadOutcome<SysmonRecord>> {
        collect_xml(&self.options, from, to, &IDS, |xml| {
            parse_record(xml).map(Some)
        })
    }

    pub fn read_starts_with_report(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcEvent>> {
        Ok(split_starts(self.records(from, to)?))
    }

    pub fn read_network_with_report(
        &self,
        from: Ms,
        to: Ms,
    ) -> Result<ReadOutcome<NetworkObservation>> {
        Ok(split_network(self.records(from, to)?))
    }

    /// Convenience used by `ExecutionHarvester::network_touches`.
    pub fn read_network(&self, from: Ms, to: Ms) -> Result<Vec<NetworkTouch>> {
        Ok(self
            .read_network_with_report(from, to)?
            .into_items()
            .into_iter()
            .map(|item| item.touch)
            .collect())
    }

    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<ProcEvent> {
        let report = collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            parse_record(xml).map(Some)
        });
        split_starts(report)
    }

    pub fn read_network_xmls(
        &self,
        xmls: &[String],
        from: Ms,
        to: Ms,
    ) -> ReadOutcome<NetworkObservation> {
        let report = collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            parse_record(xml).map(Some)
        });
        split_network(report)
    }
}

fn split_starts(report: ReadOutcome<SysmonRecord>) -> ReadOutcome<ProcEvent> {
    let items = report
        .items
        .into_iter()
        .filter_map(|record| match record {
            SysmonRecord::Start(event) => Some(event),
            SysmonRecord::Network(_) => None,
        })
        .collect();
    ReadOutcome {
        items,
        notes: report.notes,
        records_seen: report.records_seen,
        truncated: report.truncated,
    }
}

fn split_network(report: ReadOutcome<SysmonRecord>) -> ReadOutcome<NetworkObservation> {
    let items = report
        .items
        .into_iter()
        .filter_map(|record| match record {
            SysmonRecord::Network(obs) => Some(obs),
            SysmonRecord::Start(_) => None,
        })
        .collect();
    ReadOutcome {
        items,
        notes: report.notes,
        records_seen: report.records_seen,
        truncated: report.truncated,
    }
}

fn parse_record(xml: &EventXml) -> Result<SysmonRecord> {
    match xml.event_id {
        1 => parse_1(xml).map(SysmonRecord::Start),
        3 | 11 | 22 => parse_network(xml, xml.event_id).map(SysmonRecord::Network),
        other => Err(Error::InvalidInput(format!("unexpected Sysmon id {other}"))),
    }
}

/// Derive a reproducible join key from a Sysmon `ProcessGuid`.
/// FNV-1a is used only for identity comparison, never for cryptography.
pub fn guid_join_key(guid: &str) -> Option<u64> {
    let normalized = guid.trim().trim_matches('{').trim_matches('}');
    if normalized.is_empty() {
        return None;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in normalized.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Some(hash)
}

/// Parse Sysmon event 1 into a process-creation event.
pub fn parse_1(xml: &EventXml) -> Result<ProcEvent> {
    let pid = parse_pid(xml.get("processid").unwrap_or(""))
        .ok_or_else(|| Error::InvalidInput("Sysmon 1 has no parseable ProcessId".into()))?;
    let at = xml
        .time
        .ok_or_else(|| Error::InvalidInput("Sysmon 1 has no SystemTime".into()))?;
    let image_path = xml.get("image").map(str::to_string);
    let command_line = xml.get("commandline").map(str::to_string);
    let integrity = xml
        .get("integritylevel")
        .map(|value| value.trim_start_matches("S-1-16-").to_string());
    let hashes = parse_hashes(xml.get("hashes"));
    let sha256 = hashes.get("SHA256").cloned();
    let start_key = xml.get("processguid").and_then(guid_join_key);
    let elevated = integrity
        .as_deref()
        .map(|level| {
            matches!(
                level.to_ascii_lowercase().as_str(),
                "high" | "system" | "12288"
            )
        })
        .unwrap_or(false);
    let window = if explicit_hidden_window(command_line.as_deref()) {
        WindowVisibility::Hidden
    } else {
        WindowVisibility::Unknown
    };

    let mut event = ProcEvent::builder(
        pid,
        base_name(image_path.as_deref().unwrap_or("unknown")),
        at,
    )
    .parent_pid(parse_pid(xml.get("parentprocessid").unwrap_or("")).unwrap_or(0))
    .parent_image_name(xml.get("parentimage").map(str::to_string))
    .parent_command_line(xml.get("parentcommandline").map(str::to_string))
    .image_path(image_path)
    .command_line(command_line)
    .integrity(integrity)
    .user_name(xml.get("user").map(str::to_string))
    .start_key(start_key)
    .elevated(elevated)
    .window(window)
    .sha256(sha256)
    .confidence(Confidence::Certain)
    .build();
    event.mark("pid", EvidenceKind::Sysmon, Confidence::Certain);
    event.mark("imageName", EvidenceKind::Sysmon, Confidence::Certain);
    event.mark("imagePath", EvidenceKind::Sysmon, Confidence::Certain);
    event.mark("startTime", EvidenceKind::Sysmon, Confidence::Certain);
    event.mark("parentPid", EvidenceKind::Sysmon, Confidence::High);
    event.mark("parentCommandLine", EvidenceKind::Sysmon, Confidence::High);
    event.mark("commandLine", EvidenceKind::Sysmon, Confidence::Certain);
    event.mark("integrity", EvidenceKind::Sysmon, Confidence::High);
    event.mark("sha256", EvidenceKind::Sysmon, Confidence::Certain);
    if window == WindowVisibility::Hidden {
        event.mark("window", EvidenceKind::Sysmon, Confidence::High);
    }
    Ok(event)
}

/// Parse Sysmon network (3/11) and DNS (22) observations.
pub fn parse_network(xml: &EventXml, id: u16) -> Result<NetworkObservation> {
    let pid = parse_pid(xml.get("processid").unwrap_or(""))
        .ok_or_else(|| Error::InvalidInput("network event has no parseable ProcessId".into()))?;
    let at = xml
        .time
        .ok_or_else(|| Error::InvalidInput("network event has no SystemTime".into()))?;
    let image_name = xml.get("image").map(|path| base_name(path).to_string());
    let (protocol, destination, resolved) = match id {
        3 | 11 => {
            let protocol = xml.get("protocol").unwrap_or("ip").to_ascii_lowercase();
            let direction = match xml.get("initiated") {
                Some("true") | Some("1") => "out",
                Some("false") | Some("0") => "in",
                _ => "unknown",
            };
            let address = xml
                .get("destinationip")
                .or_else(|| xml.get("queryname"))
                .unwrap_or("");
            let port = parse_u32(xml.get("destinationport"));
            let destination = match port {
                Some(port) if !address.is_empty() => format!("{address}:{port}"),
                _ => address.to_string(),
            };
            let host = xml
                .get("destinationhostname")
                .or_else(|| xml.get("queryresults"))
                .map(str::to_string);
            (format!("{protocol}/{direction}"), destination, host)
        }
        22 => (
            "dns".to_string(),
            xml.get("queryname").unwrap_or("").to_string(),
            xml.get("queryresults").map(str::to_string),
        ),
        other => return Err(Error::InvalidInput(format!("not a network event: {other}"))),
    };
    Ok(NetworkObservation {
        pid,
        image_name,
        touch: NetworkTouch {
            protocol,
            destination,
            resolved,
            at,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROCESS: &str = r#"<Event><System><EventID>1</EventID>
<TimeCreated SystemTime="2025-05-06T07:08:09.500Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
<EventData>
<Data Name="ProcessGuid">{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}</Data>
<Data Name="ProcessId">4242</Data>
<Data Name="Image">C:\Windows\System32\cmd.exe</Data>
<Data Name="CommandLine">cmd.exe /c powershell -w hidden -enc QQ==</Data>
<Data Name="ParentProcessId">672</Data>
<Data Name="ParentImage">C:\Windows\explorer.exe</Data>
<Data Name="ParentCommandLine">C:\Windows\explorer.exe</Data>
<Data Name="User">S-1-5-21-100</Data>
<Data Name="IntegrityLevel">High</Data>
<Data Name="Hashes">SHA1=1111,MD5=2222,SHA256=ABCD</Data>
</EventData></Event>"#;

    const NETWORK: &str = r#"<Event><System><EventID>3</EventID>
<TimeCreated SystemTime="2025-05-06T07:08:10.000Z"/></System><EventData>
<Data Name="ProcessId">4242</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data>
<Data Name="Protocol">tcp</Data><Data Name="Initiated">true</Data>
<Data Name="SourceIp">10.0.0.1</Data><Data Name="SourcePort">1234</Data>
<Data Name="DestinationIp">8.8.8.8</Data><Data Name="DestinationPort">443</Data>
<Data Name="DestinationHostname">dns.google</Data></EventData></Event>"#;

    const DNS: &str = r#"<Event><System><EventID>22</EventID>
<TimeCreated SystemTime="2025-05-06T07:08:11.000Z"/></System><EventData>
<Data Name="ProcessId">4242</Data><Data Name="QueryName">example.com</Data>
<Data Name="QueryType">1</Data><Data Name="QueryResults">93.184.216.34</Data></EventData></Event>"#;

    #[test]
    fn parses_process_hash_parent_and_integrity() {
        let xml = crate::xml::parse_event_xml(PROCESS).unwrap();
        let event = parse_1(&xml).unwrap();
        assert_eq!(event.pid, 4242);
        assert_eq!(event.parent_pid, 672);
        assert_eq!(event.sha256.as_deref(), Some("ABCD"));
        assert_eq!(event.integrity.as_deref(), Some("High"));
        assert!(event.elevated);
        assert_eq!(event.window, WindowVisibility::Hidden);
        assert_eq!(
            event.parent_command_line.as_deref(),
            Some("C:\\Windows\\explorer.exe")
        );
        assert!(event.start_key.is_some());
        assert_eq!(
            event.evidence_for("sha256").unwrap().confidence,
            Confidence::Certain
        );
    }

    #[test]
    fn parses_network_and_dns() {
        let xml = crate::xml::parse_event_xml(NETWORK).unwrap();
        let obs = parse_network(&xml, 3).unwrap();
        assert_eq!(obs.pid, 4242);
        assert_eq!(obs.touch.destination, "8.8.8.8:443");
        assert_eq!(obs.touch.protocol, "tcp/out");
        assert_eq!(obs.touch.resolved.as_deref(), Some("dns.google"));

        let xml = crate::xml::parse_event_xml(DNS).unwrap();
        let obs = parse_network(&xml, 22).unwrap();
        assert_eq!(obs.touch.protocol, "dns");
        assert_eq!(obs.touch.destination, "example.com");
        assert_eq!(obs.touch.resolved.as_deref(), Some("93.184.216.34"));
    }

    #[test]
    fn reader_separates_start_and_network_records() {
        let reader = SysmonReader::new();
        let texts = vec![PROCESS.to_string(), NETWORK.to_string(), DNS.to_string()];
        let starts = reader.read_xmls(&texts, 0, i64::MAX);
        assert_eq!(starts.items.len(), 1);
        let network = reader.read_network_xmls(&texts, 0, i64::MAX);
        assert_eq!(network.items.len(), 2);
        assert!(network.items.iter().all(|obs| obs.pid == 4242));
    }

    #[test]
    fn join_key_is_stable_and_discriminates() {
        assert_eq!(
            guid_join_key("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"),
            guid_join_key("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        assert_ne!(guid_join_key("a"), guid_join_key("b"));
        assert_eq!(guid_join_key(""), None);
    }
}
