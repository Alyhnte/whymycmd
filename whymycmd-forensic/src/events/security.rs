//! Security log 4688/4689 (process creation and exit).
//!
//! The Security channel renders PIDs as hexadecimal strings (`0x000005B4`);
//! guessing them as decimal silently produces the wrong process, so every PID
//! goes through [`crate::xml::parse_pid`].

use super::common::{collect_from_xmls, collect_xml, ReadOptions, ReadOutcome, TimeBudget};
use crate::xml::{parse_i64, parse_pid, EventXml};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use whymycmd_core::{Confidence, EvidenceKind, Ms, ProcEvent, StopFlag, WindowVisibility};

const IDS: [u16; 2] = [4688, 4689];

/// One 4689 exit observation. Matching is by `(pid, image, start-key)` and a
/// bounded time window, never by PID alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessExit {
    pub pid: u32,
    pub image_name: Option<String>,
    pub at: Ms,
    pub code: Option<u32>,
}

// A `ProcEvent` is intentionally kept inline: readers hand records to a single
// merge pipeline and boxing would add an allocation to every start event.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
enum SecurityRecord {
    Start(ProcEvent),
    Exit(ProcessExit),
}

/// Reader for the Security channel. `with_path` selects an offline EVTX file.
#[derive(Debug, Clone)]
pub struct SecurityLogReader {
    options: ReadOptions,
}

impl Default for SecurityLogReader {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityLogReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("Security"),
        }
    }

    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("Security", path),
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

    /// Process creations in `[from, to]`, with all truncation notes attached.
    pub fn read(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>> {
        let mut report = self.read_starts_with_report(from, to)?;
        report.mark_events();
        Ok(report.into_items())
    }

    pub fn read_starts_with_report(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcEvent>> {
        let report = self.read_records(from, to)?;
        let mut items = Vec::new();
        for record in report.items {
            if let SecurityRecord::Start(event) = record {
                items.push(event);
            }
        }
        Ok(ReadOutcome {
            items,
            notes: report.notes,
            records_seen: report.records_seen,
            truncated: report.truncated,
        })
    }

    pub fn read_exits_with_report(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcessExit>> {
        let report = self.read_records(from, to)?;
        let mut items = Vec::new();
        for record in report.items {
            if let SecurityRecord::Exit(exit) = record {
                items.push(exit);
            }
        }
        Ok(ReadOutcome {
            items,
            notes: report.notes,
            records_seen: report.records_seen,
            truncated: report.truncated,
        })
    }

    pub fn read_exits(&self, from: Ms, to: Ms) -> Result<Vec<ProcessExit>> {
        Ok(self.read_exits_with_report(from, to)?.into_items())
    }

    fn read_records(&self, from: Ms, to: Ms) -> Result<ReadOutcome<SecurityRecord>> {
        collect_xml(&self.options, from, to, &IDS, |xml| {
            parse_record(xml).map(Some)
        })
    }

    /// Parse synthetic rendered XML (tests and cross-machine fixtures).
    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<ProcEvent> {
        let report = collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            parse_record(xml).map(Some)
        });
        split_starts(report)
    }

    pub fn exits_from_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<ProcessExit> {
        let report = collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            parse_record(xml).map(Some)
        });
        ReadOutcome {
            items: report
                .items
                .into_iter()
                .filter_map(|record| match record {
                    SecurityRecord::Exit(exit) => Some(exit),
                    SecurityRecord::Start(_) => None,
                })
                .collect(),
            notes: report.notes,
            records_seen: report.records_seen,
            truncated: report.truncated,
        }
    }
}

fn split_starts(report: ReadOutcome<SecurityRecord>) -> ReadOutcome<ProcEvent> {
    ReadOutcome {
        items: report
            .items
            .into_iter()
            .filter_map(|record| match record {
                SecurityRecord::Start(event) => Some(event),
                SecurityRecord::Exit(_) => None,
            })
            .collect(),
        notes: report.notes,
        records_seen: report.records_seen,
        truncated: report.truncated,
    }
}

fn parse_record(xml: &EventXml) -> Result<SecurityRecord> {
    match xml.event_id {
        4688 => parse_4688(xml).map(SecurityRecord::Start),
        4689 => parse_4689(xml).map(SecurityRecord::Exit),
        other => Err(Error::InvalidInput(format!("unexpected event id {other}"))),
    }
}

/// Build a process-creation event from a 4688 record.
pub fn parse_4688(xml: &EventXml) -> Result<ProcEvent> {
    let pid = parse_pid(xml.get_any(&["NewProcessId", "ProcessId"]).unwrap_or(""))
        .ok_or_else(|| Error::InvalidInput("4688 has no parseable NewProcessId".into()))?;
    let image_path = xml
        .get_any(&["NewProcessName", "Image", "ProcessName"])
        .map(str::to_string);
    let image_name = image_path
        .as_deref()
        .map(|path| base_name(path).to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let start_time = xml
        .time
        .ok_or_else(|| Error::InvalidInput("4688 has no SystemTime".into()))?;
    let parent_pid = xml
        .get_any(&["CreatorProcessId", "ParentProcessId"])
        .and_then(parse_pid);
    let elevation = xml.get_any(&["TokenElevationType", "TokenElevation"]);
    let elevated = match elevation {
        Some("%%1936") => true,
        Some("%%1937" | "%%1938") => false,
        _ => false,
    };

    let mut event = ProcEvent::builder(pid, image_name, start_time)
        .image_path(image_path)
        .parent_pid(parent_pid.unwrap_or(0))
        .parent_image_name(
            xml.get_any(&["CreatorProcessName", "ParentImage"])
                .map(str::to_string),
        )
        .command_line(
            xml.get_any(&["ProcessCommandLine", "CommandLine"])
                .map(str::to_string),
        )
        .user_name(
            xml.get_any(&["SubjectUserName", "TargetUserName"])
                .map(str::to_string),
        )
        .user_sid(
            xml.get("subjectusersid")
                .map(str::to_string)
                .or_else(|| xml.user_sid.clone()),
        )
        .elevated(elevated)
        .window(WindowVisibility::Unknown)
        .build();
    event.mark("pid", EvidenceKind::SecurityLog, Confidence::High);
    event.mark("imageName", EvidenceKind::SecurityLog, Confidence::High);
    event.mark("imagePath", EvidenceKind::SecurityLog, Confidence::High);
    event.mark("startTime", EvidenceKind::SecurityLog, Confidence::High);
    event.mark("commandLine", EvidenceKind::SecurityLog, Confidence::High);
    event.mark("parentPid", EvidenceKind::SecurityLog, Confidence::High);
    event.confidence = Confidence::High;
    Ok(event)
}

/// Build an exit observation from a 4689 record.
pub fn parse_4689(xml: &EventXml) -> Result<ProcessExit> {
    let pid = parse_pid(xml.get_any(&["ProcessId", "NewProcessId"]).unwrap_or(""))
        .ok_or_else(|| Error::InvalidInput("4689 has no parseable ProcessId".into()))?;
    let at = xml
        .time
        .ok_or_else(|| Error::InvalidInput("4689 has no SystemTime".into()))?;
    let code = xml
        .get_any(&["Status", "ExitStatus", "ExitCode"])
        .and_then(|text| parse_i64(Some(text)))
        .map(|value| value as u32)
        .or_else(|| {
            xml.get_any(&["Status", "ExitStatus", "ExitCode"])
                .and_then(|text| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok())
        });
    Ok(ProcessExit {
        pid,
        image_name: xml
            .get_any(&["ProcessName", "Image"])
            .map(|path| base_name(path).to_string()),
        at,
        code,
    })
}

pub(crate) fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: &str = r#"<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4688</EventID><TimeCreated SystemTime="2025-04-01T10:11:12.500Z"/>
<EventRecordID>7</EventRecordID><Channel>Security</Channel><Security UserID="S-1-5-18"/></System>
<EventData>
<Data Name="SubjectUserSid">S-1-5-21-100</Data><Data Name="SubjectUserName">alice</Data>
<Data Name="NewProcessId">0x000005B4</Data>
<Data Name="NewProcessName">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
<Data Name="TokenElevationType">%%1937</Data>
<Data Name="CreatorProcessId">0x000002a0</Data>
<Data Name="CreatorProcessName">C:\Windows\explorer.exe</Data>
<Data Name="ProcessCommandLine">powershell -w hidden -c whoami</Data>
</EventData></Event>"#;

    const EXIT: &str = r#"<Event><System><EventID>4689</EventID>
<TimeCreated SystemTime="2025-04-01T10:11:15.000Z"/><Channel>Security</Channel></System>
<EventData><Data Name="ProcessId">0x000005B4</Data>
<Data Name="ProcessName">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
<Data Name="Status">0</Data></EventData></Event>"#;

    #[test]
    fn parses_hex_pids_and_process_fields() {
        let xml = crate::xml::parse_event_xml(START).unwrap();
        let event = parse_4688(&xml).unwrap();
        assert_eq!(event.pid, 1460);
        assert_eq!(event.parent_pid, 672);
        assert_eq!(event.image_name, "powershell.exe");
        assert_eq!(event.user_name.as_deref(), Some("alice"));
        assert_eq!(event.user_sid.as_deref(), Some("S-1-5-21-100"));
        assert!(!event.elevated);
        assert_eq!(
            event.command_line.as_deref(),
            Some("powershell -w hidden -c whoami")
        );
        assert!(event.sources.contains(EvidenceKind::SecurityLog));
        assert_eq!(
            event.evidence_for("commandLine").unwrap().confidence,
            Confidence::High
        );
    }

    #[test]
    fn parses_exit_and_rejects_missing_pid() {
        let xml = crate::xml::parse_event_xml(EXIT).unwrap();
        let exit = parse_4689(&xml).unwrap();
        assert_eq!(exit.pid, 1460);
        assert_eq!(exit.image_name.as_deref(), Some("powershell.exe"));
        assert_eq!(exit.code, Some(0));
        assert_eq!(exit.at, xml.time.unwrap());
        assert!(parse_4689(
            &crate::xml::parse_event_xml(
                "<Event><System><EventID>4689</EventID></System><EventData/></Event>"
            )
            .unwrap()
        )
        .is_err());
    }

    #[test]
    fn reader_filters_by_id_and_marks_truncation() {
        let reader = SecurityLogReader::new().with_budget(TimeBudget::with_max_records(1));
        let report = reader.read_xmls(
            &[START.to_string(), EXIT.to_string(), START.to_string()],
            0,
            i64::MAX,
        );
        assert_eq!(report.items.len(), 1);
        assert!(report.truncated);
        assert_eq!(report.notes.len(), 1);
    }
}
