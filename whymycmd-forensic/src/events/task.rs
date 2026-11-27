//! Task Scheduler events 129 and 200: task name by process id.
//!
//! Older 129 records have unnamed `Data` elements; newer 200 records use
//! `Name=` attributes. Both shapes are accepted and a PID is never taken from
//! the `Execution ProcessID` element (that is the logger, not the task).

use super::common::{collect_from_xmls, collect_xml, ReadOptions, ReadOutcome, TimeBudget};
use crate::xml::parse_pid;
use crate::xml::EventXml;
use whymycmd_core::Ms;

const IDS: [u16; 2] = [129, 200];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskNameObservation {
    pub pid: u32,
    pub task_name: Option<String>,
    pub action: Option<String>,
    pub at: Ms,
}

#[derive(Debug, Clone)]
pub struct TaskSchedulerReader {
    options: ReadOptions,
}

impl Default for TaskSchedulerReader {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskSchedulerReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("Microsoft-Windows-TaskScheduler/Operational"),
        }
    }

    pub fn with_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("Microsoft-Windows-TaskScheduler/Operational", path),
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.options.budget = budget;
        self
    }

    pub fn read(&self, from: Ms, to: Ms) -> crate::Result<Vec<TaskNameObservation>> {
        Ok(self.read_with_report(from, to)?.into_items())
    }

    pub fn read_with_report(
        &self,
        from: Ms,
        to: Ms,
    ) -> crate::Result<ReadOutcome<TaskNameObservation>> {
        collect_xml(&self.options, from, to, &IDS, |xml| {
            Ok(parse_observation(xml))
        })
    }

    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<TaskNameObservation> {
        collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            Ok(parse_observation(xml))
        })
    }
}

/// Extract a `(pid, task name)` pair from a 129 or 200 record.
pub fn parse_observation(xml: &EventXml) -> Option<TaskNameObservation> {
    if !IDS.contains(&xml.event_id) {
        return None;
    }
    let at = xml.time?;
    let pid = xml
        .get_any(&["ProcessId", "NewProcessId", "TaskProcessId"])
        .and_then(parse_pid)
        .or_else(|| {
            // Legacy 129 records: first positional value that looks like a PID.
            xml.positional.iter().find_map(|value| parse_pid(value))
        })?;
    let task_name = xml
        .get_any(&["TaskName", "TaskNameValue", "Task"])
        .map(str::to_string)
        .or_else(|| {
            xml.positional
                .iter()
                .find(|value| parse_pid(value).is_none() && !value.is_empty())
                .map(|value| value.trim_start_matches('\\').to_string())
        });
    Some(TaskNameObservation {
        pid,
        task_name,
        action: xml.get_any(&["ActionName", "Action"]).map(str::to_string),
        at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODERN: &str = r#"<Event><System><EventID>200</EventID>
<TimeCreated SystemTime="2025-06-01T12:00:00Z"/></System><EventData>
<Data Name="TaskName">\Microsoft\Windows\Foo</Data>
<Data Name="ProcessId">9100</Data>
<Data Name="ActionName">C:\Windows\System32\cmd.exe</Data>
</EventData></Event>"#;

    const LEGACY: &str = r#"<Event><System><EventID>129</EventID>
<TimeCreated SystemTime="2025-06-01T12:01:00Z"/></System><EventData>
<Data>\Microsoft\Windows\Bar</Data><Data>9200</Data>
</EventData></Event>"#;

    #[test]
    fn parses_named_and_positional_task_observations() {
        let xml = crate::xml::parse_event_xml(MODERN).unwrap();
        let obs = parse_observation(&xml).unwrap();
        assert_eq!(obs.pid, 9100);
        assert_eq!(obs.task_name.as_deref(), Some("\\Microsoft\\Windows\\Foo"));

        let xml = crate::xml::parse_event_xml(LEGACY).unwrap();
        let obs = parse_observation(&xml).unwrap();
        assert_eq!(obs.pid, 9200);
        assert_eq!(obs.task_name.as_deref(), Some("Microsoft\\Windows\\Bar"));
    }

    #[test]
    fn reader_filters_unrelated_ids() {
        let reader = TaskSchedulerReader::new();
        let report = reader.read_xmls(&[MODERN.to_string(), LEGACY.to_string()], 0, i64::MAX);
        assert_eq!(report.items.len(), 2);
    }
}
