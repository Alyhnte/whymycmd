//! PowerShell 4104 script-block logging.
//!
//! Large blocks arrive as numbered fragments sharing a `ScriptBlockId`. The
//! reader reassembles them in message order and flags incomplete sequences in
//! `ReadOutcome.notes` so the harvester can surface a partial result.

use super::common::{collect_from_xmls, collect_xml, ReadOptions, ReadOutcome, TimeBudget};
use crate::xml::parse_u32;
use crate::xml::EventXml;
use serde::{Deserialize, Serialize};
use whymycmd_core::Ms;

const IDS: [u16; 1] = [4104];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptBlock {
    pub id: String,
    pub text: String,
    pub path: Option<String>,
    pub at: Ms,
    pub messages: u32,
    pub expected_messages: u32,
    pub complete: bool,
}

#[derive(Debug, Clone)]
struct Fragment {
    id: String,
    number: u32,
    total: u32,
    text: String,
    path: Option<String>,
    at: Ms,
}

#[derive(Debug, Clone)]
pub struct PowerShellReader {
    options: ReadOptions,
}

impl Default for PowerShellReader {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerShellReader {
    pub fn new() -> Self {
        Self {
            options: ReadOptions::live("Microsoft-Windows-PowerShell/Operational"),
        }
    }

    pub fn with_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            options: ReadOptions::offline("Microsoft-Windows-PowerShell/Operational", path),
        }
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.options.budget = budget;
        self
    }

    pub fn read(&self, from: Ms, to: Ms) -> crate::Result<Vec<ScriptBlock>> {
        Ok(self.read_with_report(from, to)?.into_items())
    }

    pub fn read_with_report(&self, from: Ms, to: Ms) -> crate::Result<ReadOutcome<ScriptBlock>> {
        let report = collect_xml(&self.options, from, to, &IDS, |xml| {
            Ok(Some(parse_fragment(xml)))
        })?;
        Ok(assemble(report))
    }

    pub fn read_xmls(&self, xmls: &[String], from: Ms, to: Ms) -> ReadOutcome<ScriptBlock> {
        let report = collect_from_xmls(xmls, from, to, &IDS, &self.options.budget, |xml| {
            Ok(Some(parse_fragment(xml)))
        });
        assemble(report)
    }
}

fn parse_fragment(xml: &EventXml) -> Option<Fragment> {
    if xml.event_id != 4104 {
        return None;
    }
    let at = xml.time?;
    let id = xml.get("scriptblockid")?.to_string();
    Some(Fragment {
        id,
        number: parse_u32(xml.get("messagenumber")).unwrap_or(1),
        total: parse_u32(xml.get("messagetotal")).unwrap_or(1),
        text: xml.get("scriptblocktext").unwrap_or("").to_string(),
        path: xml.get("path").map(str::to_string),
        at,
    })
}

struct Assembly {
    id: String,
    pieces: Vec<(u32, String)>,
    path: Option<String>,
    at: Ms,
    messages: u32,
    expected: u32,
}

fn assemble(report: ReadOutcome<Option<Fragment>>) -> ReadOutcome<ScriptBlock> {
    let mut blocks: Vec<Assembly> = Vec::new();
    for item in report.items.into_iter().flatten() {
        match blocks.iter_mut().find(|block| block.id == item.id) {
            Some(block) => {
                block.pieces.push((item.number, item.text));
                block.messages = block.messages.max(item.number);
                block.expected = block.expected.max(item.total);
                block.at = block.at.max(item.at);
                if item.path.is_some() {
                    block.path = item.path;
                }
            }
            None => blocks.push(Assembly {
                id: item.id,
                pieces: vec![(item.number, item.text)],
                path: item.path,
                at: item.at,
                messages: item.number,
                expected: item.total,
            }),
        }
    }
    let mut notes = report.notes;
    let items = blocks
        .into_iter()
        .map(|mut block| {
            block.pieces.sort_by_key(|(number, _)| *number);
            let text = block
                .pieces
                .into_iter()
                .map(|(_, text)| text)
                .collect::<Vec<_>>()
                .join("\n");
            let complete = block.messages >= block.expected;
            if !complete && !notes.iter().any(|note| note.contains(&block.id)) {
                notes.push(format!(
                    "script block {} incomplete: {}/{} messages",
                    block.id, block.messages, block.expected
                ));
            }
            ScriptBlock {
                id: block.id,
                text,
                path: block.path,
                at: block.at,
                messages: block.messages,
                expected_messages: block.expected,
                complete,
            }
        })
        .collect();
    ReadOutcome {
        items,
        notes,
        records_seen: report.records_seen,
        truncated: report.truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(id: &str, number: u32, total: u32, text: &str) -> String {
        format!(
            r#"<Event><System><EventID>4104</EventID><TimeCreated SystemTime="2025-07-01T00:00:{number:02}Z"/></System>
<EventData><Data Name="ScriptBlockId">{id}</Data><Data Name="MessageNumber">{number}</Data>
<Data Name="MessageTotal">{total}</Data><Data Name="ScriptBlockText">{text}</Data>
<Data Name="Path">C:\temp\a.ps1</Data></EventData></Event>"#
        )
    }

    #[test]
    fn reassembles_fragments_in_message_order() {
        let reader = PowerShellReader::new();
        let xmls = vec![
            fragment("block-1", 2, 2, "Write-Output two"),
            fragment("block-1", 1, 2, "Write-Output one"),
        ];
        let report = reader.read_xmls(&xmls, 0, i64::MAX);
        assert_eq!(report.items.len(), 1);
        let block = &report.items[0];
        assert_eq!(block.text, "Write-Output one\nWrite-Output two");
        assert!(block.complete);
        assert!(report.notes.is_empty());
    }

    #[test]
    fn incomplete_block_is_reported() {
        let reader = PowerShellReader::new();
        let xmls = vec![fragment("block-2", 1, 3, "part")];
        let report = reader.read_xmls(&xmls, 0, i64::MAX);
        assert!(!report.items[0].complete);
        assert!(report.notes.iter().any(|note| note.contains("block-2")));
    }
}
