//! Deterministic, offline exporters for process events.
//!
//! # Versioned JSON envelope
//!
//! Every JSON-producing format carries a top-level `schemaVersion: 1`
//! marker (JSONL puts it on each line, because the format is line-delimited):
//!
//! ```text
//! JSONL    {"schemaVersion":1,"event":{ ...camelCase ProcEvent... }}
//! ECS      {"@timestamp":"...","schemaVersion":1,"event":{...},"process":{...},
//!           "user":{...},"whymycmd":{...}}   (one ECS document per line)
//! JSON-LD  {"@context":{...},"schemaVersion":1,"@graph":[
//!            {"@type":"ProcessEvent","@id":"urn:whymycmd:event:...","event":{...}}]}
//! ```
//!
//! `whymycmd` is a custom ECS namespace holding whymycmd-specific evidence.
//! The JSON-LD context uses the reserved `.invalid` domain purely as an
//! identifier: nothing is ever fetched, and the crate makes no network calls.

use std::io::Write;

use serde::Serialize;
use serde_json::{json, Map, Value};

use whymycmd_core::{Error, ExportFormat, Ms, ProcEvent, Result};

/// Version of every JSON envelope emitted by this module.
pub const JSON_SCHEMA_VERSION: u32 = 1;

const CSV_HEADER: &[&str] = &[
    "id",
    "pid",
    "parentPid",
    "startKey",
    "startTime",
    "exitTime",
    "exitCode",
    "imageName",
    "imagePath",
    "commandLine",
    "workingDir",
    "userName",
    "userSid",
    "sessionId",
    "elevated",
    "integrity",
    "parentImageName",
    "parentCommandLine",
    "window",
    "signatureStatus",
    "signaturePublisher",
    "signatureThumbprint",
    "sources",
    "confidence",
    "attributionKind",
    "attributionName",
    "attributionLocation",
    "attributionConfidence",
    "attributionFoundVia",
    "sentenceKey",
    "riskScore",
    "riskVerdict",
    "riskFactors",
    "chain",
    "decodedTraits",
    "sha256",
    "network",
    "history",
    "evidence",
    "partial",
];

fn put(map: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    map.insert(key.to_string(), value.into());
}

fn put_opt<T: Into<Value>>(map: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(value) = value {
        map.insert(key.to_string(), value.into());
    }
}

fn value_of<T: Serialize>(value: &T) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

/// Write `events` in one of the six supported formats.
pub fn export<W: Write>(events: &[ProcEvent], format: ExportFormat, mut writer: W) -> Result<()> {
    match format {
        ExportFormat::Csv => export_csv(events, &mut writer),
        ExportFormat::Jsonl => export_jsonl(events, &mut writer),
        ExportFormat::Report => export_report(events, &mut writer),
        ExportFormat::Markdown => export_markdown(events, &mut writer),
        ExportFormat::Ecs => export_ecs(events, &mut writer),
        ExportFormat::JsonLd => export_jsonld(events, &mut writer),
    }
}

/// Convenience wrapper returning the exported bytes as UTF-8 text.
pub fn export_to_string(events: &[ProcEvent], format: ExportFormat) -> Result<String> {
    let mut buffer = Vec::new();
    export(events, format, &mut buffer)?;
    String::from_utf8(buffer)
        .map_err(|err| Error::InvalidInput(format!("export is not UTF-8: {err}")))
}

fn export_csv<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    writer.write_all(
        CSV_HEADER
            .iter()
            .map(|name| csv_cell(name))
            .collect::<Vec<_>>()
            .join(",")
            .as_bytes(),
    )?;
    writer.write_all(b"\n")?;
    for event in events {
        let row: Vec<String> = CSV_HEADER
            .iter()
            .map(|header| csv_cell(&csv_field(event, header)))
            .collect();
        writer.write_all(row.join(",").as_bytes())?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

/// Prefix spreadsheet-formula carriers with an apostrophe. Leading whitespace
/// is ignored when deciding, but retained in the output cell.
fn guard_formula(value: &str) -> String {
    let dangerous = value
        .chars()
        .find(|ch| !ch.is_whitespace())
        .map(|ch| matches!(ch, '=' | '+' | '-' | '@'))
        .unwrap_or(false)
        || value.starts_with('\t')
        || value.starts_with('\r');
    if dangerous {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn csv_cell(value: &str) -> String {
    let guarded = guard_formula(value);
    if guarded
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn json_or_empty<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn csv_field(event: &ProcEvent, header: &str) -> String {
    match header {
        "id" => event.id.map(|id| id.to_string()).unwrap_or_default(),
        "pid" => event.pid.to_string(),
        "parentPid" => event.parent_pid.to_string(),
        "startKey" => event
            .start_key
            .map(|key| key.to_string())
            .unwrap_or_default(),
        "startTime" => event.start_time.to_string(),
        "exitTime" => event
            .exit_time
            .map(|time| time.to_string())
            .unwrap_or_default(),
        "exitCode" => event
            .exit_code
            .map(|code| code.to_string())
            .unwrap_or_default(),
        "imageName" => event.image_name.clone(),
        "imagePath" => event.image_path.clone().unwrap_or_default(),
        "commandLine" => event.command_line.clone().unwrap_or_default(),
        "workingDir" => event.working_dir.clone().unwrap_or_default(),
        "userName" => event.user_name.clone().unwrap_or_default(),
        "userSid" => event.user_sid.clone().unwrap_or_default(),
        "sessionId" => event.session_id.to_string(),
        "elevated" => event.elevated.to_string(),
        "integrity" => event.integrity.clone().unwrap_or_default(),
        "parentImageName" => event.parent_image_name.clone().unwrap_or_default(),
        "parentCommandLine" => event.parent_command_line.clone().unwrap_or_default(),
        "window" => json_or_empty(&event.window).trim_matches('"').to_string(),
        "signatureStatus" => json_or_empty(&event.signature.status)
            .trim_matches('"')
            .to_string(),
        "signaturePublisher" => event.signature.publisher.clone().unwrap_or_default(),
        "signatureThumbprint" => event.signature.thumbprint.clone().unwrap_or_default(),
        "sources" => event
            .sources
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(";"),
        "confidence" => json_or_empty(&event.confidence)
            .trim_matches('"')
            .to_string(),
        "attributionKind" => event
            .attribution
            .as_ref()
            .map(|attr| json_or_empty(&attr.kind).trim_matches('"').to_string())
            .unwrap_or_default(),
        "attributionName" => event
            .attribution
            .as_ref()
            .and_then(|attr| attr.name.clone())
            .unwrap_or_default(),
        "attributionLocation" => event
            .attribution
            .as_ref()
            .and_then(|attr| attr.location.clone())
            .unwrap_or_default(),
        "attributionConfidence" => event
            .attribution
            .as_ref()
            .map(|attr| {
                json_or_empty(&attr.confidence)
                    .trim_matches('"')
                    .to_string()
            })
            .unwrap_or_default(),
        "attributionFoundVia" => event
            .attribution
            .as_ref()
            .and_then(|attr| attr.found_via.map(|kind| kind.as_str().to_string()))
            .unwrap_or_default(),
        "sentenceKey" => event
            .attribution
            .as_ref()
            .map(|attr| attr.sentence_key.clone())
            .unwrap_or_default(),
        "riskScore" => event.risk.score.to_string(),
        "riskVerdict" => json_or_empty(&event.risk.verdict)
            .trim_matches('"')
            .to_string(),
        "riskFactors" => json_or_empty(&event.risk.factors),
        "chain" => json_or_empty(&event.chain),
        "decodedTraits" => event
            .decoded
            .as_ref()
            .map(|decoded| json_or_empty(&decoded.traits))
            .unwrap_or_else(|| "[]".to_string()),
        "sha256" => event.sha256.clone().unwrap_or_default(),
        "network" => json_or_empty(&event.network),
        "history" => json_or_empty(&event.history),
        "evidence" => json_or_empty(&event.evidence),
        "partial" => json_or_empty(&event.partial),
        _ => String::new(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonlEnvelope<'a> {
    schema_version: u32,
    event: &'a ProcEvent,
}

fn export_jsonl<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    for event in events {
        let envelope = JsonlEnvelope {
            schema_version: JSON_SCHEMA_VERSION,
            event,
        };
        serde_json::to_writer(&mut *writer, &envelope)?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn export_report<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    writeln!(writer, "whymycmd forensic report")?;
    writeln!(writer, "{}", "=".repeat(24))?;
    writeln!(writer, "events: {}", events.len())?;
    for (index, event) in events.iter().enumerate() {
        writeln!(writer)?;
        writeln!(
            writer,
            "[{}] start={} pid={} image={} window={} signature={}",
            index + 1,
            event.start_time,
            event.pid,
            event.image_name,
            json_or_empty(&event.window).trim_matches('"'),
            json_or_empty(&event.signature.status).trim_matches('"'),
        )?;
        if let Some(path) = &event.image_path {
            writeln!(writer, "  path: {path}")?;
        }
        if let Some(command) = &event.command_line {
            writeln!(writer, "  command: {command}")?;
        }
        if let Some(attribution) = &event.attribution {
            writeln!(
                writer,
                "  attribution: {} ({})",
                attribution.sentence_key,
                json_or_empty(&attribution.kind).trim_matches('"')
            )?;
        }
        writeln!(
            writer,
            "  risk={} verdict={} factors={}",
            event.risk.score,
            json_or_empty(&event.risk.verdict).trim_matches('"'),
            event.risk.factors.len()
        )?;
        if !event.partial.is_empty() {
            writeln!(writer, "  partial: {}", event.partial.join("; "))?;
        }
    }
    Ok(())
}

fn markdown_text(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn export_markdown<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    writeln!(writer, "# whymycmd timeline")?;
    writeln!(writer)?;
    writeln!(
        writer,
        "| pid | start (ms) | image | window | risk | attribution |"
    )?;
    writeln!(writer, "|---:|---:|---|---|---:|---|")?;
    for event in events {
        let attribution = event
            .attribution
            .as_ref()
            .map(|attr| markdown_text(&attr.sentence_key))
            .unwrap_or_default();
        writeln!(
            writer,
            "| {} | {} | {} | {} | {} {} | {} |",
            event.pid,
            event.start_time,
            markdown_text(&event.image_name),
            json_or_empty(&event.window).trim_matches('"'),
            event.risk.score,
            json_or_empty(&event.risk.verdict).trim_matches('"'),
            attribution,
        )?;
    }
    for event in events.iter().filter(|ev| !ev.partial.is_empty()) {
        writeln!(writer)?;
        writeln!(
            writer,
            "> partial result for pid {} at {}: {}",
            event.pid,
            event.start_time,
            markdown_text(&event.partial.join("; "))
        )?;
    }
    Ok(())
}

/// Convert Unix milliseconds to RFC 3339 UTC with millisecond precision.
/// Pure arithmetic: no timezone database and no wall clock.
fn format_ms(ms: Ms) -> String {
    let seconds = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

fn export_ecs<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    for event in events {
        let mut root = Map::new();
        put(&mut root, "@timestamp", format_ms(event.start_time));
        put(&mut root, "schemaVersion", JSON_SCHEMA_VERSION);

        let mut event_obj = Map::new();
        put(&mut event_obj, "kind", "event");
        put(&mut event_obj, "category", json!(["process"]));
        put(&mut event_obj, "action", "process_start");
        put(&mut event_obj, "start", format_ms(event.start_time));
        put_opt(&mut event_obj, "end", event.exit_time.map(format_ms));
        put_opt(
            &mut event_obj,
            "duration",
            event.lifetime_ms().map(|ms| ms as f64 / 1000.0),
        );
        put(&mut root, "event", Value::Object(event_obj));

        let mut process = Map::new();
        put(&mut process, "pid", event.pid);
        put(&mut process, "name", event.image_name.clone());
        put_opt(&mut process, "executable", event.image_path.clone());
        put_opt(&mut process, "command_line", event.command_line.clone());
        put_opt(&mut process, "working_directory", event.working_dir.clone());
        put(&mut process, "start", format_ms(event.start_time));
        put_opt(
            &mut process,
            "hash",
            event.sha256.as_ref().map(|hash| json!({ "sha256": hash })),
        );
        put_opt(&mut process, "exit_code", event.exit_code);
        let mut parent = Map::new();
        put(&mut parent, "pid", event.parent_pid);
        put_opt(&mut parent, "name", event.parent_image_name.clone());
        put_opt(
            &mut parent,
            "command_line",
            event.parent_command_line.clone(),
        );
        put(&mut process, "parent", Value::Object(parent));
        let mut signature = Map::new();
        put(&mut signature, "status", value_of(&event.signature.status)?);
        put_opt(
            &mut signature,
            "subject_name",
            event.signature.publisher.clone(),
        );
        put_opt(
            &mut signature,
            "public_key_id",
            event.signature.thumbprint.clone(),
        );
        put(&mut process, "code_signature", Value::Object(signature));
        put(&mut root, "process", Value::Object(process));

        let mut user = Map::new();
        put_opt(&mut user, "name", event.user_name.clone());
        put_opt(&mut user, "id", event.user_sid.clone());
        if !user.is_empty() {
            put(&mut root, "user", Value::Object(user));
        }

        let mut custom = Map::new();
        put_opt(&mut custom, "startKey", event.start_key);
        put(&mut custom, "sessionId", event.session_id);
        put(&mut custom, "elevated", event.elevated);
        put(&mut custom, "confidence", value_of(&event.confidence)?);
        put(
            &mut custom,
            "sources",
            Value::Array(
                event
                    .sources
                    .iter()
                    .map(|kind| Value::String(kind.as_str().to_string()))
                    .collect(),
            ),
        );
        put_opt(&mut custom, "window", value_of(&event.window).ok());
        put_opt(
            &mut custom,
            "attribution",
            event.attribution.as_ref().map(value_of).transpose()?,
        );
        put(&mut custom, "risk", value_of(&event.risk)?);
        put(&mut custom, "chain", value_of(&event.chain)?);
        put_opt(
            &mut custom,
            "decoded",
            event.decoded.as_ref().map(value_of).transpose()?,
        );
        put(&mut custom, "network", value_of(&event.network)?);
        put(&mut custom, "history", value_of(&event.history)?);
        put(&mut custom, "evidence", value_of(&event.evidence)?);
        put(&mut custom, "partial", value_of(&event.partial)?);
        put(&mut root, "whymycmd", Value::Object(custom));

        serde_json::to_writer(&mut *writer, &Value::Object(root))?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn export_jsonld<W: Write>(events: &[ProcEvent], writer: &mut W) -> Result<()> {
    let mut context = Map::new();
    put(&mut context, "@vocab", "https://whymycmd.invalid/schema#");
    put(&mut context, "wym", "https://whymycmd.invalid/schema#");
    put(&mut context, "schemaVersion", "wym:schemaVersion");
    put(&mut context, "ProcessEvent", "wym:ProcessEvent");

    let mut graph = Vec::new();
    for (index, event) in events.iter().enumerate() {
        let mut node = Map::new();
        put(&mut node, "@type", "ProcessEvent");
        let id = event
            .id
            .map(|id| id.to_string())
            .unwrap_or_else(|| format!("index-{index}"));
        put(&mut node, "@id", format!("urn:whymycmd:event:{id}"));
        put(&mut node, "pid", event.pid);
        put(&mut node, "startTime", event.start_time);
        put(&mut node, "imageName", event.image_name.clone());
        put(&mut node, "event", value_of(event)?);
        graph.push(Value::Object(node));
    }

    let mut root = Map::new();
    put(&mut root, "@context", Value::Object(context));
    put(&mut root, "schemaVersion", JSON_SCHEMA_VERSION);
    put(&mut root, "@graph", Value::Array(graph));
    serde_json::to_writer(&mut *writer, &Value::Object(root))?;
    writer.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{
        Confidence, EvidenceKind, LaunchAttribution, LaunchKind, RiskAssessment, RiskFactor,
        SignatureStatus, WindowVisibility,
    };

    fn sample() -> Vec<ProcEvent> {
        vec![ProcEvent::builder(4242, "cmd.exe", 1_700_000_000_000)
            .id(1)
            .parent_pid(1)
            .command_line(Some("cmd /c whoami".into()))
            .image_path(Some("C:\\Windows\\System32\\cmd.exe".into()))
            .window(WindowVisibility::Hidden)
            .signature_status(SignatureStatus::Unsigned)
            .source(EvidenceKind::Etw)
            .confidence(Confidence::High)
            .attribution(Some(LaunchAttribution::new(
                LaunchKind::UserShell,
                "launchedByUser",
            )))
            .risk(RiskAssessment::new(
                42,
                vec![RiskFactor::new("bypass", 42, "flag")],
            ))
            .partial_note("evtx truncated")
            .build()]
    }

    #[test]
    fn csv_header_rows_and_json_columns() {
        let text = export_to_string(&sample(), ExportFormat::Csv).unwrap();
        let mut lines = text.lines();
        let header = lines.next().unwrap();
        assert!(header.starts_with("id,pid,parentPid,startKey,startTime"));
        assert!(header.contains("riskFactors,chain,decodedTraits,sha256"));
        let row = lines.next().unwrap();
        assert!(row.contains(",4242,1,,1700000000000,"));
        assert!(row.contains("cmd /c whoami"));
        assert!(row.contains("\"[{\"\"key\"\":\"\"bypass\"\""), "{row}");
        assert!(lines.next().is_none());
        assert_eq!(
            export_to_string(&[], ExportFormat::Csv)
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[test]
    fn csv_prevents_formula_injection() {
        let mut ev = ProcEvent::builder(1, "cmd.exe", 0).build();
        ev.command_line = Some("=cmd|'/c calc'!A1".into());
        ev.user_name = Some("@SUM(A1:A9)".into());
        ev.image_name = "-1+1".into();
        ev.working_dir = Some("  +2+3".into());
        ev.integrity = Some("\t=HYPERLINK(\"x\")".into());
        let text = export_to_string(&[ev], ExportFormat::Csv).unwrap();
        assert!(text.contains("'=cmd|'/c calc'!A1"), "{text}");
        assert!(text.contains("'@SUM(A1:A9)"), "{text}");
        assert!(text.contains("'-1+1"), "{text}");
        assert!(text.contains("'  +2+3"), "{text}");
        assert!(text.contains("'\t=HYPERLINK"), "{text}");
    }

    #[test]
    fn csv_quotes_commas_and_double_quotes() {
        let mut ev = ProcEvent::builder(1, "cmd.exe", 0).build();
        ev.command_line = Some("a,b\"c".into());
        let text = export_to_string(&[ev], ExportFormat::Csv).unwrap();
        assert!(text.contains("\"a,b\"\"c\""), "{text}");
    }

    #[test]
    fn jsonl_is_versioned_envelope_per_line() {
        let text = export_to_string(&sample(), ExportFormat::Jsonl).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let value: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(value["schemaVersion"], 1);
        assert_eq!(value["event"]["pid"], 4242);
        assert_eq!(value["event"]["startTime"], 1_700_000_000_000i64);
        assert_eq!(value["event"]["risk"]["verdict"], "warn");
        assert_eq!(value["event"]["confidence"], "high");
        assert_eq!(value["event"]["partial"][0], "evtx truncated");
        assert!(export_to_string(&[], ExportFormat::Jsonl)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn report_is_human_readable_and_deterministic() {
        let text = export_to_string(&sample(), ExportFormat::Report).unwrap();
        assert!(text.starts_with("whymycmd forensic report"));
        assert!(text.contains("[1] start=1700000000000 pid=4242 image=cmd.exe"));
        assert!(text.contains("command: cmd /c whoami"));
        assert!(text.contains("attribution: launchedByUser (userShell)"));
        assert!(text.contains("risk=42 verdict=warn factors=1"));
        assert!(text.contains("partial: evtx truncated"));
        assert_eq!(
            text,
            export_to_string(&sample(), ExportFormat::Report).unwrap()
        );
    }

    #[test]
    fn markdown_uses_a_table_and_escapes_pipes() {
        let mut ev = sample().remove(0);
        ev.image_name = "cmd|exe".into();
        let text = export_to_string(&[ev], ExportFormat::Markdown).unwrap();
        assert!(text.starts_with("# whymycmd timeline"));
        assert!(text.contains("| 4242 | 1700000000000 | cmd\\|exe | hidden |"));
        assert!(text.contains("> partial result for pid 4242"));
    }

    #[test]
    fn ecs_mapping_is_valid_and_stable() {
        let text = export_to_string(&sample(), ExportFormat::Ecs).unwrap();
        let doc: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(doc["@timestamp"], "2023-11-14T22:13:20.000Z");
        assert_eq!(doc["schemaVersion"], 1);
        assert_eq!(doc["event"]["category"][0], "process");
        assert_eq!(doc["event"]["action"], "process_start");
        assert_eq!(doc["process"]["pid"], 4242);
        assert_eq!(doc["process"]["parent"]["pid"], 1);
        assert_eq!(doc["process"]["code_signature"]["status"], "unsigned");
        assert_eq!(doc["whymycmd"]["risk"]["score"], 42);
        assert_eq!(doc["whymycmd"]["sources"][0], "etw");
        assert_eq!(
            text,
            export_to_string(&sample(), ExportFormat::Ecs).unwrap()
        );
    }

    #[test]
    fn jsonld_mapping_is_valid_and_stable() {
        let text = export_to_string(&sample(), ExportFormat::JsonLd).unwrap();
        let doc: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(doc["schemaVersion"], 1);
        assert_eq!(
            doc["@context"]["@vocab"],
            "https://whymycmd.invalid/schema#"
        );
        assert_eq!(doc["@graph"][0]["@type"], "ProcessEvent");
        assert_eq!(doc["@graph"][0]["@id"], "urn:whymycmd:event:1");
        assert_eq!(doc["@graph"][0]["event"]["imageName"], "cmd.exe");
        assert_eq!(doc["@graph"][0]["event"]["risk"]["score"], 42);
        assert_eq!(
            text,
            export_to_string(&sample(), ExportFormat::JsonLd).unwrap()
        );
    }

    #[test]
    fn timestamp_conversion_handles_epoch_and_negative_values() {
        assert_eq!(format_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_ms(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(format_ms(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
    }
}
