//! Human-readable formatters. Every data value printed here comes from an
//! `whymycmd-app` / `whymycmd-core` typed result; this module only supplies
//! labels, layout and locale wording.

use std::fmt::Display;

use whymycmd_app::{
    BlackBoxChange, BlackBoxReadResult, BlackBoxStatusResult, CoverageResult, DoctorResult,
    ExportResult, InstallResult, KillResult, ListResult, PruneResult, RuleMutation, RuleTestResult,
    RulesResult, ServiceResult, SettingsResult, SourcesChange, SourcesResult, TimeRange,
    TimelineResult, TreeResult, UninstallResult, WatchResult, WhyResult,
};
use whymycmd_core::{Error, Language, Ms, ProcEvent};

use crate::messages::*;
use crate::results::{HelpResult, TrapCommandResult, VersionResult, WatchView};

fn yes_no(value: bool, lang: Language) -> &'static str {
    if value {
        Msg::Yes.text(lang)
    } else {
        Msg::No.text(lang)
    }
}

fn opt(value: Option<&str>, lang: Language) -> String {
    value
        .map(str::to_string)
        .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string())
}

fn kv(out: &mut Vec<String>, key: Msg, lang: Language, value: impl Display) {
    out.push(key.with(lang, value));
}

fn section(out: &mut Vec<String>, title: Msg, lang: Language) {
    out.push(format!("== {} ==", title.text(lang)));
}

fn notes(out: &mut Vec<String>, title: Msg, items: &[String], lang: Language) {
    if items.is_empty() {
        return;
    }
    out.push(format!("{}:", title.text(lang)));
    for item in items {
        out.push(format!("- {item}"));
    }
}

/// UTC ISO-like timestamp with millisecond precision, derived from Unix ms.
pub fn format_time(ms: Ms) -> String {
    let secs = ms.div_euclid(1_000);
    let millis = ms.rem_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let clock = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (clock / 3_600, (clock % 3_600) / 60, clock % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's public civil-date conversion (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

fn table(headers: &[String], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let render = |cells: &[String]| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(index, cell)| {
                let width = widths.get(index).copied().unwrap_or(0);
                format!("{cell:<width$}")
            })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut out = vec![render(headers)];
    out.push(
        widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("  "),
    );
    for row in rows {
        out.push(render(row));
    }
    out.join("\n")
}

fn event_row(event: &ProcEvent, lang: Language) -> Vec<String> {
    vec![
        event.pid.to_string(),
        event.image_name.clone(),
        format_time(event.start_time),
        window_text(event.window, lang).into(),
        signature_text(event.signature.status, lang).into(),
        format!(
            "{} {}",
            event.risk.score,
            verdict_text(event.risk.verdict, lang)
        ),
        event.evidence.len().to_string(),
        event.partial.len().to_string(),
    ]
}

fn event_headers(lang: Language) -> Vec<String> {
    [
        Msg::Pid,
        Msg::Image,
        Msg::Start,
        Msg::Window,
        Msg::Signature,
        Msg::Risk,
        Msg::Evidence,
        Msg::PartialTitle,
    ]
    .iter()
    .map(|key| key.text(lang).to_string())
    .collect()
}

fn event_detail(out: &mut Vec<String>, event: &ProcEvent, lang: Language) {
    section(out, Msg::EventSection, lang);
    kv(out, Msg::Pid, lang, event.pid);
    kv(out, Msg::ParentPid, lang, event.parent_pid);
    kv(out, Msg::Image, lang, &event.image_name);
    kv(
        out,
        Msg::ImagePath,
        lang,
        opt(event.image_path.as_deref(), lang),
    );
    kv(
        out,
        Msg::Command,
        lang,
        opt(event.command_line.as_deref(), lang),
    );
    kv(out, Msg::Start, lang, format_time(event.start_time));
    kv(
        out,
        Msg::ExitTime,
        lang,
        event
            .exit_time
            .map(format_time)
            .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
    );
    kv(out, Msg::Window, lang, window_text(event.window, lang));
    kv(
        out,
        Msg::Signature,
        lang,
        signature_text(event.signature.status, lang),
    );
    kv(
        out,
        Msg::Publisher,
        lang,
        opt(event.signature.publisher.as_deref(), lang),
    );
    kv(out, Msg::User, lang, opt(event.user_name.as_deref(), lang));
    kv(out, Msg::Session, lang, event.session_id);
    kv(out, Msg::Elevated, lang, yes_no(event.elevated, lang));
    kv(out, Msg::Sha256, lang, opt(event.sha256.as_deref(), lang));

    if let Some(attribution) = &event.attribution {
        section(out, Msg::Attribution, lang);
        kv(out, Msg::Name, lang, opt(attribution.name.as_deref(), lang));
        kv(
            out,
            Msg::Location,
            lang,
            opt(attribution.location.as_deref(), lang),
        );
        kv(
            out,
            Msg::Confidence,
            lang,
            confidence_text(attribution.confidence, lang),
        );
        kv(
            out,
            Msg::FoundVia,
            lang,
            attribution
                .found_via
                .map(|k| k.as_str())
                .unwrap_or(Msg::NoneLabel.text(lang)),
        );
        kv(out, Msg::SentenceKey, lang, &attribution.sentence_key);
        kv(out, Msg::Source, lang, format!("{:?}", attribution.kind));
    }

    section(out, Msg::Risk, lang);
    kv(out, Msg::Score, lang, event.risk.score);
    kv(
        out,
        Msg::Verdict,
        lang,
        verdict_text(event.risk.verdict, lang),
    );
    if !event.risk.factors.is_empty() {
        let rows: Vec<Vec<String>> = event
            .risk
            .factors
            .iter()
            .map(|factor| {
                vec![
                    factor.key.clone(),
                    factor.weight.to_string(),
                    factor.detail.clone(),
                ]
            })
            .collect();
        out.push(table(
            &[
                Msg::EvidenceField.text(lang).to_string(),
                Msg::Weight.text(lang).to_string(),
                Msg::Detail.text(lang).to_string(),
            ],
            &rows,
        ));
    }

    if !event.evidence.is_empty() {
        section(out, Msg::Evidence, lang);
        let rows: Vec<Vec<String>> = event
            .evidence
            .iter()
            .map(|item| {
                vec![
                    item.field.clone(),
                    item.from.as_str().to_string(),
                    confidence_text(item.confidence, lang).to_string(),
                ]
            })
            .collect();
        out.push(table(
            &[
                Msg::EvidenceField.text(lang).to_string(),
                Msg::EvidenceFrom.text(lang).to_string(),
                Msg::Confidence.text(lang).to_string(),
            ],
            &rows,
        ));
    }

    if !event.chain.is_empty() {
        section(out, Msg::Chain, lang);
        let rows: Vec<Vec<String>> = event
            .chain
            .iter()
            .map(|link| {
                vec![
                    link.pid.to_string(),
                    link.image_name.clone(),
                    link.start_time
                        .map(format_time)
                        .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
                    yes_no(link.alive, lang).to_string(),
                    signature_text(link.signature, lang).to_string(),
                ]
            })
            .collect();
        out.push(table(
            &[
                Msg::Pid.text(lang).to_string(),
                Msg::Image.text(lang).to_string(),
                Msg::Start.text(lang).to_string(),
                Msg::Alive.text(lang).to_string(),
                Msg::Signature.text(lang).to_string(),
            ],
            &rows,
        ));
    }

    if !event.network.is_empty() {
        section(out, Msg::Network, lang);
        let rows: Vec<Vec<String>> = event
            .network
            .iter()
            .map(|touch| {
                vec![
                    touch.protocol.clone(),
                    touch.destination.clone(),
                    opt(touch.resolved.as_deref(), lang),
                    format_time(touch.at),
                ]
            })
            .collect();
        out.push(table(
            &[
                Msg::Protocol.text(lang).to_string(),
                Msg::Destination.text(lang).to_string(),
                Msg::Path.text(lang).to_string(),
                Msg::Start.text(lang).to_string(),
            ],
            &rows,
        ));
    }

    let prefetch = event.history.prefetch.as_ref();
    let user = event.history.user_assist.as_ref();
    if prefetch.is_some()
        || user.is_some()
        || event.history.bam.is_some()
        || event.history.amcache.is_some()
    {
        section(out, Msg::History, lang);
        if let Some(entry) = prefetch {
            kv(
                out,
                Msg::LastRun,
                lang,
                entry
                    .last_run
                    .map(format_time)
                    .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
            );
            kv(
                out,
                Msg::Count,
                lang,
                opt(entry.count.map(|v| v.to_string()).as_deref(), lang),
            );
            kv(
                out,
                Msg::Runs,
                lang,
                entry
                    .runs
                    .iter()
                    .copied()
                    .map(format_time)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        if let Some(at) = event.history.bam {
            kv(out, Msg::Start, lang, format_time(at));
        }
        if let Some(entry) = user {
            kv(
                out,
                Msg::LastRun,
                lang,
                entry
                    .last_run
                    .map(format_time)
                    .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
            );
            kv(
                out,
                Msg::Count,
                lang,
                opt(entry.count.map(|v| v.to_string()).as_deref(), lang),
            );
        }
        if let Some(entry) = &event.history.amcache {
            kv(
                out,
                Msg::FirstSeen,
                lang,
                entry
                    .first_seen
                    .map(format_time)
                    .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
            );
            kv(out, Msg::Sha1, lang, opt(entry.sha1.as_deref(), lang));
        }
    }

    if let Some(decoded) = &event.decoded {
        section(out, Msg::Command, lang);
        kv(out, Msg::Source, lang, decoded.from.as_str());
        kv(
            out,
            Msg::Command,
            lang,
            opt(decoded.unwrapped.as_deref(), lang),
        );
        kv(out, Msg::Detail, lang, opt(decoded.script.as_deref(), lang));
        kv(
            out,
            Msg::Traits,
            lang,
            decoded
                .traits
                .iter()
                .map(|t| format!("{t:?}"))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }

    notes(out, Msg::PartialTitle, &event.partial, lang);
}

fn event_list(out: &mut Vec<String>, events: &[ProcEvent], lang: Language) {
    if events.is_empty() {
        return;
    }
    let rows: Vec<Vec<String>> = events.iter().map(|event| event_row(event, lang)).collect();
    out.push(table(&event_headers(lang), &rows));
    for event in events {
        if !event.evidence.is_empty() || !event.risk.factors.is_empty() || !event.partial.is_empty()
        {
            event_detail(out, event, lang);
        }
    }
}

/// A title with a localized header, then notes with a stable bullet prefix.
fn push_notes(out: &mut Vec<String>, title: Msg, items: &[String], lang: Language) {
    notes(out, title, items, lang);
}

pub fn format_doctor(result: &DoctorResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::DoctorSummary, lang);
    kv(&mut out, Msg::CheckOk, lang, result.ok);
    kv(&mut out, Msg::CheckDegraded, lang, result.degraded);
    kv(&mut out, Msg::CheckMissing, lang, result.missing);
    kv(&mut out, Msg::CheckUnknown, lang, result.unknown);
    section(&mut out, Msg::ChecksSection, lang);
    let rows: Vec<Vec<String>> = result
        .checks
        .iter()
        .map(|check| {
            vec![
                check.name.clone(),
                check_state_text(check.state, lang).to_string(),
                check.detail.clone(),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Name.text(lang).to_string(),
            Msg::State.text(lang).to_string(),
            Msg::Detail.text(lang).to_string(),
        ],
        &rows,
    ));
    out.join("\n")
}

pub fn format_sources(result: &SourcesResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::SourcesSection, lang);
    let rows: Vec<Vec<String>> = result
        .sources
        .iter()
        .map(|source| {
            vec![
                source.kind.as_str().to_string(),
                yes_no(source.enabled, lang).to_string(),
                check_state_text(source.state, lang).to_string(),
                yes_no(source.lossless, lang).to_string(),
                source.detail.clone(),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Source.text(lang).to_string(),
            Msg::Enabled.text(lang).to_string(),
            Msg::State.text(lang).to_string(),
            Msg::Lossless.text(lang).to_string(),
            Msg::Detail.text(lang).to_string(),
        ],
        &rows,
    ));
    out.join("\n")
}

pub fn format_sources_change(result: &SourcesChange, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::SourcesSection, lang);
    kv(&mut out, Msg::Source, lang, result.kind.as_str());
    kv(&mut out, Msg::Enabled, lang, yes_no(result.enabled, lang));
    kv(&mut out, Msg::Detail, lang, &result.detail);
    out.join("\n")
}

pub fn format_blackbox_change(result: &BlackBoxChange, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::BlackBoxSection, lang);
    kv(&mut out, Msg::Enabled, lang, yes_no(result.enabled, lang));
    kv(&mut out, Msg::Detail, lang, &result.detail);
    out.join("\n")
}

fn format_range(range: Option<&TimeRange>, lang: Language) -> String {
    range
        .map(|range| format!("{} .. {}", format_time(range.from), format_time(range.to)))
        .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string())
}

pub fn format_blackbox_status(result: &BlackBoxStatusResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::BlackBoxSection, lang);
    kv(&mut out, Msg::Enabled, lang, yes_no(result.enabled, lang));
    kv(
        &mut out,
        Msg::Retained,
        lang,
        format_range(result.retained.as_ref(), lang),
    );
    section(&mut out, Msg::Sessions, lang);
    let rows: Vec<Vec<String>> = result
        .sessions
        .iter()
        .map(|session| {
            vec![
                session.name.clone(),
                yes_no(session.running, lang).to_string(),
                session.path.clone(),
                session.size_bytes.to_string(),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Name.text(lang).to_string(),
            Msg::Running.text(lang).to_string(),
            Msg::Path.text(lang).to_string(),
            Msg::Bytes.text(lang).to_string(),
        ],
        &rows,
    ));
    notes(&mut out, Msg::DetailTitle, &result.detail, lang);
    out.join("\n")
}

pub fn format_blackbox_read(result: &BlackBoxReadResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::BlackBoxSection, lang);
    kv(&mut out, Msg::Count, lang, result.count);
    kv(&mut out, Msg::UnmatchedStops, lang, result.unmatched_stops);
    event_list(&mut out, &result.events, lang);
    notes(&mut out, Msg::PartialTitle, &result.partial, lang);
    out.join("\n")
}

pub fn format_why(result: &WhyResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::WhySection, lang);
    for answer in &result.answers {
        section(&mut out, Msg::AnswerSection, lang);
        kv(&mut out, Msg::Source, lang, format!("{:?}", answer.source));
        kv(&mut out, Msg::Pid, lang, answer.pid);
        kv(&mut out, Msg::Image, lang, &answer.image_name);
        kv(
            &mut out,
            Msg::Confidence,
            lang,
            confidence_text(answer.confidence, lang),
        );
        kv(
            &mut out,
            Msg::Reconstructed,
            lang,
            yes_no(answer.reconstructed, lang),
        );
        kv(&mut out, Msg::Note, lang, opt(answer.note.as_deref(), lang));
        event_detail(&mut out, &answer.event, lang);
    }
    notes(&mut out, Msg::PartialTitle, &result.partial, lang);
    out.join("\n")
}

pub fn format_timeline(result: &TimelineResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::TimelineSection, lang);
    kv(&mut out, Msg::Count, lang, result.count);
    kv(
        &mut out,
        Msg::Start,
        lang,
        result
            .from
            .map(format_time)
            .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
    );
    kv(
        &mut out,
        Msg::End,
        lang,
        result
            .to
            .map(format_time)
            .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
    );
    event_list(&mut out, &result.events, lang);
    out.join("\n")
}

pub fn format_list(result: &ListResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::ListSection, lang);
    kv(&mut out, Msg::Count, lang, result.count);
    event_list(&mut out, &result.events, lang);
    out.join("\n")
}

pub fn format_watch(result: &WatchResult, view: Option<&WatchView>, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::WatchSection, lang);
    kv(&mut out, Msg::Started, lang, format_time(result.started));
    kv(&mut out, Msg::Ended, lang, format_time(result.ended));
    kv(&mut out, Msg::Events, lang, result.events);
    kv(&mut out, Msg::Source, lang, result.source.as_str());
    kv(&mut out, Msg::Lossless, lang, yes_no(result.lossless, lang));
    kv(
        &mut out,
        Msg::StoppedByFlag,
        lang,
        yes_no(result.stopped_by_flag, lang),
    );
    if let Some(view) = view {
        kv(&mut out, Msg::Observed, lang, view.observed);
        kv(&mut out, Msg::Matched, lang, view.matched);
        let events: Vec<ProcEvent> = view.events.iter().map(|item| item.event.clone()).collect();
        event_list(&mut out, &events, lang);
    }
    notes(&mut out, Msg::PartialTitle, &result.partial, lang);
    out.join("\n")
}

pub fn format_trap(result: &TrapCommandResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::TrapSection, lang);
    if let Some(trap) = &result.trap {
        kv(&mut out, Msg::Name, lang, &trap.name);
        kv(&mut out, Msg::Action, lang, action_text(trap.action, lang));
        kv(&mut out, Msg::Deadline, lang, format_time(trap.deadline));
        kv(&mut out, Msg::Armed, lang, yes_no(trap.armed, lang));
        kv(&mut out, Msg::Expired, lang, yes_no(trap.expired, lang));
    }
    if let Some(rule) = &result.rule {
        kv(&mut out, Msg::Rule, lang, &rule.name);
        kv(&mut out, Msg::Action, lang, action_text(rule.action, lang));
        kv(&mut out, Msg::Enabled, lang, yes_no(rule.enabled, lang));
        kv(&mut out, Msg::Hash, lang, &rule.handover.hash_hex);
    }
    out.join("\n")
}

pub fn format_tree(result: &TreeResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::TreeSection, lang);
    kv(&mut out, Msg::Pid, lang, result.pid);
    kv(
        &mut out,
        Msg::Reconstructed,
        lang,
        yes_no(result.reconstructed, lang),
    );
    kv(&mut out, Msg::Note, lang, opt(result.note.as_deref(), lang));
    section(&mut out, Msg::Chain, lang);
    let rows: Vec<Vec<String>> = result
        .chain
        .iter()
        .map(|link| {
            vec![
                link.pid.to_string(),
                link.image_name.clone(),
                link.start_time
                    .map(format_time)
                    .unwrap_or_else(|| Msg::NoneLabel.text(lang).to_string()),
                yes_no(link.alive, lang).to_string(),
                signature_text(link.signature, lang).to_string(),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Pid.text(lang).to_string(),
            Msg::Image.text(lang).to_string(),
            Msg::Start.text(lang).to_string(),
            Msg::Alive.text(lang).to_string(),
            Msg::Signature.text(lang).to_string(),
        ],
        &rows,
    ));
    kv(
        &mut out,
        Msg::Descendants,
        lang,
        result
            .descendants
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.join("\n")
}

pub fn format_kill(result: &KillResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::KillSection, lang);
    kv(&mut out, Msg::Pid, lang, result.pid);
    kv(&mut out, Msg::Tree, lang, yes_no(result.tree, lang));
    kv(
        &mut out,
        Msg::Terminated,
        lang,
        result
            .terminated
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    kv(
        &mut out,
        Msg::Skipped,
        lang,
        result
            .skipped
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    );
    kv(
        &mut out,
        Msg::ElevatedRequired,
        lang,
        yes_no(result.elevated_required, lang),
    );
    out.join("\n")
}

pub fn format_rules(result: &RulesResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::RulesSection, lang);
    kv(&mut out, Msg::Name, lang, &result.name);
    kv(&mut out, Msg::Schema, lang, result.schema_version);
    kv(
        &mut out,
        Msg::Enforcement,
        lang,
        yes_no(result.enforcement_enabled, lang),
    );
    let rows: Vec<Vec<String>> = result
        .rules
        .iter()
        .map(|rule| {
            vec![
                rule.name.clone(),
                yes_no(rule.enabled, lang).to_string(),
                rule.priority.to_string(),
                action_text(rule.action, lang).to_string(),
                rule.predicates.len().to_string(),
                opt(rule.note.as_deref(), lang),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Name.text(lang).to_string(),
            Msg::Enabled.text(lang).to_string(),
            Msg::Priority.text(lang).to_string(),
            Msg::Action.text(lang).to_string(),
            Msg::Count.text(lang).to_string(),
            Msg::Note.text(lang).to_string(),
        ],
        &rows,
    ));
    notes(&mut out, Msg::Untrusted, &result.untrusted, lang);
    notes(&mut out, Msg::PartialTitle, &result.partial, lang);
    out.join("\n")
}

pub fn format_rule_mutation(result: &RuleMutation, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::RulesSection, lang);
    kv(&mut out, Msg::Name, lang, &result.name);
    kv(&mut out, Msg::Enabled, lang, yes_no(result.enabled, lang));
    kv(
        &mut out,
        Msg::Action,
        lang,
        action_text(result.action, lang),
    );
    section(&mut out, Msg::Handover, lang);
    kv(&mut out, Msg::Hash, lang, &result.handover.hash_hex);
    kv(
        &mut out,
        Msg::Context,
        lang,
        result.handover.context_hex.len(),
    );
    out.join("\n")
}

pub fn format_rule_test(result: &RuleTestResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::RuleTestSection, lang);
    kv(&mut out, Msg::Tested, lang, result.tested);
    let rows: Vec<Vec<String>> = result
        .hits
        .iter()
        .map(|hit| {
            vec![
                hit.rule_name.clone(),
                action_text(hit.action, lang).to_string(),
                hit.count.to_string(),
                hit.guard_blocked.to_string(),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Rule.text(lang).to_string(),
            Msg::Action.text(lang).to_string(),
            Msg::Hits.text(lang).to_string(),
            Msg::GuardBlocked.text(lang).to_string(),
        ],
        &rows,
    ));
    out.join("\n")
}

pub fn format_coverage(result: &CoverageResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::CoverageSection, lang);
    kv(
        &mut out,
        Msg::Watched,
        lang,
        format!("{} ms", result.watched_ms),
    );
    kv(
        &mut out,
        Msg::MachineUp,
        lang,
        format!("{} ms", result.machine_up_ms),
    );
    kv(
        &mut out,
        Msg::MachineOff,
        lang,
        format!("{} ms", result.machine_off_ms),
    );
    kv(&mut out, Msg::Share, lang, format!("{:.3}", result.share));
    kv(
        &mut out,
        Msg::BlackBoxSection,
        lang,
        format_range(result.black_box.as_ref(), lang),
    );
    section(&mut out, Msg::Sessions, lang);
    let rows: Vec<Vec<String>> = result
        .spans
        .iter()
        .map(|span| {
            vec![
                format!("{:?}", span.kind),
                format_time(span.started),
                format_time(span.ended),
                format!("{} ms", span.duration_ms()),
            ]
        })
        .collect();
    out.push(table(
        &[
            Msg::Source.text(lang).to_string(),
            Msg::Start.text(lang).to_string(),
            Msg::End.text(lang).to_string(),
            Msg::Elapsed.text(lang).to_string(),
        ],
        &rows,
    ));
    section(&mut out, Msg::BlindUp, lang);
    for span in &result.blind_while_up {
        kv(
            &mut out,
            Msg::BlindSpan,
            lang,
            format!(
                "{} .. {}",
                format_time(span.started),
                format_time(span.ended)
            ),
        );
    }
    section(&mut out, Msg::BlindOff, lang);
    for span in &result.blind_while_off {
        kv(
            &mut out,
            Msg::BlindSpan,
            lang,
            format!(
                "{} .. {}",
                format_time(span.started),
                format_time(span.ended)
            ),
        );
    }
    notes(&mut out, Msg::Uncertain, &result.uncertain, lang);
    notes(&mut out, Msg::Uncertain, &result.forensic_uncertain, lang);
    out.join("\n")
}

pub fn format_export(result: &ExportResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::ExportSection, lang);
    kv(&mut out, Msg::Format, lang, &result.format);
    kv(&mut out, Msg::Path, lang, opt(result.path.as_deref(), lang));
    kv(&mut out, Msg::Bytes, lang, result.bytes);
    kv(&mut out, Msg::Events, lang, result.events);
    kv(&mut out, Msg::Schema, lang, result.schema_version);
    kv(
        &mut out,
        Msg::Harvested,
        lang,
        yes_no(result.harvested, lang),
    );
    notes(&mut out, Msg::PartialTitle, &result.partial, lang);
    out.join("\n")
}

pub fn format_install(result: &InstallResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::InstallSection, lang);
    kv(&mut out, Msg::InstallDir, lang, &result.install_dir);
    kv(&mut out, Msg::Copied, lang, result.copied.join(", "));
    kv(
        &mut out,
        Msg::Shortcut,
        lang,
        opt(result.shortcut.as_deref(), lang),
    );
    kv(
        &mut out,
        Msg::PathUpdated,
        lang,
        yes_no(result.path_updated, lang),
    );
    out.join("\n")
}

pub fn format_uninstall(result: &UninstallResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::UninstallSection, lang);
    kv(
        &mut out,
        Msg::RemovedFiles,
        lang,
        result.removed_files.join(", "),
    );
    kv(
        &mut out,
        Msg::RemovedDirs,
        lang,
        result.removed_dirs.join(", "),
    );
    kv(
        &mut out,
        Msg::ServiceDeleted,
        lang,
        yes_no(result.service_deleted, lang),
    );
    kv(
        &mut out,
        Msg::PathCleaned,
        lang,
        yes_no(result.path_cleaned, lang),
    );
    kv(&mut out, Msg::Purged, lang, yes_no(result.purged, lang));
    out.join("\n")
}

pub fn format_prune(result: &PruneResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::PruneSection, lang);
    kv(&mut out, Msg::Removed, lang, result.removed);
    kv(
        &mut out,
        Msg::Reclaimed,
        lang,
        format!("{} bytes", result.reclaimed_bytes),
    );
    kv(&mut out, Msg::Passes, lang, result.passes);
    out.join("\n")
}

pub fn format_service(result: &ServiceResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::ServiceSection, lang);
    kv(&mut out, Msg::Name, lang, &result.name);
    kv(
        &mut out,
        Msg::State,
        lang,
        check_state_text(result.state, lang),
    );
    kv(&mut out, Msg::Running, lang, yes_no(result.running, lang));
    kv(
        &mut out,
        Msg::Binary,
        lang,
        opt(result.binary.as_deref(), lang),
    );
    notes(&mut out, Msg::DetailTitle, &result.detail, lang);
    out.join("\n")
}

pub fn format_settings(result: &SettingsResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::SettingsSection, lang);
    kv(
        &mut out,
        Msg::Language,
        lang,
        result
            .language
            .map(|l| l.as_str())
            .unwrap_or(Msg::NoneLabel.text(lang)),
    );
    kv(&mut out, Msg::RetentionDays, lang, result.retention_days);
    kv(&mut out, Msg::MaxDbMb, lang, result.max_db_mb);
    kv(
        &mut out,
        Msg::Notifications,
        lang,
        yes_no(result.notifications, lang),
    );
    kv(&mut out, Msg::BlackboxSizeMb, lang, result.blackbox_size_mb);
    out.join("\n")
}

pub fn format_version(result: &VersionResult, lang: Language) -> String {
    let mut out = Vec::new();
    kv(&mut out, Msg::Name, lang, &result.name);
    kv(&mut out, Msg::Version, lang, &result.version);
    kv(&mut out, Msg::Schema, lang, result.envelope_version);
    let _ = lang;
    out.join("\n")
}

pub fn format_help(result: &HelpResult, lang: Language) -> String {
    let mut out = Vec::new();
    section(&mut out, Msg::HelpSection, lang);
    out.extend(result.commands.iter().cloned());
    out.join("\n")
}

pub fn format_error(error: &Error, lang: Language) -> String {
    format!(
        "{}: {} ({}={})",
        Msg::ErrorTitle.text(lang),
        error,
        Msg::ErrorCode.text(lang),
        error.exit_code()
    )
}

pub fn format_warnings(warnings: &[String], lang: Language) -> String {
    let mut out = Vec::new();
    push_notes(&mut out, Msg::WarningTitle, warnings, lang);
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{
        AncestorLink, CheckState, Confidence, DoctorCheck, EvidenceKind, ExecutionHistory,
        FieldEvidence, ProcEvent, RiskAssessment, RiskFactor, SignatureStatus, WindowVisibility,
    };

    fn event() -> ProcEvent {
        let mut event = ProcEvent::builder(4242, "cmd.exe", 1_700_000_000_000)
            .command_line(Some("cmd /c echo test".into()))
            .window(WindowVisibility::Hidden)
            .signature_status(SignatureStatus::Unsigned)
            .risk(RiskAssessment::new(
                72,
                vec![RiskFactor::new("hiddenWindow", 30, "window hidden")],
            ))
            .build();
        event.mark("imageName", EvidenceKind::Etw, Confidence::High);
        event.partial.push("trace truncated".into());
        event.chain.push(AncestorLink::new(1, "explorer.exe"));
        event
    }

    #[test]
    fn timestamps_and_tables() {
        assert_eq!(format_time(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_time(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
        let table = table(&["a".into(), "bb".into()], &[vec!["1".into(), "2".into()]]);
        assert!(table.contains("a  bb"));
        assert!(table.lines().count() == 3);
    }

    #[test]
    fn event_detail_shows_evidence_confidence_risk_and_partial() {
        let text = format_why(
            &WhyResult {
                answers: vec![whymycmd_app::WhyAnswer {
                    source: whymycmd_app::WhySource::Store,
                    pid: 4242,
                    image_name: "cmd.exe".into(),
                    event: event(),
                    confidence: Confidence::High,
                    evidence: vec![FieldEvidence::new(
                        "imageName",
                        EvidenceKind::Etw,
                        Confidence::High,
                    )],
                    chain: vec![AncestorLink::new(1, "explorer.exe")],
                    history: ExecutionHistory::default(),
                    network: vec![],
                    reconstructed: false,
                    note: None,
                }],
                partial: vec!["harvest note".into()],
            },
            Language::En,
        );
        assert!(text.contains("imageName"));
        assert!(text.contains("high"));
        assert!(text.contains("hiddenWindow"));
        assert!(text.contains("window hidden"));
        assert!(text.contains("alert"));
        assert!(text.contains("trace truncated"));
        assert!(text.contains("harvest note"));
        assert!(text.contains("unsigned"));
        assert!(text.contains("explorer.exe"));

        let tr = format_list(
            &ListResult {
                events: vec![event()],
                count: 1,
            },
            Language::Tr,
        );
        assert!(tr.contains("Olay listesi"));
        assert!(tr.contains("güven"));
        assert!(tr.contains("Kısmi sonuçlar"));
    }

    #[test]
    fn doctor_and_coverage_sections() {
        let doctor = DoctorResult::from_checks(vec![DoctorCheck::new(
            "etw",
            CheckState::Degraded,
            "session absent",
        )]);
        let text = format_doctor(&doctor, Language::En);
        assert!(text.contains("Doctor summary"));
        assert!(text.contains("degraded"));
        assert!(text.contains("session absent"));

        let coverage = CoverageResult {
            spans: vec![],
            watched_ms: 0,
            machine_up_ms: 10_000,
            machine_off_ms: 5_000,
            share: 0.0,
            blind_while_up: vec![whymycmd_core::CoverageSpan::new(
                whymycmd_core::WatchKind::Window,
                1_000,
                2_000,
            )],
            blind_while_off: vec![],
            uncertain: vec!["power uncertain".into()],
            forensic_uncertain: vec![],
            black_box: None,
        };
        let text = format_coverage(&coverage, Language::En);
        assert!(text.contains("blind while up"));
        assert!(text.contains("power uncertain"));
        assert!(text.contains("machine off"));
    }

    #[test]
    fn rule_and_error_formatters() {
        let text = format_error(&Error::Elevated, Language::Tr);
        assert!(text.contains("Hata"));
        assert!(text.contains("çıkış kodu=2"));
        let version = format_version(&VersionResult::default(), Language::En);
        assert!(version.contains("whymycmd"));
    }
}
