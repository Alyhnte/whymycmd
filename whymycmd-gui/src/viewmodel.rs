//! Pure view-model helpers. Nothing in this module touches eframe state,
//! the filesystem, Windows APIs or the app facade, so it is cheap to test.

use std::cmp::Ordering;
use std::collections::HashSet;

use eframe::egui::Color32;
use whymycmd_app::{Pattern, PatternMode, Predicate, Rule};
use whymycmd_core::{
    CheckState, Confidence, EventFilter, EvidenceKind, Language, LaunchKind, Ms, ProcEvent,
    RuleAction, Verdict, WindowVisibility,
};

use crate::i18n::{self, Key};

/// Identity used to join a live notification with a stored event. PID alone is
/// not stable, so this mirrors `ProcEvent::identity_key`.
pub type Identity = (u32, Ms, String);

/// The six navigation pages of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Launches,
    Timeline,
    Rules,
    Stats,
    Sources,
    Export,
}

impl Page {
    pub const ALL: [Page; 6] = [
        Page::Launches,
        Page::Timeline,
        Page::Rules,
        Page::Stats,
        Page::Sources,
        Page::Export,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Page::Launches => i18n::text(Key::NavLaunches, lang),
            Page::Timeline => i18n::text(Key::NavTimeline, lang),
            Page::Rules => i18n::text(Key::NavRules, lang),
            Page::Stats => i18n::text(Key::NavStats, lang),
            Page::Sources => i18n::text(Key::NavSources, lang),
            Page::Export => i18n::text(Key::NavExport, lang),
        }
    }
}

/// Column a launch table is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Time,
    Image,
    Parent,
    Cause,
    Confidence,
    Risk,
}

impl SortKey {
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            SortKey::Time => i18n::text(Key::SortTime, lang),
            SortKey::Image => i18n::text(Key::SortImage, lang),
            SortKey::Parent => i18n::text(Key::SortParent, lang),
            SortKey::Cause => i18n::text(Key::SortCause, lang),
            SortKey::Confidence => i18n::text(Key::SortConfidence, lang),
            SortKey::Risk => i18n::text(Key::SortRisk, lang),
        }
    }
}

/// The filter controls shared by Launches, Timeline, Rules and Export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiFilter {
    pub text: String,
    pub console_only: bool,
    pub hidden_only: bool,
    pub unsigned_only: bool,
    pub min_risk: u8,
}

impl UiFilter {
    /// Convert to the facade's typed query. An empty search box is `None`, not
    /// `Some("")`, so a blank filter never changes matching semantics.
    pub fn to_event_filter(&self, from: Option<Ms>, to: Option<Ms>, limit: usize) -> EventFilter {
        let text = (!self.text.trim().is_empty()).then(|| self.text.trim().to_string());
        EventFilter {
            from,
            to,
            console_only: self.console_only,
            hidden_only: self.hidden_only,
            unsigned_only: self.unsigned_only,
            min_risk: (self.min_risk > 0).then_some(self.min_risk),
            text,
            limit: EventFilter::clamp_limit(limit),
        }
    }

    /// Local filtering for rows already held in memory (including live rows
    /// that are not in the database yet).
    pub fn matches(&self, event: &ProcEvent) -> bool {
        self.to_event_filter(None, None, 1).matches(event)
    }
}

/// One row in the launches table.
#[derive(Debug, Clone, PartialEq)]
pub struct EventRow {
    pub identity: Identity,
    pub event: ProcEvent,
    /// True when this event arrived through a live notification.
    pub live: bool,
}

/// Drop repeated identities, keeping the first observation. Stronger evidence
/// merging is the facade's job; the GUI only avoids drawing duplicates.
pub fn dedup_events(events: Vec<ProcEvent>) -> Vec<ProcEvent> {
    let mut seen = HashSet::new();
    events
        .into_iter()
        .filter(|event| seen.insert(event.identity_key()))
        .collect()
}

/// Turn facade events into rows, tagging the ones seen live.
pub fn build_rows(events: Vec<ProcEvent>, live: &HashSet<Identity>) -> Vec<EventRow> {
    dedup_events(events)
        .into_iter()
        .map(|event| {
            let identity = event.identity_key();
            EventRow {
                live: live.contains(&identity),
                identity,
                event,
            }
        })
        .collect()
}

/// Apply the UI filter to rows without touching the render loop's data.
pub fn filter_rows<'a>(rows: &'a [EventRow], filter: &UiFilter) -> Vec<&'a EventRow> {
    rows.iter()
        .filter(|row| filter.matches(&row.event))
        .collect()
}

fn compare_events(a: &ProcEvent, b: &ProcEvent, key: SortKey) -> Ordering {
    match key {
        SortKey::Time => a.start_time.cmp(&b.start_time),
        SortKey::Image => a
            .image_name
            .to_ascii_lowercase()
            .cmp(&b.image_name.to_ascii_lowercase()),
        SortKey::Parent => a
            .parent_image_name
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .cmp(
                &b.parent_image_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
            ),
        SortKey::Cause => a
            .attribution
            .as_ref()
            .map(|attr| attr.kind as u8)
            .unwrap_or(0)
            .cmp(
                &b.attribution
                    .as_ref()
                    .map(|attr| attr.kind as u8)
                    .unwrap_or(0),
            ),
        SortKey::Confidence => a.confidence.cmp(&b.confidence),
        SortKey::Risk => a.risk.score.cmp(&b.risk.score),
    }
}

/// Sort borrowed rows in place; ties always break on (time, pid, image) so the
/// order is deterministic even when the facade returns events from many sources.
pub fn sort_rows(rows: &mut [&EventRow], key: SortKey, descending: bool) {
    rows.sort_by(|a, b| {
        let primary = compare_events(&a.event, &b.event, key);
        let tie = (a.event.start_time, a.event.pid, a.event.image_name.as_str()).cmp(&(
            b.event.start_time,
            b.event.pid,
            b.event.image_name.as_str(),
        ));
        let order = primary.then(tie);
        if descending {
            order.reverse()
        } else {
            order
        }
    });
}

/// Localised short label for an attribution kind.
pub fn cause_key(kind: LaunchKind) -> Key {
    match kind {
        LaunchKind::Unknown => Key::CauseUnknown,
        LaunchKind::UserShell => Key::CauseUserShell,
        LaunchKind::ScheduledTask => Key::CauseScheduledTask,
        LaunchKind::RunKey => Key::CauseRunRegistry,
        LaunchKind::StartupFolder => Key::CauseStartupFolder,
        LaunchKind::Service => Key::CauseService,
        LaunchKind::WmiSubscription => Key::CauseWmiSubscription,
        LaunchKind::Installer => Key::CauseInstaller,
        LaunchKind::OfficeMacro => Key::CauseOfficeMacro,
        LaunchKind::BrowserOrDownload => Key::CauseBrowserOrDownload,
        LaunchKind::ImageFileExecutionOptions => Key::CauseIFE0,
        LaunchKind::ActiveSetup => Key::CauseActiveSetup,
        LaunchKind::LogonScript => Key::CauseLogonScript,
        LaunchKind::Terminal => Key::CauseTerminal,
        LaunchKind::DeveloperTool => Key::CauseDeveloperTool,
        LaunchKind::SystemComponent => Key::CauseSystemComponent,
        LaunchKind::RemoteAccess => Key::CauseRemoteAccess,
        LaunchKind::WinlogonHook => Key::CauseWinlogonHook,
        LaunchKind::ComServer => Key::CauseComServer,
    }
}

/// Cause column text. A named cause (task name, run key, service) keeps its
/// name after the localised kind so the operator still knows what fired.
pub fn cause_text(event: &ProcEvent, lang: Language) -> String {
    let Some(attribution) = &event.attribution else {
        return i18n::text(Key::CauseUnknown, lang).to_string();
    };
    let kind = i18n::text(cause_key(attribution.kind), lang);
    match &attribution.name {
        Some(name) if !name.trim().is_empty() => format!("{kind}: {name}"),
        _ => kind.to_string(),
    }
}

pub fn confidence_text(confidence: Confidence, lang: Language) -> &'static str {
    match confidence {
        Confidence::Inferred => i18n::text(Key::ConfInferred, lang),
        Confidence::High => i18n::text(Key::ConfHigh, lang),
        Confidence::Certain => i18n::text(Key::ConfCertain, lang),
    }
}

pub fn verdict_text(verdict: Verdict, lang: Language) -> &'static str {
    match verdict {
        Verdict::Calm => i18n::text(Key::VerdictCalm, lang),
        Verdict::Warn => i18n::text(Key::VerdictWarn, lang),
        Verdict::Alert => i18n::text(Key::VerdictAlert, lang),
    }
}

pub fn action_text(action: RuleAction, lang: Language) -> &'static str {
    match action {
        RuleAction::Allow => i18n::text(Key::ActionAllow, lang),
        RuleAction::Log => i18n::text(Key::ActionLog, lang),
        RuleAction::Notify => i18n::text(Key::ActionNotify, lang),
        RuleAction::Hide => i18n::text(Key::ActionHide, lang),
        RuleAction::Suspend => i18n::text(Key::ActionSuspend, lang),
        RuleAction::Kill => i18n::text(Key::ActionKill, lang),
        RuleAction::KillTree => i18n::text(Key::ActionKillTree, lang),
    }
}

pub fn check_state_text(state: CheckState, lang: Language) -> &'static str {
    match state {
        CheckState::Ok => i18n::text(Key::SourcesOk, lang),
        CheckState::Degraded => i18n::text(Key::SourcesDegraded, lang),
        CheckState::Missing => i18n::text(Key::SourcesMissing, lang),
        CheckState::Unknown => i18n::text(Key::SourcesUnknown, lang),
    }
}

/// Risk colour bands follow the core `Verdict` thresholds (40 / 70).
pub fn risk_color(score: u8) -> Color32 {
    match Verdict::from_score(score) {
        Verdict::Calm => Color32::from_rgb(0x4A, 0xC8, 0x8A),
        Verdict::Warn => Color32::from_rgb(0xE8, 0xB5, 0x4B),
        Verdict::Alert => Color32::from_rgb(0xF0, 0x62, 0x62),
    }
}

pub fn verdict_color(verdict: Verdict) -> Color32 {
    match verdict {
        Verdict::Calm => Color32::from_rgb(0x4A, 0xC8, 0x8A),
        Verdict::Warn => Color32::from_rgb(0xE8, 0xB5, 0x4B),
        Verdict::Alert => Color32::from_rgb(0xF0, 0x62, 0x62),
    }
}

pub fn check_state_color(state: CheckState) -> Color32 {
    match state {
        CheckState::Ok => Color32::from_rgb(0x4A, 0xC8, 0x8A),
        CheckState::Degraded => Color32::from_rgb(0xE8, 0xB5, 0x4B),
        CheckState::Missing => Color32::from_rgb(0xF0, 0x62, 0x62),
        CheckState::Unknown => Color32::from_rgb(0x8B, 0x95, 0xA5),
    }
}

/// Howard Hinnant's civil-from-days algorithm: UTC formatting without a
/// timezone crate, deterministic in tests and on every machine.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

/// `YYYY-MM-DD HH:MM:SS.mmm` in UTC.
pub fn format_utc(ms: Ms) -> String {
    let seconds = ms.div_euclid(1_000);
    let millis = ms.rem_euclid(1_000);
    let days = seconds.div_euclid(86_400);
    let within_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = within_day / 3_600;
    let minute = (within_day % 3_600) / 60;
    let second = within_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}")
}

/// Short human duration. Negative or unknown values render as a dash.
pub fn format_duration(ms: Option<i64>) -> String {
    let Some(ms) = ms else {
        return "-".to_string();
    };
    if ms < 0 {
        return "-".to_string();
    }
    if ms < 1_000 {
        return format!("{ms} ms");
    }
    if ms < 60_000 {
        return format!("{:.1} s", ms as f64 / 1_000.0);
    }
    let minutes = ms / 60_000;
    let seconds = (ms % 60_000) / 1_000;
    if minutes < 60 {
        return format!("{minutes} m {seconds} s");
    }
    format!("{} h {} m", ms / 3_600_000, (ms % 3_600_000) / 60_000)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Cut to a maximum number of characters, appending an ellipsis when cut.
pub fn truncate(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && head.chars().count() == max_chars {
        let mut shortened: String = head.chars().take(max_chars.saturating_sub(1)).collect();
        shortened.push('…');
        shortened
    } else {
        head
    }
}

/// First token of a command line, reduced to a lower-case base name. Used by
/// the Stats page as a coarse pattern label.
pub fn command_prefix(line: &str) -> String {
    let first = line.split_whitespace().next().unwrap_or("");
    let base = first
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(first)
        .trim_matches(['"', '\'']);
    let base = base.to_ascii_lowercase();
    if base.is_empty() {
        "-".to_string()
    } else {
        base
    }
}

pub fn base_name(text: &str) -> String {
    text.rsplit(['\\', '/'])
        .next()
        .unwrap_or(text)
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
}

/// Aggregated patterns drawn from the events currently held by the GUI.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatsModel {
    pub total: usize,
    pub console: usize,
    pub hidden: usize,
    pub unsigned: usize,
    pub average_risk: f64,
    pub calm: usize,
    pub warn: usize,
    pub alert: usize,
    pub top_images: Vec<(String, usize)>,
    pub top_parents: Vec<(String, usize)>,
    pub top_causes: Vec<(LaunchKind, usize)>,
    pub top_prefixes: Vec<(String, usize)>,
    pub sources: Vec<(EvidenceKind, usize)>,
}

fn top_counts<T: PartialEq + Clone + std::fmt::Debug>(
    items: impl IntoIterator<Item = T>,
    limit: usize,
) -> Vec<(T, usize)> {
    let mut counts: Vec<(T, usize)> = Vec::new();
    for item in items {
        match counts.iter_mut().find(|(existing, _)| *existing == item) {
            Some((_, count)) => *count += 1,
            None => counts.push((item, 1)),
        }
    }
    counts.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)))
    });
    counts.truncate(limit);
    counts
}

/// Build the Stats view from any set of events (stored + live + catch-up).
pub fn compute_stats(events: &[ProcEvent]) -> StatsModel {
    let total = events.len();
    let mut model = StatsModel {
        total,
        ..StatsModel::default()
    };
    let mut risk_sum: u64 = 0;
    let mut images = Vec::new();
    let mut parents = Vec::new();
    let mut causes = Vec::new();
    let mut prefixes = Vec::new();
    let mut sources = Vec::new();
    for event in events {
        if event.is_console_host() {
            model.console += 1;
        }
        if event.window == WindowVisibility::Hidden {
            model.hidden += 1;
        }
        if event.signature.status == whymycmd_core::SignatureStatus::Unsigned {
            model.unsigned += 1;
        }
        risk_sum += event.risk.score as u64;
        match event.risk.verdict {
            Verdict::Calm => model.calm += 1,
            Verdict::Warn => model.warn += 1,
            Verdict::Alert => model.alert += 1,
        }
        images.push(base_name(&event.image_name));
        if let Some(parent) = &event.parent_image_name {
            parents.push(base_name(parent));
        }
        if let Some(attribution) = &event.attribution {
            causes.push(attribution.kind);
        }
        if let Some(line) = &event.command_line {
            prefixes.push(command_prefix(line));
        }
        for kind in event.sources.iter() {
            sources.push(kind);
        }
    }
    if total > 0 {
        model.average_risk = risk_sum as f64 / total as f64;
    }
    model.top_images = top_counts(images, 8);
    model.top_parents = top_counts(parents, 8);
    model.top_causes = top_counts(causes, 8);
    model.top_prefixes = top_counts(prefixes, 8);
    model.sources = top_counts(sources, 14);
    model
}

/// Build a safe, local rule from the selected launch. Only literal predicates
/// are generated, so construction cannot fail on a bad user-supplied regex.
pub fn rule_from_event(event: &ProcEvent, name: &str, action: RuleAction) -> Rule {
    let mut predicates = vec![Predicate::Image(
        Pattern::new_ci(base_name(&event.image_name), PatternMode::Equals)
            .expect("a literal image pattern cannot fail"),
    )];
    if let Some(parent) = &event.parent_image_name {
        let parent = base_name(parent);
        if !parent.is_empty() {
            predicates.push(Predicate::Parent(
                Pattern::new_ci(parent, PatternMode::Equals)
                    .expect("a literal parent pattern cannot fail"),
            ));
        }
    }
    Rule::new(name, action, predicates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::{
        Confidence, LaunchAttribution, ProcEvent, RiskAssessment, SignatureInfo, SignatureStatus,
    };

    fn event(pid: u32, image: &str, start: Ms, risk: u8) -> ProcEvent {
        let mut event = ProcEvent::builder(pid, image, start)
            .risk(RiskAssessment::new(risk, vec![]))
            .signature(SignatureInfo::new(SignatureStatus::Unsigned))
            .window(WindowVisibility::Hidden)
            .source(EvidenceKind::Etw)
            .build();
        event.command_line = Some(format!("\"C:\\bin\\{image}\" /c whoami"));
        event.parent_image_name = Some("EXPLORER.EXE".to_string());
        event
    }

    fn attributed() -> ProcEvent {
        let mut event = event(9, "powershell.exe", 2_000, 75);
        event.attribution = Some(LaunchAttribution::new(
            LaunchKind::ScheduledTask,
            "test-sentence-key",
        ));
        event.attribution.as_mut().unwrap().name = Some("DailyScan".to_string());
        event.confidence = Confidence::High;
        event
    }

    #[test]
    fn ui_filter_maps_to_typed_filter_and_matches_in_memory() {
        let filter = UiFilter {
            text: " whoami ".to_string(),
            console_only: true,
            hidden_only: true,
            unsigned_only: true,
            min_risk: 40,
        };
        let typed = filter.to_event_filter(Some(1), Some(9), 0);
        assert_eq!(typed.text.as_deref(), Some("whoami"));
        assert_eq!(typed.from, Some(1));
        assert_eq!(typed.to, Some(9));
        assert_eq!(typed.min_risk, Some(40));
        assert!(typed.console_only && typed.hidden_only && typed.unsigned_only);
        assert_eq!(typed.limit, 1);
        assert!(filter.matches(&event(1, "cmd.exe", 5, 40)));
        assert!(!filter.matches(&event(2, "notepad.exe", 5, 40)));
        assert!(!filter.matches(&event(3, "cmd.exe", 5, 39)));

        let empty = UiFilter::default().to_event_filter(None, None, 100);
        assert!(empty.text.is_none());
        assert!(empty.min_risk.is_none());
    }

    #[test]
    fn dedup_rows_and_live_flags() {
        let mut first = event(1, "cmd.exe", 100, 10);
        first.mark("pid", EvidenceKind::Etw, Confidence::Certain);
        let duplicate = first.clone();
        let second = event(2, "pwsh.exe", 200, 50);
        let live: HashSet<Identity> = [second.identity_key()].into_iter().collect();
        let rows = build_rows(vec![first.clone(), duplicate, second.clone()], &live);
        assert_eq!(rows.len(), 2);
        assert!(!rows[0].live);
        assert!(rows[1].live);
        assert_eq!(rows[0].identity, first.identity_key());
        assert_eq!(dedup_events(vec![first, second]).len(), 2);
    }

    #[test]
    fn filtering_rows_keeps_both_stored_and_live() {
        let mut hidden = event(1, "cmd.exe", 100, 80);
        hidden.window = WindowVisibility::Hidden;
        let mut visible = event(2, "cmd.exe", 200, 80);
        visible.window = WindowVisibility::Visible;
        let rows = build_rows(vec![hidden, visible], &HashSet::new());
        let filtered = filter_rows(
            &rows,
            &UiFilter {
                hidden_only: true,
                ..UiFilter::default()
            },
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].event.pid, 1);
    }

    #[test]
    fn sorting_is_deterministic_and_respects_direction() {
        let rows = build_rows(
            vec![
                event(3, "b.exe", 300, 20),
                event(1, "a.exe", 100, 90),
                event(2, "c.exe", 200, 50),
            ],
            &HashSet::new(),
        );
        let mut borrowed: Vec<&EventRow> = rows.iter().collect();
        sort_rows(&mut borrowed, SortKey::Time, false);
        assert_eq!(
            borrowed.iter().map(|row| row.event.pid).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        sort_rows(&mut borrowed, SortKey::Time, true);
        assert_eq!(
            borrowed.iter().map(|row| row.event.pid).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        sort_rows(&mut borrowed, SortKey::Risk, false);
        assert_eq!(
            borrowed.iter().map(|row| row.event.pid).collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        sort_rows(&mut borrowed, SortKey::Risk, true);
        assert_eq!(
            borrowed.iter().map(|row| row.event.pid).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let mut ties = build_rows(
            vec![event(7, "z.exe", 42, 10), event(6, "a.exe", 42, 10)],
            &HashSet::new(),
        );
        let mut tie_refs: Vec<&EventRow> = ties.iter().collect();
        sort_rows(&mut tie_refs, SortKey::Time, false);
        assert_eq!(tie_refs[0].event.pid, 6);
        ties.reverse();
    }

    #[test]
    fn risk_bands_and_colours_match_core_thresholds() {
        assert_eq!(Verdict::from_score(39), Verdict::Calm);
        assert_eq!(Verdict::from_score(40), Verdict::Warn);
        assert_eq!(Verdict::from_score(70), Verdict::Alert);
        assert_eq!(risk_color(0), verdict_color(Verdict::Calm));
        assert_eq!(risk_color(55), verdict_color(Verdict::Warn));
        assert_eq!(risk_color(99), verdict_color(Verdict::Alert));
        assert_ne!(risk_color(39), risk_color(40));
        assert_ne!(risk_color(69), risk_color(70));
        assert_eq!(
            check_state_color(CheckState::Missing),
            Color32::from_rgb(0xF0, 0x62, 0x62)
        );
    }

    #[test]
    fn formatting_helpers_are_stable() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00.000");
        assert_eq!(format_utc(1_700_000_000_000), "2023-11-14 22:13:20.000");
        assert_eq!(format_duration(None), "-");
        assert_eq!(format_duration(Some(-1)), "-");
        assert_eq!(format_duration(Some(999)), "999 ms");
        assert_eq!(format_duration(Some(2_500)), "2.5 s");
        assert_eq!(format_duration(Some(125_000)), "2 m 5 s");
        assert_eq!(format_duration(Some(3_661_000)), "1 h 1 m");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(truncate("abcdef", 3), "ab…");
        assert_eq!(truncate("abc", 3), "abc");
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(
            command_prefix("\"C:\\Windows\\System32\\cmd.EXE\" /c echo"),
            "cmd.exe"
        );
        assert_eq!(command_prefix("   "), "-");
    }

    #[test]
    fn labels_and_causes_are_localised() {
        let attributed_event = attributed();
        let en = cause_text(&attributed_event, Language::En);
        let tr = cause_text(&attributed_event, Language::Tr);
        assert!(en.contains("Scheduled task") && en.contains("DailyScan"));
        assert!(tr.contains("Zamanlanmış görev") && tr.contains("DailyScan"));
        assert_eq!(
            cause_text(&event(1, "cmd.exe", 0, 0), Language::En),
            i18n::text(Key::CauseUnknown, Language::En)
        );
        assert_eq!(confidence_text(Confidence::Certain, Language::Tr), "Kesin");
        assert_eq!(verdict_text(Verdict::Warn, Language::En), "Warning");
        assert_eq!(
            action_text(RuleAction::KillTree, Language::Tr),
            "Ağacı sonlandır"
        );
        assert_eq!(
            check_state_text(CheckState::Degraded, Language::En),
            "Degraded"
        );
    }

    #[test]
    fn stats_summarise_patterns() {
        let mut events = vec![
            event(1, "cmd.exe", 100, 10),
            event(2, "cmd.exe", 200, 30),
            event(3, "pwsh.exe", 300, 80),
        ];
        events[2].attribution = Some(LaunchAttribution::new(LaunchKind::RunKey, "k"));
        let stats = compute_stats(&events);
        assert_eq!(stats.total, 3);
        assert_eq!(stats.console, 3);
        assert_eq!(stats.hidden, 3);
        assert_eq!(stats.unsigned, 3);
        assert_eq!(stats.calm, 2);
        assert_eq!(stats.warn, 0);
        assert_eq!(stats.alert, 1);
        assert!((stats.average_risk - 40.0).abs() < f64::EPSILON);
        assert_eq!(stats.top_images[0], ("cmd.exe".to_string(), 2));
        assert_eq!(stats.top_parents[0], ("explorer.exe".to_string(), 3));
        assert_eq!(stats.top_prefixes[0], ("cmd.exe".to_string(), 2));
        assert_eq!(stats.top_causes[0], (LaunchKind::RunKey, 1));
        assert_eq!(stats.sources[0], (EvidenceKind::Etw, 3));
        assert_eq!(compute_stats(&[]).average_risk, 0.0);
    }

    #[test]
    fn rule_from_launch_uses_literal_image_and_parent() {
        let rule = rule_from_event(&attributed(), "from-launch", RuleAction::Notify);
        assert_eq!(rule.name, "from-launch");
        assert!(rule.validate().is_ok());
        assert_eq!(rule.predicates.len(), 2);
        assert!(matches!(rule.predicates[0], Predicate::Image(_)));
        assert!(matches!(rule.predicates[1], Predicate::Parent(_)));
        let plain = rule_from_event(
            &ProcEvent::builder(1, "cmd.exe", 0).build(),
            "plain",
            RuleAction::Log,
        );
        assert_eq!(plain.predicates.len(), 1);
    }
}
