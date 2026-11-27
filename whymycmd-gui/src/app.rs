//! The egui window. All facade work happens on background threads; this
//! module only drains channels and paints typed results.

use std::collections::HashSet;
use std::sync::Arc;

use eframe::egui::{self, Color32};
use whymycmd_app::{
    App, BlackBoxStatusResult, CoverageResult, DoctorResult, ExportRequest, ExportResult,
    ListResult, RuleTestResult, RulesResult, SettingsResult, SourcesResult, TimelineResult,
    WhyAnswer,
};
use whymycmd_core::{EvidenceKind, ExportFormat, Language, Ms, ProcEvent, RuleAction, Verdict};

use crate::backend::{
    self, Backend, CatchUp, Command, Reply, CATCHUP_DAYS, DAY_MS, EXPORT_FORMATS,
};
use crate::i18n::{self, Key};
use crate::style::{self, Theme};
use crate::viewmodel::{
    self, action_text, build_rows, cause_text, check_state_color, check_state_text,
    confidence_text, filter_rows, format_bytes, format_duration, format_utc, risk_color,
    rule_from_event, sort_rows, truncate, verdict_color, verdict_text, EventRow, Identity, Page,
    SortKey, StatsModel, UiFilter,
};

#[derive(Debug, Clone)]
enum CatchUpState {
    Running,
    Done { count: usize },
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimelinePreset {
    Hour,
    Days3,
    All,
}

impl TimelinePreset {
    fn label(self, lang: Language) -> &'static str {
        match self {
            TimelinePreset::Hour => i18n::text(Key::PresetHour, lang),
            TimelinePreset::Days3 => i18n::text(Key::PresetDay3, lang),
            TimelinePreset::All => i18n::text(Key::PresetAll, lang),
        }
    }

    fn range(self) -> (Option<Ms>, Option<Ms>) {
        let now = whymycmd_core::time::now_ms();
        match self {
            TimelinePreset::Hour => (Some(now - 3_600_000), Some(now)),
            TimelinePreset::Days3 => (Some(now - CATCHUP_DAYS * DAY_MS), Some(now)),
            TimelinePreset::All => (None, None),
        }
    }
}

/// The application held by the render loop.
pub struct GuiApp {
    app: Arc<App>,
    backend: Backend,
    lang: Language,
    lang_from_settings: bool,
    page: Page,
    filter: UiFilter,
    sort_key: SortKey,
    descending: bool,
    events: Vec<ProcEvent>,
    live: HashSet<Identity>,
    rows: Vec<EventRow>,
    rows_dirty: bool,
    selected: Option<Identity>,
    status: String,
    catchup: CatchUpState,
    catchup_partial: Vec<String>,
    watch_active: bool,
    watch_starting: bool,
    last_watch: Option<whymycmd_app::WatchResult>,

    timeline_preset: TimelinePreset,
    timeline_events: Vec<ProcEvent>,
    timeline_pid: String,
    explanations: Vec<WhyAnswer>,

    rules: Option<RulesResult>,
    rule_hits: Option<RuleTestResult>,
    new_rule_name: String,
    new_rule_action: RuleAction,

    doctor: Option<DoctorResult>,
    sources: Option<SourcesResult>,
    blackbox: Option<BlackBoxStatusResult>,
    coverage: Option<CoverageResult>,

    export_format: ExportFormat,
    export_name: String,
    export_include_forensic: bool,
    export_result: Option<ExportResult>,
    _tray: Option<crate::tray::Tray>,
    theme: Theme,
    logo: egui::TextureHandle,
}

impl GuiApp {
    pub fn new(app: Arc<App>, tray: Option<crate::tray::Tray>, logo: egui::TextureHandle) -> Self {
        let lang = app
            .settings()
            .ok()
            .and_then(|settings| settings.language)
            .unwrap_or(Language::En);
        let lang_from_settings = true;
        let backend = backend::launch(app.clone());
        let mut gui = Self {
            app,
            backend,
            lang,
            lang_from_settings,
            page: Page::Launches,
            filter: UiFilter::default(),
            sort_key: SortKey::Time,
            descending: true,
            events: Vec::new(),
            live: HashSet::new(),
            rows: Vec::new(),
            rows_dirty: false,
            selected: None,
            status: String::new(),
            catchup: CatchUpState::Running,
            catchup_partial: Vec::new(),
            watch_active: false,
            watch_starting: false,
            last_watch: None,
            timeline_preset: TimelinePreset::Days3,
            timeline_events: Vec::new(),
            timeline_pid: String::new(),
            explanations: Vec::new(),
            rules: None,
            rule_hits: None,
            new_rule_name: String::new(),
            new_rule_action: RuleAction::Notify,
            doctor: None,
            sources: None,
            blackbox: None,
            coverage: None,
            export_format: ExportFormat::Jsonl,
            export_name: "launch-export.jsonl".to_string(),
            export_include_forensic: false,
            export_result: None,
            _tray: tray,
            theme: Theme::Midnight,
            logo,
        };
        gui.set_status(Key::CatchupPending, &[]);
        gui.refresh_all();
        gui
    }

    fn t(&self, key: Key) -> &'static str {
        i18n::text(key, self.lang)
    }

    fn set_status(&mut self, key: Key, replacements: &[(&str, String)]) {
        self.status = i18n::fill(self.t(key), replacements);
    }

    fn error(&mut self, message: String) {
        self.status = format!("{}: {}", self.t(Key::StatusError), message);
    }

    fn refresh_all(&mut self) {
        self.refresh_launches();
        self.refresh_timeline();
        self.backend.send(Command::RefreshDoctor);
        self.backend.send(Command::RefreshSources);
        self.backend.send(Command::RefreshBlackbox);
        self.backend.send(Command::RefreshRules);
        self.backend.send(Command::RefreshSettings);
        let (from, to) = TimelinePreset::Days3.range();
        self.backend.send(Command::RefreshCoverage {
            from: from.unwrap_or(0),
            to: to.unwrap_or_else(whymycmd_core::time::now_ms),
        });
    }

    fn refresh_launches(&mut self) {
        let filter = self.filter.to_event_filter(None, None, 10_000);
        self.backend.send(Command::RefreshLaunches(filter));
    }

    fn refresh_timeline(&mut self) {
        let (from, to) = self.timeline_preset.range();
        let filter = self.filter.to_event_filter(from, to, 10_000);
        self.backend.send(Command::RefreshTimeline(filter));
    }

    fn add_event(&mut self, event: ProcEvent, live: bool) {
        let identity = event.identity_key();
        if let Some(existing) = self
            .events
            .iter_mut()
            .find(|item| item.identity_key() == identity)
        {
            if live || event.evidence.len() > existing.evidence.len() {
                *existing = event;
            }
        } else {
            self.events.push(event);
        }
        if live {
            self.live.insert(identity);
        }
        self.rows_dirty = true;
    }

    fn add_catchup(&mut self, catchup: CatchUp) {
        let count = catchup.events.len();
        for event in catchup.events {
            self.add_event(event, false);
        }
        if catchup.partial.is_empty() {
            self.catchup_partial.clear();
        } else {
            self.catchup_partial.extend(catchup.partial);
        }
        match catchup.failed {
            Some(err) => {
                self.catchup = CatchUpState::Failed(err.clone());
                self.set_status(Key::CatchupFailed, &[("err", err)]);
            }
            None => {
                self.catchup = CatchUpState::Done { count };
                self.set_status(Key::CatchupDone, &[("n", count.to_string())]);
            }
        }
    }

    /// Drain all bounded channels. This is the only place the render loop
    /// touches backend state, and every call is non-blocking.
    fn pump(&mut self) {
        let mut incoming = Vec::new();
        self.backend
            .drain_observed(|observed| incoming.push(observed));
        for observed in incoming {
            self.add_event(observed.event, true);
        }
        let mut replies = Vec::new();
        self.backend.drain_replies(|reply| replies.push(reply));
        for reply in replies {
            self.handle_reply(reply);
        }
        if let Ok(catchup) = self.backend.catchup.try_recv() {
            self.add_catchup(catchup);
        }
        if self.rows_dirty {
            self.rows = build_rows(self.events.clone(), &self.live);
            self.rows_dirty = false;
        }
    }

    fn handle_reply(&mut self, reply: Reply) {
        match reply {
            Reply::Launches(ListResult { events, .. }) => {
                for event in events {
                    self.add_event(event, false);
                }
            }
            Reply::Timeline(TimelineResult { events, .. }) => {
                self.timeline_events = events.clone();
                for event in events {
                    self.add_event(event, false);
                }
            }
            Reply::Explanation(why) => {
                self.explanations = why.answers.clone();
                self.catchup_partial.extend(why.partial);
                for answer in &why.answers {
                    self.add_event(answer.event.clone(), false);
                }
                if let Some(first) = why.answers.first() {
                    self.selected = Some(first.event.identity_key());
                }
            }
            Reply::Doctor(doctor) => self.doctor = Some(doctor),
            Reply::Sources(sources) => self.sources = Some(sources),
            Reply::SourceChanged(change) => {
                self.set_status(Key::SourcesTitle, &[]);
                self.status
                    .push_str(&format!(": {} = {}", change.name, change.enabled));
                self.backend.send(Command::RefreshSources);
            }
            Reply::Blackbox(status) => self.blackbox = Some(status),
            Reply::BlackboxChanged(change) => {
                self.status = change.detail;
                self.backend.send(Command::RefreshBlackbox);
            }
            Reply::Rules(rules) => self.rules = Some(rules),
            Reply::RuleChanged(change) => {
                self.status = format!("{}: {}", change.name, change.enabled);
                self.backend.send(Command::RefreshRules);
            }
            Reply::RuleHits(hits) => self.rule_hits = Some(hits),
            Reply::Coverage(coverage) => self.coverage = Some(coverage),
            Reply::Export(result) => {
                self.export_result = Some(result.clone());
                self.status = result
                    .path
                    .unwrap_or_else(|| format!("{} bytes", result.bytes));
            }
            Reply::Settings(settings) => {
                self.apply_settings(settings);
            }
            Reply::Watch(watch) => {
                self.watch_active = false;
                self.watch_starting = false;
                self.last_watch = Some(watch.clone());
                self.status = format!(
                    "{} events={} source={}",
                    self.t(Key::LiveWatch),
                    watch.events,
                    watch.source.as_str()
                );
                for note in watch.partial {
                    self.catchup_partial.push(note);
                }
                self.refresh_launches();
            }
            Reply::Error(message) => self.error(message),
        }
    }

    fn apply_settings(&mut self, settings: SettingsResult) {
        if !self.lang_from_settings {
            if let Some(language) = settings.language {
                if language != self.lang {
                    self.lang = language;
                }
            }
            self.lang_from_settings = true;
        }
    }

    fn toggle_watch(&mut self) {
        if self.watch_active || self.watch_starting {
            self.backend.watch_stop.set();
            self.watch_active = false;
            self.set_status(Key::WatchOff, &[]);
        } else {
            self.backend.watch_stop.reset();
            self.watch_starting = true;
            self.set_status(Key::WatchOn, &[]);
            backend::start_watch(self.app.clone(), &self.backend);
        }
    }

    fn selected_event(&self) -> Option<&ProcEvent> {
        let identity = self.selected.clone()?;
        self.events
            .iter()
            .find(|event| event.identity_key() == identity)
    }

    fn render_header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .exact_height(64.0)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Image::new(&self.logo).fit_to_exact_size(egui::vec2(36.0, 36.0)));
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("whymycmd")
                                .size(18.0)
                                .strong()
                                .color(self.theme.accent()),
                        );
                        ui.label(
                            egui::RichText::new(self.t(Key::AppTitle))
                                .size(10.0)
                                .color(self.theme.muted()),
                        );
                    });
                    ui.add_space(10.0);
                    style::badge(ui, &truncate(&self.status, 42), self.theme.accent2());

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(self.t(Key::RefreshAll)).clicked() {
                            self.refresh_all();
                        }
                        let watch_label = if self.watch_active || self.watch_starting {
                            self.t(Key::WatchOff)
                        } else {
                            self.t(Key::WatchOn)
                        };
                        let watch =
                            ui.add(egui::Button::new(watch_label).fill(if self.watch_active {
                                self.theme.accent().gamma_multiply(0.30)
                            } else {
                                self.theme.card()
                            }));
                        if watch.clicked() {
                            self.toggle_watch();
                        }
                        if self.watch_active {
                            style::live_dot(ui, self.theme.accent());
                        }
                        ui.add_space(4.0);
                        let theme_name = match self.theme {
                            Theme::Midnight => self.t(Key::ThemeMidnight),
                            Theme::Slate => self.t(Key::ThemeSlate),
                            Theme::Light => self.t(Key::ThemeLight),
                        };
                        if ui
                            .button(format!("{}: {}", self.t(Key::ThemeLabel), theme_name))
                            .clicked()
                        {
                            self.theme = self.theme.next();
                            self.theme.apply(ctx);
                        }
                        let mut language_index = match self.lang {
                            Language::En => 0,
                            Language::Tr => 1,
                        };
                        let labels = [self.t(Key::English), self.t(Key::Turkish)];
                        let response = egui::ComboBox::from_label(self.t(Key::LanguageLabel))
                            .selected_text(labels[language_index])
                            .show_index(ui, &mut language_index, labels.len(), |i| labels[i]);
                        if response.changed() {
                            self.lang = if language_index == 0 {
                                Language::En
                            } else {
                                Language::Tr
                            };
                            self.lang_from_settings = false;
                            self.backend.send(Command::SetLanguage(self.lang));
                            self.set_status(Key::StatusReady, &[]);
                        }
                    });
                });
                ui.add_space(6.0);
            });
    }

    fn render_nav(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("navigation")
            .default_width(186.0)
            .min_width(150.0)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(self.t(Key::AppTitle).to_uppercase())
                        .size(9.0)
                        .color(self.theme.muted()),
                );
                ui.add_space(6.0);
                for page in Page::ALL {
                    let active = self.page == page;
                    let icon = match page {
                        Page::Launches => "◈",
                        Page::Timeline => "◷",
                        Page::Rules => "▤",
                        Page::Stats => "▦",
                        Page::Sources => "◉",
                        Page::Export => "⇩",
                    };
                    let text = format!("{icon}   {}", page.label(self.lang));
                    let button = ui.add(egui::Button::new(text).fill(if active {
                        self.theme.accent().gamma_multiply(0.28)
                    } else {
                        self.theme.card()
                    }));
                    if button.clicked() {
                        self.page = page;
                    }
                }
                ui.add_space(12.0);
                style::section(ui, self.t(Key::Status), self.theme);
                style::card(ui, self.theme, |ui| {
                    match &self.catchup {
                        CatchUpState::Running => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(self.t(Key::CatchupRunning));
                            });
                        }
                        CatchUpState::Done { count } => {
                            ui.label(i18n::fill(
                                self.t(Key::CatchupDone),
                                &[("n", count.to_string())],
                            ));
                        }
                        CatchUpState::Failed(err) => {
                            ui.colored_label(
                                Color32::from_rgb(0xF0, 0x62, 0x62),
                                format!("{}: {}", self.t(Key::CatchupFailed), truncate(err, 48)),
                            );
                        }
                    }
                    ui.label(
                        egui::RichText::new(format!(
                            "{} {}",
                            self.rows.len(),
                            self.t(Key::RowsSelection)
                        ))
                        .color(self.theme.muted()),
                    );
                    if !self.catchup_partial.is_empty() {
                        ui.colored_label(
                            Color32::from_rgb(0xE8, 0xB5, 0x4B),
                            format!(
                                "{}: {}",
                                self.t(Key::PartialWarnings),
                                self.catchup_partial.len()
                            ),
                        );
                    }
                });
            });
    }

    fn render_detail(&self, ctx: &egui::Context) {
        egui::SidePanel::right("detail")
            .default_width(370.0)
            .min_width(260.0)
            .show(ctx, |ui| {
                style::section(ui, self.t(Key::DetailTitle), self.theme);
                let Some(event) = self.selected_event() else {
                    style::empty_state(ui, self.theme, self.t(Key::DetailNone), "");
                    return;
                };
                let lang = self.lang;
                egui::ScrollArea::vertical()
                    .id_salt("detail_scroll")
                    .show(ui, |ui| {
                        style::card(ui, self.theme, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("{}", event.risk.score))
                                        .size(30.0)
                                        .strong()
                                        .color(verdict_color(event.risk.verdict)),
                                );
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new(verdict_text(event.risk.verdict, lang))
                                            .strong(),
                                    );
                                    ui.label(
                                        egui::RichText::new(truncate(&event.image_name, 30))
                                            .size(11.0)
                                            .color(self.theme.muted()),
                                    );
                                });
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&event.image_name);
                            if event.is_console_host() {
                                ui.colored_label(
                                    Color32::from_rgb(0x7A, 0xA9, 0xE0),
                                    self.t(Key::LiveBadge),
                                );
                            }
                        });
                        ui.label(format!("{}: {}", self.t(Key::Pid), event.pid));
                        ui.label(format!(
                            "{}: {}",
                            self.t(Key::Time),
                            format_utc(event.start_time)
                        ));
                        ui.label(format!(
                            "{}: {}",
                            self.t(Key::Parent),
                            event.parent_image_name.as_deref().unwrap_or("-")
                        ));
                        ui.label(format!(
                            "{}: {}",
                            self.t(Key::Cause),
                            cause_text(event, lang)
                        ));
                        ui.label(format!(
                            "{}: {}",
                            self.t(Key::Confidence),
                            confidence_text(event.confidence, lang)
                        ));
                        ui.horizontal(|ui| {
                            ui.label(format!("{}:", self.t(Key::Verdict)));
                            ui.colored_label(
                                verdict_color(event.risk.verdict),
                                format!(
                                    "{} / {}",
                                    verdict_text(event.risk.verdict, lang),
                                    event.risk.score
                                ),
                            );
                        });
                        ui.label(format!(
                            "{}: {}",
                            self.t(Key::Lifetime),
                            format_duration(event.lifetime_ms())
                        ));
                        if let Some(path) = &event.image_path {
                            ui.label(format!("{}: {}", self.t(Key::Image), path));
                        }
                        if let Some(user) = &event.user_name {
                            ui.label(format!("{}: {}", self.t(Key::User), user));
                        }
                        ui.label(format!(
                            "{}: {} ({})",
                            self.t(Key::Session),
                            event.session_id,
                            if event.elevated {
                                self.t(Key::Yes)
                            } else {
                                self.t(Key::No)
                            }
                        ));
                        if let Some(hash) = &event.sha256 {
                            ui.label(format!("{}: {}", self.t(Key::Sha256), truncate(hash, 40)));
                        }

                        ui.collapsing(self.t(Key::SectionEvidence), |ui| {
                            if event.evidence.is_empty() {
                                ui.label(self.t(Key::NoneText));
                            }
                            for item in &event.evidence {
                                ui.label(format!(
                                    "{} <- {} ({})",
                                    item.field,
                                    item.from.as_str(),
                                    confidence_text(item.confidence, lang)
                                ));
                            }
                            ui.label(format!(
                                "{}: {}",
                                self.t(Key::Source),
                                event
                                    .sources
                                    .iter()
                                    .map(|kind| kind.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                            ui.label(format!(
                                "{}: {:?}",
                                self.t(Key::Signature),
                                event.signature.status
                            ));
                            if let Some(publisher) = &event.signature.publisher {
                                ui.label(publisher);
                            }
                        });

                        ui.collapsing(self.t(Key::SectionCommand), |ui| {
                            ui.label(format!(
                                "{}: {}",
                                self.t(Key::RawCommand),
                                event.command_line.as_deref().unwrap_or("-")
                            ));
                            if let Some(decoded) = &event.decoded {
                                ui.label(format!(
                                    "{}: {}",
                                    self.t(Key::DecodedCommand),
                                    decoded.unwrapped.as_deref().unwrap_or("-")
                                ));
                                if let Some(script) = &decoded.script {
                                    ui.label(format!(
                                        "{}: {}",
                                        self.t(Key::Traits),
                                        truncate(script, 180)
                                    ));
                                }
                                ui.label(format!(
                                    "{}: {:?} ({})",
                                    self.t(Key::Source),
                                    decoded.traits,
                                    decoded.from.as_str()
                                ));
                            } else {
                                ui.label(self.t(Key::NoneText));
                            }
                        });

                        ui.collapsing(self.t(Key::SectionAncestry), |ui| {
                            if event.chain.is_empty() {
                                ui.label(self.t(Key::NoneText));
                            }
                            for link in &event.chain {
                                ui.label(format!(
                                    "{} | {}: {} | {}: {} | {}: {:?}",
                                    link.pid,
                                    self.t(Key::Image),
                                    link.image_name,
                                    self.t(Key::Alive),
                                    if link.alive {
                                        self.t(Key::Yes)
                                    } else {
                                        self.t(Key::No)
                                    },
                                    self.t(Key::Signature),
                                    link.signature
                                ));
                                if let Some(line) = &link.command_line {
                                    ui.label(format!("  {}", truncate(line, 90)));
                                }
                            }
                        });

                        ui.collapsing(self.t(Key::SectionNetwork), |ui| {
                            if event.network.is_empty() {
                                ui.label(self.t(Key::NoneText));
                            }
                            for touch in &event.network {
                                ui.label(format!(
                                    "{} {} -> {} ({}) @ {}",
                                    touch.protocol,
                                    self.t(Key::Destination),
                                    touch.destination,
                                    touch.resolved.as_deref().unwrap_or("-"),
                                    format_utc(touch.at)
                                ));
                            }
                        });

                        ui.collapsing(self.t(Key::SectionHistory), |ui| {
                            if let Some(prefetch) = &event.history.prefetch {
                                ui.label(format!(
                                    "{}: {} / {}: {:?}",
                                    self.t(Key::LastRun),
                                    prefetch
                                        .last_run
                                        .map(format_utc)
                                        .unwrap_or_else(|| self.t(Key::NoneText).to_string()),
                                    self.t(Key::Count),
                                    prefetch.count
                                ));
                            }
                            if let Some(bam) = event.history.bam {
                                ui.label(format!("BAM: {}", format_utc(bam)));
                            }
                            if let Some(assist) = &event.history.user_assist {
                                ui.label(format!(
                                    "UserAssist: {} / {}",
                                    assist
                                        .last_run
                                        .map(format_utc)
                                        .unwrap_or_else(|| self.t(Key::NoneText).to_string()),
                                    assist.count.unwrap_or(0)
                                ));
                            }
                            if let Some(amcache) = &event.history.amcache {
                                ui.label(format!(
                                    "{}: {} / {}",
                                    self.t(Key::FirstSeen),
                                    amcache
                                        .first_seen
                                        .map(format_utc)
                                        .unwrap_or_else(|| self.t(Key::NoneText).to_string()),
                                    amcache.sha1.as_deref().unwrap_or("-")
                                ));
                            }
                            if !event.history.prefetch.is_some()
                                && event.history.bam.is_none()
                                && event.history.user_assist.is_none()
                                && event.history.amcache.is_none()
                            {
                                ui.label(self.t(Key::NoneText));
                            }
                        });

                        ui.collapsing(self.t(Key::SectionRisk), |ui| {
                            for factor in &event.risk.factors {
                                ui.horizontal(|ui| {
                                    ui.colored_label(
                                        if factor.weight >= 0 {
                                            Color32::from_rgb(0xF0, 0x62, 0x62)
                                        } else {
                                            Color32::from_rgb(0x4A, 0xC8, 0x8A)
                                        },
                                        format!("{} {:+}", factor.key, factor.weight),
                                    );
                                    ui.label(truncate(&factor.detail, 60));
                                });
                            }
                            if event.risk.factors.is_empty() {
                                ui.label(self.t(Key::NoneText));
                            }
                        });

                        ui.collapsing(self.t(Key::SectionCoverage), |ui| {
                            if let Some(coverage) = &self.coverage {
                                ui.label(format!(
                                    "{}: {:.1}%",
                                    self.t(Key::CoverageShare),
                                    coverage.share * 100.0
                                ));
                                ui.label(format!(
                                    "{}: {}",
                                    self.t(Key::CoverageWatched),
                                    format_duration(Some(coverage.watched_ms))
                                ));
                                ui.label(format!(
                                    "{}: {}",
                                    self.t(Key::CoverageUp),
                                    format_duration(Some(coverage.machine_up_ms))
                                ));
                                ui.label(format!(
                                    "{}: {}",
                                    self.t(Key::CoverageBlind),
                                    coverage.blind_while_up.len()
                                ));
                                for note in &coverage.uncertain {
                                    ui.label(truncate(note, 100));
                                }
                            } else {
                                ui.label(self.t(Key::NoneText));
                            }
                        });

                        ui.collapsing(self.t(Key::SectionWarnings), |ui| {
                            let mut warnings = event.partial.clone();
                            warnings.extend(self.catchup_partial.iter().cloned());
                            if warnings.is_empty() {
                                ui.label(self.t(Key::NoneText));
                            }
                            for warning in warnings {
                                ui.colored_label(
                                    Color32::from_rgb(0xE8, 0xB5, 0x4B),
                                    truncate(&warning, 120),
                                );
                            }
                        });
                    });
            });
    }

    fn render_launches(&mut self, ui: &mut egui::Ui) {
        ui.heading(
            egui::RichText::new(self.t(Key::NavLaunches))
                .size(20.0)
                .strong(),
        );
        let overview: StatsModel = viewmodel::compute_stats(&self.events);
        let tile_width = (ui.available_width() - 50.0) / 5.0;
        ui.horizontal(|ui| {
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsTotal),
                &overview.total.to_string(),
                self.theme.accent(),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsConsole),
                &overview.console.to_string(),
                self.theme.accent2(),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsHidden),
                &overview.hidden.to_string(),
                Color32::from_rgb(0xE8, 0xB5, 0x4B),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsUnsigned),
                &overview.unsigned.to_string(),
                Color32::from_rgb(0xF0, 0x62, 0x62),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsAverageRisk),
                &format!("{:.0}", overview.average_risk),
                Color32::from_rgb(0x7A, 0xA9, 0xE0),
                tile_width,
            );
        });
        ui.add_space(6.0);
        let (search_hint, console_hint, hidden_hint, unsigned_hint, min_risk_hint) = (
            self.t(Key::SearchHint),
            self.t(Key::FilterConsole),
            self.t(Key::FilterHidden),
            self.t(Key::FilterUnsigned),
            self.t(Key::MinRisk),
        );
        style::card(ui, self.theme, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter.text)
                        .hint_text(search_hint)
                        .desired_width(220.0),
                );
                ui.checkbox(&mut self.filter.console_only, console_hint);
                ui.checkbox(&mut self.filter.hidden_only, hidden_hint);
                ui.checkbox(&mut self.filter.unsigned_only, unsigned_hint);
                ui.label(format!("{} {}", min_risk_hint, self.filter.min_risk));
                ui.add(egui::Slider::new(&mut self.filter.min_risk, 0..=100).show_value(false));
            });
        });
        let sort_keys = [
            SortKey::Time,
            SortKey::Image,
            SortKey::Parent,
            SortKey::Cause,
            SortKey::Confidence,
            SortKey::Risk,
        ];
        let sort_labels: Vec<&'static str> =
            sort_keys.iter().map(|key| key.label(self.lang)).collect();
        let sort_by_label = self.t(Key::SortBy);
        ui.horizontal(|ui| {
            let mut sort_index = sort_keys
                .iter()
                .position(|key| *key == self.sort_key)
                .unwrap_or(0);
            let response = egui::ComboBox::from_label(sort_by_label)
                .selected_text(sort_labels[sort_index])
                .show_index(ui, &mut sort_index, sort_labels.len(), |i| sort_labels[i]);
            if response.changed() {
                self.sort_key = sort_keys[sort_index];
            }
            let direction = if self.descending {
                self.t(Key::Descending)
            } else {
                self.t(Key::Ascending)
            };
            if ui.button(direction).clicked() {
                self.descending = !self.descending;
            }
            if ui.button(self.t(Key::Refresh)).clicked() {
                self.refresh_launches();
            }
            if self.watch_active || self.watch_starting {
                ui.colored_label(Color32::from_rgb(0x7A, 0xA9, 0xE0), self.t(Key::LiveBadge));
            }
        });

        let lang = self.lang;
        let mut selected = self.selected.clone();
        let mut sorted = filter_rows(&self.rows, &self.filter);
        sort_rows(&mut sorted, self.sort_key, self.descending);
        ui.label(
            egui::RichText::new(format!("{} {}", sorted.len(), self.t(Key::RowsSelection)))
                .color(self.theme.muted()),
        );
        if sorted.is_empty() {
            style::empty_state(
                ui,
                self.theme,
                self.t(Key::NoLaunches),
                self.t(Key::NoLaunchesHint),
            );
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("launches_scroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("launches_grid")
                    .num_columns(7)
                    .striped(true)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong(i18n::text(Key::ColTime, lang));
                        ui.strong(i18n::text(Key::ColImage, lang));
                        ui.strong(i18n::text(Key::ColParent, lang));
                        ui.strong(i18n::text(Key::ColCause, lang));
                        ui.strong(i18n::text(Key::ColConfidence, lang));
                        ui.strong(i18n::text(Key::ColRisk, lang));
                        ui.strong(i18n::text(Key::ColSource, lang));
                        ui.end_row();
                        for row in &sorted {
                            let event = &row.event;
                            ui.label(format_utc(event.start_time));
                            if ui
                                .selectable_label(
                                    selected == Some(row.identity.clone()),
                                    truncate(&event.image_name, 26),
                                )
                                .clicked()
                            {
                                selected = Some(row.identity.clone());
                            }
                            ui.label(truncate(
                                event.parent_image_name.as_deref().unwrap_or("-"),
                                20,
                            ));
                            ui.label(truncate(&cause_text(event, lang), 30));
                            let confidence_color = match event.confidence {
                                whymycmd_core::Confidence::Certain => self.theme.accent(),
                                whymycmd_core::Confidence::High => self.theme.accent2(),
                                whymycmd_core::Confidence::Inferred => self.theme.muted(),
                            };
                            style::badge(
                                ui,
                                confidence_text(event.confidence, lang),
                                confidence_color,
                            );
                            style::badge(
                                ui,
                                &format!(
                                    "{} {}",
                                    event.risk.score,
                                    verdict_text(event.risk.verdict, lang)
                                ),
                                risk_color(event.risk.score),
                            );
                            let sources = event
                                .sources
                                .iter()
                                .map(|kind| kind.as_str())
                                .collect::<Vec<_>>()
                                .join(",");
                            ui.label(truncate(&sources, 24));
                            ui.end_row();
                        }
                    });
            });
        self.selected = selected;
    }

    fn render_timeline(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Key::NavTimeline));
        ui.label(self.t(Key::TimelineHint));
        ui.horizontal(|ui| {
            let mut preset = self.timeline_preset;
            for candidate in [
                TimelinePreset::Hour,
                TimelinePreset::Days3,
                TimelinePreset::All,
            ] {
                if ui
                    .selectable_label(preset == candidate, candidate.label(self.lang))
                    .clicked()
                {
                    preset = candidate;
                }
            }
            if preset != self.timeline_preset {
                self.timeline_preset = preset;
                self.refresh_timeline();
            }
            if ui.button(self.t(Key::Refresh)).clicked() {
                self.refresh_timeline();
            }
        });
        let pid_hint = self.t(Key::TimelinePid);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.timeline_pid)
                    .hint_text(pid_hint)
                    .desired_width(120.0),
            );
            if ui.button(self.t(Key::TimelineExplain)).clicked() {
                if let Ok(pid) = self.timeline_pid.trim().parse::<u32>() {
                    self.backend.send(Command::ExplainPid(pid));
                }
            }
        });
        let (from, to) = self.timeline_preset.range();
        ui.label(format!(
            "{} {} - {} {}",
            self.t(Key::TimelineFrom),
            from.map(format_utc)
                .unwrap_or_else(|| self.t(Key::PresetAll).to_string()),
            self.t(Key::TimelineTo),
            to.map(format_utc)
                .unwrap_or_else(|| self.t(Key::PresetAll).to_string()),
        ));

        let lang = self.lang;
        let mut selected = self.selected.clone();
        let mut stored = self.timeline_events.clone();
        stored.sort_by_key(|event| (event.start_time, event.pid));
        egui::ScrollArea::vertical()
            .id_salt("timeline_scroll")
            .show(ui, |ui| {
                ui.strong(self.t(Key::TimelineStored));
                if stored.is_empty() {
                    ui.label(self.t(Key::TimelineEmpty));
                }
                for event in &stored {
                    if ui
                        .selectable_label(
                            selected == Some(event.identity_key()),
                            format!(
                                "{} | {} | {} | {}",
                                format_utc(event.start_time),
                                event.pid,
                                truncate(&event.image_name, 24),
                                cause_text(event, lang)
                            ),
                        )
                        .clicked()
                    {
                        selected = Some(event.identity_key());
                    }
                }
                ui.separator();
                ui.strong(self.t(Key::TimelineAnswers));
                if self.explanations.is_empty() {
                    ui.label(self.t(Key::TimelineEmpty));
                }
                for answer in &self.explanations {
                    ui.label(format!(
                        "{:?} | {} | {} | {}{}",
                        answer.source,
                        answer.pid,
                        answer.image_name,
                        if answer.reconstructed {
                            format!("{} | ", i18n::text(Key::Reconstructed, lang))
                        } else {
                            String::new()
                        },
                        answer.note.as_deref().unwrap_or("")
                    ));
                    if ui
                        .button(format!("{} {}", i18n::text(Key::Pid, lang), answer.pid))
                        .clicked()
                    {
                        selected = Some(answer.event.identity_key());
                    }
                }
            });
        self.selected = selected;
    }

    fn render_rules(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Key::RulesTitle));
        let mut toggles: Vec<(String, bool)> = Vec::new();
        let mut removals: Vec<String> = Vec::new();
        ui.horizontal(|ui| {
            if ui.button(self.t(Key::Refresh)).clicked() {
                self.backend.send(Command::RefreshRules);
            }
            if ui.button(self.t(Key::RulesDryRun)).clicked() {
                let filter = self.filter.to_event_filter(None, None, 10_000);
                self.backend.send(Command::TestRules(filter));
                self.set_status(Key::StatusBusy, &[]);
            }
            let mut enforcement = self
                .rules
                .as_ref()
                .is_some_and(|rules| rules.enforcement_enabled);
            if ui
                .checkbox(&mut enforcement, self.t(Key::RulesEnforcement))
                .changed()
            {
                self.backend.send(Command::SetEnforcement(enforcement));
            }
        });
        let name_hint = self.t(Key::RuleNamePlaceholder);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.new_rule_name)
                    .hint_text(name_hint)
                    .desired_width(180.0),
            );
            let mut action_index = match self.new_rule_action {
                RuleAction::Allow => 0,
                RuleAction::Log => 1,
                RuleAction::Notify => 2,
                RuleAction::Hide => 3,
                RuleAction::Suspend => 4,
                RuleAction::Kill => 5,
                RuleAction::KillTree => 6,
            };
            let labels = [
                self.t(Key::ActionAllow),
                self.t(Key::ActionLog),
                self.t(Key::ActionNotify),
                self.t(Key::ActionHide),
                self.t(Key::ActionSuspend),
                self.t(Key::ActionKill),
                self.t(Key::ActionKillTree),
            ];
            let response = egui::ComboBox::from_label(self.t(Key::RuleAction))
                .selected_text(labels[action_index])
                .show_index(ui, &mut action_index, labels.len(), |i| labels[i]);
            if response.changed() {
                self.new_rule_action = [
                    RuleAction::Allow,
                    RuleAction::Log,
                    RuleAction::Notify,
                    RuleAction::Hide,
                    RuleAction::Suspend,
                    RuleAction::Kill,
                    RuleAction::KillTree,
                ][action_index];
            }
            let add = ui.button(self.t(Key::RulesAddFromLaunch)).clicked();
            if add {
                if let Some(event) = self.selected_event() {
                    let name = if self.new_rule_name.trim().is_empty() {
                        format!("from-{}", viewmodel::base_name(&event.image_name))
                    } else {
                        self.new_rule_name.clone()
                    };
                    let rule = rule_from_event(event, &name, self.new_rule_action);
                    self.backend.send(Command::AddRule(rule));
                    self.set_status(Key::StatusBusy, &[]);
                } else {
                    self.set_status(Key::RulesNoSelection, &[]);
                }
            }
        });

        egui::ScrollArea::vertical()
            .id_salt("rules_scroll")
            .show(ui, |ui| {
                match &self.rules {
                    Some(rules) => {
                        for warning in &rules.untrusted {
                            ui.colored_label(
                                Color32::from_rgb(0xF0, 0x62, 0x62),
                                format!(
                                    "{}: {}",
                                    self.t(Key::RulesUntrusted),
                                    truncate(warning, 80)
                                ),
                            );
                        }
                        if rules.rules.is_empty() {
                            ui.label(self.t(Key::RulesEmpty));
                        }
                        egui::Grid::new("rules_grid")
                            .num_columns(5)
                            .striped(true)
                            .show(ui, |ui| {
                                ui.strong(self.t(Key::RulesName));
                                ui.strong(self.t(Key::RulesEnabled));
                                ui.strong(self.t(Key::RuleAction));
                                ui.strong(self.t(Key::SortBy));
                                ui.strong(self.t(Key::RulesRemove));
                                ui.end_row();
                                for rule in &rules.rules {
                                    ui.label(truncate(&rule.name, 32));
                                    let mut enabled = rule.enabled;
                                    if ui.checkbox(&mut enabled, "").changed() {
                                        toggles.push((rule.name.clone(), enabled));
                                    }
                                    ui.label(action_text(rule.action, self.lang));
                                    ui.label(format!(
                                        "p{} / {} pred",
                                        rule.priority,
                                        rule.predicates.len()
                                    ));
                                    if ui.button(self.t(Key::RulesRemove)).clicked() {
                                        removals.push(rule.name.clone());
                                    }
                                    ui.end_row();
                                }
                            });
                    }
                    None => {
                        ui.label(self.t(Key::StatusBusy));
                    }
                }
                if let Some(hits) = &self.rule_hits {
                    ui.separator();
                    ui.label(format!("{}: {}", self.t(Key::RulesTested), hits.tested));
                    for hit in &hits.hits {
                        ui.label(format!(
                            "{} | {}: {} | {}: {}",
                            hit.rule_name,
                            self.t(Key::RulesHits),
                            hit.count,
                            self.t(Key::RulesGuardBlocked),
                            hit.guard_blocked
                        ));
                    }
                }
            });
        for (name, enabled) in toggles {
            self.backend.send(Command::ToggleRule(name, enabled));
        }
        for name in removals {
            self.backend.send(Command::RemoveRule(name));
        }
    }

    fn render_stats(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Key::StatsTitle));
        let stats: StatsModel = viewmodel::compute_stats(&self.events);
        let tile_width = (ui.available_width() - 50.0) / 5.0;
        ui.horizontal(|ui| {
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsTotal),
                &stats.total.to_string(),
                self.theme.accent(),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsConsole),
                &stats.console.to_string(),
                self.theme.accent2(),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsHidden),
                &stats.hidden.to_string(),
                Color32::from_rgb(0xE8, 0xB5, 0x4B),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsUnsigned),
                &stats.unsigned.to_string(),
                Color32::from_rgb(0xF0, 0x62, 0x62),
                tile_width,
            );
            style::stat_tile(
                ui,
                self.theme,
                self.t(Key::StatsAverageRisk),
                &format!("{:.1}", stats.average_risk),
                Color32::from_rgb(0x7A, 0xA9, 0xE0),
                tile_width,
            );
        });
        egui::ScrollArea::vertical()
            .id_salt("stats_scroll")
            .show(ui, |ui| {
                style::section(ui, self.t(Key::StatsVerdicts), self.theme);
                style::bars(
                    ui,
                    self.theme,
                    &[
                        (
                            self.t(Key::VerdictCalm).to_string(),
                            stats.calm,
                            verdict_color(Verdict::Calm),
                        ),
                        (
                            self.t(Key::VerdictWarn).to_string(),
                            stats.warn,
                            verdict_color(Verdict::Warn),
                        ),
                        (
                            self.t(Key::VerdictAlert).to_string(),
                            stats.alert,
                            verdict_color(Verdict::Alert),
                        ),
                    ],
                );
                ui.add_space(6.0);
                self.render_counts(ui, self.t(Key::StatsTopImages), &stats.top_images);
                self.render_counts(ui, self.t(Key::StatsTopParents), &stats.top_parents);
                let causes: Vec<(String, usize)> = stats
                    .top_causes
                    .iter()
                    .map(|(kind, count)| {
                        (
                            i18n::text(viewmodel::cause_key(*kind), self.lang).to_string(),
                            *count,
                        )
                    })
                    .collect();
                self.render_counts(ui, self.t(Key::StatsTopCauses), &causes);
                self.render_counts(ui, self.t(Key::StatsTopPrefixes), &stats.top_prefixes);
                let sources: Vec<(String, usize)> = stats
                    .sources
                    .iter()
                    .map(|(kind, count)| (kind.as_str().to_string(), *count))
                    .collect();
                self.render_counts(ui, self.t(Key::StatsSources), &sources);
            });
    }

    fn render_counts(&self, ui: &mut egui::Ui, title: &str, counts: &[(String, usize)]) {
        ui.strong(title);
        if counts.is_empty() {
            ui.label(self.t(Key::NoneText));
        }
        for (label, count) in counts {
            ui.label(format!("{} - {}", truncate(label, 36), count));
        }
        ui.add_space(6.0);
    }

    fn render_sources(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Key::SourcesTitle));
        let mut toggles: Vec<(EvidenceKind, bool)> = Vec::new();
        let mut blackbox: Option<bool> = None;
        ui.horizontal(|ui| {
            if ui.button(self.t(Key::Refresh)).clicked() {
                self.backend.send(Command::RefreshDoctor);
                self.backend.send(Command::RefreshSources);
                self.backend.send(Command::RefreshBlackbox);
            }
            let (from, to) = TimelinePreset::Days3.range();
            if ui.button(self.t(Key::CoverageShare)).clicked() {
                self.backend.send(Command::RefreshCoverage {
                    from: from.unwrap_or(0),
                    to: to.unwrap_or_else(whymycmd_core::time::now_ms),
                });
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("sources_scroll")
            .show(ui, |ui| {
                ui.strong(self.t(Key::SourcesDoctor));
                if let Some(doctor) = &self.doctor {
                    for check in &doctor.checks {
                        ui.horizontal(|ui| {
                            ui.colored_label(
                                check_state_color(check.state),
                                check_state_text(check.state, self.lang),
                            );
                            ui.label(format!("{}: {}", check.name, truncate(&check.detail, 100)));
                        });
                    }
                } else {
                    ui.label(self.t(Key::StatusBusy));
                }
                ui.separator();
                ui.strong(self.t(Key::SourcesTitle));
                if let Some(sources) = &self.sources {
                    egui::Grid::new("sources_grid")
                        .num_columns(5)
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong(self.t(Key::Source));
                            ui.strong(self.t(Key::Status));
                            ui.strong(self.t(Key::RulesEnabled));
                            ui.strong(self.t(Key::SourcesLossless));
                            ui.strong(self.t(Key::Status));
                            ui.end_row();
                            for source in &sources.sources {
                                ui.label(&source.name);
                                ui.colored_label(
                                    check_state_color(source.state),
                                    check_state_text(source.state, self.lang),
                                );
                                let mut enabled = source.enabled;
                                if ui.checkbox(&mut enabled, "").changed() {
                                    toggles.push((source.kind, enabled));
                                }
                                ui.label(if source.lossless {
                                    self.t(Key::Yes)
                                } else {
                                    self.t(Key::No)
                                });
                                ui.label(truncate(&source.detail, 40));
                                ui.end_row();
                            }
                        });
                }
                ui.separator();
                ui.strong(self.t(Key::BlackboxTitle));
                if let Some(status) = &self.blackbox {
                    ui.label(format!(
                        "{}: {}",
                        self.t(Key::BlackboxStatus),
                        if status.enabled {
                            self.t(Key::Yes)
                        } else {
                            self.t(Key::No)
                        }
                    ));
                    for session in &status.sessions {
                        ui.label(format!(
                            "{} | {}: {} | {}: {}",
                            session.name,
                            self.t(Key::Status),
                            if session.running {
                                self.t(Key::Yes)
                            } else {
                                self.t(Key::No)
                            },
                            self.t(Key::ExportBytes),
                            format_bytes(session.size_bytes)
                        ));
                    }
                    if let Some(range) = &status.retained {
                        ui.label(format!(
                            "{}: {} - {}",
                            self.t(Key::BlackboxRetained),
                            format_utc(range.from),
                            format_utc(range.to)
                        ));
                    }
                    for note in &status.detail {
                        ui.label(truncate(note, 100));
                    }
                    if ui.button(self.t(Key::BlackboxOn)).clicked() {
                        blackbox = Some(true);
                    }
                    if ui.button(self.t(Key::BlackboxOff)).clicked() {
                        blackbox = Some(false);
                    }
                } else {
                    ui.label(self.t(Key::StatusBusy));
                }
                ui.separator();
                ui.strong(self.t(Key::SectionCoverage));
                if let Some(coverage) = &self.coverage {
                    ui.label(format!(
                        "{}: {:.1}%",
                        self.t(Key::CoverageShare),
                        coverage.share * 100.0
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.t(Key::CoverageWatched),
                        format_duration(Some(coverage.watched_ms))
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.t(Key::CoverageUp),
                        format_duration(Some(coverage.machine_up_ms))
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.t(Key::CoverageBlind),
                        coverage.blind_while_up.len()
                    ));
                    ui.label(format!(
                        "{}: {}",
                        self.t(Key::CoverageUncertain),
                        coverage.uncertain.len()
                    ));
                }
            });
        for (kind, enabled) in toggles {
            self.backend.send(Command::SourceToggle(kind, enabled));
        }
        if let Some(enabled) = blackbox {
            self.backend.send(Command::Blackbox(enabled));
        }
    }

    fn render_export(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Key::ExportTitle));
        ui.label(self.t(Key::ExportHint));
        let mut format_index = EXPORT_FORMATS
            .iter()
            .position(|format| *format == self.export_format)
            .unwrap_or(1);
        let response = egui::ComboBox::from_label(self.t(Key::ExportFormat))
            .selected_text(backend::export_label(EXPORT_FORMATS[format_index]))
            .show_index(ui, &mut format_index, EXPORT_FORMATS.len(), |i| {
                backend::export_label(EXPORT_FORMATS[i])
            });
        if response.changed() {
            self.export_format = EXPORT_FORMATS[format_index];
        }
        ui.horizontal(|ui| {
            ui.label(self.t(Key::ExportName));
            ui.add(egui::TextEdit::singleline(&mut self.export_name).desired_width(220.0));
        });
        let forensic_hint = self.t(Key::ExportIncludeForensic);
        ui.checkbox(&mut self.export_include_forensic, forensic_hint);
        if ui.button(self.t(Key::ExportRun)).clicked() {
            let filter = self.filter.to_event_filter(None, None, 100_000);
            let request = ExportRequest {
                filter,
                format: self.export_format,
                include_forensic: self.export_include_forensic,
            };
            self.backend.send(Command::Export {
                request,
                name: self.export_name.clone(),
            });
            self.set_status(Key::StatusBusy, &[]);
        }
        ui.separator();
        ui.strong(self.t(Key::ExportResult));
        if let Some(result) = &self.export_result {
            ui.label(format!("{}: {}", self.t(Key::ExportFormat), result.format));
            ui.label(format!("{}: {}", self.t(Key::ExportEvents), result.events));
            ui.label(format!(
                "{}: {}",
                self.t(Key::ExportBytes),
                format_bytes(result.bytes)
            ));
            ui.label(format!(
                "{}: {}",
                self.t(Key::ExportSchema),
                result.schema_version
            ));
            ui.label(format!(
                "{}: {}",
                self.t(Key::ExportPath),
                result.path.as_deref().unwrap_or("-")
            ));
            for note in &result.partial {
                ui.colored_label(Color32::from_rgb(0xE8, 0xB5, 0x4B), truncate(note, 110));
            }
        } else {
            ui.label(self.t(Key::NoneText));
        }
        if let Some(watch) = &self.last_watch {
            ui.separator();
            ui.label(format!(
                "{}: {} / {} / {}",
                self.t(Key::LiveWatch),
                watch.source.as_str(),
                watch.events,
                watch.lossless
            ));
        }
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(event) = crate::tray::next_event() {
            if crate::tray::should_show(&event) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
        self.pump();
        self.render_header(ctx);
        self.render_nav(ctx);
        match self.page {
            Page::Launches => {
                egui::CentralPanel::default().show(ctx, |ui| self.render_launches(ui))
            }
            Page::Timeline => {
                egui::CentralPanel::default().show(ctx, |ui| self.render_timeline(ui))
            }
            Page::Rules => egui::CentralPanel::default().show(ctx, |ui| self.render_rules(ui)),
            Page::Stats => egui::CentralPanel::default().show(ctx, |ui| self.render_stats(ui)),
            Page::Sources => egui::CentralPanel::default().show(ctx, |ui| self.render_sources(ui)),
            Page::Export => egui::CentralPanel::default().show(ctx, |ui| self.render_export(ui)),
        };
        self.render_detail(ctx);
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }
}
