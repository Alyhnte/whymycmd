//! Off-UI-thread bridge to the typed `whymycmd_app::App` facade.
//!
//! Every facade call that can touch SQLite, ETW, WMI, EVTX or the registry is
//! executed on a worker thread. The render loop only drains bounded channels
//! with `try_recv`, so a slow source can never stall a frame.

use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;

use whymycmd_app::ports::EventNotifier;
use whymycmd_app::{
    App, BlackBoxChange, BlackBoxStatusResult, CoverageResult, DoctorResult, ExportRequest,
    ExportResult, ObservedEvent, RuleMutation, RuleTestResult, RulesResult, SettingsResult,
    SourcesChange, SourcesResult, Target, WhyResult,
};
use whymycmd_app::{Rule, WatchResult};
use whymycmd_core::{
    EventFilter, EvidenceKind, ExportFormat, Language, Ms, ProcEvent, Result as CoreResult,
    StopFlag,
};

/// Bounded queue size. A full queue drops the newest live notification instead
/// of blocking the capture thread; stored events are always available on the
/// next refresh, so no evidence is permanently lost.
pub const CHANNEL_CAPACITY: usize = 256;
pub const DAY_MS: Ms = 86_400_000;
pub const CATCHUP_DAYS: Ms = 3;
pub const MAX_REPLIES_PER_FRAME: usize = 64;
pub const MAX_OBSERVED_PER_FRAME: usize = 256;

/// Notifier installed on the facade pipeline. `try_send` is essential: a UI
/// that is momentarily busy must not back-pressure process capture.
pub struct ChannelNotifier(SyncSender<ObservedEvent>);

impl EventNotifier for ChannelNotifier {
    fn publish(&self, event: ObservedEvent) {
        let _ = self.0.try_send(event);
    }
}

/// A single request from the UI to the worker thread.
pub enum Command {
    RefreshLaunches(EventFilter),
    RefreshTimeline(EventFilter),
    ExplainPid(u32),
    RefreshDoctor,
    RefreshSources,
    SourceToggle(EvidenceKind, bool),
    RefreshBlackbox,
    Blackbox(bool),
    RefreshRules,
    SetEnforcement(bool),
    ToggleRule(String, bool),
    AddRule(Rule),
    RemoveRule(String),
    TestRules(EventFilter),
    RefreshCoverage {
        from: Ms,
        to: Ms,
    },
    Export {
        request: ExportRequest,
        name: String,
    },
    SetLanguage(Language),
    RefreshSettings,
}

/// Result of the startup forensic sweep.
#[derive(Debug, Clone)]
pub struct CatchUp {
    pub events: Vec<ProcEvent>,
    pub partial: Vec<String>,
    /// Set only when the stored-event query itself failed; a forensic miss is
    /// a partial note instead and does not discard stored events.
    pub failed: Option<String>,
}

/// One typed answer from a worker or a background capture thread.
pub enum Reply {
    Launches(whymycmd_app::ListResult),
    Timeline(whymycmd_app::TimelineResult),
    Explanation(WhyResult),
    Doctor(DoctorResult),
    Sources(SourcesResult),
    SourceChanged(SourcesChange),
    Blackbox(BlackBoxStatusResult),
    BlackboxChanged(BlackBoxChange),
    Rules(RulesResult),
    RuleChanged(RuleMutation),
    RuleHits(RuleTestResult),
    Coverage(CoverageResult),
    Export(ExportResult),
    Settings(SettingsResult),
    Watch(WatchResult),
    Error(String),
}

impl Reply {
    fn from_result<T>(result: CoreResult<T>, wrap: impl FnOnce(T) -> Reply) -> Reply {
        match result {
            Ok(value) => wrap(value),
            Err(err) => Reply::Error(err.to_string()),
        }
    }
}

/// Channels owned by the render loop.
pub struct Backend {
    pub commands: SyncSender<Command>,
    pub replies: Receiver<Reply>,
    pub observed: Receiver<ObservedEvent>,
    pub catchup: Receiver<CatchUp>,
    pub reply_sender: SyncSender<Reply>,
    pub watch_stop: StopFlag,
}

impl Backend {
    /// Non-blocking send; an overfull worker queue is simply ignored.
    pub fn send(&self, command: Command) {
        let _ = self.commands.try_send(command);
    }

    /// Drain at most `MAX_OBSERVED_PER_FRAME` notifications.
    pub fn drain_observed(&self, mut sink: impl FnMut(ObservedEvent)) {
        for _ in 0..MAX_OBSERVED_PER_FRAME {
            match self.observed.try_recv() {
                Ok(event) => sink(event),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    /// Drain at most `MAX_REPLIES_PER_FRAME` typed replies.
    pub fn drain_replies(&self, mut sink: impl FnMut(Reply)) {
        for _ in 0..MAX_REPLIES_PER_FRAME {
            match self.replies.try_recv() {
                Ok(reply) => sink(reply),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }
}

/// Subscribe the bounded notifier, start the command worker and start the
/// last-three-days forensic catch-up. Returns immediately.
pub fn launch(app: Arc<App>) -> Backend {
    let (command_tx, command_rx) = mpsc::sync_channel::<Command>(CHANNEL_CAPACITY);
    let (reply_tx, reply_rx) = mpsc::sync_channel::<Reply>(CHANNEL_CAPACITY);
    let (observed_tx, observed_rx) = mpsc::sync_channel::<ObservedEvent>(CHANNEL_CAPACITY);
    let (catchup_tx, catchup_rx) = mpsc::sync_channel::<CatchUp>(4);

    app.subscribe(Arc::new(ChannelNotifier(observed_tx)));

    let worker_app = app.clone();
    let worker_replies = reply_tx.clone();
    std::thread::Builder::new()
        .name("whymycmd-gui-worker".into())
        .spawn(move || worker(worker_app, command_rx, worker_replies))
        .expect("spawn GUI worker");

    let sweep_app = app.clone();
    std::thread::Builder::new()
        .name("whymycmd-gui-catchup".into())
        .spawn(move || {
            let now = whymycmd_core::time::now_ms();
            let from = now.saturating_sub(CATCHUP_DAYS * DAY_MS);
            let filter = EventFilter {
                from: Some(from),
                to: Some(now),
                limit: 10_000,
                ..EventFilter::default()
            };
            let (mut events, failed) = match sweep_app.list(&filter) {
                Ok(result) => (result.events, None),
                Err(err) => (Vec::new(), Some(err.to_string())),
            };
            let mut partial = Vec::new();
            // `why(All)` is the facade's "rebuild from every source" path:
            // store, live snapshot and retroactive forensic harvest.
            match sweep_app.why(Target::All) {
                Ok(why) => {
                    for answer in why.answers {
                        if answer.event.start_time >= from && answer.event.start_time <= now {
                            events.push(answer.event);
                        }
                    }
                    partial.extend(why.partial);
                }
                Err(err) => partial.push(format!("forensic sweep: {err}")),
            }
            let events = dedup(events);
            let _ = catchup_tx.send(CatchUp {
                events,
                partial,
                failed,
            });
        })
        .expect("spawn GUI catch-up");

    Backend {
        commands: command_tx,
        replies: reply_rx,
        observed: observed_rx,
        catchup: catchup_rx,
        reply_sender: reply_tx,
        watch_stop: StopFlag::new(),
    }
}

fn dedup(events: Vec<ProcEvent>) -> Vec<ProcEvent> {
    let mut seen = std::collections::HashSet::new();
    events
        .into_iter()
        .filter(|event| seen.insert(event.identity_key()))
        .collect()
}

/// Spawn a live capture session. The UI only holds a cloneable `StopFlag`.
pub fn start_watch(app: Arc<App>, backend: &Backend) {
    let stop = backend.watch_stop.clone();
    let replies = backend.reply_sender.clone();
    std::thread::Builder::new()
        .name("whymycmd-gui-watch".into())
        .spawn(move || {
            let result = app.watch(&stop);
            let reply = Reply::from_result(result, Reply::Watch);
            let _ = replies.try_send(reply);
        })
        .expect("spawn GUI watch");
}

/// Export formats offered by the UI, all of which the facade implements.
pub const EXPORT_FORMATS: [ExportFormat; 6] = [
    ExportFormat::Csv,
    ExportFormat::Jsonl,
    ExportFormat::Report,
    ExportFormat::Markdown,
    ExportFormat::Ecs,
    ExportFormat::JsonLd,
];

pub fn export_label(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Csv => "CSV",
        ExportFormat::Jsonl => "JSONL",
        ExportFormat::Report => "report",
        ExportFormat::Markdown => "Markdown",
        ExportFormat::Ecs => "ECS",
        ExportFormat::JsonLd => "JSON-LD",
    }
}

fn worker(app: Arc<App>, commands: Receiver<Command>, replies: SyncSender<Reply>) {
    while let Ok(command) = commands.recv() {
        let reply = match command {
            Command::RefreshLaunches(filter) => {
                Reply::from_result(app.list(&filter), Reply::Launches)
            }
            Command::RefreshTimeline(filter) => {
                Reply::from_result(app.timeline(&filter), Reply::Timeline)
            }
            Command::ExplainPid(pid) => {
                Reply::from_result(app.why(Target::Pid(pid)), Reply::Explanation)
            }
            Command::RefreshDoctor => Reply::from_result(app.doctor(), Reply::Doctor),
            Command::RefreshSources => Reply::Sources(app.sources_status()),
            Command::SourceToggle(kind, enabled) => {
                let change = if enabled {
                    app.sources_enable(kind)
                } else {
                    app.sources_disable(kind)
                };
                Reply::SourceChanged(change)
            }
            Command::RefreshBlackbox => Reply::from_result(app.blackbox_status(), Reply::Blackbox),
            Command::Blackbox(enabled) => {
                let result = if enabled {
                    app.blackbox_on()
                } else {
                    app.blackbox_off()
                };
                Reply::from_result(result, Reply::BlackboxChanged)
            }
            Command::RefreshRules => Reply::from_result(app.rules_list(), Reply::Rules),
            Command::SetEnforcement(enabled) => {
                app.rules_set_enforcement(enabled);
                Reply::from_result(app.rules_list(), Reply::Rules)
            }
            Command::ToggleRule(name, enabled) => {
                Reply::from_result(app.rules_toggle(&name, enabled), Reply::RuleChanged)
            }
            Command::AddRule(rule) => Reply::from_result(app.rules_add(rule), Reply::RuleChanged),
            Command::RemoveRule(name) => {
                Reply::from_result(app.rules_remove(&name), Reply::RuleChanged)
            }
            Command::TestRules(filter) => {
                Reply::from_result(app.rules_test(&filter), Reply::RuleHits)
            }
            Command::RefreshCoverage { from, to } => {
                Reply::from_result(app.coverage(from, to), Reply::Coverage)
            }
            Command::Export { request, name } => {
                Reply::from_result(app.export_to_file(&request, &name), Reply::Export)
            }
            Command::SetLanguage(language) => match app.set_language(Some(language)) {
                Ok(()) => Reply::from_result(app.settings(), Reply::Settings),
                Err(err) => Reply::Error(err.to_string()),
            },
            Command::RefreshSettings => Reply::from_result(app.settings(), Reply::Settings),
        };
        if replies.send(reply).is_err() {
            break;
        }
    }
}
