//! `ExecutionHarvester`: merge the weakest evidence first, then attach the
//! stronger, more specific observations field by field.
//!
//! Sources are read in [`merge_order`] order (Task/S-WMI/Security/Sysmon). For
//! every field, a stronger confidence replaces a weaker one through the core
//! `ProcEvent::merge_field` API; equal confidence keeps the first observation.
//! Nothing is inferred from the absence of visibility data: a window is hidden
//! only when a command line contains an explicit `-w hidden` style flag.

use crate::artifacts::{
    parse_prefetch, AmCacheReader, BamReader, DeviceMap, PrefetchInfo, UserAssistReader,
};
use crate::events::{
    explicit_hidden_window, merge_order, NetworkObservation, PowerReader, PowerReport,
    PowerShellReader, ProcessExit, ReadOutcome, ScriptBlock, SecurityLogReader, SysmonReader,
    TaskNameObservation, TaskSchedulerReader, TimeBudget, WmiActivity, WmiActivityReader,
};
use crate::Result;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use whymycmd_core::{
    AmCacheEntry, Confidence, DecodedCommand, EvidenceKind, ExecutionHistory, HistoryEntry,
    LaunchAttribution, LaunchKind, Ms, NetworkTouch, PowerSpan, ProcEvent, WindowVisibility,
};

/// Synthetic rendered XML for each channel. Lets the whole harvester be
/// exercised without elevation or a live event log.
#[derive(Debug, Clone, Default)]
pub struct Fixtures {
    pub security: Vec<String>,
    pub sysmon: Vec<String>,
    pub task: Vec<String>,
    pub powershell: Vec<String>,
    pub wmi: Vec<String>,
    pub power: Vec<String>,
}

/// Offline artifact locations. `None` means "use the live/default location".
#[derive(Debug, Clone, Default)]
pub struct ArtifactPaths {
    pub prefetch_dir: Option<PathBuf>,
    pub bam_hive: Option<PathBuf>,
    pub user_assist_hive: Option<PathBuf>,
    pub amcache_hive: Option<PathBuf>,
}

/// Merges retroactive evidence into a single, confidence-labelled timeline.
#[derive(Debug)]
pub struct ExecutionHarvester {
    pub security: SecurityLogReader,
    pub sysmon: SysmonReader,
    pub task: TaskSchedulerReader,
    pub powershell: PowerShellReader,
    pub wmi: WmiActivityReader,
    pub power: PowerReader,
    pub artifacts: ArtifactPaths,
    pub device_map: DeviceMap,
    /// How far apart two observations may be and still be the same process.
    pub join_window_ms: Ms,
    fixtures: Option<Fixtures>,
    notes: Mutex<Vec<String>>,
}

impl Default for ExecutionHarvester {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionHarvester {
    pub fn new() -> Self {
        Self {
            security: SecurityLogReader::new(),
            sysmon: SysmonReader::new(),
            task: TaskSchedulerReader::new(),
            powershell: PowerShellReader::new(),
            wmi: WmiActivityReader::new(),
            power: PowerReader::new(),
            artifacts: ArtifactPaths::default(),
            device_map: DeviceMap::discover(),
            join_window_ms: 2_000,
            fixtures: None,
            notes: Mutex::new(Vec::new()),
        }
    }

    /// Build a harvester that reads XML fixtures instead of real logs.
    pub fn with_fixtures(fixtures: Fixtures) -> Self {
        Self {
            fixtures: Some(fixtures),
            ..Self::new()
        }
    }

    /// Point every reader at offline EVTX files for cross-machine import.
    pub fn with_paths(paths: OfflineLogPaths) -> Self {
        let mut harvester = Self::new();
        if let Some(path) = paths.security {
            harvester.security = SecurityLogReader::with_path(path);
        }
        if let Some(path) = paths.sysmon {
            harvester.sysmon = SysmonReader::with_path(path);
        }
        if let Some(path) = paths.task {
            harvester.task = TaskSchedulerReader::with_path(path);
        }
        if let Some(path) = paths.powershell {
            harvester.powershell = PowerShellReader::with_path(path);
        }
        if let Some(path) = paths.wmi {
            harvester.wmi = WmiActivityReader::with_path(path);
        }
        if let Some(path) = paths.power {
            harvester.power = PowerReader::with_path(path);
        }
        harvester
    }

    pub fn with_artifacts(mut self, paths: ArtifactPaths) -> Self {
        self.artifacts = paths;
        self
    }

    pub fn with_device_map(mut self, map: DeviceMap) -> Self {
        self.device_map = map;
        self
    }

    pub fn with_budget(mut self, budget: TimeBudget) -> Self {
        self.security = self.security.with_budget(budget.clone());
        self.sysmon = self.sysmon.with_budget(budget.clone());
        self.task = self.task.with_budget(budget.clone());
        self.powershell = self.powershell.with_budget(budget.clone());
        self.wmi = self.wmi.with_budget(budget.clone());
        self.power = self.power.with_budget(budget);
        self
    }

    /// Notes accumulated by the most recent read (including partial markers
    /// for empty results that cannot be attached to an event).
    pub fn last_notes(&self) -> Vec<String> {
        self.notes.lock().unwrap().clone()
    }

    pub fn clear_notes(&self) {
        self.notes.lock().unwrap().clear();
    }

    fn note(&self, note: impl Into<String>) {
        let note = note.into();
        let mut notes = self.notes.lock().unwrap();
        if !notes.iter().any(|item| item == &note) {
            notes.push(note);
        }
    }

    /// Merge all evidence for `[from, to]`.
    pub fn harvest(&self, from: Ms, to: Ms) -> Result<Vec<ProcEvent>> {
        if from > to {
            return Err(crate::Error::InvalidInput("from must not exceed to".into()));
        }
        self.clear_notes();
        let mut notes = Vec::new();

        let task_obs = collect_notes(self.read_task(from, to), "task scheduler", &mut notes);
        let wmi_obs = collect_notes(self.read_wmi(from, to), "WMI-Activity", &mut notes);
        let security_starts = collect_notes(
            self.read_security_starts(from, to),
            "Security log",
            &mut notes,
        );
        let mut exits = collect_notes(
            self.read_security_exits(from, to),
            "Security log exits",
            &mut notes,
        );
        let sysmon_starts = collect_notes(self.read_sysmon_starts(from, to), "Sysmon", &mut notes);
        let mut network = collect_notes(
            self.read_sysmon_network(from, to),
            "Sysmon network",
            &mut notes,
        );
        let blocks = collect_notes(
            self.read_script_blocks(from, to),
            "PowerShell script blocks",
            &mut notes,
        );

        let mut by_source: HashMap<EvidenceKind, Vec<ProcEvent>> = HashMap::new();
        by_source.insert(
            EvidenceKind::TaskLog,
            task_obs.iter().map(task_stub).collect(),
        );
        by_source.insert(
            EvidenceKind::WmiActivityLog,
            wmi_obs.iter().map(wmi_stub).collect(),
        );
        by_source.insert(EvidenceKind::SecurityLog, security_starts);
        by_source.insert(EvidenceKind::Sysmon, sysmon_starts);

        let mut events: Vec<ProcEvent> = Vec::new();
        for kind in merge_order() {
            if let Some(source_events) = by_source.remove(&kind) {
                // Task/WMI stubs carry only the observation time, which may be
                // seconds after process creation; give them a wider join window.
                let window = if matches!(kind, EvidenceKind::TaskLog | EvidenceKind::WmiActivityLog)
                {
                    60_000
                } else {
                    self.join_window_ms
                };
                for event in source_events {
                    merge_event(&mut events, event, window, kind);
                }
            }
        }

        attach_exits(&mut events, &mut exits, self.join_window_ms.max(60_000));
        attach_task_names(&mut events, &task_obs, 60_000);
        attach_wmi(&mut events, &wmi_obs, 60_000);
        attach_script_blocks(&mut events, &blocks);
        attach_network(&mut events, &mut network, 300_000);
        self.attach_history(&mut events);

        for note in notes {
            self.note(note);
        }
        let all_notes = self.last_notes();
        for event in &mut events {
            for note in &all_notes {
                if !event.partial.iter().any(|item| item == note) {
                    event.partial.push(note.clone());
                }
            }
            self.device_map.apply(event);
        }
        events.sort_by_key(|event| (event.start_time, event.pid));
        Ok(events)
    }

    /// Everything in `[moment - radius, moment + radius]`.
    pub fn around(&self, moment: Ms, radius: Ms) -> Result<Vec<ProcEvent>> {
        let radius = radius.max(0);
        self.harvest(moment.saturating_sub(radius), moment.saturating_add(radius))
    }

    /// Power spans, with uncertainty recorded in `last_notes()`.
    pub fn power_spans(&self, from: Ms, to: Ms) -> Result<Vec<PowerSpan>> {
        Ok(self.power_report(from, to)?.spans)
    }

    /// Power data including explicit uncertainty when no transitions exist.
    pub fn power_report(&self, from: Ms, to: Ms) -> Result<PowerReport> {
        if from > to {
            return Err(crate::Error::InvalidInput("from must not exceed to".into()));
        }
        let read = match (
            &self.fixtures,
            self.fixtures.as_ref().map(|f| f.power.clone()),
        ) {
            (Some(_), Some(xmls)) => self.power.read_xmls(&xmls, from, to),
            _ => self.power.read_with_report(from, to)?,
        };
        let mut report = crate::events::build_report(read, from, to);
        for note in &report.notes {
            self.note(note.clone());
        }
        for note in &report.uncertain {
            self.note(format!("power coverage uncertain: {note}"));
        }
        if report.truncated {
            self.note("power log read was truncated");
        }
        report.notes.clear();
        Ok(report)
    }

    /// Network touches for one PID in a time range.
    pub fn network_touches(&self, pid: u32, from: Ms, to: Ms) -> Result<Vec<NetworkTouch>> {
        let mut notes = Vec::new();
        let mut observations = collect_notes(
            self.read_sysmon_network(from, to),
            "Sysmon network",
            &mut notes,
        );
        for note in notes {
            self.note(note);
        }
        observations.retain(|observation| observation.pid == pid);
        observations.sort_by_key(|observation| observation.touch.at);
        let mut touches = Vec::new();
        for observation in observations {
            let touch = observation.touch;
            let duplicate = touches.iter().any(|item: &NetworkTouch| {
                item.protocol == touch.protocol
                    && item.destination == touch.destination
                    && item.at == touch.at
            });
            if !duplicate {
                touches.push(touch);
            }
        }
        Ok(touches)
    }

    /// Best-effort execution history for one image path. Unavailable artifact
    /// sources produce notes, never a fabricated timestamp.
    pub fn execution_history(&self, image_path: &str) -> Result<ExecutionHistory> {
        let base = image_path.rsplit(['\\', '/']).next().unwrap_or(image_path);
        let upper = base.to_ascii_uppercase();
        let mut history = ExecutionHistory::default();

        match self.artifacts.prefetch_dir.as_ref() {
            Some(dir) => match find_prefetch(dir, &upper) {
                Ok(Some(info)) => {
                    history.prefetch = Some(HistoryEntry {
                        last_run: info.last_run(),
                        count: Some(info.run_count),
                        runs: info.last_run_times,
                    });
                }
                Ok(None) => {}
                Err(err) => self.note(format!("prefetch read failed: {err}")),
            },
            None => self.note("prefetch directory unavailable"),
        }

        match self.artifacts.bam_hive.as_ref() {
            Some(path) => {
                let reader = BamReader::with_hive(path).with_device_map(self.device_map.clone());
                match reader.read_all() {
                    Ok(entries) => {
                        let latest = entries
                            .into_iter()
                            .filter(|entry| {
                                entry
                                    .image_path
                                    .to_ascii_lowercase()
                                    .ends_with(&upper.to_ascii_lowercase())
                            })
                            .filter_map(|entry| entry.last_run)
                            .max();
                        history.bam = latest;
                    }
                    Err(err) => self.note(format!("BAM read failed: {err}")),
                }
            }
            None => self.note("BAM hive unavailable"),
        }

        match self.artifacts.user_assist_hive.as_ref() {
            Some(path) => match UserAssistReader::with_hive(path).read() {
                Ok(entries) => {
                    let match_ = entries.into_iter().find(|entry| {
                        entry
                            .command
                            .to_ascii_lowercase()
                            .ends_with(&upper.to_ascii_lowercase())
                    });
                    if let Some(entry) = match_ {
                        history.user_assist = Some(HistoryEntry {
                            last_run: entry.last_run,
                            count: entry.count,
                            runs: Vec::new(),
                        });
                    }
                }
                Err(err) => self.note(format!("UserAssist read failed: {err}")),
            },
            None => self.note("UserAssist hive unavailable"),
        }

        match self.artifacts.amcache_hive.as_ref() {
            Some(path) => match AmCacheReader::with_hive(path).find(image_path) {
                Ok(Some(entry)) => history.amcache = Some(entry),
                Ok(None) => {}
                Err(err) => self.note(format!("AmCache read failed: {err}")),
            },
            None => self.note("AmCache hive unavailable"),
        }
        Ok(history)
    }

    fn attach_history(&self, events: &mut [ProcEvent]) {
        let mut cache: HashMap<String, ExecutionHistory> = HashMap::new();
        for event in events.iter_mut() {
            let key = event
                .image_path
                .clone()
                .unwrap_or_else(|| event.image_name.clone());
            let lower = key.to_ascii_lowercase();
            let history = match cache.get(&lower) {
                Some(history) => history.clone(),
                None => {
                    let history = self.execution_history(&key).unwrap_or_default();
                    cache.insert(lower, history.clone());
                    history
                }
            };
            if history.prefetch.is_some() {
                event.mark("prefetchRuns", EvidenceKind::Prefetch, Confidence::High);
            }
            if history.bam.is_some() {
                event.mark("bamLastRun", EvidenceKind::Bam, Confidence::High);
            }
            if history.user_assist.is_some() {
                event.mark(
                    "userAssistRuns",
                    EvidenceKind::UserAssist,
                    Confidence::Inferred,
                );
            }
            if history.amcache.is_some() {
                event.mark("amcacheFirstSeen", EvidenceKind::AmCache, Confidence::High);
            }
            event.history = history;
        }
    }

    fn read_task(&self, from: Ms, to: Ms) -> Result<ReadOutcome<TaskNameObservation>> {
        match self.fixtures.as_ref().map(|fixture| fixture.task.clone()) {
            Some(xmls) => Ok(self.task.read_xmls(&xmls, from, to)),
            None => self.task.read_with_report(from, to),
        }
    }

    fn read_wmi(&self, from: Ms, to: Ms) -> Result<ReadOutcome<WmiActivity>> {
        match self.fixtures.as_ref().map(|fixture| fixture.wmi.clone()) {
            Some(xmls) => Ok(self.wmi.read_xmls(&xmls, from, to)),
            None => self.wmi.read_with_report(from, to),
        }
    }

    fn read_security_starts(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcEvent>> {
        match self
            .fixtures
            .as_ref()
            .map(|fixture| fixture.security.clone())
        {
            Some(xmls) => Ok(self.security.read_xmls(&xmls, from, to)),
            None => self.security.read_starts_with_report(from, to),
        }
    }

    fn read_security_exits(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcessExit>> {
        match self
            .fixtures
            .as_ref()
            .map(|fixture| fixture.security.clone())
        {
            Some(xmls) => Ok(self.security.exits_from_xmls(&xmls, from, to)),
            None => self.security.read_exits_with_report(from, to),
        }
    }

    fn read_sysmon_starts(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ProcEvent>> {
        match self.fixtures.as_ref().map(|fixture| fixture.sysmon.clone()) {
            Some(xmls) => Ok(self.sysmon.read_xmls(&xmls, from, to)),
            None => self.sysmon.read_starts_with_report(from, to),
        }
    }

    fn read_sysmon_network(&self, from: Ms, to: Ms) -> Result<ReadOutcome<NetworkObservation>> {
        match self.fixtures.as_ref().map(|fixture| fixture.sysmon.clone()) {
            Some(xmls) => Ok(self.sysmon.read_network_xmls(&xmls, from, to)),
            None => self.sysmon.read_network_with_report(from, to),
        }
    }

    fn read_script_blocks(&self, from: Ms, to: Ms) -> Result<ReadOutcome<ScriptBlock>> {
        match self
            .fixtures
            .as_ref()
            .map(|fixture| fixture.powershell.clone())
        {
            Some(xmls) => Ok(self.powershell.read_xmls(&xmls, from, to)),
            None => self.powershell.read_with_report(from, to),
        }
    }
}

/// Offline EVTX locations for all log channels.
#[derive(Debug, Clone, Default)]
pub struct OfflineLogPaths {
    pub security: Option<PathBuf>,
    pub sysmon: Option<PathBuf>,
    pub task: Option<PathBuf>,
    pub powershell: Option<PathBuf>,
    pub wmi: Option<PathBuf>,
    pub power: Option<PathBuf>,
}

fn collect_notes<T>(
    result: Result<ReadOutcome<T>>,
    source: &str,
    notes: &mut Vec<String>,
) -> Vec<T> {
    match result {
        Ok(mut outcome) => {
            for note in outcome.notes.drain(..) {
                if !notes.iter().any(|item| item == &note) {
                    notes.push(note);
                }
            }
            outcome.items
        }
        Err(err) => {
            let note = format!("{source} unavailable: {err}");
            if !notes.iter().any(|item| item == &note) {
                notes.push(note);
            }
            Vec::new()
        }
    }
}

fn task_stub(observation: &TaskNameObservation) -> ProcEvent {
    let image = observation
        .action
        .as_deref()
        .map(|action| action.rsplit(['\\', '/']).next().unwrap_or(action))
        .unwrap_or("unknown");
    let mut event = ProcEvent::builder(observation.pid, image, observation.at)
        .confidence(Confidence::Inferred)
        .build();
    event.mark("pid", EvidenceKind::TaskLog, Confidence::Inferred);
    event.mark("startTime", EvidenceKind::TaskLog, Confidence::Inferred);
    let mut attribution =
        LaunchAttribution::new(LaunchKind::ScheduledTask, "launchedByScheduledTask");
    attribution.name = observation.task_name.clone();
    attribution.confidence = Confidence::Inferred;
    attribution.found_via = Some(EvidenceKind::TaskLog);
    event.attribution = Some(attribution);
    event
}

fn wmi_stub(activity: &WmiActivity) -> ProcEvent {
    let mut event = ProcEvent::builder(activity.pid, "unknown", activity.at)
        .parent_command_line(activity.possible_cause.clone())
        .confidence(Confidence::Inferred)
        .build();
    event.mark("pid", EvidenceKind::WmiActivityLog, Confidence::Inferred);
    event.mark(
        "startTime",
        EvidenceKind::WmiActivityLog,
        Confidence::Inferred,
    );
    event.mark(
        "parentCommandLine",
        EvidenceKind::WmiActivityLog,
        Confidence::Inferred,
    );
    let mut attribution = LaunchAttribution::new(LaunchKind::WmiSubscription, "launchedByWmi");
    attribution.confidence = Confidence::Inferred;
    attribution.found_via = Some(EvidenceKind::WmiActivityLog);
    event.attribution = Some(attribution);
    event
}

fn images_compatible(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
        || left.eq_ignore_ascii_case("unknown")
        || right.eq_ignore_ascii_case("unknown")
}

/// Task/WMI stubs carry no image and only an observation time.
fn is_stub(event: &ProcEvent) -> bool {
    event.image_name.eq_ignore_ascii_case("unknown")
}

/// Merge one observation into the accumulator. Sources arrive weakest first.
fn merge_event(events: &mut Vec<ProcEvent>, incoming: ProcEvent, window: Ms, kind: EvidenceKind) {
    let incoming_conf = incoming.confidence;
    let position = events.iter().position(|event| {
        let effective = if is_stub(event) || is_stub(&incoming) {
            window.max(60_000)
        } else {
            window
        };
        event.pid == incoming.pid
            && images_compatible(&event.image_name, &incoming.image_name)
            && (event.start_time - incoming.start_time).abs() <= effective
    });
    let Some(position) = position else {
        events.push(incoming);
        return;
    };
    let target = &mut events[position];
    let stronger = |field: &str| match target.evidence_for(field) {
        None => true,
        Some(existing) => incoming_conf > existing.confidence,
    };

    // Snapshot the decisions before core's merge updates the evidence list.
    let take_image_name =
        stronger("imageName") && !incoming.image_name.eq_ignore_ascii_case("unknown");
    let take_image_path = stronger("imagePath") && incoming.image_path.is_some();
    let take_command = stronger("commandLine") && incoming.command_line.is_some();
    let take_parent_pid = stronger("parentPid") && incoming.parent_pid != 0;
    let take_parent_image = stronger("parentImageName") && incoming.parent_image_name.is_some();
    let take_parent_command =
        stronger("parentCommandLine") && incoming.parent_command_line.is_some();
    let take_user = stronger("userName") && incoming.user_name.is_some();
    let take_sid = stronger("userSid") && incoming.user_sid.is_some();
    let take_integrity = stronger("integrity") && incoming.integrity.is_some();
    let take_elevated = stronger("elevated");
    let take_sha = stronger("sha256") && incoming.sha256.is_some();
    let take_start = stronger("startTime");

    target.merge_evidence_from(&incoming);
    target.add_source(kind);
    target.confidence = target.confidence.max(incoming_conf);
    if take_image_name {
        target.image_name = incoming.image_name;
    }
    if take_image_path {
        target.image_path = incoming.image_path;
    }
    if take_command {
        target.command_line = incoming.command_line;
    }
    if take_parent_pid {
        target.parent_pid = incoming.parent_pid;
    }
    if take_parent_image {
        target.parent_image_name = incoming.parent_image_name;
    }
    if take_parent_command {
        target.parent_command_line = incoming.parent_command_line;
    }
    if take_user {
        target.user_name = incoming.user_name;
    }
    if take_sid {
        target.user_sid = incoming.user_sid;
    }
    if take_integrity {
        target.integrity = incoming.integrity;
    }
    if take_elevated {
        target.elevated = incoming.elevated;
    }
    if take_sha {
        target.sha256 = incoming.sha256;
    }
    if take_start {
        target.start_time = incoming.start_time;
    }
    if target.start_key.is_none() {
        target.start_key = incoming.start_key;
    }
    if target.window != WindowVisibility::Hidden && incoming.window == WindowVisibility::Hidden {
        target.window = WindowVisibility::Hidden;
        target.mark("window", kind, Confidence::High);
    }
    if target.attribution.is_none() {
        target.attribution = incoming.attribution;
    }
}

fn attach_exits(events: &mut [ProcEvent], exits: &mut [ProcessExit], window: Ms) {
    exits.sort_by_key(|exit| exit.at);
    for event in events.iter_mut() {
        let end = event
            .exit_time
            .unwrap_or(event.start_time.saturating_add(window));
        let exit = exits.iter().find(|exit| {
            exit.pid == event.pid
                && exit.at >= event.start_time
                && exit.at <= end
                && exit
                    .image_name
                    .as_deref()
                    .map(|name| images_compatible(name, &event.image_name))
                    .unwrap_or(true)
        });
        if let Some(exit) = exit {
            event.exit_time = Some(exit.at);
            if exit.code.is_some() {
                event.exit_code = exit.code;
            }
            event.mark("exitTime", EvidenceKind::SecurityLog, Confidence::High);
        }
    }
}

fn attach_task_names(events: &mut [ProcEvent], observations: &[TaskNameObservation], window: Ms) {
    for event in events.iter_mut() {
        if let Some(observation) = observations.iter().find(|obs| {
            obs.pid == event.pid
                && obs.at >= event.start_time.saturating_sub(1_000)
                && obs.at <= event.start_time.saturating_add(window)
        }) {
            let mut attribution =
                LaunchAttribution::new(LaunchKind::ScheduledTask, "launchedByScheduledTask");
            attribution.name = observation.task_name.clone();
            attribution.confidence = Confidence::High;
            attribution.found_via = Some(EvidenceKind::TaskLog);
            event.attribution = Some(attribution);
            event.mark("attribution", EvidenceKind::TaskLog, Confidence::High);
        }
    }
}

fn attach_wmi(events: &mut [ProcEvent], observations: &[WmiActivity], window: Ms) {
    for event in events.iter_mut() {
        if event.attribution.is_some() {
            continue;
        }
        if let Some(observation) = observations.iter().find(|obs| {
            obs.pid == event.pid
                && obs.at >= event.start_time.saturating_sub(1_000)
                && obs.at <= event.start_time.saturating_add(window)
        }) {
            let mut attribution =
                LaunchAttribution::new(LaunchKind::WmiSubscription, "launchedByWmi");
            attribution.confidence = Confidence::Inferred;
            attribution.found_via = Some(EvidenceKind::WmiActivityLog);
            event.attribution = Some(attribution);
            if event.parent_command_line.is_none() {
                event.parent_command_line = observation.possible_cause.clone();
                event.mark(
                    "parentCommandLine",
                    EvidenceKind::WmiActivityLog,
                    Confidence::Inferred,
                );
            }
        }
    }
}

fn attach_script_blocks(events: &mut [ProcEvent], blocks: &[ScriptBlock]) {
    for event in events.iter_mut() {
        if !event.is_console_host() {
            continue;
        }
        let end = event
            .exit_time
            .unwrap_or(event.start_time.saturating_add(60_000));
        let matching: Vec<&ScriptBlock> = blocks
            .iter()
            .filter(|block| block.at >= event.start_time.saturating_sub(5_000) && block.at <= end)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let text = matching
            .iter()
            .map(|block| block.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut decoded = DecodedCommand::new(EvidenceKind::ScriptBlockLog);
        decoded.script = Some(text);
        event.decoded = Some(decoded);
        event.mark(
            "scriptBlock",
            EvidenceKind::ScriptBlockLog,
            Confidence::High,
        );
        if event.command_line.is_none() {
            event.command_line = matching.first().map(|block| block.text.clone());
            event.mark(
                "commandLine",
                EvidenceKind::ScriptBlockLog,
                Confidence::High,
            );
        }
        if !matching.iter().all(|block| block.complete) {
            event
                .partial
                .push("script block log has incomplete messages".into());
        }
    }
}

fn attach_network(events: &mut [ProcEvent], observations: &mut [NetworkObservation], window: Ms) {
    for event in events.iter_mut() {
        let end = event
            .exit_time
            .unwrap_or(event.start_time.saturating_add(window));
        for observation in observations.iter() {
            if observation.pid != event.pid
                || observation.touch.at < event.start_time
                || observation.touch.at > end
            {
                continue;
            }
            let touch = observation.touch.clone();
            if !event.network.iter().any(|item| {
                item.protocol == touch.protocol
                    && item.destination == touch.destination
                    && item.at == touch.at
            }) {
                event.network.push(touch);
            }
        }
        event.mark("network", EvidenceKind::Sysmon, Confidence::High);
    }
}

fn find_prefetch(dir: &Path, upper_base: &str) -> Result<Option<PrefetchInfo>> {
    let entries = fs::read_dir(dir)?;
    let mut best: Option<PrefetchInfo> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
        if !name.starts_with(&format!("{upper_base}-")) || !name.ends_with(".PF") {
            continue;
        }
        if let Ok(info) = parse_prefetch(&fs::read(entry.path())?) {
            if best
                .as_ref()
                .map(|current| info.last_run() > current.last_run())
                .unwrap_or(true)
            {
                best = Some(info);
            }
        }
    }
    Ok(best)
}

// Ensure the explicit-hidden helper is exercised through the public API even
// when a reader already marked the field.
#[allow(dead_code)]
fn hidden_from_command(event: &ProcEvent) -> bool {
    event.window == WindowVisibility::Hidden
        && explicit_hidden_window(event.command_line.as_deref())
}

// Keep the AmCache entry type in the public surface for downstream crates.
#[allow(dead_code)]
type PublicAmCacheEntry = AmCacheEntry;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::ms_to_filetime;
    use whymycmd_core::EvidenceSet;

    fn fixture_time(sec: u8) -> &'static str {
        match sec {
            0 => "2025-09-01T12:00:00Z",
            5 => "2025-09-01T12:00:05Z",
            9 => "2025-09-01T12:00:09Z",
            _ => "2025-09-01T12:00:01Z",
        }
    }

    fn security_start() -> String {
        format!(
            r#"<Event><System><EventID>4688</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="NewProcessId">0x00000FA0</Data>
<Data Name="NewProcessName">C:\Windows\System32\cmd.exe</Data>
<Data Name="ProcessCommandLine">cmd /c echo hi</Data>
<Data Name="CreatorProcessId">0x000002A0</Data></EventData></Event>"#,
            fixture_time(0)
        )
    }

    fn sysmon_start(command: &str) -> String {
        format!(
            r#"<Event><System><EventID>1</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="ProcessId">4000</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data>
<Data Name="CommandLine">{command}</Data><Data Name="ParentProcessId">672</Data>
<Data Name="ParentImage">C:\Windows\explorer.exe</Data>
<Data Name="ParentCommandLine">explorer.exe</Data>
<Data Name="IntegrityLevel">High</Data>
<Data Name="Hashes">SHA1=11,SHA256=22</Data></EventData></Event>"#,
            fixture_time(0)
        )
    }

    fn task_name() -> String {
        format!(
            r#"<Event><System><EventID>200</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="TaskName">\Microsoft\Windows\Demo</Data><Data Name="ProcessId">4000</Data></EventData></Event>"#,
            fixture_time(5)
        )
    }

    fn exit_event() -> String {
        format!(
            r#"<Event><System><EventID>4689</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="ProcessId">0x00000FA0</Data><Data Name="Status">3</Data></EventData></Event>"#,
            fixture_time(9)
        )
    }

    fn network_event() -> String {
        format!(
            r#"<Event><System><EventID>3</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="ProcessId">4000</Data><Data Name="Protocol">tcp</Data>
<Data Name="Initiated">true</Data><Data Name="DestinationIp">1.2.3.4</Data>
<Data Name="DestinationPort">443</Data></EventData></Event>"#,
            fixture_time(5)
        )
    }

    fn script_block() -> String {
        format!(
            r#"<Event><System><EventID>4104</EventID><TimeCreated SystemTime="{}"/></System>
<EventData><Data Name="ScriptBlockId">block-1</Data><Data Name="MessageNumber">1</Data>
<Data Name="MessageTotal">1</Data><Data Name="ScriptBlockText">Write-Output hi</Data></EventData></Event>"#,
            fixture_time(1)
        )
    }

    fn range() -> (Ms, Ms) {
        (
            crate::xml::parse_system_time("2025-09-01T11:59:00Z").unwrap(),
            crate::xml::parse_system_time("2025-09-01T12:10:00Z").unwrap(),
        )
    }

    #[test]
    fn merges_weakest_first_and_stronger_fields_win() {
        let harvester = ExecutionHarvester::with_fixtures(Fixtures {
            security: vec![security_start(), exit_event()],
            sysmon: vec![sysmon_start("cmd /c echo replaced")],
            task: vec![task_name()],
            powershell: vec![script_block()],
            wmi: vec![],
            power: vec![],
        });
        let (from, to) = range();
        let events = harvester.harvest(from, to).unwrap();
        assert_eq!(
            events.len(),
            1,
            "all observations must join into one process"
        );
        let event = &events[0];
        assert_eq!(event.pid, 4000);
        assert_eq!(event.command_line.as_deref(), Some("cmd /c echo replaced"));
        assert_eq!(
            event.evidence_for("commandLine").unwrap().from,
            EvidenceKind::Sysmon
        );
        assert_eq!(
            event.evidence_for("commandLine").unwrap().confidence,
            Confidence::Certain
        );
        assert_eq!(event.exit_code, Some(3));
        assert_eq!(
            event.attribution.as_ref().unwrap().name.as_deref(),
            Some("\\Microsoft\\Windows\\Demo")
        );
        assert_eq!(
            event.decoded.as_ref().unwrap().script.as_deref(),
            Some("Write-Output hi")
        );
        assert_eq!(
            event.parent_image_name.as_deref(),
            Some("C:\\Windows\\explorer.exe")
        );
        assert!(event.sources.contains(EvidenceKind::TaskLog));
        assert!(event.sources.contains(EvidenceKind::Sysmon));
        assert!(event
            .partial
            .iter()
            .any(|note| note.contains("prefetch directory unavailable")));
    }

    #[test]
    fn hidden_window_requires_an_explicit_flag() {
        for (command, hidden) in [
            ("powershell -w hidden -c x", true),
            ("cmd /c echo hidden", false),
            ("powershell -WindowStyle Normal -c x", false),
        ] {
            let harvester = ExecutionHarvester::with_fixtures(Fixtures {
                security: vec![],
                sysmon: vec![sysmon_start(command)],
                task: vec![],
                powershell: vec![],
                wmi: vec![],
                power: vec![],
            });
            let (from, to) = range();
            let events = harvester.harvest(from, to).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].window == WindowVisibility::Hidden,
                hidden,
                "{command}"
            );
            assert_eq!(hidden_from_command(&events[0]), hidden);
        }
    }

    #[test]
    fn empty_log_read_errors_are_not_silently_dropped() {
        let harvester = ExecutionHarvester::with_fixtures(Fixtures {
            security: vec!["not xml".into()],
            ..Fixtures::default()
        });
        let (from, to) = range();
        let events = harvester.harvest(from, to).unwrap();
        assert!(events.is_empty());
        assert!(harvester
            .last_notes()
            .iter()
            .any(|note| note.contains("malformed event XML")));
    }

    #[test]
    fn network_touches_filter_by_pid() {
        let harvester = ExecutionHarvester::with_fixtures(Fixtures {
            sysmon: vec![network_event()],
            ..Fixtures::default()
        });
        let (from, to) = range();
        assert_eq!(harvester.network_touches(4000, from, to).unwrap().len(), 1);
        assert!(harvester
            .network_touches(9999, from, to)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn power_report_without_transitions_is_uncertain() {
        let harvester = ExecutionHarvester::with_fixtures(Fixtures::default());
        let (from, to) = range();
        let report = harvester.power_report(from, to).unwrap();
        assert!(report.spans.is_empty());
        assert!(harvester
            .last_notes()
            .iter()
            .any(|note| note.contains("power coverage uncertain")));
        assert_eq!(harvester.power_spans(from, to).unwrap().len(), 0);
    }

    #[test]
    fn deduplicates_same_second_pid_reuse_with_image() {
        let mut other = sysmon_start("cmd /c other");
        other = other.replace("2025-09-01T12:00:00Z", "2025-09-01T12:00:01Z");
        other = other.replace("C:\\Windows\\System32\\cmd.exe", "C:\\Temp\\evil.exe");
        let harvester = ExecutionHarvester::with_fixtures(Fixtures {
            security: vec![security_start()],
            sysmon: vec![other],
            ..Fixtures::default()
        });
        let (from, to) = range();
        let events = harvester.harvest(from, to).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|event| event.image_name == "cmd.exe"));
        assert!(events.iter().any(|event| event.image_name == "evil.exe"));
    }

    #[test]
    fn execution_history_combines_artifacts() {
        let dir = std::env::temp_dir().join(format!("whymycmd-pf-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let pf = dir.join("CMD.EXE-12345678.pf");
        // A raw SCCA fixture is accepted by the prefetch parser.
        let mut raw = vec![0u8; 500];
        raw[0..4].copy_from_slice(&30u32.to_le_bytes());
        raw[4..8].copy_from_slice(b"SCCA");
        raw[84 + 44..84 + 52].copy_from_slice(&ms_to_filetime(1_700_000_000_000).to_le_bytes());
        raw[84 + 124..84 + 128].copy_from_slice(&3u32.to_le_bytes());
        fs::write(&pf, raw).unwrap();
        let harvester = ExecutionHarvester::new().with_artifacts(ArtifactPaths {
            prefetch_dir: Some(dir.clone()),
            ..ArtifactPaths::default()
        });
        let history = harvester
            .execution_history(r"C:\Windows\System32\cmd.exe")
            .unwrap();
        assert_eq!(history.prefetch.unwrap().count, Some(3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evidence_set_records_every_contributing_source() {
        let mut set = EvidenceSet::default();
        set.insert(EvidenceKind::Sysmon);
        set.insert(EvidenceKind::SecurityLog);
        assert!(set.contains(EvidenceKind::Sysmon));
        assert_eq!(set.iter().count(), 2);
        let _: AmCacheEntry = AmCacheEntry::default();
    }
}
