//! Command dispatch: parse shapes -> typed facade calls -> one output surface.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::CommandFactory;
use serde::Serialize;
use serde_json::Value;
use whymycmd_app::ports::CollectingNotifier;
use whymycmd_app::{
    App, ExportRequest, ExportResult, Pattern, PatternMode, Predicate, PruneResult, Rule,
    RuleMutation, RuleSet, Target, TrapRequest,
};
use whymycmd_core::{
    Error, EventFilter, Language, Paths, ProcEvent, Result, StopFlag, WindowVisibility,
};
use whymycmd_rules::RiskScoreFilter;

use crate::cli::{
    BlackboxCommand, Cli, Command, EventFilters, ExportFormatArg, RuleAddArgs, RulesCommand,
    ServiceCommand, SourcesCommand, TrapArgs, WatchFilters, WhyTargetArg,
};
use crate::format;
use crate::json::Envelope;
use crate::messages::Msg;
use crate::results::{HelpResult, TrapCommandResult, VersionResult, WatchView};
use crate::span::{parse_span, Moment};

/// Everything a command may write. `main` sends `stdout` and `stderr` to their
/// respective streams; in JSON mode `stdout` contains only the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: Vec<String>,
    pub code: i32,
}

impl Output {
    /// Turn one typed result into the single documented output surface.
    // One call site builds the whole output contract (envelope, view, human
    // formatter, warnings); grouping these into a struct would add indirection
    // without making the contract any clearer.
    #[allow(clippy::too_many_arguments)]
    pub fn from_result<T>(
        command: &str,
        lang: Language,
        json: bool,
        progress: Vec<String>,
        result: Result<T>,
        warnings: Vec<String>,
        view: Option<Value>,
        human: impl FnOnce(&T, Language) -> String,
    ) -> Self
    where
        T: Serialize,
    {
        match result {
            Ok(value) => {
                let stdout = if json {
                    let mut envelope = Envelope::success(command, lang, &value, warnings);
                    if let Some(view) = view {
                        envelope = envelope.with_view(view);
                    }
                    envelope.to_json().unwrap_or_else(|err| {
                        Envelope::<()>::failure(command, lang, &Error::Json(err), Vec::new())
                            .to_json()
                            .unwrap_or_default()
                    })
                } else {
                    let mut text = human(&value, lang);
                    let warning_text = format::format_warnings(&warnings, lang);
                    if !warning_text.is_empty() {
                        text.push('\n');
                        text.push_str(&warning_text);
                    }
                    text.push('\n');
                    text
                };
                Self {
                    stdout,
                    stderr: progress,
                    code: 0,
                }
            }
            Err(error) => {
                let code = error.exit_code();
                let stdout = if json {
                    Envelope::<T>::failure(command, lang, &error, warnings)
                        .to_json()
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let mut stderr = progress;
                if !json {
                    stderr.push(format::format_error(&error, lang));
                }
                Self {
                    stdout,
                    stderr,
                    code,
                }
            }
        }
    }
}

fn setup_failure(command: &str, lang: Language, json: bool, error: Error) -> Output {
    Output::from_result::<()>(
        command,
        lang,
        json,
        Vec::new(),
        Err(error),
        Vec::new(),
        None,
        |_, _| String::new(),
    )
}

pub fn execute(cli: Cli) -> Output {
    let lang = cli.lang.language();
    let json = cli.json;
    let command = cli.command.as_ref().map(Command::id).unwrap_or("help");
    let Some(subcommand) = cli.command else {
        return help_output(command, lang, json);
    };

    match &subcommand {
        Command::Help { topic } => {
            if let Some(topic) = topic {
                let known = Cli::command()
                    .get_subcommands()
                    .any(|cmd| cmd.get_name() == topic);
                if !known {
                    return setup_failure(
                        command,
                        lang,
                        json,
                        Error::InvalidInput(format!(
                            "{}: {topic}",
                            Msg::ErrUnknownTopic.text(Language::En)
                        )),
                    );
                }
            }
            help_output(command, lang, json)
        }
        Command::Version => Output::from_result(
            command,
            lang,
            json,
            Vec::new(),
            Ok(VersionResult::default()),
            vec![],
            None,
            format::format_version,
        ),
        _ => {
            let app = match App::new(&match Paths::resolve() {
                Ok(paths) => paths,
                Err(error) => return setup_failure(command, lang, json, error),
            }) {
                Ok(app) => Arc::new(app),
                Err(error) => return setup_failure(command, lang, json, error),
            };
            dispatch(app, subcommand, lang, json)
        }
    }
}

fn help_output(command: &str, lang: Language, json: bool) -> Output {
    let items: Vec<String> = Cli::command()
        .get_subcommands()
        .map(|cmd| cmd.get_name().to_string())
        .collect();
    Output::from_result(
        command,
        lang,
        json,
        Vec::new(),
        Ok(HelpResult { commands: items }),
        vec![],
        None,
        format::format_help,
    )
}

fn filter_from(args: &EventFilters, lang: Language) -> Result<EventFilter> {
    let now = whymycmd_core::time::now_ms();
    let from =
        match &args.last {
            Some(span) => Some(now.saturating_sub(
                parse_span(span).map_err(|err| Error::InvalidInput(err.text(lang)))?,
            )),
            None => None,
        };
    Ok(EventFilter {
        from,
        to: None,
        console_only: args.console,
        hidden_only: args.hidden,
        unsigned_only: args.unsigned,
        min_risk: args.risk,
        text: args.text.clone(),
        limit: args.limit,
    }
    .clamped())
}

fn watch_filter(args: &WatchFilters) -> EventFilter {
    EventFilter {
        console_only: args.console,
        hidden_only: args.hidden,
        min_risk: args.risk,
        ..EventFilter::default()
    }
}

fn set_stop_handler(stop: &StopFlag) -> Result<()> {
    let handler = stop.clone();
    ctrlc::set_handler(move || handler.set())
        .map_err(|err| Error::Windows(format!("Ctrl+C handler unavailable: {err}")))
}

fn matching_events<'a>(
    events: &'a [whymycmd_app::ObservedEvent],
    filter: &EventFilter,
) -> Vec<&'a whymycmd_app::ObservedEvent> {
    events
        .iter()
        .filter(|item| filter.matches(&item.event))
        .collect()
}

fn predicate_args(
    image: Option<&String>,
    path: Option<&String>,
    pattern: Option<&String>,
    parent: Option<&String>,
    unsigned: bool,
    hidden: bool,
    risk: Option<u8>,
) -> Result<Vec<Predicate>> {
    let mut predicates = Vec::new();
    if let Some(value) = image {
        predicates.push(Predicate::Image(Pattern::new_ci(
            value.clone(),
            PatternMode::Contains,
        )?));
    }
    if let Some(value) = path {
        predicates.push(Predicate::Path(Pattern::new_ci(
            value.clone(),
            PatternMode::Contains,
        )?));
    }
    if let Some(value) = pattern {
        predicates.push(Predicate::CommandLine(Pattern::new_ci(
            value.clone(),
            PatternMode::Contains,
        )?));
    }
    if let Some(value) = parent {
        predicates.push(Predicate::Parent(Pattern::new_ci(
            value.clone(),
            PatternMode::Contains,
        )?));
    }
    if unsigned {
        predicates.push(Predicate::Signer(Pattern::equals("unsigned")));
    }
    if hidden {
        predicates.push(Predicate::WindowState(WindowVisibility::Hidden));
    }
    if let Some(min) = risk {
        predicates.push(Predicate::RiskScore(RiskScoreFilter { min, max: 100 }));
    }
    if predicates.is_empty() {
        return Err(Error::InvalidInput(
            Msg::ErrRuleNoPredicate.text(Language::En).into(),
        ));
    }
    Ok(predicates)
}

fn trap_predicates(args: &TrapArgs) -> Result<Vec<Predicate>> {
    predicate_args(
        args.image.as_ref(),
        args.path.as_ref(),
        args.pattern.as_ref(),
        args.parent.as_ref(),
        args.unsigned,
        args.hidden_only,
        args.risk,
    )
}

fn trap_is_simple(args: &TrapArgs) -> bool {
    args.image.is_some()
        && args.path.is_none()
        && args.pattern.is_none()
        && args.parent.is_none()
        && !args.unsigned
        && args.risk.is_none()
}

fn wait_for_match(notifier: &CollectingNotifier, rule: &Rule, stop: &StopFlag, duration: Duration) {
    let set = RuleSet::new("cli-trap", vec![rule.clone()]);
    let deadline = Instant::now() + duration;
    while !stop.is_set() && Instant::now() < deadline {
        if notifier
            .events()
            .iter()
            .any(|event| rule.matches(&event.event, &set))
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Binaries installed by a plain `install` when no explicit sources are given.
fn default_install_sources() -> Result<Vec<PathBuf>> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| Error::Config("no executable directory".into()))?;
    let names = [
        "whymycmd-cli.exe",
        "whymycmd-gui.exe",
        "whymycmd-service.exe",
    ];
    let found: Vec<PathBuf> = names
        .iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file())
        .collect();
    if found.is_empty() {
        Err(Error::InvalidInput(
            "no installable binaries found next to the CLI".into(),
        ))
    } else {
        Ok(found)
    }
}

fn sc(args: &[&str]) -> Result<String> {
    let output = std::process::Command::new("sc.exe")
        .args(args)
        .output()
        .map_err(Error::Io)?;
    if !output.status.success() {
        return Err(Error::Windows(format!(
            "sc {} failed: {}",
            args.join(" "),
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn dispatch(app: Arc<App>, command: Command, lang: Language, json: bool) -> Output {
    let id = command.id();
    match command {
        Command::Doctor => Output::from_result(
            id,
            lang,
            json,
            vec![Msg::ProgressDoctor.text(lang).to_string()],
            app.doctor(),
            vec![],
            None,
            format::format_doctor,
        ),
        Command::Sources { action } => match action {
            SourcesCommand::Enable { kind } => Output::from_result(
                id,
                lang,
                json,
                vec![],
                Ok(app.sources_enable(kind)),
                vec![],
                None,
                format::format_sources_change,
            ),
            SourcesCommand::Disable { kind } => Output::from_result(
                id,
                lang,
                json,
                vec![],
                Ok(app.sources_disable(kind)),
                vec![],
                None,
                format::format_sources_change,
            ),
            SourcesCommand::Status => Output::from_result(
                id,
                lang,
                json,
                vec![Msg::ProgressReading.text(lang).to_string()],
                Ok(app.sources_status()),
                vec![],
                None,
                format::format_sources,
            ),
        },
        Command::Blackbox { action } => match action {
            BlackboxCommand::On => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.blackbox_on(),
                vec![],
                None,
                format::format_blackbox_change,
            ),
            BlackboxCommand::Off => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.blackbox_off(),
                vec![],
                None,
                format::format_blackbox_change,
            ),
            BlackboxCommand::Status => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.blackbox_status(),
                vec![],
                None,
                format::format_blackbox_status,
            ),
            BlackboxCommand::Read => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.blackbox_read(),
                vec![],
                None,
                format::format_blackbox_read,
            ),
        },
        Command::Why { target } => {
            let target = match target {
                WhyTargetArg::Pid(pid) => Target::Pid(pid),
                WhyTargetArg::Last => Target::Last,
                WhyTargetArg::All => Target::All,
            };
            Output::from_result(
                id,
                lang,
                json,
                vec![Msg::ProgressReading.text(lang).to_string()],
                app.why(target),
                vec![],
                None,
                format::format_why,
            )
        }
        Command::Timeline { moment, limit } => {
            let result = (|| -> Result<(whymycmd_app::TimelineResult, Vec<String>)> {
                let now = whymycmd_core::time::now_ms();
                let (from, to) = Moment::from_range(now, &moment)
                    .map_err(|err| Error::InvalidInput(err.text(lang)))?;
                let filter = EventFilter {
                    from: Some(from),
                    to: Some(to),
                    limit,
                    ..EventFilter::default()
                }
                .clamped();
                Ok((app.timeline(&filter)?, vec![]))
            })();
            match result {
                Ok((value, warnings)) => Output::from_result(
                    id,
                    lang,
                    json,
                    vec![],
                    Ok(value),
                    warnings,
                    None,
                    format::format_timeline,
                ),
                Err(error) => setup_failure(id, lang, json, error),
            }
        }
        Command::List { filters } => match filter_from(&filters, lang) {
            Ok(filter) => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.list(&filter),
                vec![],
                None,
                format::format_list,
            ),
            Err(error) => setup_failure(id, lang, json, error),
        },
        Command::Watch { filters, enforce } => {
            let stop = StopFlag::new();
            if let Some(span) = &filters.duration {
                let millis = match parse_span(span) {
                    Ok(value) if value > 0 => value as u64,
                    _ => {
                        return setup_failure(
                            id,
                            lang,
                            json,
                            Error::InvalidInput(format!("invalid --for span: {span}")),
                        )
                    }
                };
                let deadline_stop = stop.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(millis));
                    deadline_stop.set();
                });
            }
            if let Err(error) = set_stop_handler(&stop) {
                return setup_failure(id, lang, json, error);
            }
            if enforce {
                app.rules_set_enforcement(true);
            }
            let notifier = Arc::new(CollectingNotifier::new());
            app.subscribe(notifier.clone());
            let view_filter = watch_filter(&filters);
            let observed = notifier.clone();
            let result = app.watch(&stop);
            let warnings = match &result {
                Ok(value) => value.partial.clone(),
                Err(_) => vec![],
            };
            let view = WatchView {
                observed: observed.events().len(),
                matched: matching_events(&observed.events(), &view_filter).len(),
                events: matching_events(&observed.events(), &view_filter)
                    .into_iter()
                    .cloned()
                    .collect(),
            };
            let view_json = serde_json::to_value(&view).ok();
            let mut progress = vec![Msg::ProgressWatching.text(lang).to_string()];
            if stop.is_set() {
                progress.push(Msg::PressCtrlC.text(lang).to_string());
            }
            Output::from_result(
                id,
                lang,
                json,
                progress,
                result,
                warnings,
                view_json,
                |value, language| format::format_watch(value, Some(&view), language),
            )
        }
        Command::Trap(args) => trap_command(app, id, args, lang, json),
        Command::Tree { pid } => {
            let chosen = match pid {
                Some(pid) => Ok(pid),
                None => app
                    .list(&EventFilter {
                        limit: 1,
                        ..EventFilter::default()
                    })
                    .and_then(|list| {
                        list.events
                            .first()
                            .map(|event: &ProcEvent| event.pid)
                            .ok_or_else(|| {
                                Error::InvalidInput(Msg::ErrNoTreePid.text(Language::En).into())
                            })
                    }),
            };
            match chosen {
                Ok(pid) => Output::from_result(
                    id,
                    lang,
                    json,
                    vec![],
                    app.tree(pid),
                    vec![],
                    None,
                    format::format_tree,
                ),
                Err(error) => setup_failure(id, lang, json, error),
            }
        }
        Command::Kill { pid, tree } => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.kill(pid, tree),
            vec![],
            None,
            format::format_kill,
        ),
        Command::Rules { action } => rules_command(app, id, action, lang, json),
        Command::Coverage { last } => {
            let result = (|| -> Result<whymycmd_app::CoverageResult> {
                let span = parse_span(&last).map_err(|err| Error::InvalidInput(err.text(lang)))?;
                let now = whymycmd_core::time::now_ms();
                app.coverage(now.saturating_sub(span), now)
            })();
            Output::from_result(
                id,
                lang,
                json,
                vec![],
                result,
                vec![],
                None,
                format::format_coverage,
            )
        }
        Command::Export {
            since,
            format,
            out,
            forensic,
        } => {
            let result = export_command(
                &app,
                lang,
                json,
                since.as_deref(),
                format,
                out.as_deref(),
                forensic,
            );
            match result {
                Ok(output) => output,
                Err(error) => setup_failure(id, lang, json, error),
            }
        }
        Command::Install { sources, shortcut } => {
            let sources = if sources.is_empty() {
                match default_install_sources() {
                    Ok(sources) => sources,
                    Err(error) => return setup_failure(id, lang, json, error),
                }
            } else {
                sources
            };
            Output::from_result(
                id,
                lang,
                json,
                vec![Msg::ProgressInstall.text(lang).to_string()],
                app.install(&sources, shortcut),
                vec![],
                None,
                format::format_install,
            )
        }
        Command::Prune { days, max_mb } => {
            let result = (|| -> Result<PruneResult> {
                let settings = app.settings()?;
                let store = whymycmd_store::EventStore::open(&app.paths().database)?;
                let report = store.prune_at(
                    whymycmd_core::time::now_ms(),
                    days.unwrap_or(settings.retention_days),
                    max_mb.unwrap_or(settings.max_db_mb),
                )?;
                Ok(PruneResult {
                    removed: report.removed,
                    reclaimed_bytes: report.reclaimed_bytes,
                    passes: report.passes,
                })
            })();
            Output::from_result(
                id,
                lang,
                json,
                vec![Msg::ProgressPrune.text(lang).to_string()],
                result,
                vec![],
                None,
                format::format_prune,
            )
        }
        Command::Uninstall { purge } => Output::from_result(
            id,
            lang,
            json,
            vec![Msg::ProgressUninstall.text(lang).to_string()],
            app.uninstall(purge),
            vec![],
            None,
            format::format_uninstall,
        ),
        Command::Service { action } => service_command(app, id, action, lang, json),
        Command::Settings => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.settings(),
            vec![],
            None,
            format::format_settings,
        ),
        Command::Version | Command::Help { .. } => unreachable!("handled before dispatch"),
    }
}

fn trap_command(app: Arc<App>, id: &str, args: TrapArgs, lang: Language, json: bool) -> Output {
    let duration =
        match parse_span(&args.duration).map_err(|err| Error::InvalidInput(err.text(lang))) {
            Ok(ms) => Duration::from_millis(ms as u64),
            Err(error) => return setup_failure(id, lang, json, error),
        };
    let stop = StopFlag::new();
    let mut progress = vec![Msg::ProgressTrapArmed.text(lang).to_string()];
    if let Err(error) = set_stop_handler(&stop) {
        return setup_failure(id, lang, json, error);
    }
    if args.once {
        progress.push(Msg::ProgressTrapOnce.text(lang).to_string());
    }

    let result: Result<TrapCommandResult> = (|| -> Result<TrapCommandResult> {
        if trap_is_simple(&args) {
            let request = TrapRequest {
                name: args.name.clone().unwrap_or_default(),
                image: args.image.clone().unwrap_or_default(),
                action: args.action.action(),
                duration_ms: duration.as_millis() as u64,
                window: if args.hidden_only {
                    WindowVisibility::Hidden
                } else {
                    WindowVisibility::Unknown
                },
            };
            let notifier = Arc::new(CollectingNotifier::new());
            if args.once {
                app.subscribe(notifier.clone());
            }
            match app.trap(request) {
                Ok(trap) => {
                    let monitor_app = app.clone();
                    let monitor_name = trap.name.clone();
                    let monitor_stop = stop.clone();
                    std::thread::spawn(move || {
                        while !monitor_stop.is_set() {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        let _ = monitor_app.trap_expire(&monitor_name);
                    });
                    if args.once {
                        let rule = Rule::new(
                            trap.name.clone(),
                            trap.action,
                            vec![Predicate::Image(Pattern::new_ci(
                                args.image.clone().unwrap_or_default(),
                                PatternMode::Contains,
                            )?)],
                        );
                        wait_for_match(&notifier, &rule, &stop, duration);
                        let _ = app.trap_expire(&trap.name);
                        let mut expired = trap.clone();
                        expired.armed = false;
                        expired.expired = true;
                        Ok(TrapCommandResult {
                            trap: Some(expired),
                            rule: None,
                        })
                    } else {
                        Ok(TrapCommandResult {
                            trap: Some(trap),
                            rule: None,
                        })
                    }
                }
                Err(error) => Err(error),
            }
        } else {
            let predicates = trap_predicates(&args)?;
            let name = args.name.clone().unwrap_or_else(|| {
                format!("cli-trap-{}", whymycmd_core::time::now_ms().unsigned_abs())
            });
            let rule = Rule::new(name.clone(), args.action.action(), predicates);
            let notifier = Arc::new(CollectingNotifier::new());
            if args.once {
                app.subscribe(notifier.clone());
            }
            let mutation = app.rules_add(rule.clone())?;
            let expiry_app = app.clone();
            let expiry_name = name.clone();
            let expiry_stop = stop.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                while !expiry_stop.is_set() && started.elapsed() < duration {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = expiry_app.rules_remove(&expiry_name);
            });
            if args.once {
                wait_for_match(&notifier, &rule, &stop, duration);
                let _ = app.rules_remove(&name);
            }
            Ok(TrapCommandResult {
                trap: None,
                rule: Some(mutation),
            })
        }
    })();
    let warnings = vec![];
    Output::from_result(
        id,
        lang,
        json,
        progress,
        result,
        warnings,
        None,
        format::format_trap,
    )
}

fn rules_command(
    app: Arc<App>,
    id: &str,
    action: RulesCommand,
    lang: Language,
    json: bool,
) -> Output {
    match action {
        RulesCommand::List => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.rules_list(),
            vec![],
            None,
            format::format_rules,
        ),
        RulesCommand::Add(args) => {
            let result = (|| -> Result<RuleMutation> {
                let predicates = rule_predicates(&args)?;
                let mut rule = Rule::new(args.name.clone(), args.action.action(), predicates);
                rule.note = args.note.clone();
                app.rules_add(rule)
            })();
            Output::from_result(
                id,
                lang,
                json,
                vec![],
                result,
                vec![],
                None,
                format::format_rule_mutation,
            )
        }
        RulesCommand::Rm { name } => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.rules_remove(&name),
            vec![],
            None,
            format::format_rule_mutation,
        ),
        RulesCommand::Enable { name } => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.rules_toggle(&name, true),
            vec![],
            None,
            format::format_rule_mutation,
        ),
        RulesCommand::Disable { name } => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.rules_toggle(&name, false),
            vec![],
            None,
            format::format_rule_mutation,
        ),
        RulesCommand::Test { filters } => match filter_from(&filters, lang) {
            Ok(filter) => Output::from_result(
                id,
                lang,
                json,
                vec![],
                app.rules_test(&filter),
                vec![],
                None,
                format::format_rule_test,
            ),
            Err(error) => setup_failure(id, lang, json, error),
        },
        RulesCommand::Apply { envelope, hash } => Output::from_result(
            id,
            lang,
            json,
            vec![],
            app.rules_apply_handover(&envelope, &hash),
            vec![],
            None,
            format::format_rules,
        ),
    }
}

fn rule_predicates(args: &RuleAddArgs) -> Result<Vec<Predicate>> {
    predicate_args(
        args.image.as_ref(),
        args.path.as_ref(),
        args.pattern.as_ref(),
        args.parent.as_ref(),
        args.unsigned,
        args.hidden,
        args.risk,
    )
}

fn export_command(
    app: &App,
    lang: Language,
    json: bool,
    since: Option<&str>,
    format: ExportFormatArg,
    out: Option<&str>,
    forensic: bool,
) -> Result<Output> {
    let now = whymycmd_core::time::now_ms();
    let from =
        match since {
            Some(span) => Some(now.saturating_sub(
                parse_span(span).map_err(|err| Error::InvalidInput(err.text(lang)))?,
            )),
            None => None,
        };
    let request = ExportRequest {
        filter: EventFilter {
            from,
            ..EventFilter::default()
        },
        format: format.format(),
        include_forensic: forensic,
    };
    let progress = vec![Msg::ProgressExport.text(lang).to_string()];
    if json && out.is_none() {
        return Err(Error::InvalidInput(
            Msg::ErrNeedExportOut.text(Language::En).into(),
        ));
    }
    if let Some(name) = out {
        let result = app.export_to_file(&request, name);
        return Ok(Output::from_result(
            "export",
            lang,
            json,
            progress,
            result,
            vec![],
            None,
            format::format_export,
        ));
    }
    let mut buffer = Vec::new();
    let result: Result<ExportResult> = app.export_to_writer(&request, &mut buffer);
    match result {
        Ok(value) => {
            let mut stderr = progress;
            stderr.push(format::format_export(&value, lang));
            Ok(Output {
                stdout: String::from_utf8_lossy(&buffer).into_owned(),
                stderr,
                code: 0,
            })
        }
        Err(error) => Ok(Output {
            stdout: String::new(),
            stderr: {
                let mut lines = progress;
                lines.push(format::format_error(&error, lang));
                lines
            },
            code: error.exit_code(),
        }),
    }
}

fn service_command(
    app: Arc<App>,
    id: &str,
    action: ServiceCommand,
    lang: Language,
    json: bool,
) -> Output {
    let progress = vec![Msg::ProgressService.text(lang).to_string()];
    let result: Result<whymycmd_app::ServiceResult> = (|| match action {
        ServiceCommand::Status => app.service_status(),
        ServiceCommand::Install { source } => {
            let source = match source {
                Some(path) => path,
                None => whymycmd_system::default_install_dir()?.join("whymycmd-service.exe"),
            };
            let report = whymycmd_system::install_service(&whymycmd_system::ServiceInstallPaths {
                source,
                service_name: None,
                display_name: None,
            })?;
            let _ = report;
            app.service_status()
        }
        ServiceCommand::Start => {
            sc(&["start", "whymycmd"])?;
            app.service_status()
        }
        ServiceCommand::Stop => {
            sc(&["stop", "whymycmd"])?;
            app.service_status()
        }
        ServiceCommand::Uninstall => {
            sc(&["delete", "whymycmd"])?;
            app.service_status()
        }
    })();
    Output::from_result(
        id,
        lang,
        json,
        progress,
        result,
        vec![],
        None,
        format::format_service,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_app::KillResult;

    fn ok() -> KillResult {
        KillResult {
            pid: 7,
            tree: false,
            terminated: vec![7],
            skipped: vec![],
            elevated_required: false,
        }
    }

    #[test]
    fn exit_codes_match_core() {
        let errors = vec![
            Error::Elevated,
            Error::SourceDisabled("etw".into()),
            Error::NotFound,
            Error::InvalidInput("x".into()),
            Error::Io(std::io::Error::other("x")),
            Error::Config("x".into()),
            Error::Timeout,
        ];
        for error in errors {
            let expected = error.exit_code();
            let output = Output::from_result::<KillResult>(
                "kill",
                Language::En,
                false,
                vec![],
                Err(error),
                vec![],
                None,
                format::format_kill,
            );
            assert_eq!(output.code, expected);
            assert!(output.stderr.iter().any(|line| line.contains("Error")));
        }
        assert_eq!(
            Output::from_result(
                "kill",
                Language::En,
                false,
                vec![],
                Ok(ok()),
                vec![],
                None,
                format::format_kill
            )
            .code,
            0
        );
    }

    #[test]
    fn specific_codes() {
        let cases: Vec<(Error, i32)> = vec![
            (Error::Elevated, 2),
            (Error::SourceDisabled("blackBox".into()), 3),
            (Error::NotFound, 4),
            (Error::InvalidInput("bad".into()), 4),
            (Error::Sql("x".into()), 1),
        ];
        for (error, expected) in cases {
            let output = Output::from_result::<KillResult>(
                "kill",
                Language::En,
                true,
                vec![],
                Err(error),
                vec![],
                None,
                format::format_kill,
            );
            assert_eq!(output.code, expected);
            let value: Value = serde_json::from_str(&output.stdout).unwrap();
            assert_eq!(value["error"]["code"], expected);
        }
    }

    #[test]
    fn json_keeps_stderr_for_progress_and_stdout_clean() {
        let output = Output::from_result(
            "kill",
            Language::Tr,
            true,
            vec!["ilerleme".into()],
            Ok(ok()),
            vec!["not".into()],
            None,
            format::format_kill,
        );
        assert_eq!(output.stderr, vec!["ilerleme".to_string()]);
        let value: Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(value["language"], "tr");
        assert_eq!(value["warnings"][0], "not");
        assert_eq!(value["result"]["pid"], 7);
    }

    #[test]
    fn filters_and_predicates_are_typed() {
        let args = EventFilters {
            last: Some("30m".into()),
            console: true,
            hidden: true,
            unsigned: true,
            risk: Some(55),
            text: Some("cmd".into()),
            limit: 0,
        };
        let filter = filter_from(&args, Language::En).unwrap();
        assert!(filter.from.is_some());
        assert_eq!(filter.limit, 1);
        assert!(filter.console_only && filter.hidden_only && filter.unsigned_only);
        assert_eq!(filter.min_risk, Some(55));
        assert!(filter_from(
            &EventFilters {
                last: Some("oops".into()),
                ..args
            },
            Language::En
        )
        .is_err());

        let predicates = predicate_args(
            Some(&"cmd.exe".into()),
            None,
            None,
            None,
            true,
            true,
            Some(70),
        )
        .unwrap();
        assert_eq!(predicates.len(), 4);
        assert!(predicate_args(None, None, None, None, false, false, None).is_err());
    }
}
