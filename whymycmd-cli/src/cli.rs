//! Strict `clap` command tree. Every R2 use case is reachable from here.

use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Parser, Subcommand, ValueEnum};
use whymycmd_core::{EvidenceKind, ExportFormat, Language, RuleAction};

use crate::messages::Msg;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LangArg {
    #[value(name = "en")]
    En,
    #[value(name = "tr")]
    Tr,
}

impl LangArg {
    pub fn language(self) -> Language {
        match self {
            Self::En => Language::En,
            Self::Tr => Language::Tr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RuleActionArg {
    #[value(name = "allow")]
    Allow,
    #[value(name = "log")]
    Log,
    #[value(name = "notify")]
    Notify,
    #[value(name = "hide")]
    Hide,
    #[value(name = "suspend")]
    Suspend,
    #[value(name = "kill")]
    Kill,
    #[value(name = "kill-tree", alias = "killtree", alias = "killTree")]
    KillTree,
}

impl RuleActionArg {
    pub fn action(self) -> RuleAction {
        match self {
            Self::Allow => RuleAction::Allow,
            Self::Log => RuleAction::Log,
            Self::Notify => RuleAction::Notify,
            Self::Hide => RuleAction::Hide,
            Self::Suspend => RuleAction::Suspend,
            Self::Kill => RuleAction::Kill,
            Self::KillTree => RuleAction::KillTree,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormatArg {
    #[value(name = "csv")]
    Csv,
    #[value(name = "jsonl")]
    Jsonl,
    #[value(name = "report")]
    Report,
    #[value(name = "markdown")]
    Markdown,
    #[value(name = "ecs")]
    Ecs,
    #[value(name = "json-ld", alias = "jsonld", alias = "jsonLd")]
    JsonLd,
}

impl ExportFormatArg {
    pub fn format(self) -> ExportFormat {
        match self {
            Self::Csv => ExportFormat::Csv,
            Self::Jsonl => ExportFormat::Jsonl,
            Self::Report => ExportFormat::Report,
            Self::Markdown => ExportFormat::Markdown,
            Self::Ecs => ExportFormat::Ecs,
            Self::JsonLd => ExportFormat::JsonLd,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyTargetArg {
    Pid(u32),
    Last,
    All,
}

impl FromStr for WhyTargetArg {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "last" => Ok(Self::Last),
            "all" => Ok(Self::All),
            other => other
                .parse::<u32>()
                .map(Self::Pid)
                .map_err(|_| Msg::ErrWhyTarget.text(Language::En).to_string()),
        }
    }
}

/// Filters shared by `list` and `rules test`.
#[derive(Debug, Clone, Args)]
pub struct EventFilters {
    /// Look back this far, e.g. 90s, 30m, 6h, 3d, or bare hours.
    #[arg(long, value_name = "SPAN")]
    pub last: Option<String>,
    #[arg(long)]
    pub console: bool,
    #[arg(long)]
    pub hidden: bool,
    #[arg(long)]
    pub unsigned: bool,
    #[arg(long, value_name = "SCORE")]
    pub risk: Option<u8>,
    #[arg(long, value_name = "TEXT")]
    pub text: Option<String>,
    #[arg(long, value_name = "N", default_value_t = 100)]
    pub limit: usize,
}

/// The live-view subset accepted by `watch`.
#[derive(Debug, Clone, Args)]
pub struct WatchFilters {
    #[arg(long)]
    pub console: bool,
    #[arg(long)]
    pub hidden: bool,
    #[arg(long, value_name = "SCORE")]
    pub risk: Option<u8>,
    /// Stop automatically after this span. Used by unattended capture tests.
    #[arg(long = "for", value_name = "SPAN")]
    pub duration: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct TrapArgs {
    /// Exact-ish image name to watch for.
    #[arg(long, value_name = "IMAGE")]
    pub image: Option<String>,
    /// Full image path fragment.
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,
    /// Command-line text fragment.
    #[arg(long = "match", value_name = "TEXT")]
    pub pattern: Option<String>,
    /// Direct parent image fragment.
    #[arg(long, value_name = "PARENT")]
    pub parent: Option<String>,
    #[arg(long)]
    pub unsigned: bool,
    #[arg(long = "hidden-only")]
    pub hidden_only: bool,
    #[arg(long, value_name = "SCORE")]
    pub risk: Option<u8>,
    #[arg(long, value_enum, default_value_t = RuleActionArg::Notify)]
    pub action: RuleActionArg,
    /// How long the trap stays armed (90s / 30m / 6h / 3d / bare hours).
    #[arg(long = "for", value_name = "SPAN", default_value = "30s")]
    pub duration: String,
    /// Finish after the first match instead of waiting for the deadline.
    #[arg(long)]
    pub once: bool,
    #[arg(long, short = 'n', value_name = "NAME")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct RuleAddArgs {
    #[arg(long, value_name = "NAME")]
    pub name: String,
    #[arg(long, value_enum, default_value_t = RuleActionArg::Notify)]
    pub action: RuleActionArg,
    #[arg(long, value_name = "IMAGE")]
    pub image: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,
    #[arg(long = "match", value_name = "TEXT")]
    pub pattern: Option<String>,
    #[arg(long, value_name = "PARENT")]
    pub parent: Option<String>,
    #[arg(long)]
    pub unsigned: bool,
    #[arg(long)]
    pub hidden: bool,
    #[arg(long, value_name = "SCORE")]
    pub risk: Option<u8>,
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SourcesCommand {
    Enable {
        #[arg(value_name = "KIND", value_parser = parse_evidence_kind)]
        kind: EvidenceKind,
    },
    Disable {
        #[arg(value_name = "KIND", value_parser = parse_evidence_kind)]
        kind: EvidenceKind,
    },
    Status,
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub enum BlackboxCommand {
    On,
    Off,
    Status,
    Read,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RulesCommand {
    List,
    Add(Box<RuleAddArgs>),
    Rm {
        #[arg(value_name = "NAME")]
        name: String,
    },
    Enable {
        #[arg(value_name = "NAME")]
        name: String,
    },
    Disable {
        #[arg(value_name = "NAME")]
        name: String,
    },
    Test {
        #[command(flatten)]
        filters: EventFilters,
    },
    Apply {
        #[arg(value_name = "ENVELOPE_HEX")]
        envelope: String,
        #[arg(value_name = "HASH_HEX")]
        hash: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum ServiceCommand {
    Install {
        /// Optional verified source; defaults to the installed service binary.
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
    },
    Start,
    Stop,
    Uninstall,
    Status,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    Doctor,
    Sources {
        #[command(subcommand)]
        action: SourcesCommand,
    },
    Blackbox {
        #[command(subcommand)]
        action: BlackboxCommand,
    },
    Why {
        #[arg(value_name = "TARGET", value_parser = parse_why_target)]
        target: WhyTargetArg,
    },
    Timeline {
        #[arg(value_name = "MOMENT")]
        moment: String,
        #[arg(long, value_name = "N", default_value_t = 100)]
        limit: usize,
    },
    List {
        #[command(flatten)]
        filters: EventFilters,
    },
    Watch {
        #[command(flatten)]
        filters: WatchFilters,
        #[arg(long)]
        enforce: bool,
    },
    Trap(TrapArgs),
    Tree {
        #[arg(value_name = "PID")]
        pid: Option<u32>,
    },
    Kill {
        #[arg(value_name = "PID")]
        pid: u32,
        #[arg(long)]
        tree: bool,
    },
    Rules {
        #[command(subcommand)]
        action: RulesCommand,
    },
    Coverage {
        #[arg(long, value_name = "SPAN", default_value = "30d")]
        last: String,
    },
    Export {
        #[arg(long, value_name = "SPAN")]
        since: Option<String>,
        #[arg(long, value_enum, default_value_t = ExportFormatArg::Jsonl)]
        format: ExportFormatArg,
        #[arg(long, value_name = "FILE")]
        out: Option<String>,
        #[arg(long)]
        forensic: bool,
    },
    Install {
        #[arg(long = "source", value_name = "PATH")]
        sources: Vec<PathBuf>,
        #[arg(long)]
        shortcut: bool,
    },
    Prune {
        #[arg(long, value_name = "DAYS")]
        days: Option<u32>,
        #[arg(long = "max-mb", value_name = "MB")]
        max_mb: Option<u32>,
    },
    Uninstall {
        #[arg(long)]
        purge: bool,
    },
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },
    Settings,
    /// Print command metadata (also available as `--version`).
    Version,
    /// Show help; an optional topic is validated against the command tree.
    Help {
        #[arg(value_name = "TOPIC")]
        topic: Option<String>,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "whymycmd",
    version,
    about = "Explain why a console window opened",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Emit one versioned JSON envelope on stdout; progress goes to stderr.
    #[arg(long, global = true)]
    pub json: bool,
    /// Language for human-readable output: en or tr.
    #[arg(long, global = true, value_enum, default_value_t = LangArg::En)]
    pub lang: LangArg,
    #[command(subcommand)]
    pub command: Option<Command>,
}

pub fn parse_evidence_kind(value: &str) -> Result<EvidenceKind, String> {
    EvidenceKind::from_str(value)
        .ok_or_else(|| format!("{}: {value}", Msg::ErrEvidenceKind.text(Language::En)))
}

pub fn parse_why_target(value: &str) -> Result<WhyTargetArg, String> {
    value.parse()
}

/// Stable identifier used as the envelope's `command` member.
impl Command {
    pub fn id(&self) -> &'static str {
        match self {
            Self::Doctor => "doctor",
            Self::Sources { action } => match action {
                SourcesCommand::Enable { .. } => "sources.enable",
                SourcesCommand::Disable { .. } => "sources.disable",
                SourcesCommand::Status => "sources.status",
            },
            Self::Blackbox { action } => match action {
                BlackboxCommand::On => "blackbox.on",
                BlackboxCommand::Off => "blackbox.off",
                BlackboxCommand::Status => "blackbox.status",
                BlackboxCommand::Read => "blackbox.read",
            },
            Self::Why { .. } => "why",
            Self::Timeline { .. } => "timeline",
            Self::List { .. } => "list",
            Self::Watch { .. } => "watch",
            Self::Trap(_) => "trap",
            Self::Tree { .. } => "tree",
            Self::Kill { .. } => "kill",
            Self::Rules { action } => match action {
                RulesCommand::List => "rules.list",
                RulesCommand::Add(_) => "rules.add",
                RulesCommand::Rm { .. } => "rules.rm",
                RulesCommand::Enable { .. } => "rules.enable",
                RulesCommand::Disable { .. } => "rules.disable",
                RulesCommand::Test { .. } => "rules.test",
                RulesCommand::Apply { .. } => "rules.apply",
            },
            Self::Coverage { .. } => "coverage",
            Self::Export { .. } => "export",
            Self::Install { .. } => "install",
            Self::Prune { .. } => "prune",
            Self::Uninstall { .. } => "uninstall",
            Self::Service { action } => match action {
                ServiceCommand::Install { .. } => "service.install",
                ServiceCommand::Start => "service.start",
                ServiceCommand::Stop => "service.stop",
                ServiceCommand::Uninstall => "service.uninstall",
                ServiceCommand::Status => "service.status",
            },
            Self::Settings => "settings",
            Self::Version => "version",
            Self::Help { .. } => "help",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("whymycmd").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn value_flags_are_not_positionals() {
        let cli = parse(&["list", "--text", "cmd.exe", "--limit", "25"]);
        match cli.command.unwrap() {
            Command::List { filters } => {
                assert_eq!(filters.text.as_deref(), Some("cmd.exe"));
                assert_eq!(filters.limit, 25);
            }
            _ => panic!("wrong command"),
        }
        assert!(Cli::try_parse_from(["whymycmd", "list", "--text", "--limit", "5"]).is_err());
        assert!(Cli::try_parse_from(["whymycmd", "export", "--since", "--format", "csv"]).is_err());
        assert!(Cli::try_parse_from(["whymycmd", "trap", "--for", "--action", "kill"]).is_err());
    }

    #[test]
    fn tricky_target_and_global_flags() {
        let cli = parse(&["why", "42", "--json", "--lang", "tr"]);
        assert!(cli.json);
        assert_eq!(cli.lang, LangArg::Tr);
        assert!(matches!(
            cli.command,
            Some(Command::Why {
                target: WhyTargetArg::Pid(42)
            })
        ));
        let cli = parse(&["--json", "why", "last"]);
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Some(Command::Why {
                target: WhyTargetArg::Last
            })
        ));
        let cli = parse(&["why", "all", "--lang", "en"]);
        assert!(matches!(
            cli.command,
            Some(Command::Why {
                target: WhyTargetArg::All
            })
        ));
        assert!(Cli::try_parse_from(["whymycmd", "why", "nope"]).is_err());
    }

    #[test]
    fn all_command_families_parse() {
        let cases: Vec<Vec<&str>> = vec![
            vec!["doctor"],
            vec!["sources", "enable", "etw"],
            vec!["sources", "disable", "blackBox"],
            vec!["sources", "status"],
            vec!["blackbox", "on"],
            vec!["blackbox", "off"],
            vec!["blackbox", "status"],
            vec!["blackbox", "read"],
            vec!["why", "last"],
            vec!["timeline", "30m"],
            vec![
                "list",
                "--console",
                "--hidden",
                "--unsigned",
                "--risk",
                "70",
            ],
            vec![
                "watch",
                "--console",
                "--hidden",
                "--risk",
                "40",
                "--enforce",
            ],
            vec!["trap", "--image", "cmd.exe", "--for", "6h", "--once"],
            vec![
                "trap",
                "--path",
                "Temp",
                "--match=-enc",
                "--parent",
                "winword.exe",
                "--unsigned",
                "--hidden-only",
                "--risk",
                "60",
                "--action",
                "notify",
                "--for",
                "3d",
            ],
            vec!["tree"],
            vec!["tree", "1234"],
            vec!["kill", "1234", "--tree"],
            vec!["rules", "list"],
            vec![
                "rules",
                "add",
                "--name",
                "t",
                "--action",
                "log",
                "--unsigned",
            ],
            vec!["rules", "rm", "t"],
            vec!["rules", "enable", "t"],
            vec!["rules", "disable", "t"],
            vec!["rules", "test", "--last", "1h"],
            vec!["rules", "apply", "ab00", "ff11"],
            vec!["coverage", "--last", "3d"],
            vec![
                "export",
                "--since",
                "6h",
                "--format",
                "csv",
                "--out",
                "x.csv",
                "--forensic",
            ],
            vec!["install", "--source", "whymycmd-cli.exe", "--shortcut"],
            vec!["prune", "--days", "7", "--max-mb", "128"],
            vec!["uninstall", "--purge"],
            vec!["service", "install"],
            vec!["service", "start"],
            vec!["service", "stop"],
            vec!["service", "uninstall"],
            vec!["service", "status"],
            vec!["settings"],
            vec!["version"],
            vec!["help"],
        ];
        for args in cases {
            let cli = Cli::try_parse_from(std::iter::once("whymycmd").chain(args.iter().copied()))
                .unwrap_or_else(|err| panic!("failed to parse {args:?}: {err}"));
            assert!(!cli.command.as_ref().unwrap().id().is_empty());
        }
    }

    #[test]
    fn invalid_evidence_kind_is_rejected() {
        assert!(Cli::try_parse_from(["whymycmd", "sources", "enable", "bogus"]).is_err());
    }
}
