//! Public-surface contract tests: parsing, spans, envelope, locales, formatter.

use clap::Parser;
use whymycmd_app::KillResult;
use whymycmd_cli::cli::{Cli, Command, WhyTargetArg};
use whymycmd_cli::format::{format_kill, format_time};
use whymycmd_cli::json::Envelope;
use whymycmd_cli::messages::Msg;
use whymycmd_cli::runner::Output;
use whymycmd_cli::span::parse_span;
use whymycmd_core::{Error, Language};

#[test]
fn public_parser_keeps_value_flags_separate_from_positionals() {
    let cli =
        Cli::try_parse_from(["whymycmd", "list", "--text", "powershell", "--limit", "7"]).unwrap();
    match cli.command.unwrap() {
        Command::List { filters } => {
            assert_eq!(filters.text.as_deref(), Some("powershell"));
            assert_eq!(filters.limit, 7);
        }
        _ => panic!("expected list"),
    }
    let cli = Cli::try_parse_from(["whymycmd", "--json", "--lang", "tr", "why", "last"]).unwrap();
    assert!(cli.json);
    assert!(matches!(
        cli.command,
        Some(Command::Why {
            target: WhyTargetArg::Last
        })
    ));
    assert!(Cli::try_parse_from(["whymycmd", "why", "--json", "all"]).is_ok());
    assert!(Cli::try_parse_from(["whymycmd", "list", "--text", "--limit", "2"]).is_err());
    assert!(Cli::try_parse_from(["whymycmd", "export", "--since", "--format", "ecs"]).is_err());
    assert!(Cli::try_parse_from(["whymycmd", "trap", "--for", "--action", "notify"]).is_err());
}

#[test]
fn public_spans_are_strict() {
    assert_eq!(parse_span("90s"), Ok(90_000));
    assert_eq!(parse_span("6h"), Ok(21_600_000));
    assert_eq!(parse_span("3d"), Ok(259_200_000));
    assert_eq!(parse_span("12"), Ok(43_200_000));
    assert!(parse_span("2x").is_err());
    assert!(parse_span("").is_err());
    assert_eq!(format_time(0), "1970-01-01T00:00:00.000Z");
}

#[test]
fn envelope_and_exit_codes_are_stable_across_languages() {
    let result = KillResult {
        pid: 1,
        tree: false,
        terminated: vec![1],
        skipped: vec![],
        elevated_required: false,
    };
    for lang in [Language::En, Language::Tr] {
        let json = Envelope::success("kill", lang, &result, vec![])
            .to_json()
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schemaVersion"], 1);
        assert_eq!(value["language"], lang.as_str());
        assert_eq!(value["result"]["elevatedRequired"], false);
    }
    let output = Output::from_result::<KillResult>(
        "kill",
        Language::En,
        true,
        vec!["progress".into()],
        Err(Error::SourceDisabled("etw".into())),
        vec![],
        None,
        format_kill,
    );
    assert_eq!(output.code, 3);
    assert_eq!(output.stderr, vec!["progress".to_string()]);
    let value: serde_json::Value = serde_json::from_str(&output.stdout).unwrap();
    assert_eq!(value["error"]["kind"], "sourceDisabled");
}

#[test]
fn message_key_parity_holds_from_outside() {
    let keys: Vec<&str> = Msg::ALL.iter().map(|msg| msg.key()).collect();
    assert!(keys.len() > 100);
    for msg in Msg::ALL {
        assert!(!msg.text(Language::En).is_empty());
        assert!(!msg.text(Language::Tr).is_empty());
    }
}
