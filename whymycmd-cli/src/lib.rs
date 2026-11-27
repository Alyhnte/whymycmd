#![forbid(unsafe_code)]
//! `whymycmd-cli` — strict command line front end for `whymycmd-app`.
//!
//! The binary is intentionally thin: argument parsing, locale tables, a versioned
//! JSON envelope and human formatters. All decisions and data come from the
//! typed facade in `whymycmd-app`.

pub mod cli;
pub mod format;
pub mod json;
pub mod messages;
pub mod results;
pub mod runner;
pub mod span;

use std::io::Write;
use std::process::Command;

use clap::{error::ErrorKind, CommandFactory, Parser};
use cli::Cli;

/// GUI executable name, selected by platform.
fn gui_name() -> &'static str {
    if cfg!(windows) {
        "whymycmd-gui.exe"
    } else {
        "whymycmd-gui"
    }
}

/// Try to start the GUI. Returns false when no GUI binary can be launched.
fn launch_gui() -> bool {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|dir| dir.join(gui_name())))
        .filter(|path| path.is_file());
    let mut command = match sibling {
        Some(path) => Command::new(path),
        None => Command::new(gui_name()),
    };
    match command.spawn() {
        Ok(mut child) => {
            let _ = child.wait();
            true
        }
        Err(_) => false,
    }
}

/// Process entry point. Returns the process exit code.
pub fn entry() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if launch_gui() {
            return 0;
        }
        eprintln!(
            "{}",
            messages::Msg::ProgressNoGui.text(whymycmd_core::Language::En)
        );
        let mut help = Cli::command();
        let _ = help.print_help();
        let _ = std::io::stdout().flush();
        println!();
        return 0;
    }

    match Cli::try_parse_from(std::iter::once("whymycmd").chain(args.iter().map(String::as_str))) {
        Ok(cli) => {
            let output = runner::execute(cli);
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(output.stdout.as_bytes());
            let _ = stdout.flush();
            drop(stdout);
            let mut stderr = std::io::stderr().lock();
            for line in &output.stderr {
                let _ = writeln!(stderr, "{line}");
            }
            let _ = stderr.flush();
            output.code
        }
        Err(error) => match error.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                print!("{error}");
                0
            }
            _ => {
                eprint!("{error}");
                4
            }
        },
    }
}
