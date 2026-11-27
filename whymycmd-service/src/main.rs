//! Internal service executable. The CLI launches it with `--service`.

use std::ffi::OsString;
use std::process::ExitCode;

use whymycmd_service::{handle_service_flag, run, ServiceFlag};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match handle_service_flag(&args) {
        ServiceFlag::Service => match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[whymycmd-service] {err}");
                ExitCode::from(err.exit_code() as u8)
            }
        },
        ServiceFlag::Console => {
            eprintln!("internal service binary: pass --service (managed by the SCM)");
            ExitCode::from(4)
        }
    }
}
