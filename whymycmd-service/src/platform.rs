//! Entry points: SCM dispatcher on Windows, explicit no-op elsewhere.
//!
//! Unit tests never call [`run`]; they exercise the state machine and the
//! [`crate::Lifecycle`] port with fakes instead.

use std::ffi::OsString;

use whymycmd_core::{Error, Result, StopFlag};

use crate::{RealLifecycle, ServiceRuntime, SERVICE_NAME};

/// How the executable was invoked. The CLI may pass `--service` through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceFlag {
    Service,
    Console,
}

/// Detect the internal `--service` flag without accepting abbreviations.
pub fn handle_service_flag(args: &[OsString]) -> ServiceFlag {
    if args.iter().any(|arg| arg.to_str() == Some("--service")) {
        ServiceFlag::Service
    } else {
        ServiceFlag::Console
    }
}

/// Run the lifecycle outside the SCM until the supplied flag is set. Useful for
/// manual smoke tests; callers own signal handling.
pub fn run_foreground(stop: &StopFlag) -> Result<()> {
    let lifecycle = RealLifecycle::new();
    ServiceRuntime::new(Box::new(lifecycle)).execute(stop)
}

#[cfg(not(windows))]
pub fn run() -> Result<()> {
    Err(Error::Windows(
        "the Windows service dispatcher is only available on Windows".into(),
    ))
}

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, service_main);

#[cfg(windows)]
pub fn run() -> Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|err| Error::Windows(format!("service_dispatcher::start: {err}")))?;
    Ok(())
}

#[cfg(windows)]
fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = serve() {
        eprintln!("[whymycmd-service] {err}");
    }
}

#[cfg(windows)]
fn serve() -> Result<()> {
    use windows_service::service::{
        ServiceControl, ServiceExitCode, ServiceState as WinServiceState,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let stop = StopFlag::new();
    let handler_stop = stop.clone();
    let handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                handler_stop.set();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, handler)
        .map_err(|err| Error::Windows(format!("service_control_handler::register: {err}")))?;
    set_status(
        &status_handle,
        WinServiceState::Running,
        ServiceExitCode::Win32(0),
    )?;

    let lifecycle = RealLifecycle::new();
    let mut runtime = ServiceRuntime::new(Box::new(lifecycle));
    let result = runtime.execute(&stop);

    // A visible SCM error state accompanies the log entry written when a
    // trusted rule file is missing or untrusted.
    let (state, exit_code) = match &result {
        Ok(()) => (WinServiceState::Stopped, ServiceExitCode::Win32(0)),
        Err(err) => (
            WinServiceState::Stopped,
            ServiceExitCode::Win32(err.exit_code() as u32),
        ),
    };
    let _ = set_status(&status_handle, state, exit_code);
    result
}

#[cfg(windows)]
fn set_status(
    handle: &windows_service::service_control_handler::ServiceStatusHandle,
    state: windows_service::service::ServiceState,
    exit_code: windows_service::service::ServiceExitCode,
) -> Result<()> {
    use std::time::Duration;

    use windows_service::service::{ServiceControlAccept, ServiceStatus, ServiceType};

    let accepted = if state == windows_service::service::ServiceState::Running {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .map_err(|err| Error::Windows(format!("set_service_status: {err}")))
}
