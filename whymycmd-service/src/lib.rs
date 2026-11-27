//! `whymycmd-service` — Windows watchdog service lifecycle.
//!
//! The public surface is deliberately small: a pure [`ServiceState`] machine,
//! a [`Lifecycle`] port that can be faked in tests, and [`ServiceRuntime`]
//! which drives the port through the state machine. The SCM entry point lives
//! in [`platform`] and never runs during unit tests.

use std::ffi::OsString;

use whymycmd_core::{Error, Result, StopFlag};

pub mod lifecycle;
pub mod platform;

pub use lifecycle::{IpcNotifier, RealLifecycle};
pub use platform::{handle_service_flag, run, run_foreground, ServiceFlag};

/// SCM service name and the pipe clients connect to.
pub const SERVICE_NAME: &str = "whymycmd";
pub const SERVICE_PIPE_NAME: &str = "whymycmd-watchdog";

/// Lifecycle of the watchdog. `Faulted` is terminal until explicitly retried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Faulted(String),
}

/// Events applied to [`ServiceState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEvent {
    Start,
    Ready,
    StopRequested,
    Halt,
    Fail(String),
}

/// Pure state machine; no ports, threads or Windows APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMachine {
    state: ServiceState,
}

impl Default for ServiceMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceMachine {
    pub fn new() -> Self {
        Self {
            state: ServiceState::Stopped,
        }
    }

    pub fn state(&self) -> &ServiceState {
        &self.state
    }

    pub fn is_running(&self) -> bool {
        matches!(self.state, ServiceState::Running)
    }

    pub fn is_faulted(&self) -> bool {
        matches!(self.state, ServiceState::Faulted(_))
    }

    /// Apply one event or return a clear invalid-transition error.
    pub fn apply(&mut self, event: ServiceEvent) -> Result<()> {
        use ServiceEvent::{Fail, Halt, Ready, Start, StopRequested};
        use ServiceState::{Faulted, Running, Starting, Stopped, Stopping};

        let next = match (&self.state, &event) {
            (Stopped, Start) => Some(Starting),
            (Faulted(_), Start) => Some(Starting), // explicit retry
            (Starting, Ready) => Some(Running),
            (Starting, StopRequested) | (Running, StopRequested) => Some(Stopping),
            (Stopping, Halt) => Some(Stopped),
            (_, Fail(reason)) if !matches!(self.state, Faulted(_)) => Some(Faulted(reason.clone())),
            (Faulted(_), Fail(_)) => None, // keep the first, most useful reason
            _ => {
                return Err(Error::Config(format!(
                    "invalid service transition {:?} + {:?}",
                    self.state, event
                )))
            }
        };
        if let Some(next) = next {
            self.state = next;
        }
        Ok(())
    }
}

/// Everything the runtime needs from the concrete service. Tests supply
/// fakes; the real implementation is [`RealLifecycle`].
pub trait Lifecycle: Send {
    /// Resolve paths, verify the trusted rule set and open the store/pipe.
    fn prepare(&self) -> Result<()>;
    /// Capture until `stop` is set, publishing enriched events.
    fn run(&self, stop: &StopFlag) -> Result<()>;
    /// Set the stop flag, close sessions, flush the store and close the pipe.
    fn shutdown(&self, stop: &StopFlag) -> Result<()>;
}

/// Drives a [`Lifecycle`] through [`ServiceMachine`]. Errors from `prepare`
/// leave the machine in `Faulted` — the service never runs with zero rules.
pub struct ServiceRuntime {
    machine: ServiceMachine,
    lifecycle: Box<dyn Lifecycle>,
}

impl ServiceRuntime {
    pub fn new(lifecycle: Box<dyn Lifecycle>) -> Self {
        Self {
            machine: ServiceMachine::new(),
            lifecycle,
        }
    }

    pub fn state(&self) -> &ServiceState {
        self.machine.state()
    }

    pub fn machine(&self) -> &ServiceMachine {
        &self.machine
    }

    /// Execute prepare → run → shutdown exactly once.
    pub fn execute(&mut self, stop: &StopFlag) -> Result<()> {
        self.machine.apply(ServiceEvent::Start)?;
        if let Err(err) = self.lifecycle.prepare() {
            let _ = self
                .machine
                .apply(ServiceEvent::Fail(format!("startup failed: {err}")));
            return Err(err);
        }
        self.machine.apply(ServiceEvent::Ready)?;

        let run_result = self.lifecycle.run(stop);
        let _ = self.machine.apply(ServiceEvent::StopRequested);
        let shutdown_result = self.lifecycle.shutdown(stop);
        let _ = self.machine.apply(ServiceEvent::Halt);

        match (run_result, shutdown_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(err), _) => {
                let _ = self
                    .machine
                    .apply(ServiceEvent::Fail(format!("capture failed: {err}")));
                Err(err)
            }
            (_, Err(err)) => {
                let _ = self
                    .machine
                    .apply(ServiceEvent::Fail(format!("shutdown failed: {err}")));
                Err(err)
            }
        }
    }
}

/// Convenience: true when the process was launched with the internal flag.
pub fn is_service_invocation(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg.to_str() == Some("--service"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn state_machine_follows_the_expected_transitions() {
        let mut machine = ServiceMachine::new();
        assert_eq!(machine.state(), &ServiceState::Stopped);
        assert!(machine.apply(ServiceEvent::Ready).is_err());
        machine.apply(ServiceEvent::Start).unwrap();
        assert_eq!(machine.state(), &ServiceState::Starting);
        machine.apply(ServiceEvent::Ready).unwrap();
        assert!(machine.is_running());
        machine.apply(ServiceEvent::StopRequested).unwrap();
        assert_eq!(machine.state(), &ServiceState::Stopping);
        machine.apply(ServiceEvent::Halt).unwrap();
        assert_eq!(machine.state(), &ServiceState::Stopped);

        machine.apply(ServiceEvent::Start).unwrap();
        machine
            .apply(ServiceEvent::Fail("untrusted rules".into()))
            .unwrap();
        assert_eq!(
            machine.state(),
            &ServiceState::Faulted("untrusted rules".into())
        );
        assert!(machine.is_faulted());
        // A second failure must not replace the first, most useful reason.
        machine
            .apply(ServiceEvent::Fail("later noise".into()))
            .unwrap();
        assert_eq!(
            machine.state(),
            &ServiceState::Faulted("untrusted rules".into())
        );
        machine.apply(ServiceEvent::Start).unwrap();
        assert_eq!(machine.state(), &ServiceState::Starting);
    }

    #[test]
    fn service_flag_detection_is_exact() {
        let args: Vec<OsString> = vec!["--json".into(), "--service".into()];
        assert!(is_service_invocation(&args));
        assert!(!is_service_invocation(&["--service=yes".into()]));
        assert!(!is_service_invocation(&[]));
        assert_eq!(handle_service_flag(&args), ServiceFlag::Service);
        assert_eq!(handle_service_flag(&[]), ServiceFlag::Console);
    }

    struct FakeLifecycle {
        calls: Arc<Mutex<Vec<&'static str>>>,
        prepare_error: Option<String>,
        run_error: Option<String>,
        shutdown_error: Option<String>,
    }

    impl FakeLifecycle {
        fn new(calls: Arc<Mutex<Vec<&'static str>>>) -> Self {
            Self {
                calls,
                prepare_error: None,
                run_error: None,
                shutdown_error: None,
            }
        }
    }

    impl Lifecycle for FakeLifecycle {
        fn prepare(&self) -> Result<()> {
            self.calls.lock().unwrap().push("prepare");
            match &self.prepare_error {
                Some(reason) => Err(Error::Config(reason.clone())),
                None => Ok(()),
            }
        }
        fn run(&self, stop: &StopFlag) -> Result<()> {
            self.calls.lock().unwrap().push("run");
            stop.set();
            match &self.run_error {
                Some(reason) => Err(Error::Config(reason.clone())),
                None => Ok(()),
            }
        }
        fn shutdown(&self, stop: &StopFlag) -> Result<()> {
            assert!(stop.is_set(), "shutdown must observe a set stop flag");
            self.calls.lock().unwrap().push("shutdown");
            match &self.shutdown_error {
                Some(reason) => Err(Error::Config(reason.clone())),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn runtime_drives_fake_ports_in_order_and_stops_cleanly() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = ServiceRuntime::new(Box::new(FakeLifecycle::new(calls.clone())));
        let stop = StopFlag::new();
        runtime.execute(&stop).unwrap();
        assert_eq!(*calls.lock().unwrap(), vec!["prepare", "run", "shutdown"]);
        assert_eq!(runtime.state(), &ServiceState::Stopped);
    }

    #[test]
    fn untrusted_rules_fault_before_capture_starts() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut lifecycle = FakeLifecycle::new(calls.clone());
        lifecycle.prepare_error = Some("rules file is untrusted".into());
        let mut runtime = ServiceRuntime::new(Box::new(lifecycle));
        let err = runtime.execute(&StopFlag::new()).unwrap_err();
        assert!(err.to_string().contains("untrusted"));
        assert_eq!(*calls.lock().unwrap(), vec!["prepare"]);
        assert!(matches!(runtime.state(), ServiceState::Faulted(_)));
    }

    #[test]
    fn capture_errors_still_shut_down() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut lifecycle = FakeLifecycle::new(calls.clone());
        lifecycle.run_error = Some("capture failed".into());
        let mut runtime = ServiceRuntime::new(Box::new(lifecycle));
        assert!(runtime.execute(&StopFlag::new()).is_err());
        assert_eq!(*calls.lock().unwrap(), vec!["prepare", "run", "shutdown"]);
        assert!(matches!(runtime.state(), ServiceState::Faulted(_)));
    }
}
