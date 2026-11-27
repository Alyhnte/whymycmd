//! The concrete lifecycle: paths → trusted rules → store → pipe → capture.

use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::json;
use whymycmd_app::ports::EventNotifier;
use whymycmd_app::{App, ObservedEvent};
use whymycmd_core::{Error, Paths, Result, StopFlag};
use whymycmd_ipc::{IgnoringSink, Server};
use whymycmd_store::{EventStore, WatchLedger};

use crate::{Lifecycle, SERVICE_PIPE_NAME};

/// Fan-out of enriched [`ObservedEvent`]s to every pipe subscriber.
#[derive(Clone)]
pub struct IpcNotifier {
    server: Arc<Server>,
}

impl std::fmt::Debug for IpcNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcNotifier").finish_non_exhaustive()
    }
}

impl IpcNotifier {
    pub fn new(server: Arc<Server>) -> Self {
        Self { server }
    }
}

impl EventNotifier for IpcNotifier {
    fn publish(&self, event: ObservedEvent) {
        // A slow or disconnected subscriber is dropped inside `publish`; it
        // must never stall the capture pipeline.
        let _ = self.server.publish(&event);
    }
}

struct Ready {
    #[allow(dead_code)]
    paths: Paths,
    app: Arc<App>,
    store: EventStore,
    server: Arc<Server>,
}

/// Real service ports. Nothing is started until [`Lifecycle::prepare`] has
/// verified the rule file; an untrusted or empty set is a hard startup failure.
#[derive(Default)]
pub struct RealLifecycle {
    ready: Mutex<Option<Ready>>,
}

impl RealLifecycle {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Lifecycle for RealLifecycle {
    fn prepare(&self) -> Result<()> {
        let paths = Paths::resolve()?;
        paths.ensure_dirs()?;

        let rules_path = paths.rules.join("rules.json");
        let set = whymycmd_rules::load_trusted(&rules_path).map_err(|err| {
            fail(
                &paths,
                format!(
                    "service refuses to start: trusted rules unavailable at {}: {err}",
                    rules_path.display()
                ),
            )
        })?;
        set.validate().map_err(|err| {
            fail(
                &paths,
                format!("service refuses to start: invalid rule set: {err}"),
            )
        })?;
        if set.rules.is_empty() || !set.rules.iter().any(|rule| rule.enabled) {
            return Err(fail(
                &paths,
                format!(
                    "service refuses to start: rule set at {} has no enabled rules; \
                     refusing to run with zero rules",
                    rules_path.display()
                ),
            ));
        }

        let store = EventStore::open(&paths.database)?;
        let server = Arc::new(whymycmd_ipc::serve(
            SERVICE_PIPE_NAME,
            Arc::new(IgnoringSink),
        )?);
        let app = Arc::new(App::new(&paths)?);
        app.rules_set_enforcement(true);
        app.subscribe(Arc::new(IpcNotifier::new(server.clone())));

        *self.ready.lock().expect("service ready lock poisoned") = Some(Ready {
            paths,
            app,
            store,
            server,
        });
        Ok(())
    }

    fn run(&self, stop: &StopFlag) -> Result<()> {
        let guard = self.ready.lock().expect("service ready lock poisoned");
        let ready = guard
            .as_ref()
            .ok_or_else(|| Error::Config("service is not prepared".into()))?;
        // `App::watch` begins and heartbeats the coverage span, persists every
        // enriched event and publishes it to the IPC notifier.
        let result = ready.app.watch(stop);
        let note = json!({
            "kind": "watchEnded",
            "at": whymycmd_core::time::now_ms(),
            "events": result.as_ref().map(|watch| watch.events).unwrap_or(0),
            "stoppedByFlag": stop.is_set(),
        });
        let _ = ready.server.publish(&note);
        result.map(|_| ())
    }

    fn shutdown(&self, stop: &StopFlag) -> Result<()> {
        stop.set();
        let guard = self.ready.lock().expect("service ready lock poisoned");
        let Some(ready) = guard.as_ref() else {
            return Ok(());
        };
        let now = whymycmd_core::time::now_ms();
        let _ = ready
            .server
            .publish(&json!({"kind": "serviceStopped", "at": now}));
        // `App::watch` closes its own span; this also closes spans left behind
        // by a previous crashed run before the final flush.
        let ledger = WatchLedger::new(ready.store.clone());
        let _ = ledger.close_stale(now, 0);
        ready.server.stop();
        ready.store.flush()
    }
}

/// Record a startup failure where an operator will find it. Services have no
/// console, so the log file and the SCM error code are the visible signal.
fn fail(paths: &Paths, message: String) -> Error {
    report_failure(paths, &message);
    Error::Config(message)
}

fn report_failure(paths: &Paths, message: &str) {
    eprintln!("[whymycmd-service] {message}");
    let line = format!("{} {message}\n", whymycmd_core::time::now_ms());
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    if let Ok(mut file) = options.open(&paths.log) {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_paths(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wym-service-{tag}-{nanos}"));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn startup_failure_is_written_to_the_log_and_is_config_error() {
        let root = test_paths("fail");
        let paths = Paths::with_root(&root).unwrap();
        let err = fail(&paths, "untrusted rules".into());
        assert!(matches!(err, Error::Config(_)));
        let text = std::fs::read_to_string(&paths.log).unwrap();
        assert!(text.contains("untrusted rules"), "{text}");
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn lifecycle_is_unprepared_until_prepare_succeeds() {
        let lifecycle = RealLifecycle::new();
        let stop = StopFlag::new();
        assert!(matches!(lifecycle.run(&stop), Err(Error::Config(_))));
        assert!(lifecycle.shutdown(&stop).is_ok());
        assert!(stop.is_set());
    }
}
