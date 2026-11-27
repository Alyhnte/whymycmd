//! Named-pipe transport and reconnect logic.
//!
//! The Windows implementation serves JSON-lines frames over a byte-mode named
//! pipe whose DACL is restricted to Administrators, SYSTEM and the service's
//! own logon identity. Each client has a bounded outbound queue: a subscriber
//! that stops draining it is disconnected instead of growing the server's
//! memory without limit.

use std::sync::mpsc::{self, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use whymycmd_core::{Error, Result};

use crate::acl::{evaluate_pipe_acl, trusted_sids, PipeAce, PIPE_ACCESS_MASK};
use crate::frame::{
    encode_frame, read_frame, read_frame_with_policy, Envelope, VersionPolicy,
    DEFAULT_MAX_FRAME_BYTES,
};

/// Default number of frames buffered for one subscriber before it is dropped.
pub const DEFAULT_CLIENT_QUEUE: usize = 64;
/// Default name suffix used by the watchdog service.
pub const DEFAULT_PIPE_NAME: &str = "whymycmd-watchdog";

/// Handler for frames received from a connected client.
pub trait FrameSink: Send + Sync {
    fn accept(&self, frame: Envelope<Value>) -> Result<()>;
}

/// A sink for callers that only publish (or only want validation of input).
#[derive(Debug, Default, Clone, Copy)]
pub struct IgnoringSink;

impl FrameSink for IgnoringSink {
    fn accept(&self, _frame: Envelope<Value>) -> Result<()> {
        Ok(())
    }
}

/// Result of handing a frame to a bounded queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    Full,
    Closed,
}

/// Non-blocking enqueue used by the fan-out path. `Full` means the subscriber
/// is too slow and must be disconnected.
pub fn try_enqueue<T>(sender: &mpsc::SyncSender<T>, value: T) -> EnqueueOutcome {
    match sender.try_send(value) {
        Ok(()) => EnqueueOutcome::Queued,
        Err(TrySendError::Full(_)) => EnqueueOutcome::Full,
        Err(TrySendError::Disconnected(_)) => EnqueueOutcome::Closed,
    }
}

/// Bounded exponential backoff for client reconnects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub initial_ms: u64,
    pub max_ms: u64,
    pub factor: u32,
    pub max_attempts: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial_ms: 50,
            max_ms: 2_000,
            factor: 2,
            max_attempts: 8,
        }
    }
}

impl Backoff {
    /// Delay before retry number `attempt` (zero based), capped at `max_ms`.
    pub fn delay_ms(&self, attempt: u32) -> u64 {
        let mut delay = self.initial_ms.max(1);
        let factor = self.factor.max(1);
        for _ in 0..attempt {
            delay = match delay.checked_mul(factor as u64) {
                Some(next) => next.min(self.max_ms.max(delay)),
                None => self.max_ms.max(delay),
            };
            if delay >= self.max_ms {
                break;
            }
        }
        delay.min(self.max_ms.max(self.initial_ms))
    }

    /// False once the retry budget is spent.
    pub fn should_retry(&self, attempt: u32) -> bool {
        attempt < self.max_attempts
    }

    pub fn sleep_duration(&self, attempt: u32) -> Duration {
        Duration::from_millis(self.delay_ms(attempt))
    }
}

#[cfg(windows)]
pub use windows_transport::{serve, serve_with, subscribe, subscribe_with, Server, Subscription};

#[cfg(not(windows))]
pub use stub_transport::{serve, serve_with, subscribe, subscribe_with, Server, Subscription};

#[cfg(not(windows))]
mod stub_transport {
    use super::*;

    /// Named pipes are Windows-only; the API exists everywhere for callers that
    /// compile shared code.
    #[derive(Debug)]
    pub struct Server;

    impl Server {
        pub fn publish<T: Serialize>(&self, _payload: &T) -> Result<usize> {
            Err(Error::Windows("named pipes require Windows".into()))
        }
        pub fn subscriber_count(&self) -> usize {
            0
        }
        pub fn stop(&self) {}
        pub fn is_stopped(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    pub struct Subscription;

    impl Subscription {
        pub fn recv(&self) -> Result<Envelope<Value>> {
            Err(Error::Windows("named pipes require Windows".into()))
        }
        pub fn try_recv(&self) -> Result<Option<Envelope<Value>>> {
            Err(Error::Windows("named pipes require Windows".into()))
        }
        pub fn stop(&mut self) {}
    }

    pub fn serve(_name: impl Into<String>, _sink: Arc<dyn FrameSink>) -> Result<Server> {
        Err(Error::Windows("named pipes require Windows".into()))
    }

    pub fn serve_with(
        _name: impl Into<String>,
        _sink: Arc<dyn FrameSink>,
        _max_frame_bytes: usize,
        _queue_capacity: usize,
    ) -> Result<Server> {
        Err(Error::Windows("named pipes require Windows".into()))
    }

    pub fn subscribe(_name: impl Into<String>) -> Result<Subscription> {
        Err(Error::Windows("named pipes require Windows".into()))
    }

    pub fn subscribe_with(
        _name: impl Into<String>,
        _max_frame_bytes: usize,
        _queue_capacity: usize,
        _backoff: Backoff,
    ) -> Result<Subscription> {
        Err(Error::Windows("named pipes require Windows".into()))
    }
}

#[cfg(windows)]
mod windows_transport {
    use super::*;
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{BufReader, Write};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::thread::{self, JoinHandle};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, ERROR_SUCCESS, FALSE,
        GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW, SetEntriesInAclW, EXPLICIT_ACCESS_W,
        GRANT_ACCESS, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorDacl, TokenUser,
        ACE_FLAGS, ACL, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, NAMED_PIPE_MODE,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Running pipe server. Dropping it requests shutdown and joins the accept
    /// loop; slow clients are removed by [`Server::publish`].
    pub struct Server {
        inner: Arc<ServerInner>,
        stop: whymycmd_core::StopFlag,
        path: Vec<u16>,
        acceptor: Mutex<Option<JoinHandle<()>>>,
    }

    struct ServerInner {
        clients: Mutex<Vec<Client>>,
        next_id: AtomicU64,
        max_frame_bytes: usize,
    }

    struct Client {
        id: u64,
        tx: mpsc::SyncSender<Vec<u8>>,
    }

    impl Server {
        /// Broadcast `payload` as an `Envelope` to all connected subscribers.
        /// Returns the number of subscribers that accepted the frame.
        pub fn publish<T: Serialize>(&self, payload: &T) -> Result<usize> {
            let frame = Envelope {
                schema_version: crate::frame::SCHEMA_VERSION,
                payload,
            };
            let bytes = encode_frame(&frame)?;
            let mut clients = self.inner.clients.lock().expect("ipc client lock poisoned");
            let mut dropped = Vec::new();
            let mut sent = 0usize;
            for (index, client) in clients.iter().enumerate() {
                match try_enqueue(&client.tx, bytes.clone()) {
                    EnqueueOutcome::Queued => sent += 1,
                    EnqueueOutcome::Full | EnqueueOutcome::Closed => dropped.push(index),
                }
            }
            for index in dropped.into_iter().rev() {
                let client = clients.remove(index);
                // Dropping the sender closes the writer thread and the pipe.
                drop(client);
            }
            Ok(sent)
        }

        pub fn subscriber_count(&self) -> usize {
            self.inner
                .clients
                .lock()
                .expect("ipc client lock poisoned")
                .len()
        }

        pub fn stop(&self) {
            self.stop.set();
            // A self-connect releases a blocking ConnectNamedPipe so the accept
            // loop can observe the stop flag.
            let _ = connect_pipe(&self.path);
            if let Some(handle) = self
                .acceptor
                .lock()
                .expect("ipc acceptor lock poisoned")
                .take()
            {
                let _ = handle.join();
            }
        }

        pub fn is_stopped(&self) -> bool {
            self.stop.is_set()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            if self.stop.is_set() {
                return;
            }
            self.stop();
        }
    }

    /// A client subscription. Frames are received with [`Subscription::recv`];
    /// disconnects are retried with bounded exponential backoff.
    pub struct Subscription {
        rx: mpsc::Receiver<Envelope<Value>>,
        stop: whymycmd_core::StopFlag,
        worker: Option<JoinHandle<()>>,
    }

    impl Subscription {
        pub fn recv(&self) -> Result<Envelope<Value>> {
            self.rx
                .recv()
                .map_err(|_| Error::Config("pipe subscription closed".into()))
        }

        pub fn try_recv(&self) -> Result<Option<Envelope<Value>>> {
            match self.rx.try_recv() {
                Ok(frame) => Ok(Some(frame)),
                Err(mpsc::TryRecvError::Empty) => Ok(None),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err(Error::Config("pipe subscription closed".into()))
                }
            }
        }

        pub fn stop(&mut self) {
            self.stop.set();
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for Subscription {
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// Start a restricted pipe server.
    pub fn serve(name: impl Into<String>, sink: Arc<dyn FrameSink>) -> Result<Server> {
        serve_with(name, sink, DEFAULT_MAX_FRAME_BYTES, DEFAULT_CLIENT_QUEUE)
    }

    pub fn serve_with(
        name: impl Into<String>,
        sink: Arc<dyn FrameSink>,
        max_frame_bytes: usize,
        queue_capacity: usize,
    ) -> Result<Server> {
        let path = pipe_path(&name.into());
        let service_sid = current_user_sid()?;
        // Fail before binding the pipe if the policy helper rejects our plan.
        let _preflight = restricted_security_attributes(&service_sid)?;
        let stop = whymycmd_core::StopFlag::new();
        let inner = Arc::new(ServerInner {
            clients: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            max_frame_bytes,
        });
        let accept_path = path.clone();
        let accept_stop = stop.clone();
        let accept_inner = inner.clone();
        let acceptor = thread::spawn(move || {
            if let Err(err) = accept_loop(
                &accept_path,
                &service_sid,
                sink,
                accept_inner,
                accept_stop,
                queue_capacity,
            ) {
                eprintln!("whymycmd-ipc accept loop stopped: {err}");
            }
        });
        Ok(Server {
            inner,
            stop,
            path,
            acceptor: Mutex::new(Some(acceptor)),
        })
    }

    /// Connect a subscriber, reconnecting with bounded backoff when needed.
    pub fn subscribe(name: impl Into<String>) -> Result<Subscription> {
        subscribe_with(
            name,
            DEFAULT_MAX_FRAME_BYTES,
            DEFAULT_CLIENT_QUEUE,
            Backoff::default(),
        )
    }

    pub fn subscribe_with(
        name: impl Into<String>,
        max_frame_bytes: usize,
        queue_capacity: usize,
        backoff: Backoff,
    ) -> Result<Subscription> {
        let path = pipe_path(&name.into());
        let stop = whymycmd_core::StopFlag::new();
        let (tx, rx) = mpsc::sync_channel(queue_capacity.max(1));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            let mut attempt = 0u32;
            while !worker_stop.is_set() && backoff.should_retry(attempt) {
                if let Ok(file) = connect_pipe(&path) {
                    attempt = 0;
                    let mut reader = BufReader::new(file);
                    while !worker_stop.is_set() {
                        match read_frame_with_policy(
                            &mut reader,
                            max_frame_bytes,
                            &VersionPolicy::default(),
                        ) {
                            Ok(frame) => {
                                if try_enqueue(&tx, frame) != EnqueueOutcome::Queued {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                if worker_stop.is_set() {
                    break;
                }
                thread::sleep(backoff.sleep_duration(attempt));
                attempt += 1;
            }
        });
        Ok(Subscription {
            rx,
            stop,
            worker: Some(worker),
        })
    }

    fn accept_loop(
        path: &[u16],
        service_sid: &str,
        sink: Arc<dyn FrameSink>,
        inner: Arc<ServerInner>,
        stop: whymycmd_core::StopFlag,
        queue_capacity: usize,
    ) -> Result<()> {
        while !stop.is_set() {
            let mut acl = restricted_security_attributes(service_sid)?;
            let attributes = acl.attributes();
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(path.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0),
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    Some(&attributes),
                )
            };
            if handle.is_invalid() {
                let code = unsafe { GetLastError() }.0;
                return Err(Error::Windows(format!(
                    "CreateNamedPipeW failed with Win32 error {code}"
                )));
            }
            let connected = unsafe { ConnectNamedPipe(handle, None) }.is_ok()
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected {
                let code = unsafe { GetLastError() }.0;
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(Error::Windows(format!(
                    "ConnectNamedPipe failed with Win32 error {code}"
                )));
            }
            if stop.is_set() {
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                    let _ = CloseHandle(handle);
                }
                break;
            }
            let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
            spawn_client(handle, sink.clone(), inner.clone(), id, queue_capacity);
        }
        Ok(())
    }

    fn spawn_client(
        handle: HANDLE,
        sink: Arc<dyn FrameSink>,
        inner: Arc<ServerInner>,
        id: u64,
        queue_capacity: usize,
    ) {
        let file = unsafe { File::from_raw_handle(handle.0) };
        let reader_file = match file.try_clone() {
            Ok(file) => file,
            Err(err) => {
                eprintln!("whymycmd-ipc cannot clone client pipe handle: {err}");
                return;
            }
        };
        let (tx, rx) = mpsc::sync_channel(queue_capacity.max(1));
        inner
            .clients
            .lock()
            .expect("ipc client lock poisoned")
            .push(Client { id, tx });

        thread::spawn(move || {
            let mut writer = file;
            while let Ok(bytes) = rx.recv() {
                if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        });

        let max_frame_bytes = inner.max_frame_bytes;
        let mut reader = BufReader::new(reader_file);
        while let Ok(frame) = read_frame(&mut reader, max_frame_bytes) {
            if sink.accept(frame).is_err() {
                break;
            }
        }
        inner
            .clients
            .lock()
            .expect("ipc client lock poisoned")
            .retain(|client| client.id != id);
    }

    fn pipe_path(name: &str) -> Vec<u16> {
        let full = if name.contains("\\\\.\\pipe\\") {
            name.to_string()
        } else {
            format!(r"\\.\pipe\{name}")
        };
        OsString::from(full)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn connect_pipe(path: &[u16]) -> Result<File> {
        unsafe {
            let ready = WaitNamedPipeW(PCWSTR(path.as_ptr()), 500);
            if !ready.as_bool() {
                return Err(Error::Windows(format!(
                    "WaitNamedPipeW failed with Win32 error {}",
                    GetLastError().0
                )));
            }
            let share = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0);
            let handle = CreateFileW(
                PCWSTR(path.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                share,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(FILE_ATTRIBUTE_NORMAL.0),
                None,
            )
            .map_err(|err| Error::Windows(format!("CreateFileW: {err}")))?;
            Ok(File::from_raw_handle(handle.0))
        }
    }

    /// Owns the self-relative security descriptor and ACL passed to
    /// `CreateNamedPipeW`. `Box` keeps the descriptor address stable.
    struct RestrictedAcl {
        sd: Box<SECURITY_DESCRIPTOR>,
        acl: *mut ACL,
    }

    impl RestrictedAcl {
        fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut *self.sd as *mut SECURITY_DESCRIPTOR).cast(),
                bInheritHandle: FALSE,
            }
        }
    }

    impl Drop for RestrictedAcl {
        fn drop(&mut self) {
            if !self.acl.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.acl.cast())));
                }
            }
        }
    }

    struct SidGuard(Vec<PSID>);

    impl Drop for SidGuard {
        fn drop(&mut self) {
            for sid in &self.0 {
                if !sid.0.is_null() {
                    unsafe {
                        let _ = LocalFree(Some(HLOCAL(sid.0)));
                    }
                }
            }
        }
    }

    /// Build a DACL granting read/write only to the trusted allow-list.
    fn restricted_security_attributes(service_sid: &str) -> Result<RestrictedAcl> {
        let aces: Vec<PipeAce> = trusted_sids(service_sid)
            .into_iter()
            .map(|sid| PipeAce {
                sid,
                mask: PIPE_ACCESS_MASK,
                allowed: true,
            })
            .collect();
        evaluate_pipe_acl(service_sid, service_sid, &aces)
            .map_err(|err| Error::Config(format!("refusing unsafe watchdog pipe ACL: {err}")))?;

        unsafe {
            let mut sids = Vec::with_capacity(aces.len());
            let mut entries = Vec::with_capacity(aces.len());
            for ace in &aces {
                let wide: Vec<u16> = OsString::from(&ace.sid)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let mut sid = PSID(null_mut());
                ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut sid).map_err(|err| {
                    Error::Windows(format!("ConvertStringSidToSidW({}): {err}", ace.sid))
                })?;
                let trustee = TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: PWSTR(sid.0.cast::<u16>()),
                    ..Default::default()
                };
                sids.push(sid);
                entries.push(EXPLICIT_ACCESS_W {
                    grfAccessPermissions: ace.mask,
                    grfAccessMode: GRANT_ACCESS,
                    grfInheritance: ACE_FLAGS(0),
                    Trustee: trustee,
                });
            }
            let _sids = SidGuard(sids);

            let mut sd = Box::<SECURITY_DESCRIPTOR>::new(zeroed());
            InitializeSecurityDescriptor(
                PSECURITY_DESCRIPTOR((&mut *sd as *mut SECURITY_DESCRIPTOR).cast()),
                1,
            )
            .map_err(|err| Error::Windows(format!("InitializeSecurityDescriptor: {err}")))?;

            let mut acl: *mut ACL = null_mut();
            let status = SetEntriesInAclW(Some(&entries), None, &mut acl);
            if status != ERROR_SUCCESS || acl.is_null() {
                if !acl.is_null() {
                    let _ = LocalFree(Some(HLOCAL(acl.cast())));
                }
                return Err(Error::Windows(format!(
                    "SetEntriesInAclW failed with Win32 error {status:?}"
                )));
            }
            let mut guard = RestrictedAcl { sd, acl };
            SetSecurityDescriptorDacl(
                PSECURITY_DESCRIPTOR((&mut *guard.sd as *mut SECURITY_DESCRIPTOR).cast()),
                true,
                Some(guard.acl.cast_const()),
                false,
            )
            .map_err(|err| Error::Windows(format!("SetSecurityDescriptorDacl: {err}")))?;
            Ok(guard)
        }
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        let mut wide = PWSTR::null();
        unsafe {
            ConvertSidToStringSidW(sid, &mut wide)
                .map_err(|err| Error::Windows(format!("ConvertSidToStringSidW: {err}")))?;
            let text = wide
                .to_string()
                .map_err(|err| Error::Windows(format!("SID conversion: {err}")))?;
            let _ = LocalFree(Some(HLOCAL(wide.0.cast())));
            Ok(text)
        }
    }

    /// The SID of the account this process runs as. On a service this is the
    /// service logon identity (SYSTEM for a LocalSystem service).
    fn current_user_sid() -> Result<String> {
        unsafe {
            let process = GetCurrentProcess();
            let mut token = HANDLE::default();
            OpenProcessToken(process, TOKEN_QUERY, &mut token)
                .map_err(|err| Error::Windows(format!("OpenProcessToken: {err}")))?;
            let mut buffer = [0u8; 1024];
            let mut needed = 0u32;
            let result = GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                buffer.len() as u32,
                &mut needed,
            );
            let _ = CloseHandle(token);
            result
                .map_err(|err| Error::Windows(format!("GetTokenInformation(TokenUser): {err}")))?;
            if needed as usize > buffer.len() || needed == 0 {
                return Err(Error::Windows(format!(
                    "token user needs {needed} bytes, buffer has {}",
                    buffer.len()
                )));
            }
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            sid_to_string(user.User.Sid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn backoff_is_bounded_and_grows() {
        let backoff = Backoff::default();
        let expected = [50, 100, 200, 400, 800, 1_600, 2_000, 2_000];
        for (attempt, delay) in expected.iter().enumerate() {
            assert_eq!(backoff.delay_ms(attempt as u32), *delay);
            assert_eq!(
                backoff.sleep_duration(attempt as u32),
                Duration::from_millis(*delay)
            );
        }
        assert!(backoff.should_retry(7));
        assert!(!backoff.should_retry(8));
        let custom = Backoff {
            initial_ms: 10,
            max_ms: 25,
            factor: 3,
            max_attempts: 3,
        };
        assert_eq!(custom.delay_ms(0), 10);
        assert_eq!(custom.delay_ms(1), 25);
        assert_eq!(custom.delay_ms(99), 25);
        assert!(!custom.should_retry(3));
    }

    #[test]
    fn bounded_queue_drops_slow_subscribers() {
        let (tx, rx) = mpsc::sync_channel::<u8>(2);
        assert_eq!(try_enqueue(&tx, 1), EnqueueOutcome::Queued);
        assert_eq!(try_enqueue(&tx, 2), EnqueueOutcome::Queued);
        assert_eq!(try_enqueue(&tx, 3), EnqueueOutcome::Full);
        assert_eq!(rx.recv().unwrap(), 1);
        assert_eq!(try_enqueue(&tx, 4), EnqueueOutcome::Queued);
        drop(rx);
        assert_eq!(try_enqueue(&tx, 5), EnqueueOutcome::Closed);
    }

    #[test]
    fn ignoring_sink_accepts_valid_frames() {
        let sink = IgnoringSink;
        assert!(sink
            .accept(Envelope::new(serde_json::json!({"a": 1})))
            .is_ok());
    }
}
