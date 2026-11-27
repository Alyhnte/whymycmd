//! Live ETW process capture using the real Windows tracing APIs.
//!
//! `StartTraceW` creates a real-time session with the kernel process flag;
//! `EnableTraceEx2` enables `Microsoft-Windows-Kernel-Process` with the
//! process keyword *and* `EVENT_ENABLE_PROPERTY_PROCESS_START_KEY`, so stops
//! carry the same start key as starts. A dedicated pump thread blocks in
//! `ProcessTrace`; the caller-facing `run` loop normalizes decoded events.
//! Failed sessions are restarted with exponential backoff after a stale
//! session with the same name is stopped.

use crate::clock::{filetime_to_ms, ClockOffset};
use crate::normalize::NormalizingSink;
use crate::parser::{
    self, ProcessRecord, KERNEL_PROCESS_KEYWORD_PROCESS, KERNEL_PROCESS_PROVIDER_U128,
    PROCESS_START_ID, PROCESS_STOP_ID, PROCESS_TRACE_LEVEL,
};
use crate::ring::{session_name, validate_session_name};
use crate::types::{CaptureConfig, ObservedEvent};
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::{Error, EventSink, ProcessSource, Result, StopFlag};
use windows::core::{Error as WinError, GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, EnableTraceEx2, OpenTraceW, ProcessTrace, QueryTraceW, StartTraceW, StopTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_ENABLE_PROPERTY_PROCESS_START_KEY,
    EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY, EVENT_RECORD, EVENT_TRACE_FLAG_PROCESS,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Deterministic live session name so stale sessions can be cleaned up.
pub fn live_session_name(config: &CaptureConfig) -> String {
    session_name(&config.session_prefix, "live", 0)
}

/// True when the current token is elevated (admin or system).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn win_error(what: &str, error: WinError) -> Error {
    Error::Windows(format!("{what}: {error}"))
}

pub(crate) fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn as_pcwstr(chars: &[u16]) -> PCWSTR {
    PCWSTR(chars.as_ptr())
}

/// Aligned buffer holding `EVENT_TRACE_PROPERTIES` plus its two UTF-16 names.
pub(crate) struct TracePropertiesBuffer {
    words: Vec<u64>,
    name_offset: u32,
    logfile_offset: u32,
}

impl TracePropertiesBuffer {
    pub(crate) fn new(name: &str, logfile: &str) -> Self {
        let base = std::mem::size_of::<EVENT_TRACE_PROPERTIES>().div_ceil(8) * 8;
        let name_bytes: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let file_bytes: Vec<u16> = logfile.encode_utf16().chain(std::iter::once(0)).collect();
        let total = base + (name_bytes.len() + file_bytes.len()) * 2;
        let mut words = vec![0u64; total.div_ceil(8)];
        unsafe {
            let bytes = words.as_mut_ptr() as *mut u8;
            std::ptr::copy_nonoverlapping(
                name_bytes.as_ptr() as *const u8,
                bytes.add(base),
                name_bytes.len() * 2,
            );
            std::ptr::copy_nonoverlapping(
                file_bytes.as_ptr() as *const u8,
                bytes.add(base + name_bytes.len() * 2),
                file_bytes.len() * 2,
            );
        }
        Self {
            words,
            name_offset: base as u32,
            logfile_offset: (base + name_bytes.len() * 2) as u32,
        }
    }

    pub(crate) fn as_mut(&mut self) -> &mut EVENT_TRACE_PROPERTIES {
        unsafe { &mut *(self.words.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) }
    }

    pub(crate) fn size(&self) -> u32 {
        (self.words.len() * 8) as u32
    }

    pub(crate) fn configure(&mut self, guid: GUID, file_mode: u32, max_file_mb: u32) {
        let (size, name_offset, logfile_offset) =
            (self.size(), self.name_offset, self.logfile_offset);
        let props = self.as_mut();
        props.Wnode.BufferSize = size;
        props.Wnode.Guid = guid;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.BufferSize = 64;
        props.MinimumBuffers = 8;
        props.MaximumBuffers = 24;
        props.MaximumFileSize = max_file_mb;
        props.LogFileMode = file_mode;
        props.FlushTimer = 1;
        props.EnableFlags = EVENT_TRACE_FLAG_PROCESS;
        props.LogFileNameOffset = logfile_offset;
        props.LoggerNameOffset = name_offset;
    }
}

pub(crate) fn session_guid(name: &str) -> GUID {
    // FNV-1a: stable per name, no cryptographic requirements here.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    GUID::from_u128((hash as u128) << 64 | KERNEL_PROCESS_PROVIDER_U128)
}

/// Stop a session left behind by a crashed earlier run (best effort).
pub fn cleanup_stale_session(name: &str) {
    if validate_session_name(name).is_err() {
        return;
    }
    unsafe {
        let mut buffer = TracePropertiesBuffer::new(name, "");
        buffer.configure(session_guid(name), EVENT_TRACE_REAL_TIME_MODE, 0);
        let name_wide = wide(name);
        if QueryTraceW(
            CONTROLTRACE_HANDLE::default(),
            as_pcwstr(&name_wide),
            buffer.as_mut() as *mut EVENT_TRACE_PROPERTIES,
        )
        .is_ok()
        {
            _ = StopTraceW(
                CONTROLTRACE_HANDLE::default(),
                as_pcwstr(&name_wide),
                buffer.as_mut() as *mut EVENT_TRACE_PROPERTIES,
            );
        }
    }
}

/// Stop the named session by name (works from the controller thread).
pub fn stop_session_by_name(name: &str) {
    if validate_session_name(name).is_err() {
        return;
    }
    unsafe {
        let mut buffer = TracePropertiesBuffer::new(name, "");
        buffer.configure(session_guid(name), EVENT_TRACE_REAL_TIME_MODE, 0);
        let name_wide = wide(name);
        _ = StopTraceW(
            CONTROLTRACE_HANDLE::default(),
            as_pcwstr(&name_wide),
            buffer.as_mut() as *mut EVENT_TRACE_PROPERTIES,
        );
    }
}

/// One live session, owning its controller handle until dropped.
struct LiveSession {
    name: String,
    handle: CONTROLTRACE_HANDLE,
    properties: TracePropertiesBuffer,
}

impl LiveSession {
    fn start(name: &str) -> Result<Self> {
        cleanup_stale_session(name);
        let mut properties = TracePropertiesBuffer::new(name, "");
        properties.configure(session_guid(name), EVENT_TRACE_REAL_TIME_MODE, 0);
        let mut handle = CONTROLTRACE_HANDLE::default();
        let name_wide = wide(name);
        unsafe {
            StartTraceW(
                &mut handle,
                as_pcwstr(&name_wide),
                properties.as_mut() as *mut EVENT_TRACE_PROPERTIES,
            )
            .ok()
            .map_err(|e| win_error("StartTraceW", e))?;

            let provider = GUID::from_u128(KERNEL_PROCESS_PROVIDER_U128);
            let enable = ENABLE_TRACE_PARAMETERS {
                Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
                EnableProperty: EVENT_ENABLE_PROPERTY_PROCESS_START_KEY,
                ..ENABLE_TRACE_PARAMETERS::default()
            };
            EnableTraceEx2(
                handle,
                &provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                PROCESS_TRACE_LEVEL,
                KERNEL_PROCESS_KEYWORD_PROCESS,
                0,
                0,
                Some(&enable),
            )
            .ok()
            .map_err(|e| win_error("EnableTraceEx2", e))?;
        }
        Ok(Self {
            name: name.to_string(),
            handle,
            properties,
        })
    }

    fn open_consumer(&self, context: &mut CallbackContext) -> Result<PROCESSTRACE_HANDLE> {
        let name_wide = wide(&self.name);
        unsafe {
            // Real-time consumers name the session in `LoggerName`; `LogFileName`
            // must stay NULL (a non-NULL value makes OpenTrace treat it as a path).
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LogFileName: windows::core::PWSTR::null(),
                LoggerName: windows::core::PWSTR(name_wide.as_ptr() as *mut u16),
                ..EVENT_TRACE_LOGFILEW::default()
            };
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(on_event_record);
            logfile.Context = context as *mut CallbackContext as *mut c_void;
            let handle = OpenTraceW(&mut logfile);
            if handle.Value == u64::MAX {
                let detail = GetLastError();
                return Err(Error::Windows(format!(
                    "OpenTraceW failed for live session '{}': win32 error {:?}",
                    self.name, detail
                )));
            }
            Ok(handle)
        }
    }

    fn stop(&mut self) {
        if self.handle.Value != 0 {
            unsafe {
                let name_wide = wide(&self.name);
                _ = StopTraceW(
                    self.handle,
                    as_pcwstr(&name_wide),
                    self.properties.as_mut() as *mut EVENT_TRACE_PROPERTIES,
                );
            }
            self.handle.Value = 0;
        }
    }
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.stop();
    }
}

enum PumpMessage {
    Observed(ObservedEvent),
    Failure(String),
    Done,
}

struct CallbackContext {
    tx: std::sync::mpsc::Sender<PumpMessage>,
    clock: Arc<Mutex<ClockOffset>>,
}

static MONOTONIC_ANCHOR: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn monotonic_ms() -> i128 {
    MONOTONIC_ANCHOR
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as i128
}

/// Extract the process start key from ETW extended data (type 13).
unsafe fn extended_start_key(record: &EVENT_RECORD) -> Option<u64> {
    for index in 0..record.ExtendedDataCount as usize {
        let item = record.ExtendedData.add(index).as_ref()?;
        if item.ExtType != EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY as u16 || item.DataSize < 8 {
            continue;
        }
        let ptr = item.DataPtr as *const u8;
        if !ptr.is_null() {
            return Some(std::ptr::read_unaligned(ptr as *const u64));
        }
    }
    None
}

/// Decode one ETW `EVENT_RECORD` with the pure payload decoder.
///
/// Shared by the live pump and the circular-trace replay callback. The
/// timestamp is raw FILETIME-derived Unix ms; clock compensation belongs to
/// the normalizer so it is applied exactly once.
pub(crate) unsafe fn decode_event_record(
    record: &EVENT_RECORD,
    source: EvidenceKind,
) -> Result<Option<ObservedEvent>> {
    let header = &record.EventHeader;
    if header.ProviderId != GUID::from_u128(KERNEL_PROCESS_PROVIDER_U128) {
        return Ok(None);
    }
    let id = header.EventDescriptor.Id;
    if (id != PROCESS_START_ID && id != PROCESS_STOP_ID) || record.UserData.is_null() {
        return Ok(None);
    }
    let payload =
        std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize);
    parser::decode_process_record(&ProcessRecord {
        id,
        version: header.EventDescriptor.Version,
        timestamp: filetime_to_ms(header.TimeStamp),
        start_key: extended_start_key(record),
        payload,
        source,
    })
}

unsafe extern "system" fn on_event_record(record: *mut EVENT_RECORD) {
    let Some(record) = record.as_ref() else {
        return;
    };
    let Some(context) = (record.UserContext as *const CallbackContext).as_ref() else {
        return;
    };
    let wall = whymycmd_core::time::now_ms();
    if let Ok(mut clock) = context.clock.lock() {
        clock.observe(wall, monotonic_ms());
    }
    if let Ok(Some(event)) = decode_event_record(record, EvidenceKind::Etw) {
        let _ = context.tx.send(PumpMessage::Observed(event));
    }
}

/// ETW live capture source.
#[derive(Debug, Clone)]
pub struct EtwSource {
    config: CaptureConfig,
}

impl EtwSource {
    pub fn new(config: CaptureConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    fn pump_once(
        &self,
        tx: std::sync::mpsc::Sender<PumpMessage>,
        stop: &StopFlag,
        clock: Arc<Mutex<ClockOffset>>,
    ) -> Result<()> {
        let name = live_session_name(&self.config);
        let mut session = LiveSession::start(&name)?;
        let mut context = CallbackContext { tx, clock };
        let consumer = session.open_consumer(&mut context)?;
        let code = unsafe { ProcessTrace(&[consumer], None, None) };
        unsafe {
            _ = CloseTrace(consumer);
        }
        session.stop();
        if let Err(error) = code.ok() {
            if !stop.is_set() {
                return Err(win_error("ProcessTrace", error));
            }
        }
        Ok(())
    }
}

impl ProcessSource for EtwSource {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Etw
    }

    fn is_lossless(&self) -> bool {
        true
    }

    fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()> {
        let clock = Arc::new(Mutex::new(ClockOffset::default()));
        let observer = NormalizingSink::new(sink, None, self.config.clone(), clock.clone());
        self.run_observed(&observer, stop, clock)
    }
}

impl EtwSource {
    /// Run the pump with a caller-supplied observed-event sink and clock.
    pub fn run_observed(
        &self,
        observer: &dyn crate::normalize::ObservedSink,
        stop: &StopFlag,
        clock: Arc<Mutex<ClockOffset>>,
    ) -> Result<()> {
        if !is_elevated() {
            return Err(Error::Elevated);
        }
        let name = live_session_name(&self.config);
        validate_session_name(&name)?;

        let (tx, rx) = std::sync::mpsc::channel::<PumpMessage>();
        let pump = self.clone();
        let pump_stop = stop.clone();
        let pump_tx = tx.clone();
        let pump_clock = clock.clone();
        std::thread::Builder::new()
            .name("whymycmd-etw-pump".into())
            .spawn(move || {
                let mut delay = pump.config.restart_backoff;
                let mut failures = 0u32;
                loop {
                    if pump_stop.is_set() {
                        break;
                    }
                    match pump.pump_once(pump_tx.clone(), &pump_stop, pump_clock.clone()) {
                        Ok(()) => failures += 1,
                        Err(error) => {
                            failures += 1;
                            let _ = pump_tx.send(PumpMessage::Failure(error.to_string()));
                        }
                    }
                    if failures > pump.config.max_restarts {
                        break;
                    }
                    park(delay, &pump_stop);
                    delay = delay.saturating_mul(2).min(Duration::from_secs(30));
                }
                let _ = pump_tx.send(PumpMessage::Done);
            })
            .map_err(Error::Io)?;

        let mut last_failure = None;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(PumpMessage::Observed(event)) => observer.on_observed(event)?,
                Ok(PumpMessage::Failure(text)) => last_failure = Some(text),
                Ok(PumpMessage::Done) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if stop.is_set() {
                        stop_session_by_name(&name);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if let Some(text) = last_failure {
            return Err(Error::Windows(text));
        }
        Ok(())
    }
}

fn park(duration: Duration, stop: &StopFlag) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline && !stop.is_set() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(Duration::from_millis(25).min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_session_names_are_stable_and_valid() {
        let config = CaptureConfig::default();
        let name = live_session_name(&config);
        assert_eq!(name, live_session_name(&config));
        assert!(validate_session_name(&name).is_ok());
        assert!(name.starts_with("whymycmd-live-"));
    }

    #[test]
    fn properties_buffer_stores_both_names() {
        let buffer = TracePropertiesBuffer::new("session", "C:\\trace.etl");
        assert_eq!(
            buffer.name_offset as usize,
            std::mem::size_of::<EVENT_TRACE_PROPERTIES>().div_ceil(8) * 8
        );
        assert!(buffer.logfile_offset > buffer.name_offset);
        assert!(buffer.size() as usize >= buffer.logfile_offset as usize);
    }

    #[test]
    fn session_guid_is_stable() {
        assert_eq!(session_guid("a"), session_guid("a"));
        assert_ne!(session_guid("a"), session_guid("b"));
    }

    #[test]
    fn elevation_check_does_not_require_test_elevation() {
        // The function must be safe to call in an unelevated test process.
        let _ = is_elevated();
    }
}
