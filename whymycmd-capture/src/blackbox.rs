//! Circular black-box recorder backed by two AutoLogger sessions.
//!
//! Registry entries under `HKLM\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger`
//! make the sessions survive a reboot; `StartTraceW` with circular file mode
//! starts them immediately with a hard size cap. `retained_range()` reads only
//! a bounded prefix of each ETL file (the `TRACE_LOGFILE_HEADER`) and never
//! copies a whole trace.

use crate::etw::{
    as_pcwstr, is_elevated, session_guid, stop_session_by_name, wide, TracePropertiesBuffer,
};
use crate::merge;
use crate::parser::{
    self, KERNEL_PROCESS_KEYWORD_PROCESS, KERNEL_PROCESS_PROVIDER_U128, PROCESS_TRACE_LEVEL,
};
use crate::ring::{
    capped_mb, retained_range_from_file, session_name, validate_session_name, HEADER_READ_BYTES,
};
use crate::types::{
    BlackBoxRead, BlackBoxSessionStatus, BlackBoxStatus, CaptureConfig, ObservedEvent,
};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::{Error, Ms, Paths, Result};
use windows::core::{GUID, PCWSTR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, EnableTraceEx2, OpenTraceW, ProcessTrace, QueryTraceW, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_ENABLE_PROPERTY_PROCESS_START_KEY, EVENT_RECORD,
    EVENT_TRACE_FILE_MODE_CIRCULAR, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_USE_GLOBAL_SEQUENCE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD,
    REG_QWORD, REG_SZ,
};

/// Keyword for the second (detail) session: processes plus image loads.
pub const DETAIL_KEYWORD: u64 = KERNEL_PROCESS_KEYWORD_PROCESS | 0x40;

/// Stable definition of one of the two circular sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackBoxSession {
    pub name: String,
    pub path: PathBuf,
    pub guid: GUID,
    pub keyword: u64,
    pub role: String,
}

/// Formats a GUID as the brace-wrapped string used by AutoLogger registry keys.
pub fn guid_string(guid: GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

// Registry value encoders are pure so they can be verified without writing HKLM.
pub fn dword_bytes(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

pub fn qword_bytes(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

pub fn string_bytes(value: &str) -> Vec<u8> {
    wide(value)
        .into_iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

/// Circular black-box controller.
#[derive(Debug, Clone)]
pub struct BlackBox {
    config: CaptureConfig,
    paths: Paths,
    size_mb: u32,
}

impl BlackBox {
    pub fn new(paths: Paths, config: CaptureConfig) -> Self {
        Self {
            config,
            paths,
            size_mb: 64,
        }
    }

    pub fn with_size_mb(mut self, size_mb: u32) -> Self {
        self.size_mb = size_mb;
        self
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// The two AutoLogger sessions, in stable order.
    pub fn sessions(&self) -> Vec<BlackBoxSession> {
        let id = 0u64;
        let primary = session_name(&self.config.session_prefix, "bbproc", id);
        let detail = session_name(&self.config.session_prefix, "bbdetail", id);
        vec![
            BlackBoxSession {
                guid: session_guid(&primary),
                name: primary,
                path: self.paths.blackbox_trace.clone(),
                keyword: KERNEL_PROCESS_KEYWORD_PROCESS,
                role: "process".into(),
            },
            BlackBoxSession {
                guid: session_guid(&detail),
                name: detail,
                path: self.paths.blackbox_system_trace.clone(),
                keyword: DETAIL_KEYWORD,
                role: "detail".into(),
            },
        ]
    }

    fn status_path(&self) -> PathBuf {
        self.paths.root.join("blackbox-status.json")
    }

    fn per_session_mb(&self) -> u32 {
        capped_mb(self.size_mb, 2, 1, 1024)
    }

    /// Enable both sessions now and persist AutoLogger settings for reboot.
    pub fn on(&self) -> Result<()> {
        if !is_elevated() {
            return Err(Error::Elevated);
        }
        for session in self.sessions() {
            validate_session_name(&session.name)?;
            if let Some(parent) = session.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            unsafe {
                write_autologger_settings(&session, self.per_session_mb())?;
            }
            unsafe {
                start_circular_session(&session, self.per_session_mb())?;
            }
        }
        let status = BlackBoxStatus {
            enabled: true,
            sessions: self
                .sessions()
                .into_iter()
                .map(|session| BlackBoxSessionStatus {
                    name: session.name,
                    running: true,
                    path: session.path,
                    size_bytes: 0,
                })
                .collect(),
            retained: None,
            detail: Vec::new(),
        };
        std::fs::write(self.status_path(), serde_json::to_string_pretty(&status)?)?;
        Ok(())
    }

    /// Stop both sessions and mark their AutoLogger entries disabled.
    pub fn off(&self) -> Result<()> {
        if !is_elevated() {
            return Err(Error::Elevated);
        }
        for session in self.sessions() {
            // StopTraceW is idempotent: a session may already be gone.
            stop_session_by_name(&session.name);
            unsafe {
                disable_autologger(&session.name)?;
            }
        }
        let status = BlackBoxStatus {
            enabled: false,
            sessions: self
                .sessions()
                .into_iter()
                .map(|session| BlackBoxSessionStatus {
                    name: session.name,
                    running: false,
                    path: session.path,
                    size_bytes: 0,
                })
                .collect(),
            retained: None,
            detail: Vec::new(),
        };
        std::fs::write(self.status_path(), serde_json::to_string_pretty(&status)?)?;
        Ok(())
    }

    /// Current state, including file sizes and the incrementally read range.
    pub fn status(&self) -> Result<BlackBoxStatus> {
        let mut status = std::fs::read(self.status_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BlackBoxStatus>(&bytes).ok())
            .unwrap_or_else(|| BlackBoxStatus {
                enabled: false,
                sessions: Vec::new(),
                retained: None,
                detail: Vec::new(),
            });

        let mut details = Vec::new();
        let mut range: Option<(Ms, Ms)> = None;
        let mut states = Vec::new();
        for session in self.sessions() {
            let running = unsafe { session_running(&session.name) };
            let size_bytes = std::fs::metadata(&session.path)
                .map(|m| m.len())
                .unwrap_or(0);
            match retained_range_from_file(&session.path, HEADER_READ_BYTES) {
                Ok(Some((start, end))) => {
                    range = Some(match range {
                        None => (start, end),
                        Some((a, b)) => (a.min(start), b.max(end)),
                    });
                }
                Ok(None) => details.push(format!("{}: retained range unavailable", session.role)),
                Err(error) => details.push(format!("{}: {error}", session.role)),
            }
            if size_bytes > self.per_session_mb() as u64 * 1024 * 1024 {
                details.push(format!("{}: trace exceeds configured cap", session.role));
            }
            states.push(BlackBoxSessionStatus {
                name: session.name,
                running,
                path: session.path,
                size_bytes,
            });
        }
        status.enabled = states.iter().any(|state| state.running) || status.enabled;
        status.sessions = states;
        status.retained = range;
        status.detail = details;
        Ok(status)
    }

    /// Parse both traces and merge them with identity-safe keys.
    pub fn read(&self) -> Result<BlackBoxRead> {
        let mut observations = Vec::new();
        let mut partial = Vec::new();
        for session in self.sessions() {
            if !session.path.exists() {
                partial.push(format!(
                    "{}: {} is absent",
                    session.role,
                    session.path.display()
                ));
                continue;
            }
            match unsafe { replay_trace(&session.path) } {
                Ok(mut events) => observations.append(&mut events),
                Err(error) => partial.push(format!("{}: replay failed: {error}", session.role)),
            }
        }
        // A strong (pid, start key, image) pair may span a long lifetime; the
        // wide bound still prevents unrelated instances from being joined.
        let outcome = merge::merge_observed(&observations, self.config.max_lifetime_ms)?;
        if !outcome.unmatched_stops.is_empty() {
            partial.push(merge::describe_unmatched(&outcome.unmatched_stops));
        }
        for session in self.sessions() {
            if let Ok(Some((start, end))) =
                retained_range_from_file(&session.path, HEADER_READ_BYTES)
            {
                partial.push(format!("{}: retained {start}..{end} ms", session.role));
            }
        }
        Ok(BlackBoxRead {
            events: outcome.events,
            unmatched_stops: outcome.unmatched_stops.len(),
            partial,
        })
    }

    /// Read only the bounded ETL header prefix of each trace; no full copy.
    pub fn retained_range(&self) -> Result<Option<(Ms, Ms)>> {
        let mut range: Option<(Ms, Ms)> = None;
        for session in self.sessions() {
            if !session.path.exists() {
                continue;
            }
            if let Some((start, end)) = retained_range_from_file(&session.path, HEADER_READ_BYTES)?
            {
                range = Some(match range {
                    None => (start, end),
                    Some((a, b)) => (a.min(start), b.max(end)),
                });
            }
        }
        Ok(range)
    }
}

unsafe fn session_running(name: &str) -> bool {
    if validate_session_name(name).is_err() {
        return false;
    }
    let mut buffer = TracePropertiesBuffer::new(name, "");
    buffer.configure(session_guid(name), EVENT_TRACE_FILE_MODE_CIRCULAR, 0);
    let name_wide = wide(name);
    QueryTraceW(
        CONTROLTRACE_HANDLE::default(),
        as_pcwstr(&name_wide),
        buffer.as_mut() as *mut EVENT_TRACE_PROPERTIES,
    )
    .is_ok()
}

unsafe fn reg_key(subkey: &str) -> Result<HKEY> {
    let chars = wide(subkey);
    let mut key = HKEY::default();
    RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        PCWSTR(chars.as_ptr()),
        None,
        PCWSTR::null(),
        windows::Win32::System::Registry::REG_OPEN_CREATE_OPTIONS(0),
        KEY_WRITE,
        None,
        &mut key,
        None,
    )
    .ok()
    .map_err(|e| Error::Windows(format!("RegCreateKeyExW({subkey}): {e}")))?;
    Ok(key)
}

unsafe fn set_value(
    key: HKEY,
    name: &str,
    kind: windows::Win32::System::Registry::REG_VALUE_TYPE,
    data: &[u8],
) -> Result<()> {
    let chars = wide(name);
    RegSetValueExW(key, PCWSTR(chars.as_ptr()), None, kind, Some(data))
        .ok()
        .map_err(|e| Error::Windows(format!("RegSetValueExW({name}): {e}")))
}

unsafe fn write_autologger_settings(session: &BlackBoxSession, size_mb: u32) -> Result<()> {
    let root = format!(
        "SYSTEM\\CurrentControlSet\\Control\\WMI\\AutoLogger\\{}",
        session.name
    );
    let key = reg_key(&root)?;
    let result = (|| {
        set_value(
            key,
            "Guid",
            REG_SZ,
            &string_bytes(&guid_string(session.guid)),
        )?;
        set_value(
            key,
            "FileName",
            REG_SZ,
            &string_bytes(&session.path.to_string_lossy()),
        )?;
        set_value(key, "MaxSize", REG_DWORD, &dword_bytes(size_mb))?;
        set_value(key, "Circular", REG_DWORD, &dword_bytes(1))?;
        set_value(key, "Start", REG_DWORD, &dword_bytes(1))?;
        set_value(key, "ClockType", REG_DWORD, &dword_bytes(1))?;
        let provider_root = format!(
            "{root}\\{}",
            guid_string(GUID::from_u128(KERNEL_PROCESS_PROVIDER_U128))
        );
        let provider = reg_key(&provider_root)?;
        let result = (|| {
            set_value(provider, "Enabled", REG_DWORD, &dword_bytes(1))?;
            set_value(
                provider,
                "Level",
                REG_DWORD,
                &dword_bytes(PROCESS_TRACE_LEVEL as u32),
            )?;
            set_value(
                provider,
                "MatchAnyKeyword",
                REG_QWORD,
                &qword_bytes(session.keyword),
            )
        })();
        let _ = RegCloseKey(provider);
        result
    })();
    let _ = RegCloseKey(key);
    result
}

unsafe fn disable_autologger(name: &str) -> Result<()> {
    let root = format!("SYSTEM\\CurrentControlSet\\Control\\WMI\\AutoLogger\\{name}");
    let key = reg_key(&root)?;
    let result = set_value(key, "Start", REG_DWORD, &dword_bytes(0));
    let _ = RegCloseKey(key);
    result
}

unsafe fn start_circular_session(session: &BlackBoxSession, size_mb: u32) -> Result<()> {
    let mut properties = TracePropertiesBuffer::new(&session.name, &session.path.to_string_lossy());
    let mode = EVENT_TRACE_FILE_MODE_CIRCULAR | EVENT_TRACE_USE_GLOBAL_SEQUENCE;
    properties.configure(session_guid(&session.name), mode, size_mb);
    let buffer_size = properties.size();
    let props = properties.as_mut();
    props.Wnode.BufferSize = buffer_size;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    let mut handle = CONTROLTRACE_HANDLE::default();
    let name_wide = wide(&session.name);
    StartTraceW(
        &mut handle,
        as_pcwstr(&name_wide),
        props as *mut EVENT_TRACE_PROPERTIES,
    )
    .ok()
    .map_err(|e| Error::Windows(format!("StartTraceW({}): {e}", session.name)))?;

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
        session.keyword,
        0,
        0,
        Some(&enable),
    )
    .ok()
    .map_err(|e| Error::Windows(format!("EnableTraceEx2({}): {e}", session.name)))?;
    Ok(())
}

unsafe extern "system" fn replay_record(record: *mut EVENT_RECORD) {
    let Some(record) = record.as_ref() else {
        return;
    };
    let Some(events) = (record.UserContext as *mut Vec<ObservedEvent>).as_mut() else {
        return;
    };
    // Replayed events are wall-clock stamps; the caller's normalizer decides
    // whether to compensate for clock offsets.
    if let Ok(Some(event)) = crate::etw::decode_event_record(record, EvidenceKind::BlackBox) {
        events.push(event);
    }
}

unsafe fn replay_trace(path: &Path) -> Result<Vec<ObservedEvent>> {
    let path_wide = wide(&path.to_string_lossy());
    let mut events: Vec<ObservedEvent> = Vec::new();
    unsafe {
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LogFileName: windows::core::PWSTR(path_wide.as_ptr() as *mut u16),
            ..EVENT_TRACE_LOGFILEW::default()
        };
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(replay_record);
        logfile.Context = &mut events as *mut Vec<ObservedEvent> as *mut c_void;
        let handle: PROCESSTRACE_HANDLE = OpenTraceW(&mut logfile);
        if handle.Value == u64::MAX {
            return Err(Error::Windows(format!(
                "OpenTraceW failed for {}",
                path.display()
            )));
        }
        ProcessTrace(&[handle], None, None)
            .ok()
            .map_err(|e| Error::Windows(format!("ProcessTrace({}): {e}", path.display())))?;
        _ = CloseTrace(handle);
    }
    Ok(events)
}

/// Parse a black-box byte fixture without opening an ETL file.
pub fn parse_blackbox_fixture(bytes: &[u8]) -> Result<Vec<ObservedEvent>> {
    parser::parse_etl_fixture(bytes, EvidenceKind::BlackBox)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::push_fixture_record;
    use crate::types::ObservedKind;
    use whymycmd_core::evidence::EvidenceKind;

    fn blackbox() -> BlackBox {
        let paths = Paths::with_root(std::env::temp_dir().join("whymycmd-blackbox-test")).unwrap();
        BlackBox::new(paths, CaptureConfig::default()).with_size_mb(8)
    }

    #[test]
    fn two_sessions_have_distinct_names_paths_and_keywords() {
        let sessions = blackbox().sessions();
        assert_eq!(sessions.len(), 2);
        assert_ne!(sessions[0].name, sessions[1].name);
        assert_ne!(sessions[0].path, sessions[1].path);
        assert_ne!(sessions[0].keyword, sessions[1].keyword);
        for session in &sessions {
            assert!(validate_session_name(&session.name).is_ok());
        }
    }

    #[test]
    fn guid_string_is_braced_and_canonical() {
        let guid = GUID::from_u128(KERNEL_PROCESS_PROVIDER_U128);
        assert_eq!(guid_string(guid), "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}");
    }

    #[test]
    fn registry_values_are_little_endian_and_nul_terminated() {
        assert_eq!(dword_bytes(1), [1, 0, 0, 0]);
        assert_eq!(qword_bytes(0x0102), [2, 1, 0, 0, 0, 0, 0, 0]);
        let bytes = string_bytes("AB");
        assert_eq!(bytes, vec![65, 0, 66, 0, 0, 0]);
    }

    #[test]
    fn status_json_round_trips_without_windows_apis() {
        let status = BlackBoxStatus {
            enabled: true,
            sessions: vec![BlackBoxSessionStatus {
                name: "whymycmd-bbproc-0".into(),
                running: true,
                path: PathBuf::from("C:\\trace.etl"),
                size_bytes: 42,
            }],
            retained: Some((1, 2)),
            detail: vec!["note".into()],
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"retained\":[1,2]"));
        assert_eq!(
            serde_json::from_str::<BlackBoxStatus>(&json).unwrap(),
            status
        );
    }

    #[test]
    fn fixture_parses_into_wmi_free_blackbox_events() {
        let mut bytes = Vec::new();
        push_fixture_record(
            &mut bytes,
            ObservedKind::Start,
            2,
            1_700_000_000_000,
            100,
            4,
            Some(0x55),
            0,
            "cmd.exe",
            Some("cmd /c dir"),
        );
        let events = parse_blackbox_fixture(&bytes).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].source, EvidenceKind::BlackBox);
        assert_eq!(events[0].image_name(), "cmd.exe");
    }
}
