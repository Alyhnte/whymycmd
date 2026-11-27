//! Lossy WMI polling fallback.
//!
//! Uses the classic COM WMI automation via windows-rs (`IWbemLocator` ->
//! `IWbemServices` -> `IEnumWbemClassObject`) to poll `Win32_Process`. Because
//! polling can miss short-lived processes, [`WmiSource::is_lossless`] is
//! `false` and every emitted event is marked `EvidenceKind::Wmi`.

use crate::clock::ClockOffset;
use crate::normalize::{NormalizingSink, ObservedSink};
use crate::types::{CaptureConfig, ObservedEvent, ObservedKind};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use whymycmd_core::evidence::EvidenceKind;
use whymycmd_core::{Error, EventSink, Ms, ProcessSource, Result, StopFlag};
use windows::core::{BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemContext, IWbemLocator, WbemLocator,
    WBEM_FLAG_FORWARD_ONLY,
};

/// One row of the `Win32_Process` poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiRow {
    pub pid: u32,
    pub parent_pid: u32,
    pub image: Option<String>,
    pub command_line: Option<String>,
    pub start_time: Ms,
    pub session_id: u32,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Convert a WMI CIM DATETIME (`yyyymmddHHMMSS.microseconds+UUU`) to Unix ms.
pub fn parse_dmtf_datetime(text: &str) -> Option<Ms> {
    let bytes = text.as_bytes();
    if bytes.len() < 14 {
        return None;
    }
    let number = |offset: usize, len: usize| -> Option<u32> {
        if offset + len > bytes.len() {
            return None;
        }
        let mut value = 0u32;
        for byte in &bytes[offset..offset + len] {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + (byte - b'0') as u32;
        }
        Some(value)
    };
    let year = number(0, 4)? as i64;
    let month = number(4, 2)? as i64;
    let day = number(6, 2)? as i64;
    let hour = number(8, 2)? as i64;
    let minute = number(10, 2)? as i64;
    let second = number(12, 2)? as i64;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let micros = if bytes.get(14) == Some(&b'.') {
        number(15, 6)?
    } else {
        0
    } as i64;
    let mut offset_minutes = 0i64;
    if let Some(sign) = bytes.get(21) {
        let magnitude = number(22, 3)? as i64;
        offset_minutes = match sign {
            b'+' => magnitude,
            b'-' => -magnitude,
            _ => return None,
        };
    }
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds.saturating_mul(1_000) + micros / 1_000)
}

unsafe fn get_string(object: &IWbemClassObject, name: &str) -> Option<String> {
    let chars = wide(name);
    let mut value = VARIANT::default();
    object
        .Get(PCWSTR(chars.as_ptr()), 0, &mut value, None, None)
        .ok()?;
    let text = BSTR::try_from(&value).ok()?;
    let result = text.to_string();
    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

unsafe fn get_u32(object: &IWbemClassObject, name: &str) -> Option<u32> {
    let chars = wide(name);
    let mut value = VARIANT::default();
    object
        .Get(PCWSTR(chars.as_ptr()), 0, &mut value, None, None)
        .ok()?;
    u32::try_from(&value).ok()
}

unsafe fn row_from_object(object: &IWbemClassObject, fallback_now: Ms) -> WmiRow {
    let start_time = get_string(object, "CreationDate")
        .and_then(|text| parse_dmtf_datetime(&text))
        .unwrap_or(fallback_now);
    WmiRow {
        pid: get_u32(object, "ProcessId").unwrap_or(0),
        parent_pid: get_u32(object, "ParentProcessId").unwrap_or(0),
        image: get_string(object, "ExecutablePath"),
        command_line: get_string(object, "CommandLine"),
        start_time,
        session_id: get_u32(object, "SessionId").unwrap_or(0),
    }
}

/// Diff two polls into identity-safe starts and stops.
///
/// Stops carry the previously observed image, so pairing never relies on a
/// PID alone. An unseen PID yields a start; a vanished PID yields a stop.
pub fn diff_polls(
    previous: &HashMap<u32, WmiRow>,
    current: &[WmiRow],
    now: Ms,
) -> (Vec<ObservedEvent>, Vec<ObservedEvent>) {
    let mut starts = Vec::new();
    let mut stops = Vec::new();
    let mut seen = HashSet::new();
    for row in current {
        seen.insert(row.pid);
        let event = ObservedEvent {
            kind: ObservedKind::Start,
            pid: row.pid,
            parent_pid: row.parent_pid,
            start_key: None,
            time: row.start_time,
            exit_code: None,
            image_path: row.image.clone(),
            command_line: row.command_line.clone(),
            source: EvidenceKind::Wmi,
        };
        if !previous.contains_key(&row.pid) {
            starts.push(event);
        }
    }
    for (pid, old) in previous {
        if !seen.contains(pid) {
            stops.push(ObservedEvent {
                kind: ObservedKind::Stop,
                pid: *pid,
                parent_pid: old.parent_pid,
                start_key: None,
                time: now,
                exit_code: Some(0),
                image_path: old.image.clone(),
                command_line: None,
                source: EvidenceKind::Wmi,
            });
        }
    }
    (starts, stops)
}

use std::collections::HashSet;

fn poll_wmi(fallback_now: Ms) -> Result<Vec<WmiRow>> {
    unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_LOCAL_SERVER)
            .map_err(|e| Error::Windows(format!("CoCreateInstance(WbemLocator): {e}")))?;
        let empty = BSTR::from("");
        let namespace = BSTR::from("ROOT\\CIMV2");
        let services = locator
            .ConnectServer(
                &namespace,
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None::<&IWbemContext>,
            )
            .map_err(|e| Error::Windows(format!("ConnectServer: {e}")))?;
        let language = BSTR::from("WQL");
        let query = BSTR::from(
            "SELECT ProcessId, ParentProcessId, ExecutablePath, CommandLine, CreationDate, SessionId FROM Win32_Process",
        );
        let enumerator: IEnumWbemClassObject = services
            .ExecQuery(
                &language,
                &query,
                WBEM_FLAG_FORWARD_ONLY,
                None::<&IWbemContext>,
            )
            .map_err(|e| Error::Windows(format!("ExecQuery: {e}")))?;
        let mut rows = Vec::new();
        loop {
            let mut objects: [Option<IWbemClassObject>; 64] = std::array::from_fn(|_| None);
            let mut returned = 0u32;
            enumerator
                .Next(1_000, &mut objects, &mut returned)
                .ok()
                .map_err(|e| Error::Windows(format!("WMI enum: {e}")))?;
            if returned == 0 {
                break;
            }
            for object in objects.into_iter().flatten() {
                let row = row_from_object(&object, fallback_now);
                if row.pid != 0 {
                    rows.push(row);
                }
            }
        }
        Ok(rows)
    }
}

/// WMI polling fallback source.
#[derive(Debug, Clone)]
pub struct WmiSource {
    config: CaptureConfig,
}

impl WmiSource {
    pub fn new(config: CaptureConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    /// Poll until `stop` is set, emitting observations to `observer`.
    pub fn run_observed(
        &self,
        observer: &dyn ObservedSink,
        stop: &StopFlag,
        _clock: Arc<Mutex<ClockOffset>>,
    ) -> Result<()> {
        let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();
        let mut previous: HashMap<u32, WmiRow> = HashMap::new();
        let result = loop {
            if stop.is_set() {
                break Ok(());
            }
            match poll_wmi(whymycmd_core::time::now_ms()) {
                Ok(rows) => {
                    let now = whymycmd_core::time::now_ms();
                    let (starts, stops) = diff_polls(&previous, &rows, now);
                    previous = rows.into_iter().map(|row| (row.pid, row)).collect();
                    for event in starts.into_iter().chain(stops) {
                        observer.on_observed(event)?;
                    }
                }
                Err(error) => break Err(error),
            }
            let deadline = std::time::Instant::now() + self.config.poll_interval;
            while std::time::Instant::now() < deadline && !stop.is_set() {
                std::thread::sleep(
                    Duration::from_millis(25)
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
        };
        if initialized {
            unsafe { CoUninitialize() };
        }
        result
    }
}

impl ProcessSource for WmiSource {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::Wmi
    }

    fn is_lossless(&self) -> bool {
        false
    }

    fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()> {
        let clock = Arc::new(Mutex::new(ClockOffset::default()));
        let observer = NormalizingSink::new(sink, None, self.config.clone(), clock.clone());
        self.run_observed(&observer, stop, clock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmtf_datetime_with_positive_offset() {
        assert_eq!(
            parse_dmtf_datetime("20240101120000.000000+000"),
            Some(1_704_110_400_000)
        );
    }

    #[test]
    fn dmtf_datetime_with_negative_offset_and_micros() {
        // 12:00 local at UTC-05:00 is 17:00 UTC; .500000 adds 500 ms.
        assert_eq!(
            parse_dmtf_datetime("20240101120000.500000-300"),
            Some(1_704_128_400_500)
        );
    }

    #[test]
    fn dmtf_datetime_rejects_garbage() {
        assert_eq!(parse_dmtf_datetime(""), None);
        assert_eq!(parse_dmtf_datetime("20241301120000.000000+000"), None);
        assert_eq!(parse_dmtf_datetime("20240101120000.000000+abc"), None);
    }

    #[test]
    fn diff_polls_identifies_new_and_vanished_pids() {
        let old = WmiRow {
            pid: 10,
            parent_pid: 1,
            image: Some("C:\\Windows\\System32\\cmd.exe".into()),
            command_line: None,
            start_time: 0,
            session_id: 1,
        };
        let previous = HashMap::from([(10, old.clone())]);
        let current_rows = vec![WmiRow {
            pid: 11,
            parent_pid: 10,
            image: Some("C:\\Windows\\System32\\powershell.exe".into()),
            command_line: Some("powershell.exe -x".into()),
            start_time: 100,
            session_id: 1,
        }];
        let (starts, stops) = diff_polls(&previous, &current_rows, 200);
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].pid, 11);
        assert_eq!(starts[0].source, EvidenceKind::Wmi);
        assert_eq!(stops.len(), 1);
        assert_eq!(stops[0].pid, 10);
        assert_eq!(stops[0].image_path.as_deref(), old.image.as_deref());
        // No start key: identity comes from (pid, image), never pid alone.
        assert_eq!(stops[0].start_key, None);
    }

    #[test]
    fn fallback_is_explicitly_lossy() {
        let source = WmiSource::new(CaptureConfig::default());
        assert_eq!(source.kind(), EvidenceKind::Wmi);
        assert!(!source.is_lossless());
    }
}
