//! Live process snapshot, PEB command-line reader, window correlation and
//! identity-checked termination.
//!
//! PID alone is never sufficient for a forensic join: every record carries the
//! creation FILETIME (`start_time` / `start_key`) so a recycled PID cannot be
//! attributed to an earlier process.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use serde::{Deserialize, Serialize};
use whymycmd_core::{
    Confidence, Error, EvidenceKind, EvidenceSet, Ms, ProcEvent, Result, WindowVisibility,
};
use windows::core::BOOL;
use windows::core::PWSTR;
use windows::Win32::Foundation::{FILETIME, HANDLE, HWND, LPARAM, TRUE};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenElevation, SID_NAME_USE, TOKEN_ELEVATION,
    TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindow, GetWindowThreadProcessId, IsIconic, IsWindowVisible, GW_OWNER,
};

use crate::win::{
    filetime_ms, free_sid, map_win, string_to_sid, token_integrity, token_user_sid, OwnedHandle,
};

/// One live process as observed by Toolhelp + the native APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub start_time: Ms,
    /// Raw 100 ns FILETIME ticks; stable join key independent of the clock.
    pub start_key: u64,
    pub user_name: Option<String>,
    pub user_sid: Option<String>,
    pub session_id: u32,
    pub elevated: bool,
    pub integrity: Option<String>,
    pub working_dir: Option<String>,
    pub window: WindowVisibility,
}

impl ProcessInfo {
    /// Same identity tuple used by `whymycmd-core` events.
    pub fn identity_key(&self) -> (u32, Ms, String) {
        (self.pid, self.start_time, self.image_name.clone())
    }

    /// Convert into a core event carrying `liveSnapshot` provenance.
    pub fn into_event(self) -> ProcEvent {
        let mut event = ProcEvent::builder(self.pid, self.image_name.clone(), self.start_time)
            .parent_pid(self.parent_pid)
            .start_key(self.start_key)
            .image_path(self.image_path.clone())
            .command_line(self.command_line.clone())
            .working_dir(self.working_dir.clone())
            .user_name(self.user_name.clone())
            .user_sid(self.user_sid.clone())
            .session_id(self.session_id)
            .elevated(self.elevated)
            .integrity(self.integrity.clone())
            .window(self.window)
            .sources(EvidenceSet::from_iter([EvidenceKind::LiveSnapshot]))
            .confidence(Confidence::High)
            .build();
        event.mark("pid", EvidenceKind::LiveSnapshot, Confidence::Certain);
        event.mark("startTime", EvidenceKind::LiveSnapshot, Confidence::Certain);
        event.mark("imageName", EvidenceKind::LiveSnapshot, Confidence::Certain);
        if self.command_line.is_some() {
            event.mark("commandLine", EvidenceKind::LiveSnapshot, Confidence::High);
        }
        if self.parent_pid != 0 {
            event.mark("parentPid", EvidenceKind::LiveSnapshot, Confidence::High);
        }
        event
    }
}

/// Best-effort map of top-level windows by owning process.
fn window_states() -> HashMap<u32, WindowVisibility> {
    #[derive(Default, Clone, Copy)]
    struct Flags {
        visible: bool,
        hidden: bool,
        owned: bool,
    }

    // SAFETY: `lparam` points to a live HashMap for the duration of EnumWindows.
    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let map = &mut *(lparam.0 as *mut HashMap<u32, Flags>);
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != 0 {
            let flags = map.entry(pid).or_default();
            if IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() {
                flags.visible = true;
            } else {
                flags.hidden = true;
            }
            if let Ok(owner) = GetWindow(hwnd, GW_OWNER) {
                if !owner.0.is_null() {
                    flags.owned = true;
                }
            }
        }
        TRUE
    }

    let mut map: HashMap<u32, Flags> = HashMap::new();
    // SAFETY: the callback is `extern "system"` and the lparam is a valid pointer.
    unsafe {
        let _ = EnumWindows(Some(callback), LPARAM(&mut map as *mut _ as isize));
    }
    map.into_iter()
        .map(|(pid, flags)| {
            let state = if flags.visible {
                WindowVisibility::Visible
            } else if flags.owned {
                WindowVisibility::Embedded
            } else if flags.hidden {
                WindowVisibility::Hidden
            } else {
                WindowVisibility::Unknown
            };
            (pid, state)
        })
        .collect()
}

/// Snapshot every visible process with command line, user, token and window
/// information. Protected processes are still listed but fields they deny
/// remain `None` rather than aborting the snapshot.
pub fn snapshot() -> Result<Vec<ProcessInfo>> {
    // SAFETY: read-only system snapshot; the handle is owned by `snap`.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(map_win)?;
    let _snap = OwnedHandle(handle);
    let windows = window_states();

    let mut entries = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` is set to the struct size as required by Toolhelp.
    let mut ok = unsafe { Process32FirstW(handle, &mut entry) };
    while ok.is_ok() {
        let pid = entry.th32ProcessID;
        let image_name = fixed_wide(&entry.szExeFile);
        let parent_pid = entry.th32ParentProcessID;
        let mut info = ProcessInfo {
            pid,
            parent_pid,
            image_name: image_name.clone(),
            image_path: None,
            command_line: None,
            start_time: 0,
            start_key: 0,
            user_name: None,
            user_sid: None,
            session_id: 0,
            elevated: false,
            integrity: None,
            working_dir: None,
            window: windows
                .get(&pid)
                .copied()
                .unwrap_or(WindowVisibility::Unknown),
        };

        // PROCESS_VM_READ is required for PEB reads; protected processes may
        // deny it, in which case we keep the Toolhelp-level facts.
        // SAFETY: `pid` comes from the snapshot; handle is owned and closed once.
        if let Ok(process) = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                false,
                pid,
            )
        } {
            let process = OwnedHandle(process);
            let ph = process.0;
            info.image_path = query_image_path(ph);
            if let Some((start, key)) = process_start(ph) {
                info.start_time = start;
                info.start_key = key;
            }
            let (command_line, working_dir) = peb_fields(ph);
            info.command_line = command_line;
            info.working_dir = working_dir;
            if let Ok(sid) = token_user_sid(ph) {
                info.user_name = account_name(&sid);
                info.user_sid = Some(sid);
            }
            info.integrity = token_integrity(ph).ok();
            let mut token = HANDLE::default();
            // SAFETY: `token` receives an owned handle, closed by `token_guard`.
            if unsafe { OpenProcessToken(ph, TOKEN_QUERY, &mut token) }.is_ok() {
                let token_guard = OwnedHandle(token);
                let mut elevation = TOKEN_ELEVATION::default();
                let mut returned = 0u32;
                // SAFETY: `elevation` has the exact size of TOKEN_ELEVATION.
                if unsafe {
                    GetTokenInformation(
                        token_guard.0,
                        TokenElevation,
                        Some(&mut elevation as *mut _ as *mut c_void),
                        size_of::<TOKEN_ELEVATION>() as u32,
                        &mut returned,
                    )
                }
                .is_ok()
                {
                    info.elevated = elevation.TokenIsElevated != 0;
                }
            }
        } else {
            // No limited-information handle: still try the session id.
            let mut session = 0u32;
            // SAFETY: out parameter only.
            unsafe {
                let _ = ProcessIdToSessionId(pid, &mut session);
            }
            info.session_id = session;
        }
        entries.push(info);
        // SAFETY: the snapshot handle is still valid inside the loop.
        ok = unsafe { Process32NextW(handle, &mut entry) };
    }
    Ok(entries)
}

fn fixed_wide(value: &[u16]) -> String {
    let end = value.iter().position(|c| *c == 0).unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

fn query_image_path(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 32_768];
    let mut size = buffer.len() as u32;
    // SAFETY: buffer is large enough; size is updated by the API.
    unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
        .ok()?;
    }
    buffer.truncate(size as usize);
    Some(String::from_utf16_lossy(&buffer))
}

fn process_start(handle: HANDLE) -> Option<(Ms, u64)> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all four FILETIMEs are valid out parameters.
    unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
    }
    let ticks = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
    Some((filetime_ms(creation), ticks))
}

/// Query only the facts needed for PID-reuse-safe termination.
pub fn query_identity(pid: u32) -> Result<(Ms, String)> {
    // SAFETY: pid is supplied by the caller; the handle is owned.
    let process =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map_err(|e| {
            if crate::win::is_win32(&e, 87) {
                Error::NotFound
            } else {
                map_win(e)
            }
        })?;
    let process = OwnedHandle(process);
    let (start, _) = process_start(process.0).ok_or(Error::NotFound)?;
    let image = query_image_path(process.0).unwrap_or_default();
    let name = image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&image)
        .to_ascii_lowercase();
    Ok((start, name))
}

/// Decode a `UNICODE_STRING.Buffer` byte fixture. Empty and odd-length buffers
/// are rejected; UTF-16 NULs terminate the string.
///
/// Pure helper so the PEB decoder can be tested without opening a process.
pub fn decode_unicode_string_bytes(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = words
        .iter()
        .position(|word| *word == 0)
        .unwrap_or(words.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&words[..end]))
}

// ---------------------------------------------------------------------------
// PEB reader (the only raw process-memory code in the crate)
// ---------------------------------------------------------------------------

/// Layout of `PROCESS_BASIC_INFORMATION` on Windows x64. We declare it locally
/// to avoid enabling the whole WDK feature tree just for one query.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: *mut c_void,
    affinity_pad: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// SAFETY: `out` must be writable for `size_of::<T>()` bytes and `address`
/// must be a valid readable address in `process`.
unsafe fn read_value<T: Copy>(process: HANDLE, address: usize, out: &mut T) -> bool {
    ReadProcessMemory(
        process,
        address as *const c_void,
        out as *mut T as *mut c_void,
        size_of::<T>(),
        None,
    )
    .is_ok()
}

/// Read one x64 `UNICODE_STRING` at `base + offset`. Offsets are documented
/// RTL_USER_PROCESS_PARAMETERS fields: CurrentDirectory.DosPath = 0x38,
/// ImagePathName = 0x60, CommandLine = 0x70; PEB->ProcessParameters = 0x20.
fn read_unicode_string(process: HANDLE, base: usize, offset: usize) -> Option<String> {
    let mut raw = [0u8; 16];
    // SAFETY: raw is 16 writable bytes; base+offset was read from the PEB.
    unsafe {
        if !read_value(process, base + offset, &mut raw) {
            return None;
        }
        let length = u16::from_le_bytes([raw[0], raw[1]]) as usize;
        let pointer = u64::from_le_bytes(raw[8..16].try_into().ok()?) as usize;
        if pointer == 0 || length == 0 || length > 32_766 {
            return None;
        }
        let mut bytes = vec![0u8; length * 2];
        if !ReadProcessMemory(
            process,
            pointer as *const c_void,
            bytes.as_mut_ptr() as *mut c_void,
            bytes.len(),
            None,
        )
        .is_ok()
        {
            return None;
        }
        decode_unicode_string_bytes(&bytes)
    }
}

/// Return `(commandLine, currentDirectory)` from the PEB, or `(None, None)`
/// when the process is protected or already gone.
fn peb_fields(process: HANDLE) -> (Option<String>, Option<String>) {
    let mut basic = ProcessBasicInformation::default();
    // SAFETY: ProcessBasicInformation matches the documented structure; the
    // NTSTATUS return is checked before the pointer is dereferenced.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            0, // ProcessBasicInformation
            &mut basic as *mut _ as *mut c_void,
            size_of::<ProcessBasicInformation>() as u32,
            ptr::null_mut(),
        )
    };
    if status < 0 || basic.peb_base_address.is_null() {
        return (None, None);
    }
    let peb = basic.peb_base_address as usize;
    let mut params = 0usize;
    // SAFETY: peb+0x20 is the ProcessParameters pointer field on x64.
    unsafe {
        if !read_value(process, peb + 0x20, &mut params) || params == 0 {
            return (None, None);
        }
    }
    let command_line = read_unicode_string(process, params, 0x70);
    let working_dir = read_unicode_string(process, params, 0x38);
    (command_line, working_dir)
}

fn account_name(sid: &str) -> Option<String> {
    let sid_ptr = string_to_sid(sid).ok()?;
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut usage = SID_NAME_USE(0);
    // SAFETY: query-only call with null buffers.
    unsafe {
        let _ = LookupAccountSidW(
            None,
            sid_ptr,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut usage,
        );
    }
    if name_len == 0 {
        free_sid(sid_ptr);
        return None;
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; (domain_len as usize).max(1)];
    let mut usage = SID_NAME_USE(0);
    // SAFETY: buffers are sized from the query above; sid_ptr is a valid SID.
    let result = unsafe {
        LookupAccountSidW(
            None,
            sid_ptr,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut usage,
        )
    };
    free_sid(sid_ptr);
    result.ok()?;
    name.truncate(name_len as usize);
    domain.truncate(domain_len as usize);
    let name = String::from_utf16_lossy(&name);
    let domain = String::from_utf16_lossy(&domain);
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

// ---------------------------------------------------------------------------
// Kill guard and termination
// ---------------------------------------------------------------------------

/// Images and PIDs that must never be terminated by an automated action.
#[derive(Debug, Clone)]
pub struct KillGuard {
    pub images: HashSet<String>,
    pub pids: HashSet<u32>,
}

impl Default for KillGuard {
    fn default() -> Self {
        Self {
            images: [
                "system",
                "system idle process",
                "smss.exe",
                "csrss.exe",
                "wininit.exe",
                "services.exe",
                "lsass.exe",
                "winlogon.exe",
                "svchost.exe",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            pids: [0u32, 4].into_iter().collect(),
        }
    }
}

impl KillGuard {
    /// Case-insensitive base-name and PID check.
    pub fn is_protected(&self, image: &str, pid: u32) -> bool {
        if self.pids.contains(&pid) {
            return true;
        }
        let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
        self.images.contains(&base.to_ascii_lowercase())
    }

    pub fn check(&self, image: &str, pid: u32) -> Result<()> {
        if self.is_protected(image, pid) {
            Err(Error::InvalidInput(format!(
                "refusing to terminate critical process {image} (pid {pid})"
            )))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminateReport {
    pub terminated: Vec<u32>,
    pub skipped: Vec<u32>,
}

/// Terminate a process, re-checking its identity and the kill guard first.
pub fn terminate(pid: u32, tree: bool) -> Result<()> {
    let expected = query_identity(pid)
        .map_err(|e| match e {
            Error::Windows(_) => Error::NotFound,
            other => other,
        })?
        .0;
    terminate_verified(pid, expected, tree)?;
    Ok(())
}

/// Terminate only when the live start time still matches `expected_start`.
/// This closes the PID-reuse window between a snapshot and an action.
pub fn terminate_verified(pid: u32, expected_start: Ms, tree: bool) -> Result<TerminateReport> {
    let guard = KillGuard::default();
    let mut targets = vec![pid];
    if tree {
        targets.extend(descendants(pid));
    }
    // Kill leaves first, root last.
    targets.reverse();
    let mut report = TerminateReport::default();
    for target in targets {
        let (start, image) = match query_identity(target) {
            Ok(value) => value,
            Err(_) => {
                report.skipped.push(target);
                continue;
            }
        };
        if target == pid && start != expected_start {
            // PID reuse: report NotFound so callers map to exit code 4.
            return Err(Error::NotFound);
        }
        if let Err(err) = guard.check(&image, target) {
            if target == pid {
                return Err(err);
            }
            report.skipped.push(target);
            continue;
        }
        // SAFETY: pid comes from the snapshot; handle is owned and closed once.
        let process = match unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                target,
            )
        } {
            Ok(handle) => OwnedHandle(handle),
            Err(err) if crate::win::is_win32(&err, 87) => {
                report.skipped.push(target);
                continue;
            }
            Err(err) => return Err(map_win(err)),
        };
        // SAFETY: `process` is a real handle opened with PROCESS_TERMINATE.
        unsafe { TerminateProcess(process.0, 1) }.map_err(map_win)?;
        report.terminated.push(target);
    }
    Ok(report)
}

/// Breadth-first descendant collection from a fresh snapshot.
pub fn descendants(root: u32) -> Vec<u32> {
    let Ok(snapshot) = snapshot() else {
        return Vec::new();
    };
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for info in &snapshot {
        if info.parent_pid != 0 {
            children.entry(info.parent_pid).or_default().push(info.pid);
        }
    }
    let mut result = Vec::new();
    let mut queue = vec![root];
    let mut seen = HashSet::from([root]);
    while let Some(parent) = queue.pop() {
        if let Some(kids) = children.get(&parent) {
            for child in kids {
                if seen.insert(*child) {
                    result.push(*child);
                    queue.push(*child);
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn peb_unicode_string_fixture() {
        let mut bytes = utf16("C:\\Windows\\System32\\cmd.exe /c whoami");
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&[0x41, 0x00]);
        assert_eq!(
            decode_unicode_string_bytes(&bytes).as_deref(),
            Some("C:\\Windows\\System32\\cmd.exe /c whoami")
        );
        assert_eq!(decode_unicode_string_bytes(&[0, 0, 0, 0]), None);
        assert_eq!(decode_unicode_string_bytes(&[0x41]), None);
        assert_eq!(
            decode_unicode_string_bytes(&[0x41, 0x00]).as_deref(),
            Some("A")
        );
    }

    #[test]
    fn kill_guard_blocks_critical_images_and_pids() {
        let guard = KillGuard::default();
        assert!(guard.is_protected("C:\\Windows\\System32\\csrss.exe", 600));
        assert!(guard.is_protected("CSRSS.EXE", 600));
        assert!(guard.is_protected("anything.exe", 4));
        assert!(guard.is_protected("anything.exe", 0));
        assert!(!guard.is_protected("C:\\Tools\\cmd.exe", 1234));
        assert!(guard.check("lsass.exe", 700).is_err());
        assert!(guard.check("cmd.exe", 1234).is_ok());
    }

    #[test]
    #[ignore = "live OS smoke test; not required by CI"]
    fn live_snapshot_smoke() {
        let entries = snapshot().expect("Toolhelp snapshot must work without elevation");
        assert!(entries.iter().any(|info| info.pid == std::process::id()));
        let current = entries
            .iter()
            .find(|info| info.pid == std::process::id())
            .unwrap();
        assert!(current.start_time > 0);
        assert!(!current.image_name.is_empty());
    }

    #[test]
    fn identity_uses_start_time_and_image() {
        let info = ProcessInfo {
            pid: 42,
            parent_pid: 1,
            image_name: "cmd.exe".into(),
            image_path: None,
            command_line: None,
            start_time: 1_700_000_000_000,
            start_key: 133_000_000_000_000_000,
            user_name: None,
            user_sid: None,
            session_id: 1,
            elevated: false,
            integrity: None,
            working_dir: None,
            window: WindowVisibility::Visible,
        };
        assert_eq!(
            info.identity_key(),
            (42, 1_700_000_000_000, "cmd.exe".to_string())
        );
        let event = info.into_event();
        assert_eq!(event.pid, 42);
        assert!(event.sources.contains(EvidenceKind::LiveSnapshot));
        assert_eq!(event.confidence, Confidence::High);
        assert_eq!(event.window, WindowVisibility::Visible);
    }
}
