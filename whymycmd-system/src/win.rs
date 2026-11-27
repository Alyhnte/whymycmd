//! Thin, documented wrappers around the Win32 calls this crate uses.
//!
//! All `unsafe` in the crate lives here or in the two heavily commented process
//! readers (`process::peb` and the toolhelp loop). Every raw pointer is either
//! owned by a RAII guard or only read while the producing handle is alive.

use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path};
use std::ptr;

use whymycmd_core::{Error, Result};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::GENERIC_ALL;
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_HANDLE, ERROR_NOT_FOUND, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW,
    SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::{
    EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, TokenIntegrityLevel,
    TokenUser, ACL, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

pub(crate) const REPARSE_POINT: u32 = 0x0000_0400;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACCESS_DENIED_CODE: u32 = ERROR_ACCESS_DENIED.0;
const FILE_NOT_FOUND_CODE: u32 = ERROR_FILE_NOT_FOUND.0;
const NOT_FOUND_CODE: u32 = ERROR_NOT_FOUND.0;
const INVALID_HANDLE_CODE: u32 = ERROR_INVALID_HANDLE.0;
const INSUFFICIENT_BUFFER_CODE: u32 = ERROR_INSUFFICIENT_BUFFER.0;

/// 100 ns FILETIME ticks since 1601 -> Unix milliseconds.
pub(crate) fn filetime_ms(value: windows::Win32::Foundation::FILETIME) -> i64 {
    let ticks = ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64;
    (ticks / 10_000) as i64 - 116_444_736_000
}

/// UTF-16 with a terminating NUL, ready for Win32 `PCWSTR` parameters.
pub(crate) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy a null-terminated Win32 UTF-16 string into an owned Rust string.
///
/// # Safety
/// `ptr` must point to readable UTF-16 memory containing a terminating NUL
/// within 32768 code units.
pub(crate) unsafe fn read_pcwstr(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 32_768 && *value.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(value, len))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

/// Convert a `windows::core::Error` into the shared error type, mapping the
/// Win32 access-denied family to `Error::Elevated` (exit code 2).
pub(crate) fn map_win(err: windows::core::Error) -> Error {
    // HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) == 0x80070005.
    if err.code().0 == hresult_from_win32(ERROR_ACCESS_DENIED.0) {
        Error::Elevated
    } else {
        Error::Windows(err.to_string())
    }
}

pub(crate) const fn hresult_from_win32(code: u32) -> i32 {
    ((code & 0xffff) | 0x8007_0000) as i32
}

pub(crate) fn is_win32(err: &windows::core::Error, code: u32) -> bool {
    err.code().0 == hresult_from_win32(code)
}

/// Map a raw Win32 status returned by registry/service/ACL helpers.
pub(crate) fn win32_status(code: u32, op: &str) -> Result<()> {
    match code {
        0 => Ok(()),
        ACCESS_DENIED_CODE => Err(Error::Elevated),
        FILE_NOT_FOUND_CODE | NOT_FOUND_CODE => Err(Error::NotFound),
        _ => Err(Error::Windows(format!("{op} failed (Win32 {code})"))),
    }
}

/// `true` for the common "does not exist / was recycled" Win32 statuses.
pub(crate) fn is_missing_status(code: u32) -> bool {
    matches!(
        code,
        FILE_NOT_FOUND_CODE | NOT_FOUND_CODE | INVALID_HANDLE_CODE
    )
}

pub(crate) fn is_buffer_status(code: u32) -> bool {
    code == INSUFFICIENT_BUFFER_CODE
}

/// Owns a kernel handle and closes it exactly once.
pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a Win32 API and is not reused
        // after this guard is dropped.
        if !self.0 .0.is_null() && self.0 .0 as usize != usize::MAX {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Reject drive roots, profile roots, relative paths and any reparse point in
/// the chain. Used before every delete, copy or privileged write.
pub(crate) fn reparse_free(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(Error::InvalidInput("path must be absolute".into()));
    }
    if !whymycmd_core::Paths::is_safe_root(path) {
        return Err(Error::InvalidInput(format!(
            "refusing drive/profile root or unsafe path: {}",
            path.display()
        )));
    }
    let mut cursor = Some(path);
    while let Some(current) = cursor {
        let meta = std::fs::symlink_metadata(current).map_err(|e| {
            Error::InvalidInput(format!("cannot inspect {}: {e}", current.display()))
        })?;
        if meta.file_attributes() & REPARSE_POINT != 0 || !meta.is_dir() {
            return Err(Error::InvalidInput(format!(
                "reparse point or non-directory in path: {}",
                current.display()
            )));
        }
        cursor = current.parent();
    }
    Ok(())
}

/// Verify a file path does not traverse a reparse point (the file itself may
/// be a normal file, so the final component is checked separately).
pub(crate) fn file_is_plain(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(Error::InvalidInput(
            "file path must be absolute and normalized".into(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| Error::InvalidInput("no parent".into()))?;
    reparse_free(parent)?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| Error::InvalidInput(format!("cannot inspect {}: {e}", path.display())))?;
    if meta.file_attributes() & REPARSE_POINT != 0 {
        return Err(Error::InvalidInput(format!(
            "reparse point: {}",
            path.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Registry helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegValue {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl RegValue {
    pub(crate) fn dword(value: u32) -> Self {
        Self {
            kind: REG_DWORD.0,
            data: value.to_le_bytes().to_vec(),
        }
    }

    pub(crate) fn text(value: &str, expand: bool) -> Self {
        let mut data: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        data.extend_from_slice(&[0, 0]);
        Self {
            kind: if expand { REG_EXPAND_SZ.0 } else { REG_SZ.0 },
            data,
        }
    }

    pub(crate) fn as_text(&self) -> Option<String> {
        if self.kind != REG_SZ.0 && self.kind != REG_EXPAND_SZ.0 {
            return None;
        }
        let mut words = Vec::with_capacity(self.data.len() / 2);
        for pair in self.data.as_chunks::<2>().0 {
            words.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        while words.last() == Some(&0) {
            words.pop();
        }
        Some(String::from_utf16_lossy(&words))
    }

    pub(crate) fn as_dword(&self) -> Option<u32> {
        if self.kind == REG_DWORD.0 && self.data.len() >= 4 {
            Some(u32::from_le_bytes(self.data[..4].try_into().unwrap()))
        } else {
            None
        }
    }
}

struct OwnedKey(HKEY);

impl Drop for OwnedKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from RegOpenKeyExW/RegCreateKeyExW and is closed once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn open_key(hive: HKEY, subkey: &str, write: bool) -> Result<Option<OwnedKey>> {
    let sub = wide(subkey);
    let mut key = HKEY::default();
    // SAFETY: `sub` is NUL-terminated, `key` is owned by the caller.
    let code = unsafe {
        RegOpenKeyExW(
            hive,
            PCWSTR(sub.as_ptr()),
            None,
            if write {
                KEY_WRITE | KEY_READ
            } else {
                KEY_READ
            },
            &mut key,
        )
        .0
    };
    if is_missing_status(code) {
        return Ok(None);
    }
    win32_status(code, "RegOpenKeyExW")?;
    Ok(Some(OwnedKey(key)))
}

pub(crate) fn reg_read(hive: HKEY, subkey: &str, name: &str) -> Result<Option<RegValue>> {
    let Some(key) = open_key(hive, subkey, false)? else {
        return Ok(None);
    };
    let value_name = wide(name);
    let mut kind = REG_SZ;
    let mut size = 0u32;
    // SAFETY: first call only queries the required byte count.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
        .0
    };
    if is_missing_status(code) {
        return Ok(None);
    }
    if code != 0 && !is_buffer_status(code) {
        win32_status(code, "RegQueryValueExW")?;
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` has exactly the byte count reported by the first call.
    let code = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(data.as_mut_ptr()),
            Some(&mut size),
        )
        .0
    };
    win32_status(code, "RegQueryValueExW")?;
    data.truncate(size as usize);
    Ok(Some(RegValue { kind: kind.0, data }))
}

pub(crate) fn reg_write(
    hive: HKEY,
    subkey: &str,
    name: &str,
    value: &RegValue,
    create_key: bool,
) -> Result<()> {
    let sub = wide(subkey);
    let key = if create_key {
        let mut key = HKEY::default();
        // SAFETY: all strings are NUL-terminated and `key` is owned by us.
        let code = unsafe {
            RegCreateKeyExW(
                hive,
                PCWSTR(sub.as_ptr()),
                None,
                PCWSTR::null(),
                windows::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                KEY_WRITE | KEY_READ,
                None,
                &mut key,
                None,
            )
            .0
        };
        win32_status(code, "RegCreateKeyExW")?;
        OwnedKey(key)
    } else {
        open_key(hive, subkey, true)?.ok_or(Error::NotFound)?
    };
    let value_name = wide(name);
    // SAFETY: `value.data` is a valid byte slice for the registry API.
    let code = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(value_name.as_ptr()),
            None,
            REG_VALUE_TYPE(value.kind),
            Some(&value.data),
        )
        .0
    };
    win32_status(code, "RegSetValueExW")
}

pub(crate) fn reg_delete(hive: HKEY, subkey: &str, name: &str) -> Result<()> {
    let Some(key) = open_key(hive, subkey, true)? else {
        return Ok(());
    };
    let value_name = wide(name);
    // SAFETY: `value_name` is NUL-terminated.
    let code = unsafe { RegDeleteValueW(key.0, PCWSTR(value_name.as_ptr())).0 };
    if is_missing_status(code) {
        return Ok(());
    }
    win32_status(code, "RegDeleteValueW")
}

// ---------------------------------------------------------------------------
// SID, token and ACL helpers
// ---------------------------------------------------------------------------

pub(crate) fn sid_to_string(sid: PSID) -> Result<String> {
    let mut string: PWSTR = PWSTR::null();
    // SAFETY: `sid` is a valid SID owned by a token or by `ConvertStringSidToSidW`.
    unsafe {
        ConvertSidToStringSidW(sid, &mut string).map_err(map_win)?;
        let result = read_pcwstr(string.0);
        if !string.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(string.0 as *mut c_void)));
        }
        Ok(result)
    }
}

pub(crate) fn string_to_sid(value: &str) -> Result<PSID> {
    let text = wide(value);
    let mut sid = PSID::default();
    // SAFETY: `text` is NUL-terminated; the returned SID is heap allocated and
    // freed by `free_sid`.
    unsafe {
        ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut sid).map_err(map_win)?;
    }
    Ok(sid)
}

pub(crate) fn free_sid(sid: PSID) {
    if !sid.0.is_null() {
        // SAFETY: only called for SIDs allocated by `ConvertStringSidToSidW`.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sid.0)));
        }
    }
}

/// Open the current process token with `TOKEN_QUERY`.
pub(crate) fn current_token() -> Result<OwnedHandle> {
    // SAFETY: pseudo-handle, no ownership transfer.
    let process = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
    let mut token = HANDLE::default();
    // SAFETY: `token` receives an owned handle.
    unsafe {
        windows::Win32::System::Threading::OpenProcessToken(process, TOKEN_QUERY, &mut token)
            .map_err(map_win)?;
    }
    Ok(OwnedHandle(token))
}

pub(crate) fn token_user_sid(token: HANDLE) -> Result<String> {
    let mut size = 0u32;
    // SAFETY: query-only call, buffer is null.
    unsafe {
        let _ = windows::Win32::Security::GetTokenInformation(token, TokenUser, None, 0, &mut size);
    }
    if size == 0 {
        return Err(Error::Windows("TokenUser size unknown".into()));
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer has the size reported by the query call; TOKEN_USER is
    // POD and contains only a SID pointer inside the same allocation.
    unsafe {
        windows::Win32::Security::GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut c_void),
            size,
            &mut size,
        )
        .map_err(map_win)?;
        let info = &*buffer.as_ptr().cast::<TOKEN_USER>();
        sid_to_string(PSID(info.User.Sid.0))
    }
}

pub(crate) fn integrity_from_sid(sid: &str) -> String {
    const LABELS: &[(&str, &str)] = &[
        ("S-1-16-0", "untrusted"),
        ("S-1-16-4096", "low"),
        ("S-1-16-8192", "medium"),
        ("S-1-16-8448", "mediumPlus"),
        ("S-1-16-12288", "high"),
        ("S-1-16-16384", "system"),
        ("S-1-16-20480", "protected"),
    ];
    LABELS
        .iter()
        .find(|(prefix, _)| sid.eq_ignore_ascii_case(prefix))
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub(crate) fn token_integrity(token: HANDLE) -> Result<String> {
    let mut size = 0u32;
    // SAFETY: query-only call.
    unsafe {
        let _ = windows::Win32::Security::GetTokenInformation(
            token,
            TokenIntegrityLevel,
            None,
            0,
            &mut size,
        );
    }
    if size == 0 {
        return Err(Error::Windows("TokenIntegrityLevel size unknown".into()));
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: buffer is sized from the query; the SID is stored inline.
    unsafe {
        windows::Win32::Security::GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr() as *mut c_void),
            size,
            &mut size,
        )
        .map_err(map_win)?;
        let info = &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        Ok(integrity_from_sid(&sid_to_string(PSID(info.Label.Sid.0))?))
    }
}

/// Replace a directory DACL with allow-only entries for the given SID strings
/// and mark it protected (no inherited ACEs). Returns before any caller write.
pub(crate) fn seal_dir(path: &Path, sids: &[&str]) -> Result<()> {
    if sids.is_empty() {
        return Err(Error::InvalidInput("ACL needs at least one trustee".into()));
    }
    let mut owned_sids = Vec::with_capacity(sids.len());
    for sid in sids {
        owned_sids.push(string_to_sid(sid)?);
    }
    let permissions = GENERIC_ALL.0 | windows::Win32::Storage::FileSystem::FILE_ALL_ACCESS.0;
    let entries: Vec<EXPLICIT_ACCESS_W> = owned_sids
        .iter()
        .map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: permissions,
            grfAccessMode: SET_ACCESS,
            grfInheritance: CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: PWSTR(sid.0 as *mut u16),
            },
        })
        .collect();

    let mut acl: *mut ACL = ptr::null_mut();
    // SAFETY: `entries` points to valid SID structs; `acl` receives a heap ACL.
    let code = unsafe { SetEntriesInAclW(Some(&entries), None, &mut acl) };
    win32_status(code.0, "SetEntriesInAclW")?;
    let name = wide(&path.to_string_lossy());
    // SAFETY: `name` is NUL-terminated; `acl` is valid until LocalFree below.
    let code = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        )
    };
    let result = win32_status(code.0, "SetNamedSecurityInfoW");
    // SAFETY: SetEntriesInAclW allocated `acl` with LocalAlloc.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(acl as *mut c_void)));
    }
    for sid in owned_sids {
        free_sid(sid);
    }
    result?;
    if !dir_is_sealed(path, sids)? {
        return Err(Error::Windows(format!(
            "ACL verification failed for {}",
            path.display()
        )));
    }
    Ok(())
}

/// Confirm the DACL contains exactly the expected allow ACEs and inheritance
/// is disabled. Called after sealing and before the first journal write.
pub(crate) fn dir_is_sealed(path: &Path, expected: &[&str]) -> Result<bool> {
    let name = wide(&path.to_string_lossy());
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR(ptr::null_mut());
    // SAFETY: out pointers only; descriptor owns the returned self-relative SD.
    let code = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        )
    };
    win32_status(code.0, "GetNamedSecurityInfoW")?;
    if dacl.is_null() || descriptor.0.is_null() {
        return Ok(false);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: descriptor came from GetNamedSecurityInfoW and is valid here.
    unsafe {
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision).is_err()
            || control & SE_DACL_PROTECTED == 0
        {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            return Ok(false);
        }
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is a valid ACL from GetNamedSecurityInfoW.
    unsafe {
        if GetAclInformation(
            dacl as *const ACL,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            windows::Win32::Security::AclSizeInformation,
        )
        .is_err()
        {
            return Ok(false);
        }
    }
    if info.AceCount != expected.len() as u32 {
        // SAFETY: descriptor was allocated by GetNamedSecurityInfoW.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        return Ok(false);
    }
    let expected_sids: Vec<PSID> = expected
        .iter()
        .filter_map(|s| string_to_sid(s).ok())
        .collect();
    let mut matched = vec![false; expected.len()];
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: index is bounded by AceCount.
        unsafe {
            if GetAce(dacl as *const ACL, index, &mut ace).is_err() || ace.is_null() {
                continue;
            }
            let header = &*ace.cast::<windows::Win32::Security::ACE_HEADER>();
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
                continue;
            }
            let allowed = &*ace.cast::<windows::Win32::Security::ACCESS_ALLOWED_ACE>();
            let sid =
                windows::Win32::Security::PSID(&allowed.SidStart as *const u32 as *mut c_void);
            for (slot, candidate) in expected_sids.iter().enumerate() {
                // SAFETY: both SIDs are valid.
                if EqualSid(sid, *candidate).is_ok() {
                    matched[slot] = true;
                }
            }
        }
    }
    // SAFETY: descriptor allocated by the API above.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    for sid in expected_sids {
        free_sid(sid);
    }
    Ok(matched.iter().all(|seen| *seen))
}

/// Atomic, create-new write used for journals and marker files.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Config(format!("refusing to overwrite {}", path.display()))
            } else {
                Error::Io(e)
            }
        })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// A path is inside `root` (case-insensitive on Windows) with a separator.
pub(crate) fn is_under(path: &Path, root: &Path) -> bool {
    let normalize = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let path = normalize(path);
    let root = normalize(root);
    path.starts_with(&root) && path.len() > root.len() && path.as_bytes()[root.len()] == b'\\'
}

/// CSPRNG-backed random token for private temporary names.
pub(crate) fn random_hex() -> String {
    let value: u128 = rand::random();
    format!("{value:032x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_value_round_trip() {
        let value = RegValue::text("C:\\Tools", true);
        assert_eq!(value.kind, REG_EXPAND_SZ.0);
        assert_eq!(value.as_text().as_deref(), Some("C:\\Tools"));
        let dword = RegValue::dword(7);
        assert_eq!(dword.as_dword(), Some(7));
        assert_eq!(dword.as_text(), None);
    }

    #[test]
    fn is_under_checks_boundary_and_case() {
        let root = Path::new(r"C:\Users\me\AppData\Local\Programs\whymycmd");
        assert!(is_under(&root.join("whymycmd.exe"), root));
        assert!(is_under(
            Path::new(r"C:\USERS\ME\APPDATA\LOCAL\PROGRAMS\WHYMYCMD\tool.exe"),
            root
        ));
        assert!(!is_under(root, root));
        assert!(!is_under(
            Path::new(r"C:\Users\me\AppData\Local\Programs\whymycmd-evil\a.exe"),
            root
        ));
    }

    #[test]
    fn integrity_labels() {
        assert_eq!(integrity_from_sid("S-1-16-8192"), "medium");
        assert_eq!(integrity_from_sid("S-1-16-12288"), "high");
        assert_eq!(integrity_from_sid("S-1-16-9999"), "unknown");
    }
}
