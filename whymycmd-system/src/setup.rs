//! Opt-in audit setup with a sealed journal and exact revert.
//!
//! Nothing is changed unless the caller invokes [`apply_setup`] from an
//! elevated process. The journal lives in an administrators-and-SYSTEM-only
//! directory that is created **and sealed before the first write**, so a
//! non-admin cannot swap the revert instructions.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;

use serde::{Deserialize, Serialize};
use whymycmd_core::{Error, Paths, Result};
use windows::core::GUID;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authentication::Identity::{
    AuditQuerySystemPolicy, AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

use crate::elevation::is_elevated;
use crate::win::{hex_decode, hex_encode, reg_delete, reg_read, reg_write, RegValue};

pub const JOURNAL_VERSION: u32 = 1;
const SYSTEM_SID: &str = "S-1-5-18";
const ADMINS_SID: &str = "S-1-5-32-544";
const AUDIT_SUCCESS: u32 = 1;
const AUDIT_FAILURE: u32 = 2;

/// Registry value snapshot encoded as hex so arbitrary value types survive a
/// JSON round trip byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueSnapshot {
    pub kind: u32,
    pub bytes_hex: String,
}

impl From<&RegValue> for ValueSnapshot {
    fn from(value: &RegValue) -> Self {
        Self {
            kind: value.kind,
            bytes_hex: hex_encode(&value.data),
        }
    }
}

impl ValueSnapshot {
    fn to_reg_value(&self) -> Result<RegValue> {
        Ok(RegValue {
            kind: self.kind,
            data: hex_decode(&self.bytes_hex)
                .ok_or_else(|| Error::Config("invalid hex in setup journal".into()))?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum JournalEntry {
    /// One registry value that was changed (or created).
    RegistryValue {
        hive: String,
        path: String,
        name: String,
        previous: Option<ValueSnapshot>,
        applied: ValueSnapshot,
    },
    /// One audit subcategory whose auditing flags were changed.
    AuditPolicy {
        subcategory: String,
        guid: String,
        previous: Option<u32>,
        applied: u32,
    },
}

impl JournalEntry {
    fn identity(&self) -> String {
        match self {
            Self::RegistryValue {
                hive, path, name, ..
            } => {
                format!("registry:{hive}:{path}:{name}")
            }
            Self::AuditPolicy { guid, .. } => format!("audit:{guid}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupJournal {
    pub version: u32,
    pub created_at: whymycmd_core::Ms,
    pub applied: bool,
    pub entries: Vec<JournalEntry>,
}

impl SetupJournal {
    pub fn new(created_at: whymycmd_core::Ms) -> Self {
        Self {
            version: JOURNAL_VERSION,
            created_at,
            applied: false,
            entries: Vec::new(),
        }
    }

    /// Validate format and guard against duplicated or empty entries.
    pub fn validate(&self) -> Result<()> {
        if self.version != JOURNAL_VERSION {
            return Err(Error::Config(format!(
                "unsupported setup journal version {}",
                self.version
            )));
        }
        if self.created_at <= 0 {
            return Err(Error::Config("setup journal has invalid timestamp".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for entry in &self.entries {
            match entry {
                JournalEntry::RegistryValue {
                    hive,
                    path,
                    name,
                    applied,
                    ..
                } => {
                    if hive.is_empty() || path.is_empty() || name.is_empty() {
                        return Err(Error::Config("empty registry journal field".into()));
                    }
                    if hex_decode(&applied.bytes_hex).is_none() {
                        return Err(Error::Config("invalid registry value hex".into()));
                    }
                }
                JournalEntry::AuditPolicy {
                    subcategory,
                    guid,
                    applied,
                    ..
                } => {
                    if subcategory.is_empty() || u128::from_str_radix(guid, 16).is_err() {
                        return Err(Error::Config("invalid audit journal identity".into()));
                    }
                    if *applied > AUDIT_SUCCESS | AUDIT_FAILURE {
                        return Err(Error::Config("invalid audit flags".into()));
                    }
                }
            }
            if !seen.insert(entry.identity()) {
                return Err(Error::Config("duplicate setup journal entry".into()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    pub journal: PathBuf,
    pub changes: usize,
    pub applied: bool,
}

/// Path of the sealed journal. Kept separate from core `Paths::setup_journal`
/// because the journal must be admin-only, while the data root may be per-user.
pub fn journal_path() -> Result<PathBuf> {
    let base = std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::Config("ProgramData is not available".into()))?;
    let dir = PathBuf::from(base)
        .join(whymycmd_core::paths::SUBDIR)
        .join("setup");
    if !Paths::is_safe_root(&dir) {
        return Err(Error::Config("setup journal directory is unsafe".into()));
    }
    Ok(dir.join("journal.json"))
}

/// Create and seal the admin-only directory. Called before *every* journal
/// write, including revert, and before the first write during setup.
fn ensure_sealed_dir(journal: &Path) -> Result<()> {
    let dir = journal
        .parent()
        .ok_or_else(|| Error::Config("journal has no parent directory".into()))?;
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    crate::win::seal_dir(dir, &[SYSTEM_SID, ADMINS_SID])?;
    if !crate::win::dir_is_sealed(dir, &[SYSTEM_SID, ADMINS_SID])? {
        return Err(Error::Elevated);
    }
    Ok(())
}

fn write_journal(path: &Path, journal: &SetupJournal) -> Result<()> {
    journal.validate()?;
    ensure_sealed_dir(path)?;
    let bytes = serde_json::to_vec_pretty(journal)?;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    crate::win::write_new(path, &bytes)
}

fn load_journal(path: &Path) -> Result<SetupJournal> {
    let bytes = std::fs::read(path)?;
    let journal: SetupJournal = serde_json::from_slice(&bytes)?;
    journal.validate()?;
    Ok(journal)
}

const PROC_CREATION_CMD: (&str, &str) = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
    "ProcessCreationIncludeCmdLine_Enabled",
);
const SCRIPT_BLOCK_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
const SCRIPT_BLOCK_VALUE: &str = "EnableScriptBlockLogging";
const SCRIPT_BLOCK_INVOCATION_VALUE: &str = "EnableScriptBlockInvocationLogging";

const PROCESS_CREATION_GUID: &str = "0cce922b69ae11d9bed3505054503030";

fn process_creation_guid() -> GUID {
    let value = u128::from_str_radix(PROCESS_CREATION_GUID, 16).unwrap();
    GUID::from_u128(value)
}

fn query_audit(guid: &GUID) -> Result<u32> {
    let mut pointer: *mut AUDIT_POLICY_INFORMATION = ptr::null_mut();
    // SAFETY: `guid` is a valid one-element slice; the returned array is freed
    // with LocalFree after the values are copied.
    let ok = unsafe { AuditQuerySystemPolicy(std::slice::from_ref(guid), &mut pointer) };
    if !ok || pointer.is_null() {
        return Err(Error::Windows("AuditQuerySystemPolicy failed".into()));
    }
    let value = unsafe { (*pointer).AuditingInformation };
    // SAFETY: pointer was allocated by AuditQuerySystemPolicy.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(pointer as *mut c_void)));
    }
    Ok(value)
}

fn set_audit(guid: &GUID, flags: u32) -> Result<()> {
    let info = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: *guid,
        AuditingInformation: flags,
        AuditCategoryGuid: GUID::zeroed(),
    };
    // SAFETY: the single-element slice matches the documented API contract.
    if unsafe { AuditSetSystemPolicy(std::slice::from_ref(&info)) } {
        Ok(())
    } else {
        Err(Error::Elevated)
    }
}

/// Enable process-creation auditing (with command line), PowerShell script
/// block logging and invocation logging. Records only values it actually
/// changed, so [`revert`] never touches unrelated settings.
pub fn apply_setup() -> Result<SetupReport> {
    if !is_elevated() {
        return Err(Error::Elevated);
    }
    let journal_path = journal_path()?;
    ensure_sealed_dir(&journal_path)?;
    if journal_path.exists() {
        let existing = load_journal(&journal_path)?;
        if existing.applied {
            return Ok(SetupReport {
                journal: journal_path,
                changes: existing.entries.len(),
                applied: true,
            });
        }
        return Err(Error::Config(
            "incomplete setup journal exists; call revert() first".into(),
        ));
    }

    let mut journal = SetupJournal::new(whymycmd_core::time::now_ms());
    let desired = RegValue::dword(1);

    for (path, name) in [
        PROC_CREATION_CMD,
        (SCRIPT_BLOCK_KEY, SCRIPT_BLOCK_VALUE),
        (SCRIPT_BLOCK_KEY, SCRIPT_BLOCK_INVOCATION_VALUE),
    ] {
        let previous = reg_read(HKEY_LOCAL_MACHINE, path, name)?;
        let already = previous.as_ref().is_some_and(|v| v.as_dword() == Some(1));
        if already {
            continue;
        }
        reg_write(HKEY_LOCAL_MACHINE, path, name, &desired, true)?;
        journal.entries.push(JournalEntry::RegistryValue {
            hive: "HKLM".into(),
            path: path.into(),
            name: name.into(),
            previous: previous.as_ref().map(ValueSnapshot::from),
            applied: ValueSnapshot::from(&desired),
        });
    }

    let guid = process_creation_guid();
    let previous_audit = query_audit(&guid)?;
    let wanted = AUDIT_SUCCESS | AUDIT_FAILURE;
    if previous_audit != wanted {
        set_audit(&guid, wanted)?;
        journal.entries.push(JournalEntry::AuditPolicy {
            subcategory: "Process Creation".into(),
            guid: PROCESS_CREATION_GUID.into(),
            previous: Some(previous_audit),
            applied: wanted,
        });
    }

    journal.applied = true;
    let changes = journal.entries.len();
    write_journal(&journal_path, &journal)?;
    Ok(SetupReport {
        journal: journal_path,
        changes,
        applied: true,
    })
}

/// Restore exactly the entries recorded by [`apply_setup`], newest first.
pub fn revert() -> Result<SetupReport> {
    if !is_elevated() {
        return Err(Error::Elevated);
    }
    let journal_path = journal_path()?;
    let mut journal = load_journal(&journal_path)?;
    if !journal.applied {
        return Ok(SetupReport {
            journal: journal_path,
            changes: 0,
            applied: false,
        });
    }
    for entry in journal.entries.iter().rev() {
        match entry {
            JournalEntry::RegistryValue {
                hive,
                path,
                name,
                previous,
                ..
            } => {
                if hive != "HKLM" {
                    return Err(Error::Config("unknown registry hive in journal".into()));
                }
                match previous {
                    Some(value) => {
                        let previous = value.to_reg_value()?;
                        reg_write(HKEY_LOCAL_MACHINE, path, name, &previous, false)?;
                    }
                    None => reg_delete(HKEY_LOCAL_MACHINE, path, name)?,
                }
            }
            JournalEntry::AuditPolicy { guid, previous, .. } => {
                let guid = GUID::from_u128(
                    u128::from_str_radix(guid, 16)
                        .map_err(|_| Error::Config("invalid audit GUID in journal".into()))?,
                );
                set_audit(&guid, previous.unwrap_or(0))?;
            }
        }
    }
    journal.applied = false;
    let changes = journal.entries.len();
    write_journal(&journal_path, &journal)?;
    Ok(SetupReport {
        journal: journal_path,
        changes,
        applied: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use whymycmd_core::Ms;

    fn journal() -> SetupJournal {
        let mut journal = SetupJournal::new(1_700_000_000_000 as Ms);
        journal.applied = true;
        journal.entries.push(JournalEntry::RegistryValue {
            hive: "HKLM".into(),
            path: SCRIPT_BLOCK_KEY.into(),
            name: SCRIPT_BLOCK_VALUE.into(),
            previous: None,
            applied: ValueSnapshot::from(&RegValue::dword(1)),
        });
        journal.entries.push(JournalEntry::AuditPolicy {
            subcategory: "Process Creation".into(),
            guid: PROCESS_CREATION_GUID.into(),
            previous: Some(0),
            applied: 3,
        });
        journal
    }

    #[test]
    fn journal_json_round_trip_and_validation() {
        let original = journal();
        let bytes = serde_json::to_vec(&original).unwrap();
        let decoded: SetupJournal = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, original);
        if let Err(err) = decoded.validate() {
            panic!(
                "round-tripped journal failed validation: {err:?}; json={}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn journal_validation_rejects_bad_entries() {
        let mut bad = journal();
        bad.version = 2;
        assert!(bad.validate().is_err());
        let mut bad = journal();
        bad.created_at = 0;
        assert!(bad.validate().is_err());
        let mut bad = journal();
        bad.entries.push(bad.entries[0].clone());
        assert!(bad.validate().is_err());
        let mut bad = journal();
        if let JournalEntry::RegistryValue { applied, .. } = &mut bad.entries[0] {
            applied.bytes_hex = "zz".into();
        }
        assert!(bad.validate().is_err());
        let mut bad = journal();
        if let JournalEntry::AuditPolicy { guid, .. } = &mut bad.entries[1] {
            *guid = "not-a-guid".into();
        }
        assert!(bad.validate().is_err());
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0u8, 1, 15, 16, 255];
        assert_eq!(hex_decode(&hex_encode(&bytes)), Some(bytes.to_vec()));
        assert_eq!(hex_decode("0g"), None);
        assert_eq!(hex_decode("abc"), None);
    }
}
