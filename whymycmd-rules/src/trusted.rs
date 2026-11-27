//! Trusted rule-file loading, ACL policy and the 5-second rule watcher.
//!
//! A rules file that could have been written by a non-administrator is an
//! error, never an empty rule set: the service must fail loudly instead of
//! silently running unarmed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use whymycmd_core::{Error, Result};

use crate::model::RuleSet;

/// Default polling interval for [`RuleWatcher`].
pub const WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// SIDs allowed to own or write a trusted rules file.
pub const TRUSTED_SIDS: &[&str] = &[
    "S-1-5-18",                                                       // SYSTEM
    "S-1-5-32-544",                                                   // Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
];

/// Access mask bits that would let an ACE modify or replace the file.
pub const UNTRUSTED_WRITE_BITS: u32 = 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000 // GENERIC_WRITE
    | 0x0002_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0100; // FILE_WRITE_ATTRIBUTES

/// One simplified access-control entry, used by the platform-independent
/// policy check and by tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceSummary {
    pub sid: String,
    pub mask: u32,
    /// `true` for an access-allowed ACE, `false` for deny/audit entries.
    pub allowed: bool,
}

/// True for the built-in admin/service identities.
pub fn is_allowed_owner_sid(sid: &str) -> bool {
    TRUSTED_SIDS
        .iter()
        .any(|trusted| sid.eq_ignore_ascii_case(trusted))
}

/// Pure ACL policy: would a non-administrator be able to modify the file?
pub fn acl_allows_untrusted_write(owner_sid: &str, aces: &[AceSummary]) -> bool {
    if !is_allowed_owner_sid(owner_sid) {
        return true;
    }
    aces.iter().any(|ace| {
        ace.allowed && (ace.mask & UNTRUSTED_WRITE_BITS) != 0 && !is_allowed_owner_sid(&ace.sid)
    })
}

/// Verify that `path` can only have been created/modified by an administrator.
pub fn verify_trusted_file(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| Error::Config(format!("rules file {:?} is not accessible: {err}", path)))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(Error::Config(format!(
            "rules file {:?} must be a regular file, not a directory or link",
            path
        )));
    }

    #[cfg(windows)]
    {
        verify_windows_acl(path)?;
    }
    #[cfg(all(unix, not(windows)))]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 {
            return Err(Error::Config(format!(
                "rules file {:?} is writable by group or others",
                path
            )));
        }
    }
    Ok(())
}

/// Load and parse a rules file, refusing untrusted files.
pub fn load_trusted(path: impl AsRef<Path>) -> Result<RuleSet> {
    let path = path.as_ref();
    verify_trusted_file(path)?;
    let text = std::fs::read_to_string(path)
        .map_err(|err| Error::Config(format!("cannot read rules file {:?}: {err}", path)))?;
    RuleSet::from_json(&text)
}

#[cfg(windows)]
fn verify_windows_acl(path: &Path) -> Result<()> {
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetAce, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
    // Deny/audit/alarm ACE types never grant write access.
    const NON_GRANTING_TYPES: &[u8] = &[1, 2, 3, 6, 7, 8];

    unsafe fn sid_text(sid: PSID) -> Result<String> {
        let mut wide = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut wide)
            .map_err(|err| Error::Windows(format!("ConvertSidToStringSidW: {err}")))?;
        let text = wide
            .to_string()
            .map_err(|err| Error::Windows(format!("SID conversion: {err}")))?;
        let _ = LocalFree(Some(HLOCAL(wide.0 as *mut _)));
        Ok(text)
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(once(0)).collect();
    unsafe {
        // Reparse points (junctions/symlinks) must not redirect the trusted path.
        let attrs = windows::Win32::Storage::FileSystem::GetFileAttributesW(PCWSTR(wide.as_ptr()));
        if attrs == u32::MAX
            || (attrs & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        {
            return Err(Error::Config(format!(
                "rules file {:?} is missing or a reparse point",
                path
            )));
        }

        let mut owner = PSID(null_mut());
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = PSECURITY_DESCRIPTOR(null_mut());
        let flags =
            OBJECT_SECURITY_INFORMATION(OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0);
        let status = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            flags,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            return Err(Error::Config(format!(
                "cannot read ACL of rules file {:?}: {status:?}",
                path
            )));
        }
        let outcome = (|| {
            if owner.0.is_null() || dacl.is_null() {
                return Err(Error::Config(format!(
                    "rules file {:?} has no owner or no DACL",
                    path
                )));
            }
            let owner_sid = sid_text(owner)?;
            if !is_allowed_owner_sid(&owner_sid) {
                return Err(Error::Config(format!(
                    "rules file {:?} owner {owner_sid} is not an administrator",
                    path
                )));
            }
            let acl = &*dacl;
            let mut aces = Vec::new();
            for index in 0..u32::from(acl.AceCount) {
                let mut ace = null_mut();
                if GetAce(acl, index, &mut ace).is_err() || ace.is_null() {
                    return Err(Error::Config(format!(
                        "cannot read ACE {index} of rules file {:?}",
                        path
                    )));
                }
                let header = &*(ace as *const ACE_HEADER);
                if !NON_GRANTING_TYPES.contains(&header.AceType)
                    && header.AceType != ACCESS_ALLOWED_ACE_TYPE
                    && header.AceType != ACCESS_ALLOWED_OBJECT_ACE_TYPE
                {
                    return Err(Error::Config(format!(
                        "rules file {:?} has unsupported ACE type {}",
                        path, header.AceType
                    )));
                }
                if NON_GRANTING_TYPES.contains(&header.AceType) {
                    continue;
                }
                if header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE {
                    return Err(Error::Config(format!(
                        "rules file {:?} has an object ACE that cannot be verified",
                        path
                    )));
                }
                // ACCESS_ALLOWED_ACE: Mask at +8, SidStart at +12.
                let mask = std::ptr::read_unaligned((ace as *const u8).add(8) as *const u32);
                let sid = sid_text(PSID((ace as *const u8).add(12) as *mut _))?;
                aces.push(AceSummary {
                    sid,
                    mask,
                    allowed: header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                });
            }
            if acl_allows_untrusted_write(&owner_sid, &aces) {
                return Err(Error::Config(format!(
                    "rules file {:?} can be modified by a non-administrator",
                    path
                )));
            }
            Ok(())
        })();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        outcome
    }
}

type Loader = Arc<dyn Fn(&Path) -> Result<RuleSet> + Send + Sync>;

/// Polls a trusted rules file, returning a new set only when it changed.
pub struct RuleWatcher {
    path: PathBuf,
    interval: Duration,
    last_check: Option<Instant>,
    last_hash: Option<[u8; 32]>,
    loader: Loader,
}

impl RuleWatcher {
    /// Watch `path` with the production (trusted) loader and a 5s interval.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_loader(path, |path: &Path| load_trusted(path))
    }

    /// Inject a loader, e.g. in tests that must not depend on machine ACLs.
    pub fn with_loader<F>(path: impl Into<PathBuf>, loader: F) -> Self
    where
        F: Fn(&Path) -> Result<RuleSet> + Send + Sync + 'static,
    {
        Self {
            path: path.into(),
            interval: WATCH_INTERVAL,
            last_check: None,
            last_hash: None,
            loader: Arc::new(loader),
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check immediately. Errors (including untrusted files) propagate.
    pub fn poll(&mut self) -> Result<Option<RuleSet>> {
        let set = (self.loader)(&self.path)?;
        let bytes = serde_json::to_vec(&set)?;
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        if self.last_hash == Some(hash) {
            return Ok(None);
        }
        self.last_hash = Some(hash);
        Ok(Some(set))
    }

    /// Check only when the polling interval has elapsed.
    pub fn poll_if_due(&mut self) -> Result<Option<RuleSet>> {
        let now = Instant::now();
        if let Some(last) = self.last_check {
            if now.duration_since(last) < self.interval {
                return Ok(None);
            }
        }
        self.last_check = Some(now);
        self.poll()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Pattern, Predicate, Rule};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use whymycmd_core::RuleAction;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("wym-rules-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set(name: &str) -> RuleSet {
        RuleSet::new(
            name,
            vec![Rule::new(
                "log",
                RuleAction::Log,
                vec![Predicate::Image(Pattern::equals("cmd.exe"))],
            )],
        )
    }

    #[test]
    fn acl_policy_rejects_foreign_writers_and_non_admin_owners() {
        let admin = "S-1-5-32-544";
        assert!(is_allowed_owner_sid(admin));
        assert!(is_allowed_owner_sid("s-1-5-18"));
        assert!(!is_allowed_owner_sid("S-1-5-21-1234-1000"));
        assert!(!acl_allows_untrusted_write(admin, &[]));
        assert!(acl_allows_untrusted_write("S-1-5-21-1234-1000", &[]));
        assert!(acl_allows_untrusted_write(
            admin,
            &[AceSummary {
                sid: "S-1-1-0".into(),
                mask: UNTRUSTED_WRITE_BITS,
                allowed: true,
            }]
        ));
        assert!(!acl_allows_untrusted_write(
            admin,
            &[AceSummary {
                sid: "S-1-1-0".into(),
                mask: 0x0000_0001, // FILE_READ_DATA only
                allowed: true,
            }]
        ));
    }

    #[test]
    fn trusted_load_rejects_directories_and_missing_files() {
        let dir = temp_dir("reject");
        let err = load_trusted(&dir).unwrap_err();
        assert!(
            matches!(err, Error::Config(_)),
            "expected Config, got {err:?}"
        );
        let err = verify_trusted_file(&dir.join("absent.json")).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn watcher_detects_changes_with_injected_loader() {
        let dir = temp_dir("watch");
        let path = dir.join("rules.json");
        fs::write(&path, "first").unwrap();
        let loader = |p: &Path| {
            let text = fs::read_to_string(p)?;
            Ok(set(&text))
        };
        let mut watcher = RuleWatcher::with_loader(&path, loader).with_interval(Duration::ZERO);
        assert_eq!(watcher.interval(), Duration::ZERO);
        assert_eq!(watcher.poll().unwrap().unwrap().name, "first");
        assert!(watcher.poll().unwrap().is_none());
        assert_eq!(watcher.poll_if_due().unwrap(), None);
        fs::write(&path, "second").unwrap();
        assert_eq!(watcher.poll().unwrap().unwrap().name, "second");
        fs::remove_dir_all(dir).ok();
    }
}
