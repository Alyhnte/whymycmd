//! Platform-independent pipe ACL policy.
//!
//! The watchdog pipe carries every observed command line. Its DACL must grant
//! access to exactly three identities: Administrators, SYSTEM and the service's
//! own logon identity. `InteractiveSid`, `Everyone` and `Users` are forbidden —
//! allowing any logged-in user to connect would leak other users' command
//! lines. The Windows builder in [`crate::transport`] constructs the real DACL
//! from this same allow-list.

use std::error::Error as StdError;
use std::fmt;

/// LocalSystem.
pub const SID_SYSTEM: &str = "S-1-5-18";
/// Built-in Administrators.
pub const SID_ADMINS: &str = "S-1-5-32-544";
/// All interactively logged-on users. Never allowed on the watchdog pipe.
pub const SID_INTERACTIVE: &str = "S-1-5-4";
pub const SID_EVERYONE: &str = "S-1-1-0";
pub const SID_USERS: &str = "S-1-5-32-545";

/// `GENERIC_READ | GENERIC_WRITE` — the only mask the pipe ever grants.
pub const PIPE_ACCESS_MASK: u32 = 0x8000_0000 | 0x4000_0000;

/// Simplified ACE used by the pure policy check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeAce {
    pub sid: String,
    pub mask: u32,
    /// `false` for deny/audit entries, which must never appear in the DACL.
    pub allowed: bool,
}

/// Why a proposed pipe DACL is unsafe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclProblem {
    UntrustedOwner(String),
    EmptyDacl,
    DenyAce(String),
    InteractiveSid,
    UntrustedSid(String),
    ExcessiveAccess(String),
    MissingAccess(String),
    MissingRequiredSid(String),
}

impl fmt::Display for AclProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedOwner(sid) => write!(f, "pipe owner {sid} is not trusted"),
            Self::EmptyDacl => write!(f, "pipe has no access entries"),
            Self::DenyAce(sid) => write!(f, "pipe DACL contains a deny/audit entry for {sid}"),
            Self::InteractiveSid => write!(f, "InteractiveSid must never access the watchdog pipe"),
            Self::UntrustedSid(sid) => write!(f, "untrusted SID {sid} in watchdog pipe DACL"),
            Self::ExcessiveAccess(sid) => {
                write!(f, "SID {sid} has more than read/write pipe access")
            }
            Self::MissingAccess(sid) => write!(f, "SID {sid} lacks full read/write pipe access"),
            Self::MissingRequiredSid(sid) => {
                write!(f, "required SID {sid} is missing from the pipe DACL")
            }
        }
    }
}

impl StdError for AclProblem {}

fn same_sid(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

/// True for one of the three built-in privileged identities.
pub fn is_administrator_sid(sid: &str) -> bool {
    same_sid(sid, SID_SYSTEM) || same_sid(sid, SID_ADMINS)
}

/// The exact allow-list for the watchdog pipe, deduplicated.
pub fn trusted_sids(service_sid: &str) -> Vec<String> {
    let mut result = vec![SID_SYSTEM.to_string(), SID_ADMINS.to_string()];
    if !result.iter().any(|sid| same_sid(sid, service_sid)) {
        result.push(service_sid.to_string());
    }
    result
}

/// True when `sid` may be granted access to the watchdog pipe.
pub fn is_trusted_pipe_sid(sid: &str, service_sid: &str) -> bool {
    is_administrator_sid(sid) || same_sid(sid, service_sid)
}

/// Pure check of a proposed DACL. Returns `Ok(())` only for the exact policy.
pub fn evaluate_pipe_acl(
    owner_sid: &str,
    service_sid: &str,
    aces: &[PipeAce],
) -> Result<(), AclProblem> {
    if !(is_administrator_sid(owner_sid) || same_sid(owner_sid, service_sid)) {
        return Err(AclProblem::UntrustedOwner(owner_sid.to_string()));
    }
    if aces.is_empty() {
        return Err(AclProblem::EmptyDacl);
    }
    for ace in aces {
        if same_sid(&ace.sid, SID_INTERACTIVE) {
            return Err(AclProblem::InteractiveSid);
        }
        if !ace.allowed {
            return Err(AclProblem::DenyAce(ace.sid.clone()));
        }
        if !is_trusted_pipe_sid(&ace.sid, service_sid) {
            return Err(AclProblem::UntrustedSid(ace.sid.clone()));
        }
        if ace.mask & !PIPE_ACCESS_MASK != 0 {
            return Err(AclProblem::ExcessiveAccess(ace.sid.clone()));
        }
        if ace.mask & PIPE_ACCESS_MASK != PIPE_ACCESS_MASK {
            return Err(AclProblem::MissingAccess(ace.sid.clone()));
        }
    }
    for required in trusted_sids(service_sid) {
        if !aces.iter().any(|ace| same_sid(&ace.sid, &required)) {
            return Err(AclProblem::MissingRequiredSid(required));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_sid() -> &'static str {
        "S-1-5-80-1234-5678-9012-3456"
    }

    fn good_aces() -> Vec<PipeAce> {
        trusted_sids(service_sid())
            .into_iter()
            .map(|sid| PipeAce {
                sid,
                mask: PIPE_ACCESS_MASK,
                allowed: true,
            })
            .collect()
    }

    #[test]
    fn exact_policy_is_accepted() {
        let owner = SID_SYSTEM;
        assert!(evaluate_pipe_acl(owner, service_sid(), &good_aces()).is_ok());
        assert_eq!(trusted_sids(service_sid()).len(), 3);
        // A service running as LocalSystem does not need a duplicate ACE.
        assert_eq!(trusted_sids(SID_SYSTEM).len(), 2);
        assert!(evaluate_pipe_acl(SID_SYSTEM, SID_SYSTEM, &good_aces_for(SID_SYSTEM)).is_ok());
    }

    fn good_aces_for(service: &str) -> Vec<PipeAce> {
        trusted_sids(service)
            .into_iter()
            .map(|sid| PipeAce {
                sid,
                mask: PIPE_ACCESS_MASK,
                allowed: true,
            })
            .collect()
    }

    #[test]
    fn interactive_sid_is_always_rejected() {
        let mut aces = good_aces();
        aces.push(PipeAce {
            sid: SID_INTERACTIVE.to_string(),
            mask: 0x0001,
            allowed: true,
        });
        assert_eq!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), &aces),
            Err(AclProblem::InteractiveSid)
        );
        for sid in [SID_EVERYONE, SID_USERS, "S-1-5-21-1000-1000-1000-1001"] {
            let mut aces = good_aces();
            aces.push(PipeAce {
                sid: sid.to_string(),
                mask: PIPE_ACCESS_MASK,
                allowed: true,
            });
            assert_eq!(
                evaluate_pipe_acl(SID_SYSTEM, service_sid(), &aces),
                Err(AclProblem::UntrustedSid(sid.to_string()))
            );
        }
    }

    #[test]
    fn missing_denies_and_bad_masks_are_rejected() {
        assert_eq!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), &[]),
            Err(AclProblem::EmptyDacl)
        );
        let owner = "S-1-5-21-1000-1000-1000-1001";
        assert!(matches!(
            evaluate_pipe_acl(owner, service_sid(), &good_aces()),
            Err(AclProblem::UntrustedOwner(_))
        ));

        let mut aces = good_aces();
        aces[0].allowed = false;
        assert!(matches!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), &aces),
            Err(AclProblem::DenyAce(_))
        ));

        let mut aces = good_aces();
        aces[0].mask |= 0x0001; // FILE_READ_DATA in addition to the generic bits
        assert!(matches!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), &aces),
            Err(AclProblem::ExcessiveAccess(_))
        ));

        let mut aces = good_aces();
        aces[0].mask = 0x8000_0000; // read only
        assert!(matches!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), &aces),
            Err(AclProblem::MissingAccess(_))
        ));

        let aces = &good_aces()[..2];
        assert!(matches!(
            evaluate_pipe_acl(SID_SYSTEM, service_sid(), aces),
            Err(AclProblem::MissingRequiredSid(_))
        ));
    }

    #[test]
    fn sid_helpers_are_case_insensitive() {
        assert!(is_administrator_sid("s-1-5-32-544"));
        assert!(is_trusted_pipe_sid("S-1-5-18", service_sid()));
        assert!(is_trusted_pipe_sid(
            &service_sid().to_uppercase(),
            service_sid()
        ));
        assert!(!is_trusted_pipe_sid(SID_INTERACTIVE, service_sid()));
    }
}
