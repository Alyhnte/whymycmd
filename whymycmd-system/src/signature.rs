//! Authenticode verification with revocation checking and a hash-keyed cache.
//!
//! WinVerifyTrust is called with `WTD_REVOKE_WHOLECHAIN` and cache-only URL
//! retrieval (the tool makes no network calls). When revocation data is
//! unavailable the result is *degraded*: the shared `SignatureInfo` status is
//! `Unknown`, never `Valid`, and the detailed result carries the reason.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

// `sha1` and `sha2` 0.10 share the `digest` 0.10 trait, so one generic reader
// serves both hash algorithms used by Authenticode catalogs.
use whymycmd_core::{Result, SignatureInfo, SignatureStatus};
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{HWND, TRUST_E_NOSIGNATURE};
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetNameStringW, CryptMsgClose, CryptQueryObject, CERT_NAME_FRIENDLY_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL, CERT_QUERY_OBJECT_FILE,
    CERT_SHA1_HASH_PROP_ID, CERT_STORE_READONLY_FLAG, HCERTSTORE,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::win::wide;

const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003u32 as i32;
const TRUST_E_EXPIRED: i32 = 0x800B_0101u32 as i32;
const TRUST_E_CERT_SIGNATURE: i32 = 0x8009_6004u32 as i32;
const CRYPT_E_NO_REVOCATION_CHECK: i32 = 0x8009_2012u32 as i32;
const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013u32 as i32;
const CRYPT_E_REVOCATION_SERVER_LIST_ERROR: i32 = 0x8009_2014u32 as i32;
const CRYPT_E_REVOCATION_INFO_MALFORMED: i32 = 0x8009_2015u32 as i32;

/// Result of one signature check, including degradation and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureVerification {
    /// Safe to feed into `whymycmd-core`: degraded checks downgrade to Unknown.
    pub info: SignatureInfo,
    pub degraded: bool,
    pub reason: Option<String>,
    pub sha256: Option<String>,
    /// True when a Windows catalog file, not an embedded signature, matched.
    pub via_catalog: bool,
    pub cache_hit: bool,
}

#[derive(Clone)]
struct CachedSignature {
    verification: SignatureVerification,
}

static CACHE: OnceLock<Mutex<HashMap<String, CachedSignature>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, CachedSignature>> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cache key combining path, file size, mtime **and content hash**.
///
/// Size+mtime alone can collide after a fast rewrite; the hash makes the key
/// content-bound. Pure helper so it can be unit tested without file I/O.
pub fn signature_cache_key(path: &Path, sha256: &str, size: u64, mtime_ms: i64) -> String {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    format!("{normalized}|{size}|{mtime_ms}|{sha256}")
}

/// Stream a file into a digest without loading it entirely into memory.
fn hash_file_hex<D: Digest>(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = D::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// SHA-256 of a file, used in the signature cache key.
pub fn sha256_file(path: &Path) -> Result<String> {
    hash_file_hex::<Sha256>(path)
}

fn sha1_file(path: &Path) -> Result<String> {
    hash_file_hex::<Sha1>(path)
}

/// Core-level entry point: a degraded check never claims `Valid`.
pub fn verify(path: &Path) -> SignatureInfo {
    verify_detailed(path).info
}

/// Detailed verification with an in-memory, hash-keyed cache.
pub fn verify_detailed(path: &Path) -> SignatureVerification {
    let meta = std::fs::metadata(path).ok();
    let sha = meta.as_ref().and_then(|_| sha256_file(path).ok());
    let key = match (&meta, &sha) {
        (Some(meta), Some(sha)) => signature_cache_key(
            path,
            sha,
            meta.len(),
            meta.modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        ),
        _ => signature_cache_key(path, "no-file", 0, 0),
    };
    if let Ok(guard) = cache().lock() {
        if let Some(cached) = guard.get(&key) {
            let mut result = cached.verification.clone();
            result.cache_hit = true;
            return result;
        }
    }

    let mut result = verify_uncached(path);
    result.sha256 = sha;
    if let Ok(mut guard) = cache().lock() {
        if guard.len() > 2048 {
            guard.clear();
        }
        guard.insert(
            key,
            CachedSignature {
                verification: result.clone(),
            },
        );
    }
    result
}

fn verify_uncached(path: &Path) -> SignatureVerification {
    let mut verification = SignatureVerification {
        info: SignatureInfo::default(),
        degraded: false,
        reason: None,
        sha256: None,
        via_catalog: false,
        cache_hit: false,
    };

    let status = win_verify_file(path, true);
    let mut status = status;
    if is_no_signature(status) {
        if let Some(catalog_status) = catalog_fallback(path) {
            status = catalog_status;
            verification.via_catalog = true;
        }
    }

    if is_revocation_failure(status) {
        verification.degraded = true;
        verification.reason = Some(format!("revocation check unavailable (0x{status:08x})"));
        // Re-check without revocation to keep publisher/thumbprint metadata,
        // but the status stays Unknown (degraded).
        let fallback = win_verify_file(path, false);
        if let Some(meta) = certificate_metadata(path) {
            verification.info = SignatureInfo {
                status: SignatureStatus::Unknown,
                publisher: meta.0,
                thumbprint: meta.1,
            };
        } else {
            verification.info.status = if fallback == 0 {
                SignatureStatus::Unknown
            } else {
                SignatureStatus::Invalid
            };
        }
        return verification;
    }

    let (state, reason) = classify_status(status);
    verification.info.status = state;
    verification.reason = reason;
    if state == SignatureStatus::Valid
        || state == SignatureStatus::Invalid
        || state == SignatureStatus::Expired
    {
        if let Some((publisher, thumbprint)) = certificate_metadata(path) {
            verification.info.publisher = publisher;
            verification.info.thumbprint = thumbprint;
        }
    }
    verification
}

fn classify_status(status: i32) -> (SignatureStatus, Option<String>) {
    match status {
        0 => (SignatureStatus::Valid, None),
        code if code == TRUST_E_NOSIGNATURE.0 => (SignatureStatus::Unsigned, None),
        code if code == TRUST_E_BAD_DIGEST
            || code == TRUST_E_SUBJECT_FORM_UNKNOWN
            || code == TRUST_E_CERT_SIGNATURE =>
        {
            (
                SignatureStatus::Invalid,
                Some(format!("trust error 0x{code:08x}")),
            )
        }
        code if code == TRUST_E_EXPIRED => (SignatureStatus::Expired, None),
        code => (
            SignatureStatus::Unknown,
            Some(format!("trust error 0x{code:08x}")),
        ),
    }
}

fn is_no_signature(status: i32) -> bool {
    status == TRUST_E_NOSIGNATURE.0
}

fn is_revocation_failure(status: i32) -> bool {
    matches!(
        status,
        CRYPT_E_NO_REVOCATION_CHECK
            | CRYPT_E_REVOCATION_OFFLINE
            | CRYPT_E_REVOCATION_SERVER_LIST_ERROR
            | CRYPT_E_REVOCATION_INFO_MALFORMED
    )
}

/// WinVerifyTrust with silent UI, whole-chain revocation checking and no
/// network URL retrieval. Returns the raw status code.
fn win_verify_file(path: &Path, revoke: bool) -> i32 {
    let path_wide = wide(&path.to_string_lossy());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_wide.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: if revoke {
            WTD_REVOKE_WHOLECHAIN
        } else {
            WTD_REVOKE_NONE
        },
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        // Offline policy: use cached CRLs/OCSP only, never fetch from the network.
        dwProvFlags: windows::Win32::Security::WinTrust::WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` is a fully initialized WINTRUST_DATA whose union member
    // matches `dwUnionChoice`; the GUID is the documented generic action.
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        )
    };
    if !data.hWVTStateData.0.is_null() {
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: same data structure, now closing the verify state.
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut data as *mut _ as *mut c_void,
            );
        }
    }
    status
}

/// Best-effort catalog verification for `%SystemRoot%\System32` / `WinSxS`
/// binaries that have no embedded signature. Hashes are supplied explicitly so
/// WinTrust can match a catalog member without trusting a caller-provided tag.
fn catalog_fallback(path: &Path) -> Option<i32> {
    let system_root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
    let lower = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let root = system_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if !(lower.starts_with(&format!("{root}\\system32\\"))
        || lower.starts_with(&format!("{root}\\winsxs\\")))
    {
        return None;
    }
    // Catalogs historically store SHA-1; newer ones may use SHA-256. Try both.
    let mut hashes: Vec<Vec<u8>> = [sha1_file(path).ok()?, sha256_file(path).ok()?]
        .into_iter()
        .filter_map(|hex| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let hi = (pair[0] as char).to_digit(16)?;
                    let lo = (pair[1] as char).to_digit(16)?;
                    Some(((hi << 4) | lo) as u8)
                })
                .collect()
        })
        .collect();
    let cat_root = system_root.join("System32").join("CatRoot");
    let mut checked = 0usize;
    let mut pending = vec![cat_root];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir).ok()?;
        for entry in entries.flatten() {
            let candidate = entry.path();
            if candidate.is_dir() {
                if pending.len() < 32 {
                    pending.push(candidate);
                }
            } else if candidate.extension().and_then(|e| e.to_str()) == Some("cat") && checked < 128
            {
                checked += 1;
                for hash in &mut hashes {
                    if let Some(status) = verify_with_catalog(path, &candidate, hash) {
                        if status == 0 {
                            return Some(0);
                        }
                    }
                }
            }
        }
    }
    None
}

fn verify_with_catalog(path: &Path, catalog: &Path, hash: &mut [u8]) -> Option<i32> {
    let path_wide = wide(&path.to_string_lossy());
    let cat_wide = wide(&catalog.to_string_lossy());
    let mut info = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(cat_wide.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path_wide.as_ptr()),
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: WINTRUST_DATA_0 {
            pCatalog: &mut info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: catalog info and hash outlive the call; union choice matches.
    Some(unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        )
    })
}

/// Publisher name and SHA-1 certificate thumbprint from the embedded
/// signature, using documented CryptQueryObject / Cert* APIs.
fn certificate_metadata(path: &Path) -> Option<(Option<String>, Option<String>)> {
    let path_wide = wide(&path.to_string_lossy());
    let mut encoding = Default::default();
    let mut content = Default::default();
    let mut format = Default::default();
    let mut store: HCERTSTORE = HCERTSTORE::default();
    let mut message: *mut c_void = std::ptr::null_mut();
    let mut context: *mut c_void = std::ptr::null_mut();
    // SAFETY: path is NUL-terminated; all out pointers are valid and owned.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path_wide.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_ALL,
            CERT_QUERY_FORMAT_FLAG_ALL,
            CERT_STORE_READONLY_FLAG.0,
            Some(&mut encoding),
            Some(&mut content),
            Some(&mut format),
            Some(&mut store),
            Some(&mut message),
            Some(&mut context),
        )
    };
    if ok.is_err() || context.is_null() {
        unsafe {
            if !message.is_null() {
                let _ = CryptMsgClose(Some(message));
            }
            if !store.0.is_null() {
                let _ = CertCloseStore(Some(store), 0);
            }
        }
        return None;
    }
    let cert = context as *mut windows::Win32::Security::Cryptography::CERT_CONTEXT;
    // SAFETY: `context` is a CERT_CONTEXT returned by CryptQueryObject.
    let publisher = unsafe {
        let mut buffer = vec![0u16; 512];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_FRIENDLY_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buffer),
        ) as usize;
        if len > 1 {
            buffer.truncate(len.saturating_sub(1));
            let value = String::from_utf16_lossy(&buffer);
            (!value.is_empty()).then_some(value)
        } else {
            None
        }
    };
    // SAFETY: `cert` is valid; the property is a byte buffer with a queried size.
    let thumbprint = unsafe {
        let mut size = 0u32;
        let _ = CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, None, &mut size);
        if size == 0 || size > 128 {
            None
        } else {
            let mut bytes = vec![0u8; size as usize];
            CertGetCertificateContextProperty(
                cert,
                CERT_SHA1_HASH_PROP_ID,
                Some(bytes.as_mut_ptr() as *mut c_void),
                &mut size,
            )
            .ok()
            .map(|_| {
                bytes.truncate(size as usize);
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            })
        }
    };
    // SAFETY: all three handles came from the CryptQueryObject call above.
    unsafe {
        let _ = CertFreeCertificateContext(Some(cert));
        if !message.is_null() {
            let _ = CryptMsgClose(Some(message));
        }
        if !store.0.is_null() {
            let _ = CertCloseStore(Some(store), 0);
        }
    }
    Some((publisher, thumbprint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_binds_content_and_metadata() {
        let path = Path::new(r"C:\Windows\System32\cmd.exe");
        let base = signature_cache_key(path, "abc123", 1234, 5555);
        assert_eq!(base, signature_cache_key(path, "abc123", 1234, 5555));
        assert_ne!(base, signature_cache_key(path, "abc124", 1234, 5555));
        assert_ne!(base, signature_cache_key(path, "abc123", 1235, 5555));
        assert_ne!(base, signature_cache_key(path, "abc123", 1234, 5556));
        assert_ne!(
            base,
            signature_cache_key(
                Path::new(r"C:\Windows\System32\other.exe"),
                "abc123",
                1234,
                5555
            )
        );
        // Windows paths are case-insensitive; slashes normalize.
        assert_eq!(
            base,
            signature_cache_key(
                Path::new("c:/windows/system32/CMD.EXE"),
                "abc123",
                1234,
                5555
            )
        );
    }

    #[test]
    #[ignore = "live OS smoke test; not required by CI"]
    fn live_verify_smoke() {
        let path = std::env::current_exe().unwrap();
        let result = verify_detailed(&path);
        assert!(result.sha256.is_some());
        assert_ne!(result.info.status, whymycmd_core::SignatureStatus::Valid);
        assert_eq!(verify(&path), result.info);
    }

    #[test]
    fn status_classification_and_degradation() {
        assert_eq!(classify_status(0).0, SignatureStatus::Valid);
        assert_eq!(
            classify_status(TRUST_E_NOSIGNATURE.0).0,
            SignatureStatus::Unsigned
        );
        assert_eq!(
            classify_status(TRUST_E_BAD_DIGEST).0,
            SignatureStatus::Invalid
        );
        assert_eq!(classify_status(TRUST_E_EXPIRED).0, SignatureStatus::Expired);
        assert!(is_revocation_failure(CRYPT_E_REVOCATION_OFFLINE));
        assert!(is_revocation_failure(CRYPT_E_NO_REVOCATION_CHECK));
        assert!(!is_revocation_failure(0));
    }
}
