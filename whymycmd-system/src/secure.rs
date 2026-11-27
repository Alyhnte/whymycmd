//! Secure temp files, user install, verified service install and uninstall.
//!
//! Destructive operations only touch files recorded in an explicit marker or
//! in the core data-root layout. Roots, reparse points and unknown paths are
//! refused; no arbitrary recursive delete is ever performed.

use std::ffi::c_void;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use whymycmd_core::{Error, Paths, Result, SignatureStatus};
use windows::core::Interface;
use windows::Win32::Security::Authentication::Identity::AuditQuerySystemPolicy;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::HKEY_CURRENT_USER;
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_ERROR_NORMAL,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::UI::Shell::IShellLinkW;
use windows::Win32::UI::Shell::ShellLink;
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

use crate::elevation::is_elevated;
use crate::signature::verify_detailed;
use crate::win::{
    current_token, file_is_plain, is_under, random_hex, reg_read, reg_write, reparse_free,
    seal_dir, token_user_sid, wide, write_new, RegValue,
};

pub const MARKER_NAME: &str = ".whymycmd-install.json";
pub const DEFAULT_SERVICE_NAME: &str = "whymycmd";
const KNOWN_FILES: &[&str] = &[
    "whymycmd.exe",
    "whymycmd-cli.exe",
    "whymycmd-gui.exe",
    "whymycmd-service.exe",
    "whymycmd.dll",
    MARKER_NAME,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallMarker {
    marker: String,
    version: u32,
    install_dir: String,
    files: Vec<String>,
}

impl InstallMarker {
    fn new(install_dir: &Path, files: Vec<String>) -> Self {
        Self {
            marker: "whymycmd-install".into(),
            version: 1,
            install_dir: install_dir.to_string_lossy().into_owned(),
            files,
        }
    }

    fn validate(&self, install_dir: &Path) -> Result<()> {
        if self.marker != "whymycmd-install" || self.version != 1 {
            return Err(Error::Config("unrecognized install marker".into()));
        }
        if !is_under(&PathBuf::from(&self.install_dir), install_dir)
            && &self.install_dir != install_dir
        {
            return Err(Error::Config("install marker points elsewhere".into()));
        }
        for name in &self.files {
            if !KNOWN_FILES.contains(&name.as_str()) || Path::new(name).components().count() != 1 {
                return Err(Error::Config(format!("unknown file in marker: {name}")));
            }
        }
        Ok(())
    }
}

/// Only ASCII-safe components are accepted for generated temp names.
pub fn valid_temp_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn local_app_data() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| Error::Config("LOCALAPPDATA is not available".into()))
}

/// Default per-user binary location.
pub fn default_install_dir() -> Result<PathBuf> {
    Ok(local_app_data()?.join("Programs").join("whymycmd"))
}

fn private_temp_dir() -> Result<PathBuf> {
    Ok(local_app_data()?.join("Temp").join("whymycmd-private"))
}

fn start_menu_dir() -> Result<PathBuf> {
    Ok(local_app_data()?
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("whymycmd"))
}

/// Create a random, non-reparse file inside a sealed private directory.
/// `create_new` prevents following a planted symlink at the final path.
pub fn secure_temp_path(prefix: &str, suffix: &str) -> Result<PathBuf> {
    if !valid_temp_component(prefix) || !valid_temp_component(suffix) {
        return Err(Error::InvalidInput("invalid temp name component".into()));
    }
    let dir = private_temp_dir()?;
    std::fs::create_dir_all(&dir)?;
    reparse_free(&dir)?;
    let token = current_token()?;
    let sid = token_user_sid(token.0)?;
    seal_dir(&dir, &[&sid, "S-1-5-18", "S-1-5-32-544"])?;

    for _ in 0..16 {
        let name = format!(
            "{}-{:08x}-{}{}",
            prefix,
            std::process::id(),
            random_hex(),
            suffix
        );
        let path = dir.join(name);
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(Error::Io(err)),
        };
        file.write_all(b"")?;
        file.sync_all()?;
        file_is_plain(&path)?;
        return Ok(path);
    }
    Err(Error::Timeout)
}

/// Sources and destination for a per-user install.
#[derive(Debug, Clone)]
pub struct InstallPaths {
    pub sources: Vec<PathBuf>,
    pub install_dir: Option<PathBuf>,
    pub shortcut_name: Option<String>,
}

impl InstallPaths {
    pub fn new(sources: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            sources: sources.into_iter().collect(),
            install_dir: None,
            shortcut_name: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub install_dir: PathBuf,
    pub copied: Vec<PathBuf>,
    pub shortcut: Option<PathBuf>,
    pub path_updated: bool,
}

/// Copy known binaries, update the user PATH and optionally add a Start Menu
/// shortcut. Install is per-user and never requires elevation.
pub fn install(paths: &InstallPaths, with_shortcut: bool) -> Result<InstallReport> {
    let install_dir = match &paths.install_dir {
        Some(dir) => dir.clone(),
        None => default_install_dir()?,
    };
    std::fs::create_dir_all(&install_dir)?;
    reparse_free(&install_dir)?;

    let mut copied = Vec::new();
    for source in &paths.sources {
        file_is_plain(source)?;
        let name = source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::InvalidInput("source has no file name".into()))?;
        if !KNOWN_FILES.contains(&name) {
            return Err(Error::InvalidInput(format!("unknown binary name: {name}")));
        }
        let destination = install_dir.join(name);
        if destination.exists() {
            file_is_plain(&destination)?;
        }
        std::fs::copy(source, &destination)?;
        copied.push(destination);
    }

    let marker_path = install_dir.join(MARKER_NAME);
    if marker_path.exists() {
        file_is_plain(&marker_path)?;
        std::fs::remove_file(&marker_path)?;
    }
    let names = copied
        .iter()
        .filter_map(|path| path.file_name()?.to_str().map(str::to_string))
        .collect();
    write_new(
        &marker_path,
        &serde_json::to_vec_pretty(&InstallMarker::new(&install_dir, names))?,
    )?;

    let path_updated = update_user_path(&install_dir)?;
    let shortcut = if with_shortcut {
        Some(create_shortcut(
            &install_dir,
            paths.shortcut_name.as_deref().unwrap_or("whymycmd"),
        )?)
    } else {
        None
    };
    Ok(InstallReport {
        install_dir,
        copied,
        shortcut,
        path_updated,
    })
}

fn path_contains(directory: &Path, value: &str) -> bool {
    value.split(';').any(|part| {
        Path::new(part)
            .to_string_lossy()
            .eq_ignore_ascii_case(&directory.to_string_lossy())
    })
}

fn update_user_path(directory: &Path) -> Result<bool> {
    let current = reg_read(HKEY_CURRENT_USER, "Environment", "Path")?;
    let text = current
        .as_ref()
        .and_then(|value| value.as_text())
        .unwrap_or_default();
    if path_contains(directory, &text) {
        return Ok(false);
    }
    let kind = current
        .as_ref()
        .map(|value| value.kind)
        .unwrap_or(windows::Win32::System::Registry::REG_EXPAND_SZ.0);
    let mut next = text;
    if !next.is_empty() && !next.ends_with(';') {
        next.push(';');
    }
    next.push_str(&directory.to_string_lossy());
    reg_write(
        HKEY_CURRENT_USER,
        "Environment",
        "Path",
        &RegValue {
            kind,
            data: RegValue::text(&next, false).data,
        },
        true,
    )?;
    // Tell running processes to re-read the environment block.
    let environment = wide("Environment");
    // SAFETY: `environment` is NUL-terminated and used only during the call.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            windows::Win32::Foundation::WPARAM(0),
            windows::Win32::Foundation::LPARAM(environment.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1000,
            None,
        );
    }
    Ok(true)
}

fn create_shortcut(install_dir: &Path, name: &str) -> Result<PathBuf> {
    if !valid_temp_component(name) {
        return Err(Error::InvalidInput("invalid shortcut name".into()));
    }
    let directory = start_menu_dir()?;
    std::fs::create_dir_all(&directory)?;
    reparse_free(&directory)?;
    let target = install_dir.join("whymycmd.exe");
    file_is_plain(&target)?;
    let link_path = directory.join(format!("{name}.lnk"));
    if link_path.exists() {
        file_is_plain(&link_path)?;
        std::fs::remove_file(&link_path)?;
    }

    // SAFETY: COM must be initialized on this thread before CoCreateInstance.
    unsafe {
        let initialized = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(crate::win::map_win)?;
        let target_wide = wide(&target.to_string_lossy());
        let working_wide = wide(&install_dir.to_string_lossy());
        let description = wide("whymycmd forensic companion");
        link.SetPath(windows::core::PCWSTR(target_wide.as_ptr()))
            .map_err(crate::win::map_win)?;
        link.SetWorkingDirectory(windows::core::PCWSTR(working_wide.as_ptr()))
            .map_err(crate::win::map_win)?;
        link.SetDescription(windows::core::PCWSTR(description.as_ptr()))
            .map_err(crate::win::map_win)?;
        let persist: IPersistFile = link.cast().map_err(crate::win::map_win)?;
        let link_wide = wide(&link_path.to_string_lossy());
        persist
            .Save(windows::core::PCWSTR(link_wide.as_ptr()), true)
            .map_err(crate::win::map_win)?;
        if initialized.is_ok() {
            CoUninitialize();
        }
    }
    Ok(link_path)
}

/// Service registration inputs. The source must already be installed in the
/// verified per-user location; user-controlled folders are refused.
#[derive(Debug, Clone)]
pub struct ServiceInstallPaths {
    pub source: PathBuf,
    pub service_name: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallReport {
    pub binary: PathBuf,
    pub service_name: String,
    pub delayed_auto_start: bool,
}

/// Verify the source signature before copying it to the service location and
/// registering a delayed-auto-start service. Requires elevation.
pub fn install_service(paths: &ServiceInstallPaths) -> Result<ServiceInstallReport> {
    if !is_elevated() {
        return Err(Error::Elevated);
    }
    let install_dir = default_install_dir()?;
    reparse_free(&install_dir)?;
    let source = std::fs::canonicalize(&paths.source)?;
    if !is_under(&source, &install_dir)
        || source.file_name().and_then(|n| n.to_str()) != Some("whymycmd-service.exe")
    {
        return Err(Error::InvalidInput(
            "service binary must come from the verified install directory".into(),
        ));
    }
    file_is_plain(&source)?;
    let verification = verify_detailed(&source);
    if verification.degraded || verification.info.status != SignatureStatus::Valid {
        return Err(Error::InvalidInput(format!(
            "service binary is not verifiably signed: {:?} ({})",
            verification.info.status,
            verification.reason.unwrap_or_default()
        )));
    }
    let binary = install_dir.join("whymycmd-service.exe");
    if source != binary {
        std::fs::copy(&source, &binary)?;
    }
    file_is_plain(&binary)?;

    let service_name = paths
        .service_name
        .clone()
        .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());
    let display_name = paths
        .display_name
        .clone()
        .unwrap_or_else(|| "whymycmd watchdog".to_string());
    if !valid_temp_component(&service_name) {
        return Err(Error::InvalidInput("invalid service name".into()));
    }

    let bin_path = format!("\"{}\"", binary.to_string_lossy());
    let name = wide(&service_name);
    let display = wide(&display_name);
    let path = wide(&bin_path);
    // SAFETY: all strings are NUL-terminated; handles are closed below.
    unsafe {
        let manager =
            OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS).map_err(crate::win::map_win)?;
        let service = match OpenServiceW(
            manager,
            windows::core::PCWSTR(name.as_ptr()),
            SERVICE_ALL_ACCESS,
        ) {
            Ok(existing) => existing,
            Err(_) => CreateServiceW(
                manager,
                windows::core::PCWSTR(name.as_ptr()),
                windows::core::PCWSTR(display.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                windows::core::PCWSTR(path.as_ptr()),
                windows::core::PCWSTR::null(),
                None,
                windows::core::PCWSTR::null(),
                windows::core::PCWSTR::null(),
                windows::core::PCWSTR::null(),
            )
            .map_err(crate::win::map_win)?,
        };
        let delayed = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: windows::Win32::Foundation::TRUE,
        };
        let result = ChangeServiceConfig2W(
            service,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(&delayed as *const _ as *const c_void),
        )
        .map_err(crate::win::map_win);
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(manager);
        result?;
    }
    Ok(ServiceInstallReport {
        binary,
        service_name,
        delayed_auto_start: true,
    })
}

/// What an uninstall/purge may do to a path inside the data root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeAction {
    DeleteFile,
    RemoveDirIfEmpty,
    Refuse,
}

const DATA_FILES: &[&str] = &[
    "whymycmd.db",
    "whymycmd.db-wal",
    "whymycmd.db-shm",
    "settings.json",
    "whymycmd.log",
    "setup-journal.json",
    "blackbox.etl",
    "blackbox-system.etl",
];
const DATA_DIRS: &[&str] = &["rules", "exports"];

/// Pure classifier: only exact, one-level known names inside `root` qualify.
/// Roots, parent components and unknown names are always refused.
pub fn classify_purge_path(path: &Path, root: &Path) -> PurgeAction {
    if path == root || !is_under(path, root) {
        return PurgeAction::Refuse;
    }
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return PurgeAction::Refuse;
    }
    let relative = match path.strip_prefix(root) {
        Ok(value) => value,
        Err(_) => return PurgeAction::Refuse,
    };
    if relative.components().count() != 1 {
        return PurgeAction::Refuse;
    }
    let Some(name) = relative.file_name().and_then(|n| n.to_str()) else {
        return PurgeAction::Refuse;
    };
    if DATA_FILES.contains(&name) {
        PurgeAction::DeleteFile
    } else if DATA_DIRS.contains(&name) {
        PurgeAction::RemoveDirIfEmpty
    } else {
        PurgeAction::Refuse
    }
}

#[derive(Debug, Clone, Default)]
pub struct UninstallPaths {
    pub install_dir: Option<PathBuf>,
    pub data_root: Option<PathBuf>,
    pub service_name: Option<String>,
    pub shortcut_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UninstallReport {
    pub removed_files: Vec<PathBuf>,
    pub removed_dirs: Vec<PathBuf>,
    pub service_deleted: bool,
    pub path_cleaned: bool,
}

/// Remove only recorded files. Marker file is mandatory: without it this is
/// not an install we may uninstall, so nothing is touched.
pub fn uninstall(paths: &UninstallPaths, purge: bool) -> Result<UninstallReport> {
    let install_dir = match &paths.install_dir {
        Some(dir) => dir.clone(),
        None => default_install_dir()?,
    };
    reparse_free(&install_dir)?;
    let marker_path = install_dir.join(MARKER_NAME);
    let marker: InstallMarker = serde_json::from_slice(
        &std::fs::read(&marker_path)
            .map_err(|_| Error::Config("install marker missing; refusing uninstall".into()))?,
    )?;
    marker.validate(&install_dir)?;

    let mut report = UninstallReport::default();
    for name in &marker.files {
        let path = install_dir.join(name);
        if !KNOWN_FILES.contains(&name.as_str()) || path == marker_path {
            continue;
        }
        file_is_plain(&path)?;
        if path.exists() {
            std::fs::remove_file(&path)?;
            report.removed_files.push(path);
        }
    }
    std::fs::remove_file(&marker_path)?;
    report.removed_files.push(marker_path);
    let shortcut = start_menu_dir()?.join(format!(
        "{}.lnk",
        paths.shortcut_name.as_deref().unwrap_or("whymycmd")
    ));
    if shortcut.exists() {
        file_is_plain(&shortcut)?;
        std::fs::remove_file(&shortcut)?;
        report.removed_files.push(shortcut);
    }
    report.path_cleaned = remove_from_user_path(&install_dir)?;
    report.service_deleted = delete_service(
        paths
            .service_name
            .as_deref()
            .unwrap_or(DEFAULT_SERVICE_NAME),
    );
    if std::fs::read_dir(&install_dir)?.next().is_none() {
        std::fs::remove_dir(&install_dir)?;
        report.removed_dirs.push(install_dir);
    }

    if purge {
        let root = match &paths.data_root {
            Some(root) => root.clone(),
            None => Paths::resolve()?.root,
        };
        if !Paths::is_safe_root(&root) {
            return Err(Error::InvalidInput("unsafe purge root".into()));
        }
        reparse_free(&root)?;
        for entry in std::fs::read_dir(&root)? {
            let entry = entry?;
            let path = entry.path();
            match classify_purge_path(&path, &root) {
                PurgeAction::DeleteFile => {
                    file_is_plain(&path)?;
                    std::fs::remove_file(&path)?;
                    report.removed_files.push(path);
                }
                PurgeAction::RemoveDirIfEmpty => {
                    reparse_free(&path)?;
                    if std::fs::read_dir(&path)?.next().is_none() {
                        std::fs::remove_dir(&path)?;
                        report.removed_dirs.push(path);
                    }
                }
                PurgeAction::Refuse => {}
            }
        }
    }
    Ok(report)
}

fn remove_from_user_path(directory: &Path) -> Result<bool> {
    let current = reg_read(HKEY_CURRENT_USER, "Environment", "Path")?;
    let Some(value) = current else {
        return Ok(false);
    };
    let Some(text) = value.as_text() else {
        return Ok(false);
    };
    let kept: Vec<&str> = text
        .split(';')
        .filter(|part| {
            !Path::new(part)
                .to_string_lossy()
                .eq_ignore_ascii_case(&directory.to_string_lossy())
        })
        .collect();
    let next = kept.join(";");
    if next == text {
        return Ok(false);
    }
    reg_write(
        HKEY_CURRENT_USER,
        "Environment",
        "Path",
        &RegValue {
            kind: value.kind,
            data: RegValue::text(&next, false).data,
        },
        false,
    )?;
    Ok(true)
}

fn delete_service(name: &str) -> bool {
    if !valid_temp_component(name) {
        return false;
    }
    let name = wide(name);
    // SAFETY: strings are NUL-terminated; handles are closed after use.
    unsafe {
        let Ok(manager) = OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS) else {
            return false;
        };
        let Ok(service) = OpenServiceW(
            manager,
            windows::core::PCWSTR(name.as_ptr()),
            SERVICE_ALL_ACCESS,
        ) else {
            let _ = CloseServiceHandle(manager);
            return false;
        };
        let deleted = DeleteService(service).is_ok();
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(manager);
        deleted
    }
}

// Keep an explicit link to the audit API: setup owns the changes, but this
// crate exposes the same policy query for read-only diagnostics.
#[allow(dead_code)]
fn audit_policy_probe() -> bool {
    let guid = windows::core::GUID::from_u128(0x0cce922b69ae11d9bed3505054503030);
    let mut pointer = std::ptr::null_mut();
    // SAFETY: single valid GUID; result is heap allocated and freed below.
    unsafe {
        let ok = AuditQuerySystemPolicy(std::slice::from_ref(&guid), &mut pointer);
        if !pointer.is_null() {
            let _ = windows::Win32::Foundation::LocalFree(Some(
                windows::Win32::Foundation::HLOCAL(pointer as *mut c_void),
            ));
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_temp_components() {
        assert!(valid_temp_component("blackbox"));
        assert!(valid_temp_component(".etl"));
        assert!(valid_temp_component("a-b_C.1"));
        assert!(!valid_temp_component(""));
        assert!(!valid_temp_component("../evil"));
        assert!(!valid_temp_component("bad name"));
        assert!(!valid_temp_component(&"a".repeat(65)));
    }

    #[test]
    fn purge_classification_is_exact_and_shallow() {
        let root = Path::new(r"C:\ProgramData\whymycmd");
        assert_eq!(
            classify_purge_path(&root.join("whymycmd.db"), root),
            PurgeAction::DeleteFile
        );
        assert_eq!(
            classify_purge_path(&root.join("rules"), root),
            PurgeAction::RemoveDirIfEmpty
        );
        assert_eq!(classify_purge_path(root, root), PurgeAction::Refuse);
        assert_eq!(
            classify_purge_path(&root.join("..").join("secret.txt"), root),
            PurgeAction::Refuse
        );
        assert_eq!(
            classify_purge_path(&root.join("unknown.txt"), root),
            PurgeAction::Refuse
        );
        assert_eq!(
            classify_purge_path(&root.join("exports").join("a.csv"), root),
            PurgeAction::Refuse
        );
        assert_eq!(
            classify_purge_path(Path::new(r"C:\Windows\System32"), root),
            PurgeAction::Refuse
        );
    }

    #[test]
    fn marker_validation() {
        let dir = Path::new(r"C:\Users\me\AppData\Local\Programs\whymycmd");
        let marker = InstallMarker::new(dir, vec!["whymycmd.exe".into()]);
        assert!(marker.validate(dir).is_ok());
        let mut bad = marker.clone();
        bad.marker = "other".into();
        assert!(bad.validate(dir).is_err());
        let mut bad = marker;
        bad.files.push(r"..\evil.exe".into());
        assert!(bad.validate(dir).is_err());
    }
}
