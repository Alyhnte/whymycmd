//! Elevation detection/request and a read-only `doctor` survey.

use std::ffi::c_void;
use std::mem::size_of;
use std::process::Command;

use whymycmd_core::{CheckState, DoctorCheck, Error, Paths, Result};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::win::{current_token, reg_read, wide};

/// True when the current token is elevated (admin with UAC split token raised).
pub fn is_elevated() -> bool {
    let Ok(token) = current_token() else {
        return false;
    };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: `elevation` is the exact size of TOKEN_ELEVATION.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok()
            && elevation.TokenIsElevated != 0
    }
}

/// Quote one argument for a Win32 command line. Pure helper.
pub fn quote_arg(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) && !argument.ends_with('\\') {
        return argument.to_string();
    }
    let mut result = String::from("\"");
    let mut backslashes = 0usize;
    for ch in argument.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                result.push_str(&"\\".repeat(backslashes * 2 + 1));
                result.push('"');
                backslashes = 0;
            }
            other => {
                result.push_str(&"\\".repeat(backslashes));
                result.push(other);
                backslashes = 0;
            }
        }
    }
    result.push_str(&"\\".repeat(backslashes * 2));
    result.push('"');
    result
}

/// Relaunch the current executable through `ShellExecuteW("runas", ...)`.
/// A user who declines the UAC prompt yields `Error::Elevated`.
pub fn relaunch_elevated(subcommand_args: &[String]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe_text = exe.to_string_lossy();
    let operation = wide("runas");
    let file = wide(&exe_text);
    let parameters = wide(
        &subcommand_args
            .iter()
            .map(|arg| quote_arg(arg))
            .collect::<Vec<_>>()
            .join(" "),
    );
    // SAFETY: all strings are NUL-terminated; `HWND::default()` means no owner.
    let result = unsafe {
        ShellExecuteW(
            None,
            windows::core::PCWSTR(operation.as_ptr()),
            windows::core::PCWSTR(file.as_ptr()),
            windows::core::PCWSTR(parameters.as_ptr()),
            windows::core::PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW returns a value > 32 on success.
    if result.0 as usize > 32 {
        Ok(())
    } else {
        let code = result.0 as u32;
        if code == 1223 || code == 5 {
            Err(Error::Elevated)
        } else {
            Err(Error::Windows(format!("ShellExecuteW failed ({code})")))
        }
    }
}

fn check(name: &str, state: CheckState, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        state,
        detail: detail.into(),
    }
}

fn reg_enabled(
    hive: windows::Win32::System::Registry::HKEY,
    key: &str,
    value: &str,
) -> Option<bool> {
    let reg = reg_read(hive, key, value).ok()??;
    reg.as_dword().map(|v| v != 0)
}

fn registry_presence(key: &str, value: &str) -> Option<bool> {
    reg_enabled(HKEY_LOCAL_MACHINE, key, value)
}

/// Audit policy state from `auditpol.exe`, parsed conservatively.
fn audit_process_creation() -> (bool, String) {
    let output = Command::new("auditpol.exe")
        .args(["/get", "/subcategory:Process Creation"])
        .output();
    let Ok(output) = output else {
        return (false, "auditpol.exe unavailable".to_string());
    };
    if !output.status.success() {
        return (false, format!("auditpol.exe exited {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.to_ascii_lowercase().contains("process creation"));
    let Some(line) = line else {
        return (
            false,
            "Process Creation subcategory not reported".to_string(),
        );
    };
    let lower = line.to_ascii_lowercase();
    let success = lower.contains("success");
    let failure = lower.contains("failure");
    (success && failure, line.trim().to_string())
}

/// Non-mutating survey of every data source the tool can use.
pub fn doctor() -> Vec<DoctorCheck> {
    let mut checks = Vec::with_capacity(11);

    checks.push(check(
        "admin",
        if is_elevated() {
            CheckState::Ok
        } else {
            CheckState::Degraded
        },
        if is_elevated() {
            "running elevated"
        } else {
            "not elevated; live capture and setup need administrator rights"
        },
    ));

    let etw_enabled = registry_presence(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Kernel-Process/Operational",
        "Enabled",
    );
    checks.push(check(
        "etw",
        match etw_enabled {
            Some(true) => CheckState::Ok,
            Some(false) => CheckState::Missing,
            None => CheckState::Unknown,
        },
        format!("Kernel-Process operational channel: {etw_enabled:?}"),
    ));

    let autologger = registry_presence(
        r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\whymycmd-blackbox",
        "Start",
    );
    let paths = Paths::resolve().ok();
    let blackbox_writable = paths.as_ref().map(|p| p.root.is_dir()).unwrap_or(false);
    checks.push(check(
        "blackBox",
        match (autologger, blackbox_writable) {
            (Some(true), true) => CheckState::Ok,
            (Some(true), false) => CheckState::Degraded,
            (Some(false), _) => CheckState::Missing,
            (None, _) => CheckState::Unknown,
        },
        format!("autologger={autologger:?}, data directory writable={blackbox_writable}"),
    ));

    let (audit_ok, audit_detail) = audit_process_creation();
    let cmdline = registry_presence(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    );
    checks.push(check(
        "securityAudit",
        match (audit_ok, cmdline) {
            (true, Some(true)) => CheckState::Ok,
            (false, Some(false)) => CheckState::Missing,
            _ => CheckState::Degraded,
        },
        format!("{audit_detail}; commandLine={cmdline:?}"),
    ));

    let script_block = registry_presence(
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    );
    let invocation = registry_presence(
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockInvocationLogging",
    );
    checks.push(check(
        "scriptBlockAudit",
        match (script_block, invocation) {
            (Some(true), Some(true)) => CheckState::Ok,
            (Some(false), _) => CheckState::Missing,
            _ => CheckState::Degraded,
        },
        format!("scriptBlock={script_block:?}, invocation={invocation:?}"),
    ));

    let task_log = registry_presence(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-TaskScheduler/Operational",
        "Enabled",
    );
    checks.push(check(
        "taskLog",
        match task_log {
            Some(true) => CheckState::Ok,
            Some(false) => CheckState::Missing,
            None => CheckState::Unknown,
        },
        format!("TaskScheduler/Operational enabled={task_log:?}"),
    ));

    let sysmon_service = registry_presence(r"SYSTEM\CurrentControlSet\Services\SysmonDrv", "Start");
    checks.push(check(
        "sysmon",
        match sysmon_service {
            Some(true) => CheckState::Ok,
            Some(false) => CheckState::Missing,
            None => CheckState::Unknown,
        },
        format!("SysmonDrv Start={sysmon_service:?}"),
    ));

    let prefetch = registry_presence(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
        "EnablePrefetcher",
    );
    checks.push(check(
        "prefetch",
        match prefetch {
            Some(true) => CheckState::Ok,
            Some(false) => CheckState::Missing,
            None => CheckState::Unknown,
        },
        format!("EnablePrefetcher={prefetch:?}"),
    ));

    let database = match &paths {
        Some(paths) if paths.root.is_dir() => {
            if std::fs::metadata(&paths.database).is_ok() {
                check("database", CheckState::Ok, "database present")
            } else {
                check(
                    "database",
                    CheckState::Degraded,
                    "data directory present, database not created yet",
                )
            }
        }
        Some(paths) => check(
            "database",
            CheckState::Missing,
            format!("data directory missing: {}", paths.root.display()),
        ),
        None => check(
            "database",
            CheckState::Missing,
            "no safe data directory configured",
        ),
    };
    checks.push(database);

    // The SID is read here (not cached) so doctor reflects the current token.
    if let Ok(token) = current_token() {
        let sid = crate::win::token_user_sid(token.0).ok();
        checks.push(check(
            "currentUser",
            CheckState::Ok,
            format!("SID={}", sid.unwrap_or_else(|| "unknown".into())),
        ));
    }

    // Keep the wide-string helper referenced: doctor diagnostics may include
    // user-provided channel names in a future release.
    let _ = wide("");
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_quoting() {
        assert_eq!(quote_arg("doctor"), "doctor");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_arg("C:\\dir\\"), "\"C:\\dir\\\\\"");
    }
}
