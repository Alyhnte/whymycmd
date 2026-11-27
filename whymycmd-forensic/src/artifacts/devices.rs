//! Map every `\Device\HarddiskVolumeN` to its drive letter.
//!
//! Assuming that `HarddiskVolume1` is `C:` loses evidence on machines with a
//! recovery or EFI partition. We query all mounted drives and build a complete
//! table, using longest-prefix replacement so volume 10 is not shadowed by 1.

use serde::{Deserialize, Serialize};
use whymycmd_core::ProcEvent;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceMap {
    entries: Vec<(String, String)>,
}

impl DeviceMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a table from `(device path, drive prefix)` pairs.
    pub fn from_pairs<I, D, P>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (D, P)>,
        D: Into<String>,
        P: Into<String>,
    {
        let mut map = Self::new();
        for (device, drive) in pairs {
            map.insert(device, drive);
        }
        map
    }

    pub fn insert(&mut self, device: impl Into<String>, drive: impl Into<String>) {
        let device = normalize_device(&device.into());
        let drive = drive.into().trim_end_matches('\\').to_string();
        if device.is_empty() || drive.is_empty() {
            return;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(d, _)| d.eq_ignore_ascii_case(&device))
        {
            entry.1 = drive;
        } else {
            self.entries.push((device, drive));
        }
        // Longest prefixes first; otherwise volume 1 would eat volume 10.
        self.entries
            .sort_by_key(|(device, _)| std::cmp::Reverse(device.len()));
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.entries
    }

    /// Discover mappings on this machine. On non-Windows hosts this is empty
    /// and imported paths stay verbatim.
    pub fn discover() -> Self {
        #[cfg(windows)]
        {
            discover_windows()
        }
        #[cfg(not(windows))]
        {
            Self::new()
        }
    }

    /// Replace a device prefix with a drive prefix when one matches.
    pub fn map_path(&self, path: &str) -> String {
        for (device, drive) in &self.entries {
            if let Some(rest) = strip_prefix_ci(path, device) {
                if rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/') {
                    let separator = if rest.is_empty() { "" } else { "\\" };
                    return format!("{drive}{separator}{}", rest.trim_start_matches(['\\', '/']));
                }
            }
        }
        path.to_string()
    }

    /// Normalize the path-like fields of an event. Returns device paths that
    /// could not be resolved so callers can attach an explicit partial note.
    pub fn apply(&self, event: &mut ProcEvent) -> Vec<String> {
        let mut unmapped = Vec::new();
        let mut fields = Vec::new();
        if let Some(path) = event.image_path.as_deref() {
            fields.push(("imagePath", path.to_string()));
        }
        if event.image_name.contains("\\Device\\") {
            fields.push(("imageName", event.image_name.clone()));
        }
        if let Some(path) = event.command_line.as_deref() {
            fields.push(("commandLine", path.to_string()));
        }
        if let Some(path) = event.parent_command_line.as_deref() {
            fields.push(("parentCommandLine", path.to_string()));
        }
        if let Some(path) = event.working_dir.as_deref() {
            fields.push(("workingDir", path.to_string()));
        }
        for (name, original) in fields {
            let mapped = self.map_path(&original);
            if mapped == original {
                if original
                    .to_ascii_lowercase()
                    .contains("\\device\\harddiskvolume")
                {
                    unmapped.push(original.clone());
                }
                continue;
            }
            match name {
                "imagePath" => event.image_path = Some(mapped),
                "imageName" => event.image_name = mapped,
                "commandLine" => event.command_line = Some(mapped),
                "parentCommandLine" => event.parent_command_line = Some(mapped),
                "workingDir" => event.working_dir = Some(mapped),
                _ => {}
            }
        }
        unmapped
    }
}

fn normalize_device(device: &str) -> String {
    let trimmed = device.trim().trim_start_matches(['\\', '/']);
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("device\\") {
        &trimmed[7..]
    } else {
        trimmed
    };
    format!("\\Device\\{rest}")
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let candidate = text.trim_start_matches(['\\', '/']);
    let wanted = prefix.trim_start_matches(['\\', '/']);
    if candidate.len() >= wanted.len() && candidate[..wanted.len()].eq_ignore_ascii_case(wanted) {
        Some(&candidate[wanted.len()..])
    } else {
        None
    }
}

#[cfg(windows)]
fn discover_windows() -> DeviceMap {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    let mut map = DeviceMap::new();

    // Enumerate drive letters and ask what NT device each one points at.
    let mut drives = vec![0u16; 512];
    // SAFETY: `drives` is a writable wide buffer; the API fills it with
    // null-terminated drive strings and never retains the pointer.
    let used =
        unsafe { windows::Win32::Storage::FileSystem::GetLogicalDriveStringsW(Some(&mut drives)) }
            as usize;
    if used > 0 {
        for drive in drives[..used]
            .split(|unit| *unit == 0)
            .filter(|part| !part.is_empty())
        {
            let name = String::from_utf16_lossy(drive);
            if name.len() < 2 {
                continue;
            }
            let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut target = vec![0u16; 512];
            // SAFETY: `name_wide` is null-terminated and `target` is writable.
            let result = unsafe { QueryDosDeviceW(PCWSTR(name_wide.as_ptr()), Some(&mut target)) };
            if result == 0 {
                continue;
            }
            let end = target
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(target.len());
            let device = String::from_utf16_lossy(&target[..end]);
            if device.to_ascii_lowercase().contains("harddiskvolume") {
                map.insert(device, &name[..2]);
            }
        }
    }

    // Some volumes have no drive letter. Record them under their NT name so
    // an imported path is normalized instead of being silently dropped.
    for number in 1..=32 {
        let name = format!("HarddiskVolume{number}");
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut target = vec![0u16; 512];
        // SAFETY: `wide` is null-terminated and `target` is writable.
        let result = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut target)) };
        if result == 0 {
            continue;
        }
        let end = target
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(target.len());
        let device = String::from_utf16_lossy(&target[..end]);
        if !device.is_empty() {
            map.insert(
                &device,
                "\\Device\\HarddiskVolume".to_string() + &number.to_string(),
            );
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture() -> DeviceMap {
        DeviceMap::from_pairs((1..=5).map(|n| {
            (
                format!("\\Device\\HarddiskVolume{n}"),
                format!("{}:", char::from(b'C' + n as u8 - 1)),
            )
        }))
    }

    #[test]
    fn maps_all_five_volumes_not_only_the_system_drive() {
        let map = fixture();
        assert_eq!(map.len(), 5);
        assert_eq!(
            map.map_path(r"\Device\HarddiskVolume1\Windows\System32\cmd.exe"),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            map.map_path(r"\Device\HarddiskVolume5\Users\bob\a.ps1"),
            r"G:\Users\bob\a.ps1"
        );
        assert_eq!(map.map_path(r"D:\plain\path.exe"), r"D:\plain\path.exe");
    }

    #[test]
    fn longest_prefix_wins_for_double_digit_volumes() {
        let map = DeviceMap::from_pairs([
            (r"\Device\HarddiskVolume1", "C:"),
            (r"\Device\HarddiskVolume10", "J:"),
        ]);
        assert_eq!(map.map_path(r"\Device\HarddiskVolume10\x.exe"), r"J:\x.exe");
    }

    #[test]
    fn applies_to_event_fields_and_reports_unmapped() {
        let map = fixture();
        let mut event = whymycmd_core::ProcEvent::builder(1, "cmd.exe", 0)
            .image_path(Some(
                r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".into(),
            ))
            .command_line(Some(r"\Device\HarddiskVolume9\evil.exe".into()))
            .build();
        let unmapped = map.apply(&mut event);
        assert_eq!(
            event.image_path.as_deref(),
            Some(r"E:\Windows\System32\cmd.exe")
        );
        assert_eq!(unmapped.len(), 1);
        assert!(unmapped[0].contains("HarddiskVolume9"));
    }

    #[test]
    fn non_device_paths_are_left_alone() {
        let map = fixture();
        assert_eq!(
            map.map_path(r"C:\Windows\notepad.exe"),
            r"C:\Windows\notepad.exe"
        );
    }

    #[test]
    fn pathbuf_helper_compiles_for_offline_imports() {
        let path = PathBuf::from(r"\Device\HarddiskVolume2\a.exe");
        assert_eq!(fixture().map_path(&path.to_string_lossy()), r"D:\a.exe");
    }
}
