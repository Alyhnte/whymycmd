//! BAM (Background Activity Moderator) execution timestamps.

use super::devices::DeviceMap;
use super::registry::HiveSnapshot;
use crate::xml::filetime_to_ms;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use whymycmd_core::Ms;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BamEntry {
    pub device_path: String,
    pub image_path: String,
    pub last_run: Option<Ms>,
}

/// Parse one BAM value. Version 1 stores the FILETIME at offset 8, version 2
/// at offset 16; both are accepted and validated before use.
pub fn parse_bam_value(name: &str, bytes: &[u8]) -> Result<BamEntry> {
    if bytes.len() < 16 || name.is_empty() {
        return Err(Error::InvalidInput("short BAM value".into()));
    }
    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let offset = if version >= 2 && bytes.len() >= 24 {
        16
    } else {
        8
    };
    if bytes.len() < offset + 8 {
        return Err(Error::InvalidInput("BAM value has no FILETIME".into()));
    }
    let mut array = [0u8; 8];
    array.copy_from_slice(&bytes[offset..offset + 8]);
    let last_run = filetime_to_ms(i64::from_le_bytes(array));
    Ok(BamEntry {
        image_path: name.to_string(),
        device_path: name.to_string(),
        last_run,
    })
}

#[derive(Debug, Clone, Default)]
pub struct BamReader {
    hive: Option<PathBuf>,
    device_map: DeviceMap,
}

impl BamReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_hive(path: impl Into<PathBuf>) -> Self {
        Self {
            hive: Some(path.into()),
            ..Self::default()
        }
    }

    pub fn with_device_map(mut self, map: DeviceMap) -> Self {
        self.device_map = map;
        self
    }

    /// Read BAM entries for every SID present in the hive.
    pub fn read_all(&self) -> Result<Vec<BamEntry>> {
        let path = self
            .hive
            .as_ref()
            .ok_or_else(|| Error::Windows("BAM hive path is unavailable".into()))?;
        let snapshot = HiveSnapshot::load(path)?;
        let mut entries = Vec::new();
        for root in [
            r"ControlSet001\Services\bam\UserSettings",
            r"CurrentControlSet\Services\bam\UserSettings",
        ] {
            for sid in snapshot.read_subkeys(root).unwrap_or_default() {
                for value in snapshot
                    .read_values(&format!("{root}\\{sid}"))
                    .unwrap_or_default()
                {
                    if let Ok(mut entry) = parse_bam_value(&value.name, &value.data) {
                        entry.image_path = self.device_map.map_path(&entry.device_path);
                        entries.push(entry);
                    }
                }
            }
        }
        Ok(entries)
    }

    /// Read BAM entries for one SID from an offline hive. With no hive path a
    /// clear error is returned rather than silently reporting no executions.
    pub fn read_sid(&self, sid: &str) -> Result<Vec<BamEntry>> {
        let path = self
            .hive
            .as_ref()
            .ok_or_else(|| Error::Windows("BAM hive path is unavailable".into()))?;
        let snapshot = HiveSnapshot::load(path)?;
        let hive_path = format!(r"ControlSet001\Services\bam\UserSettings\{sid}");
        let values = snapshot.read_values(&hive_path).or_else(|_| {
            snapshot.read_values(&format!(
                r"CurrentControlSet\Services\bam\UserSettings\{sid}"
            ))
        })?;
        let mut entries = Vec::new();
        for value in values {
            match parse_bam_value(&value.name, &value.data) {
                Ok(mut entry) => {
                    entry.image_path = self.device_map.map_path(&entry.device_path);
                    entries.push(entry);
                }
                Err(_) => continue,
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filetime(bytes: &mut [u8], at: usize, ms: i64) {
        let ft = crate::xml::ms_to_filetime(ms);
        bytes[at..at + 8].copy_from_slice(&ft.to_le_bytes());
    }

    #[test]
    fn parses_version_1_and_2_values() {
        let mut v1 = vec![0u8; 16];
        v1[0] = 1;
        filetime(&mut v1, 8, 1_700_000_000_000);
        let entry = parse_bam_value(r"\Device\HarddiskVolume3\Windows\cmd.exe", &v1).unwrap();
        assert_eq!(entry.last_run, Some(1_700_000_000_000));

        let mut v2 = vec![0u8; 24];
        v2[0] = 2;
        filetime(&mut v2, 16, 1_700_000_001_000);
        let entry = parse_bam_value(r"\Device\HarddiskVolume3\Windows\cmd.exe", &v2).unwrap();
        assert_eq!(entry.last_run, Some(1_700_000_001_000));
    }

    #[test]
    fn rejects_short_values_and_maps_device_paths() {
        assert!(parse_bam_value("x", &[0u8; 4]).is_err());
        let map = DeviceMap::from_pairs([(r"\Device\HarddiskVolume3", "E:")]);
        let mut v1 = vec![0u8; 16];
        filetime(&mut v1, 8, 1_700_000_000_000);
        let mut entry = parse_bam_value(r"\Device\HarddiskVolume3\a.exe", &v1).unwrap();
        entry.image_path = map.map_path(&entry.device_path);
        assert_eq!(entry.image_path, r"E:\a.exe");
    }
}
