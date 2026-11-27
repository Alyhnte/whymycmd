//! AmCache: SHA-1 and first-seen time from an offline `Amcache.hve`.
//!
//! The hive is copied with the same randomized, `create_new`, reparse-checked
//! helper used by the BAM and UserAssist readers before `RegLoadAppKey`.

use super::registry::{HiveSnapshot, RegValue};
use crate::xml::filetime_to_ms;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use whymycmd_core::{AmCacheEntry, Ms};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmCacheHit {
    pub key: String,
    pub image_path: Option<String>,
    pub entry: AmCacheEntry,
}

/// Parse the value set of one `Root\Programs\File\<key>` record. Value names
/// differ between Windows builds, so known aliases are accepted.
pub fn parse_amcache_values(values: &[RegValue]) -> AmCacheHit {
    let mut hit = AmCacheHit {
        key: String::new(),
        image_path: None,
        entry: AmCacheEntry::default(),
    };
    for value in values {
        let name = value.name.to_ascii_lowercase();
        match name.as_str() {
            "1001" | "100" | "path" | "file" => {
                let text = value.as_string();
                if !text.is_empty() {
                    hit.image_path = Some(text);
                }
            }
            "101" | "sha1" => {
                let text = value.as_string();
                if !text.is_empty() {
                    hit.entry.sha1 = Some(text);
                }
            }
            "15" | "firstseen" | "firstrun" | "lastmodified" => {
                if let Some(time) = decode_filetime(&value.data) {
                    hit.entry.first_seen = time;
                }
            }
            _ => {}
        }
    }
    hit
}

fn decode_filetime(data: &[u8]) -> Option<Option<Ms>> {
    let value = if data.len() >= 8 {
        let mut array = [0u8; 8];
        array.copy_from_slice(&data[..8]);
        i64::from_le_bytes(array)
    } else {
        return None;
    };
    Some(filetime_to_ms(value))
}

#[derive(Debug, Clone)]
pub struct AmCacheReader {
    hive: PathBuf,
}

impl AmCacheReader {
    /// Standard AmCache location used when no explicit path is supplied.
    pub fn default_path() -> PathBuf {
        PathBuf::from(r"C:\Windows\AppCompat\Programs\Amcache.hve")
    }

    pub fn new() -> Self {
        Self {
            hive: Self::default_path(),
        }
    }

    pub fn with_hive(path: impl Into<PathBuf>) -> Self {
        Self { hive: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.hive
    }

    /// Load the private hive copy and read all program records.
    pub fn read(&self) -> Result<Vec<AmCacheHit>> {
        let snapshot = HiveSnapshot::load(&self.hive)?;
        let mut hits = Vec::new();
        for root in [r"Root\Programs\File", r"Root\Programs"] {
            for key in snapshot.read_subkeys(root).unwrap_or_default() {
                if let Ok(values) = snapshot.read_values(&format!("{root}\\{key}")) {
                    let mut hit = parse_amcache_values(&values);
                    hit.key = key;
                    hits.push(hit);
                }
            }
        }
        Ok(hits)
    }

    /// First AmCache record whose path matches `image_path` (case-insensitive).
    pub fn find(&self, image_path: &str) -> Result<Option<AmCacheEntry>> {
        let wanted = image_path.to_ascii_lowercase();
        Ok(self
            .read()?
            .into_iter()
            .find(|hit| {
                hit.image_path
                    .as_deref()
                    .map(|path| path.to_ascii_lowercase() == wanted)
                    .unwrap_or(false)
            })
            .map(|hit| hit.entry))
    }
}

impl Default for AmCacheReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sz(name: &str, text: &str) -> RegValue {
        RegValue {
            name: name.into(),
            kind: 1,
            data: text
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect(),
        }
    }

    fn binary(name: &str, bytes: &[u8]) -> RegValue {
        RegValue {
            name: name.into(),
            kind: 3,
            data: bytes.to_vec(),
        }
    }

    #[test]
    fn parses_sha1_path_and_first_seen() {
        let ft = crate::xml::ms_to_filetime(1_600_000_000_000);
        let values = vec![
            sz("1001", r"C:\Windows\System32\cmd.exe"),
            sz("101", "aabbccdd"),
            binary("15", &ft.to_le_bytes()),
        ];
        let hit = parse_amcache_values(&values);
        assert_eq!(
            hit.image_path.as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(hit.entry.sha1.as_deref(), Some("aabbccdd"));
        assert_eq!(hit.entry.first_seen, Some(1_600_000_000_000));
    }

    #[test]
    fn tolerates_alias_names_and_missing_values() {
        let values = vec![sz("Path", r"D:\a.exe"), sz("sha1", "FF")];
        let hit = parse_amcache_values(&values);
        assert_eq!(hit.entry.sha1.as_deref(), Some("FF"));
        assert_eq!(hit.entry.first_seen, None);
        assert_eq!(hit.image_path.as_deref(), Some(r"D:\a.exe"));
    }

    #[test]
    fn default_location_is_documented() {
        assert!(AmCacheReader::default_path()
            .to_string_lossy()
            .ends_with("Amcache.hve"));
    }
}
