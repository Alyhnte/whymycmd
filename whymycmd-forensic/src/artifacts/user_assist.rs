//! UserAssist values: ROT13-encoded command names plus run counts and times.

use super::registry::HiveSnapshot;
use crate::xml::filetime_to_ms;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use whymycmd_core::Ms;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserAssistEntry {
    pub command: String,
    pub encoded_name: String,
    pub last_run: Option<Ms>,
    pub count: Option<u32>,
}

/// ROT13 over ASCII letters only; digits, braces and path separators survive.
pub fn rot13(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            'a'..='m' | 'A'..='M' => (ch as u8 + 13) as char,
            'n'..='z' | 'N'..='Z' => (ch as u8 - 13) as char,
            _ => ch,
        })
        .collect()
}

/// Parse a UserAssist binary value. Vista+ layouts put the count at offset 8
/// and the FILETIME at 12; legacy XP values use 4 and 8.
pub fn parse_user_assist_value(name: &str, bytes: &[u8]) -> Result<UserAssistEntry> {
    let (count_at, time_at) = if bytes.len() >= 20 {
        (8usize, 12usize)
    } else {
        (4, 8)
    };
    let count = if bytes.len() >= count_at + 4 {
        Some(u32::from_le_bytes([
            bytes[count_at],
            bytes[count_at + 1],
            bytes[count_at + 2],
            bytes[count_at + 3],
        ]))
    } else {
        None
    };
    let last_run = if bytes.len() >= time_at + 8 {
        let mut array = [0u8; 8];
        array.copy_from_slice(&bytes[time_at..time_at + 8]);
        filetime_to_ms(i64::from_le_bytes(array))
    } else {
        None
    };
    Ok(UserAssistEntry {
        command: rot13(name),
        encoded_name: name.to_string(),
        last_run,
        count,
    })
}

#[derive(Debug, Clone, Default)]
pub struct UserAssistReader {
    hive: Option<PathBuf>,
}

impl UserAssistReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_hive(path: impl Into<PathBuf>) -> Self {
        Self {
            hive: Some(path.into()),
        }
    }

    /// Read and decode `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`.
    pub fn read(&self) -> Result<Vec<UserAssistEntry>> {
        let path = self
            .hive
            .as_ref()
            .ok_or_else(|| crate::Error::Windows("UserAssist hive path is unavailable".into()))?;
        let snapshot = HiveSnapshot::load(path)?;
        let root = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
        let mut entries = Vec::new();
        for guid in snapshot.read_subkeys(root)? {
            let values = snapshot.read_values(&format!(r"{root}\{guid}\Count"))?;
            for value in values {
                if let Ok(entry) = parse_user_assist_value(&value.name, &value.data) {
                    entries.push(entry);
                }
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_only_touches_ascii_letters() {
        assert_eq!(rot13(r"U:\Zvpebfbsg\Jvaqbjf"), r"H:\Microsoft\Windows");
        assert_eq!(rot13("Zvpebfbsg Jvaqbjf"), "Microsoft Windows");
        assert_eq!(
            rot13("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            "NOPQRSTUVWXYZABCDEFGHIJKLM"
        );
        assert_eq!(
            rot13("abcdefghijklmnopqrstuvwxyz"),
            "nopqrstuvwxyzabcdefghijklm"
        );
        assert_eq!(rot13("123 \\ {} -"), "123 \\ {} -");
    }

    #[test]
    fn parses_count_and_last_run() {
        let mut data = vec![0u8; 20];
        data[8..12].copy_from_slice(&5u32.to_le_bytes());
        let ft = crate::xml::ms_to_filetime(1_700_000_000_000);
        data[12..20].copy_from_slice(&ft.to_le_bytes());
        let entry = parse_user_assist_value("Ftp", &data).unwrap();
        assert_eq!(entry.command, "Sgc");
        assert_eq!(entry.count, Some(5));
        assert_eq!(entry.last_run, Some(1_700_000_000_000));
    }

    #[test]
    fn short_values_do_not_panic() {
        let entry = parse_user_assist_value("X", &[0u8; 3]).unwrap();
        assert_eq!(entry.count, None);
        assert_eq!(entry.last_run, None);
    }
}
