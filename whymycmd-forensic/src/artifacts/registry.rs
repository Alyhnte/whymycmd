//! Safe, read-only access to offline registry hives.
//!
//! A hive is never loaded in place: it is copied into a freshly created,
//! randomly named private directory with `create_new`, checked for reparse
//! points before and after the copy, loaded with `RegLoadAppKeyW`, and removed
//! on drop. This avoids both the predictable-temp-file and hive-swap traps.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use whymycmd_core::Paths;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegValue {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
}

impl RegValue {
    /// Decode a REG_SZ/REG_EXPAND_SZ payload as UTF-16LE up to the first NUL.
    pub fn as_string(&self) -> String {
        let units: Vec<u16> = self
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }
}

/// An offline hive copy loaded as an application hive.
#[derive(Debug)]
pub struct HiveSnapshot {
    directory: PathBuf,
    file: PathBuf,
    #[cfg(windows)]
    key: windows::Win32::System::Registry::HKEY,
    #[cfg(not(windows))]
    key: (),
}

impl HiveSnapshot {
    /// Copy and load `source`. Fails cleanly on reparse points and unsafe paths.
    pub fn load(source: &Path) -> Result<Self> {
        if !source.is_absolute() {
            return Err(Error::InvalidInput("hive path must be absolute".into()));
        }
        let meta = std::fs::symlink_metadata(source)?;
        if !meta.is_file() || is_reparse(&meta) {
            return Err(Error::InvalidInput(format!(
                "refusing non-file or reparse-point hive: {}",
                source.display()
            )));
        }

        let directory = std::env::temp_dir().join(format!(
            "whymycmd-hive-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        if !Paths::is_safe_root(&directory) {
            return Err(Error::InvalidInput("unsafe private hive directory".into()));
        }
        std::fs::create_dir(&directory)?;
        let file = directory.join("hive.dat");

        let mut input = std::fs::File::open(source)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)?;
        std::io::copy(&mut input, &mut output)?;
        output.flush()?;
        drop(output);

        let copied = std::fs::symlink_metadata(&file)?;
        if !copied.is_file() || is_reparse(&copied) || copied.len() != meta.len() {
            let _ = std::fs::remove_file(&file);
            let _ = std::fs::remove_dir(&directory);
            return Err(Error::InvalidInput(
                "hive copy failed integrity check".into(),
            ));
        }

        #[cfg(windows)]
        let key = load_app_key(&file)?;
        #[cfg(not(windows))]
        let key = ();
        let snapshot = Self {
            directory,
            file,
            key,
        };
        #[cfg(not(windows))]
        {
            // Keep the copy semantics testable off Windows without pretending
            // the registry is available.
            let _ = &snapshot.key;
        }
        Ok(snapshot)
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Read all values directly under `subkey` (relative to the hive root).
    pub fn read_values(&self, subkey: &str) -> Result<Vec<RegValue>> {
        #[cfg(windows)]
        {
            read_values_windows(self.key, subkey)
        }
        #[cfg(not(windows))]
        {
            let _ = subkey;
            Err(Error::Windows("registry access requires Windows".into()))
        }
    }

    /// Enumerate immediate child key names under `subkey`.
    pub fn read_subkeys(&self, subkey: &str) -> Result<Vec<String>> {
        #[cfg(windows)]
        {
            read_subkeys_windows(self.key, subkey)
        }
        #[cfg(not(windows))]
        {
            let _ = subkey;
            Err(Error::Windows("registry access requires Windows".into()))
        }
    }
}

impl Drop for HiveSnapshot {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if !self.key.0.is_null() {
                // SAFETY: `key` is owned by this snapshot and closed exactly once.
                unsafe {
                    let _ = windows::Win32::System::Registry::RegCloseKey(self.key);
                }
            }
        }
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir(&self.directory);
    }
}

fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(windows)]
fn load_app_key(file: &Path) -> Result<windows::Win32::System::Registry::HKEY> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::Registry::{RegLoadAppKeyW, KEY_READ};

    let wide: Vec<u16> = file
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut key = windows::Win32::System::Registry::HKEY(std::ptr::null_mut());
    // SAFETY: `wide` is null-terminated; `key` is a valid out parameter. The
    // hive is a private copy that no other process can replace by name.
    let status = unsafe { RegLoadAppKeyW(PCWSTR(wide.as_ptr()), &mut key, KEY_READ.0, 0, None) };
    if status != WIN32_ERROR(0) {
        return Err(Error::Windows(format!("RegLoadAppKey failed: {status:?}")));
    }
    Ok(key)
}

#[cfg(windows)]
fn open_subkey(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Result<windows::Win32::System::Registry::HKEY> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::Registry::{RegOpenKeyExW, KEY_READ};

    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key = windows::Win32::System::Registry::HKEY(std::ptr::null_mut());
    // SAFETY: `wide` is null-terminated and `key` is a valid out parameter.
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), None, KEY_READ, &mut key) };
    if status != WIN32_ERROR(0) {
        return Err(Error::Windows(format!(
            "cannot open hive key {subkey}: {status:?}"
        )));
    }
    Ok(key)
}

#[cfg(windows)]
fn read_values_windows(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Result<Vec<RegValue>> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegQueryInfoKeyW};

    let key = open_subkey(root, subkey)?;
    let mut max_name = 0u32;
    let mut max_data = 0u32;
    // SAFETY: all pointers are valid out parameters (or null where optional).
    let status = unsafe {
        RegQueryInfoKeyW(
            key,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut max_name),
            Some(&mut max_data),
            None,
            None,
        )
    };
    if status != WIN32_ERROR(0) {
        unsafe {
            let _ = RegCloseKey(key);
        };
        return Err(Error::Windows("RegQueryInfoKey failed".into()));
    }
    let mut name_buf = vec![0u16; max_name as usize + 1];
    let mut data_buf = vec![0u8; max_data as usize + 1];
    let mut values = Vec::new();
    let mut index = 0u32;
    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut kind = 0u32;
        // SAFETY: both buffers are writable and sized from the query above;
        // all out pointers are valid for the call duration.
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len as *mut u32),
            )
        };
        if status != WIN32_ERROR(0) {
            break;
        }
        values.push(RegValue {
            name: String::from_utf16_lossy(&name_buf[..name_len as usize]),
            kind,
            data: data_buf[..data_len as usize].to_vec(),
        });
        index += 1;
    }
    unsafe {
        let _ = RegCloseKey(key);
    };
    Ok(values)
}

#[cfg(windows)]
fn read_subkeys_windows(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Result<Vec<String>> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW};

    let key = open_subkey(root, subkey)?;
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buffer = vec![0u16; 512];
        let mut len = buffer.len() as u32;
        // SAFETY: `buffer` is writable; all pointers are valid for the call.
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if status != WIN32_ERROR(0) {
            break;
        }
        names.push(String::from_utf16_lossy(&buffer[..len as usize]));
        index += 1;
    }
    unsafe {
        let _ = RegCloseKey(key);
    };
    Ok(names)
}

/// Read bytes from an offline hive without loading it (used by tests/fixtures).
pub fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut buffer = Vec::new();
    file.take(limit as u64).read_to_end(&mut buffer)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_value_decodes_utf16() {
        let value = RegValue {
            name: "1001".into(),
            kind: 1,
            data: "C:\\Windows\\cmd.exe\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        };
        assert_eq!(value.as_string(), "C:\\Windows\\cmd.exe");
    }

    #[test]
    fn copying_rejects_a_missing_hive() {
        let missing = std::env::temp_dir().join(format!("no-such-hive-{}", Uuid::new_v4()));
        assert!(HiveSnapshot::load(&missing).is_err());
    }

    #[test]
    fn a_regular_file_is_copied_to_a_private_random_directory() {
        let source = std::env::temp_dir().join(format!("whymycmd-hive-source-{}", Uuid::new_v4()));
        std::fs::write(&source, b"hive-bytes").unwrap();
        match HiveSnapshot::load(&source) {
            Ok(snapshot) => {
                assert_eq!(std::fs::read(snapshot.file()).unwrap(), b"hive-bytes");
                assert!(snapshot
                    .directory
                    .to_string_lossy()
                    .contains("whymycmd-hive-"));
                let path = snapshot.file().to_path_buf();
                drop(snapshot);
                assert!(!path.exists());
            }
            Err(Error::Windows(message)) => {
                // Random bytes are not a valid hive; the copy step itself still
                // happened before RegLoadAppKey rejected the content.
                assert!(message.contains("RegLoadAppKey"));
            }
            Err(err) => panic!("unexpected error: {err}"),
        }
        let _ = std::fs::remove_file(&source);
    }
}
