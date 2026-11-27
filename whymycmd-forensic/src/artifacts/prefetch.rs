//! Prefetch (`.pf`) parser for SCCA versions 30/31.
//!
//! MAM-wrapped files use Xpress-Huffman (`COMPRESSION_FORMAT_XPRESS_HUFF`).
//! The only unsafe code in this crate is the documented call to
//! `RtlDecompressBufferEx` below; every offset in the SCCA payload is checked
//! with checked arithmetic before a slice is taken.

use crate::xml::filetime_to_ms;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use whymycmd_core::Ms;

/// Largest SCCA payload we will allocate for (prefetch files are tiny).
pub const MAX_UNCOMPRESSED: usize = 64 * 1024 * 1024;
const FILE_INFO_OFFSET: usize = 84;
const MAX_VOLUMES: u32 = 64;
const MAM_MAGIC: &[u8; 3] = b"MAM";
const MAM_XPRESS_HUFFMAN: u8 = 4;
const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeInfo {
    pub device_path: String,
    pub serial: u32,
    pub creation_time: Option<Ms>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrefetchInfo {
    pub version: u32,
    pub executable: String,
    pub run_count: u32,
    /// Up to eight most-recent run times, newest first, as Unix milliseconds.
    pub last_run_times: Vec<Ms>,
    pub volumes: Vec<VolumeInfo>,
    pub filenames: Vec<String>,
}

impl PrefetchInfo {
    pub fn last_run(&self) -> Option<Ms> {
        self.last_run_times.first().copied()
    }
}

/// Pluggable MAM decompressor, so parsing can be tested without ntdll.
pub trait Decompressor {
    fn decompress(&self, compressed: &[u8], expected: usize) -> Result<Vec<u8>>;
}

/// Windows implementation using the documented native API.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeDecompressor;

impl Decompressor for NativeDecompressor {
    fn decompress(&self, compressed: &[u8], expected: usize) -> Result<Vec<u8>> {
        #[cfg(windows)]
        {
            use windows::Wdk::Storage::FileSystem::RtlDecompressBufferEx;

            let mut output = vec![0u8; expected];
            let mut final_size = 0u32;
            // SAFETY: `output` and `compressed` are live, disjoint allocations
            // that outlive the call; their lengths fit `u32` because `expected`
            // is bounded by `MAX_UNCOMPRESSED` and the source is a `&[u8]`.
            // `final_size` is an initialized out parameter and the workspace is
            // null, which the API documents as "allocate internally".
            let status = unsafe {
                RtlDecompressBufferEx(
                    COMPRESSION_FORMAT_XPRESS_HUFF,
                    &mut output,
                    compressed,
                    &mut final_size,
                    None,
                )
            };
            if !status.is_ok() {
                return Err(Error::Windows(format!(
                    "RtlDecompressBufferEx failed: 0x{:X}",
                    status.0
                )));
            }
            if final_size as usize > output.len() {
                return Err(Error::InvalidInput(
                    "decompressor overran output buffer".into(),
                ));
            }
            output.truncate(final_size as usize);
            if output.len() != expected {
                return Err(Error::InvalidInput(format!(
                    "decompressed size {} != declared size {expected}",
                    output.len()
                )));
            }
            Ok(output)
        }
        #[cfg(not(windows))]
        {
            let _ = (compressed, expected);
            Err(Error::Windows(
                "native Xpress-Huffman decompression requires Windows".into(),
            ))
        }
    }
}

/// Test/fixture decompressor for MAM files produced by this crate's tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct PassthroughDecompressor;

impl Decompressor for PassthroughDecompressor {
    fn decompress(&self, compressed: &[u8], expected: usize) -> Result<Vec<u8>> {
        if compressed.len() != expected {
            return Err(Error::InvalidInput(format!(
                "fixture payload {} != declared {expected}",
                compressed.len()
            )));
        }
        Ok(compressed.to_vec())
    }
}

/// Parse a prefetch file using native decompression on Windows.
pub fn parse_prefetch(bytes: &[u8]) -> Result<PrefetchInfo> {
    parse_prefetch_with(bytes, &NativeDecompressor)
}

/// Parse a prefetch file with an injectable decompressor.
pub fn parse_prefetch_with(bytes: &[u8], decoder: &dyn Decompressor) -> Result<PrefetchInfo> {
    if bytes.len() < 8 {
        return Err(Error::InvalidInput(
            "prefetch file shorter than header".into(),
        ));
    }
    if &bytes[4..8] == b"SCCA" {
        // Raw (uncompressed) SCCA payload, accepted for offline fixtures.
        return parse_scca(bytes);
    }
    if &bytes[0..3] != MAM_MAGIC || bytes[3] != MAM_XPRESS_HUFFMAN {
        return Err(Error::InvalidInput(
            "not a MAM/Xpress-Huffman prefetch file".into(),
        ));
    }
    let expected = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if expected == 0 || expected > MAX_UNCOMPRESSED {
        return Err(Error::InvalidInput(format!(
            "implausible prefetch size {expected}"
        )));
    }
    let scca = decoder.decompress(&bytes[8..], expected)?;
    if scca.len() != expected {
        return Err(Error::InvalidInput(
            "decompressed prefetch size mismatch".into(),
        ));
    }
    parse_scca(&scca)
}

/// Parse an already decompressed SCCA payload with strict bounds checks.
pub fn parse_scca(scca: &[u8]) -> Result<PrefetchInfo> {
    if scca.len() < FILE_INFO_OFFSET {
        return Err(Error::InvalidInput("SCCA payload too short".into()));
    }
    if &scca[4..8] != b"SCCA" {
        return Err(Error::InvalidInput("missing SCCA signature".into()));
    }
    let version = read_u32(scca, 0)?;
    if version != 30 && version != 31 {
        return Err(Error::InvalidInput(format!(
            "unsupported prefetch version {version}"
        )));
    }
    let executable = read_utf16(scca, 16, 60)?;

    // FileInformation block starts at 84 and all offsets are relative to it.
    span(scca, FILE_INFO_OFFSET, 128)?;
    let filename_off = read_u32(scca, FILE_INFO_OFFSET + 16)? as usize;
    let filename_len = read_u32(scca, FILE_INFO_OFFSET + 20)? as usize;
    let volumes_off = read_u32(scca, FILE_INFO_OFFSET + 24)? as usize;
    let volume_count = read_u32(scca, FILE_INFO_OFFSET + 28)?.min(MAX_VOLUMES);

    let mut last_run_times = Vec::new();
    for index in 0..8 {
        let time = read_i64(scca, FILE_INFO_OFFSET + 44 + index * 8)?;
        match filetime_to_ms(time) {
            Some(ms) => last_run_times.push(ms),
            None if time == 0 => {}
            None => {
                return Err(Error::InvalidInput(
                    "implausible prefetch run timestamp".into(),
                ))
            }
        }
    }

    // Some Windows builds shifted the run counter by eight bytes.
    let run_count = if read_u32(scca, FILE_INFO_OFFSET + 120)? == 0 {
        read_u32(scca, FILE_INFO_OFFSET + 124)?
    } else {
        read_u32(scca, FILE_INFO_OFFSET + 116)?
    };

    let filenames = parse_filenames(scca, filename_off, filename_len)?;
    let volumes = parse_volumes(scca, volumes_off, volume_count)?;

    Ok(PrefetchInfo {
        version,
        executable,
        run_count,
        last_run_times,
        volumes,
        filenames,
    })
}

fn parse_filenames(scca: &[u8], offset: usize, length: usize) -> Result<Vec<String>> {
    if length == 0 {
        return Ok(Vec::new());
    }
    if !length.is_multiple_of(2) {
        return Err(Error::InvalidInput(
            "prefetch filename block is not UTF-16".into(),
        ));
    }
    let block = span(scca, offset, length)?;
    let units: Vec<u16> = block
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units)
        .split('\0')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect())
}

fn parse_volumes(scca: &[u8], offset: usize, count: u32) -> Result<Vec<VolumeInfo>> {
    let mut volumes = Vec::new();
    for index in 0..count as usize {
        let record = offset
            .checked_add(
                index
                    .checked_mul(96)
                    .ok_or(Error::InvalidInput("volume overflow".into()))?,
            )
            .ok_or(Error::InvalidInput("volume overflow".into()))?;
        span(scca, record, 20)?;
        let device_offset = read_u32(scca, record)? as usize;
        let device_chars = read_u32(scca, record + 4)? as usize;
        let device_bytes = device_chars
            .checked_mul(2)
            .ok_or(Error::InvalidInput("device name overflow".into()))?;
        let absolute = offset
            .checked_add(device_offset)
            .ok_or(Error::InvalidInput("device path overflow".into()))?;
        let device_path = read_utf16(scca, absolute, device_bytes)?;
        let serial = read_u32(scca, record + 16)?;
        let creation_time = filetime_to_ms(read_i64(scca, record + 8)?);
        volumes.push(VolumeInfo {
            device_path,
            serial,
            creation_time,
        });
    }
    Ok(volumes)
}

fn span(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or(Error::InvalidInput("prefetch offset overflow".into()))?;
    bytes
        .get(offset..end)
        .ok_or_else(|| Error::InvalidInput(format!("prefetch record truncated at {offset}")))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = span(bytes, offset, 4)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i64(bytes: &[u8], offset: usize) -> Result<i64> {
    let slice = span(bytes, offset, 8)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(slice);
    Ok(i64::from_le_bytes(array))
}

fn read_utf16(bytes: &[u8], offset: usize, byte_length: usize) -> Result<String> {
    if !byte_length.is_multiple_of(2) {
        return Err(Error::InvalidInput("odd UTF-16 byte length".into()));
    }
    let slice = span(bytes, offset, byte_length)?;
    let units: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// Build a minimal raw SCCA v30/v31 payload.
    fn fixture(version: u32) -> Vec<u8> {
        const FILENAMES: usize = 600;
        const VOLUMES: usize = 900;
        let mut bytes = vec![0u8; VOLUMES + 256];
        bytes[0..4].copy_from_slice(&version.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        let executable = utf16("CMD.EXE");
        bytes[16..16 + executable.len()].copy_from_slice(&executable);

        let file_name = utf16(r"\DEVICE\HARDDISKVOLUME1\WINDOWS\CMD.EXE");
        let volume_name = utf16(r"\Device\HarddiskVolume1");
        let fi = FILE_INFO_OFFSET;
        bytes[fi + 16..fi + 20].copy_from_slice(&(FILENAMES as u32).to_le_bytes());
        bytes[fi + 20..fi + 24].copy_from_slice(&(file_name.len() as u32).to_le_bytes());
        bytes[fi + 24..fi + 28].copy_from_slice(&(VOLUMES as u32).to_le_bytes());
        bytes[fi + 28..fi + 32].copy_from_slice(&1u32.to_le_bytes());
        bytes[FILENAMES..FILENAMES + file_name.len()].copy_from_slice(&file_name);

        let run_time = crate::xml::ms_to_filetime(1_700_000_000_000);
        for index in 0..8 {
            let value = if index == 0 { run_time } else { 0 };
            bytes[fi + 44 + index * 8..fi + 52 + index * 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[fi + 124..fi + 128].copy_from_slice(&7u32.to_le_bytes());

        // Volume record: device name at record+96, length in characters.
        let rec = VOLUMES;
        bytes[rec..rec + 4].copy_from_slice(&96u32.to_le_bytes());
        bytes[rec + 4..rec + 8].copy_from_slice(&((volume_name.len() / 2) as u32).to_le_bytes());
        bytes[rec + 16..rec + 20].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        bytes[rec + 96..rec + 96 + volume_name.len()].copy_from_slice(&volume_name);
        bytes
    }

    fn mam(raw: &[u8]) -> Vec<u8> {
        let mut file = Vec::new();
        file.extend_from_slice(b"MAM\x04");
        file.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        file.extend_from_slice(raw);
        file
    }

    #[test]
    fn parses_version_30_and_31_with_run_history() {
        for version in [30, 31] {
            let info =
                parse_prefetch_with(&mam(&fixture(version)), &PassthroughDecompressor).unwrap();
            assert_eq!(info.version, version);
            assert_eq!(info.executable, "CMD.EXE");
            assert_eq!(info.run_count, 7);
            assert_eq!(info.last_run(), Some(1_700_000_000_000));
            assert_eq!(info.last_run_times.len(), 1);
            assert_eq!(info.volumes.len(), 1);
            assert_eq!(info.volumes[0].serial, 0xDEADBEEF);
            assert!(info.filenames[0].contains("HARDDISKVOLUME1"));
        }
    }

    #[test]
    fn accepts_raw_scca_without_mam_wrapper() {
        let info = parse_prefetch(&fixture(30)).unwrap();
        assert_eq!(info.version, 30);
    }

    #[test]
    fn rejects_bad_signatures_versions_and_truncation() {
        assert!(parse_prefetch(b"MAM").is_err());
        let mut bad = fixture(30);
        bad[4] = b'X';
        assert!(parse_prefetch(&bad).is_err());
        assert!(parse_prefetch(&fixture(17)).is_err());
        assert!(parse_prefetch(&fixture(30)[..40]).is_err());
        let mut huge = mam(&fixture(30));
        huge[4..8].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(parse_prefetch_with(&huge, &PassthroughDecompressor).is_err());
    }

    #[test]
    fn keeps_at_most_eight_run_times() {
        let mut raw = fixture(30);
        let fi = FILE_INFO_OFFSET;
        for index in 0..8 {
            let value = crate::xml::ms_to_filetime(1_700_000_000_000 + index as i64 * 1000);
            raw[fi + 44 + index * 8..fi + 52 + index * 8].copy_from_slice(&value.to_le_bytes());
        }
        let info = parse_prefetch(&raw).unwrap();
        assert_eq!(info.last_run_times.len(), 8);
    }
}
