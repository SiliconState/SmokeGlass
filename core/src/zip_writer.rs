//! Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]`, `wasm32`-compatible standard ZIP
//! archive writer (PKWARE stored method 0 + IEEE 802.3 CRC-32).
//!
//! Used by `spindle.rs` to build `.spindle` bundles identically in the native CLI and browser
//! WebAssembly app, with strict path-traversal rejection.

use std::collections::BTreeSet;
use std::fmt;

/// Typed errors returned while assembling a ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    InvalidEntryPath(String),
    DuplicateEntryPath(String),
    EntryTooLarge { path: String, len: usize },
    ArchiveTooLarge,
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntryPath(p) => {
                write!(
                    f,
                    "invalid ZIP entry path `{p}` (must be relative without `..`)"
                )
            }
            Self::DuplicateEntryPath(p) => write!(f, "duplicate ZIP entry path `{p}`"),
            Self::EntryTooLarge { path, len } => {
                write!(
                    f,
                    "ZIP entry `{path}` ({len} bytes) exceeds 32-bit ZIP limit"
                )
            }
            Self::ArchiveTooLarge => write!(f, "ZIP archive exceeds 32-bit ZIP size/count limit"),
        }
    }
}

impl std::error::Error for ZipError {}

/// One file entry to pack into a ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry<'a> {
    pub path: String,
    pub data: &'a [u8],
}

/// Build a valid standard ZIP archive (uncompressed stored entries with CRC-32 checksums).
pub fn build_stored_zip(entries: &[ZipEntry<'_>]) -> Result<Vec<u8>, ZipError> {
    let entry_count = u16::try_from(entries.len()).map_err(|_| ZipError::ArchiveTooLarge)?;

    let mut seen_paths = BTreeSet::new();
    let mut normalized: Vec<(String, &[u8])> = Vec::with_capacity(entries.len());
    for entry in entries {
        let clean = normalize_zip_path(&entry.path)?;
        if !seen_paths.insert(clean.clone()) {
            return Err(ZipError::DuplicateEntryPath(clean));
        }
        let _ = u32::try_from(entry.data.len()).map_err(|_| ZipError::EntryTooLarge {
            path: clean.clone(),
            len: entry.data.len(),
        })?;
        normalized.push((clean, entry.data));
    }

    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (path, data) in &normalized {
        let path_bytes = path.as_bytes();
        let name_len = u16::try_from(path_bytes.len())
            .map_err(|_| ZipError::InvalidEntryPath(path.clone()))?;
        let data_len = u32::try_from(data.len()).map_err(|_| ZipError::EntryTooLarge {
            path: path.clone(),
            len: data.len(),
        })?;
        let local_header_offset =
            u32::try_from(out.len()).map_err(|_| ZipError::ArchiveTooLarge)?;
        let crc = crc32_ieee(data);

        // Local file header (30 bytes + filename + data)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // compression method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time (deterministic)
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(data);

        // Central directory header (46 bytes + filename)
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // signature
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_header_offset.to_le_bytes());
        central_dir.extend_from_slice(path_bytes);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| ZipError::ArchiveTooLarge)?;
    let cd_size = u32::try_from(central_dir.len()).map_err(|_| ZipError::ArchiveTooLarge)?;
    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn normalize_zip_path(raw: &str) -> Result<String, ZipError> {
    let replaced = raw.replace('\\', "/");
    if replaced.is_empty() || replaced.starts_with('/') || replaced.ends_with('/') {
        return Err(ZipError::InvalidEntryPath(raw.to_owned()));
    }
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains(':')
            || seg.chars().any(char::is_control)
        {
            return Err(ZipError::InvalidEntryPath(raw.to_owned()));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320).
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn stored_zip_rejects_traversal_and_writes_valid_signatures() -> Result<(), String> {
        assert!(
            build_stored_zip(&[ZipEntry {
                path: "../evil.txt".to_owned(),
                data: b"x",
            }])
            .is_err()
        );

        let bytes = build_stored_zip(&[
            ZipEntry {
                path: "manifest.json".to_owned(),
                data: br#"{"ok":true}"#,
            },
            ZipEntry {
                path: "scripts/analysis.py".to_owned(),
                data: b"print('hi')\n",
            },
        ])
        .map_err(|e| e.to_string())?;

        // Verify local header magic `PK\x03\x04` and EOCD magic `PK\x05\x06`.
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        assert!(bytes.windows(4).any(|w| w == b"PK\x01\x02"));
        assert_eq!(&bytes[bytes.len() - 22..bytes.len() - 18], b"PK\x05\x06");
        Ok(())
    }
}
