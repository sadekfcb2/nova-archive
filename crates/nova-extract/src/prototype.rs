use nova_core::{ArchiveEntry, ArchiveFormat, EntryKind, NovaError, NovaResult};
use nova_integrity::{
    ChecksumAlgorithm, ChecksumValue, EntryIntegrityStatus, EntryVerificationRecord,
    HashingWriter, IntegrityReport,
};
use nova_platform::{ProcessMemoryStats, current_process_memory, to_extended_length_path};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zip::ZipArchive;

/// Default bounded streaming buffer (128 KiB).
pub const DEFAULT_STREAM_BUFFER_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone)]
pub struct PrototypeExtractResult {
    pub destination_path: PathBuf,
    pub verification: EntryVerificationRecord,
    pub duration_ms: u64,
    pub memory_before: ProcessMemoryStats,
    pub memory_after: ProcessMemoryStats,
}

/// Phase 2 minimal prototype: open a ZIP archive and list entries without loading payloads into RAM.
pub fn prototype_list_zip(archive_path: &Path) -> NovaResult<Vec<ArchiveEntry>> {
    let file = File::open(to_extended_length_path(archive_path))
        .map_err(|e| NovaError::from_io_with_path(e, archive_path.display().to_string()))?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(classify_zip_error)?;

    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(classify_zip_error)?;
        let kind = if entry.is_dir() {
            EntryKind::Directory
        } else if entry.is_symlink() {
            EntryKind::Symlink
        } else {
            EntryKind::File
        };
        entries.push(ArchiveEntry {
            index: i,
            path: entry.name().map_err(classify_zip_error)?.into_owned(),
            kind,
            uncompressed_size: entry.size(),
            compressed_size: Some(entry.compressed_size()),
            modified: None,
            crc32: Some(entry.crc32()),
            expected_checksum_hex: Some(format!("{:08x}", entry.crc32())),
            checksum_algorithm: Some("CRC32".to_string()),
            compression_method: format!("{:?}", entry.compression()),
            is_encrypted: entry.encrypted(),
            is_solid: false,
            link_target: None,
            attributes: entry.unix_mode(),
        });
    }
    Ok(entries)
}

/// Phase 2 minimal prototype: stream a single ZIP entry directly to disk using a bounded buffer,
/// verifying CRC32 inline without loading the entry or archive into RAM.
pub fn prototype_extract_single_zip_entry(
    archive_path: &Path,
    entry_name: &str,
    dest_dir: &Path,
    buffer_size: usize,
) -> NovaResult<PrototypeExtractResult> {
    let start = Instant::now();
    let memory_before = current_process_memory();

    let file = File::open(to_extended_length_path(archive_path))
        .map_err(|e| NovaError::from_io_with_path(e, archive_path.display().to_string()))?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file))
        .map_err(classify_zip_error)?;

    let mut entry = archive.by_name(entry_name).map_err(classify_zip_error)?;
    let expected_crc = entry.crc32();
    let expected_hex = format!("{expected_crc:08x}");

    // Basic path safety check even in the Phase 2 prototype (full nova-security arrives in Phase 3/5).
    let enclosed = entry.enclosed_name().ok_or_else(|| NovaError::SecurityViolation {
        entry: entry_name.to_string(),
        reason: "Unsafe archive path rejected".to_string(),
    })?;
    let out_path = dest_dir.join(enclosed);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(to_extended_length_path(parent))
            .map_err(|e| NovaError::from_io_with_path(e, parent.display().to_string()))?;
    }

    let out_file = File::create(to_extended_length_path(&out_path))
        .map_err(|e| NovaError::from_io_with_path(e, out_path.display().to_string()))?;
    let buf_len = buffer_size.clamp(16 * 1024, 1024 * 1024);
    let buffered_out = BufWriter::with_capacity(buf_len, out_file);
    let mut hashing_out = HashingWriter::new(buffered_out, ChecksumAlgorithm::Crc32);

    let mut chunk = vec![0u8; buf_len];
    let mut bytes_processed = 0u64;
    let stream_res: NovaResult<()> = loop {
        match entry.read(&mut chunk) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = hashing_out.write_all(&chunk[..n]) {
                    break Err(NovaError::from_io_with_path(e, out_path.display().to_string()));
                }
                bytes_processed += n as u64;
            }
            Err(e) => {
                // Note: `zip::ZipFile::read` checks CRC32 at EOF and may return InvalidData("Invalid checksum").
                let msg = e.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("crc") || lower.contains("checksum") {
                    break Err(NovaError::InvalidChecksum {
                        entry: entry_name.to_string(),
                        details: msg,
                    });
                } else if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break Err(NovaError::TruncatedArchive {
                        entry: Some(entry_name.to_string()),
                        details: msg,
                    });
                } else {
                    break Err(NovaError::DecompressionFailed {
                        entry: entry_name.to_string(),
                        details: msg,
                    });
                }
            }
        }
    };

    let (mut writer, calculated, written) = hashing_out
        .finish()
        .map_err(|e| NovaError::from_io_with_path(e, out_path.display().to_string()))?;
    let _ = writer.flush();
    drop(writer);

    let expected_val = ChecksumValue::crc32(expected_crc);
    let memory_after = current_process_memory();
    let duration_ms = start.elapsed().as_millis() as u64;

    // Explicitly compare our independently calculated streaming CRC32 with the stored expected CRC32.
    if !calculated.matches(&expected_val) {
        // Remove corrupted output so it is never mistaken for a clean extraction.
        let _ = fs::remove_file(to_extended_length_path(&out_path));
        return Err(NovaError::CrcMismatch {
            entry: entry_name.to_string(),
            algorithm: "CRC32".to_string(),
            expected: expected_hex,
            actual: calculated.hex,
        });
    }

    if let Err(err) = stream_res {
        let _ = fs::remove_file(to_extended_length_path(&out_path));
        return Err(err);
    }

    let verification = EntryVerificationRecord {
        entry_path: entry_name.to_string(),
        status: EntryIntegrityStatus::Verified,
        algorithm: Some("CRC32".to_string()),
        expected_checksum: Some(expected_hex),
        calculated_checksum: Some(calculated.hex),
        bytes_processed: written.max(bytes_processed),
        error_category: None,
        error_message: None,
        output_retained: true,
    };

    Ok(PrototypeExtractResult {
        destination_path: out_path,
        verification,
        duration_ms,
        memory_before,
        memory_after,
    })
}

/// Convenience helper for building a prototype IntegrityReport over one or more entries.
pub fn prototype_verify_zip(archive_path: &Path, dest_dir: &Path) -> NovaResult<IntegrityReport> {
    let start = Instant::now();
    let entries = prototype_list_zip(archive_path)?;
    let mut report = IntegrityReport::new(
        archive_path.display().to_string(),
        ArchiveFormat::Zip,
        "prototype-extract",
    );

    for entry in entries {
        if entry.kind != EntryKind::File {
            continue;
        }
        match prototype_extract_single_zip_entry(
            archive_path,
            &entry.path,
            dest_dir,
            DEFAULT_STREAM_BUFFER_BYTES,
        ) {
            Ok(res) => report.push(res.verification),
            Err(err) => report.push(EntryVerificationRecord::from_error(entry.path, &err, 0)),
        }
    }

    let mem = current_process_memory();
    report.finalize(start.elapsed().as_millis() as u64, mem.peak_working_set_bytes);
    Ok(report)
}

fn classify_zip_error(err: zip::result::ZipError) -> NovaError {
    use zip::result::ZipError;
    match err {
        ZipError::InvalidArchive(msg) => NovaError::InvalidArchiveStructure {
            details: msg.to_string(),
        },
        ZipError::UnsupportedArchive(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("encrypt") {
                NovaError::UnsupportedEncryption {
                    entry: String::new(),
                    scheme: msg.to_string(),
                }
            } else {
                NovaError::UnsupportedCompressionMethod {
                    entry: String::new(),
                    method: msg.to_string(),
                }
            }
        }
        ZipError::InvalidPassword => NovaError::WrongPassword {
            entry: String::new(),
        },
        ZipError::FileNotFound => NovaError::InvalidArchiveStructure {
            details: "Requested entry not found in archive".to_string(),
        },
        ZipError::Io(e) => NovaError::Io(e),
        other => NovaError::DecompressionFailed {
            entry: String::new(),
            details: other.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nova_core::ErrorCategory;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn create_sample_zip(path: &Path, payload_size_bytes: usize) -> Vec<u8> {
        let file = File::create(path).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        // Build deterministic pseudo-random data that compresses partially but exercises real streaming.
        let mut data = Vec::with_capacity(payload_size_bytes);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..payload_size_bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((state >> 32) as u8);
        }

        writer.start_file("docs/hello.txt", opts).unwrap();
        writer.write_all(b"Hello NOVA Archive streaming engine!").unwrap();

        writer.start_file("payload/large.bin", opts).unwrap();
        writer.write_all(&data).unwrap();
        writer.finish().unwrap();
        data
    }

    #[test]
    fn phase2_lists_streams_verifies_and_measures_memory() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("sample.zip");
        let out_dir = tmp.path().join("out");

        // 16 MiB payload streamed through a 128 KiB buffer
        let payload = create_sample_zip(&zip_path, 16 * 1024 * 1024);

        let entries = prototype_list_zip(&zip_path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "docs/hello.txt");
        assert_eq!(entries[1].path, "payload/large.bin");
        assert_eq!(entries[1].uncompressed_size, 16 * 1024 * 1024);

        let res = prototype_extract_single_zip_entry(
            &zip_path,
            "payload/large.bin",
            &out_dir,
            DEFAULT_STREAM_BUFFER_BYTES,
        )
        .unwrap();

        assert_eq!(res.verification.status, EntryIntegrityStatus::Verified);
        assert_eq!(res.verification.bytes_processed, 16 * 1024 * 1024);
        assert!(res.destination_path.exists());
        assert_eq!(fs::read(&res.destination_path).unwrap(), payload);

        // Verify Win32 memory stats were populated on Windows.
        #[cfg(windows)]
        assert!(res.memory_after.peak_working_set_bytes > 0);
    }

    #[test]
    fn phase2_detects_corrupted_crc_mismatch_and_cleans_output() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("corrupt_crc.zip");
        let out_dir = tmp.path().join("out");

        // Store uncompressed entry so we can flip a single byte in the payload without breaking deflate framing,
        // guaranteeing a pure CRC32 mismatch!
        {
            let file = File::create(&zip_path).unwrap();
            let mut writer = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file("integrity_target.bin", opts).unwrap();
            writer.write_all(b"NOVA_ARCHIVE_STORED_PAYLOAD_1234567890").unwrap();
            writer.finish().unwrap();
        }

        // Flip one byte inside the stored payload inside the ZIP file.
        let mut raw = fs::read(&zip_path).unwrap();
        let needle = b"STORED_PAYLOAD";
        let pos = raw
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle found in stored zip");
        raw[pos] ^= 0xFF;
        fs::write(&zip_path, &raw).unwrap();

        let err = prototype_extract_single_zip_entry(
            &zip_path,
            "integrity_target.bin",
            &out_dir,
            DEFAULT_STREAM_BUFFER_BYTES,
        )
        .expect_err("corrupted stored entry MUST fail CRC check");

        assert_eq!(err.category(), ErrorCategory::CrcMismatch);
        // Corrupted file must NOT remain as a seemingly successful output.
        assert!(!out_dir.join("integrity_target.bin").exists());
    }

    #[test]
    fn phase2_preserves_good_files_when_sibling_entry_is_corrupted() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("partial_corrupt.zip");
        let out_dir = tmp.path().join("out");

        {
            let file = File::create(&zip_path).unwrap();
            let mut writer = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file("good_file.txt", opts).unwrap();
            writer.write_all(b"GOOD_CONTENT_INTACT").unwrap();
            writer.start_file("bad_file.txt", opts).unwrap();
            writer.write_all(b"BAD_TARGET_CONTENT_HERE").unwrap();
            writer.finish().unwrap();
        }

        let mut raw = fs::read(&zip_path).unwrap();
        let needle = b"BAD_TARGET_CONTENT";
        let pos = raw.windows(needle.len()).position(|w| w == needle).unwrap();
        raw[pos + 2] ^= 0xAA;
        fs::write(&zip_path, &raw).unwrap();

        let report = prototype_verify_zip(&zip_path, &out_dir).unwrap();
        assert!(!report.is_clean());
        assert_eq!(report.verified_count, 1);
        assert_eq!(report.corrupted_count, 1);
        assert!(out_dir.join("good_file.txt").exists());
        assert!(!out_dir.join("bad_file.txt").exists());
    }
}
