use nova_core::{ErrorCategory, SecurityLimits};
use nova_engine::{OperationCallbacks, OperationControl};
use nova_extract::{DestinationMode, ExtractionRequest, run_extraction};
use nova_integrity::EntryIntegrityStatus;
use std::fs::{self, File};
use std::io::Write;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[test]
fn zip_slip_and_malicious_paths_blocked_end_to_end() {
    let tmp = tempdir().unwrap();
    let zip_path = tmp.path().join("malicious_paths.zip");
    let extract_dir = tmp.path().join("sandbox");
    fs::create_dir_all(&extract_dir).unwrap();

    {
        let file = File::create(&zip_path).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

        for evil in [
            "../escaped.txt",
            "sub/../../escaped2.txt",
            "/absolute/root.txt",
            r"C:\Windows\evil.txt",
            r"\\server\share\evil.dll",
            "docs/CON.txt",
            "docs/stream.txt:hidden.exe",
            "safe.txt",
        ] {
            writer.start_file(evil, opts).unwrap();
            writer.write_all(b"payload").unwrap();
        }
        writer.finish().unwrap();
    }

    let req = ExtractionRequest::new(&zip_path, DestinationMode::SelectedFolder(extract_dir.clone()));
    let rep = run_extraction(&req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap();

    assert_eq!(rep.security_rejected_count, 7);
    assert_eq!(rep.verified_count, 1);
    assert!(!tmp.path().join("escaped.txt").exists());
    assert!(!tmp.path().join("escaped2.txt").exists());
    assert!(extract_dir.join("safe.txt").exists());
}

#[test]
fn archive_bomb_ratio_and_size_blocked_mid_stream() {
    let tmp = tempdir().unwrap();
    let bomb_zip = tmp.path().join("bomb.zip");
    let extract_dir = tmp.path().join("out");

    // 8 MiB of zeroes compresses to ~8 KiB (>1000x ratio) — classic ZIP bomb pattern!
    {
        let file = File::create(&bomb_zip).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("zeros_bomb.bin", opts).unwrap();
        let block = vec![0u8; 64 * 1024];
        for _ in 0..128 {
            writer.write_all(&block).unwrap();
        }
        writer.finish().unwrap();
    }

    let mut req = ExtractionRequest::new(&bomb_zip, DestinationMode::SelectedFolder(extract_dir.clone()));
    req.security_limits = SecurityLimits {
        max_compression_ratio: 100.0,
        ratio_check_min_bytes: 512 * 1024,
        ..Default::default()
    };

    let rep = run_extraction(&req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap();
    assert_eq!(rep.security_rejected_count, 1);
    assert_eq!(rep.entries[0].status, EntryIntegrityStatus::SecurityRejected);
    assert_eq!(rep.entries[0].error_category, Some(ErrorCategory::SecurityViolation));
    assert!(!extract_dir.join("zeros_bomb.bin").exists());
}

#[test]
fn tar_symlink_attack_blocked() {
    let tmp = tempdir().unwrap();
    let tar_path = tmp.path().join("symlink_attack.tar");
    let extract_dir = tmp.path().join("out");

    {
        let file = File::create(&tar_path).unwrap();
        let mut builder = tar::Builder::new(file);

        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        builder
            .append_link(&mut hdr, "escape_link", r"C:\Windows")
            .unwrap();
        builder.finish().unwrap();
    }

    let req = ExtractionRequest::new(&tar_path, DestinationMode::SelectedFolder(extract_dir.clone()));
    let rep = run_extraction(&req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap();
    assert_eq!(rep.security_rejected_count, 1);
    assert!(!extract_dir.join("escape_link").exists());
}

#[test]
fn excessive_file_count_limit_enforced() {
    let tmp = tempdir().unwrap();
    let zip_path = tmp.path().join("many_files.zip");
    let extract_dir = tmp.path().join("out");

    {
        let file = File::create(&zip_path).unwrap();
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for i in 0..10 {
            writer.start_file(format!("file_{i}.txt"), opts).unwrap();
            writer.write_all(b"x").unwrap();
        }
        writer.finish().unwrap();
    }

    let mut req = ExtractionRequest::new(&zip_path, DestinationMode::SelectedFolder(extract_dir));
    req.security_limits.max_entry_count = 3;
    let rep = run_extraction(&req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap();
    assert_eq!(rep.verified_count, 3);
    assert_eq!(rep.security_rejected_count, 7);
}
