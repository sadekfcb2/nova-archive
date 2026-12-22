use nova_compress::{CompressionRequest, create_archive};
use nova_core::{
    ArchiveFormat, CompressionLevel, CompressionMethodChoice, EncryptionMethod, ErrorCategory,
    OverwritePolicy, SecretPassword, SecurityLimits,
};
use nova_engine::{ConflictResolution, OperationCallbacks, OperationControl};
use nova_extract::{DestinationMode, ExtractionRequest, inspect_archive, run_extraction, test_archive};
use nova_formats::build_stored_arj_for_tests;
use nova_integrity::EntryIntegrityStatus;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;

fn make_sample_tree(root: &Path) -> PathBuf {
    let src = root.join("sample_src");
    fs::create_dir_all(src.join("nested/deep")).unwrap();
    fs::create_dir_all(src.join("مجلد_عربي")).unwrap();

    fs::write(src.join("hello.txt"), b"Hello NOVA Archive!").unwrap();
    fs::write(src.join("empty.txt"), b"").unwrap();
    fs::write(
        src.join("nested/deep/data.bin"),
        (0..4096u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>(),
    )
    .unwrap();
    fs::write(
        src.join("مجلد_عربي/ملف_عربي.txt"),
        "مرحباً بكم في نوفا للأرشيف — اختبار الترميز العربي 2026".as_bytes(),
    )
    .unwrap();
    src
}

fn roundtrip_container(format: ArchiveFormat, ext: &str, level: CompressionLevel) {
    let tmp = tempdir().unwrap();
    let src = make_sample_tree(tmp.path());
    let archive_path = tmp.path().join(format!("test.{ext}"));
    let out_dir = tmp.path().join("extracted");

    let mut req = CompressionRequest::new(vec![src.clone()], &archive_path, format);
    req.level = level;
    req.test_after_creation = true;

    let ctrl = OperationControl::default();
    let cbs = OperationCallbacks::default();
    let res = create_archive(&req, &cbs, &ctrl).expect(&format!("compress {format} failed"));
    assert_eq!(res.files_archived, 4);
    assert_eq!(res.verified_clean, Some(true));
    assert!(archive_path.exists());

    let (meta, entries) = inspect_archive(&archive_path, None).expect(&format!("inspect {format}"));
    assert_eq!(meta.format, format);
    assert!(entries.len() >= 4);

    let ext_req = ExtractionRequest::new(&archive_path, DestinationMode::SelectedFolder(out_dir.clone()));
    let report = run_extraction(&ext_req, &cbs, &ctrl).expect(&format!("extract {format}"));
    assert!(report.is_clean(), "report not clean for {format}: {:?}", report.entries);

    // Compare extracted files byte-for-byte (including empty file & Arabic UTF-8 filename!).
    assert_eq!(
        fs::read(out_dir.join("sample_src/hello.txt")).unwrap(),
        b"Hello NOVA Archive!"
    );
    assert_eq!(fs::read(out_dir.join("sample_src/empty.txt")).unwrap(), b"");
    assert_eq!(
        fs::read(out_dir.join("sample_src/مجلد_عربي/ملف_عربي.txt")).unwrap(),
        "مرحباً بكم في نوفا للأرشيف — اختبار الترميز العربي 2026".as_bytes()
    );
    assert_eq!(
        fs::read(out_dir.join("sample_src/nested/deep/data.bin")).unwrap(),
        (0..4096u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>()
    );
}

#[test]
fn roundtrip_zip_and_7z_and_tar_variants_and_cpio() {
    roundtrip_container(ArchiveFormat::Zip, "zip", CompressionLevel::Normal);
    roundtrip_container(ArchiveFormat::SevenZ, "7z", CompressionLevel::Fast);
    roundtrip_container(ArchiveFormat::Tar, "tar", CompressionLevel::Store);
    roundtrip_container(ArchiveFormat::TarGz, "tar.gz", CompressionLevel::Fast);
    roundtrip_container(ArchiveFormat::TarBz2, "tar.bz2", CompressionLevel::Fast);
    roundtrip_container(ArchiveFormat::TarXz, "tar.xz", CompressionLevel::Fastest);
    roundtrip_container(ArchiveFormat::TarZst, "tar.zst", CompressionLevel::Fast);
    roundtrip_container(ArchiveFormat::Cpio, "cpio", CompressionLevel::Store);
}

#[test]
fn roundtrip_cab_and_single_streams() {
    let tmp = tempdir().unwrap();
    let file_a = tmp.path().join("alpha.txt");
    let file_b = tmp.path().join("beta.bin");
    fs::write(&file_a, b"CAB & Stream test content repeated ".repeat(100)).unwrap();
    fs::write(&file_b, vec![0x5Au8; 8192]).unwrap();
    let ctrl = OperationControl::default();
    let cbs = OperationCallbacks::default();

    // CAB
    let cab_path = tmp.path().join("bundle.cab");
    let cab_req = CompressionRequest::new(vec![file_a.clone(), file_b.clone()], &cab_path, ArchiveFormat::Cab);
    create_archive(&cab_req, &cbs, &ctrl).unwrap();
    let cab_out = tmp.path().join("cab_out");
    let cab_rep = run_extraction(
        &ExtractionRequest::new(&cab_path, DestinationMode::SelectedFolder(cab_out.clone())),
        &cbs,
        &ctrl,
    )
    .unwrap();
    assert!(cab_rep.is_clean());
    assert_eq!(fs::read(cab_out.join("alpha.txt")).unwrap(), fs::read(&file_a).unwrap());
    assert_eq!(fs::read(cab_out.join("beta.bin")).unwrap(), fs::read(&file_b).unwrap());

    // Single-file streams: GZ, BZ2, XZ, ZST, LZMA
    for (fmt, ext) in [
        (ArchiveFormat::Gzip, "gz"),
        (ArchiveFormat::Bzip2, "bz2"),
        (ArchiveFormat::Xz, "xz"),
        (ArchiveFormat::Zstd, "zst"),
        (ArchiveFormat::Lzma, "lzma"),
    ] {
        let out_arc = tmp.path().join(format!("payload.dat.{ext}"));
        let req = CompressionRequest::new(vec![file_a.clone()], &out_arc, fmt);
        create_archive(&req, &cbs, &ctrl).expect(&format!("compress {fmt}"));

        let dest = tmp.path().join(format!("stream_out_{ext}"));
        let rep = run_extraction(
            &ExtractionRequest::new(&out_arc, DestinationMode::SelectedFolder(dest.clone())),
            &cbs,
            &ctrl,
        )
        .expect(&format!("extract {fmt}"));
        assert!(rep.is_clean(), "stream {fmt} not clean: {:?}", rep.entries);
        assert_eq!(
            fs::read(dest.join("payload.dat")).unwrap(),
            fs::read(&file_a).unwrap()
        );
    }
}

#[test]
fn encrypted_zip_and_7z_verify_correct_and_reject_wrong_password() {
    let tmp = tempdir().unwrap();
    let src_file = tmp.path().join("secret.txt");
    fs::write(&src_file, b"Top-secret NOVA Archive AES-256 payload!").unwrap();
    let ctrl = OperationControl::default();

    for (fmt, ext) in [(ArchiveFormat::Zip, "zip"), (ArchiveFormat::SevenZ, "7z")] {
        let arc_path = tmp.path().join(format!("encrypted.{ext}"));
        let mut req = CompressionRequest::new(vec![src_file.clone()], &arc_path, fmt);
        req.encryption = EncryptionMethod::Aes256;
        req.encrypt_headers = fmt == ArchiveFormat::SevenZ;
        req.password = Some(SecretPassword::new("NovaS3cr3t!2026"));

        create_archive(&req, &OperationCallbacks::default(), &ctrl).unwrap();

        // Wrong password MUST fail cleanly (never report Verified!)
        let wrong_out = tmp.path().join(format!("wrong_{ext}"));
        let wrong_cbs = OperationCallbacks {
            password: Some(SecretPassword::new("WrongPassword")),
            ..Default::default()
        };
        let wrong_res = run_extraction(
            &ExtractionRequest::new(&arc_path, DestinationMode::SelectedFolder(wrong_out.clone())),
            &wrong_cbs,
            &ctrl,
        );
        match wrong_res {
            Err(e) => assert_eq!(e.category(), ErrorCategory::WrongPassword),
            Ok(rep) => assert!(!rep.is_clean(), "{fmt} accepted wrong password!"),
        }

        // Correct password succeeds and restores exact plaintext
        let ok_out = tmp.path().join(format!("ok_{ext}"));
        let ok_cbs = OperationCallbacks {
            password: Some(SecretPassword::new("NovaS3cr3t!2026")),
            ..Default::default()
        };
        let ok_rep = run_extraction(
            &ExtractionRequest::new(&arc_path, DestinationMode::SelectedFolder(ok_out.clone())),
            &ok_cbs,
            &ctrl,
        )
        .unwrap();
        assert!(ok_rep.is_clean(), "{fmt} encrypted extraction failed: {:?}", ok_rep.entries);
        assert_eq!(
            fs::read(ok_out.join("secret.txt")).unwrap(),
            b"Top-secret NOVA Archive AES-256 payload!"
        );
    }
}

#[test]
fn real_rar4_and_rar5_and_encrypted_and_recovery_record_via_winrar() {
    let rar_exe = Path::new(r"C:\Program Files\WinRAR\Rar.exe");
    if !rar_exe.exists() {
        eprintln!("Skipping WinRAR fixture generation test (Rar.exe not installed)");
        return;
    }

    let tmp = tempdir().unwrap();
    let src_dir = tmp.path().join("rar_src");
    fs::create_dir_all(&src_dir).unwrap();
    let f1 = src_dir.join("doc.txt");
    let f2 = src_dir.join("data.bin");
    fs::write(&f1, b"RAR5 verification document with NOVA Archive").unwrap();
    fs::write(&f2, (0..65536u32).map(|i| ((i * 31) % 251) as u8).collect::<Vec<u8>>()).unwrap();

    // 1. RAR5 standard archive with 5% recovery record
    let rar5_path = tmp.path().join("sample_rar5.rar");
    let status = Command::new(rar_exe)
        .args(["a", "-ma5", "-rr5p", "-ep1", "-idq"])
        .arg(&rar5_path)
        .arg(&f1)
        .arg(&f2)
        .status()
        .unwrap();
    assert!(status.success(), "Rar.exe failed to create RAR5 fixture");

    let (meta, entries) = inspect_archive(&rar5_path, None).unwrap();
    assert_eq!(meta.format, ArchiveFormat::Rar5);
    assert!(meta.has_recovery_record);
    assert_eq!(entries.len(), 2);

    let out_rar5 = tmp.path().join("out_rar5");
    let rep = run_extraction(
        &ExtractionRequest::new(&rar5_path, DestinationMode::SelectedFolder(out_rar5.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep.is_clean(), "RAR5 extract report: {:?}", rep.entries);
    assert_eq!(fs::read(out_rar5.join("doc.txt")).unwrap(), fs::read(&f1).unwrap());
    assert_eq!(fs::read(out_rar5.join("data.bin")).unwrap(), fs::read(&f2).unwrap());

    // 2. RAR5 recovery record repair test (corrupt payload bytes near start of compressed data,
    //    well before the trailing RAR5 recovery record, and repair!)
    let mut damaged_bytes = fs::read(&rar5_path).unwrap();
    let damage_offset = 160.min(damaged_bytes.len() / 4);
    damaged_bytes[damage_offset] ^= 0xFF;
    damaged_bytes[damage_offset + 1] ^= 0xAA;
    let damaged_rar5 = tmp.path().join("damaged_rar5.rar");
    fs::write(&damaged_rar5, &damaged_bytes).unwrap();
    let repaired_rar5 = tmp.path().join("repaired_rar5.rar");
    let repair_msg = nova_extract::repair_rar(&damaged_rar5, &repaired_rar5)
        .expect("RAR5 recovery record repair should succeed");
    assert!(repair_msg.contains("Recovery succeeded"));
    let out_repaired = tmp.path().join("out_repaired");
    let rep_fixed = run_extraction(
        &ExtractionRequest::new(&repaired_rar5, DestinationMode::SelectedFolder(out_repaired.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep_fixed.is_clean(), "Repaired RAR5 should extract cleanly");
    assert_eq!(fs::read(out_repaired.join("data.bin")).unwrap(), fs::read(&f2).unwrap());

    // 3. RAR5 encrypted with password
    let rar5_enc = tmp.path().join("enc_rar5.rar");
    let status_enc = Command::new(rar_exe)
        .args(["a", "-ma5", "-pNovaPass99", "-ep1", "-idq"])
        .arg(&rar5_enc)
        .arg(&f1)
        .status()
        .unwrap();
    assert!(status_enc.success());

    let out_enc = tmp.path().join("out_rar5_enc");
    let rep_enc = run_extraction(
        &ExtractionRequest::new(&rar5_enc, DestinationMode::SelectedFolder(out_enc.clone())),
        &OperationCallbacks {
            password: Some(SecretPassword::new("NovaPass99")),
            ..Default::default()
        },
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep_enc.is_clean());
    assert_eq!(fs::read(out_enc.join("doc.txt")).unwrap(), fs::read(&f1).unwrap());

    // 4. Multi-volume RAR5 with missing second volume classification
    let mv_base = tmp.path().join("multi.rar");
    let status_mv = Command::new(rar_exe)
        .args(["a", "-ma5", "-m0", "-v24k", "-ep1", "-idq"])
        .arg(&mv_base)
        .arg(&f2)
        .status()
        .unwrap();
    assert!(status_mv.success());
    let part1 = tmp.path().join("multi.part1.rar");
    let part2 = tmp.path().join("multi.part2.rar");
    assert!(part1.exists() && part2.exists());

    // Full multi-volume extract succeeds!
    let out_mv = tmp.path().join("out_mv");
    let rep_mv = run_extraction(
        &ExtractionRequest::new(&part1, DestinationMode::SelectedFolder(out_mv.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep_mv.is_clean(), "multi-volume RAR5 failed: {:?}", rep_mv.entries);
    assert_eq!(fs::read(out_mv.join("data.bin")).unwrap(), fs::read(&f2).unwrap());

    // Remove part2 -> MUST classify as MissingVolume!
    fs::remove_file(&part2).unwrap();
    let out_mv_missing = tmp.path().join("out_mv_missing");
    let rep_missing = run_extraction(
        &ExtractionRequest::new(&part1, DestinationMode::SelectedFolder(out_mv_missing)),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(!rep_missing.is_clean());
    assert_eq!(
        rep_missing.entries[0].error_category,
        Some(ErrorCategory::MissingVolume)
    );
}

#[test]
fn iso9660_and_arj_extraction_and_integrity() {
    let tmp = tempdir().unwrap();

    // 1. Build a real ISO 9660 image with hadris-iso and extract it via NOVA engine!
    {
        use hadris_fs::{Content, Node, Tree};
        use hadris_iso::{IsoOptions, plan, sync::write};
        use hadris_storage::{BlockSize, MemDevice};

        let mut tree = Tree::new();
        tree.insert("docs/readme.txt", Node::file(Content::bytes("NOVA ISO 9660 Test")))
            .unwrap();
        let opts = IsoOptions::default();
        let size = plan(&tree, &opts).unwrap().size();
        let mut dev = MemDevice::new(vec![0u8; size as usize], BlockSize::new(2048).unwrap());
        write(&mut dev, &tree, &opts).unwrap();
        let iso_path = tmp.path().join("disc.iso");
        fs::write(&iso_path, dev.into_inner()).unwrap();

        let (meta, entries) = inspect_archive(&iso_path, None).unwrap();
        assert_eq!(meta.format, ArchiveFormat::Iso);
        assert!(!entries.is_empty());

        let iso_out = tmp.path().join("iso_out");
        let rep = run_extraction(
            &ExtractionRequest::new(&iso_path, DestinationMode::SelectedFolder(iso_out.clone())),
            &OperationCallbacks::default(),
            &OperationControl::default(),
        )
        .unwrap();
        assert!(rep.is_clean(), "ISO extract failed: {:?}", rep.entries);
    }

    // 2. ARJ valid + corrupted CRC detection
    let arj_path = tmp.path().join("sample.arj");
    let mut arj_bytes = build_stored_arj_for_tests(&[("note.txt", b"Hello from ARJ!")]);
    fs::write(&arj_path, &arj_bytes).unwrap();
    let arj_out = tmp.path().join("arj_out");
    let rep = run_extraction(
        &ExtractionRequest::new(&arj_path, DestinationMode::SelectedFolder(arj_out.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep.is_clean());
    assert_eq!(fs::read(arj_out.join("note.txt")).unwrap(), b"Hello from ARJ!");

    // Corrupt ARJ payload byte -> must report CrcMismatch!
    let pos = arj_bytes
        .windows(b"Hello from ARJ!".len())
        .position(|w| w == b"Hello from ARJ!")
        .unwrap();
    arj_bytes[pos] ^= 0xFF;
    let corrupt_arj = tmp.path().join("corrupt.arj");
    fs::write(&corrupt_arj, &arj_bytes).unwrap();
    let rep_bad = test_archive(
        &corrupt_arj,
        None,
        SecurityLimits::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert_eq!(rep_bad.corrupted_count, 1);
    assert_eq!(rep_bad.entries[0].status, EntryIntegrityStatus::CrcMismatch);
}

#[test]
fn overwrite_policies_selected_extraction_and_atomic_writes() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("keep")).unwrap();
    fs::create_dir_all(src.join("skip_me")).unwrap();
    fs::write(src.join("keep/a.txt"), b"NEW_A").unwrap();
    fs::write(src.join("skip_me/b.txt"), b"NEW_B").unwrap();

    let zip_path = tmp.path().join("select.zip");
    let c_req = CompressionRequest::new(vec![src], &zip_path, ArchiveFormat::Zip);
    create_archive(&c_req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();

    let dest = tmp.path().join("dest");
    fs::create_dir_all(dest.join("src/keep")).unwrap();
    fs::write(dest.join("src/keep/a.txt"), b"OLD_A").unwrap();

    // 1. Selected folder + Skip existing
    let mut e_req = ExtractionRequest::new(&zip_path, DestinationMode::SelectedFolder(dest.clone()));
    e_req.selected_entries = Some(HashSet::from(["src/keep".to_string()]));
    e_req.overwrite_policy = OverwritePolicy::Skip;
    let rep_skip = run_extraction(&e_req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();
    assert_eq!(rep_skip.skipped_count, 1);
    assert_eq!(fs::read(dest.join("src/keep/a.txt")).unwrap(), b"OLD_A");
    assert!(!dest.join("src/skip_me/b.txt").exists());

    // 2. Rename policy creates `a (1).txt`
    e_req.overwrite_policy = OverwritePolicy::Rename;
    e_req.atomic_writes = true;
    let rep_ren = run_extraction(&e_req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();
    assert!(rep_ren.is_clean());
    assert_eq!(fs::read(dest.join("src/keep/a (1).txt")).unwrap(), b"NEW_A");

    // 3. Ask policy with callback returning Overwrite
    e_req.overwrite_policy = OverwritePolicy::Ask;
    let ask_cbs = OperationCallbacks {
        on_conflict: Some(Arc::new(|_, _| ConflictResolution::Overwrite)),
        ..Default::default()
    };
    let rep_ask = run_extraction(&e_req, &ask_cbs, &OperationControl::default()).unwrap();
    assert!(rep_ask.is_clean());
    assert_eq!(fs::read(dest.join("src/keep/a.txt")).unwrap(), b"NEW_A");
}

#[test]
fn cancellation_and_no_overwrite_archive_guard() {
    let tmp = tempdir().unwrap();
    let f = tmp.path().join("big.bin");
    fs::write(&f, vec![0x42u8; 2 * 1024 * 1024]).unwrap();

    let zip_path = tmp.path().join("existing.zip");
    let mut req = CompressionRequest::new(vec![f.clone()], &zip_path, ArchiveFormat::Zip);
    create_archive(&req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();

    // Re-creating without allow_overwrite MUST fail cleanly.
    let err = create_archive(&req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap_err();
    assert_eq!(err.category(), ErrorCategory::FileAlreadyExists);

    // Pre-cancelled operation must stop cleanly without leaving partial output!
    req.output_path = tmp.path().join("cancelled.zip");
    let ctrl = OperationControl::default();
    ctrl.cancel();
    let err_cancel = create_archive(&req, &OperationCallbacks::default(), &ctrl).unwrap_err();
    assert_eq!(err_cancel.category(), ErrorCategory::Cancelled);
    assert!(!req.output_path.exists());
}

#[test]
fn truncated_archive_and_damaged_header_classification() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("payload.txt");
    fs::write(&src, b"Some compressible content ".repeat(500)).unwrap();
    let zip_path = tmp.path().join("valid.zip");
    let mut req = CompressionRequest::new(vec![src], &zip_path, ArchiveFormat::Zip);
    req.method = CompressionMethodChoice::Deflate;
    create_archive(&req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();

    // Truncate half the ZIP file -> DamagedHeader or TruncatedArchive
    let bytes = fs::read(&zip_path).unwrap();
    let trunc_path = tmp.path().join("truncated.zip");
    fs::write(&trunc_path, &bytes[..bytes.len() / 2]).unwrap();
    let err = inspect_archive(&trunc_path, None).unwrap_err();
    assert!(matches!(
        err.category(),
        ErrorCategory::DamagedHeader
            | ErrorCategory::TruncatedArchive
            | ErrorCategory::InvalidArchiveStructure
    ));

    // Random garbage with .zip extension -> fails cleanly
    let bad_path = tmp.path().join("garbage.zip");
    let mut f = File::create(&bad_path).unwrap();
    f.write_all(b"NOT_A_VALID_ARCHIVE_AT_ALL_000000").unwrap();
    assert!(inspect_archive(&bad_path, None).is_err());
}

/// Construct a minimal valid LZH level-0 `-lh0-` archive for real end-to-end LZH & CRC16 testing.
fn build_lh0_lzh_for_tests(filename: &str, payload: &[u8]) -> Vec<u8> {
    let crc16 = {
        let val = nova_integrity::compute_checksum_bytes(
            nova_integrity::ChecksumAlgorithm::Crc16Arc,
            payload,
        );
        u16::from_str_radix(&val.hex, 16).unwrap()
    };
    let name_bytes = filename.as_bytes();
    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"-lh0-"); // method (5)
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // compressed size (4)
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // original size (4)
    hdr.extend_from_slice(&0u32.to_le_bytes()); // DOS timestamp (4)
    hdr.push(0x20); // file attribute (1)
    hdr.push(0x00); // header level 0 (1)
    hdr.push(name_bytes.len() as u8); // filename length (1)
    hdr.extend_from_slice(name_bytes);
    hdr.extend_from_slice(&crc16.to_le_bytes()); // CRC16 (2)

    let hdr_sum: u8 = hdr.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    let mut out = Vec::new();
    out.push(hdr.len() as u8);
    out.push(hdr_sum);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out.push(0x00); // end of archive
    out
}

#[test]
fn lzh_extraction_and_crc16_verification_and_long_paths_and_split_7z() {
    let tmp = tempdir().unwrap();

    // 1. LZH valid + corrupted CRC16 test
    let lzh_path = tmp.path().join("retro.lzh");
    let payload = b"NOVA Archive LZH CRC16 streaming verification!";
    let mut lzh_bytes = build_lh0_lzh_for_tests("hello.txt", payload);
    fs::write(&lzh_path, &lzh_bytes).unwrap();

    let (meta, entries) = inspect_archive(&lzh_path, None).unwrap();
    assert_eq!(meta.format, ArchiveFormat::Lzh);
    assert_eq!(entries.len(), 1);

    let lzh_out = tmp.path().join("lzh_out");
    let rep = run_extraction(
        &ExtractionRequest::new(&lzh_path, DestinationMode::SelectedFolder(lzh_out.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(rep.is_clean(), "LZH extraction failed: {:?}", rep.entries);
    assert_eq!(fs::read(lzh_out.join("hello.txt")).unwrap(), payload);

    // Corrupt a payload byte -> must report CrcMismatch (CRC16-ARC)
    let pos = lzh_bytes.windows(payload.len()).position(|w| w == payload).unwrap();
    lzh_bytes[pos + 5] ^= 0xFF;
    let bad_lzh = tmp.path().join("corrupt.lzh");
    fs::write(&bad_lzh, &lzh_bytes).unwrap();
    let bad_rep = test_archive(
        &bad_lzh,
        None,
        SecurityLimits::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert_eq!(bad_rep.corrupted_count, 1);
    assert_eq!(bad_rep.entries[0].status, EntryIntegrityStatus::CrcMismatch);

    // 2. Multi-volume 7Z creation (split at 64 KiB)
    let big = tmp.path().join("split_src.bin");
    let mut rng: u64 = 0x55AA_1234_9876_FEDC;
    let random_data: Vec<u8> = (0..180_000)
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (rng >> 32) as u8
        })
        .collect();
    fs::write(&big, &random_data).unwrap();
    let split_7z = tmp.path().join("split_test.7z");
    let mut sreq = CompressionRequest::new(vec![big], &split_7z, ArchiveFormat::SevenZ);
    sreq.level = CompressionLevel::Store;
    sreq.split_volume_bytes = Some(64 * 1024);
    let sres = create_archive(&sreq, &OperationCallbacks::default(), &OperationControl::default())
        .expect("multi-volume 7z create");
    assert!(sres.output_paths.len() >= 2, "expected multiple 7z volumes");

    let mv_7z_out = tmp.path().join("mv_7z_out");
    let mv_rep = run_extraction(
        &ExtractionRequest::new(
            &sres.output_paths[0],
            DestinationMode::SelectedFolder(mv_7z_out.clone()),
        ),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .expect("multi-volume 7z extract");
    assert!(mv_rep.is_clean(), "multi-volume 7z extract failed: {:?}", mv_rep.entries);
    assert_eq!(fs::read(mv_7z_out.join("split_src.bin")).unwrap(), random_data);

    // 3. Windows long path (>260 chars total path length) extraction via \\?\ support!
    let deep_zip = tmp.path().join("longpath.zip");
    let long_rel = format!(
        "{}/{}/{}/deep_long_filename_test.txt",
        "segment_alpha_".repeat(5),
        "segment_beta__".repeat(5),
        "segment_gamma_".repeat(5),
    );
    {
        let f = File::create(&deep_zip).unwrap();
        let mut w = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file(&long_rel, opts).unwrap();
        w.write_all(b"Long path > 260 chars verified!").unwrap();
        w.finish().unwrap();
    }
    let long_out = tmp.path().join("long_out");
    let long_rep = run_extraction(
        &ExtractionRequest::new(&deep_zip, DestinationMode::SelectedFolder(long_out.clone())),
        &OperationCallbacks::default(),
        &OperationControl::default(),
    )
    .unwrap();
    assert!(long_rep.is_clean(), "long path extraction failed: {:?}", long_rep.entries);
    let expected_file = nova_platform::to_extended_length_path(&long_out.join(&long_rel));
    assert!(expected_file.to_string_lossy().len() > 260);
    assert_eq!(fs::read(&expected_file).unwrap(), b"Long path > 260 chars verified!");
}

#[test]
fn direct_stream_entry_to_writer_works_across_zip_7z_and_tar_zst() {
    use nova_engine::EngineRegistry;
    use std::sync::{Arc, Mutex};

    struct SharedVecWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedVecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let tmp = tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(src_dir.join("nested")).unwrap();
    let content_a = b"First file content - NOVA direct drag-out!\n".repeat(250);
    let content_b = "ملف عربي داخل مجلد فرعي للسحب المباشر\n".repeat(200).into_bytes();
    fs::write(src_dir.join("first.txt"), &content_a).unwrap();
    fs::write(src_dir.join("nested/عربي.txt"), &content_b).unwrap();

    for (ext, fmt) in [
        ("zip", ArchiveFormat::Zip),
        ("7z", ArchiveFormat::SevenZ),
        ("tar.zst", ArchiveFormat::TarZst),
    ] {
        let arc_path = tmp.path().join(format!("drag_multi.{ext}"));
        let req = CompressionRequest::new(vec![src_dir.clone()], &arc_path, fmt);
        create_archive(&req, &OperationCallbacks::default(), &OperationControl::default())
            .unwrap_or_else(|e| panic!("failed creating {ext}: {e}"));

        let (_meta, entries) = inspect_archive(&arc_path, None).unwrap();
        let target_entry = entries
            .iter()
            .find(|e| e.path.ends_with("عربي.txt"))
            .expect("Arabic nested entry present");

        let sink_buf = Arc::new(Mutex::new(Vec::new()));
        let rep = EngineRegistry::stream_entry_to_writer(
            &arc_path,
            &target_entry.path,
            None,
            SecurityLimits::default(),
            Box::new(SharedVecWriter(Arc::clone(&sink_buf))),
            &OperationControl::default(),
        )
        .unwrap_or_else(|e| panic!("stream_entry_to_writer failed for {ext}: {e}"));

        assert!(rep.is_clean(), "expected clean report for {ext}: {:?}", rep.entries);
        assert_eq!(*sink_buf.lock().unwrap(), content_b, "streamed content mismatch for {ext}");
    }
}
