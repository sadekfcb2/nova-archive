use nova_core::{ArchiveFormat, SupportLevel};
use nova_formats::{all_capabilities, detect_by_extension, detect_by_magic_bytes, format_capability};
use std::path::Path;

#[test]
fn verifies_honest_capability_matrix_rules() {
    // RAR & RAR5 must NEVER claim write support
    assert!(!format_capability(ArchiveFormat::Rar).can_write);
    assert!(!format_capability(ArchiveFormat::Rar5).can_write);
    assert_eq!(
        format_capability(ArchiveFormat::Rar5).support_level,
        SupportLevel::ExtractionOnly
    );

    // WIM must be honestly Unsupported
    let wim = format_capability(ArchiveFormat::Wim);
    assert_eq!(wim.support_level, SupportLevel::Unsupported);
    assert!(!wim.can_read && !wim.can_write);

    // Every ArchiveFormat variant must be present in all_capabilities()
    assert_eq!(all_capabilities().len(), ArchiveFormat::all().len());
}

#[test]
fn verifies_magic_and_compound_extension_detection() {
    assert_eq!(detect_by_extension(Path::new("a.tar.gz")), Some(ArchiveFormat::TarGz));
    assert_eq!(detect_by_extension(Path::new("a.tgz")), Some(ArchiveFormat::TarGz));
    assert_eq!(detect_by_extension(Path::new("a.tar.bz2")), Some(ArchiveFormat::TarBz2));
    assert_eq!(detect_by_extension(Path::new("a.tar.xz")), Some(ArchiveFormat::TarXz));
    assert_eq!(detect_by_extension(Path::new("a.tar.zst")), Some(ArchiveFormat::TarZst));
    assert_eq!(detect_by_extension(Path::new("a.7z.001")), Some(ArchiveFormat::SevenZ));

    assert_eq!(
        detect_by_magic_bytes(&[0x50, 0x4B, 0x03, 0x04], None),
        Some(ArchiveFormat::Zip)
    );
    assert_eq!(
        detect_by_magic_bytes(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], None),
        Some(ArchiveFormat::SevenZ)
    );
    assert_eq!(
        detect_by_magic_bytes(b"Rar!\x1A\x07\x01\x00", None),
        Some(ArchiveFormat::Rar5)
    );
    assert_eq!(
        detect_by_magic_bytes(b"Rar!\x1A\x07\x00", None),
        Some(ArchiveFormat::Rar)
    );
    assert_eq!(
        detect_by_magic_bytes(b"MSCF\x00\x00", None),
        Some(ArchiveFormat::Cab)
    );
    assert_eq!(
        detect_by_magic_bytes(&[0x60, 0xEA, 0x1E, 0x00], None),
        Some(ArchiveFormat::Arj)
    );
    assert_eq!(
        detect_by_magic_bytes(b"\x1c\x00-lh5-\x00", None),
        Some(ArchiveFormat::Lzh)
    );
    assert_eq!(
        detect_by_magic_bytes(b"07070200000001", None),
        Some(ArchiveFormat::Cpio)
    );
}
