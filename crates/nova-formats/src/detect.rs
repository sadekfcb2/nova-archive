use nova_core::{ArchiveFormat, NovaError, NovaResult};
use nova_platform::to_extended_length_path;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Detect the archive format using magic signatures first, refined with compound extension logic
/// (e.g., `.tar.gz` / `.tgz` vs standalone `.gz`).
pub fn detect_format(path: &Path) -> NovaResult<ArchiveFormat> {
    let ext_hint = detect_by_extension(path);

    let mut file = File::open(to_extended_length_path(path))
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;

    let mut head = [0u8; 512];
    let n = file.read(&mut head).unwrap_or(0);
    let slice = &head[..n];

    // 1. Magic byte signatures (authoritative where unambiguous)
    if let Some(magic_fmt) = detect_by_magic_bytes(slice, ext_hint) {
        return Ok(magic_fmt);
    }

    // 2. ISO 9660 Primary Volume Descriptor magic "CD001" at byte offset 0x8001 (32769).
    if file.seek(SeekFrom::Start(0x8001)).is_ok() {
        let mut iso_magic = [0u8; 5];
        if file.read_exact(&mut iso_magic).is_ok() && &iso_magic == b"CD001" {
            return Ok(ArchiveFormat::Iso);
        }
    }

    // 3. Fall back to extension hint (e.g., raw `.lzma` which lacks an unambiguous magic header).
    if let Some(fmt) = ext_hint {
        return Ok(fmt);
    }

    Err(NovaError::UnsupportedFormat {
        details: format!(
            "Could not identify a supported archive format for '{}'",
            path.display()
        ),
    })
}

/// Inspect magic bytes in the first <=512 bytes of a file.
pub fn detect_by_magic_bytes(
    head: &[u8],
    ext_hint: Option<ArchiveFormat>,
) -> Option<ArchiveFormat> {
    if head.len() >= 8 && &head[..8] == b"Rar!\x1A\x07\x01\x00" {
        return Some(ArchiveFormat::Rar5);
    }
    if head.len() >= 7 && &head[..7] == b"Rar!\x1A\x07\x00" {
        return Some(ArchiveFormat::Rar);
    }
    // Older RAR 1.4 signature "RE~^"
    if head.len() >= 4 && &head[..4] == b"RE\x7e\x5e" {
        return Some(ArchiveFormat::Rar);
    }
    // 7z: 37 7A BC AF 27 1C
    if head.len() >= 6 && head[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Some(ArchiveFormat::SevenZ);
    }
    // ZIP: PK\x03\x04 (local header), PK\x05\x06 (empty zip), PK\x07\x08 (spanned)
    if head.len() >= 4
        && (head[..4] == [0x50, 0x4B, 0x03, 0x04]
            || head[..4] == [0x50, 0x4B, 0x05, 0x06]
            || head[..4] == [0x50, 0x4B, 0x07, 0x08])
    {
        return Some(ArchiveFormat::Zip);
    }
    // GZIP: 1F 8B
    if head.len() >= 2 && head[..2] == [0x1F, 0x8B] {
        return Some(match ext_hint {
            Some(ArchiveFormat::TarGz) => ArchiveFormat::TarGz,
            _ => ArchiveFormat::Gzip,
        });
    }
    // BZIP2: BZh
    if head.len() >= 3 && &head[..3] == b"BZh" {
        return Some(match ext_hint {
            Some(ArchiveFormat::TarBz2) => ArchiveFormat::TarBz2,
            _ => ArchiveFormat::Bzip2,
        });
    }
    // XZ: FD 37 7A 58 5A 00
    if head.len() >= 6 && head[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Some(match ext_hint {
            Some(ArchiveFormat::TarXz) => ArchiveFormat::TarXz,
            _ => ArchiveFormat::Xz,
        });
    }
    // Zstandard: 28 B5 2F FD
    if head.len() >= 4 && head[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(match ext_hint {
            Some(ArchiveFormat::TarZst) => ArchiveFormat::TarZst,
            _ => ArchiveFormat::Zstd,
        });
    }
    // Microsoft CAB: MSCF
    if head.len() >= 4 && &head[..4] == b"MSCF" {
        return Some(ArchiveFormat::Cab);
    }
    // Microsoft WIM: MSWIM\0\0\0
    if head.len() >= 8 && &head[..8] == b"MSWIM\0\0\0" {
        return Some(ArchiveFormat::Wim);
    }
    // ARJ: 0x60 0xEA
    if head.len() >= 2 && head[..2] == [0x60, 0xEA] {
        return Some(ArchiveFormat::Arj);
    }
    // LZH/LHA: method string at offset 2: "-lh0-".."-lh7-", "-lzs-", "-lz4-", "-lz5-", "-pm0-", "-pm2-"
    if head.len() >= 7
        && head[2] == b'-'
        && head[6] == b'-'
        && (head[3..5] == *b"lh" || head[3..5] == *b"lz" || head[3..5] == *b"pm")
    {
        return Some(ArchiveFormat::Lzh);
    }
    // CPIO ASCII newc / crc / odc: "070701", "070702", "070707"
    if head.len() >= 6
        && (&head[..6] == b"070701" || &head[..6] == b"070702" || &head[..6] == b"070707")
    {
        return Some(ArchiveFormat::Cpio);
    }
    // POSIX TAR: "ustar" at offset 257
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(ArchiveFormat::Tar);
    }
    None
}

/// Detect format purely from filename extension(s), handling compound extensions cleanly.
pub fn detect_by_extension(path: &Path) -> Option<ArchiveFormat> {
    let lower = path.file_name()?.to_string_lossy().to_ascii_lowercase();

    // Compound TAR extensions first!
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Some(ArchiveFormat::TarGz);
    }
    if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
        return Some(ArchiveFormat::TarBz2);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        return Some(ArchiveFormat::TarXz);
    }
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") || lower.ends_with(".tar.zstd") {
        return Some(ArchiveFormat::TarZst);
    }

    // Multi-volume hints (e.g. archive.7z.001, archive.zip.001, archive.part01.rar)
    if lower.contains(".7z.") {
        return Some(ArchiveFormat::SevenZ);
    }
    if lower.contains(".zip.") {
        return Some(ArchiveFormat::Zip);
    }

    let ext = lower.rsplit_once('.')?.1;
    match ext {
        "zip" | "zipx" | "jar" | "apk" | "epub" => Some(ArchiveFormat::Zip),
        "7z" => Some(ArchiveFormat::SevenZ),
        "rar" | "r00" | "r01" => Some(ArchiveFormat::Rar5),
        "tar" => Some(ArchiveFormat::Tar),
        "gz" | "gzip" => Some(ArchiveFormat::Gzip),
        "bz2" | "bzip2" => Some(ArchiveFormat::Bzip2),
        "xz" => Some(ArchiveFormat::Xz),
        "zst" | "zstd" => Some(ArchiveFormat::Zstd),
        "lzma" => Some(ArchiveFormat::Lzma),
        "cab" => Some(ArchiveFormat::Cab),
        "iso" => Some(ArchiveFormat::Iso),
        "wim" | "esd" => Some(ArchiveFormat::Wim),
        "arj" => Some(ArchiveFormat::Arj),
        "lzh" | "lha" => Some(ArchiveFormat::Lzh),
        "cpio" => Some(ArchiveFormat::Cpio),
        _ => None,
    }
}

/// Derive the default inner filename for single-file stream formats (`.gz`, `.bz2`, `.xz`, `.zst`, `.lzma`).
pub fn single_stream_output_name(archive_path: &Path) -> String {
    let stem = archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "extracted.bin".to_string());
    stem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_compound_and_magic_formats() {
        assert_eq!(
            detect_by_extension(Path::new("backup.tar.gz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_by_extension(Path::new("backup.tgz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_by_extension(Path::new("data.tar.zst")),
            Some(ArchiveFormat::TarZst)
        );
        assert_eq!(
            detect_by_magic_bytes(b"Rar!\x1A\x07\x01\x00extra", None),
            Some(ArchiveFormat::Rar5)
        );
        assert_eq!(
            detect_by_magic_bytes(b"Rar!\x1A\x07\x00extra", None),
            Some(ArchiveFormat::Rar)
        );
        assert_eq!(
            detect_by_magic_bytes(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], None),
            Some(ArchiveFormat::SevenZ)
        );
        assert_eq!(
            detect_by_magic_bytes(&[0x1F, 0x8B, 0x08, 0x00], Some(ArchiveFormat::TarGz)),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_by_magic_bytes(&[0x1F, 0x8B, 0x08, 0x00], Some(ArchiveFormat::Gzip)),
            Some(ArchiveFormat::Gzip)
        );
        assert_eq!(
            detect_by_magic_bytes(b"MSWIM\0\0\0rest", None),
            Some(ArchiveFormat::Wim)
        );
    }
}
