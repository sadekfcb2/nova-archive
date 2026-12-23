//! Safe Built-in File Preview & Controlled External Open for Archive Entries.
//!
//! Security guarantees (Master Prompt Section 10 & 11):
//! - Text, code, and images stream directly into bounded RAM (zero temp files!) with full
//!   `nova-security` path/bomb guards and inline CRC/checksum verification.
//! - Executables, scripts, shortcuts, HTML/HTA, and macro-enabled Office formats are STRICTLY
//!   blocked from ever being auto-launched from an archive; double-clicking them opens the
//!   safe built-in Hex/Security Inspector with an explicit "Extract to Folder..." action.
//! - Safe non-executable viewer formats (PDF, DOCX, XLSX, MP4, MP3, etc.) and nested archives
//!   stream with CRC verification into an isolated per-process preview folder cleaned up on exit.

use nova_core::{Language, NovaError, NovaResult, SecretPassword, SecurityLimits, format_bytes};
use nova_engine::{EngineRegistry, OperationControl};
use nova_platform::open_with_default_app;
use nova_security::validate_archive_entry_path;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_TEXT_PREVIEW_BYTES: usize = 2 * 1024 * 1024; // 2 MiB bounded RAM text preview
const MAX_IMAGE_PREVIEW_BYTES: usize = 16 * 1024 * 1024; // 16 MiB bounded RAM image preview
const MAX_HEX_PREVIEW_BYTES: usize = 16 * 1024; // 16 KiB hex inspection sample

static PREVIEW_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryOpenKind {
    /// Safe text/code/config previewed directly in memory inside NOVA's Built-in Viewer.
    TextPreview,
    /// Safe raster image (PNG/JPEG/GIF/WebP) decoded in memory inside NOVA's Built-in Viewer.
    ImagePreview,
    /// Nested archive (.zip/.7z/.rar/.tar.*) extracted cleanly to session preview cache & opened in NOVA.
    NestedArchive,
    /// Safe read-only document or media (.pdf/.docx/.mp4/.mp3/...) verified & opened in default viewer.
    SafeExternalViewer,
    /// Executable, script, shortcut, macro-enabled doc, or unknown binary -> NEVER auto-launched!
    BlockedExecutableOrBinary,
}

pub fn classify_entry_open_kind(entry_path: &str) -> EntryOpenKind {
    let lower = entry_path.to_ascii_lowercase();

    // 1. Nested archive check (including compound .tar.*)
    const ARCHIVE_EXTS: &[&str] = &[
        ".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst", ".gz", ".bz2", ".xz", ".zst", ".lzma", ".cab", ".iso", ".lzh",
        ".lha", ".arj", ".cpio",
    ];
    if ARCHIVE_EXTS.iter().any(|e| lower.ends_with(e)) {
        return EntryOpenKind::NestedArchive;
    }

    let ext = Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    // 2. Explicit executable / script / active-content blocklist (Section 10: NEVER auto-launch!)
    if is_dangerous_executable_ext(ext) {
        // Note: source scripts like .py/.js/.ps1/.bat/.sh are SAFE to read as plain text inside
        // NOVA's Built-in Text Viewer, while strictly disabling "Open Externally" on them!
        if is_readable_script_or_code_ext(ext) {
            return EntryOpenKind::TextPreview;
        }
        return EntryOpenKind::BlockedExecutableOrBinary;
    }

    // 3. Built-in Image Preview (decoded cleanly in memory via `image`)
    if matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp") {
        return EntryOpenKind::ImagePreview;
    }

    // 4. Built-in Text / Code / Config Preview (zero temp files)
    if is_safe_text_ext(ext) || is_extensionless_readme(&lower) {
        return EntryOpenKind::TextPreview;
    }

    // 5. Safe non-executable viewer documents & media (NO macro-enabled .docm/.xlsm/.pptm!)
    if is_safe_external_document_or_media_ext(ext) {
        return EntryOpenKind::SafeExternalViewer;
    }

    EntryOpenKind::BlockedExecutableOrBinary
}

pub fn is_dangerous_executable_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe"
            | "msi"
            | "msp"
            | "mst"
            | "com"
            | "scr"
            | "pif"
            | "cpl"
            | "bat"
            | "cmd"
            | "ps1"
            | "psm1"
            | "psd1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "jar"
            | "jnlp"
            | "lnk"
            | "url"
            | "reg"
            | "inf"
            | "msc"
            | "chm"
            | "dll"
            | "ocx"
            | "sys"
            | "drv"
            | "application"
            | "appref-ms"
            | "gadget"
            | "docm"
            | "xlsm"
            | "pptm"
            | "dotm"
            | "xltm"
            | "potm"
            | "ppam"
            | "xlam"
            | "slk"
            | "iqy"
            | "py"
            | "pyw"
            | "rb"
            | "pl"
            | "sh"
            | "bash"
            | "zsh"
            | "html"
            | "htm"
            | "mht"
            | "mhtml"
            | "svg"
    )
}

fn is_readable_script_or_code_ext(ext: &str) -> bool {
    matches!(
        ext,
        "bat" | "cmd" | "ps1" | "psm1" | "psd1" | "vbs" | "js" | "py" | "rb" | "pl" | "sh"
            | "bash" | "zsh" | "reg" | "inf" | "html" | "htm" | "svg"
    )
}

fn is_safe_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt" | "md" | "markdown" | "rst" | "log" | "json" | "toml" | "yaml" | "yml" | "xml"
            | "ini" | "cfg" | "conf" | "env" | "csv" | "tsv" | "rs" | "c" | "h" | "cpp" | "hpp"
            | "cc" | "cs" | "go" | "java" | "kt" | "swift" | "ts" | "tsx" | "jsx" | "css" | "scss"
            | "sql" | "slint" | "iss" | "wxs" | "def" | "gitignore" | "gitattributes" | "nfo"
            | "diz" | "license" | "properties" | "cmake" | "makefile"
    )
}

fn is_extensionless_readme(lower_path: &str) -> bool {
    let fname = lower_path.rsplit(['/', '\\']).next().unwrap_or(lower_path);
    matches!(
        fname,
        "readme" | "license" | "notice" | "authors" | "changelog" | "makefile" | "dockerfile"
    )
}

fn is_safe_external_document_or_media_ext(ext: &str) -> bool {
    matches!(
        ext,
        "pdf" | "docx" | "xlsx" | "pptx" | "doc" | "xls" | "ppt" | "rtf" | "odt" | "ods" | "odp"
            | "epub" | "bmp" | "ico" | "tif" | "tiff" | "mp3" | "wav" | "flac" | "ogg" | "m4a"
            | "aac" | "wma" | "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "m4v"
    )
}

/// Returns whether a file extension is allowed to be opened with Windows' default external viewer.
/// Strictly returns `false` for all executables, scripts, active web content, and macro documents!
pub fn can_open_externally(entry_path: &str) -> bool {
    let ext = Path::new(entry_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if is_dangerous_executable_ext(&ext) {
        return false;
    }
    is_safe_text_ext(&ext)
        || matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp")
        || is_safe_external_document_or_media_ext(&ext)
}

/// Bounded in-memory writer that stops safely once `limit` bytes are buffered (while letting
/// `EngineRegistry::stream_entry_to_writer` finish reading & CRC-verifying the full entry!).
struct BoundedCaptureWriter {
    buf: Arc<Mutex<Vec<u8>>>,
    limit: usize,
    total_seen: Arc<Mutex<u64>>,
    truncated: Arc<Mutex<bool>>,
}

impl Write for BoundedCaptureWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        *self.total_seen.lock().unwrap() += data.len() as u64;
        let mut guard = self.buf.lock().unwrap();
        if guard.len() < self.limit {
            let take = (self.limit - guard.len()).min(data.len());
            guard.extend_from_slice(&data[..take]);
            if take < data.len() {
                *self.truncated.lock().unwrap() = true;
            }
        } else {
            *self.truncated.lock().unwrap() = true;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub enum LoadedPreview {
    Text {
        title: String,
        meta_line: String,
        crc_badge: String,
        content: String,
        can_open_ext: bool,
        security_notice: String,
    },
    Image {
        title: String,
        meta_line: String,
        crc_badge: String,
        rgba: Vec<u8>,
        width: u32,
        height: u32,
        can_open_ext: bool,
    },
    BinaryInspector {
        title: String,
        meta_line: String,
        crc_badge: String,
        hex_dump: String,
        security_notice: String,
    },
    OpenedNestedArchive(PathBuf),
    OpenedExternal(String),
}

/// Session-scoped preview temp folder (automatically cleaned up when NOVA Archive closes).
pub fn session_preview_dir() -> PathBuf {
    std::env::temp_dir().join(format!("nova-archive-preview-{}", std::process::id()))
}

pub fn cleanup_session_preview_dir() {
    let dir = session_preview_dir();
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Stream, verify CRC/security, and open or preview a single archive entry safely.
pub fn open_or_preview_archive_entry(
    archive_path: &Path,
    entry_path: &str,
    declared_size: u64,
    password: Option<SecretPassword>,
    limits: SecurityLimits,
    lang: Language,
) -> NovaResult<LoadedPreview> {
    let kind = classify_entry_open_kind(entry_path);
    let file_name = entry_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(entry_path)
        .to_string();

    match kind {
        EntryOpenKind::NestedArchive => {
            let extracted = extract_verified_to_session_cache(
                archive_path,
                entry_path,
                password,
                limits,
                false,
            )?;
            Ok(LoadedPreview::OpenedNestedArchive(extracted))
        }
        EntryOpenKind::SafeExternalViewer => {
            let extracted = extract_verified_to_session_cache(
                archive_path,
                entry_path,
                password,
                limits,
                true,
            )?;
            open_with_default_app(&extracted)?;
            Ok(LoadedPreview::OpenedExternal(file_name))
        }
        EntryOpenKind::ImagePreview if declared_size <= MAX_IMAGE_PREVIEW_BYTES as u64 => {
            let (bytes, total, truncated, crc_badge) = stream_verified_bytes(
                archive_path,
                entry_path,
                password,
                limits,
                MAX_IMAGE_PREVIEW_BYTES,
                lang,
            )?;
            if !truncated {
                if let Ok(dyn_img) = image::load_from_memory(&bytes) {
                    let rgba_img = dyn_img.to_rgba8();
                    let (w, h) = rgba_img.dimensions();
                    let meta_line = format!(
                        "{} • {}×{} px",
                        format_bytes(total, lang),
                        w,
                        h
                    );
                    return Ok(LoadedPreview::Image {
                        title: file_name,
                        meta_line,
                        crc_badge,
                        rgba: rgba_img.into_raw(),
                        width: w,
                        height: h,
                        can_open_ext: can_open_externally(entry_path),
                    });
                }
            }
            // Fallback to hex inspector if image couldn't be decoded or exceeded preview cap
            let hex = format_hex_dump(&bytes[..bytes.len().min(MAX_HEX_PREVIEW_BYTES)], total);
            Ok(LoadedPreview::BinaryInspector {
                title: file_name,
                meta_line: format_bytes(total, lang),
                crc_badge,
                hex_dump: hex,
                security_notice: String::new(),
            })
        }
        EntryOpenKind::TextPreview => {
            let (bytes, total, truncated, crc_badge) = stream_verified_bytes(
                archive_path,
                entry_path,
                password,
                limits,
                MAX_TEXT_PREVIEW_BYTES,
                lang,
            )?;
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if truncated {
                text.push_str(&format!(
                    "\n\n--- [Preview truncated at {} of {} — click 'Extract File...' to save the full file] ---",
                    format_bytes(bytes.len() as u64, lang),
                    format_bytes(total, lang)
                ));
            }
            let allow_ext = can_open_externally(entry_path);
            let security_notice = if !allow_ext {
                match lang {
                    Language::Ar => "حماية الأمان: يُعرض هذا السكربت/الملف النشط كنص للقراءة فقط ولن يتم تشغيله تلقائياً.".into(),
                    Language::En => "Security Guard: This script/active file is displayed as read-only text and will never be auto-executed.".into(),
                }
            } else {
                String::new()
            };
            Ok(LoadedPreview::Text {
                title: file_name,
                meta_line: format_bytes(total, lang),
                crc_badge,
                content: text,
                can_open_ext: allow_ext,
                security_notice,
            })
        }
        EntryOpenKind::ImagePreview | EntryOpenKind::BlockedExecutableOrBinary => {
            let (bytes, total, _truncated, crc_badge) = stream_verified_bytes(
                archive_path,
                entry_path,
                password,
                limits,
                MAX_HEX_PREVIEW_BYTES,
                lang,
            )?;
            let hex = format_hex_dump(&bytes, total);
            let ext = Path::new(entry_path)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let security_notice = if is_dangerous_executable_ext(&ext) {
                match lang {
                    Language::Ar => "حماية NOVA للأمان: لا يُسمح بتشغيل البرامج التنفيذية أو السكربتات مباشرة من داخل الأرشيف. يمكنك استخراج الملف إلى مجلد تختاره وفحصه قبل تشغيله.".into(),
                    Language::En => "NOVA Security Protection: Executables, installers, and scripts are never launched directly from inside an archive. Extract the file to a folder first if you trust its source.".into(),
                }
            } else {
                match lang {
                    Language::Ar => "معاينة ثنائية (Hex) — يمكنك استخراج هذا الملف إلى مجلد عبر زر «استخراج الملف» أدناه.".into(),
                    Language::En => "Binary Hex Preview — use 'Extract File...' below to save this file to a folder.".into(),
                }
            };
            Ok(LoadedPreview::BinaryInspector {
                title: file_name,
                meta_line: format_bytes(total, lang),
                crc_badge,
                hex_dump: hex,
                security_notice,
            })
        }
    }
}

/// Extract a verified single safe non-executable file to the session preview cache and open it externally.
pub fn open_safe_entry_externally(
    archive_path: &Path,
    entry_path: &str,
    password: Option<SecretPassword>,
    limits: SecurityLimits,
) -> NovaResult<()> {
    if !can_open_externally(entry_path) {
        return Err(NovaError::SecurityViolation {
            entry: entry_path.to_string(),
            reason: "Executable or script files cannot be launched directly from an archive."
                .to_string(),
        });
    }
    let extracted =
        extract_verified_to_session_cache(archive_path, entry_path, password, limits, true)?;
    open_with_default_app(&extracted)
}

fn stream_verified_bytes(
    archive_path: &Path,
    entry_path: &str,
    password: Option<SecretPassword>,
    limits: SecurityLimits,
    cap_bytes: usize,
    lang: Language,
) -> NovaResult<(Vec<u8>, u64, bool, String)> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let total_seen = Arc::new(Mutex::new(0u64));
    let truncated = Arc::new(Mutex::new(false));
    let writer = Box::new(BoundedCaptureWriter {
        buf: Arc::clone(&buf),
        limit: cap_bytes,
        total_seen: Arc::clone(&total_seen),
        truncated: Arc::clone(&truncated),
    });

    let ctrl = OperationControl::new(false);
    let report = EngineRegistry::stream_entry_to_writer(
        archive_path,
        entry_path,
        password,
        limits,
        writer,
        &ctrl,
    )?;

    if !report.is_clean() {
        let msg = report
            .entries
            .iter()
            .find_map(|e| e.error_message.clone())
            .unwrap_or_else(|| report.summary_line());
        return Err(NovaError::InvalidChecksum {
            entry: entry_path.to_string(),
            details: msg,
        });
    }

    let crc_badge = report
        .entries
        .first()
        .and_then(|rec| match (&rec.algorithm, &rec.calculated_checksum) {
            (Some(alg), Some(hex)) => Some(format!("{alg} ✓ {hex}")),
            _ => None,
        })
        .unwrap_or_else(|| match lang {
            Language::Ar => "تم التحقق ✓".into(),
            Language::En => "Verified ✓".into(),
        });

    let bytes = buf.lock().unwrap().clone();
    let total = *total_seen.lock().unwrap();
    let was_trunc = *truncated.lock().unwrap();
    Ok((bytes, total, was_trunc, crc_badge))
}

fn extract_verified_to_session_cache(
    archive_path: &Path,
    entry_path: &str,
    password: Option<SecretPassword>,
    limits: SecurityLimits,
    mark_read_only: bool,
) -> NovaResult<PathBuf> {
    let base_dir = session_preview_dir();
    let validated = validate_archive_entry_path(&base_dir, entry_path, &limits)?;
    let safe_file_name = validated
        .relative
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "preview.bin".to_string());

    let seq = PREVIEW_SEQ.fetch_add(1, Ordering::Relaxed);
    let item_dir = base_dir.join(format!("item_{seq}"));
    fs::create_dir_all(&item_dir)
        .map_err(|e| NovaError::from_io_with_path(e, item_dir.display().to_string()))?;
    let target = item_dir.join(safe_file_name);

    let file = File::create(&target)
        .map_err(|e| NovaError::from_io_with_path(e, target.display().to_string()))?;
    let writer: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(128 * 1024, file));

    let ctrl = OperationControl::new(false);
    let report = EngineRegistry::stream_entry_to_writer(
        archive_path,
        entry_path,
        password,
        limits,
        writer,
        &ctrl,
    )?;

    if !report.is_clean() {
        let _ = fs::remove_file(&target);
        let msg = report
            .entries
            .iter()
            .find_map(|e| e.error_message.clone())
            .unwrap_or_else(|| report.summary_line());
        return Err(NovaError::InvalidChecksum {
            entry: entry_path.to_string(),
            details: msg,
        });
    }

    if mark_read_only {
        if let Ok(mut perms) = fs::metadata(&target).map(|m| m.permissions()) {
            perms.set_readonly(true);
            let _ = fs::set_permissions(&target, perms);
        }
    }
    Ok(target)
}

fn format_hex_dump(bytes: &[u8], total_size: u64) -> String {
    let mut out = String::new();
    let show = bytes.len().min(4096);
    for (row_idx, chunk) in bytes[..show].chunks(16).enumerate() {
        let offset = row_idx * 16;
        out.push_str(&format!("{offset:08X}  "));
        for i in 0..16 {
            if i < chunk.len() {
                out.push_str(&format!("{:02X} ", chunk[i]));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    if total_size > show as u64 {
        out.push_str(&format!(
            "\n... showing first {show} bytes of {total_size} bytes total ...\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn classifies_safe_previews_documents_archives_and_blocks_executables() {
        assert_eq!(classify_entry_open_kind("docs/README.md"), EntryOpenKind::TextPreview);
        assert_eq!(classify_entry_open_kind("src/main.rs"), EntryOpenKind::TextPreview);
        assert_eq!(classify_entry_open_kind("photo.PNG"), EntryOpenKind::ImagePreview);
        assert_eq!(classify_entry_open_kind("nested/data.tar.zst"), EntryOpenKind::NestedArchive);
        assert_eq!(classify_entry_open_kind("report.pdf"), EntryOpenKind::SafeExternalViewer);
        assert_eq!(classify_entry_open_kind("setup.exe"), EntryOpenKind::BlockedExecutableOrBinary);
        assert_eq!(classify_entry_open_kind("macro.docm"), EntryOpenKind::BlockedExecutableOrBinary);
        assert_eq!(classify_entry_open_kind("run.ps1"), EntryOpenKind::TextPreview);

        // Scripts & executables MUST NEVER be allowed to launch externally!
        assert!(!can_open_externally("setup.exe"));
        assert!(!can_open_externally("run.ps1"));
        assert!(!can_open_externally("script.bat"));
        assert!(!can_open_externally("macro.xlsm"));
        assert!(!can_open_externally("page.html"));
        // Plain text, images, and safe documents ARE allowed when explicitly requested
        assert!(can_open_externally("notes.txt"));
        assert!(can_open_externally("photo.png"));
        assert!(can_open_externally("report.pdf"));
    }

    #[test]
    fn previews_text_in_memory_and_rejects_corrupted_crc() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("preview_test.zip");
        let text = "Hello NOVA Archive Preview!\nمرحباً بالمعاينة المباشرة الآمنة!\n";

        {
            let f = File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            w.start_file("notes/readme.txt", opts).unwrap();
            w.write_all(text.as_bytes()).unwrap();
            w.finish().unwrap();
        }

        match open_or_preview_archive_entry(
            &zip_path,
            "notes/readme.txt",
            text.len() as u64,
            None,
            SecurityLimits::default(),
            Language::En,
        )
        .unwrap()
        {
            LoadedPreview::Text {
                title,
                content,
                can_open_ext,
                ..
            } => {
                assert_eq!(title, "readme.txt");
                assert_eq!(content, text);
                assert!(can_open_ext);
            }
            _ => panic!("expected Text preview"),
        }

        // Flip a byte inside stored ZIP payload -> MUST reject with CRC error!
        let mut raw = fs::read(&zip_path).unwrap();
        let pos = raw.windows(5).position(|w| w == b"Hello").unwrap();
        raw[pos + 1] ^= 0xFF;
        let bad_zip = tmp.path().join("bad_preview.zip");
        fs::write(&bad_zip, &raw).unwrap();

        let err = open_or_preview_archive_entry(
            &bad_zip,
            "notes/readme.txt",
            text.len() as u64,
            None,
            SecurityLimits::default(),
            Language::En,
        );
        assert!(err.is_err(), "corrupted CRC entry must never preview cleanly");
    }
}
