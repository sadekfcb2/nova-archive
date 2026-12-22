use nova_core::{NovaError, NovaResult, SecurityLimits};
use std::path::{Component, Path, PathBuf};

/// Windows reserved device filenames (case-insensitive, with or without extension).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Unicode BiDi override / isolate characters commonly abused to spoof file extensions.
const BIDI_SPOOF_CHARS: &[char] = &[
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
    '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}',
];

/// Executable / script extensions that warrant a security warning if masked with double extensions.
const DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe", "scr", "pif", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "msi", "msp", "cpl", "dll", "lnk", "reg",
];

#[derive(Debug, Clone)]
pub struct ValidatedPath {
    /// Clean normalized relative path guaranteed safe to join onto `dest_root`.
    pub relative: PathBuf,
    /// Full destination path guaranteed to reside strictly within `dest_root`.
    pub full_destination: PathBuf,
    /// Optional non-fatal security warning (e.g. suspicious double extension).
    pub warning: Option<String>,
}

/// Validate an untrusted archive entry path against ZIP Slip, path traversal, absolute paths,
/// Windows drive/UNC/device/ADS attacks, BiDi spoofing, control characters, and nesting limits.
pub fn validate_archive_entry_path(
    dest_root: &Path,
    raw_entry_path: &str,
    limits: &SecurityLimits,
) -> NovaResult<ValidatedPath> {
    if raw_entry_path.is_empty() {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Empty archive entry path".to_string(),
        });
    }

    // Reject NUL bytes and ASCII control chars.
    if raw_entry_path.bytes().any(|b| b < 0x20) {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Archive path contains NUL or control characters".to_string(),
        });
    }

    // Reject Unicode BiDi spoofing characters (e.g. U+202E RLO).
    if raw_entry_path.chars().any(|c| BIDI_SPOOF_CHARS.contains(&c)) {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Archive path contains Unicode bidirectional spoofing control character"
                .to_string(),
        });
    }

    // Reject UNC paths, extended prefixes, or root-anchored paths immediately.
    if raw_entry_path.starts_with('/')
        || raw_entry_path.starts_with('\\')
        || raw_entry_path.starts_with(r"\\")
        || raw_entry_path.starts_with("//")
    {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Absolute or UNC path is not permitted inside archive".to_string(),
        });
    }

    // Reject Windows drive prefix (`C:\...`, `C:/...`, or drive-relative `C:file.txt`).
    let bytes = raw_entry_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Windows drive-prefixed path is not permitted inside archive".to_string(),
        });
    }

    // Normalize separators to split cleanly into components.
    let mut clean_components: Vec<&str> = Vec::new();
    for segment in raw_entry_path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: "Parent directory traversal ('..') detected (ZIP Slip blocked)".to_string(),
            });
        }

        // Reject NTFS Alternate Data Streams (`file.txt:stream`) and any colon.
        if segment.contains(':') {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: format!("NTFS stream or drive colon rejected in segment '{segment}'"),
            });
        }

        // Reject characters invalid in Windows filenames.
        if segment
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: format!("Invalid Windows filename character in segment '{segment}'"),
            });
        }

        // Reject Windows trailing dots or spaces (which silently alias names on Win32).
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: format!(
                    "Trailing dot or space in Windows path segment '{segment}' is unsafe"
                ),
            });
        }

        // Reject Windows reserved device names (`NUL`, `CON.txt`, `COM1`, etc.).
        let stem = segment.split('.').next().unwrap_or(segment);
        let stem_upper = stem.to_ascii_uppercase();
        if WINDOWS_RESERVED_NAMES.contains(&stem_upper.as_str()) {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: format!("Windows reserved device name '{segment}' rejected"),
            });
        }

        clean_components.push(segment);
    }

    if clean_components.is_empty() {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Archive path resolved to empty destination".to_string(),
        });
    }

    if clean_components.len() > limits.max_nesting_depth {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: format!(
                "Directory nesting depth {} exceeds security limit {}",
                clean_components.len(),
                limits.max_nesting_depth
            ),
        });
    }

    let mut relative = PathBuf::new();
    for seg in &clean_components {
        relative.push(seg);
    }

    // Double-check Rust's Path::components() to guarantee exclusively Normal components.
    for comp in relative.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(NovaError::SecurityViolation {
                entry: raw_entry_path.to_string(),
                reason: "Normalized path contained non-normal path component".to_string(),
            });
        }
    }

    let normalized_root = normalize_lexical(dest_root);
    let full_destination = normalized_root.join(&relative);

    if !full_destination.starts_with(&normalized_root) {
        return Err(NovaError::SecurityViolation {
            entry: raw_entry_path.to_string(),
            reason: "Resolved destination escapes extraction root directory".to_string(),
        });
    }

    // If any intermediate parent already exists on disk, ensure it is not a symlink escaping dest_root!
    verify_no_symlink_escape(&normalized_root, &relative, raw_entry_path)?;

    let warning = if limits.warn_suspicious_names {
        check_suspicious_filename(&clean_components)
    } else {
        None
    };

    Ok(ValidatedPath {
        relative,
        full_destination,
        warning,
    })
}

fn verify_no_symlink_escape(root: &Path, rel: &Path, raw_entry: &str) -> NovaResult<()> {
    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        cursor.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
            if meta.file_type().is_symlink() {
                return Err(NovaError::SecurityViolation {
                    entry: raw_entry.to_string(),
                    reason: format!(
                        "Destination traverses existing symbolic link at '{}'",
                        cursor.display()
                    ),
                });
            }
        } else {
            break;
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn check_suspicious_filename(components: &[&str]) -> Option<String> {
    let file_name = components.last()?;
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() >= 3 {
        let last = parts.last()?.to_ascii_lowercase();
        let prev = parts[parts.len() - 2].to_ascii_lowercase();
        let doc_like = matches!(
            prev.as_str(),
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "txt" | "jpg" | "png" | "mp4" | "mp3"
        );
        if doc_like && DANGEROUS_EXTENSIONS.contains(&last.as_str()) {
            return Some(format!(
                "Suspicious disguised executable filename '{file_name}'"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn accepts_normal_and_unicode_arabic_paths() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits::default();
        let v = validate_archive_entry_path(tmp.path(), "مجلد/ملف_عربي/report.pdf", &limits)
            .expect("valid Arabic path should pass");
        assert!(v.full_destination.starts_with(tmp.path()));
        assert!(v.warning.is_none());
    }

    #[test]
    fn blocks_zip_slip_traversal_variants() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits::default();
        for evil in [
            "../evil.txt",
            "a/../../evil.txt",
            r"..\evil.txt",
            r"sub\..\..\evil.txt",
            "/etc/passwd",
            r"\Windows\System32\cmd.exe",
            r"C:\Windows\win.ini",
            "C:relative_drive.txt",
            r"\\attacker\share\payload.dll",
            "//attacker/share/payload.dll",
            "folder/CON.txt",
            "folder/nul",
            "safe.txt:evil_ads.exe",
            "hello\u{202E}fdp.exe",
            "bad\0null.txt",
            "trailing_dot.",
            "trailing_space ",
        ] {
            let err = validate_archive_entry_path(tmp.path(), evil, &limits)
                .expect_err(&format!("expected '{evil}' to be rejected"));
            assert_eq!(err.category(), nova_core::ErrorCategory::SecurityViolation);
        }
    }

    #[test]
    fn blocks_excessive_nesting_depth() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits {
            max_nesting_depth: 4,
            ..Default::default()
        };
        let err = validate_archive_entry_path(tmp.path(), "a/b/c/d/e.txt", &limits).unwrap_err();
        assert_eq!(err.category(), nova_core::ErrorCategory::SecurityViolation);
    }

    #[test]
    fn flags_double_extension_warning() {
        let tmp = tempdir().unwrap();
        let limits = SecurityLimits::default();
        let v = validate_archive_entry_path(tmp.path(), "docs/invoice.pdf.exe", &limits).unwrap();
        assert!(v.warning.is_some());
    }
}
