use std::path::{Path, PathBuf};

/// Convert an absolute Windows path into an extended-length `\\?\` path when needed
/// to reliably support paths longer than Windows' legacy 260-character MAX_PATH.
#[cfg(windows)]
pub fn to_extended_length_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    if raw.len() < 240 {
        return path.to_path_buf();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        return path.to_path_buf();
    };

    let s = abs.to_string_lossy().replace('/', "\\");
    if let Some(unc) = s.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{s}"))
    }
}

#[cfg(not(windows))]
pub fn to_extended_length_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Query free bytes available to the calling user on the volume containing `path`.
#[cfg(windows)]
pub fn available_disk_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::PCWSTR;

    // Walk up until we find an existing directory to query its volume.
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        if !probe.pop() {
            break;
        }
    }
    if !probe.exists() {
        probe = std::env::current_dir().ok()?;
    }

    let wide: Vec<u16> = probe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_bytes_available: u64 = 0;

    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `free_bytes_available` is a
    // valid mutable pointer to a `u64`.
    let res = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_bytes_available),
            None,
            None,
        )
    };

    if res.is_ok() {
        Some(free_bytes_available)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn available_disk_space(_path: &Path) -> Option<u64> {
    None
}

/// Lower or restore the current worker thread priority for Eco vs Balanced/Max performance modes.
#[cfg(windows)]
pub fn set_worker_thread_eco_mode(eco: bool) {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
    };
    let priority = if eco {
        THREAD_PRIORITY_BELOW_NORMAL
    } else {
        THREAD_PRIORITY_NORMAL
    };
    // SAFETY: `GetCurrentThread()` returns a valid pseudo-handle for the calling thread and
    // `priority` is a documented Win32 priority constant.
    let _ = unsafe { SetThreadPriority(GetCurrentThread(), priority) };
}

#[cfg(not(windows))]
pub fn set_worker_thread_eco_mode(_eco: bool) {}

/// Return standard Windows AppData directory for NOVA Archive settings, SQLite DB, and logs.
pub fn app_data_dir() -> PathBuf {
    if let Some(proj) = directories::ProjectDirs::from("com", "NovaArchive", "NOVA Archive") {
        proj.data_local_dir().to_path_buf()
    } else {
        std::env::temp_dir().join("NOVA-Archive")
    }
}

/// Native Windows file/folder dialog helpers.
pub fn pick_archive_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter(
            "Archives",
            &[
                "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst",
                "tzst", "lzma", "cab", "iso", "lzh", "lha", "arj", "cpio",
            ],
        )
        .add_filter("All Files", &["*"])
        .pick_file()
}

pub fn pick_source_files() -> Option<Vec<PathBuf>> {
    rfd::FileDialog::new().pick_files()
}

pub fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

pub fn pick_save_archive(default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_file_name(default_name)
        .add_filter("ZIP Archive", &["zip"])
        .add_filter("7-Zip Archive", &["7z"])
        .add_filter("TAR.ZST Archive", &["tar.zst"])
        .add_filter("TAR.GZ Archive", &["tar.gz"])
        .add_filter("TAR.XZ Archive", &["tar.xz"])
        .add_filter("TAR Archive", &["tar"])
        .add_filter("CAB Archive", &["cab"])
        .add_filter("CPIO Archive", &["cpio"])
        .save_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::current_process_memory;

    #[test]
    fn windows_memory_and_disk_and_long_path_helpers() {
        let mem = current_process_memory();
        #[cfg(windows)]
        {
            assert!(mem.working_set_bytes > 0);
            assert!(mem.peak_working_set_bytes >= mem.working_set_bytes);

            let cwd = std::env::current_dir().unwrap();
            let free = available_disk_space(&cwd).expect("disk space query on Windows");
            assert!(free > 0);

            let short = Path::new(r"C:\short\file.txt");
            assert_eq!(to_extended_length_path(short), short);

            let long_seg = "a".repeat(250);
            let long_path = PathBuf::from(format!(r"C:\temp\{long_seg}\file.txt"));
            let ext = to_extended_length_path(&long_path);
            assert!(ext.to_string_lossy().starts_with(r"\\?\C:\"));
        }
    }
}
