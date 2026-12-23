use nova_core::{NovaError, NovaResult};
use std::path::Path;

/// Reversible Windows 11 Modern + Classic HKCU shell integration (context menu + file associations).
/// - Registers the native Windows 11 top-level `IExplorerCommand` context menu (`[NOVA Icon] NOVA Archive >`)
///   via Sparse Package (`Add-AppxPackage -Register AppxManifest.xml -ExternalLocation <dir>`).
/// - Also registers the classic HKCU cascading menu for Windows 10 and "Show more options".
/// - Does not require administrator privileges and is 100% optional & reversible.
#[cfg(windows)]
pub mod windows_shell {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use winreg::RegKey;
    use winreg::enums::*;

    const CONTEXT_MENU_BASE_FILES: &str = r"Software\Classes\*\shell\NOVAArchive";
    const CONTEXT_MENU_BASE_DIRS: &str = r"Software\Classes\Directory\shell\NOVAArchive";
    const PROG_ID_PREFIX: &str = "NOVAArchive.File";
    const WIN11_APPX_NAME: &str = "NOVAArchive.ShellExtension";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn install_context_menu(exe_path: &Path) -> NovaResult<()> {
        let exe = exe_path.to_string_lossy().to_string();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        // 1. Classic HKCU cascading menu (Windows 10 + Windows 11 "Show more options").
        create_cascading_menu(&hkcu, CONTEXT_MENU_BASE_FILES, &exe, true)?;
        create_cascading_menu(&hkcu, CONTEXT_MENU_BASE_DIRS, &exe, false)?;

        // 2. Windows 11 Modern Top-Level Context Menu (IExplorerCommand Sparse Package).
        if let Err(err) = install_win11_modern_context_menu(exe_path) {
            tracing::warn!(error = %err, "Windows 11 modern Sparse Package registration skipped/failed; classic HKCU menu remains active");
        }

        notify_shell_change();
        Ok(())
    }

    pub fn uninstall_context_menu() -> NovaResult<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(CONTEXT_MENU_BASE_FILES);
        let _ = hkcu.delete_subkey_all(CONTEXT_MENU_BASE_DIRS);
        let _ = uninstall_win11_modern_context_menu();
        notify_shell_change();
        Ok(())
    }

    pub fn is_context_menu_installed() -> bool {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        hkcu.open_subkey(CONTEXT_MENU_BASE_FILES).is_ok()
    }

    /// Locate `win11-shell\AppxManifest.xml` and `nova_shell_ext.dll` near `exe_path` and register
    /// the Windows 11 Sparse Package (`Add-AppxPackage -Register ... -ExternalLocation ...`).
    pub fn install_win11_modern_context_menu(exe_path: &Path) -> NovaResult<()> {
        let exe_dir = exe_path.parent().ok_or_else(|| {
            NovaError::Internal("Cannot determine executable directory".into())
        })?;
        let dll_path = exe_dir.join("nova_shell_ext.dll");
        if !dll_path.exists() {
            return Err(NovaError::from_io_with_path(
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "nova_shell_ext.dll not found alongside executable",
                ),
                dll_path.display().to_string(),
            ));
        }

        let manifest_path = find_win11_manifest(exe_dir).ok_or_else(|| {
            NovaError::from_io_with_path(
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "win11-shell/AppxManifest.xml not found",
                ),
                exe_dir.join(r"win11-shell\AppxManifest.xml").display().to_string(),
            )
        })?;

        let manifest_esc = escape_ps_single(&manifest_path.display().to_string());
        let ext_loc_esc = escape_ps_single(&exe_dir.display().to_string());

        let ps_script = format!(
            "$ErrorActionPreference = 'Stop'; \
             Get-AppxPackage -Name '{WIN11_APPX_NAME}' -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue; \
             Add-AppxPackage -Register '{manifest_esc}' -ExternalLocation '{ext_loc_esc}'"
        );

        let output = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .output()
            .map_err(NovaError::Io)?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Err(NovaError::Internal(format!(
                "Windows 11 Sparse Package registration failed: {stderr} {stdout}"
            )));
        }
        Ok(())
    }

    pub fn uninstall_win11_modern_context_menu() -> NovaResult<()> {
        let ps_script = format!(
            "Get-AppxPackage -Name '{WIN11_APPX_NAME}' -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue"
        );
        let _ = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .output();
        Ok(())
    }

    fn find_win11_manifest(exe_dir: &Path) -> Option<PathBuf> {
        let direct = exe_dir.join("win11-shell").join("AppxManifest.xml");
        if direct.exists() {
            return Some(direct);
        }
        // Dev fallback when running from `target/release/` or `target/debug/`
        if let Some(repo_root) = exe_dir.parent().and_then(|p| p.parent()) {
            let dev_path = repo_root
                .join("installer")
                .join("win11-shell")
                .join("AppxManifest.xml");
            if dev_path.exists() {
                return Some(dev_path);
            }
        }
        None
    }

    fn escape_ps_single(s: &str) -> String {
        s.replace('\'', "''")
    }

    fn create_cascading_menu(
        hkcu: &RegKey,
        root_key_path: &str,
        exe: &str,
        include_extract: bool,
    ) -> NovaResult<()> {
        let (root, _) = hkcu
            .create_subkey(root_key_path)
            .map_err(|e| NovaError::from_io_with_path(e, root_key_path))?;
        root.set_value("MUIVerb", &"NOVA Archive")
            .map_err(|e| NovaError::from_io_with_path(e, root_key_path))?;
        root.set_value("SubCommands", &"")
            .map_err(|e| NovaError::from_io_with_path(e, root_key_path))?;
        root.set_value("Icon", &format!("\"{exe}\",0"))
            .map_err(|e| NovaError::from_io_with_path(e, root_key_path))?;

        let (shell, _) = root
            .create_subkey("shell")
            .map_err(|e| NovaError::from_io_with_path(e, root_key_path))?;

        if include_extract {
            add_verb(&shell, "01_open", "Open with NOVA Archive", &format!("\"{exe}\" --open \"%1\""))?;
            add_verb(&shell, "02_extract_dialog", "Extract files...", &format!("\"{exe}\" --extract-dialog \"%1\""))?;
            add_verb(&shell, "03_extract_here", "Extract Here", &format!("\"{exe}\" --extract-here \"%1\""))?;
            add_verb(&shell, "04_extract_folder", "Extract to Folder...", &format!("\"{exe}\" --extract-folder \"%1\""))?;
            add_verb(&shell, "05_test", "Test archive", &format!("\"{exe}\" --test \"%1\""))?;
        }
        add_verb(&shell, "06_add_archive", "Add to archive...", &format!("\"{exe}\" --add-to-archive \"%1\""))?;
        add_verb(&shell, "07_compress_zip", "Add to ZIP", &format!("\"{exe}\" --compress-zip \"%1\""))?;
        add_verb(&shell, "08_compress_7z", "Add to 7Z", &format!("\"{exe}\" --compress-7z \"%1\""))?;

        Ok(())
    }

    fn add_verb(shell: &RegKey, key_name: &str, label: &str, command: &str) -> NovaResult<()> {
        let (sub, _) = shell
            .create_subkey(key_name)
            .map_err(|e| NovaError::from_io_with_path(e, key_name))?;
        sub.set_value("", &label)
            .map_err(|e| NovaError::from_io_with_path(e, key_name))?;
        let (cmd, _) = sub
            .create_subkey("command")
            .map_err(|e| NovaError::from_io_with_path(e, key_name))?;
        cmd.set_value("", &command)
            .map_err(|e| NovaError::from_io_with_path(e, key_name))?;
        Ok(())
    }

    pub fn register_file_associations(exe_path: &Path, extensions: &[String]) -> NovaResult<()> {
        let exe = exe_path.to_string_lossy().to_string();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        let prog_id_path = format!(r"Software\Classes\{PROG_ID_PREFIX}");
        let (prog_key, _) = hkcu
            .create_subkey(&prog_id_path)
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;
        prog_key
            .set_value("", &"NOVA Archive File")
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;
        let (icon_key, _) = prog_key
            .create_subkey("DefaultIcon")
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;
        icon_key
            .set_value("", &format!("\"{exe}\",0"))
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;
        let (cmd_key, _) = prog_key
            .create_subkey(r"shell\open\command")
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;
        cmd_key
            .set_value("", &format!("\"{exe}\" --open \"%1\""))
            .map_err(|e| NovaError::from_io_with_path(e, &prog_id_path))?;

        for ext in extensions {
            let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
                continue;
            }
            let ext_path = format!(r"Software\Classes\.{clean}");
            let (ext_key, _) = hkcu
                .create_subkey(&ext_path)
                .map_err(|e| NovaError::from_io_with_path(e, &ext_path))?;
            ext_key
                .set_value("", &PROG_ID_PREFIX)
                .map_err(|e| NovaError::from_io_with_path(e, &ext_path))?;
        }

        notify_shell_change();
        Ok(())
    }

    pub fn unregister_file_associations(extensions: &[String]) -> NovaResult<()> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for ext in extensions {
            let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            let ext_path = format!(r"Software\Classes\.{clean}");
            if let Ok(key) = hkcu.open_subkey(&ext_path) {
                if let Ok(val) = key.get_value::<String, _>("") {
                    if val == PROG_ID_PREFIX {
                        let _ = hkcu.delete_subkey_all(&ext_path);
                    }
                }
            }
        }
        let _ = hkcu.delete_subkey_all(format!(r"Software\Classes\{PROG_ID_PREFIX}"));
        notify_shell_change();
        Ok(())
    }

    pub fn notify_shell_change() {
        use windows::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
        // SAFETY: Passing NULL pointers with SHCNE_ASSOCCHANGED | SHCNF_IDLIST is the documented
        // Win32 call to notify Windows Explorer that file associations/context menus changed.
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
        }
    }

    /// Open a file or folder with Windows' default associated application via `ShellExecuteW`.
    pub fn open_with_default_app(path: &Path) -> NovaResult<()> {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let file: Vec<u16> = path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let dir: Vec<u16> = path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: All strings are valid null-terminated UTF-16 slices outliving the `ShellExecuteW` call.
        let hinst = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR::null(),
                PCWSTR(dir.as_ptr()),
                SW_SHOWNORMAL,
            )
        };
        if (hinst.0 as isize) <= 32 {
            return Err(NovaError::Internal(format!(
                "Windows Shell could not open '{}' (ShellExecuteW code {})",
                path.display(),
                hinst.0 as isize
            )));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use windows_shell::*;

#[cfg(not(windows))]
pub fn open_with_default_app(_path: &Path) -> NovaResult<()> {
    Err(NovaError::UnsupportedFormat {
        details: "Default application launch is only supported on Windows".into(),
    })
}

#[cfg(not(windows))]
pub fn install_context_menu(_exe_path: &Path) -> NovaResult<()> {
    Err(NovaError::UnsupportedFormat {
        details: "Windows shell integration is only supported on Windows".into(),
    })
}

#[cfg(not(windows))]
pub fn uninstall_context_menu() -> NovaResult<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn is_context_menu_installed() -> bool {
    false
}

#[cfg(not(windows))]
pub fn register_file_associations(_exe_path: &Path, _extensions: &[String]) -> NovaResult<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn unregister_file_associations(_extensions: &[String]) -> NovaResult<()> {
    Ok(())
}
