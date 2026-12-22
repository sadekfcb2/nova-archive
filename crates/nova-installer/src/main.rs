#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use directories::UserDirs;
use nova_platform::{
    install_context_menu, register_file_associations, uninstall_context_menu,
    unregister_file_associations,
};
use slint::ComponentHandle;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

slint::include_modules!();

/// 16-byte marker written right between the clean `nova-setup.exe` stub and the appended payload ZIP.
/// Allows extracting a tiny payload-free `uninstall.exe` directly from the running Setup executable!
const SFX_MARKER: &[u8; 16] = b"NOVA_SFX_ZIP_V1\0";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const APP_VERSION: &str = "0.1.0";
const DEFAULT_ASSOC_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "iso", "lzh", "arj", "cpio",
];

#[derive(Clone)]
struct InstallOptions {
    install_dir: PathBuf,
    create_start_menu: bool,
    create_desktop: bool,
    install_context_menu: bool,
    register_associations: bool,
}

fn default_install_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("Programs")
            .join("NOVA Archive");
    }
    PathBuf::from(r"C:\Program Files\NOVA Archive")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_uninstall = args.iter().any(|a| a == "--uninstall");
    let is_silent = args.iter().any(|a| a == "--silent");

    // Headless silent CLI mode (useful for enterprise deployment & automated installer verification).
    if is_silent {
        if is_uninstall {
            let dir = flag_value(&args, "--dir")
                .map(PathBuf::from)
                .or_else(detect_installed_dir)
                .unwrap_or_else(default_install_dir);
            perform_uninstall(&dir, |_| {})?;
            return Ok(());
        } else {
            let dir = flag_value(&args, "--dir")
                .map(PathBuf::from)
                .unwrap_or_else(default_install_dir);
            let opts = InstallOptions {
                install_dir: dir,
                create_start_menu: !args.iter().any(|a| a == "--no-start-menu"),
                create_desktop: args.iter().any(|a| a == "--desktop"),
                install_context_menu: args.iter().any(|a| a == "--context-menu"),
                register_associations: args.iter().any(|a| a == "--associations"),
            };
            perform_install(&opts, |_, _| {})?;
            return Ok(());
        }
    }

    let window = SetupWindow::new()?;
    let weak = window.as_weak();

    // Sync Windows Light/Dark Fluent theme automatically.
    window.invoke_sync_theme(detect_windows_dark_mode());

    if is_uninstall {
        let installed = detect_installed_dir().unwrap_or_else(default_install_dir);
        window.set_install_dir(installed.display().to_string().into());
        window.set_page(4);
    } else {
        window.set_install_dir(default_install_dir().display().to_string().into());
        window.set_page(0);
    }

    {
        let w = weak.clone();
        window.on_toggle_language(move || {
            if let Some(win) = w.upgrade() {
                win.set_is_rtl(!win.get_is_rtl());
            }
        });
    }

    {
        let w = weak.clone();
        window.on_browse_dir(move || {
            if let Some(win) = w.upgrade() {
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title("Select NOVA Archive Installation Folder")
                    .pick_folder()
                {
                    let final_dir = if folder
                        .file_name()
                        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("NOVA Archive"))
                        .unwrap_or(false)
                    {
                        folder
                    } else {
                        folder.join("NOVA Archive")
                    };
                    win.set_install_dir(final_dir.display().to_string().into());
                }
            }
        });
    }

    {
        let w = weak.clone();
        window.on_start_install(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let is_rtl = win.get_is_rtl();
            let dir_str = win.get_install_dir().to_string();
            if dir_str.trim().is_empty() {
                return;
            }
            let opts = InstallOptions {
                install_dir: PathBuf::from(dir_str.trim()),
                create_start_menu: win.get_opt_start_menu(),
                create_desktop: win.get_opt_desktop(),
                install_context_menu: win.get_opt_context_menu(),
                register_associations: win.get_opt_associations(),
            };

            win.set_page(1);
            win.set_progress(0.05);
            win.set_progress_title(
                if is_rtl {
                    "جارٍ تثبيت NOVA Archive..."
                } else {
                    "Installing NOVA Archive..."
                }
                .into(),
            );
            win.set_progress_detail("".into());

            let w_bg = w.clone();
            thread::spawn(move || {
                let w_prog = w_bg.clone();
                let res = perform_install(&opts, move |frac, detail| {
                    let w2 = w_prog.clone();
                    let msg = detail.to_string();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win2) = w2.upgrade() {
                            win2.set_progress(frac);
                            win2.set_progress_detail(msg.into());
                        }
                    });
                });

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win2) = w_bg.upgrade() {
                        match res {
                            Ok(()) => {
                                win2.set_progress(1.0);
                                win2.set_page(2);
                            }
                            Err(err) => {
                                win2.set_error_message(format!("{err:#}").into());
                                win2.set_page(3);
                            }
                        }
                    }
                });
            });
        });
    }

    {
        let w = weak.clone();
        window.on_start_uninstall(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let is_rtl = win.get_is_rtl();
            let dir = PathBuf::from(win.get_install_dir().to_string());
            win.set_page(1);
            win.set_progress(0.1);
            win.set_progress_title(
                if is_rtl {
                    "جارٍ إزالة تثبيت NOVA Archive..."
                } else {
                    "Uninstalling NOVA Archive..."
                }
                .into(),
            );

            let w_bg = w.clone();
            thread::spawn(move || {
                let w_prog = w_bg.clone();
                let res = perform_uninstall(&dir, move |msg| {
                    let w2 = w_prog.clone();
                    let s = msg.to_string();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win2) = w2.upgrade() {
                            win2.set_progress_detail(s.into());
                        }
                    });
                });

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win2) = w_bg.upgrade() {
                        match res {
                            Ok(()) => {
                                win2.set_progress(1.0);
                                win2.set_page(5);
                            }
                            Err(err) => {
                                win2.set_error_message(format!("{err:#}").into());
                                win2.set_page(3);
                            }
                        }
                    }
                });
            });
        });
    }

    {
        let w = weak.clone();
        window.on_finish_and_close(move || {
            if let Some(win) = w.upgrade() {
                if win.get_opt_launch_after() {
                    let exe = PathBuf::from(win.get_install_dir().to_string()).join("nova-archive.exe");
                    if exe.exists() {
                        let _ = Command::new(exe).spawn();
                    }
                }
                let _ = win.hide();
            }
        });
    }

    {
        let w = weak.clone();
        window.on_cancel_close(move || {
            if let Some(win) = w.upgrade() {
                let _ = win.hide();
            }
        });
    }

    window.run()?;
    Ok(())
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

/// Core installation routine: extracts embedded SFX ZIP payload, writes clean `uninstall.exe`,
/// creates Windows shortcuts, registers Add/Remove Programs, and optionally configures Shell & Associations.
fn perform_install<F>(opts: &InstallOptions, mut on_progress: F) -> Result<()>
where
    F: FnMut(f32, &str),
{
    let self_exe = std::env::current_exe().context("Cannot determine installer executable path")?;
    let install_dir = &opts.install_dir;
    fs::create_dir_all(install_dir)
        .with_context(|| format!("Failed to create installation directory {}", install_dir.display()))?;

    on_progress(0.08, "Opening installer payload...");
    let payload_file = File::open(&self_exe)
        .with_context(|| format!("Failed to open {}", self_exe.display()))?;
    let mut archive = zip::ZipArchive::new(payload_file).context(
        "This setup executable does not contain an embedded payload. Run installer\\build-release-package.ps1 first.",
    )?;

    let total = archive.len().max(1);
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name().map(|n| n.into_owned())?;
        // Strip top-level wrapper folder (e.g., "NOVA-Archive-v0.1.0-win64/") if present.
        let rel = strip_top_wrapper(&raw_name);
        if rel.is_empty() {
            continue;
        }
        // Strict path safety guard (reject any traversal).
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("Unsafe path in installer payload: {raw_name}");
        }

        let dest = install_dir.join(rel_path);
        let frac = 0.10 + 0.65 * ((i + 1) as f32 / total as f32);
        on_progress(frac, rel);

        if entry.is_dir() {
            fs::create_dir_all(&dest)?;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&dest)
                .with_context(|| format!("Failed to write {}", dest.display()))?;
            io::copy(&mut entry, &mut out)?;
        }
    }

    // Write clean payload-free `uninstall.exe` (copies ONLY the executable stub before `SFX_MARKER`).
    on_progress(0.78, "Creating uninstaller (uninstall.exe)...");
    let uninstaller_path = install_dir.join("uninstall.exe");
    write_clean_uninstaller_stub(&self_exe, &uninstaller_path)?;

    let installed_exe = install_dir.join("nova-archive.exe");
    let installed_icon = install_dir.join("nova-archive.ico");
    if !installed_exe.exists() {
        bail!("Payload missing nova-archive.exe");
    }

    // Create Start Menu & optional Desktop shortcuts
    if opts.create_start_menu {
        on_progress(0.83, "Creating Start Menu shortcuts...");
        if let Ok(appdata) = std::env::var("APPDATA") {
            let start_dir = PathBuf::from(appdata)
                .join(r"Microsoft\Windows\Start Menu\Programs\NOVA Archive");
            fs::create_dir_all(&start_dir)?;
            create_windows_shortcut(
                &start_dir.join("NOVA Archive.lnk"),
                &installed_exe,
                "",
                &installed_icon,
                "NOVA Archive — High-Performance Rust Archive Manager",
            )?;
            create_windows_shortcut(
                &start_dir.join("Uninstall NOVA Archive.lnk"),
                &uninstaller_path,
                "--uninstall",
                &installed_icon,
                "Uninstall NOVA Archive",
            )?;
        }
    }

    if opts.create_desktop {
        on_progress(0.87, "Creating Desktop shortcut...");
        if let Some(desktop) = UserDirs::new().and_then(|u| u.desktop_dir().map(Path::to_path_buf)) {
            create_windows_shortcut(
                &desktop.join("NOVA Archive.lnk"),
                &installed_exe,
                "",
                &installed_icon,
                "NOVA Archive — High-Performance Rust Archive Manager",
            )?;
        }
    }

    // Register Windows Add/Remove Programs (HKCU — zero admin needed)
    on_progress(0.90, "Registering in Windows Apps & Features...");
    register_uninstall_registry(install_dir, &installed_exe, &uninstaller_path)?;

    // Optional Windows 11 modern right-click context menu
    if opts.install_context_menu {
        on_progress(0.94, "Registering Windows 11 right-click context menu...");
        install_context_menu(&installed_exe)
            .context("Failed to install Explorer context menu")?;
    }

    // Optional file associations (ONLY with explicit user consent!)
    if opts.register_associations {
        on_progress(0.98, "Registering archive file associations...");
        let exts: Vec<String> = DEFAULT_ASSOC_EXTENSIONS
            .iter()
            .map(|s| s.to_string())
            .collect();
        register_file_associations(&installed_exe, &exts)
            .context("Failed to register file associations")?;
    }

    on_progress(1.0, "Installation complete.");
    Ok(())
}

fn perform_uninstall<F>(install_dir: &Path, mut on_status: F) -> Result<()>
where
    F: FnMut(&str),
{
    on_status("Removing Windows 11 context menu & file associations...");
    let _ = uninstall_context_menu();
    let exts: Vec<String> = DEFAULT_ASSOC_EXTENSIONS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let _ = unregister_file_associations(&exts);

    on_status("Removing Start Menu & Desktop shortcuts...");
    if let Ok(appdata) = std::env::var("APPDATA") {
        let start_dir = PathBuf::from(appdata)
            .join(r"Microsoft\Windows\Start Menu\Programs\NOVA Archive");
        let _ = fs::remove_dir_all(&start_dir);
    }
    if let Some(desktop) = UserDirs::new().and_then(|u| u.desktop_dir().map(Path::to_path_buf)) {
        let _ = fs::remove_file(desktop.join("NOVA Archive.lnk"));
    }

    on_status("Removing Windows Apps & Features registration...");
    unregister_uninstall_registry();

    on_status("Removing program files...");
    let self_exe = std::env::current_exe().ok();
    let self_inside_install = self_exe
        .as_ref()
        .map(|p| p.starts_with(install_dir))
        .unwrap_or(false);

    if install_dir.exists() {
        // Delete all unlocked files now; if running from `install_dir\uninstall.exe`, schedule final dir cleanup.
        if let Ok(entries) = fs::read_dir(install_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if self_exe.as_ref().map(|s| s == &p).unwrap_or(false) {
                    continue;
                }
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        if self_inside_install {
            schedule_deferred_dir_cleanup(install_dir);
        } else {
            let _ = fs::remove_dir_all(install_dir);
        }
    }

    on_status("Uninstall complete.");
    Ok(())
}

/// Copy only the executable stub (before `SFX_MARKER`) to `dest`, so `uninstall.exe` does NOT
/// duplicate the 13.5 MB compressed application payload.
fn write_clean_uninstaller_stub(self_exe: &Path, dest: &Path) -> Result<()> {
    let stub_len = find_sfx_stub_length(self_exe)?;
    let src = File::open(self_exe)?;
    let mut out = File::create(dest)?;
    let mut limited = src.take(stub_len);
    io::copy(&mut limited, &mut out)?;
    Ok(())
}

/// Locate the exact byte length of the SFX executable stub preceding `SFX_MARKER` + `u64 stub_len`.
fn find_sfx_stub_length(exe_path: &Path) -> Result<u64> {
    let data = fs::read(exe_path)?;
    // Search for `SFX_MARKER` followed by little-endian `u64` matching its own offset + `"PK\x03\x04"`.
    for pos in 0..data.len().saturating_sub(28) {
        if &data[pos..pos + 16] == SFX_MARKER {
            let stored = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap());
            if stored == pos as u64 && &data[pos + 24..pos + 28] == b"PK\x03\x04" {
                return Ok(stored);
            }
        }
    }
    // Fallback if no marker was appended (e.g. unbundled stub).
    Ok(data.len() as u64)
}

fn strip_top_wrapper(raw: &str) -> &str {
    let clean = raw.replace('\\', "/");
    // Only strip when entry starts with "NOVA-Archive-v" directory wrapper
    if let Some(idx) = clean.find('/') {
        let first = &raw[..idx];
        if first.starts_with("NOVA-Archive-") {
            return raw[idx + 1..].trim_start_matches(['/', '\\']);
        }
    }
    raw.trim_start_matches(['/', '\\'])
}

#[cfg(windows)]
fn create_windows_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    arguments: &str,
    icon_path: &Path,
    description: &str,
) -> Result<()> {
    let esc = |s: &str| s.replace('\'', "''");
    let icon_line = if icon_path.exists() {
        format!("$s.IconLocation = '{},0';", esc(&icon_path.display().to_string()))
    } else {
        format!("$s.IconLocation = '{},0';", esc(&target_exe.display().to_string()))
    };
    let ps = format!(
        "$w = New-Object -ComObject WScript.Shell; \
         $s = $w.CreateShortcut('{}'); \
         $s.TargetPath = '{}'; \
         $s.Arguments = '{}'; \
         $s.WorkingDirectory = '{}'; \
         {icon_line} \
         $s.Description = '{}'; \
         $s.Save()",
        esc(&lnk_path.display().to_string()),
        esc(&target_exe.display().to_string()),
        esc(arguments),
        esc(&target_exe
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .display()
            .to_string()),
        esc(description),
    );
    let status = Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .status()
        .context("Failed to create Windows shortcut")?;
    if !status.success() {
        bail!("Shortcut creation exited with status {status}");
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_windows_shortcut(
    _lnk_path: &Path,
    _target_exe: &Path,
    _arguments: &str,
    _icon_path: &Path,
    _description: &str,
) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn register_uninstall_registry(
    install_dir: &Path,
    installed_exe: &Path,
    uninstaller_exe: &Path,
) -> Result<()> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NOVAArchive")?;
    key.set_value("DisplayName", &"NOVA Archive")?;
    key.set_value("DisplayVersion", &APP_VERSION)?;
    key.set_value("Publisher", &"SaBou")?;
    key.set_value("InstallLocation", &install_dir.display().to_string())?;
    key.set_value("DisplayIcon", &format!("\"{}\",0", installed_exe.display()))?;
    key.set_value(
        "UninstallString",
        &format!("\"{}\" --uninstall", uninstaller_exe.display()),
    )?;
    key.set_value(
        "QuietUninstallString",
        &format!("\"{}\" --uninstall --silent", uninstaller_exe.display()),
    )?;
    key.set_value("EstimatedSize", &31_000u32)?;
    key.set_value("NoModify", &1u32)?;
    key.set_value("NoRepair", &1u32)?;
    Ok(())
}

#[cfg(not(windows))]
fn register_uninstall_registry(
    _install_dir: &Path,
    _installed_exe: &Path,
    _uninstaller_exe: &Path,
) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn unregister_uninstall_registry() {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let _ = hkcu.delete_subkey_all(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NOVAArchive");
}

#[cfg(not(windows))]
fn unregister_uninstall_registry() {}

#[cfg(windows)]
fn detect_installed_dir() -> Option<PathBuf> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NOVAArchive") {
        if let Ok(dir) = key.get_value::<String, _>("InstallLocation") {
            if !dir.is_empty() {
                return Some(PathBuf::from(dir));
            }
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

#[cfg(not(windows))]
fn detect_installed_dir() -> Option<PathBuf> {
    None
}

#[cfg(windows)]
fn schedule_deferred_dir_cleanup(install_dir: &Path) {
    let dir_str = install_dir.display().to_string().replace('"', "");
    let _ = Command::new("cmd.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "/C",
            &format!("timeout /T 2 /NOBREAK >NUL & rmdir /S /Q \"{dir_str}\""),
        ])
        .spawn();
}

#[cfg(not(windows))]
fn schedule_deferred_dir_cleanup(_install_dir: &Path) {}

#[cfg(windows)]
fn detect_windows_dark_mode() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
    {
        if let Ok(val) = key.get_value::<u32, _>("AppsUseLightTheme") {
            return val == 0;
        }
    }
    false
}

#[cfg(not(windows))]
fn detect_windows_dark_mode() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn strip_top_wrapper_handles_release_zip_layout() {
        assert_eq!(
            strip_top_wrapper("NOVA-Archive-v0.1.0-win64/nova-archive.exe"),
            "nova-archive.exe"
        );
        assert_eq!(
            strip_top_wrapper("NOVA-Archive-v0.1.0-win64/win11-shell/AppxManifest.xml"),
            "win11-shell/AppxManifest.xml"
        );
        assert_eq!(strip_top_wrapper("nova-archive.exe"), "nova-archive.exe");
    }

    #[test]
    fn sfx_stub_marker_detection_and_zip_read_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nova_sfx_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sfx_path = dir.join("fake_setup.exe");

        // Build a synthetic SFX: fake stub + SFX_MARKER + stub_len + real ZIP archive
        let stub = b"MZ_FAKE_PE_STUB_BYTES_1234567890".to_vec();
        let mut zip_buf = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("NOVA-Archive-v0.1.0-win64/hello.txt", opts).unwrap();
            zw.write_all(b"NOVA Setup Payload Verified!").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_buf.into_inner();

        let mut combined = Vec::new();
        combined.extend_from_slice(&stub);
        combined.extend_from_slice(SFX_MARKER);
        combined.extend_from_slice(&(stub.len() as u64).to_le_bytes());
        combined.extend_from_slice(&zip_bytes);
        fs::write(&sfx_path, &combined).unwrap();

        assert_eq!(find_sfx_stub_length(&sfx_path).unwrap(), stub.len() as u64);

        let mut arc = zip::ZipArchive::new(File::open(&sfx_path).unwrap()).unwrap();
        let mut entry = arc.by_index(0).unwrap();
        let mut content = String::new();
        entry.read_to_string(&mut content).unwrap();
        assert_eq!(content, "NOVA Setup Payload Verified!");

        let _ = fs::remove_dir_all(&dir);
    }
}
