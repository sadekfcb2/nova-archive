//! Native 64-bit Windows 11 Modern Context Menu Shell Extension (`IExplorerCommand`)
//! written in 100% Pure Rust.
//!
//! Provides the top-level `[NOVA Icon] NOVA Archive >` cascading menu directly inside the
//! Windows 11 File Explorer right-click menu (via Sparse Package `windows.fileExplorerContextMenus`),
//! with dynamic context-aware subcommands showing the right-clicked file's actual name —
//! matching WinRAR's native Windows 11 integration.

#![cfg(windows)]

use parking_lot::Mutex;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, HMODULE, MAX_PATH, S_FALSE, S_OK,
};
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::System::Com::{
    CoTaskMemAlloc, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECF_HASSUBCOMMANDS, ECS_ENABLED, ECS_HIDDEN, IEnumExplorerCommand,
    IEnumExplorerCommand_Impl, IExplorerCommand, IExplorerCommand_Impl, IShellItemArray,
    SIGDN_FILESYSPATH,
};
use windows::core::{
    BOOL, Error as WinError, GUID, HRESULT, Interface, PWSTR, Ref, Result as WinResult, implement,
};

/// Unique COM CLSID for NOVA Archive Windows 11 Modern Explorer Context Menu.
/// Matches `installer/win11-shell/AppxManifest.xml`: `{7E4C9A10-5B3D-4F2A-8C61-90D1A2B3C4E5}`.
pub const CLSID_NOVA_EXPLORER_COMMAND: GUID =
    GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C4E5);

static MODULE_HANDLE: AtomicIsize = AtomicIsize::new(0);
static ACTIVE_OBJECTS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuLocale {
    En,
    Fr,
    Ar,
}

fn detect_locale() -> MenuLocale {
    // Primary language ID is lower 10 bits of LANGID returned by GetUserDefaultUILanguage().
    // 0x0C = French, 0x01 = Arabic, otherwise English.
    // SAFETY: `GetUserDefaultUILanguage` takes no parameters and has no failure modes.
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    match lang_id & 0x03FF {
        0x0C => MenuLocale::Fr,
        0x01 => MenuLocale::Ar,
        _ => MenuLocale::En,
    }
}

/// Resolve `nova-archive.exe` located alongside `nova_shell_ext.dll`.
fn locate_nova_exe() -> Option<PathBuf> {
    let raw = MODULE_HANDLE.load(Ordering::Acquire);
    let hmod = if raw != 0 {
        Some(HMODULE(raw as *mut c_void))
    } else {
        None
    };

    let mut buf = vec![0u16; (MAX_PATH as usize) * 4];
    // SAFETY: `buf` is valid writable UTF-16 memory of length `buf.len()`.
    let len = unsafe { GetModuleFileNameW(hmod, &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let dll_path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    let dir = dll_path.parent()?;
    let candidate = dir.join("nova-archive.exe");
    if candidate.exists() {
        return Some(candidate);
    }
    // Fallback: parent directory (e.g. if DLL sits inside a `shell-ext/` subfolder).
    let parent_cand = dir.parent()?.join("nova-archive.exe");
    if parent_cand.exists() {
        return Some(parent_cand);
    }
    Some(candidate)
}

fn icon_resource_string() -> String {
    match locate_nova_exe() {
        Some(exe) => format!("{},0", exe.display()),
        None => "nova-archive.exe,0".to_string(),
    }
}

/// Allocate a COM task-memory UTF-16 null-terminated string (required by `IExplorerCommand::GetTitle`/`GetIcon`).
fn alloc_co_task_pwstr(text: &str) -> WinResult<PWSTR> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    // SAFETY: `CoTaskMemAlloc` allocates COM-owned memory that Explorer frees via `CoTaskMemFree`.
    unsafe {
        let mem = CoTaskMemAlloc(byte_len) as *mut u16;
        if mem.is_null() {
            return Err(WinError::from(E_OUTOFMEMORY));
        }
        ptr::copy_nonoverlapping(wide.as_ptr(), mem, wide.len());
        Ok(PWSTR(mem))
    }
}

fn extract_shell_paths(items: &Ref<'_, IShellItemArray>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(arr) = items.ok() else {
        return out;
    };
    // SAFETY: Valid COM `IShellItemArray` pointer provided by Windows File Explorer.
    unsafe {
        let Ok(count) = arr.GetCount() else {
            return out;
        };
        for i in 0..count {
            if let Ok(item) = arr.GetItemAt(i) {
                if let Ok(pwstr) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                    if let Ok(s) = pwstr.to_string() {
                        if !s.is_empty() {
                            out.push(PathBuf::from(s));
                        }
                    }
                    windows::Win32::System::Com::CoTaskMemFree(Some(pwstr.0.cast()));
                }
            }
        }
    }
    out
}

fn is_supported_archive_path(path: &Path) -> bool {
    if path.is_dir() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    const ARCHIVE_EXTS: &[&str] = &[
        ".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst", ".gz", ".bz2", ".xz", ".zst", ".lzma", ".cab", ".iso", ".lzh",
        ".lha", ".arj", ".cpio",
    ];
    ARCHIVE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn base_stem_for_selection(paths: &[PathBuf]) -> String {
    if paths.len() == 1 {
        let p = &paths[0];
        if p.is_dir() {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into())
        } else {
            let fname = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".into());
            // Strip compound tar extensions cleanly (e.g. "backup.tar.gz" -> "backup")
            let lower = fname.to_ascii_lowercase();
            for comp in &[".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"] {
                if lower.ends_with(comp) && fname.len() > comp.len() {
                    return fname[..fname.len() - comp.len()].to_string();
                }
            }
            p.file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(fname)
        }
    } else if let Some(first) = paths.first() {
        first
            .parent()
            .and_then(|par| par.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".into())
    } else {
        "archive".into()
    }
}

fn spawn_nova(args: &[String]) -> WinResult<()> {
    let exe = locate_nova_exe().ok_or_else(|| WinError::from(E_NOTIMPL))?;
    Command::new(exe)
        .args(args)
        .spawn()
        .map_err(|_| WinError::from(windows::Win32::Foundation::E_FAIL))?;
    Ok(())
}

// ==================== Subcommand Actions ====================

#[derive(Clone, Copy)]
enum SubAction {
    OpenArchive,
    ExtractFiles,
    ExtractHere,
    ExtractToFolder,
    TestArchive,
    AddToArchive,
    AddToZip,
    AddTo7z,
}

impl SubAction {
    fn is_archive_only(self) -> bool {
        matches!(
            self,
            SubAction::OpenArchive
                | SubAction::ExtractFiles
                | SubAction::ExtractHere
                | SubAction::ExtractToFolder
                | SubAction::TestArchive
        )
    }

    fn guid(self) -> GUID {
        match self {
            SubAction::OpenArchive => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C401),
            SubAction::ExtractFiles => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C402),
            SubAction::ExtractHere => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C403),
            SubAction::ExtractToFolder => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C404),
            SubAction::TestArchive => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C405),
            SubAction::AddToArchive => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C406),
            SubAction::AddToZip => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C407),
            SubAction::AddTo7z => GUID::from_u128(0x7E4C9A10_5B3D_4F2A_8C61_90D1A2B3C408),
        }
    }

    fn title(self, locale: MenuLocale, paths: &[PathBuf]) -> String {
        let stem = base_stem_for_selection(paths);
        match (self, locale) {
            (SubAction::OpenArchive, MenuLocale::Fr) => "Ouvrir avec NOVA Archive".into(),
            (SubAction::OpenArchive, MenuLocale::Ar) => "فتح بواسطة NOVA Archive".into(),
            (SubAction::OpenArchive, MenuLocale::En) => "Open with NOVA Archive".into(),

            (SubAction::ExtractFiles, MenuLocale::Fr) => "Extraire les fichiers...".into(),
            (SubAction::ExtractFiles, MenuLocale::Ar) => "استخراج الملفات...".into(),
            (SubAction::ExtractFiles, MenuLocale::En) => "Extract files...".into(),

            (SubAction::ExtractHere, MenuLocale::Fr) => "Extraire ici".into(),
            (SubAction::ExtractHere, MenuLocale::Ar) => "استخراج هنا".into(),
            (SubAction::ExtractHere, MenuLocale::En) => "Extract Here".into(),

            (SubAction::ExtractToFolder, MenuLocale::Fr) => format!("Extraire vers \"{stem}\\\""),
            (SubAction::ExtractToFolder, MenuLocale::Ar) => format!("استخراج إلى \"{stem}\\\""),
            (SubAction::ExtractToFolder, MenuLocale::En) => format!("Extract to \"{stem}\\\""),

            (SubAction::TestArchive, MenuLocale::Fr) => "Tester l'archive".into(),
            (SubAction::TestArchive, MenuLocale::Ar) => "فحص سلامة الأرشيف".into(),
            (SubAction::TestArchive, MenuLocale::En) => "Test archive".into(),

            (SubAction::AddToArchive, MenuLocale::Fr) => "Ajouter à l'archive...".into(),
            (SubAction::AddToArchive, MenuLocale::Ar) => "إضافة إلى الأرشيف...".into(),
            (SubAction::AddToArchive, MenuLocale::En) => "Add to archive...".into(),

            (SubAction::AddToZip, MenuLocale::Fr) => format!("Ajouter à \"{stem}.zip\""),
            (SubAction::AddToZip, MenuLocale::Ar) => format!("إضافة إلى \"{stem}.zip\""),
            (SubAction::AddToZip, MenuLocale::En) => format!("Add to \"{stem}.zip\""),

            (SubAction::AddTo7z, MenuLocale::Fr) => format!("Ajouter à \"{stem}.7z\""),
            (SubAction::AddTo7z, MenuLocale::Ar) => format!("إضافة إلى \"{stem}.7z\""),
            (SubAction::AddTo7z, MenuLocale::En) => format!("Add to \"{stem}.7z\""),
        }
    }
}

#[implement(IExplorerCommand)]
struct NovaSubCommand {
    action: SubAction,
}

impl NovaSubCommand {
    fn new(action: SubAction) -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        Self { action }
    }
}

impl Drop for NovaSubCommand {
    fn drop(&mut self) {
        ACTIVE_OBJECTS.fetch_sub(1, Ordering::Relaxed);
    }
}

impl IExplorerCommand_Impl for NovaSubCommand_Impl {
    fn GetTitle(&self, psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        let paths = extract_shell_paths(&psiitemarray);
        let label = self.action.title(detect_locale(), &paths);
        alloc_co_task_pwstr(&label)
    }

    fn GetIcon(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        alloc_co_task_pwstr(&icon_resource_string())
    }

    fn GetToolTip(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        Err(WinError::from(E_NOTIMPL))
    }

    fn GetCanonicalName(&self) -> WinResult<GUID> {
        Ok(self.action.guid())
    }

    fn GetState(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> WinResult<u32> {
        let paths = extract_shell_paths(&psiitemarray);
        if paths.is_empty() {
            return Ok(ECS_HIDDEN.0 as u32);
        }
        let is_single_archive = paths.len() == 1 && is_supported_archive_path(&paths[0]);
        if self.action.is_archive_only() {
            if is_single_archive {
                Ok(ECS_ENABLED.0 as u32)
            } else {
                Ok(ECS_HIDDEN.0 as u32)
            }
        } else {
            Ok(ECS_ENABLED.0 as u32)
        }
    }

    fn Invoke(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _pbc: Ref<'_, IBindCtx>,
    ) -> WinResult<()> {
        let paths = extract_shell_paths(&psiitemarray);
        if paths.is_empty() {
            return Ok(());
        }
        let mut args: Vec<String> = Vec::with_capacity(paths.len() + 1);
        match self.action {
            SubAction::OpenArchive => {
                args.push("--open".into());
                args.push(paths[0].display().to_string());
            }
            SubAction::ExtractFiles => {
                args.push("--extract-dialog".into());
                args.push(paths[0].display().to_string());
            }
            SubAction::ExtractHere => {
                args.push("--extract-here".into());
                args.push(paths[0].display().to_string());
            }
            SubAction::ExtractToFolder => {
                args.push("--extract-folder".into());
                args.push(paths[0].display().to_string());
            }
            SubAction::TestArchive => {
                args.push("--test".into());
                args.push(paths[0].display().to_string());
            }
            SubAction::AddToArchive => {
                args.push("--add-to-archive".into());
                for p in &paths {
                    args.push(p.display().to_string());
                }
            }
            SubAction::AddToZip => {
                args.push("--compress-zip".into());
                for p in &paths {
                    args.push(p.display().to_string());
                }
            }
            SubAction::AddTo7z => {
                args.push("--compress-7z".into());
                for p in &paths {
                    args.push(p.display().to_string());
                }
            }
        }
        spawn_nova(&args)
    }

    fn GetFlags(&self) -> WinResult<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> WinResult<IEnumExplorerCommand> {
        Err(WinError::from(E_NOTIMPL))
    }
}

// ==================== Subcommand Enumerator ====================

#[implement(IEnumExplorerCommand)]
struct NovaCommandEnum {
    actions: Vec<SubAction>,
    cursor: Mutex<usize>,
}

impl NovaCommandEnum {
    fn new(actions: Vec<SubAction>) -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        Self {
            actions,
            cursor: Mutex::new(0),
        }
    }
}

impl Drop for NovaCommandEnum {
    fn drop(&mut self) {
        ACTIVE_OBJECTS.fetch_sub(1, Ordering::Relaxed);
    }
}

impl IEnumExplorerCommand_Impl for NovaCommandEnum_Impl {
    fn Next(
        &self,
        celt: u32,
        pui: *mut Option<IExplorerCommand>,
        pceltfetched: *mut u32,
    ) -> HRESULT {
        if pui.is_null() {
            return E_POINTER;
        }
        let mut cur = self.cursor.lock();
        let mut fetched = 0u32;
        while fetched < celt && *cur < self.actions.len() {
            let cmd: IExplorerCommand = NovaSubCommand::new(self.actions[*cur]).into();
            // SAFETY: Caller allocated an array of at least `celt` `Option<IExplorerCommand>` slots.
            unsafe {
                ptr::write(pui.add(fetched as usize), Some(cmd));
            }
            *cur += 1;
            fetched += 1;
        }
        if !pceltfetched.is_null() {
            // SAFETY: Caller provided a valid writable `pceltfetched` pointer.
            unsafe { *pceltfetched = fetched };
        }
        if fetched == celt { S_OK } else { S_FALSE }
    }

    fn Skip(&self, celt: u32) -> WinResult<()> {
        let mut cur = self.cursor.lock();
        let next = (*cur).saturating_add(celt as usize);
        if next <= self.actions.len() {
            *cur = next;
            Ok(())
        } else {
            *cur = self.actions.len();
            Err(WinError::from(S_FALSE))
        }
    }

    fn Reset(&self) -> WinResult<()> {
        *self.cursor.lock() = 0;
        Ok(())
    }

    fn Clone(&self) -> WinResult<IEnumExplorerCommand> {
        let pos = *self.cursor.lock();
        let cloned = NovaCommandEnum {
            actions: self.actions.clone(),
            cursor: Mutex::new(pos),
        };
        ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        Ok(cloned.into())
    }
}

// ==================== Top-Level Root Menu ("NOVA Archive >") ====================

#[implement(IExplorerCommand)]
struct NovaRootCommand;

impl NovaRootCommand {
    fn new() -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for NovaRootCommand {
    fn drop(&mut self) {
        ACTIVE_OBJECTS.fetch_sub(1, Ordering::Relaxed);
    }
}

impl IExplorerCommand_Impl for NovaRootCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        let title = match detect_locale() {
            MenuLocale::Ar => "NOVA Archive (نوفا للأرشيف)",
            _ => "NOVA Archive",
        };
        alloc_co_task_pwstr(title)
    }

    fn GetIcon(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        alloc_co_task_pwstr(&icon_resource_string())
    }

    fn GetToolTip(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        Err(WinError::from(E_NOTIMPL))
    }

    fn GetCanonicalName(&self) -> WinResult<GUID> {
        Ok(CLSID_NOVA_EXPLORER_COMMAND)
    }

    fn GetState(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> WinResult<u32> {
        let paths = extract_shell_paths(&psiitemarray);
        if paths.is_empty() {
            Ok(ECS_HIDDEN.0 as u32)
        } else {
            Ok(ECS_ENABLED.0 as u32)
        }
    }

    fn Invoke(
        &self,
        _psiitemarray: Ref<'_, IShellItemArray>,
        _pbc: Ref<'_, IBindCtx>,
    ) -> WinResult<()> {
        Ok(())
    }

    fn GetFlags(&self) -> WinResult<u32> {
        Ok(ECF_HASSUBCOMMANDS.0 as u32)
    }

    fn EnumSubCommands(&self) -> WinResult<IEnumExplorerCommand> {
        let actions = vec![
            SubAction::OpenArchive,
            SubAction::ExtractFiles,
            SubAction::ExtractHere,
            SubAction::ExtractToFolder,
            SubAction::TestArchive,
            SubAction::AddToArchive,
            SubAction::AddToZip,
            SubAction::AddTo7z,
        ];
        Ok(NovaCommandEnum::new(actions).into())
    }
}

// ==================== COM Class Factory & DLL Entry Points ====================

#[implement(IClassFactory)]
struct NovaClassFactory;

impl NovaClassFactory {
    fn new() -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for NovaClassFactory {
    fn drop(&mut self) {
        ACTIVE_OBJECTS.fetch_sub(1, Ordering::Relaxed);
    }
}

impl IClassFactory_Impl for NovaClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Ref<'_, windows::core::IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> WinResult<()> {
        if ppvobject.is_null() || riid.is_null() {
            return Err(WinError::from(E_INVALIDARG));
        }
        // SAFETY: Initialize output pointer to null per COM rules before querying interface.
        unsafe { *ppvobject = ptr::null_mut() };
        if punkouter.is_some() {
            return Err(WinError::from(CLASS_E_NOAGGREGATION));
        }
        let cmd: IExplorerCommand = NovaRootCommand::new().into();
        // SAFETY: Query requested COM interface on newly constructed `NovaRootCommand`.
        let hr = unsafe { cmd.query(riid, ppvobject) };
        if hr.is_ok() {
            Ok(())
        } else {
            Err(WinError::from(E_NOINTERFACE))
        }
    }

    fn LockServer(&self, flock: BOOL) -> WinResult<()> {
        if flock.as_bool() {
            ACTIVE_OBJECTS.fetch_add(1, Ordering::Relaxed);
        } else {
            ACTIVE_OBJECTS.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Standard Win32 DLL entry point capturing our `HMODULE` so we can locate `nova-archive.exe`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    hinst: HMODULE,
    reason: u32,
    _reserved: *mut c_void,
) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        MODULE_HANDLE.store(hinst.0 as isize, Ordering::Release);
    }
    BOOL(1)
}

/// Standard COM In-Process Server export queried by Windows 11 Explorer via `windows.comServer`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() || rclsid.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: Caller provided valid pointers per COM contract.
    unsafe {
        *ppv = ptr::null_mut();
        if *rclsid != CLSID_NOVA_EXPLORER_COMMAND {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory: IClassFactory = NovaClassFactory::new().into();
        factory.query(riid, ppv)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    if ACTIVE_OBJECTS.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_factory_creates_root_command_with_all_dynamic_subcommands() {
        let mut factory_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: Testing our own `DllGetClassObject` export with valid GUIDs and out-pointer.
        let hr = unsafe {
            DllGetClassObject(
                &CLSID_NOVA_EXPLORER_COMMAND,
                &IClassFactory::IID,
                &mut factory_ptr,
            )
        };
        assert_eq!(hr, S_OK);
        assert!(!factory_ptr.is_null());

        let factory = unsafe { IClassFactory::from_raw(factory_ptr) };
        let root: IExplorerCommand = unsafe { factory.CreateInstance(None) }.expect("CreateInstance");

        let flags = unsafe { root.GetFlags() }.expect("GetFlags");
        assert_eq!(flags, ECF_HASSUBCOMMANDS.0 as u32);

        let title = unsafe { root.GetTitle(None) }.expect("GetTitle");
        let title_str = unsafe { title.to_string() }.unwrap();
        assert!(title_str.contains("NOVA Archive"));
        unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(title.0.cast())) };

        let enumerator = unsafe { root.EnumSubCommands() }.expect("EnumSubCommands");
        let mut sub_cmds: [Option<IExplorerCommand>; 8] = Default::default();
        let mut fetched = 0u32;
        let hr_next = unsafe { enumerator.Next(&mut sub_cmds, Some(&mut fetched)) };
        assert_eq!(hr_next, S_OK);
        assert_eq!(fetched, 8);

        // Verify dynamic filename formatting for French, Arabic, and English
        let exe_sel = vec![PathBuf::from(r"C:\Downloads\PopVPN-Setup.exe")];
        assert_eq!(
            SubAction::AddToZip.title(MenuLocale::Fr, &exe_sel),
            "Ajouter à \"PopVPN-Setup.zip\""
        );
        assert_eq!(
            SubAction::AddTo7z.title(MenuLocale::Ar, &exe_sel),
            "إضافة إلى \"PopVPN-Setup.7z\""
        );
        assert_eq!(
            SubAction::ExtractToFolder.title(MenuLocale::En, &[PathBuf::from("backup.tar.gz")]),
            "Extract to \"backup\\\""
        );
    }
}
