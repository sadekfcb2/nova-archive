//! Direct-to-destination Asynchronous Windows Shell Drag-and-Drop
//! (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` + `IDataObjectAsyncCapability` + `IDragSourceHelper`).
//!
//! Enables dragging files and folders directly out of NOVA Archive into Windows Explorer or Desktop
//! WITHOUT extracting to `%TEMP%` first AND WITHOUT freezing NOVA's UI thread:
//! - Explorer queries `IDataObjectAsyncCapability::GetAsyncMode()` -> `TRUE`, calls `StartOperation`,
//!   and immediately returns from `SHDoDragDrop` while Explorer streams `IStream` on its own background
//!   transfer thread with Windows 11's native animated copy progress dialog.
//! - `IDragSourceHelper::InitializeFromBitmap` renders a crisp translucent floating file-pill preview
//!   so the user gets immediate, unmistakable visual feedback (plus Windows' native "Copy to <Folder>" pill).
//! - After `SHDoDragDrop` returns, NOVA unlocks window pointer capture so Slint/winit never stays stuck.

use std::io::Read;
use std::sync::Arc;

/// Descriptor for a single virtual file or folder dragged out of an archive.
#[derive(Debug, Clone)]
pub struct VirtualDragItem {
    /// Sanitized relative path (Windows `\` separators) that Explorer will create in the drop target.
    pub relative_path: String,
    /// Original entry path inside the archive passed back to the stream opener on drop.
    pub archive_entry_path: String,
    pub is_directory: bool,
    pub size: u64,
    pub modified_unix_secs: Option<i64>,
}

/// Callback invoked lazily ONLY when the user drops onto a folder and Explorer opens file `i`.
pub type VirtualStreamOpener =
    Arc<dyn Fn(&VirtualDragItem) -> Result<Box<dyn Read + Send>, String> + Send + Sync>;

/// Callback fired on background completion when Explorer finishes an asynchronous drop transfer
/// (`IDataObjectAsyncCapability::EndOperation`).
pub type DragCompletionCallback = Arc<dyn Fn(DragDropOutcome) + Send + Sync>;

#[derive(Debug, Clone)]
pub enum DragDropOutcome {
    /// Asynchronous Explorer transfer has started cleanly; UI is immediately unblocked and
    /// `on_complete` will fire when Windows Explorer finishes streaming all files.
    AsyncStarted { item_count: usize },
    /// Transfer finished (either synchronously or passed to `on_complete` when async finishes).
    Dropped {
        files_streamed: usize,
        bytes_streamed: u64,
        errors: Vec<String>,
    },
    Cancelled,
    Failed(String),
}

#[cfg(windows)]
mod win_ole {
    use super::*;
    use parking_lot::Mutex;
    use std::ffi::c_void;
    use std::mem::{ManuallyDrop, size_of};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::Win32::Foundation::{
        COLORREF, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_FAIL, E_INVALIDARG, E_NOTIMPL,
        E_POINTER, FILETIME, GlobalFree, HGLOBAL, LPARAM, POINT, RECT, S_FALSE, S_OK, SIZE,
        STG_E_ACCESSDENIED, STG_E_INVALIDFUNCTION, STG_E_READFAULT, WPARAM,
    };
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLEARTYPE_QUALITY, CreateCompatibleDC,
        CreateDIBSection, CreateFontW, CreatePen, CreateSolidBrush, DIB_RGB_COLORS, DeleteDC,
        DeleteObject, DrawTextW, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER,
        FONT_CHARSET, FONT_CLIP_PRECISION, FONT_OUTPUT_PRECISION, PS_SOLID, RoundRect,
        SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, DATADIR_GET, DVASPECT_CONTENT, FORMATETC,
        IAdviseSink, IBindCtx, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumFORMATETC_Impl,
        IEnumSTATDATA, ISequentialStream_Impl, IStream, IStream_Impl, LOCKTYPE, STATFLAG, STATSTG,
        STGC, STGM_READ, STGMEDIUM, STGMEDIUM_0, STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR,
        STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows::Win32::System::Ole::{
        DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, DoDragDrop, IDropSource, IDropSource_Impl,
        OleInitialize, OleUninitialize, ReleaseStgMedium,
    };
    use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetActiveWindow, GetAsyncKeyState, ReleaseCapture, VK_LBUTTON,
    };
    use windows::Win32::UI::Shell::{
        CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, CFSTR_PREFERREDDROPEFFECT, CLSID_DragDropHelper,
        FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE, FD_WRITESTIME, FILEDESCRIPTORW,
        IDataObjectAsyncCapability, IDataObjectAsyncCapability_Impl, IDragSourceHelper,
        SHDRAGIMAGE, SHDoDragDrop,
    };
    use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_LBUTTONUP};
    use windows::core::{
        BOOL, Error as WinError, HRESULT, PCWSTR, Ref, Result as WinResult, implement,
    };

    // Standard Win32 OLE Drag-Drop success status codes.
    const DRAGDROP_S_DROP: HRESULT = HRESULT(0x0004_0100);
    const DRAGDROP_S_CANCEL: HRESULT = HRESULT(0x0004_0101);
    const DRAGDROP_S_USEDEFAULTCURSORS: HRESULT = HRESULT(0x0004_0102);
    const OLE_E_ADVISENOTSUPPORTED: HRESULT = HRESULT(0x8004_0003u32 as i32);

    #[derive(Default)]
    struct DragStats {
        files_streamed: usize,
        bytes_streamed: u64,
        errors: Vec<String>,
        async_started: bool,
        async_finished: bool,
    }

    /// Initiate a non-blocking Windows Shell drag-and-drop operation on the UI STA thread.
    ///
    /// - Shows a crisp floating translucent drag badge + native Windows 11 "Copy to <Folder>" pill.
    /// - Implements `IDataObjectAsyncCapability` so Windows Explorer runs the actual file streaming
    ///   asynchronously on Explorer's own background worker thread, keeping NOVA 100% fluid!
    /// - When Explorer finishes (in `EndOperation`), `on_complete` is called with the verified result.
    /// - Unlocks pointer capture & posts `WM_LBUTTONUP` on return so Slint/winit never sticks.
    pub fn start_virtual_file_drag(
        items: Vec<VirtualDragItem>,
        opener: VirtualStreamOpener,
        on_complete: Option<DragCompletionCallback>,
    ) -> DragDropOutcome {
        if items.is_empty() {
            return DragDropOutcome::Cancelled;
        }

        let item_count = items.len();
        let preview_label = build_drag_preview_label(&items);

        // SAFETY: `OleInitialize(None)` is safe on the UI STA thread; every `Ok(())` is paired
        // with `OleUninitialize()` via RAII guard (or skipped cleanly if already COM-initialized differently).
        let ole_inited = unsafe { OleInitialize(None).is_ok() };
        let _ole_guard = OleGuard(ole_inited);

        let stats = Arc::new(Mutex::new(DragStats::default()));
        let data_obj: IDataObject =
            NovaDataObject::new(items, opener, Arc::clone(&stats), on_complete).into();
        let drop_source: IDropSource = NovaDropSource.into();

        // Attach a sleek translucent floating file badge via Windows' built-in IDragSourceHelper.
        attach_drag_preview_bitmap(&data_obj, &preview_label);

        // SAFETY: `data_obj` and `drop_source` are valid COM objects. `SHDoDragDrop` activates
        // Windows 11 native layered drag visuals + "Copy to <Folder>" tooltip; falls back to `DoDragDrop`.
        let hr = unsafe {
            match SHDoDragDrop(None, &data_obj, Some(&drop_source), DROPEFFECT_COPY) {
                Ok(eff) => {
                    if eff != DROPEFFECT_NONE {
                        DRAGDROP_S_DROP
                    } else {
                        DRAGDROP_S_CANCEL
                    }
                }
                Err(e) if e.code() == DRAGDROP_S_DROP => DRAGDROP_S_DROP,
                Err(e) if e.code() == DRAGDROP_S_CANCEL => DRAGDROP_S_CANCEL,
                Err(_) => {
                    let mut effect = DROPEFFECT_NONE;
                    DoDragDrop(&data_obj, &drop_source, DROPEFFECT_COPY, &mut effect)
                }
            }
        };

        // Ensure Slint/winit cleanly releases pointer state now that Win32's modal drag loop ended.
        release_window_pointer_after_drag();

        let st = stats.lock();
        if st.async_started {
            if st.async_finished {
                DragDropOutcome::Dropped {
                    files_streamed: st.files_streamed,
                    bytes_streamed: st.bytes_streamed,
                    errors: st.errors.clone(),
                }
            } else {
                DragDropOutcome::AsyncStarted { item_count }
            }
        } else if hr == DRAGDROP_S_DROP || st.files_streamed > 0 || !st.errors.is_empty() {
            DragDropOutcome::Dropped {
                files_streamed: st.files_streamed,
                bytes_streamed: st.bytes_streamed,
                errors: st.errors.clone(),
            }
        } else if hr == DRAGDROP_S_CANCEL || hr == S_OK {
            DragDropOutcome::Cancelled
        } else {
            DragDropOutcome::Failed(format!("Win32 drag-drop returned HRESULT 0x{:08x}", hr.0))
        }
    }

    fn build_drag_preview_label(items: &[VirtualDragItem]) -> String {
        let file_count = items.iter().filter(|i| !i.is_directory).count();
        let top_level_name = items
            .first()
            .map(|i| {
                i.relative_path
                    .split('\\')
                    .next()
                    .unwrap_or(&i.relative_path)
                    .to_string()
            })
            .unwrap_or_else(|| "Archive item".into());

        if items.len() == 1 {
            top_level_name
        } else if file_count > 1 {
            format!("{top_level_name}  (+{} items)", items.len() - 1)
        } else {
            top_level_name
        }
    }

    /// Release mouse capture and post a clean `WM_LBUTTONUP` if the physical left button is up,
    /// preventing winit/Slint from staying stuck in a pressed state after `DoDragDrop` swallows mouse-up.
    fn release_window_pointer_after_drag() {
        // SAFETY: Standard Win32 mouse/window API calls on the UI thread.
        unsafe {
            let _ = ReleaseCapture();
            if GetAsyncKeyState(VK_LBUTTON.0 as i32) >= 0 {
                let hwnd = GetActiveWindow();
                if !hwnd.0.is_null() {
                    let _ = PostMessageW(Some(hwnd), WM_LBUTTONUP, WPARAM(0), LPARAM(0));
                }
            }
        }
    }

    /// Render a crisp 240x44 translucent Windows 11 style floating file badge onto an `HBITMAP`
    /// and register it with `CLSID_DragDropHelper` (`IDragSourceHelper::InitializeFromBitmap`).
    fn attach_drag_preview_bitmap(data_obj: &IDataObject, label: &str) {
        const W: i32 = 244;
        const H: i32 = 44;
        // Transparency color key (magenta key used by Windows DragDropHelper).
        const COLOR_KEY: u32 = 0x00FF_00FF;

        // SAFETY: All GDI handles created here are properly selected out and deleted; if
        // `InitializeFromBitmap` succeeds, Windows takes ownership of `hbitmap` per Win32 spec.
        unsafe {
            let Ok(helper) =
                CoCreateInstance::<_, IDragSourceHelper>(&CLSID_DragDropHelper, None, CLSCTX_INPROC_SERVER)
            else {
                return;
            };

            let hdc = CreateCompatibleDC(None);
            if hdc.is_invalid() {
                return;
            }

            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: W,
                    biHeight: -H, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut bits_ptr: *mut c_void = ptr::null_mut();
            let Ok(hbmp) = CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0)
            else {
                let _ = DeleteDC(hdc);
                return;
            };
            if hbmp.is_invalid() || bits_ptr.is_null() {
                let _ = DeleteDC(hdc);
                return;
            }

            let old_bmp = SelectObject(hdc, hbmp.into());

            // Fill background with color key (magenta -> transparent outside rounded card).
            let pixels = std::slice::from_raw_parts_mut(bits_ptr.cast::<u32>(), (W * H) as usize);
            pixels.fill(0x00FF_00FF);

            // Draw sleek rounded card (deep Fluent blue-slate fill + bright blue border).
            let bg_brush = CreateSolidBrush(COLORREF(0x0033_271F)); // BGR: #1F2733
            let border_pen = CreatePen(PS_SOLID, 2, COLORREF(0x00E9_A50E)); // BGR: #0EA5E9
            let old_brush = SelectObject(hdc, bg_brush.into());
            let old_pen = SelectObject(hdc, border_pen.into());
            let _ = RoundRect(hdc, 1, 1, W - 1, H - 1, 12, 12);

            // Draw mini golden folder/file badge on the left.
            let icon_brush = CreateSolidBrush(COLORREF(0x0024_B3F5)); // BGR: #F5B324 golden
            let icon_pen = CreatePen(PS_SOLID, 1, COLORREF(0x0010_86D4));
            let _ = SelectObject(hdc, icon_brush.into());
            let _ = SelectObject(hdc, icon_pen.into());
            let _ = RoundRect(hdc, 12, 11, 34, 33, 5, 5);

            // Draw crisp white Segoe UI filename label.
            let font_name: Vec<u16> = "Segoe UI\0".encode_utf16().collect();
            let font = CreateFontW(
                -15,
                0,
                0,
                0,
                600,
                0,
                0,
                0,
                FONT_CHARSET(0),
                FONT_OUTPUT_PRECISION(0),
                FONT_CLIP_PRECISION(0),
                CLEARTYPE_QUALITY,
                0,
                PCWSTR(font_name.as_ptr()),
            );
            let old_font = SelectObject(hdc, font.into());
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COLORREF(0x00FF_FFFF));
            let mut wide_label: Vec<u16> = label.encode_utf16().collect();
            let mut rc = RECT {
                left: 44,
                top: 4,
                right: W - 12,
                bottom: H - 4,
            };
            let _ = DrawTextW(
                hdc,
                &mut wide_label,
                &mut rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Restore and free temporary GDI objects (keep `hbmp` alive for `InitializeFromBitmap`).
            let _ = SelectObject(hdc, old_font);
            let _ = SelectObject(hdc, old_brush);
            let _ = SelectObject(hdc, old_pen);
            let _ = SelectObject(hdc, old_bmp);
            let _ = DeleteObject(font.into());
            let _ = DeleteObject(icon_brush.into());
            let _ = DeleteObject(icon_pen.into());
            let _ = DeleteObject(bg_brush.into());
            let _ = DeleteObject(border_pen.into());
            let _ = DeleteDC(hdc);

            let shdi = SHDRAGIMAGE {
                sizeDragImage: SIZE { cx: W, cy: H },
                ptOffset: POINT { x: 24, y: H / 2 },
                hbmpDragImage: hbmp,
                crColorKey: COLORREF(COLOR_KEY),
            };

            if helper.InitializeFromBitmap(&shdi, data_obj).is_err() {
                // Only free `hbmp` if Windows did not take ownership.
                let _ = DeleteObject(hbmp.into());
            }
        }
    }

    struct OleGuard(bool);
    impl Drop for OleGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Paired 1:1 with a successful `OleInitialize(None)` on the same thread.
                unsafe { OleUninitialize() };
            }
        }
    }

    // ==================== IDropSource ====================

    #[implement(IDropSource)]
    struct NovaDropSource;

    impl IDropSource_Impl for NovaDropSource_Impl {
        fn QueryContinueDrag(
            &self,
            fescapepressed: BOOL,
            grfkeystate: MODIFIERKEYS_FLAGS,
        ) -> HRESULT {
            if fescapepressed.as_bool() {
                return DRAGDROP_S_CANCEL;
            }
            if (grfkeystate.0 & MK_LBUTTON.0) == 0 {
                return DRAGDROP_S_DROP;
            }
            S_OK
        }

        fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    // ==================== IEnumFORMATETC ====================

    #[derive(Clone, Copy)]
    struct FormatSpec {
        cf_format: u16,
        dw_aspect: u32,
        lindex: i32,
        tymed: u32,
    }

    impl FormatSpec {
        fn to_formatetc(self) -> FORMATETC {
            FORMATETC {
                cfFormat: self.cf_format,
                ptd: ptr::null_mut(),
                dwAspect: self.dw_aspect,
                lindex: self.lindex,
                tymed: self.tymed,
            }
        }
    }

    #[implement(IEnumFORMATETC)]
    struct NovaFormatEnum {
        formats: Vec<FormatSpec>,
        cursor: Mutex<usize>,
    }

    impl IEnumFORMATETC_Impl for NovaFormatEnum_Impl {
        fn Next(&self, celt: u32, rgelt: *mut FORMATETC, pceltfetched: *mut u32) -> HRESULT {
            if rgelt.is_null() {
                return E_POINTER;
            }
            let mut cur = self.cursor.lock();
            let mut fetched = 0u32;
            while fetched < celt && *cur < self.formats.len() {
                // SAFETY: Caller allocated `rgelt` for at least `celt` `FORMATETC` elements.
                unsafe {
                    ptr::write(
                        rgelt.add(fetched as usize),
                        self.formats[*cur].to_formatetc(),
                    );
                }
                *cur += 1;
                fetched += 1;
            }
            if !pceltfetched.is_null() {
                // SAFETY: Caller supplied valid writable `pceltfetched` pointer.
                unsafe { *pceltfetched = fetched };
            }
            if fetched == celt { S_OK } else { S_FALSE }
        }

        fn Skip(&self, celt: u32) -> WinResult<()> {
            let mut cur = self.cursor.lock();
            let next = (*cur).saturating_add(celt as usize);
            if next <= self.formats.len() {
                *cur = next;
                Ok(())
            } else {
                *cur = self.formats.len();
                Err(WinError::from(S_FALSE))
            }
        }

        fn Reset(&self) -> WinResult<()> {
            *self.cursor.lock() = 0;
            Ok(())
        }

        fn Clone(&self) -> WinResult<IEnumFORMATETC> {
            let pos = *self.cursor.lock();
            let cloned = NovaFormatEnum {
                formats: self.formats.clone(),
                cursor: Mutex::new(pos),
            };
            Ok(cloned.into())
        }
    }

    // ==================== Streaming IStream ====================

    struct StreamState {
        reader: Option<Box<dyn Read + Send>>,
        pos: u64,
        eof_reached: bool,
    }

    #[implement(IStream)]
    struct NovaVirtualStream {
        item_name: String,
        size: u64,
        mtime: FILETIME,
        state: Mutex<StreamState>,
        stats: Arc<Mutex<DragStats>>,
    }

    impl ISequentialStream_Impl for NovaVirtualStream_Impl {
        fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
            if pv.is_null() {
                return E_POINTER;
            }
            if cb == 0 {
                if !pcbread.is_null() {
                    // SAFETY: Caller provided a valid writable pointer.
                    unsafe { *pcbread = 0 };
                }
                return S_OK;
            }

            let mut st = self.state.lock();
            if st.eof_reached || st.reader.is_none() {
                if !pcbread.is_null() {
                    // SAFETY: Caller provided a valid writable pointer.
                    unsafe { *pcbread = 0 };
                }
                return S_FALSE;
            }

            // SAFETY: Caller guarantees `pv` points to at least `cb` writable bytes.
            let out_buf = unsafe { std::slice::from_raw_parts_mut(pv as *mut u8, cb as usize) };
            let mut total_read = 0usize;

            while total_read < out_buf.len() {
                let reader = match st.reader.as_mut() {
                    Some(r) => r,
                    None => break,
                };
                match reader.read(&mut out_buf[total_read..]) {
                    Ok(0) => {
                        st.eof_reached = true;
                        st.reader = None;
                        break;
                    }
                    Ok(n) => {
                        total_read += n;
                    }
                    Err(e) => {
                        st.eof_reached = true;
                        st.reader = None;
                        self.stats
                            .lock()
                            .errors
                            .push(format!("{}: {e}", self.item_name));
                        if !pcbread.is_null() {
                            // SAFETY: Caller provided a valid writable pointer.
                            unsafe { *pcbread = 0 };
                        }
                        return STG_E_READFAULT;
                    }
                }
            }

            st.pos = st.pos.saturating_add(total_read as u64);
            self.stats.lock().bytes_streamed += total_read as u64;

            if !pcbread.is_null() {
                // SAFETY: Caller provided a valid writable pointer.
                unsafe { *pcbread = total_read as u32 };
            }
            if total_read == cb as usize { S_OK } else { S_FALSE }
        }

        fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> HRESULT {
            STG_E_ACCESSDENIED
        }
    }

    impl IStream_Impl for NovaVirtualStream_Impl {
        fn Seek(
            &self,
            dlibmove: i64,
            dworigin: STREAM_SEEK,
            plibnewposition: *mut u64,
        ) -> WinResult<()> {
            let st = self.state.lock();
            let new_pos = match dworigin {
                STREAM_SEEK_CUR if dlibmove == 0 => st.pos,
                STREAM_SEEK_SET if dlibmove >= 0 && (dlibmove as u64) == st.pos => st.pos,
                STREAM_SEEK_END if dlibmove == 0 => self.size,
                _ => return Err(WinError::from(STG_E_INVALIDFUNCTION)),
            };
            if !plibnewposition.is_null() {
                // SAFETY: Caller provided a valid writable `u64` out-pointer.
                unsafe { *plibnewposition = new_pos };
            }
            Ok(())
        }

        fn SetSize(&self, _libnewsize: u64) -> WinResult<()> {
            Err(WinError::from(STG_E_ACCESSDENIED))
        }

        fn CopyTo(
            &self,
            _pstm: Ref<'_, IStream>,
            _cb: u64,
            _pcbread: *mut u64,
            _pcbwritten: *mut u64,
        ) -> WinResult<()> {
            Err(WinError::from(E_NOTIMPL))
        }

        fn Commit(&self, _grfcommitflags: &STGC) -> WinResult<()> {
            Ok(())
        }

        fn Revert(&self) -> WinResult<()> {
            Err(WinError::from(E_NOTIMPL))
        }

        fn LockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: &LOCKTYPE) -> WinResult<()> {
            Err(WinError::from(STG_E_INVALIDFUNCTION))
        }

        fn UnlockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: u32) -> WinResult<()> {
            Err(WinError::from(STG_E_INVALIDFUNCTION))
        }

        fn Stat(&self, pstatstg: *mut STATSTG, _grfstatflag: &STATFLAG) -> WinResult<()> {
            if pstatstg.is_null() {
                return Err(WinError::from(E_POINTER));
            }
            // SAFETY: Caller provided a valid writable `STATSTG` pointer.
            unsafe {
                *pstatstg = STATSTG {
                    pwcsName: windows::core::PWSTR::null(),
                    r#type: STGTY_STREAM.0 as u32,
                    cbSize: self.size,
                    mtime: self.mtime,
                    ctime: self.mtime,
                    atime: self.mtime,
                    grfMode: STGM_READ,
                    grfLocksSupported: 0,
                    clsid: Default::default(),
                    grfStateBits: 0,
                    reserved: 0,
                };
            }
            Ok(())
        }

        fn Clone(&self) -> WinResult<IStream> {
            Err(WinError::from(E_NOTIMPL))
        }
    }

    // ==================== IDataObject + IDataObjectAsyncCapability ====================

    struct StoredMedium {
        format: FormatSpec,
        medium: STGMEDIUM,
    }

    // SAFETY: `StoredMedium` is exclusively accessed behind a `Mutex` inside `NovaDataObject`
    // and only stores owned Win32 global handles / COM data released on `Drop`.
    unsafe impl Send for StoredMedium {}
    unsafe impl Sync for StoredMedium {}

    impl Drop for StoredMedium {
        fn drop(&mut self) {
            // SAFETY: Releases owned `STGMEDIUM` transferred via `IDataObject::SetData`.
            unsafe { ReleaseStgMedium(&mut self.medium) };
        }
    }

    #[implement(IDataObject, IDataObjectAsyncCapability)]
    struct NovaDataObject {
        items: Vec<VirtualDragItem>,
        opener: VirtualStreamOpener,
        stats: Arc<Mutex<DragStats>>,
        on_complete: Option<DragCompletionCallback>,
        async_enabled: AtomicBool,
        in_async_op: AtomicBool,
        cf_descriptor: u16,
        cf_contents: u16,
        cf_preferred_effect: u16,
        extras: Mutex<Vec<StoredMedium>>,
    }

    impl NovaDataObject {
        fn new(
            items: Vec<VirtualDragItem>,
            opener: VirtualStreamOpener,
            stats: Arc<Mutex<DragStats>>,
            on_complete: Option<DragCompletionCallback>,
        ) -> Self {
            // SAFETY: `RegisterClipboardFormatW` accepts valid static null-terminated UTF-16 constants.
            let (cf_descriptor, cf_contents, cf_preferred_effect) = unsafe {
                (
                    RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) as u16,
                    RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16,
                    RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT) as u16,
                )
            };
            Self {
                items,
                opener,
                stats,
                on_complete,
                async_enabled: AtomicBool::new(true),
                in_async_op: AtomicBool::new(false),
                cf_descriptor,
                cf_contents,
                cf_preferred_effect,
                extras: Mutex::new(Vec::new()),
            }
        }
    }

    impl IDataObjectAsyncCapability_Impl for NovaDataObject_Impl {
        fn SetAsyncMode(&self, fdoopasync: BOOL) -> WinResult<()> {
            self.async_enabled.store(fdoopasync.as_bool(), Ordering::SeqCst);
            Ok(())
        }

        fn GetAsyncMode(&self) -> WinResult<BOOL> {
            Ok(BOOL::from(self.async_enabled.load(Ordering::SeqCst)))
        }

        fn StartOperation(&self, _pbcreserved: Ref<'_, IBindCtx>) -> WinResult<()> {
            self.in_async_op.store(true, Ordering::SeqCst);
            self.stats.lock().async_started = true;
            Ok(())
        }

        fn InOperation(&self) -> WinResult<BOOL> {
            Ok(BOOL::from(self.in_async_op.load(Ordering::SeqCst)))
        }

        fn EndOperation(
            &self,
            hresult: HRESULT,
            _pbcreserved: Ref<'_, IBindCtx>,
            dweffects: u32,
        ) -> WinResult<()> {
            self.in_async_op.store(false, Ordering::SeqCst);
            let outcome = {
                let mut st = self.stats.lock();
                st.async_finished = true;
                if !st.errors.is_empty() || st.files_streamed > 0 {
                    DragDropOutcome::Dropped {
                        files_streamed: st.files_streamed,
                        bytes_streamed: st.bytes_streamed,
                        errors: st.errors.clone(),
                    }
                } else if hresult.is_err() {
                    DragDropOutcome::Failed(format!(
                        "Windows Explorer reported transfer error 0x{:08x}",
                        hresult.0
                    ))
                } else if dweffects == 0 {
                    DragDropOutcome::Cancelled
                } else {
                    DragDropOutcome::Dropped {
                        files_streamed: st.files_streamed,
                        bytes_streamed: st.bytes_streamed,
                        errors: Vec::new(),
                    }
                }
            };
            if let Some(ref cb) = self.on_complete {
                cb(outcome);
            }
            Ok(())
        }
    }

    impl IDataObject_Impl for NovaDataObject_Impl {
        fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
            if pformatetcin.is_null() {
                return Err(WinError::from(E_INVALIDARG));
            }
            // SAFETY: Caller provided a valid `FORMATETC` pointer.
            let fmt = unsafe { *pformatetcin };

            if fmt.dwAspect != DVASPECT_CONTENT.0 {
                return Err(WinError::from(DV_E_FORMATETC));
            }

            // 1. CFSTR_FILEDESCRIPTORW -> HGLOBAL containing FILEGROUPDESCRIPTORW
            if fmt.cfFormat == self.cf_descriptor {
                if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                    return Err(WinError::from(DV_E_TYMED));
                }
                let hglobal = build_file_group_descriptor_hglobal(&self.items)?;
                return Ok(STGMEDIUM {
                    tymed: TYMED_HGLOBAL.0 as u32,
                    u: STGMEDIUM_0 { hGlobal: hglobal },
                    pUnkForRelease: ManuallyDrop::new(None),
                });
            }

            // 2. CFSTR_FILECONTENTS -> Streaming TYMED_ISTREAM for item `lindex`
            if fmt.cfFormat == self.cf_contents {
                if (fmt.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                    return Err(WinError::from(DV_E_TYMED));
                }
                if fmt.lindex < 0 || (fmt.lindex as usize) >= self.items.len() {
                    return Err(WinError::from(DV_E_LINDEX));
                }
                let item = &self.items[fmt.lindex as usize];
                if item.is_directory {
                    return Err(WinError::from(DV_E_LINDEX));
                }

                let reader = match (self.opener)(item) {
                    Ok(r) => r,
                    Err(msg) => {
                        self.stats
                            .lock()
                            .errors
                            .push(format!("{}: {msg}", item.relative_path));
                        return Err(WinError::from(E_FAIL));
                    }
                };
                self.stats.lock().files_streamed += 1;

                let stream: IStream = NovaVirtualStream {
                    item_name: item.relative_path.clone(),
                    size: item.size,
                    mtime: unix_to_filetime(item.modified_unix_secs),
                    state: Mutex::new(StreamState {
                        reader: Some(reader),
                        pos: 0,
                        eof_reached: false,
                    }),
                    stats: Arc::clone(&self.stats),
                }
                .into();

                return Ok(STGMEDIUM {
                    tymed: TYMED_ISTREAM.0 as u32,
                    u: STGMEDIUM_0 {
                        pstm: ManuallyDrop::new(Some(stream)),
                    },
                    pUnkForRelease: ManuallyDrop::new(None),
                });
            }

            // 3. CFSTR_PREFERREDDROPEFFECT -> DROPEFFECT_COPY
            if fmt.cfFormat == self.cf_preferred_effect {
                if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                    return Err(WinError::from(DV_E_TYMED));
                }
                let hglobal = alloc_hglobal_bytes(&DROPEFFECT_COPY.0.to_le_bytes())?;
                return Ok(STGMEDIUM {
                    tymed: TYMED_HGLOBAL.0 as u32,
                    u: STGMEDIUM_0 { hGlobal: hglobal },
                    pUnkForRelease: ManuallyDrop::new(None),
                });
            }

            // 4. Extra Shell helper formats previously attached via SetData
            //    (DragImageBits, DragContext, DragWindow, IsShowingLayered, DropDescription)
            let extras = self.extras.lock();
            if let Some(stored) = extras
                .iter()
                .find(|s| s.format.cf_format == fmt.cfFormat && (s.format.tymed & fmt.tymed) != 0)
            {
                if stored.medium.tymed == TYMED_HGLOBAL.0 as u32 {
                    // SAFETY: Cloning HGLOBAL bytes from an owned `TYMED_HGLOBAL` medium.
                    let cloned = unsafe { clone_hglobal(stored.medium.u.hGlobal)? };
                    return Ok(STGMEDIUM {
                        tymed: TYMED_HGLOBAL.0 as u32,
                        u: STGMEDIUM_0 { hGlobal: cloned },
                        pUnkForRelease: ManuallyDrop::new(None),
                    });
                }
            }

            Err(WinError::from(DV_E_FORMATETC))
        }

        fn GetDataHere(
            &self,
            _pformatetc: *const FORMATETC,
            _pmedium: *mut STGMEDIUM,
        ) -> WinResult<()> {
            Err(WinError::from(E_NOTIMPL))
        }

        fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
            if pformatetc.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: Caller supplied valid `FORMATETC` pointer.
            let fmt = unsafe { *pformatetc };
            if fmt.dwAspect != DVASPECT_CONTENT.0 {
                return DV_E_FORMATETC;
            }
            if fmt.cfFormat == self.cf_descriptor {
                return if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0 {
                    S_OK
                } else {
                    DV_E_TYMED
                };
            }
            if fmt.cfFormat == self.cf_contents {
                if (fmt.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                    return DV_E_TYMED;
                }
                if fmt.lindex == -1 || (fmt.lindex >= 0 && (fmt.lindex as usize) < self.items.len())
                {
                    return S_OK;
                }
                return DV_E_LINDEX;
            }
            if fmt.cfFormat == self.cf_preferred_effect {
                return if (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0 {
                    S_OK
                } else {
                    DV_E_TYMED
                };
            }
            let extras = self.extras.lock();
            if extras
                .iter()
                .any(|s| s.format.cf_format == fmt.cfFormat && (s.format.tymed & fmt.tymed) != 0)
            {
                return S_OK;
            }
            DV_E_FORMATETC
        }

        fn GetCanonicalFormatEtc(
            &self,
            _pformatectin: *const FORMATETC,
            pformatetcout: *mut FORMATETC,
        ) -> HRESULT {
            if !pformatetcout.is_null() {
                // SAFETY: Per COM spec, clear `ptd` on output when returning DATA_S_SAMEFORMATETC.
                unsafe { (*pformatetcout).ptd = ptr::null_mut() };
            }
            HRESULT(0x0004_0130) // DATA_S_SAMEFORMATETC
        }

        fn SetData(
            &self,
            pformatetc: *const FORMATETC,
            pmedium: *const STGMEDIUM,
            frelease: BOOL,
        ) -> WinResult<()> {
            if pformatetc.is_null() || pmedium.is_null() {
                return Err(WinError::from(E_INVALIDARG));
            }
            // SAFETY: Caller provided valid `pformatetc` and `pmedium`.
            let fmt = unsafe { *pformatetc };
            let med = if frelease.as_bool() {
                // Caller transfers ownership directly to us.
                unsafe { ptr::read(pmedium) }
            } else {
                // Caller retains ownership -> clone HGLOBAL payload safely (used by Shell DragDropHelper).
                let src = unsafe { &*pmedium };
                if src.tymed == TYMED_HGLOBAL.0 as u32 {
                    let cloned = unsafe { clone_hglobal(src.u.hGlobal)? };
                    STGMEDIUM {
                        tymed: TYMED_HGLOBAL.0 as u32,
                        u: STGMEDIUM_0 { hGlobal: cloned },
                        pUnkForRelease: ManuallyDrop::new(None),
                    }
                } else {
                    return Err(WinError::from(E_NOTIMPL));
                }
            };

            let spec = FormatSpec {
                cf_format: fmt.cfFormat,
                dw_aspect: fmt.dwAspect,
                lindex: fmt.lindex,
                tymed: fmt.tymed,
            };
            let mut extras = self.extras.lock();
            extras.retain(|s| s.format.cf_format != spec.cf_format);
            extras.push(StoredMedium {
                format: spec,
                medium: med,
            });
            Ok(())
        }

        fn EnumFormatEtc(&self, dwdirection: u32) -> WinResult<IEnumFORMATETC> {
            if dwdirection != DATADIR_GET.0 as u32 {
                return Err(WinError::from(E_NOTIMPL));
            }
            let mut formats = vec![
                FormatSpec {
                    cf_format: self.cf_descriptor,
                    dw_aspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL.0 as u32,
                },
                FormatSpec {
                    cf_format: self.cf_contents,
                    dw_aspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_ISTREAM.0 as u32,
                },
                FormatSpec {
                    cf_format: self.cf_preferred_effect,
                    dw_aspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL.0 as u32,
                },
            ];
            for extra in self.extras.lock().iter() {
                formats.push(extra.format);
            }
            let enumerator = NovaFormatEnum {
                formats,
                cursor: Mutex::new(0),
            };
            Ok(enumerator.into())
        }

        fn DAdvise(
            &self,
            _pformatetc: *const FORMATETC,
            _advf: u32,
            _padvsink: Ref<'_, IAdviseSink>,
        ) -> WinResult<u32> {
            Err(WinError::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn DUnadvise(&self, _dwconnection: u32) -> WinResult<()> {
            Err(WinError::from(OLE_E_ADVISENOTSUPPORTED))
        }

        fn EnumDAdvise(&self) -> WinResult<IEnumSTATDATA> {
            Err(WinError::from(OLE_E_ADVISENOTSUPPORTED))
        }
    }

    // ==================== HGLOBAL & FILEDESCRIPTORW Helpers ====================

    pub(super) fn build_file_group_descriptor_bytes(items: &[VirtualDragItem]) -> Vec<u8> {
        let count = items.len() as u32;
        let desc_size = size_of::<FILEDESCRIPTORW>();
        let total_size = size_of::<u32>() + items.len() * desc_size;
        let mut buf = vec![0u8; total_size];
        buf[..4].copy_from_slice(&count.to_le_bytes());

        for (idx, item) in items.iter().enumerate() {
            let mut fd = FILEDESCRIPTORW::default();
            let mut flags =
                (FD_ATTRIBUTES.0 as u32) | (FD_PROGRESSUI.0 as u32) | (FD_UNICODE.0 as u32);
            if item.is_directory {
                fd.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY.0;
            } else {
                fd.dwFileAttributes = FILE_ATTRIBUTE_NORMAL.0;
                if item.size > 0 {
                    flags |= FD_FILESIZE.0 as u32;
                    fd.nFileSizeHigh = (item.size >> 32) as u32;
                    fd.nFileSizeLow = (item.size & 0xFFFF_FFFF) as u32;
                }
            }
            if item.modified_unix_secs.is_some() {
                flags |= FD_WRITESTIME.0 as u32;
                fd.ftLastWriteTime = unix_to_filetime(item.modified_unix_secs);
            }
            fd.dwFlags = flags;

            let win_rel = item.relative_path.replace('/', "\\");
            let mut wide: Vec<u16> = win_rel.encode_utf16().take(259).collect();
            wide.push(0);
            let mut name_arr = [0u16; 260];
            name_arr[..wide.len()].copy_from_slice(&wide);
            fd.cFileName = name_arr;

            let offset = 4 + idx * desc_size;
            // SAFETY: `fd` is a plain-old-data C struct and `buf` has exact space `total_size`.
            unsafe {
                ptr::copy_nonoverlapping(
                    (&fd as *const FILEDESCRIPTORW).cast::<u8>(),
                    buf.as_mut_ptr().add(offset),
                    desc_size,
                );
            }
        }
        buf
    }

    fn build_file_group_descriptor_hglobal(items: &[VirtualDragItem]) -> WinResult<HGLOBAL> {
        let bytes = build_file_group_descriptor_bytes(items);
        alloc_hglobal_bytes(&bytes)
    }

    fn alloc_hglobal_bytes(bytes: &[u8]) -> WinResult<HGLOBAL> {
        // SAFETY: Standard Win32 `GlobalAlloc`/`GlobalLock`/`GlobalUnlock` sequence.
        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len().max(1))?;
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                let _ = GlobalFree(Some(hmem));
                return Err(WinError::from(E_FAIL));
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            let _ = GlobalUnlock(hmem);
            Ok(hmem)
        }
    }

    unsafe fn clone_hglobal(src: HGLOBAL) -> WinResult<HGLOBAL> {
        unsafe {
            let size = GlobalSize(src);
            if size == 0 {
                return Err(WinError::from(E_FAIL));
            }
            let src_ptr = GlobalLock(src);
            if src_ptr.is_null() {
                return Err(WinError::from(E_FAIL));
            }
            let slice = std::slice::from_raw_parts(src_ptr.cast::<u8>(), size);
            let res = alloc_hglobal_bytes(slice);
            let _ = GlobalUnlock(src);
            res
        }
    }

    fn unix_to_filetime(unix_secs: Option<i64>) -> FILETIME {
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        let secs = unix_secs.unwrap_or(0).max(0) as u64;
        let ticks = secs.saturating_mul(10_000_000).saturating_add(EPOCH_DIFF_100NS);
        FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Cursor;
        use windows::core::Interface;

        #[test]
        fn data_object_supports_async_capability_and_streams_virtual_file_contents() {
            let payload = b"NOVA Archive direct async OLE virtual file stream test!".to_vec();
            let items = vec![
                VirtualDragItem {
                    relative_path: "folder".into(),
                    archive_entry_path: "folder/".into(),
                    is_directory: true,
                    size: 0,
                    modified_unix_secs: Some(1_700_000_000),
                },
                VirtualDragItem {
                    relative_path: "folder\\hello.txt".into(),
                    archive_entry_path: "folder/hello.txt".into(),
                    is_directory: false,
                    size: payload.len() as u64,
                    modified_unix_secs: Some(1_700_000_000),
                },
            ];

            let payload_clone = payload.clone();
            let opener: VirtualStreamOpener = Arc::new(move |item| {
                assert_eq!(item.archive_entry_path, "folder/hello.txt");
                Ok(Box::new(Cursor::new(payload_clone.clone())))
            });

            let completed = Arc::new(Mutex::new(None::<DragDropOutcome>));
            let completed_clone = Arc::clone(&completed);
            let on_complete: DragCompletionCallback = Arc::new(move |outcome| {
                *completed_clone.lock() = Some(outcome);
            });

            // 1. Descriptor bytes have exact FILEGROUPDESCRIPTORW size (4 + 2 * sizeof(FILEDESCRIPTORW))
            let desc_bytes = build_file_group_descriptor_bytes(&items);
            assert_eq!(desc_bytes.len(), 4 + 2 * size_of::<FILEDESCRIPTORW>());
            assert_eq!(u32::from_le_bytes(desc_bytes[..4].try_into().unwrap()), 2);

            let stats = Arc::new(Mutex::new(DragStats::default()));
            let obj: IDataObject =
                NovaDataObject::new(items, opener, Arc::clone(&stats), Some(on_complete)).into();

            // 2. Verify IDataObjectAsyncCapability works (prevents UI freezing during Explorer copy!)
            let async_cap: IDataObjectAsyncCapability =
                obj.cast().expect("QueryInterface IDataObjectAsyncCapability");
            assert!(unsafe { async_cap.GetAsyncMode() }.unwrap().as_bool());
            unsafe { async_cap.StartOperation(None) }.expect("StartOperation");
            assert!(unsafe { async_cap.InOperation() }.unwrap().as_bool());

            let cf_desc = unsafe { RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) as u16 };
            let cf_cont = unsafe { RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16 };

            // 3. GetData for CFSTR_FILEDESCRIPTORW
            let fmt_desc = FORMATETC {
                cfFormat: cf_desc,
                ptd: ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            };
            assert_eq!(unsafe { obj.QueryGetData(&fmt_desc) }, S_OK);
            let mut med_desc = unsafe { obj.GetData(&fmt_desc) }.expect("GetData descriptor");
            assert_eq!(med_desc.tymed, TYMED_HGLOBAL.0 as u32);
            unsafe { ReleaseStgMedium(&mut med_desc) };

            // 4. GetData for CFSTR_FILECONTENTS (lindex = 1 -> hello.txt) returns live IStream!
            let fmt_cont = FORMATETC {
                cfFormat: cf_cont,
                ptd: ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: 1,
                tymed: TYMED_ISTREAM.0 as u32,
            };
            assert_eq!(unsafe { obj.QueryGetData(&fmt_cont) }, S_OK);
            let mut med_stream = unsafe { obj.GetData(&fmt_cont) }.expect("GetData stream");
            assert_eq!(med_stream.tymed, TYMED_ISTREAM.0 as u32);

            let stream = unsafe { med_stream.u.pstm.as_ref() }
                .expect("IStream present")
                .clone();

            let mut stat = STATSTG::default();
            unsafe { stream.Stat(&mut stat, STATFLAG(1)) }.expect("IStream::Stat");
            assert_eq!(stat.cbSize, payload.len() as u64);

            let mut out = Vec::new();
            let mut chunk = [0u8; 16];
            loop {
                let mut read = 0u32;
                let hr = unsafe {
                    stream.Read(chunk.as_mut_ptr().cast(), chunk.len() as u32, Some(&mut read))
                };
                if read == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..read as usize]);
                if hr == S_FALSE {
                    break;
                }
            }
            assert_eq!(out, payload);
            unsafe { ReleaseStgMedium(&mut med_stream) };

            // 5. Explorer signals EndOperation -> triggers completion callback with exact stats!
            unsafe { async_cap.EndOperation(S_OK, None, DROPEFFECT_COPY.0) }.expect("EndOperation");
            assert!(!unsafe { async_cap.InOperation() }.unwrap().as_bool());
            match completed.lock().as_ref().expect("on_complete fired") {
                DragDropOutcome::Dropped {
                    files_streamed,
                    bytes_streamed,
                    errors,
                } => {
                    assert_eq!(*files_streamed, 1);
                    assert_eq!(*bytes_streamed, payload.len() as u64);
                    assert!(errors.is_empty());
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
    }
}

#[cfg(windows)]
pub use win_ole::start_virtual_file_drag;

#[cfg(not(windows))]
pub fn start_virtual_file_drag(
    _items: Vec<VirtualDragItem>,
    _opener: VirtualStreamOpener,
    _on_complete: Option<DragCompletionCallback>,
) -> DragDropOutcome {
    DragDropOutcome::Failed("OLE drag-out is only supported on Windows".into())
}
