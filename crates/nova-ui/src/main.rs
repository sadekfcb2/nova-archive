#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod cli;
mod drag_bridge;
mod i18n_bind;
mod logging;
mod preview;

use chrono::{DateTime, Local};
use cli::{LaunchAction, parse_and_handle_cli};
use directories::UserDirs;
use i18n_bind::apply_language;
use logging::{export_diagnostic_bundle, init_logging};
use nova_compress::CompressionRequest;
use nova_core::{
    AppConfig, ArchiveEntry, ArchiveFormat, ArchiveMetadata, CompressionLevel,
    CompressionMethodChoice, EncryptionMethod, EntryKind, Language, OverwritePolicy,
    PerformanceMode, SecretPassword, ThemeMode, format_bytes, format_duration_ms,
};
use nova_extract::{DestinationMode, ExtractionRequest, archive_stem_name, inspect_archive};
use nova_formats::all_capabilities;
use nova_platform::{
    DragCompletionCallback, DragDropOutcome, current_process_memory, install_context_menu,
    is_context_menu_installed, open_with_default_app, pick_archive_file, pick_folder,
    pick_save_archive, pick_source_files, register_file_associations, start_virtual_file_drag,
    uninstall_context_menu, unregister_file_associations,
};
use nova_queue::{TaskManager, TaskPayload, TaskPriority, TaskState};
use nova_storage::NovaDatabase;
use parking_lot::Mutex;
use slint::{
    ComponentHandle, Image as SlintImage, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer,
    SharedString, VecModel,
};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

slint::include_modules!();

const DEFAULT_ASSOC_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "iso", "lzh", "arj", "cpio",
];

#[derive(Clone)]
struct LocalFsItem {
    path: PathBuf,
    name: String,
    is_dir: bool,
    is_archive: bool,
    size: u64,
    modified: Option<DateTime<Local>>,
    ext_label: String,
    icon_kind: i32,
}

struct BrowserState {
    /// Current local folder displayed when `archive_path` is `None` (and returned to on exiting an archive).
    local_dir: PathBuf,
    local_items: Vec<LocalFsItem>,
    selected_local_paths: HashSet<String>,

    /// Currently opened archive (when `Some`, the table displays archive contents).
    archive_path: Option<PathBuf>,
    metadata: Option<ArchiveMetadata>,
    all_entries: Vec<ArchiveEntry>,
    selected_indices: HashSet<usize>,
    folder_prefix: String,
    search_query: String,
    sort_index: usize,
}

impl Default for BrowserState {
    fn default() -> Self {
        let start_dir = UserDirs::new()
            .and_then(|u| {
                u.desktop_dir()
                    .map(Path::to_path_buf)
                    .or_else(|| Some(u.home_dir().to_path_buf()))
            })
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("C:\\"));

        Self {
            local_dir: start_dir,
            local_items: Vec::new(),
            selected_local_paths: HashSet::new(),
            archive_path: None,
            metadata: None,
            all_entries: Vec::new(),
            selected_indices: HashSet::new(),
            folder_prefix: String::new(),
            search_query: String::new(),
            sort_index: 0,
        }
    }
}

struct AppContext {
    config: Mutex<AppConfig>,
    db: Arc<NovaDatabase>,
    queue: Arc<TaskManager>,
    browser: Mutex<BrowserState>,
    compress_sources: Mutex<Vec<PathBuf>>,
    log_dir: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let log_handle = init_logging();

    // Handle CLI & shell verbs before initializing GUI runtime.
    let launch = parse_and_handle_cli();
    if let LaunchAction::CliHandled(exit_code) = launch {
        std::process::exit(exit_code);
    }

    let db = Arc::new(NovaDatabase::open_default()?);
    let config = db.load_config().unwrap_or_default();
    let queue = TaskManager::new(
        Some(Arc::clone(&db)),
        config.performance.mode,
        config.appearance.language,
        config.integrity.retain_reports_count,
    );

    let ctx = Arc::new(AppContext {
        config: Mutex::new(config.clone()),
        db,
        queue,
        browser: Mutex::new(BrowserState::default()),
        compress_sources: Mutex::new(Vec::new()),
        log_dir: log_handle.log_dir.clone(),
    });

    let window = MainWindow::new()?;
    let weak_win = window.as_weak();

    // Apply theme (syncing both Theme & native Slint Fluent Palette!), language, settings, & places.
    apply_theme(&window, config.appearance.theme);
    apply_language(&window, config.appearance.language);
    populate_settings_ui(&window, &config);
    populate_capabilities_ui(&window);
    populate_quick_places_ui(&window, config.appearance.language);
    refresh_recent_ui(&window, &ctx);
    refresh_reports_ui(&window, &ctx);
    refresh_tasks_ui(&window, &ctx);

    // Load initial local directory immediately (WinRAR-style landing workspace).
    {
        let start_dir = ctx.browser.lock().local_dir.clone();
        load_local_directory(&window, &ctx, start_dir);
    }

    // Wire background TaskManager state changes cleanly back to Slint's event loop.
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        ctx.queue.set_change_listener(Arc::new(move || {
            let w2 = w.clone();
            let c2 = Arc::clone(&c);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = w2.upgrade() {
                    refresh_tasks_ui(&win, &c2);
                    refresh_reports_ui(&win, &c2);
                }
            });
        }));
    }

    // Periodic 1s telemetry refresh for live process working set RAM.
    let ram_timer = slint::Timer::default();
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        ram_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(1),
            move || {
                if let Some(win) = w.upgrade() {
                    let lang = c.config.lock().appearance.language;
                    let mem = current_process_memory();
                    win.set_ram_usage_text(
                        format!("RAM: {}", format_bytes(mem.working_set_bytes, lang)).into(),
                    );
                }
            },
        );
    }

    // --- Theme & Language Toggles ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_toggle_theme(move || {
            if let Some(win) = w.upgrade() {
                let mut cfg = c.config.lock();
                let next_dark = !win.global::<Theme>().get_dark_mode();
                cfg.appearance.theme = if next_dark {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                };
                apply_theme(&win, cfg.appearance.theme);
                win.set_set_theme_index(if next_dark { 1 } else { 2 });
                let _ = c.db.save_config(&cfg);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_toggle_language(move || {
            if let Some(win) = w.upgrade() {
                let mut cfg = c.config.lock();
                cfg.appearance.language = match cfg.appearance.language {
                    Language::En => Language::Ar,
                    Language::Ar => Language::En,
                };
                let lang = cfg.appearance.language;
                apply_language(&win, lang);
                populate_quick_places_ui(&win, lang);
                win.set_set_language_index(if lang == Language::Ar { 1 } else { 0 });
                c.queue.set_language(lang);
                let _ = c.db.save_config(&cfg);
                drop(cfg);
                refresh_browser_view(&win, &c);
                refresh_tasks_ui(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_dismiss_banner(move || {
            if let Some(win) = w.upgrade() {
                win.set_banner_visible(false);
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_preview_close(move || {
            if let Some(win) = w.upgrade() {
                win.set_preview_visible(false);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_preview_extract_entry(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let entry_path = win.get_preview_entry_path().to_string();
            let Some(archive) = c.browser.lock().archive_path.clone() else {
                return;
            };
            if entry_path.is_empty() {
                return;
            }
            if let Some(dest) = pick_folder("Extract File To...") {
                let mut sel = HashSet::new();
                sel.insert(entry_path);
                win.set_preview_visible(false);
                enqueue_extract_from_browser(
                    &win,
                    &c,
                    archive,
                    DestinationMode::SelectedFolder(dest),
                    Some(sel),
                );
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_preview_open_external(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let entry_path = win.get_preview_entry_path().to_string();
            let Some(archive) = c.browser.lock().archive_path.clone() else {
                return;
            };
            let pw_str = win.get_browser_password().to_string();
            let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
            let (limits, lang) = {
                let cfg = c.config.lock();
                (cfg.security.clone(), cfg.appearance.language)
            };

            let w_bg = w.clone();
            thread::spawn(move || {
                if let Err(err) =
                    preview::open_safe_entry_externally(&archive, &entry_path, pw, limits)
                {
                    let ue = err.to_user_facing(lang);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win2) = w_bg.upgrade() {
                            show_banner(
                                &win2,
                                true,
                                &ue.title,
                                &format!("{} ({})", ue.explanation, ue.technical_details),
                                &ue.suggested_action,
                            );
                        }
                    });
                }
            });
        });
    }

    // --- Dual-Mode WinRAR Explorer Callbacks ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_open_archive_dialog(move || {
            if let Some(path) = pick_archive_file() {
                open_archive_async(w.clone(), Arc::clone(&c), path, None);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_open_archive_path(move |path_str| {
            let p = PathBuf::from(path_str.as_str());
            if p.exists() {
                open_archive_async(w.clone(), Arc::clone(&c), p, None);
            } else if let Some(win) = w.upgrade() {
                show_banner(
                    &win,
                    true,
                    "Archive not found",
                    &format!("The file '{}' no longer exists on disk.", p.display()),
                    "Choose another archive using Open.",
                );
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_open_local_folder(move |dir_str| {
            if let Some(win) = w.upgrade() {
                let p = PathBuf::from(dir_str.as_str());
                if p.is_dir() {
                    load_local_directory(&win, &c, p);
                    win.set_active_page(0);
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_address_bar_submitted(move |text| {
            let Some(win) = w.upgrade() else {
                return;
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return;
            }
            let p = PathBuf::from(trimmed);
            if p.is_dir() {
                load_local_directory(&win, &c, p);
            } else if p.is_file() {
                open_archive_async(w.clone(), Arc::clone(&c), p, None);
            } else {
                // Support "C:\path\archive.zip › sub/" style or invalid path feedback
                if let Some((arc_part, sub_part)) = trimmed.split_once(" › ") {
                    let ap = PathBuf::from(arc_part.trim());
                    if ap.is_file() {
                        let clean_sub = sub_part.trim().trim_start_matches('/').replace('\\', "/");
                        let already_open = c
                            .browser
                            .lock()
                            .archive_path
                            .as_ref()
                            .map(|cur| cur == &ap)
                            .unwrap_or(false);
                        if already_open {
                            let mut b = c.browser.lock();
                            b.folder_prefix = if clean_sub.is_empty() {
                                String::new()
                            } else if clean_sub.ends_with('/') {
                                clean_sub
                            } else {
                                format!("{clean_sub}/")
                            };
                            drop(b);
                            refresh_browser_view(&win, &c);
                            return;
                        }
                        open_archive_async(w.clone(), Arc::clone(&c), ap, None);
                        return;
                    }
                }
                show_banner(
                    &win,
                    true,
                    "Path not found",
                    &format!("Cannot open '{}'.", trimmed),
                    "Enter an existing folder or archive path.",
                );
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_refresh(move || {
            if let Some(win) = w.upgrade() {
                let (arc, local_dir) = {
                    let b = c.browser.lock();
                    (b.archive_path.clone(), b.local_dir.clone())
                };
                if let Some(ap) = arc {
                    let pw_str = win.get_browser_password().to_string();
                    let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
                    open_archive_async(w.clone(), Arc::clone(&c), ap, pw);
                } else {
                    load_local_directory(&win, &c, local_dir);
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_reload_archive_with_password(move || {
            if let Some(win) = w.upgrade() {
                let path = PathBuf::from(win.get_current_archive_path().as_str());
                let pw_str = win.get_browser_password().to_string();
                let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
                if path.exists() {
                    open_archive_async(w.clone(), Arc::clone(&c), path, pw);
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_filter_changed(move |query, sort_idx| {
            {
                let mut b = c.browser.lock();
                b.search_query = query.to_string();
                b.sort_index = sort_idx.max(0) as usize;
            }
            if let Some(win) = w.upgrade() {
                refresh_browser_view(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_toggle_entry(move |idx, path_str| {
            {
                let mut b = c.browser.lock();
                if b.archive_path.is_some() {
                    if idx >= 0 {
                        let u = idx as usize;
                        if !b.selected_indices.remove(&u) {
                            b.selected_indices.insert(u);
                        }
                    }
                } else if !path_str.is_empty() {
                    let p = path_str.to_string();
                    if !b.selected_local_paths.remove(&p) {
                        b.selected_local_paths.insert(p);
                    }
                }
            }
            if let Some(win) = w.upgrade() {
                update_browser_selection_in_place(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_select_single(move |idx, path_str| {
            {
                let mut b = c.browser.lock();
                if b.archive_path.is_some() {
                    b.selected_indices.clear();
                    if idx >= 0 {
                        b.selected_indices.insert(idx as usize);
                    }
                } else {
                    b.selected_local_paths.clear();
                    if !path_str.is_empty() {
                        b.selected_local_paths.insert(path_str.to_string());
                    }
                }
            }
            if let Some(win) = w.upgrade() {
                // CRITICAL: Update `.selected` in place via VecModel::set_row_data instead of replacing
                // the VecModel, so Slint never destroys the row's TouchArea between click #1 and click #2!
                update_browser_selection_in_place(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_select_all_toggle(move || {
            {
                let mut b = c.browser.lock();
                if b.archive_path.is_some() {
                    let prefix = b.folder_prefix.clone();
                    let query = b.search_query.trim().to_ascii_lowercase();
                    let visible_indices: Vec<usize> = b
                        .all_entries
                        .iter()
                        .filter(|e| {
                            let norm = e.path.replace('\\', "/");
                            if query.is_empty() {
                                if let Some(rest) = norm.strip_prefix(&prefix) {
                                    let rt = rest.trim_end_matches('/');
                                    !rt.is_empty() && !rt.contains('/')
                                } else {
                                    false
                                }
                            } else {
                                norm.to_ascii_lowercase().contains(&query)
                            }
                        })
                        .map(|e| e.index)
                        .collect();
                    let all_selected = !visible_indices.is_empty()
                        && visible_indices.iter().all(|i| b.selected_indices.contains(i));
                    if all_selected {
                        b.selected_indices.clear();
                    } else {
                        for i in visible_indices {
                            b.selected_indices.insert(i);
                        }
                    }
                } else {
                    let all_paths: Vec<String> = b
                        .local_items
                        .iter()
                        .map(|i| i.path.display().to_string())
                        .collect();
                    let all_selected = !all_paths.is_empty()
                        && all_paths.iter().all(|p| b.selected_local_paths.contains(p));
                    if all_selected {
                        b.selected_local_paths.clear();
                    } else {
                        for p in all_paths {
                            b.selected_local_paths.insert(p);
                        }
                    }
                }
            }
            if let Some(win) = w.upgrade() {
                update_browser_selection_in_place(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_activate_row(move |idx, path_str, is_dir, is_parent, is_archive_file| {
            let Some(win) = w.upgrade() else {
                return;
            };
            if is_parent {
                go_up_one_level(&win, &c);
                return;
            }
            let archive_opt = c.browser.lock().archive_path.clone();
            if let Some(archive_path) = archive_opt {
                if is_dir {
                    let mut b = c.browser.lock();
                    let mut clean = path_str.replace('\\', "/");
                    if !clean.is_empty() && !clean.ends_with('/') {
                        clean.push('/');
                    }
                    b.folder_prefix = clean;
                    b.selected_indices.clear();
                    drop(b);
                    refresh_browser_view(&win, &c);
                } else {
                    // Double-clicked a file inside an open archive -> stream, verify CRC, and preview/open safely!
                    let entry_path = path_str.to_string();
                    let declared_size = {
                        let b = c.browser.lock();
                        if idx >= 0 {
                            b.all_entries
                                .iter()
                                .find(|e| e.index == idx as usize)
                                .map(|e| e.uncompressed_size)
                                .unwrap_or(0)
                        } else {
                            0
                        }
                    };
                    let pw_str = win.get_browser_password().to_string();
                    let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
                    let (limits, lang) = {
                        let cfg = c.config.lock();
                        (cfg.security.clone(), cfg.appearance.language)
                    };

                    win.set_status_message(
                        match lang {
                            Language::Ar => format!("جارٍ فتح ومعاينة {}...", entry_path),
                            Language::En => format!("Opening {}...", entry_path),
                        }
                        .into(),
                    );

                    let w_bg = w.clone();
                    let c_bg = Arc::clone(&c);
                    let entry_clone = entry_path.clone();
                    thread::spawn(move || {
                        let res = preview::open_or_preview_archive_entry(
                            &archive_path,
                            &entry_clone,
                            declared_size,
                            pw,
                            limits,
                            lang,
                        );
                        let _ = slint::invoke_from_event_loop(move || {
                            let Some(win2) = w_bg.upgrade() else {
                                return;
                            };
                            match res {
                                Ok(preview::LoadedPreview::Text {
                                    title,
                                    meta_line,
                                    crc_badge,
                                    content,
                                    can_open_ext,
                                    security_notice,
                                }) => {
                                    win2.set_preview_mode(0);
                                    win2.set_preview_title(title.into());
                                    win2.set_preview_entry_path(entry_clone.into());
                                    win2.set_preview_meta(meta_line.into());
                                    win2.set_preview_crc(crc_badge.into());
                                    win2.set_preview_text(content.into());
                                    win2.set_preview_can_open_ext(can_open_ext);
                                    win2.set_preview_security_notice(security_notice.into());
                                    win2.set_preview_visible(true);
                                    win2.set_status_message(
                                        match lang {
                                            Language::Ar => "جاهز",
                                            Language::En => "Ready",
                                        }
                                        .into(),
                                    );
                                }
                                Ok(preview::LoadedPreview::Image {
                                    title,
                                    meta_line,
                                    crc_badge,
                                    rgba,
                                    width,
                                    height,
                                    can_open_ext,
                                }) => {
                                    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                                        &rgba, width, height,
                                    );
                                    win2.set_preview_mode(1);
                                    win2.set_preview_title(title.into());
                                    win2.set_preview_entry_path(entry_clone.into());
                                    win2.set_preview_meta(meta_line.into());
                                    win2.set_preview_crc(crc_badge.into());
                                    win2.set_preview_image(SlintImage::from_rgba8(buf));
                                    win2.set_preview_can_open_ext(can_open_ext);
                                    win2.set_preview_security_notice("".into());
                                    win2.set_preview_visible(true);
                                    win2.set_status_message(
                                        match lang {
                                            Language::Ar => "جاهز",
                                            Language::En => "Ready",
                                        }
                                        .into(),
                                    );
                                }
                                Ok(preview::LoadedPreview::BinaryInspector {
                                    title,
                                    meta_line,
                                    crc_badge,
                                    hex_dump,
                                    security_notice,
                                }) => {
                                    win2.set_preview_mode(2);
                                    win2.set_preview_title(title.into());
                                    win2.set_preview_entry_path(entry_clone.into());
                                    win2.set_preview_meta(meta_line.into());
                                    win2.set_preview_crc(crc_badge.into());
                                    win2.set_preview_text(hex_dump.into());
                                    win2.set_preview_can_open_ext(false);
                                    win2.set_preview_security_notice(security_notice.into());
                                    win2.set_preview_visible(true);
                                    win2.set_status_message(
                                        match lang {
                                            Language::Ar => "جاهز",
                                            Language::En => "Ready",
                                        }
                                        .into(),
                                    );
                                }
                                Ok(preview::LoadedPreview::OpenedNestedArchive(nested_path)) => {
                                    open_archive_async(w_bg.clone(), c_bg, nested_path, None);
                                }
                                Ok(preview::LoadedPreview::OpenedExternal(name)) => {
                                    win2.set_status_message(
                                        match lang {
                                            Language::Ar => format!("تم فتح «{name}» بعد التحقق من السلامة"),
                                            Language::En => format!("Opened '{name}' (CRC verified)"),
                                        }
                                        .into(),
                                    );
                                }
                                Err(err) => {
                                    let ue = err.to_user_facing(lang);
                                    win2.set_status_message(ue.title.clone().into());
                                    show_banner(
                                        &win2,
                                        true,
                                        &ue.title,
                                        &format!("{} ({})", ue.explanation, ue.technical_details),
                                        &ue.suggested_action,
                                    );
                                }
                            }
                        });
                    });
                }
            } else {
                // Local folder mode: enter folder, open archive inside NOVA, or open local file in Windows default app.
                let p = PathBuf::from(path_str.as_str());
                if is_dir {
                    load_local_directory(&win, &c, p);
                } else if is_archive_file {
                    open_archive_async(w.clone(), Arc::clone(&c), p, None);
                } else if p.is_file() {
                    if let Err(err) = open_with_default_app(&p) {
                        let lang = c.config.lock().appearance.language;
                        let ue = err.to_user_facing(lang);
                        show_banner(
                            &win,
                            true,
                            &ue.title,
                            &format!("{} ({})", ue.explanation, ue.technical_details),
                            &ue.suggested_action,
                        );
                    }
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_go_up(move || {
            if let Some(win) = w.upgrade() {
                go_up_one_level(&win, &c);
            }
        });
    }

    // --- Asynchronous Non-Blocking Win32 Shell Direct Drag-Out ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_start_drag(move |idx, path_str, is_dir| {
            let Some(win) = w.upgrade() else {
                return;
            };
            let (archive_path, items, lang, limits) = {
                let b = c.browser.lock();
                let Some(archive_path) = b.archive_path.clone() else {
                    return;
                };
                let cfg = c.config.lock();
                let lang = cfg.appearance.language;
                let limits = cfg.security.clone();
                let items = drag_bridge::build_drag_items(
                    &b.all_entries,
                    &b.selected_indices,
                    idx,
                    path_str.as_str(),
                    is_dir,
                    &b.folder_prefix,
                    &limits,
                );
                (archive_path, items, lang, limits)
            };

            if items.is_empty() {
                let (title, expl, act) = match lang {
                    Language::Ar => (
                        "لا توجد عناصر صالحة للسحب",
                        "لم يتم العثور على ملفات آمنة قابلة للسحب (الروابط الرمزية والمسارات غير الآمنة محظورة تلقائياً).",
                        "اختر ملفاً أو مجلداً آخر من جدول الأرشيف.",
                    ),
                    Language::En => (
                        "Nothing draggable selected",
                        "No safe files or folders matched for drag-out (symlinks and unsafe paths are blocked by NOVA Security).",
                        "Drag a valid file or folder from the archive table.",
                    ),
                };
                show_banner(&win, true, title, expl, act);
                return;
            }

            let pw_str = win.get_browser_password().to_string();
            let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
            let item_count = items.len();

            win.set_status_message(
                match lang {
                    Language::Ar => format!("جارٍ سحب {item_count} عنصر — أفلته في أي مجلد..."),
                    Language::En => format!("Dragging {item_count} item(s) — drop onto any folder..."),
                }
                .into(),
            );

            tracing::info!(
                archive = %archive_path.display(),
                items = item_count,
                "Starting non-blocking async Win32 Shell drag-out"
            );

            let opener = drag_bridge::create_archive_stream_opener(archive_path, pw, limits);

            // Async completion callback fired by Windows Explorer (`IDataObjectAsyncCapability::EndOperation`)
            // on Explorer's background thread — marshals cleanly back onto Slint's UI thread!
            let w_done = w.clone();
            let on_complete: DragCompletionCallback = Arc::new(move |final_outcome| {
                let w2 = w_done.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win2) = w2.upgrade() {
                        present_drag_outcome(&win2, lang, final_outcome);
                    }
                });
            });

            let immediate = start_virtual_file_drag(items, opener, Some(on_complete));
            present_drag_outcome(&win, lang, immediate);
        });
    }

    // --- Smart WinRAR Toolbar Buttons ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_toolbar_add_clicked(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let (local_dir, selected_local) = {
                let b = c.browser.lock();
                if b.archive_path.is_none() && !b.selected_local_paths.is_empty() {
                    let list: Vec<PathBuf> = b
                        .selected_local_paths
                        .iter()
                        .map(PathBuf::from)
                        .filter(|p| p.exists())
                        .collect();
                    (Some(b.local_dir.clone()), list)
                } else {
                    (None, Vec::new())
                }
            };
            if !selected_local.is_empty() {
                let default_name = if selected_local.len() == 1 {
                    selected_local[0]
                        .file_stem()
                        .or_else(|| selected_local[0].file_name())
                        .map(|n| format!("{}.zip", n.to_string_lossy()))
                        .unwrap_or_else(|| "archive.zip".into())
                } else {
                    local_dir
                        .as_ref()
                        .and_then(|d| d.file_name())
                        .map(|n| format!("{}.zip", n.to_string_lossy()))
                        .unwrap_or_else(|| "archive.zip".into())
                };
                if let Some(dir) = local_dir {
                    win.set_compress_output_path(dir.join(default_name).display().to_string().into());
                }
                *c.compress_sources.lock() = selected_local;
                refresh_compress_sources_ui(&win, &c);
            }
            win.set_active_page(2);
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_extract_smart(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let (open_arc, selected_entries, selected_local_arc) = {
                let b = c.browser.lock();
                if let Some(ref ap) = b.archive_path {
                    let sel: HashSet<String> = b
                        .all_entries
                        .iter()
                        .filter(|e| b.selected_indices.contains(&e.index))
                        .map(|e| e.path.clone())
                        .collect();
                    (Some(ap.clone()), (!sel.is_empty()).then_some(sel), None)
                } else {
                    let local_arc = b
                        .local_items
                        .iter()
                        .find(|i| {
                            i.is_archive
                                && b.selected_local_paths.contains(&i.path.display().to_string())
                        })
                        .map(|i| i.path.clone());
                    (None, None, local_arc)
                }
            };

            if let Some(archive) = open_arc.or(selected_local_arc) {
                if let Some(dest) = pick_folder("Select Extraction Folder") {
                    enqueue_extract_from_browser(
                        &win,
                        &c,
                        archive,
                        DestinationMode::SelectedFolder(dest),
                        selected_entries,
                    );
                }
            } else {
                win.set_active_page(1);
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_extract_here(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let target_arc = resolve_active_or_selected_archive(&c);
            if let Some(archive) = target_arc {
                enqueue_extract_from_browser(&win, &c, archive, DestinationMode::ExtractHere, None);
            } else {
                show_banner(
                    &win,
                    true,
                    "No archive selected",
                    "Open an archive or select an archive file in the list first.",
                    "Double-click or select a .zip, .7z, .rar, or .tar archive.",
                );
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_test_archive(move || {
            let Some(win) = w.upgrade() else {
                return;
            };
            let Some(archive) = resolve_active_or_selected_archive(&c) else {
                show_banner(
                    &win,
                    true,
                    "No archive selected",
                    "Open an archive or select an archive file to run CRC/integrity verification.",
                    "",
                );
                return;
            };
            let pw_str = win.get_browser_password().to_string();
            let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));
            let limits = c.config.lock().security.clone();
            let name = archive
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| archive.display().to_string());
            c.queue.enqueue(
                format!("Verify {name}"),
                TaskPayload::Test {
                    archive_path: archive,
                    password: pw,
                    security_limits: limits,
                },
                TaskPriority::Normal,
            );
            win.set_active_page(3);
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_browser_repair_rar(move || {
            if let Some(win) = w.upgrade() {
                let Some(archive) = c.browser.lock().archive_path.clone() else {
                    return;
                };
                let default_out = archive.with_file_name(format!(
                    "repaired_{}",
                    archive
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive.rar".into())
                ));
                c.queue.enqueue(
                    format!("Repair RAR {}", archive.display()),
                    TaskPayload::RepairRar {
                        input_path: archive,
                        output_path: default_out,
                    },
                    TaskPriority::High,
                );
                win.set_active_page(3);
            }
        });
    }

    // --- Extraction Page Callbacks ---
    {
        let w = weak_win.clone();
        window.on_browse_extract_archive(move || {
            if let (Some(win), Some(path)) = (w.upgrade(), pick_archive_file()) {
                win.set_extract_archive_path(path.display().to_string().into());
                if win.get_extract_dest_dir().is_empty() {
                    if let Some(parent) = path.parent() {
                        win.set_extract_dest_dir(parent.display().to_string().into());
                    }
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_browse_extract_dest(move || {
            if let (Some(win), Some(dir)) = (w.upgrade(), pick_folder("Select Destination Folder")) {
                win.set_extract_dest_dir(dir.display().to_string().into());
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_start_extraction(move || {
            if let Some(win) = w.upgrade() {
                let arc_str = win.get_extract_archive_path().to_string();
                if arc_str.trim().is_empty() {
                    show_banner(
                        &win,
                        true,
                        "Select an archive",
                        "No archive file was selected for extraction.",
                        "Click Browse to choose an archive file.",
                    );
                    return;
                }
                let archive = PathBuf::from(arc_str);
                let dest_str = win.get_extract_dest_dir().to_string();
                let mode = match win.get_extract_mode_index() {
                    0 => DestinationMode::SelectedFolder(if dest_str.trim().is_empty() {
                        archive
                            .parent()
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| PathBuf::from("."))
                    } else {
                        PathBuf::from(dest_str)
                    }),
                    1 => DestinationMode::NewArchiveFolder(
                        (!dest_str.trim().is_empty()).then(|| PathBuf::from(dest_str)),
                    ),
                    2 => DestinationMode::ExtractHere,
                    _ => DestinationMode::TestOnly,
                };
                let overwrite = match win.get_extract_overwrite_index() {
                    0 => OverwritePolicy::Overwrite,
                    1 => OverwritePolicy::Skip,
                    2 => OverwritePolicy::Rename,
                    _ => OverwritePolicy::Error,
                };
                let pw_str = win.get_extract_password().to_string();
                let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));

                let cfg = c.config.lock().clone();
                let mut req = ExtractionRequest::new(&archive, mode);
                req.overwrite_policy = overwrite;
                req.atomic_writes = win.get_extract_atomic_writes();
                req.continue_on_error = win.get_extract_continue_on_error();
                req.keep_corrupted_output = cfg.integrity.keep_corrupted_output;
                req.buffer_size = cfg.performance.effective_buffer_bytes();
                req.security_limits = cfg.security;

                let name = archive
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.display().to_string());
                c.queue.enqueue(
                    format!("Extract {name}"),
                    TaskPayload::Extract {
                        request: req,
                        password: pw,
                    },
                    TaskPriority::Normal,
                );
                win.set_active_page(3);
            }
        });
    }

    // --- Compression Page Callbacks ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_compress_add_files(move || {
            if let Some(files) = pick_source_files() {
                {
                    let mut srcs = c.compress_sources.lock();
                    for f in files {
                        if !srcs.contains(&f) {
                            srcs.push(f);
                        }
                    }
                }
                if let Some(win) = w.upgrade() {
                    refresh_compress_sources_ui(&win, &c);
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_compress_add_folder(move || {
            if let Some(folder) = pick_folder("Add Folder to Archive") {
                {
                    let mut srcs = c.compress_sources.lock();
                    if !srcs.contains(&folder) {
                        srcs.push(folder);
                    }
                }
                if let Some(win) = w.upgrade() {
                    refresh_compress_sources_ui(&win, &c);
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_compress_clear_sources(move || {
            c.compress_sources.lock().clear();
            if let Some(win) = w.upgrade() {
                refresh_compress_sources_ui(&win, &c);
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_browse_compress_output(move || {
            if let (Some(win), Some(path)) = (w.upgrade(), pick_save_archive("archive.zip")) {
                win.set_compress_output_path(path.display().to_string().into());
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_start_compression(move || {
            if let Some(win) = w.upgrade() {
                let sources = c.compress_sources.lock().clone();
                if sources.is_empty() {
                    show_banner(
                        &win,
                        true,
                        "No source files added",
                        "Add at least one file or folder before creating an archive.",
                        "Use Add Files or Add Folder above.",
                    );
                    return;
                }
                let out_str = win.get_compress_output_path().to_string();
                if out_str.trim().is_empty() {
                    show_banner(
                        &win,
                        true,
                        "Output path required",
                        "Choose a destination path for the new archive.",
                        "Click Browse next to Output Archive.",
                    );
                    return;
                }

                let format = match win.get_compress_format_index() {
                    0 => ArchiveFormat::Zip,
                    1 => ArchiveFormat::SevenZ,
                    2 => ArchiveFormat::TarZst,
                    3 => ArchiveFormat::TarGz,
                    4 => ArchiveFormat::TarXz,
                    5 => ArchiveFormat::TarBz2,
                    6 => ArchiveFormat::Tar,
                    7 => ArchiveFormat::Cab,
                    8 => ArchiveFormat::Cpio,
                    9 => ArchiveFormat::Gzip,
                    10 => ArchiveFormat::Bzip2,
                    11 => ArchiveFormat::Xz,
                    12 => ArchiveFormat::Zstd,
                    _ => ArchiveFormat::Lzma,
                };
                let level = match win.get_compress_level_index() {
                    0 => CompressionLevel::Store,
                    1 => CompressionLevel::Fastest,
                    2 => CompressionLevel::Fast,
                    3 => CompressionLevel::Normal,
                    4 => CompressionLevel::Maximum,
                    _ => CompressionLevel::Ultra,
                };
                let method = match win.get_compress_method_index() {
                    1 => CompressionMethodChoice::Store,
                    2 => CompressionMethodChoice::Deflate,
                    3 => CompressionMethodChoice::Lzma2,
                    4 => CompressionMethodChoice::Zstd,
                    5 => CompressionMethodChoice::Bzip2,
                    6 => CompressionMethodChoice::Ppmd,
                    _ => CompressionMethodChoice::Auto,
                };
                let split_bytes = match win.get_compress_split_index() {
                    1 => Some(10 * 1024 * 1024),
                    2 => Some(100 * 1024 * 1024),
                    3 => Some(700 * 1024 * 1024),
                    4 => Some(4 * 1024 * 1024 * 1024),
                    _ => None,
                };

                let cfg = c.config.lock().clone();
                let out_path = PathBuf::from(out_str);
                let mut req = CompressionRequest::new(sources, &out_path, format);
                req.level = level;
                req.method = method;
                req.solid = win.get_compress_solid();
                req.split_volume_bytes = split_bytes;
                req.test_after_creation = win.get_compress_test_after();
                req.allow_overwrite = win.get_compress_allow_overwrite();
                req.buffer_size = cfg.performance.effective_buffer_bytes();
                req.security_limits_for_verify = cfg.security;

                if win.get_compress_encrypt() {
                    let pw_str = win.get_compress_password().to_string();
                    if pw_str.is_empty() {
                        show_banner(
                            &win,
                            true,
                            "Password required for encryption",
                            "AES-256 encryption is enabled, but the password field is empty.",
                            "Enter a strong password or uncheck AES-256 Encryption.",
                        );
                        return;
                    }
                    req.encryption = EncryptionMethod::Aes256;
                    req.encrypt_headers = win.get_compress_encrypt_headers();
                    req.password = Some(SecretPassword::new(pw_str));
                }

                let name = out_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| out_path.display().to_string());
                c.queue.enqueue(
                    format!("Create {name} ({format})"),
                    TaskPayload::Compress { request: req },
                    TaskPriority::Normal,
                );
                win.set_active_page(3);
            }
        });
    }

    // --- Task Queue Controls ---
    {
        let c = Arc::clone(&ctx);
        window.on_task_pause(move |id| {
            c.queue.pause(id.as_str());
        });
    }
    {
        let c = Arc::clone(&ctx);
        window.on_task_resume(move |id| {
            c.queue.resume(id.as_str());
        });
    }
    {
        let c = Arc::clone(&ctx);
        window.on_task_cancel(move |id| {
            c.queue.cancel(id.as_str());
        });
    }
    {
        let c = Arc::clone(&ctx);
        window.on_task_retry(move |id| {
            let _ = c.queue.retry(id.as_str());
        });
    }
    {
        let c = Arc::clone(&ctx);
        window.on_task_remove(move |id| {
            c.queue.remove_completed(id.as_str());
        });
    }
    {
        let c = Arc::clone(&ctx);
        window.on_task_clear_completed(move || {
            c.queue.clear_completed();
        });
    }

    // --- Integrity Reports Callbacks ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_select_integrity_report(move |id| {
            if let Some(win) = w.upgrade() {
                load_selected_report_details(&win, &c, id.as_str());
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_export_selected_report(move || {
            if let Some(win) = w.upgrade() {
                let id = win.get_selected_report_id().to_string();
                if let Ok(Some(rep)) = c.db.get_integrity_report(&id) {
                    if let Some(dest) = rfd::FileDialog::new()
                        .set_file_name(format!("nova-integrity-{id}.json"))
                        .add_filter("JSON Report", &["json"])
                        .save_file()
                    {
                        if let Ok(json) = serde_json::to_string_pretty(&rep) {
                            match fs::write(&dest, json) {
                                Ok(()) => show_banner(
                                    &win,
                                    false,
                                    "Integrity report exported",
                                    &format!("Saved to {}", dest.display()),
                                    "",
                                ),
                                Err(e) => show_banner(
                                    &win,
                                    true,
                                    "Export failed",
                                    &e.to_string(),
                                    "Choose a writable destination folder.",
                                ),
                            }
                        }
                    }
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_clear_integrity_reports(move || {
            let _ = c.db.clear_integrity_reports();
            if let Some(win) = w.upgrade() {
                win.set_selected_report_id("".into());
                win.set_selected_report_header("".into());
                win.set_selected_report_entries(ModelRc::new(VecModel::default()));
                refresh_reports_ui(&win, &c);
            }
        });
    }

    // --- Settings & Windows Integration Callbacks ---
    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_save_settings(move || {
            if let Some(win) = w.upgrade() {
                let mut cfg = c.config.lock();
                cfg.general.default_extract_dir = win.get_set_default_extract_dir().to_string();
                cfg.general.default_compress_dir = win.get_set_default_compress_dir().to_string();
                cfg.general.overwrite_policy = match win.get_set_overwrite_index() {
                    0 => OverwritePolicy::Overwrite,
                    1 => OverwritePolicy::Ask,
                    2 => OverwritePolicy::Skip,
                    3 => OverwritePolicy::Rename,
                    _ => OverwritePolicy::Error,
                };
                cfg.general.remember_recent_archives = win.get_set_remember_recent();

                cfg.performance.mode = match win.get_set_perf_mode_index() {
                    0 => PerformanceMode::Eco,
                    2 => PerformanceMode::Maximum,
                    _ => PerformanceMode::Balanced,
                };
                cfg.performance.max_workers = win.get_set_max_workers().max(0) as usize;
                cfg.performance.buffer_size_kib =
                    (win.get_set_buffer_kib().clamp(32, 2048)) as usize;
                cfg.performance.atomic_writes = win.get_set_atomic_writes();

                cfg.integrity.verify_during_extraction = win.get_set_verify_extract();
                cfg.integrity.test_after_creation = win.get_set_test_after_create();
                cfg.integrity.keep_corrupted_output = win.get_set_keep_corrupted();

                cfg.security.max_total_extracted_bytes =
                    (win.get_set_max_extracted_gib().max(1) as u64) * 1024 * 1024 * 1024;
                cfg.security.max_single_file_bytes =
                    (win.get_set_max_file_gib().max(1) as u64) * 1024 * 1024 * 1024;
                cfg.security.max_entry_count = win.get_set_max_entries().max(100) as usize;
                cfg.security.max_nesting_depth = win.get_set_max_nesting().max(4) as usize;
                cfg.security.max_compression_ratio = win.get_set_max_ratio().max(10) as f64;
                cfg.security.block_symlinks = win.get_set_block_symlinks();
                cfg.security.block_hardlinks = win.get_set_block_hardlinks();
                cfg.security.check_disk_space = win.get_set_check_disk_space();

                cfg.appearance.theme = match win.get_set_theme_index() {
                    1 => ThemeMode::Dark,
                    2 => ThemeMode::Light,
                    _ => ThemeMode::System,
                };
                cfg.appearance.language = if win.get_set_language_index() == 1 {
                    Language::Ar
                } else {
                    Language::En
                };

                apply_theme(&win, cfg.appearance.theme);
                apply_language(&win, cfg.appearance.language);
                populate_quick_places_ui(&win, cfg.appearance.language);
                c.queue.set_performance_mode(cfg.performance.mode);
                c.queue.set_language(cfg.appearance.language);

                match c.db.save_config(&cfg) {
                    Ok(()) => show_banner(
                        &win,
                        false,
                        "Settings saved",
                        "All preferences were persisted cleanly to SQLite.",
                        "",
                    ),
                    Err(e) => show_banner(&win, true, "Save failed", &e.to_string(), ""),
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_install_context_menu(move || {
            if let Some(win) = w.upgrade() {
                match std::env::current_exe()
                    .map_err(nova_core::NovaError::Io)
                    .and_then(|exe| install_context_menu(&exe))
                {
                    Ok(()) => {
                        win.set_set_context_menu_installed(true);
                        show_banner(
                            &win,
                            false,
                            "Explorer context menu installed",
                            "Registered NOVA Archive in Windows 11 modern top-level right-click menu and classic Explorer menu (HKCU, reversible).",
                            "",
                        );
                    }
                    Err(e) => show_banner(&win, true, "Context menu error", &e.to_string(), ""),
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_uninstall_context_menu(move || {
            if let Some(win) = w.upgrade() {
                match uninstall_context_menu() {
                    Ok(()) => {
                        win.set_set_context_menu_installed(false);
                        show_banner(
                            &win,
                            false,
                            "Explorer context menu removed",
                            "Removed NOVA Archive entries from Windows Explorer context menu.",
                            "",
                        );
                    }
                    Err(e) => show_banner(&win, true, "Removal failed", &e.to_string(), ""),
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_register_file_associations(move || {
            if let Some(win) = w.upgrade() {
                let exts: Vec<String> = DEFAULT_ASSOC_EXTENSIONS
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                match std::env::current_exe()
                    .map_err(nova_core::NovaError::Io)
                    .and_then(|exe| register_file_associations(&exe, &exts))
                {
                    Ok(()) => show_banner(
                        &win,
                        false,
                        "File associations registered",
                        "Registered HKCU archive associations for ZIP, 7Z, RAR, TAR, GZ, XZ, ZST, CAB, ISO, LZH, ARJ, and CPIO.",
                        "",
                    ),
                    Err(e) => show_banner(&win, true, "Association error", &e.to_string(), ""),
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        window.on_unregister_file_associations(move || {
            if let Some(win) = w.upgrade() {
                let exts: Vec<String> = DEFAULT_ASSOC_EXTENSIONS
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                match unregister_file_associations(&exts) {
                    Ok(()) => show_banner(
                        &win,
                        false,
                        "File associations removed",
                        "Removed NOVA Archive file associations from HKCU.",
                        "",
                    ),
                    Err(e) => show_banner(&win, true, "Removal failed", &e.to_string(), ""),
                }
            }
        });
    }

    {
        let w = weak_win.clone();
        let c = Arc::clone(&ctx);
        window.on_export_diagnostic_logs(move || {
            if let Some(win) = w.upgrade() {
                if let Some(dest) = rfd::FileDialog::new()
                    .set_file_name("nova-archive-diagnostics.txt")
                    .add_filter("Diagnostic Text", &["txt", "log"])
                    .save_file()
                {
                    match export_diagnostic_bundle(&c.log_dir, &dest) {
                        Ok(()) => show_banner(
                            &win,
                            false,
                            "Diagnostics exported",
                            &format!("Diagnostic logs saved to {}", dest.display()),
                            "",
                        ),
                        Err(e) => show_banner(&win, true, "Export failed", &e.to_string(), ""),
                    }
                }
            }
        });
    }

    // Dispatch any Windows Shell verb / startup action after UI is wired.
    match launch {
        LaunchAction::GuiOpenArchive(path) => {
            open_archive_async(weak_win.clone(), Arc::clone(&ctx), path, None);
        }
        LaunchAction::GuiExtractDialog(path) => {
            window.set_extract_archive_path(path.display().to_string().into());
            if let Some(parent) = path.parent() {
                window.set_extract_dest_dir(parent.display().to_string().into());
            }
            window.set_active_page(1);
        }
        LaunchAction::GuiExtractHere(path) => {
            enqueue_extract_from_browser(&window, &ctx, path, DestinationMode::ExtractHere, None);
        }
        LaunchAction::GuiExtractFolder(path) => {
            enqueue_extract_from_browser(
                &window,
                &ctx,
                path,
                DestinationMode::NewArchiveFolder(None),
                None,
            );
        }
        LaunchAction::GuiTestArchive(path) => {
            let limits = ctx.config.lock().security.clone();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            ctx.queue.enqueue(
                format!("Verify {name}"),
                TaskPayload::Test {
                    archive_path: path,
                    password: None,
                    security_limits: limits,
                },
                TaskPriority::High,
            );
            window.set_active_page(3);
        }
        LaunchAction::GuiAddToArchive(sources) => {
            if let Some(first) = sources.first() {
                let stem = if sources.len() == 1 {
                    first
                        .file_stem()
                        .or_else(|| first.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".into())
                } else {
                    first
                        .parent()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".into())
                };
                let out_path = first
                    .parent()
                    .map(|p| p.join(format!("{stem}.zip")))
                    .unwrap_or_else(|| PathBuf::from(format!("{stem}.zip")));
                window.set_compress_output_path(out_path.display().to_string().into());
            }
            *ctx.compress_sources.lock() = sources;
            refresh_compress_sources_ui(&window, &ctx);
            window.set_active_page(2);
        }
        LaunchAction::GuiCompress { sources, format } => {
            if let Some(first) = sources.first() {
                let stem = if sources.len() == 1 {
                    first
                        .file_stem()
                        .or_else(|| first.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".into())
                } else {
                    first
                        .parent()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".into())
                };
                let out_name = format!("{stem}.{}", format.default_extension());
                let out_path = first
                    .parent()
                    .map(|p| p.join(&out_name))
                    .unwrap_or_else(|| PathBuf::from(&out_name));
                let mut req = CompressionRequest::new(sources, &out_path, format);
                req.allow_overwrite = false;
                ctx.queue.enqueue(
                    format!("Compress {out_name}"),
                    TaskPayload::Compress { request: req },
                    TaskPriority::High,
                );
                window.set_active_page(3);
            }
        }
        LaunchAction::GuiNormal | LaunchAction::CliHandled(_) => {}
    }

    window.run()?;
    ctx.queue.shutdown();
    preview::cleanup_session_preview_dir();
    Ok(())
}

/// Update row `.selected` flags in place via `VecModel::set_row_data` without replacing the model,
/// preserving Slint `ListView` `TouchArea` state across double-clicks and preserving scroll position.
fn update_browser_selection_in_place(win: &MainWindow, ctx: &Arc<AppContext>) {
    let model_rc = win.get_archive_entries();
    let Some(vec_model) = model_rc.as_any().downcast_ref::<VecModel<UiArchiveEntry>>() else {
        refresh_browser_view(win, ctx);
        return;
    };

    let lang = ctx.config.lock().appearance.language;
    let b = ctx.browser.lock();
    let in_archive = b.archive_path.is_some();

    let mut total_items = 0usize;
    for i in 0..vec_model.row_count() {
        if let Some(mut row) = vec_model.row_data(i) {
            if row.is_parent {
                continue;
            }
            total_items += 1;
            let next_sel = if in_archive {
                row.index >= 0 && b.selected_indices.contains(&(row.index as usize))
            } else {
                b.selected_local_paths.contains(row.path.as_str())
            };
            if row.selected != next_sel {
                row.selected = next_sel;
                vec_model.set_row_data(i, row);
            }
        }
    }

    let (sel_count, sel_bytes) = if in_archive {
        let bytes: u64 = b
            .all_entries
            .iter()
            .filter(|e| b.selected_indices.contains(&e.index))
            .map(|e| e.uncompressed_size)
            .sum();
        (b.selected_indices.len(), bytes)
    } else {
        let bytes: u64 = b
            .local_items
            .iter()
            .filter(|i| b.selected_local_paths.contains(&i.path.display().to_string()))
            .map(|i| i.size)
            .sum();
        (b.selected_local_paths.len(), bytes)
    };

    win.set_has_selection(sel_count > 0);
    win.set_status_selection_text(
        format_status_counts(total_items, sel_count, sel_bytes, lang).into(),
    );
}

fn present_drag_outcome(win: &MainWindow, lang: Language, outcome: DragDropOutcome) {
    match outcome {
        DragDropOutcome::AsyncStarted { item_count } => {
            win.set_status_message(
                match lang {
                    Language::Ar => {
                        format!("جارٍ بث {item_count} عنصر في الخلفية عبر مستكشف ويندوز...")
                    }
                    Language::En => {
                        format!("Streaming {item_count} item(s) in background via Windows Explorer...")
                    }
                }
                .into(),
            );
        }
        DragDropOutcome::Dropped {
            files_streamed,
            bytes_streamed,
            errors,
        } => {
            if errors.is_empty() {
                let size_str = format_bytes(bytes_streamed, lang);
                let status = match lang {
                    Language::Ar => {
                        format!("✓ تم استخراج {files_streamed} ملف ({size_str}) مباشرة")
                    }
                    Language::En => {
                        format!("✓ Dragged out {files_streamed} file(s) ({size_str})")
                    }
                };
                win.set_status_message(status.into());
            } else {
                let detail = errors.join("; ");
                let (title, expl, act) = match lang {
                    Language::Ar => (
                        "فشل السحب المباشر أو التحقق من السلامة",
                        format!(
                            "تعذر إكمال بث أحد الملفات بأمان (قد يكون تالفاً أو يحتاج كلمة مرور): {detail}"
                        ),
                        "تأكد من كلمة المرور أو شغّل «فحص» لعرض التقرير التفصيلي.",
                    ),
                    Language::En => (
                        "Drag-out failed integrity or decryption check",
                        format!(
                            "One or more dragged files failed streaming, decryption, or checksum verification: {detail}"
                        ),
                        "Verify the archive password or run Test for a detailed report.",
                    ),
                };
                win.set_status_message(title.into());
                show_banner(win, true, title, &expl, act);
            }
        }
        DragDropOutcome::Cancelled => {
            win.set_status_message(
                match lang {
                    Language::Ar => "جاهز",
                    Language::En => "Ready",
                }
                .into(),
            );
        }
        DragDropOutcome::Failed(err) => {
            let title = match lang {
                Language::Ar => "تعذر بدء السحب المباشر",
                Language::En => "Drag-out could not start",
            };
            win.set_status_message(title.into());
            show_banner(win, true, title, &err, "");
        }
    }
}

fn resolve_active_or_selected_archive(ctx: &Arc<AppContext>) -> Option<PathBuf> {
    let b = ctx.browser.lock();
    if let Some(ref ap) = b.archive_path {
        return Some(ap.clone());
    }
    b.local_items
        .iter()
        .find(|i| i.is_archive && b.selected_local_paths.contains(&i.path.display().to_string()))
        .map(|i| i.path.clone())
}

fn go_up_one_level(win: &MainWindow, ctx: &Arc<AppContext>) {
    let exit_to_local = {
        let mut b = ctx.browser.lock();
        if let Some(ref ap) = b.archive_path {
            if !b.folder_prefix.is_empty() {
                let trimmed = b.folder_prefix.trim_end_matches('/');
                if let Some((parent, _)) = trimmed.rsplit_once('/') {
                    b.folder_prefix = format!("{parent}/");
                } else {
                    b.folder_prefix.clear();
                }
                b.selected_indices.clear();
                None
            } else {
                // Exiting root of an archive returns smoothly to its parent folder on disk (WinRAR style!).
                let parent_dir = ap
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| b.local_dir.clone());
                Some(parent_dir)
            }
        } else {
            b.local_dir.parent().map(Path::to_path_buf)
        }
    };

    if let Some(dir) = exit_to_local {
        load_local_directory(win, ctx, dir);
    } else {
        refresh_browser_view(win, ctx);
    }
}

fn load_local_directory(win: &MainWindow, ctx: &Arc<AppContext>, dir: PathBuf) {
    let mut items = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = if is_dir {
                0
            } else {
                meta.as_ref().map(|m| m.len()).unwrap_or(0)
            };
            let modified = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .map(DateTime::<Local>::from);
            let is_archive = !is_dir && is_known_archive_filename(&name);
            let icon_kind = classify_icon_kind(&name, is_dir, is_archive);
            let ext_label = if is_dir {
                "Folder".to_string()
            } else {
                path.extension()
                    .map(|e| e.to_string_lossy().to_ascii_uppercase())
                    .unwrap_or_else(|| "File".to_string())
            };

            items.push(LocalFsItem {
                path,
                name,
                is_dir,
                is_archive,
                size,
                modified,
                ext_label,
                icon_kind,
            });
        }
    }

    {
        let mut b = ctx.browser.lock();
        b.local_dir = dir.clone();
        b.local_items = items;
        b.selected_local_paths.clear();
        b.archive_path = None;
        b.metadata = None;
        b.all_entries.clear();
        b.selected_indices.clear();
        b.folder_prefix.clear();
    }

    win.set_archive_loaded(false);
    win.set_current_archive_path("".into());
    win.set_current_archive_format("".into());
    win.set_current_archive_summary("".into());
    win.set_current_archive_engine("".into());
    win.set_current_archive_solid(false);
    win.set_current_archive_encrypted(false);
    win.set_current_archive_has_recovery(false);
    win.set_window_title(format!("NOVA Archive — {}", dir.display()).into());
    refresh_browser_view(win, ctx);
}

fn open_archive_async(
    weak_win: slint::Weak<MainWindow>,
    ctx: Arc<AppContext>,
    path: PathBuf,
    password: Option<SecretPassword>,
) {
    if let Some(win) = weak_win.upgrade() {
        win.set_status_message(format!("Opening {}...", path.display()).into());
        win.set_active_page(0);
    }

    // Always inspect archives off the UI thread so large archives never freeze Slint.
    thread::spawn(move || {
        let res = inspect_archive(&path, password.as_ref());
        let lang = ctx.config.lock().appearance.language;

        match res {
            Ok((meta, entries)) => {
                let remember = ctx.config.lock().general.remember_recent_archives;
                let max_recent = ctx.config.lock().general.max_recent_archives;
                if remember {
                    let _ = ctx.db.record_recent_archive(
                        &meta.path,
                        meta.format,
                        meta.file_size,
                        meta.entry_count,
                        max_recent,
                    );
                }

                {
                    let mut b = ctx.browser.lock();
                    if let Some(parent) = path.parent() {
                        b.local_dir = parent.to_path_buf();
                    }
                    b.archive_path = Some(path.clone());
                    b.metadata = Some(meta.clone());
                    b.all_entries = entries;
                    b.selected_indices.clear();
                    b.folder_prefix.clear();
                }

                let w2 = weak_win.clone();
                let c2 = Arc::clone(&ctx);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = w2.upgrade() {
                        let arc_name = Path::new(&meta.path)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| meta.path.clone());
                        win.set_banner_visible(false);
                        win.set_archive_loaded(true);
                        win.set_window_title(format!("{arc_name} — NOVA Archive").into());
                        win.set_current_archive_path(meta.path.clone().into());
                        win.set_current_archive_format(meta.format.display_name().into());
                        win.set_current_archive_solid(meta.is_solid);
                        win.set_current_archive_encrypted(meta.is_encrypted);
                        win.set_current_archive_has_recovery(meta.has_recovery_record);
                        win.set_current_archive_summary(
                            format!(
                                "{} entries • {} uncompressed\n{} archive file",
                                meta.entry_count,
                                format_bytes(meta.total_uncompressed_size, lang),
                                format_bytes(meta.file_size, lang),
                            )
                            .into(),
                        );
                        win.set_current_archive_engine(meta.engine_name.into());
                        win.set_extract_archive_path(meta.path.into());
                        win.set_status_message(
                            match lang {
                                Language::Ar => "جاهز",
                                Language::En => "Ready",
                            }
                            .into(),
                        );
                        refresh_browser_view(&win, &c2);
                        refresh_recent_ui(&win, &c2);
                    }
                });
            }
            Err(err) => {
                let ue = err.to_user_facing(lang);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = weak_win.upgrade() {
                        win.set_status_message("Failed to open archive".into());
                        show_banner(
                            &win,
                            true,
                            &ue.title,
                            &format!("{} ({})", ue.explanation, ue.technical_details),
                            &ue.suggested_action,
                        );
                    }
                });
            }
        }
    });
}

fn enqueue_extract_from_browser(
    win: &MainWindow,
    ctx: &Arc<AppContext>,
    archive: PathBuf,
    mode: DestinationMode,
    selected: Option<HashSet<String>>,
) {
    let cfg = ctx.config.lock().clone();
    let pw_str = win.get_browser_password().to_string();
    let pw = (!pw_str.is_empty()).then(|| SecretPassword::new(pw_str));

    let mut req = ExtractionRequest::new(&archive, mode);
    req.selected_entries = selected;
    req.overwrite_policy = match cfg.general.overwrite_policy {
        OverwritePolicy::Ask => OverwritePolicy::Rename,
        other => other,
    };
    req.atomic_writes = cfg.performance.atomic_writes;
    req.keep_corrupted_output = cfg.integrity.keep_corrupted_output;
    req.buffer_size = cfg.performance.effective_buffer_bytes();
    req.security_limits = cfg.security;

    let label = format!("Extract {}", archive_stem_name(&archive));
    ctx.queue.enqueue(
        label,
        TaskPayload::Extract {
            request: req,
            password: pw,
        },
        TaskPriority::High,
    );
    win.set_active_page(3);
}

fn refresh_browser_view(win: &MainWindow, ctx: &Arc<AppContext>) {
    let lang = ctx.config.lock().appearance.language;
    let b = ctx.browser.lock();
    let query = b.search_query.trim().to_ascii_lowercase();
    let sort_idx = b.sort_index;

    if let Some(ref arc_path) = b.archive_path {
        // ==================== ARCHIVE MODE ====================
        win.set_current_folder_prefix(b.folder_prefix.clone().into());
        win.set_can_go_up(true);
        let addr = if b.folder_prefix.is_empty() {
            arc_path.display().to_string()
        } else {
            format!("{} › {}", arc_path.display(), b.folder_prefix)
        };
        win.set_address_bar_text(addr.into());

        let mut rows: Vec<(UiArchiveEntry, u64, u64)> = Vec::new();
        let mut virtual_dirs: BTreeSet<String> = BTreeSet::new();

        for e in &b.all_entries {
            let norm = e.path.replace('\\', "/");
            if query.is_empty() {
                let Some(rest) = norm.strip_prefix(&b.folder_prefix) else {
                    continue;
                };
                let rest_trimmed = rest.trim_end_matches('/');
                if rest_trimmed.is_empty() {
                    continue;
                }
                if let Some((subdir, _)) = rest_trimmed.split_once('/') {
                    let full_dir = format!("{}{}/", b.folder_prefix, subdir);
                    if virtual_dirs.insert(full_dir.clone()) {
                        rows.push((
                            UiArchiveEntry {
                                index: -1,
                                selected: false,
                                is_dir: true,
                                is_parent: false,
                                is_archive_file: false,
                                icon_kind: 1,
                                path: full_dir.into(),
                                name: subdir.into(),
                                file_type: "Folder".into(),
                                original_size: "".into(),
                                compressed_size: "".into(),
                                ratio: "".into(),
                                modified: "".into(),
                                integrity: "".into(),
                                encrypted: false,
                            },
                            0,
                            0,
                        ));
                    }
                    continue;
                }
                if e.kind == EntryKind::Directory {
                    let full_dir = format!("{}{}/", b.folder_prefix, rest_trimmed);
                    if !virtual_dirs.insert(full_dir) {
                        continue;
                    }
                }
                rows.push((
                    entry_to_ui(e, rest_trimmed, b.selected_indices.contains(&e.index), lang),
                    e.uncompressed_size,
                    e.compressed_size.unwrap_or(0),
                ));
            } else if norm.to_ascii_lowercase().contains(&query) {
                rows.push((
                    entry_to_ui(e, &norm, b.selected_indices.contains(&e.index), lang),
                    e.uncompressed_size,
                    e.compressed_size.unwrap_or(0),
                ));
            }
        }

        rows.sort_by(|a, c| {
            c.0.is_dir.cmp(&a.0.is_dir).then_with(|| match sort_idx {
                1 => c.1.cmp(&a.1),
                2 => c.2.cmp(&a.2),
                3 => a.0.file_type.cmp(&c.0.file_type),
                _ => a
                    .0
                    .name
                    .to_ascii_lowercase()
                    .cmp(&c.0.name.to_ascii_lowercase()),
            })
        });

        let item_count = rows.len();
        let mut ui_rows: Vec<UiArchiveEntry> = Vec::with_capacity(item_count + 1);
        // Classic WinRAR `..` parent row at top of every archive view!
        ui_rows.push(parent_up_row());
        ui_rows.extend(rows.into_iter().map(|r| r.0));

        let sel_count = b.selected_indices.len();
        let sel_bytes: u64 = b
            .all_entries
            .iter()
            .filter(|e| b.selected_indices.contains(&e.index))
            .map(|e| e.uncompressed_size)
            .sum();

        win.set_has_selection(sel_count > 0);
        win.set_status_selection_text(
            format_status_counts(item_count, sel_count, sel_bytes, lang).into(),
        );
        win.set_archive_entries(ModelRc::new(VecModel::from(ui_rows)));
    } else {
        // ==================== LOCAL FOLDER MODE (WinRAR Style) ====================
        win.set_current_folder_prefix("".into());
        win.set_can_go_up(b.local_dir.parent().is_some());
        win.set_address_bar_text(b.local_dir.display().to_string().into());

        let mut rows: Vec<(UiArchiveEntry, u64)> = Vec::new();
        for item in &b.local_items {
            if !query.is_empty() && !item.name.to_ascii_lowercase().contains(&query) {
                continue;
            }
            let p_str = item.path.display().to_string();
            let selected = b.selected_local_paths.contains(&p_str);
            let modified = item
                .modified
                .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default();
            let status_col = if item.is_archive {
                "Archive".to_string()
            } else {
                String::new()
            };
            rows.push((
                UiArchiveEntry {
                    index: -1,
                    selected,
                    is_dir: item.is_dir,
                    is_parent: false,
                    is_archive_file: item.is_archive,
                    icon_kind: item.icon_kind,
                    path: p_str.into(),
                    name: item.name.clone().into(),
                    file_type: item.ext_label.clone().into(),
                    original_size: if item.is_dir {
                        "".into()
                    } else {
                        format_bytes(item.size, lang).into()
                    },
                    compressed_size: "".into(),
                    ratio: "".into(),
                    modified: modified.into(),
                    integrity: status_col.into(),
                    encrypted: false,
                },
                item.size,
            ));
        }

        rows.sort_by(|a, c| {
            c.0.is_dir.cmp(&a.0.is_dir).then_with(|| match sort_idx {
                1 | 2 => c.1.cmp(&a.1),
                3 => a.0.file_type.cmp(&c.0.file_type),
                _ => a
                    .0
                    .name
                    .to_ascii_lowercase()
                    .cmp(&c.0.name.to_ascii_lowercase()),
            })
        });

        let item_count = rows.len();
        let mut ui_rows: Vec<UiArchiveEntry> = Vec::with_capacity(item_count + 1);
        if b.local_dir.parent().is_some() {
            ui_rows.push(parent_up_row());
        }
        ui_rows.extend(rows.into_iter().map(|r| r.0));

        let sel_count = b.selected_local_paths.len();
        let sel_bytes: u64 = b
            .local_items
            .iter()
            .filter(|i| b.selected_local_paths.contains(&i.path.display().to_string()))
            .map(|i| i.size)
            .sum();

        win.set_has_selection(sel_count > 0);
        win.set_status_selection_text(
            format_status_counts(item_count, sel_count, sel_bytes, lang).into(),
        );
        win.set_archive_entries(ModelRc::new(VecModel::from(ui_rows)));
    }
}

fn parent_up_row() -> UiArchiveEntry {
    UiArchiveEntry {
        index: -2,
        selected: false,
        is_dir: true,
        is_parent: true,
        is_archive_file: false,
        icon_kind: 0,
        path: "..".into(),
        name: "..".into(),
        file_type: "Up".into(),
        original_size: "".into(),
        compressed_size: "".into(),
        ratio: "".into(),
        modified: "".into(),
        integrity: "".into(),
        encrypted: false,
    }
}

fn format_status_counts(total: usize, selected: usize, sel_bytes: u64, lang: Language) -> String {
    match lang {
        Language::Ar => {
            if selected > 0 {
                format!(
                    "{total} عنصر • المحدد: {selected} ({})",
                    format_bytes(sel_bytes, lang)
                )
            } else {
                format!("{total} عنصر")
            }
        }
        Language::En => {
            let unit = if total == 1 { "item" } else { "items" };
            if selected > 0 {
                format!(
                    "{total} {unit} • {selected} selected ({})",
                    format_bytes(sel_bytes, lang)
                )
            } else {
                format!("{total} {unit}")
            }
        }
    }
}

fn entry_to_ui(e: &ArchiveEntry, display_name: &str, selected: bool, lang: Language) -> UiArchiveEntry {
    let ratio = e
        .compression_ratio_percent()
        .map(|r| format!("{r:.1}%"))
        .unwrap_or_default();
    let modified = e
        .modified
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default();
    let integrity = match (&e.checksum_algorithm, &e.expected_checksum_hex) {
        (Some(alg), Some(hex)) => format!("{alg}:{hex}"),
        (Some(alg), None) => alg.clone(),
        _ => "—".to_string(),
    };
    let is_dir = e.kind == EntryKind::Directory;
    let is_archive = !is_dir && is_known_archive_filename(display_name);

    UiArchiveEntry {
        index: e.index as i32,
        selected,
        is_dir,
        is_parent: false,
        is_archive_file: false,
        icon_kind: classify_icon_kind(display_name, is_dir, is_archive),
        path: e.path.clone().into(),
        name: display_name.into(),
        file_type: if is_dir {
            "Folder".into()
        } else {
            e.file_extension().into()
        },
        original_size: if is_dir {
            "".into()
        } else {
            format_bytes(e.uncompressed_size, lang).into()
        },
        compressed_size: if is_dir {
            "".into()
        } else {
            e.compressed_size
                .map(|c| format_bytes(c, lang))
                .unwrap_or_default()
                .into()
        },
        ratio: if is_dir { "".into() } else { ratio.into() },
        modified: modified.into(),
        integrity: if is_dir { "".into() } else { integrity.into() },
        encrypted: e.is_encrypted,
    }
}

fn is_known_archive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst", ".gz", ".bz2", ".xz", ".zst", ".lzma", ".cab", ".iso", ".lzh",
        ".lha", ".arj", ".cpio",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Map file extension to our colorful vector SVG icon suite (`0=up..8=file`).
fn classify_icon_kind(name: &str, is_dir: bool, is_archive: bool) -> i32 {
    if is_dir {
        return 1;
    }
    if is_archive {
        return 2;
    }
    let ext = Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "md" | "pdf" | "doc" | "docx" | "rtf" | "odt" | "csv" | "xlsx" | "xls" | "ppt"
        | "pptx" | "log" => 3,
        "rs" | "py" | "js" | "ts" | "jsx" | "tsx" | "json" | "toml" | "yaml" | "yml" | "xml"
        | "html" | "htm" | "css" | "c" | "h" | "cpp" | "hpp" | "go" | "java" | "cs" | "sh"
        | "sql" | "slint" => 4,
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "bmp" | "ico" | "tif" | "tiff" => 5,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "mp3" | "wav" | "flac" | "ogg" | "m4a" => 6,
        "exe" | "msi" | "dll" | "bat" | "cmd" | "ps1" | "sys" | "apk" => 7,
        _ => 8,
    }
}

fn populate_quick_places_ui(win: &MainWindow, lang: Language) {
    let mut places: Vec<UiPlaceItem> = Vec::new();
    if let Some(ud) = UserDirs::new() {
        if let Some(d) = ud.desktop_dir() {
            places.push(UiPlaceItem {
                label: match lang {
                    Language::Ar => "سطح المكتب",
                    Language::En => "Desktop",
                }
                .into(),
                path: d.display().to_string().into(),
                icon_kind: 0,
            });
        }
        if let Some(d) = ud.download_dir() {
            places.push(UiPlaceItem {
                label: match lang {
                    Language::Ar => "التنزيلات",
                    Language::En => "Downloads",
                }
                .into(),
                path: d.display().to_string().into(),
                icon_kind: 1,
            });
        }
        if let Some(d) = ud.document_dir() {
            places.push(UiPlaceItem {
                label: match lang {
                    Language::Ar => "المستندات",
                    Language::En => "Documents",
                }
                .into(),
                path: d.display().to_string().into(),
                icon_kind: 2,
            });
        }
    }

    // Add mounted Windows drive roots (C:\, D:\, ...)
    for letter in b'C'..=b'Z' {
        let root = format!("{}:\\", letter as char);
        if Path::new(&root).exists() {
            places.push(UiPlaceItem {
                label: match lang {
                    Language::Ar => format!("القرص ({}:)", letter as char),
                    Language::En => format!("Local Disk ({}:)", letter as char),
                }
                .into(),
                path: root.into(),
                icon_kind: 3,
            });
        }
    }

    win.set_quick_places(ModelRc::new(VecModel::from(places)));
}

fn refresh_recent_ui(win: &MainWindow, ctx: &Arc<AppContext>) {
    let lang = ctx.config.lock().appearance.language;
    let list = ctx.db.list_recent_archives(20).unwrap_or_default();
    win.set_recent_count(list.len() as i32);
    let ui_rows: Vec<UiRecentArchive> = list
        .into_iter()
        .map(|r| {
            let name = Path::new(&r.path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| r.path.clone());
            UiRecentArchive {
                path: r.path.into(),
                name: name.into(),
                format: r.format.into(),
                size_text: format_bytes(r.size_bytes, lang).into(),
                entry_count: r.entry_count as i32,
                last_opened: r.last_opened_at.format("%Y-%m-%d %H:%M").to_string().into(),
            }
        })
        .collect();
    win.set_recent_archives(ModelRc::new(VecModel::from(ui_rows)));
}

fn refresh_tasks_ui(win: &MainWindow, ctx: &Arc<AppContext>) {
    let lang = ctx.config.lock().appearance.language;
    let snaps = ctx.queue.snapshots();
    win.set_active_task_count(ctx.queue.active_count() as i32);

    let rows: Vec<UiTaskItem> = snaps
        .into_iter()
        .map(|s| {
            let frac = if s.state == TaskState::Completed {
                1.0
            } else {
                s.progress.fraction()
            };
            let files_text = match s.progress.total_files {
                Some(t) => format!("{}/{t} files", s.progress.files_completed),
                None => format!("{} files", s.progress.files_completed),
            };
            let bytes_text = match s.progress.total_bytes {
                Some(t) if t > 0 => format!(
                    "{} / {}",
                    format_bytes(s.progress.bytes_processed, lang),
                    format_bytes(t, lang)
                ),
                _ => format_bytes(s.progress.bytes_processed, lang),
            };
            let speed_text = if s.progress.throughput_bytes_per_sec > 0 {
                format!("{}/s", format_bytes(s.progress.throughput_bytes_per_sec, lang))
            } else {
                "—".to_string()
            };
            let time_text = match s.progress.estimated_remaining_ms {
                Some(eta) if s.state == TaskState::Running => format!(
                    "{} (ETA {})",
                    format_duration_ms(s.progress.elapsed_ms, lang),
                    format_duration_ms(eta, lang)
                ),
                _ => format_duration_ms(s.progress.elapsed_ms, lang),
            };
            let error_text = if let Some(ref ue) = s.user_error {
                format!("{}: {} — {}", ue.title, ue.explanation, ue.suggested_action)
            } else {
                s.error_summary.clone().unwrap_or_default()
            };

            UiTaskItem {
                id: s.id.into(),
                label: s.label.into(),
                kind: s.kind_name.into(),
                priority: format!("{:?}", s.priority).into(),
                state: s.state.label().into(),
                is_running: s.state == TaskState::Running,
                is_paused: s.state == TaskState::Paused,
                is_terminal: s.state.is_terminal(),
                is_error: matches!(s.state, TaskState::Failed | TaskState::CompletedWithWarnings),
                supports_pause: s.supports_pause,
                progress: frac,
                progress_text: format!("{:.0}%", frac * 100.0).into(),
                current_entry: s.progress.current_entry.into(),
                files_text: files_text.into(),
                bytes_text: bytes_text.into(),
                speed_text: speed_text.into(),
                time_text: time_text.into(),
                peak_ram_text: format!("Peak {}", format_bytes(s.peak_memory_bytes, lang)).into(),
                error_text: error_text.into(),
            }
        })
        .collect();

    win.set_task_items(ModelRc::new(VecModel::from(rows)));
}

fn refresh_reports_ui(win: &MainWindow, ctx: &Arc<AppContext>) {
    let lang = ctx.config.lock().appearance.language;
    let summaries = ctx.db.list_integrity_reports(100).unwrap_or_default();
    win.set_report_count(summaries.len() as i32);

    let rows: Vec<UiIntegritySummary> = summaries
        .iter()
        .map(|r| {
            let name = Path::new(&r.archive_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| r.archive_path.clone());
            UiIntegritySummary {
                id: r.id.clone().into(),
                archive_name: name.into(),
                archive_path: r.archive_path.clone().into(),
                format: r.format.clone().into(),
                operation: r.operation.clone().into(),
                is_clean: r.is_clean,
                status_text: if r.is_clean { "CLEAN" } else { "ISSUES" }.into(),
                counts_text: format!(
                    "OK:{}  CRC:{}  SEC:{}  ERR:{}",
                    r.verified_count, r.corrupted_count, r.security_rejected_count, r.failed_count
                )
                .into(),
                duration_text: format_duration_ms(r.duration_ms, lang).into(),
                peak_ram_text: format_bytes(r.peak_memory_bytes, lang).into(),
                created_at: r.created_at.format("%Y-%m-%d %H:%M").to_string().into(),
            }
        })
        .collect();

    let first_id = summaries.first().map(|r| r.id.clone());
    win.set_integrity_reports(ModelRc::new(VecModel::from(rows)));

    if win.get_selected_report_id().is_empty() {
        if let Some(id) = first_id {
            load_selected_report_details(win, ctx, &id);
        }
    }
}

fn load_selected_report_details(win: &MainWindow, ctx: &Arc<AppContext>, id: &str) {
    let lang = ctx.config.lock().appearance.language;
    win.set_selected_report_id(id.into());
    if let Ok(Some(rep)) = ctx.db.get_integrity_report(id) {
        win.set_selected_report_header(
            format!("{} — {}", rep.archive_path, rep.summary_line()).into(),
        );
        let rows: Vec<UiIntegrityEntry> = rep
            .entries
            .into_iter()
            .map(|e| {
                let details = match (&e.expected_checksum, &e.calculated_checksum, &e.error_message) {
                    (Some(exp), Some(calc), Some(msg)) if exp != calc => {
                        format!("Expected {exp} != Calculated {calc} | {msg}")
                    }
                    (_, _, Some(msg)) => msg.clone(),
                    _ => String::new(),
                };
                UiIntegrityEntry {
                    entry_path: e.entry_path.into(),
                    status: format!("{:?}", e.status).into(),
                    is_ok: e.status.is_ok(),
                    algorithm: e.algorithm.unwrap_or_default().into(),
                    expected: e.expected_checksum.unwrap_or_default().into(),
                    calculated: e.calculated_checksum.unwrap_or_default().into(),
                    bytes_text: format_bytes(e.bytes_processed, lang).into(),
                    details: details.into(),
                }
            })
            .collect();
        win.set_selected_report_entries(ModelRc::new(VecModel::from(rows)));
    }
}

fn refresh_compress_sources_ui(win: &MainWindow, ctx: &Arc<AppContext>) {
    let srcs = ctx.compress_sources.lock();
    let rows: Vec<UiSourceItem> = srcs
        .iter()
        .map(|p| UiSourceItem {
            path: p.display().to_string().into(),
            name: p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string())
                .into(),
            is_dir: p.is_dir(),
        })
        .collect();
    win.set_compress_sources(ModelRc::new(VecModel::from(rows)));
}

fn populate_settings_ui(win: &MainWindow, cfg: &AppConfig) {
    win.set_set_default_extract_dir(cfg.general.default_extract_dir.clone().into());
    win.set_set_default_compress_dir(cfg.general.default_compress_dir.clone().into());
    win.set_set_overwrite_index(match cfg.general.overwrite_policy {
        OverwritePolicy::Overwrite => 0,
        OverwritePolicy::Ask => 1,
        OverwritePolicy::Skip => 2,
        OverwritePolicy::Rename => 3,
        OverwritePolicy::Error => 4,
    });
    win.set_set_remember_recent(cfg.general.remember_recent_archives);

    win.set_set_perf_mode_index(match cfg.performance.mode {
        PerformanceMode::Eco => 0,
        PerformanceMode::Balanced => 1,
        PerformanceMode::Maximum => 2,
    });
    win.set_set_max_workers(cfg.performance.max_workers as i32);
    win.set_set_buffer_kib(cfg.performance.buffer_size_kib as i32);
    win.set_set_atomic_writes(cfg.performance.atomic_writes);

    win.set_set_verify_extract(cfg.integrity.verify_during_extraction);
    win.set_set_test_after_create(cfg.integrity.test_after_creation);
    win.set_set_keep_corrupted(cfg.integrity.keep_corrupted_output);

    win.set_set_max_extracted_gib(
        (cfg.security.max_total_extracted_bytes / (1024 * 1024 * 1024)).max(1) as i32,
    );
    win.set_set_max_file_gib(
        (cfg.security.max_single_file_bytes / (1024 * 1024 * 1024)).max(1) as i32,
    );
    win.set_set_max_entries(cfg.security.max_entry_count as i32);
    win.set_set_max_nesting(cfg.security.max_nesting_depth as i32);
    win.set_set_max_ratio(cfg.security.max_compression_ratio as i32);
    win.set_set_block_symlinks(cfg.security.block_symlinks);
    win.set_set_block_hardlinks(cfg.security.block_hardlinks);
    win.set_set_check_disk_space(cfg.security.check_disk_space);

    win.set_set_theme_index(match cfg.appearance.theme {
        ThemeMode::System => 0,
        ThemeMode::Dark => 1,
        ThemeMode::Light => 2,
    });
    win.set_set_language_index(if cfg.appearance.language == Language::Ar {
        1
    } else {
        0
    });
    win.set_set_context_menu_installed(is_context_menu_installed());
}

fn populate_capabilities_ui(win: &MainWindow) {
    let caps: Vec<UiFormatCap> = all_capabilities()
        .into_iter()
        .map(|c| UiFormatCap {
            format: c.format.display_name().into(),
            support_level: c.support_level.as_str().into(),
            can_read: c.can_read,
            can_write: c.can_write,
            streaming: c.supports_streaming,
            checksums: c.checksum_algorithms.join(", ").into(),
            limitations: c.limitations.into(),
        })
        .collect();
    win.set_format_capabilities(ModelRc::new(VecModel::from(caps)));
}

/// Sync BOTH our custom Windows 11 `Theme` palette AND Slint's built-in Fluent `Palette.color_scheme`
/// so every native widget (`LineEdit`, `ComboBox`, `CheckBox`, `SpinBox`, scrollbars) matches perfectly.
fn apply_theme(win: &MainWindow, mode: ThemeMode) {
    let dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => detect_windows_dark_mode(),
    };
    win.invoke_sync_theme(dark);
}

#[cfg(windows)]
fn detect_windows_dark_mode() -> bool {
    // Check Windows HKCU AppsUseLightTheme (0 = Dark, 1 = Light); default Light (classic modern WinRAR feel).
    if let Ok(key) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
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

fn show_banner(win: &MainWindow, is_error: bool, title: &str, explanation: &str, action: &str) {
    win.set_banner_is_error(is_error);
    win.set_banner_title(SharedString::from(title));
    win.set_banner_explanation(SharedString::from(explanation));
    win.set_banner_action(SharedString::from(action));
    win.set_banner_visible(true);
}
