use crate::options::{CompressionRequest, CompressionResult};
use nova_core::{
    ArchiveFormat, CompressionLevel, CompressionMethodChoice, EncryptionMethod, NovaError,
    NovaResult,
};
use nova_engine::{OperationCallbacks, OperationControl, ProgressTracker};
use nova_extract::test_archive;
use nova_formats::{StreamingCpioWriter, format_capability};
use nova_platform::{current_process_memory, to_extended_length_path};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

#[derive(Debug, Clone)]
struct InputItem {
    disk_path: PathBuf,
    archive_path: String,
    is_dir: bool,
    size: u64,
    mtime_unix: u64,
}

/// Create an archive using bounded streaming I/O, never loading source files into RAM,
/// and never leaving an incomplete output archive on error or cancellation.
pub fn create_archive(
    req: &CompressionRequest,
    callbacks: &OperationCallbacks,
    control: &OperationControl,
) -> NovaResult<CompressionResult> {
    let start = Instant::now();
    let cap = format_capability(req.format);
    if !cap.can_write {
        return Err(NovaError::UnsupportedFormat {
            details: format!(
                "{} does not support archive creation ({})",
                req.format, cap.limitations
            ),
        });
    }

    if req.sources.is_empty() {
        return Err(NovaError::InvalidArchiveStructure {
            details: "At least one source file or directory is required to create an archive"
                .into(),
        });
    }

    // Never overwrite an existing archive without explicit authorization (Section 7 & 20).
    let ext_out = to_extended_length_path(&req.output_path);
    if ext_out.exists() && !req.allow_overwrite {
        return Err(NovaError::FileAlreadyExists {
            path: req.output_path.display().to_string(),
        });
    }

    if let Some(parent) = req.output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(to_extended_length_path(parent))
                .map_err(|e| NovaError::from_io_with_path(e, parent.display().to_string()))?;
        }
    }

    // Collect source file list (paths + sizes only, zero payload buffering).
    let items = collect_inputs(&req.sources)?;
    let total_files = items.iter().filter(|i| !i.is_dir).count() as u64;
    let total_input_bytes: u64 = items.iter().filter(|i| !i.is_dir).map(|i| i.size).sum();

    if req.format.is_single_file_stream() && total_files != 1 {
        return Err(NovaError::UnsupportedFormat {
            details: format!(
                "{} is a single-file stream format and requires exactly one source file (use TAR.{} for multiple files)",
                req.format,
                req.format.default_extension().to_ascii_uppercase()
            ),
        });
    }

    let mut progress = ProgressTracker::new(
        Some(total_files),
        Some(total_input_bytes),
        callbacks.clone(),
    );

    tracing::info!(
        output = %req.output_path.display(),
        format = %req.format,
        files = total_files,
        input_bytes = total_input_bytes,
        "Starting archive compression"
    );

    // Build into a same-volume staging file so failed/cancelled compression never produces a bogus final file.
    let staging_path = make_staging_path(&req.output_path);
    let _cleanup = StagingCleanup::new(staging_path.clone());

    let output_paths = match req.format {
        ArchiveFormat::Zip => {
            write_zip(req, &items, &staging_path, control, &mut progress)?;
            finalize_or_split(&staging_path, &req.output_path, req.split_volume_bytes, req.allow_overwrite)?
        }
        ArchiveFormat::SevenZ => {
            write_7z(req, &items, &staging_path, control, &mut progress)?
        }
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => {
            write_tar(req, &items, &staging_path, control, &mut progress)?;
            finalize_or_split(&staging_path, &req.output_path, req.split_volume_bytes, req.allow_overwrite)?
        }
        ArchiveFormat::Gzip
        | ArchiveFormat::Bzip2
        | ArchiveFormat::Xz
        | ArchiveFormat::Zstd
        | ArchiveFormat::Lzma => {
            let file_item = items.iter().find(|i| !i.is_dir).ok_or_else(|| {
                NovaError::InvalidArchiveStructure {
                    details: "No source file found for single-stream compression".into(),
                }
            })?;
            write_single_stream(req, file_item, &staging_path, control, &mut progress)?;
            finalize_or_split(&staging_path, &req.output_path, None, req.allow_overwrite)?
        }
        ArchiveFormat::Cab => {
            write_cab(req, &items, &staging_path, control, &mut progress)?;
            finalize_or_split(&staging_path, &req.output_path, None, req.allow_overwrite)?
        }
        ArchiveFormat::Cpio => {
            write_cpio(req, &items, &staging_path, control, &mut progress)?;
            finalize_or_split(&staging_path, &req.output_path, None, req.allow_overwrite)?
        }
        _ => {
            return Err(NovaError::UnsupportedFormat {
                details: format!("Format {} does not support creation", req.format),
            });
        }
    };

    let total_output_bytes: u64 = output_paths
        .iter()
        .map(|p| fs::metadata(to_extended_length_path(p)).map(|m| m.len()).unwrap_or(0))
        .sum();

    // Optional post-creation integrity test (only for single-file archives or first 7z volume).
    let verified_clean = if req.test_after_creation && req.split_volume_bytes.is_none() {
        if let Some(first) = output_paths.first() {
            let report = test_archive(
                first,
                req.password.clone(),
                req.security_limits_for_verify.clone(),
                control,
            )?;
            Some(report.is_clean())
        } else {
            None
        }
    } else {
        None
    };

    progress.emit(true);
    let mem = current_process_memory();

    Ok(CompressionResult {
        output_paths,
        format: req.format,
        files_archived: total_files,
        total_input_bytes,
        total_output_bytes,
        duration_ms: start.elapsed().as_millis() as u64,
        peak_memory_bytes: mem.peak_working_set_bytes,
        verified_clean,
    })
}

fn collect_inputs(sources: &[PathBuf]) -> NovaResult<Vec<InputItem>> {
    let mut items = Vec::new();
    for src in sources {
        let ext_src = to_extended_length_path(src);
        let meta = fs::metadata(&ext_src)
            .map_err(|e| NovaError::from_io_with_path(e, src.display().to_string()))?;
        if meta.is_file() {
            let name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            items.push(InputItem {
                disk_path: src.clone(),
                archive_path: name,
                is_dir: false,
                size: meta.len(),
                mtime_unix: system_time_to_unix(meta.modified().ok()),
            });
        } else if meta.is_dir() {
            let root_name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "folder".to_string());
            for entry_res in WalkDir::new(src).follow_links(false) {
                let entry = entry_res.map_err(|e| NovaError::Io(io::Error::other(e.to_string())))?;
                let rel = entry
                    .path()
                    .strip_prefix(src)
                    .unwrap_or_else(|_| Path::new(""));
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let archive_path = if rel_str.is_empty() {
                    format!("{root_name}/")
                } else if entry.file_type().is_dir() {
                    format!("{root_name}/{rel_str}/")
                } else {
                    format!("{root_name}/{rel_str}")
                };
                if entry.file_type().is_symlink() {
                    continue;
                }
                let md = entry.metadata().map_err(|e| NovaError::Io(io::Error::other(e.to_string())))?;
                items.push(InputItem {
                    disk_path: entry.path().to_path_buf(),
                    archive_path,
                    is_dir: entry.file_type().is_dir(),
                    size: if md.is_file() { md.len() } else { 0 },
                    mtime_unix: system_time_to_unix(md.modified().ok()),
                });
            }
        }
    }
    Ok(items)
}

fn write_zip(
    req: &CompressionRequest,
    items: &[InputItem],
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    let out_file = File::create(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::from_io_with_path(e, staging_path.display().to_string()))?;
    let buf_cap = req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let mut writer = ZipWriter::new(BufWriter::with_capacity(buf_cap, out_file));

    let method = match (req.level, req.method) {
        (CompressionLevel::Store, _) | (_, CompressionMethodChoice::Store) => {
            CompressionMethod::Stored
        }
        (_, CompressionMethodChoice::Bzip2) => CompressionMethod::Bzip2,
        (_, CompressionMethodChoice::Lzma | CompressionMethodChoice::Lzma2) => {
            CompressionMethod::Lzma
        }
        (_, CompressionMethodChoice::Zstd) => CompressionMethod::Zstd,
        (_, CompressionMethodChoice::Ppmd) => CompressionMethod::Ppmd,
        (_, CompressionMethodChoice::Auto | CompressionMethodChoice::Deflate) => {
            CompressionMethod::Deflated
        }
    };

    let mut base_opts = SimpleFileOptions::default().compression_method(method);
    if method != CompressionMethod::Stored {
        let lvl = match method {
            CompressionMethod::Zstd => i64::from(req.level.as_zstd_level()),
            _ => i64::from(req.level.as_deflate_level()),
        };
        base_opts = base_opts.compression_level(Some(lvl));
    }

    if req.encryption != EncryptionMethod::None {
        let pw = req.password.as_ref().ok_or_else(|| NovaError::PasswordRequired {
            entry: req.output_path.display().to_string(),
        })?;
        let aes_mode = match req.encryption {
            EncryptionMethod::Aes128 => AesMode::Aes128,
            EncryptionMethod::Aes256 => AesMode::Aes256,
            EncryptionMethod::None => unreachable!(),
        };
        base_opts = base_opts.with_aes_encryption(aes_mode, pw.expose());
    }

    let mut buf = vec![0u8; buf_cap];

    for item in items {
        control.check_state()?;
        progress.set_entry(&item.archive_path);
        if item.is_dir {
            writer
                .add_directory(&item.archive_path, SimpleFileOptions::default())
                .map_err(|e| NovaError::Internal(format!("ZIP add_directory failed: {e}")))?;
            continue;
        }
        let opts = if item.size >= (u32::MAX as u64) {
            base_opts.large_file(true)
        } else {
            base_opts
        };
        writer
            .start_file(&item.archive_path, opts)
            .map_err(|e| NovaError::Internal(format!("ZIP start_file failed: {e}")))?;
        stream_file_to_writer(&item.disk_path, &mut writer, &mut buf, control, progress)?;
        progress.finish_file();
    }

    writer
        .finish()
        .map_err(|e| NovaError::Internal(format!("ZIP finish failed: {e}")))?;
    Ok(())
}

fn write_7z(
    req: &CompressionRequest,
    items: &[InputItem],
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<Vec<PathBuf>> {
    use zesven::codec::CodecMethod;
    use zesven::write::{EntryMeta, WriteOptions};
    use zesven::{ArchivePath, Password, Threads, VolumeConfig, Writer};

    let codec = match (req.level, req.method) {
        (CompressionLevel::Store, _) | (_, CompressionMethodChoice::Store) => CodecMethod::Copy,
        (_, CompressionMethodChoice::Deflate) => CodecMethod::Deflate,
        (_, CompressionMethodChoice::Bzip2) => CodecMethod::BZip2,
        (_, CompressionMethodChoice::Lzma) => CodecMethod::Lzma,
        (_, CompressionMethodChoice::Zstd) => CodecMethod::Zstd,
        (_, CompressionMethodChoice::Ppmd) => CodecMethod::PPMd,
        (_, CompressionMethodChoice::Auto | CompressionMethodChoice::Lzma2) => CodecMethod::Lzma2,
    };

    let mut opts = WriteOptions::new()
        .method(codec)
        .level_clamped(req.level.as_lzma_preset())
        .threads(Threads::count_or_single(req.worker_threads.max(1)));

    if req.solid {
        opts = opts.solid();
    }

    if req.encryption != EncryptionMethod::None {
        let pw = req.password.as_ref().ok_or_else(|| NovaError::PasswordRequired {
            entry: req.output_path.display().to_string(),
        })?;
        opts = opts
            .password(Password::new(pw.expose()))
            .encrypt_header(req.encrypt_headers);
    }

    // Multi-volume 7z writes directly via zesven::VolumeConfig; single-volume writes via staging_path.
    if let Some(vol_size) = req.split_volume_bytes.filter(|&s| s >= 64 * 1024) {
        let config = VolumeConfig::new(to_extended_length_path(&req.output_path), vol_size);
        let mut writer = Writer::create_multivolume(config)
            .map_err(|e| NovaError::Internal(format!("7z multivolume init failed: {e}")))?
            .options(opts);

        for item in items {
            control.check_state()?;
            progress.set_entry(&item.archive_path);
            let clean = item.archive_path.trim_end_matches('/');
            if clean.is_empty() {
                continue;
            }
            let ap = ArchivePath::new(clean)
                .map_err(|e| NovaError::InvalidArchiveStructure { details: e.to_string() })?;
            if item.is_dir {
                writer
                    .add_directory(ap, EntryMeta::directory())
                    .map_err(|e| NovaError::Internal(format!("7z add_directory failed: {e}")))?;
            } else {
                writer
                    .add_path(to_extended_length_path(&item.disk_path), ap)
                    .map_err(|e| NovaError::Internal(format!("7z add_path failed: {e}")))?;
                progress.add_bytes(item.size);
                progress.finish_file();
            }
        }
        let res = writer
            .finish()
            .map_err(|e| NovaError::Internal(format!("7z multivolume finish failed: {e}")))?;
        tracing::debug!(?res, "7z multivolume write finished");

        let mut produced = Vec::new();
        for idx in 1u32..10_000 {
            let p = PathBuf::from(format!("{}.{idx:03}", req.output_path.display()));
            if p.exists() {
                produced.push(p);
            } else {
                break;
            }
        }
        return Ok(produced);
    }

    let mut writer = Writer::create_path(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::Internal(format!("7z writer create failed: {e}")))?
        .options(opts);

    for item in items {
        control.check_state()?;
        progress.set_entry(&item.archive_path);
        let clean = item.archive_path.trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        let ap = ArchivePath::new(clean)
            .map_err(|e| NovaError::InvalidArchiveStructure { details: e.to_string() })?;
        if item.is_dir {
            writer
                .add_directory(ap, EntryMeta::directory())
                .map_err(|e| NovaError::Internal(format!("7z add_directory failed: {e}")))?;
        } else {
            let file = File::open(to_extended_length_path(&item.disk_path))
                .map_err(|e| NovaError::from_io_with_path(e, item.disk_path.display().to_string()))?;
            let mut metered = MeteredControlReader {
                inner: BufReader::with_capacity(req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024), file),
                control,
                progress,
            };
            writer
                .add_stream(ap, &mut metered, EntryMeta::file(item.size))
                .map_err(|e| {
                    if control.is_cancelled() {
                        NovaError::Cancelled
                    } else {
                        NovaError::Internal(format!("7z add_stream failed: {e}"))
                    }
                })?;
            progress.finish_file();
        }
    }

    let res = writer
        .finish()
        .map_err(|e| NovaError::Internal(format!("7z finish failed: {e}")))?;
    tracing::debug!(?res, "7z write finished");

    finalize_or_split(staging_path, &req.output_path, None, req.allow_overwrite)
}

fn write_tar(
    req: &CompressionRequest,
    items: &[InputItem],
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    let out_file = File::create(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::from_io_with_path(e, staging_path.display().to_string()))?;
    let buf_cap = req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let buffered = BufWriter::with_capacity(buf_cap, out_file);

    match req.format {
        ArchiveFormat::Tar => {
            let mut builder = tar::Builder::new(buffered);
            append_tar_items(&mut builder, items, buf_cap, control, progress)?;
            let mut inner = builder.into_inner()?;
            inner.flush()?;
        }
        ArchiveFormat::TarGz => {
            let enc = flate2::write::GzEncoder::new(
                buffered,
                flate2::Compression::new(req.level.as_deflate_level()),
            );
            let mut builder = tar::Builder::new(enc);
            append_tar_items(&mut builder, items, buf_cap, control, progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::TarBz2 => {
            let blevel = bzip2::Compression::new(req.level.as_deflate_level().clamp(1, 9));
            let enc = bzip2::write::BzEncoder::new(buffered, blevel);
            let mut builder = tar::Builder::new(enc);
            append_tar_items(&mut builder, items, buf_cap, control, progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::TarXz => {
            let xz_opts = lzma_rust2::XzOptions::with_preset(req.level.as_lzma_preset());
            let enc = lzma_rust2::XzWriter::new(buffered, xz_opts)
                .map_err(|e| NovaError::Internal(format!("XZ encoder init failed: {e}")))?;
            let mut builder = tar::Builder::new(enc);
            append_tar_items(&mut builder, items, buf_cap, control, progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::TarZst => {
            let mut enc = zstd::stream::write::Encoder::new(buffered, req.level.as_zstd_level())
                .map_err(|e| NovaError::Internal(format!("Zstd encoder init failed: {e}")))?;
            let _ = enc.include_checksum(true);
            if req.worker_threads > 1 {
                let _ = enc.multithread(req.worker_threads as u32);
            }
            let mut builder = tar::Builder::new(enc);
            append_tar_items(&mut builder, items, buf_cap, control, progress)?;
            let enc = builder.into_inner()?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        _ => unreachable!(),
    }

    Ok(())
}

fn append_tar_items<W: Write>(
    builder: &mut tar::Builder<W>,
    items: &[InputItem],
    buf_cap: usize,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    for item in items {
        control.check_state()?;
        progress.set_entry(&item.archive_path);
        let clean = item.archive_path.trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_mtime(item.mtime_unix);
        if item.is_dir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(&mut header, clean, io::empty())?;
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(item.size);
            header.set_cksum();
            let file = File::open(to_extended_length_path(&item.disk_path))
                .map_err(|e| NovaError::from_io_with_path(e, item.disk_path.display().to_string()))?;
            let mut metered = MeteredControlReader {
                inner: BufReader::with_capacity(buf_cap, file),
                control,
                progress,
            };
            builder.append_data(&mut header, clean, &mut metered).map_err(|e| {
                if control.is_cancelled() {
                    NovaError::Cancelled
                } else {
                    NovaError::Io(e)
                }
            })?;
            progress.finish_file();
        }
    }
    Ok(())
}

fn write_single_stream(
    req: &CompressionRequest,
    item: &InputItem,
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    let out_file = File::create(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::from_io_with_path(e, staging_path.display().to_string()))?;
    let buf_cap = req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let buffered = BufWriter::with_capacity(buf_cap, out_file);
    let mut buf = vec![0u8; buf_cap];
    progress.set_entry(&item.archive_path);

    match req.format {
        ArchiveFormat::Gzip => {
            let mut enc = flate2::write::GzEncoder::new(
                buffered,
                flate2::Compression::new(req.level.as_deflate_level()),
            );
            stream_file_to_writer(&item.disk_path, &mut enc, &mut buf, control, progress)?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::Bzip2 => {
            let blevel = bzip2::Compression::new(req.level.as_deflate_level().clamp(1, 9));
            let mut enc = bzip2::write::BzEncoder::new(buffered, blevel);
            stream_file_to_writer(&item.disk_path, &mut enc, &mut buf, control, progress)?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::Xz => {
            let xz_opts = lzma_rust2::XzOptions::with_preset(req.level.as_lzma_preset());
            let mut enc = lzma_rust2::XzWriter::new(buffered, xz_opts)
                .map_err(|e| NovaError::Internal(format!("XZ init failed: {e}")))?;
            stream_file_to_writer(&item.disk_path, &mut enc, &mut buf, control, progress)?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::Zstd => {
            let mut enc = zstd::stream::write::Encoder::new(buffered, req.level.as_zstd_level())
                .map_err(|e| NovaError::Internal(format!("Zstd init failed: {e}")))?;
            let _ = enc.include_checksum(true);
            if req.worker_threads > 1 {
                let _ = enc.multithread(req.worker_threads as u32);
            }
            stream_file_to_writer(&item.disk_path, &mut enc, &mut buf, control, progress)?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::Lzma => {
            let lz_opts = lzma_rust2::LzmaOptions::with_preset(req.level.as_lzma_preset());
            let mut enc = lzma_rust2::LzmaWriter::new_use_header(buffered, &lz_opts, Some(item.size))
                .map_err(|e| NovaError::Internal(format!("LZMA init failed: {e}")))?;
            stream_file_to_writer(&item.disk_path, &mut enc, &mut buf, control, progress)?;
            let mut inner = enc.finish()?;
            inner.flush()?;
        }
        _ => unreachable!(),
    }

    progress.finish_file();
    Ok(())
}

fn write_cab(
    req: &CompressionRequest,
    items: &[InputItem],
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    let ctype = if req.level == CompressionLevel::Store
        || req.method == CompressionMethodChoice::Store
    {
        cab::CompressionType::None
    } else {
        cab::CompressionType::MsZip
    };

    let mut builder = cab::CabinetBuilder::new();
    let folder = builder.add_folder(ctype);
    let file_items: Vec<&InputItem> = items.iter().filter(|i| !i.is_dir).collect();
    for item in &file_items {
        folder.add_file(item.archive_path.replace('/', "\\"));
    }

    let out_file = File::create(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::from_io_with_path(e, staging_path.display().to_string()))?;
    let mut cab_writer = builder
        .build(out_file)
        .map_err(|e| NovaError::Internal(format!("CAB builder init failed: {e}")))?;

    let buf_cap = req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let mut buf = vec![0u8; buf_cap];
    let mut idx = 0usize;

    while let Some(mut fw) = cab_writer.next_file()? {
        control.check_state()?;
        let item = file_items[idx];
        idx += 1;
        progress.set_entry(&item.archive_path);
        stream_file_to_writer(&item.disk_path, &mut fw, &mut buf, control, progress)?;
        progress.finish_file();
    }

    cab_writer.finish()?;
    Ok(())
}

fn write_cpio(
    req: &CompressionRequest,
    items: &[InputItem],
    staging_path: &Path,
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<()> {
    let out_file = File::create(to_extended_length_path(staging_path))
        .map_err(|e| NovaError::from_io_with_path(e, staging_path.display().to_string()))?;
    let buf_cap = req.buffer_size.clamp(32 * 1024, 2 * 1024 * 1024);
    let mut writer = StreamingCpioWriter::new(BufWriter::with_capacity(buf_cap, out_file));
    let mut buf = vec![0u8; buf_cap];

    for item in items {
        control.check_state()?;
        progress.set_entry(&item.archive_path);
        let clean = item.archive_path.trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        if item.is_dir {
            writer.add_directory(clean, item.mtime_unix as u32)?;
        } else {
            // Stream-compute 32-bit additive CPIO checksum in bounded memory before streaming payload.
            let sum32 = compute_file_cpio_sum32(&item.disk_path, &mut buf, control)?;
            let file = File::open(to_extended_length_path(&item.disk_path))
                .map_err(|e| NovaError::from_io_with_path(e, item.disk_path.display().to_string()))?;
            let mut metered = MeteredControlReader {
                inner: BufReader::with_capacity(buf_cap, file),
                control,
                progress,
            };
            writer.add_file_streaming(
                clean,
                &mut metered,
                item.size,
                item.mtime_unix as u32,
                sum32,
                &mut buf,
            )?;
            progress.finish_file();
        }
    }

    writer.finish()?;
    Ok(())
}

fn compute_file_cpio_sum32(
    path: &Path,
    buf: &mut [u8],
    control: &OperationControl,
) -> NovaResult<u32> {
    let mut file = File::open(to_extended_length_path(path))
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut sum = 0u32;
    loop {
        control.check_state()?;
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            sum = sum.wrapping_add(u32::from(b));
        }
    }
    Ok(sum)
}

fn stream_file_to_writer<W: Write>(
    path: &Path,
    writer: &mut W,
    buf: &mut [u8],
    control: &OperationControl,
    progress: &mut ProgressTracker,
) -> NovaResult<u64> {
    let mut file = File::open(to_extended_length_path(path))
        .map_err(|e| NovaError::from_io_with_path(e, path.display().to_string()))?;
    let mut total = 0u64;
    loop {
        control.check_state()?;
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        progress.add_bytes(n as u64);
    }
    Ok(total)
}

struct MeteredControlReader<'a, R: Read> {
    inner: R,
    control: &'a OperationControl,
    progress: &'a mut ProgressTracker,
}

impl<R: Read> Read for MeteredControlReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.control.check_state().is_err() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.progress.add_bytes(n as u64);
        }
        Ok(n)
    }
}

fn finalize_or_split(
    staging_path: &Path,
    output_path: &Path,
    split_volume_bytes: Option<u64>,
    allow_overwrite: bool,
) -> NovaResult<Vec<PathBuf>> {
    if let Some(vol_size) = split_volume_bytes.filter(|&s| s >= 64 * 1024) {
        let total = fs::metadata(to_extended_length_path(staging_path))
            .map(|m| m.len())
            .unwrap_or(0);
        if total > vol_size {
            let mut src = BufReader::with_capacity(
                128 * 1024,
                File::open(to_extended_length_path(staging_path))?,
            );
            let mut buf = vec![0u8; 128 * 1024];
            let mut part_idx = 1u32;
            let mut parts = Vec::new();

            loop {
                let part_path = PathBuf::from(format!("{}.{part_idx:03}", output_path.display()));
                let ext_part = to_extended_length_path(&part_path);
                if ext_part.exists() && !allow_overwrite {
                    return Err(NovaError::FileAlreadyExists {
                        path: part_path.display().to_string(),
                    });
                }
                let mut written_part = 0u64;
                let mut part_file: Option<BufWriter<File>> = None;

                while written_part < vol_size {
                    let want = ((vol_size - written_part) as usize).min(buf.len());
                    let n = src.read(&mut buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    let writer = match part_file {
                        Some(ref mut w) => w,
                        None => {
                            let f = File::create(&ext_part)?;
                            part_file = Some(BufWriter::with_capacity(128 * 1024, f));
                            part_file.as_mut().unwrap()
                        }
                    };
                    writer.write_all(&buf[..n])?;
                    written_part += n as u64;
                }

                if let Some(mut w) = part_file {
                    w.flush()?;
                    parts.push(part_path);
                    part_idx += 1;
                } else {
                    break;
                }
            }
            let _ = fs::remove_file(to_extended_length_path(staging_path));
            return Ok(parts);
        }
    }

    let ext_staging = to_extended_length_path(staging_path);
    let ext_out = to_extended_length_path(output_path);
    if ext_out.exists() {
        if allow_overwrite {
            let _ = fs::remove_file(&ext_out);
        } else {
            return Err(NovaError::FileAlreadyExists {
                path: output_path.display().to_string(),
            });
        }
    }
    fs::rename(&ext_staging, &ext_out)
        .map_err(|e| NovaError::from_io_with_path(e, output_path.display().to_string()))?;
    Ok(vec![output_path.to_path_buf()])
}

fn make_staging_path(output_path: &Path) -> PathBuf {
    let fname = output_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    output_path.with_file_name(format!(".{fname}.nova.creating.{}", std::process::id()))
}

fn system_time_to_unix(t: Option<std::time::SystemTime>) -> u64 {
    t.and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct StagingCleanup {
    path: PathBuf,
}

impl StagingCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        let ext = to_extended_length_path(&self.path);
        if ext.exists() {
            let _ = fs::remove_file(ext);
        }
    }
}
