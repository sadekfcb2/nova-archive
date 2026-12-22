use crossbeam_channel::{Receiver, Sender, bounded};
use nova_core::{ArchiveEntry, EntryKind, SecretPassword, SecurityLimits};
use nova_engine::{EngineRegistry, OperationControl};
use nova_platform::{VirtualDragItem, VirtualStreamOpener};
use nova_security::validate_archive_entry_path;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

enum StreamMsg {
    Data(Vec<u8>),
    Eof,
    Error(String),
}

struct ChannelStreamWriter {
    tx: Sender<StreamMsg>,
}

impl Write for ChannelStreamWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .send(StreamMsg::Data(buf.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Drag destination cancelled"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Bounded-memory `Read + Send` stream pulling decompressed chunks from a background worker.
/// Cancels the worker immediately if Windows Explorer aborts/closes the drop stream.
struct ChannelStreamReader {
    rx: Receiver<StreamMsg>,
    control: OperationControl,
    buffered: Vec<u8>,
    offset: usize,
    done: bool,
}

impl Read for ChannelStreamReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        while self.offset >= self.buffered.len() {
            match self.rx.recv() {
                Ok(StreamMsg::Data(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.buffered = chunk;
                    self.offset = 0;
                }
                Ok(StreamMsg::Eof) => {
                    self.done = true;
                    return Ok(0);
                }
                Ok(StreamMsg::Error(msg)) => {
                    self.done = true;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                Err(_) => {
                    self.done = true;
                    return Ok(0);
                }
            }
        }

        let avail = self.buffered.len() - self.offset;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buffered[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

impl Drop for ChannelStreamReader {
    fn drop(&mut self) {
        self.control.cancel();
    }
}

/// Build the sanitized list of `VirtualDragItem` descriptors for Windows Explorer drag-out.
///
/// - If the dragged row is already part of multi-selection, drags ALL selected rows.
/// - If a folder is dragged, recursively includes all entries underneath it and emits parent
///   directories before child files.
/// - Strips the browser's current folder prefix so dragging `a/b/file.txt` from inside `a/b/`
///   drops `file.txt` directly into the destination folder.
/// - Validates EVERY relative path through `nova-security` so malicious archive paths can never
///   escape the Explorer drop folder.
pub fn build_drag_items(
    all_entries: &[ArchiveEntry],
    selected_indices: &HashSet<usize>,
    dragged_index: i32,
    dragged_path: &str,
    dragged_is_dir: bool,
    current_folder_prefix: &str,
    limits: &SecurityLimits,
) -> Vec<VirtualDragItem> {
    // Determine target prefixes/paths to drag.
    let mut target_files: HashSet<String> = HashSet::new();
    let mut target_dir_prefixes: Vec<String> = Vec::new();

    let use_selection = dragged_index >= 0 && selected_indices.contains(&(dragged_index as usize));
    if use_selection {
        for e in all_entries {
            if selected_indices.contains(&e.index) {
                let norm = e.path.replace('\\', "/");
                if e.kind == EntryKind::Directory {
                    let mut p = norm.trim_end_matches('/').to_string();
                    if !p.is_empty() {
                        p.push('/');
                        target_dir_prefixes.push(p);
                    }
                } else {
                    target_files.insert(norm);
                }
            }
        }
    } else {
        let norm = dragged_path.replace('\\', "/");
        if dragged_is_dir {
            let mut p = norm.trim_end_matches('/').to_string();
            if !p.is_empty() {
                p.push('/');
                target_dir_prefixes.push(p);
            }
        } else if !norm.is_empty() {
            target_files.insert(norm);
        }
    }

    let mut dirs: BTreeMap<String, VirtualDragItem> = BTreeMap::new();
    let mut files: Vec<VirtualDragItem> = Vec::new();
    let virtual_root = Path::new("nova_drag_root");

    for e in all_entries {
        if e.kind == EntryKind::Symlink && limits.block_symlinks {
            continue;
        }
        if e.kind == EntryKind::Hardlink && limits.block_hardlinks {
            continue;
        }
        let norm = e.path.replace('\\', "/");
        let norm_trimmed = norm.trim_end_matches('/');

        let matched = target_files.contains(&norm)
            || target_dir_prefixes.iter().any(|pref| {
                let pt = pref.trim_end_matches('/');
                norm_trimmed == pt || norm.starts_with(pref)
            });
        if !matched {
            continue;
        }

        let stripped = norm
            .strip_prefix(current_folder_prefix)
            .unwrap_or(&norm)
            .trim_matches('/');
        if stripped.is_empty() {
            continue;
        }

        // Enforce full `nova-security` path validation before handing any path to Windows Explorer!
        let Ok(validated) = validate_archive_entry_path(virtual_root, stripped, limits) else {
            tracing::warn!(entry = %e.path, "Blocked unsafe archive entry during drag-out");
            continue;
        };
        let safe_rel_win = validated.relative.to_string_lossy().replace('/', "\\");
        if safe_rel_win.encode_utf16().count() > 258 {
            tracing::warn!(entry = %e.path, "Skipped entry exceeding FILEDESCRIPTORW 259-char limit");
            continue;
        }

        let mtime = e.modified.map(|dt| dt.timestamp());

        if e.kind == EntryKind::Directory {
            insert_dir_and_ancestors(&mut dirs, &safe_rel_win, &e.path, mtime);
        } else if e.kind == EntryKind::File {
            // Guarantee any implicit ancestor directories are emitted before this file.
            if let Some((parent, _)) = safe_rel_win.rsplit_once('\\') {
                insert_dir_and_ancestors(&mut dirs, parent, parent, mtime);
            }
            files.push(VirtualDragItem {
                relative_path: safe_rel_win,
                archive_entry_path: e.path.clone(),
                is_directory: false,
                size: e.uncompressed_size,
                modified_unix_secs: mtime,
            });
        }
    }

    // Directories first (ordered shallow-to-deep by BTreeMap), followed by files.
    let mut out: Vec<VirtualDragItem> = dirs.into_values().collect();
    out.extend(files);
    out
}

fn insert_dir_and_ancestors(
    dirs: &mut BTreeMap<String, VirtualDragItem>,
    win_rel_dir: &str,
    orig_path: &str,
    mtime: Option<i64>,
) {
    let mut acc = String::new();
    for seg in win_rel_dir.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push('\\');
        }
        acc.push_str(seg);
        dirs.entry(acc.clone()).or_insert_with(|| VirtualDragItem {
            relative_path: acc.clone(),
            archive_entry_path: orig_path.to_string(),
            is_directory: true,
            size: 0,
            modified_unix_secs: mtime,
        });
    }
}

/// Create a lazy `VirtualStreamOpener` that streams each dropped entry directly from the archive
/// through bounded memory (~768 KiB max in flight) with full security & CRC verification.
pub fn create_archive_stream_opener(
    archive_path: PathBuf,
    password: Option<SecretPassword>,
    security_limits: SecurityLimits,
) -> VirtualStreamOpener {
    Arc::new(move |item: &VirtualDragItem| {
        // Bounded backpressure channel: max 6 chunks (~768 KiB RAM) even for multi-GB files!
        let (tx, rx) = bounded::<StreamMsg>(6);
        let control = OperationControl::new(false);

        let arc_path = archive_path.clone();
        let entry_path = item.archive_entry_path.clone();
        let pw = password.clone();
        let limits = security_limits.clone();
        let ctrl_worker = control.clone();

        thread::Builder::new()
            .name("nova-drag-stream".into())
            .spawn(move || {
                let writer = Box::new(ChannelStreamWriter { tx: tx.clone() });
                match EngineRegistry::stream_entry_to_writer(
                    &arc_path,
                    &entry_path,
                    pw,
                    limits,
                    writer,
                    &ctrl_worker,
                ) {
                    Ok(report) if report.is_clean() => {
                        let _ = tx.send(StreamMsg::Eof);
                    }
                    Ok(report) => {
                        let msg = report
                            .entries
                            .iter()
                            .find_map(|e| e.error_message.clone())
                            .unwrap_or_else(|| report.summary_line());
                        let _ = tx.send(StreamMsg::Error(msg));
                    }
                    Err(err) => {
                        let _ = tx.send(StreamMsg::Error(err.to_string()));
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn drag stream thread: {e}"))?;

        Ok(Box::new(ChannelStreamReader {
            rx,
            control,
            buffered: Vec::new(),
            offset: 0,
            done: false,
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use tempfile::tempdir;

    fn make_entry(idx: usize, path: &str, kind: EntryKind, size: u64) -> ArchiveEntry {
        ArchiveEntry {
            index: idx,
            path: path.to_string(),
            kind,
            uncompressed_size: size,
            compressed_size: Some(size),
            modified: None,
            crc32: None,
            expected_checksum_hex: None,
            checksum_algorithm: None,
            compression_method: "Deflate".into(),
            is_encrypted: false,
            is_solid: false,
            link_target: None,
            attributes: None,
        }
    }

    #[test]
    fn build_drag_items_handles_single_multi_folder_prefix_and_security() {
        let entries = vec![
            make_entry(0, "docs/readme.txt", EntryKind::File, 128),
            make_entry(1, "docs/sub/تقرير.txt", EntryKind::File, 256),
            make_entry(2, "docs/sub/evil_link", EntryKind::Symlink, 0),
            make_entry(3, "../escape.txt", EntryKind::File, 64),
            make_entry(4, "other.bin", EntryKind::File, 512),
        ];
        let limits = SecurityLimits::default();

        // 1. Single file drag inside "docs/" strips current folder prefix -> "readme.txt"
        let single = build_drag_items(
            &entries,
            &HashSet::new(),
            0,
            "docs/readme.txt",
            false,
            "docs/",
            &limits,
        );
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].relative_path, "readme.txt");
        assert_eq!(single[0].archive_entry_path, "docs/readme.txt");

        // 2. Virtual folder drag ("docs/") from root recursively includes safe files & parent dirs,
        //    blocking symlinks and emitting directories before files.
        let folder = build_drag_items(
            &entries,
            &HashSet::new(),
            -1,
            "docs/",
            true,
            "",
            &limits,
        );
        let rels: Vec<(&str, bool)> = folder
            .iter()
            .map(|i| (i.relative_path.as_str(), i.is_directory))
            .collect();
        assert_eq!(
            rels,
            vec![
                ("docs", true),
                ("docs\\sub", true),
                ("docs\\readme.txt", false),
                ("docs\\sub\\تقرير.txt", false),
            ]
        );

        // 3. Multi-selection drag includes all selected entries, rejecting ZIP Slip path traversal!
        let mut sel = HashSet::new();
        sel.insert(0);
        sel.insert(3); // "../escape.txt" -> must be blocked by nova-security!
        sel.insert(4);
        let multi = build_drag_items(&entries, &sel, 0, "docs/readme.txt", false, "", &limits);
        assert!(multi.iter().all(|i| !i.relative_path.contains("escape")));
        assert!(multi.iter().any(|i| i.relative_path == "docs\\readme.txt"));
        assert!(multi.iter().any(|i| i.relative_path == "other.bin"));
    }

    #[test]
    fn drag_stream_opener_streams_valid_and_rejects_corrupted_crc() {
        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("drag_test.zip");
        let payload = "Direct OLE streaming payload with Arabic text: مرحباً بنوفا!\n"
            .repeat(400)
            .into_bytes();

        {
            let f = File::create(&zip_path).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            w.start_file("folder/بيانات.txt", opts).unwrap();
            w.write_all(&payload).unwrap();
            w.finish().unwrap();
        }

        let item = VirtualDragItem {
            relative_path: "بيانات.txt".into(),
            archive_entry_path: "folder/بيانات.txt".into(),
            is_directory: false,
            size: payload.len() as u64,
            modified_unix_secs: None,
        };

        // 1. Valid archive streams exact bytes with verified CRC32.
        let opener = create_archive_stream_opener(zip_path.clone(), None, SecurityLimits::default());
        let mut reader = opener(&item).expect("open valid drag stream");
        let mut out = Vec::new();
        reader.read_to_end(&mut out).expect("stream full entry");
        assert_eq!(out, payload);

        // 2. Flip a byte in the stored ZIP payload -> CRC32 mismatch MUST fail the stream!
        let mut raw = std::fs::read(&zip_path).unwrap();
        let marker = b"Direct OLE streaming";
        let pos = raw.windows(marker.len()).position(|w| w == marker).unwrap();
        raw[pos + 3] ^= 0xFF;
        let bad_zip = tmp.path().join("drag_corrupt.zip");
        std::fs::write(&bad_zip, &raw).unwrap();

        let bad_opener = create_archive_stream_opener(bad_zip, None, SecurityLimits::default());
        let mut bad_reader = bad_opener(&item).expect("open corrupt drag stream");
        let mut bad_out = Vec::new();
        let err = bad_reader
            .read_to_end(&mut bad_out)
            .expect_err("corrupted CRC entry MUST return I/O error to Explorer");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("crc") || msg.contains("checksum") || msg.contains("corrupt"),
            "unexpected error: {msg}"
        );
    }
}
