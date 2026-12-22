# NOVA Archive — Dependency Evaluation Report

All candidate crates were verified directly against `crates.io` (`cargo info`) and security advisories on **2026-12-19** against the active host toolchain **`rustc 1.99.1`** (`stable-x86_64-pc-windows-msvc`).

---

## 1. Archive & Compression Libraries

| Crate | Verified Version | MSRV | License | Maintenance | Streaming | Memory | Encryption | Integrity | Security / Notes | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `zip` | `9.10.0` | `1.89` | MIT | Active (`zip-rs/zip2`) | Yes (`Read`/`Write` per entry) | Bounded per entry | AES-128/192/256 + ZipCrypto | CRC32 + AES HMAC-SHA1-80 | CVE-2025-29787 (fixed 2.3.0), CVE-2026-115905/06/07 (fixed 9.0.0). `9.10.0` includes all fixes + `zlib-rs`. | **ADOPTED** (Primary ZIP) |
| `zesven` | `3.2.0` | `1.85` | MIT OR Apache-2.0 | Active (`AndreyAkinshin/zesven`) | Yes (`StreamingArchive` with `max_memory_buffer`) | Bounded via `StreamingConfig` | AES-256 + Header encryption | CRC32 per file & stream | Pure Rust; LZMA/LZMA2/Deflate/BZip2/PPMd/Zstd; parallel `rayon`; Read + Write. | **ADOPTED** (Primary 7Z) |
| `sevenz-rust2` | `0.28.0` | `1.93` | Apache-2.0 | Active | Partial | Moderate | AES-256 + Header encryption | CRC32 | Strong alternative, but `zesven` provides explicit `StreamingArchive` bounded memory config and built-in `rayon` parallel support. | **REJECTED** (Superseded by `zesven`) |
| `rars` | `0.13.4` | `1.89` | Apache-2.0 | Active (`bitplane/rars`) | Sequential entry extraction | Bounded per file/dictionary | RAR4 AES-128 & RAR5 AES-256 + header encryption | CRC32 + BLAKE2sp + Recovery Records | Pure Rust, clean-room Apache-2.0 (no RARLAB restrictive C++ code!). Used strictly in **Extraction Only** mode (`write` feature disabled). | **ADOPTED** (RAR / RAR5 Extraction) |
| `unrar` / `unrar_sys` | `0.5.8` | Unknown | Wrapper MIT/Apache; **bundled C++ is RARLAB UnRAR proprietary** | Sporadic | Callback-based | Native C++ | Full RAR4/5 | CRC32/BLAKE2sp | Restrictive RARLAB license (anti-reverse-engineering clause); FFI callback edge cases on multi-volume. | **REJECTED** (Superseded by Apache-2.0 pure-Rust `rars`) |
| `tar` | `0.4.47` | `1.65` | MIT OR Apache-2.0 | Active (`composefs/tar-rs`) | Full `Read`/`Write` streaming | Minimal (512B headers + stream buffer) | None (format limitation) | Header checksum (octal sum) | Mature standard Rust TAR implementation. | **ADOPTED** (TAR & Compound TAR.*) |
| `flate2` | `1.1.11` | `1.67` | MIT OR Apache-2.0 | Active (`rust-lang/flate2-rs`) | Full `Read`/`Write` streaming | ~64 KiB window | None | GZIP CRC32 + ISIZE | Enable `zlib-rs` pure-Rust SIMD-accelerated backend for high speed + memory safety. | **ADOPTED** (GZIP / Deflate) |
| `bzip2` | `0.6.1` | `1.82` | MIT OR Apache-2.0 | Active (`trifectatechfoundation`) | Full `Read`/`Write` streaming | ~100–900 KiB block size | None | BZip2 block & combined CRC32 | Uses pure-Rust `libbz2-rs-sys` by default; no C compiler required. | **ADOPTED** (BZIP2) |
| `lzma-rust2` | `0.26.1` | `1.85` | Apache-2.0 | Active (`hasenbanck/lzma-rust2`) | Full `Read`/`Write` streaming | Dictionary-bounded | None | XZ CRC32 / CRC64 / SHA-256 | Pure Rust port of Tukaani XZ; avoids `liblzma-sys` C bindgen & XZ-Utils supply-chain risks. | **ADOPTED** (XZ & LZMA) |
| `xz2` / `liblzma` | `0.1.7` / `0.4.9` | Unknown / `1.60` | MIT OR Apache-2.0 | `xz2` stagnant; `liblzma` active | Streaming | Dictionary-bounded | None | XZ checks | Requires C `liblzma` build; pure-Rust `lzma-rust2` is safer and already shared with `zip`/`zesven`. | **REJECTED** |
| `zstd` | `0.14.5` | `1.64` | BSD-3-Clause | Active (`gyscos/zstd-rs`) | Full `Read`/`Write` streaming | Frame-window bounded | None | Optional XXH64 content checksum | Supports `zstdmt` multithreaded compression; industry-standard performance. | **ADOPTED** (Zstandard) |
| `cab` | `0.6.0` | Unknown | MIT | Stable (`mdsteele/rust-cab`) | Streaming per folder/file | Bounded by CAB folder | None | CAB block checksum | Pure Rust CAB reader & writer (None, MSZIP, LZX). | **ADOPTED** (CAB) |
| `hadris-iso` | `3.0.0-rc.4` | `1.88` | MIT | Active (`hxyulin/hadris`) | Allocation-free seek/read | Minimal | None | Format-level | Pure Rust ISO 9660 + Joliet + Rock Ridge. Note: pre-release `rc.4`; validate thoroughly in integration tests before marking Supported. | **ADOPTED (Evaluated/Tested)** |
| `iso9660` | `0.1.1` | Unknown | MIT OR Apache-2.0 | Unmaintained ("Incomplete") | Basic | Low | None | None | Explicitly incomplete on crates.io. | **REJECTED** |
| `delharc` | `0.8.0` | `1.95` | MIT OR Apache-2.0 | Active (`royaltm/rust-delharc`) | Streaming `Read` | Small sliding window | None | CRC16 verification | Pure Rust LHA/LZH extractor; modern MSRV 1.95 compatible with 1.99.1. | **ADOPTED** (LZH/LHA Extraction) |
| `unarc-rs` | `0.8.1` | `1.95` | MIT OR Apache-2.0 | Active (`mkrueger/unarc-rs`) | Sequential entry reader | Depends on format | ARJ Garble | CRC32 (ARJ) | Pulls transitive `rars@0.12`, `sevenz-rust2@0.24`, `zip@9.1`. We can either implement a lightweight pure-Rust streaming ARJ parser (zero duplicate deps) or gate `unarc-rs`. Decision: implement a clean pure-Rust streaming ARJ parser/extractor in `nova-formats` (store + methods 1–4 + CRC32) to keep dependency tree lean and streaming-pure, and evaluate `unarc-rs` only if additional retro formats are needed. | **EVALUATED (Clean Pure-Rust ARJ Preferred)** |
| `cpio_reader` / `cpio` | `0.1.2` / `0.4.2` | Unknown | MIT/Apache / MIT | Low activity | `cpio_reader` requires `&[u8]` (loads entire archive into RAM!) | **Unbounded RAM** | None | `newc` CRC | Loading full CPIO into `&[u8]` violates NOVA Archive's streaming mandate. Implement a dedicated streaming `impl Read` / `impl Write` CPIO (`newc`/`crc`/`odc`) adapter directly in `nova-formats`. | **REJECTED (Custom Streaming Implementation)** |
| `wimlib` bindings | N/A | N/A | **LGPL-3.0** | External C library | No pure Rust | High | No | SHA-1 | LGPL-3.0 + native C DLL distribution complexity. WIM marked **Unsupported** honestly until a clean permissive parser exists. | **REJECTED (WIM Unsupported)** |

---

## 2. Integrity, Security, UI, Storage, Concurrency & Platform Crates

| Crate | Verified Version | MSRV | License | Purpose & Verification Notes | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `slint` / `slint-build` | `1.19.1` | `1.95` | GPL-3.0-only OR Royalty-free-2.0 OR Commercial | Native Windows Fluent desktop UI, High-DPI, GPU/software renderers, `AboutSlint` attribution satisfies Royalty-free Desktop license. | **ADOPTED** |
| `crc32fast` | `1.5.6` | `1.63` | MIT OR Apache-2.0 | SIMD-accelerated IEEE CRC32 (SSE4.2/PCLMULQDQ). | **ADOPTED** |
| `crc32c` | `0.6.9` | Unknown | MIT OR Apache-2.0 | Hardware-accelerated CRC32C (Castagnoli). | **ADOPTED** |
| `crc` | `3.4.0` | `1.83` | MIT OR Apache-2.0 | CRC64-XZ, CRC64-ECMA, CRC16-ARC. | **ADOPTED** |
| `sha2` | `0.11.3` | `1.88` | MIT OR Apache-2.0 | SHA-256 / SHA-512 cryptographic checksums. | **ADOPTED** |
| `blake3` | `1.8.9` | Unknown | CC0-1.0 OR Apache-2.0 | High-speed cryptographic file hashing for integrity reports. | **ADOPTED** |
| `rusqlite` | `0.44.0` | `1.89` | MIT | Local SQLite DB. **Critical note:** v0.44 default features enable `ffi-sqlite-wasm-rs`; we MUST set `default-features = false, features = ["bundled"]` for native Windows SQLite! | **ADOPTED** |
| `rayon` | `1.12.0` | `1.80` | MIT OR Apache-2.0 | Work-stealing thread pool for bounded parallel compression/extraction. | **ADOPTED** |
| `crossbeam-channel` | `0.5.17` | `1.60` | MIT OR Apache-2.0 | Bounded MPMC channels for backpressure and task/UI messaging. | **ADOPTED** |
| `parking_lot` | `0.13.0` | `1.95` | MIT OR Apache-2.0 | Fast compact synchronization primitives for task queue & pause gates. | **ADOPTED** |
| `tracing` / `tracing-subscriber` / `tracing-appender` | `0.1.45` / `0.3.24` / `0.2.6` | `1.71` / `1.63` | MIT | Structured logging with daily rolling log files & JSON diagnostic exports. | **ADOPTED** |
| `serde` / `serde_json` | `1.0.230` / `1.0.157` | `1.71` | MIT OR Apache-2.0 | Configuration, report serialization, benchmark output. | **ADOPTED** |
| `thiserror` / `anyhow` | `2.0.21` / `1.0.105` | `1.77` / `1.68` | MIT OR Apache-2.0 | Typed library errors (`thiserror`) and app/CLI error propagation (`anyhow`). | **ADOPTED** |
| `zeroize` | `1.9.2` | `1.85` | Apache-2.0 OR MIT | Guaranteed zeroing of passwords from heap memory on drop. | **ADOPTED** |
| `chrono` | `0.4.46` | `1.62` | MIT OR Apache-2.0 | Archive entry timestamps, localized formatting, task timestamps. | **ADOPTED** |
| `walkdir` / `filetime` / `directories` | `3.1.1` / `0.2.30` / `6.0.0` | `1.85` / `1.75` | MIT/Unlicense / MIT-Apache | Safe recursive traversal, mtime preservation, Windows Known Folder app data paths. | **ADOPTED** |
| `windows` | `0.101.0` | `1.85` | MIT OR Apache-2.0 | Official Microsoft Win32 bindings (`GetProcessMemoryInfo`, `GetDiskFreeSpaceExW`, `SHChangeNotify`, `SetThreadPriority`). | **ADOPTED** |
| `winreg` | `0.56.0` | `1.60` | MIT | Clean HKCU Windows Registry management for optional context menu & file associations. | **ADOPTED** |
| `rfd` | `0.18.0` | `1.92` | MIT | Native Windows file & folder dialogs. | **ADOPTED** |
| `winresource` | `0.1.34` | Unknown | MIT | Build-time embedding of Windows `.ico` and `VERSIONINFO`. | **ADOPTED** |
| `tempfile` | `3.27.0` | `1.63` | MIT OR Apache-2.0 | Test fixtures and safe same-volume temporary atomic files. | **ADOPTED** |
