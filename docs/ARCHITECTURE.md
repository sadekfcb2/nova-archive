# NOVA Archive — System Architecture

## 1. Repository Inspection Findings (Phase 1 Baseline)

- **Workspace Path:** `d:\barmaja\python Antigravity\new win rar`
- **Prior Codebase State:** Empty greenfield workspace. No legacy C#, .NET, WPF, or pre-existing assets were present. No C# migration is required; NOVA Archive starts 100% Rust-first from Day 1.
- **Verified Host Environment:**
  - OS: Windows 11 64-bit (`Windows NT 10.0.26300.0`)
  - CPU: Intel Core i5-14400F (16 logical processors)
  - RAM: 31.81 GiB
  - Toolchain: `rustc 1.99.1` / `cargo 1.99.1` (`stable-x86_64-pc-windows-msvc`)
  - Native Build Tools: Visual Studio 2022 Community & BuildTools (MSVC)
  - Benchmark Reference Tools Installed: 7-Zip 25.01 (x64), WinRAR / RAR 7.23 (x64)

---

## 2. Architectural Principles

1. **Rust-First, Memory-Safe Systems Core:** All archive parsing, streaming I/O, security validation, integrity checking, scheduling, persistence, and desktop UI are implemented in stable Rust. `unsafe` is strictly isolated to well-documented Win32 FFI calls inside `nova-platform`.
2. **Direct-to-Destination Streaming:** Default extraction pipeline flows as:
   ```
   Archive Reader -> Bounded Decompression Buffer (64-256 KiB) -> Streaming Checksum Verifier -> Destination File Writer
   ```
   Full archives and full extracted files are never buffered in RAM, and entries are never extracted wholesale to `%TEMP%` and copied afterward. Optional atomic output uses a sibling temporary file (`.nova.tmp.<id>`) on the **same destination volume**, verified, then atomically renamed, and unconditionally cleaned up on failure or cancellation.
3. **Strict UI / Engine Separation:** `nova-ui` (Slint) contains zero compression, extraction, or I/O logic. All archive work executes on background worker pools managed by `nova-queue` and communicates progress and state snapshots via bounded channels and `slint::invoke_from_event_loop`.
4. **Untrusted Input by Default:** Every archive path, symlink/hardlink target, entry size, entry count, nesting depth, and expansion ratio passes through `nova-security` before a single byte is written to disk.
5. **Honest Capabilities & Verified Claims:** Format capabilities are encoded in typed metadata in `nova-formats`. Unsupported formats (e.g., WIM) and extraction-only formats (e.g., RAR/RAR5, ISO, LZH, ARJ) are surfaced truthfully in both API and UI.

---

## 3. Cargo Workspace Crate Graph

```mermaid
flowchart TD
    UI[nova-ui<br/>Slint Fluent Desktop App + CLI entry] --> QUEUE[nova-queue<br/>Task Queue, Scheduler, CPU Modes]
    UI --> STORAGE[nova-storage<br/>SQLite Settings, History, Reports]
    UI --> PLATFORM[nova-platform<br/>Win32 Shell, Dialogs, Telemetry]
    UI --> ENGINE[nova-engine<br/>Unified Engine Registry]
    UI --> CORE[nova-core<br/>Models, Config, Errors, i18n]

    QUEUE --> EXTRACT[nova-extract<br/>Direct Streaming Extraction]
    QUEUE --> COMPRESS[nova-compress<br/>Streaming Archive Creation]
    QUEUE --> INTEGRITY[nova-integrity<br/>Checksums & Verification]
    QUEUE --> PLATFORM

    EXTRACT --> ENGINE
    EXTRACT --> SECURITY[nova-security<br/>Zip Slip, Bombs, Disk Limits]
    EXTRACT --> INTEGRITY
    EXTRACT --> PLATFORM

    COMPRESS --> ENGINE
    COMPRESS --> INTEGRITY

    ENGINE --> FORMATS[nova-formats<br/>Detection & Format Adapters]
    FORMATS --> CORE
    FORMATS --> INTEGRITY
    FORMATS --> SECURITY

    STORAGE --> CORE
    PLATFORM --> CORE
    SECURITY --> CORE
    INTEGRITY --> CORE
```

### Crate Responsibilities

| Crate | Responsibility |
| :--- | :--- |
| `nova-core` | Domain structs (`ArchiveEntry`, `ArchiveFormat`, `CompressionLevel`, `OverwritePolicy`, `PerformanceMode`, `TaskProgress`), structured `NovaError` taxonomy with user-friendly messages and suggested actions, app configuration, and EN/AR localization catalog. |
| `nova-integrity` | Streaming multi-algorithm checksum engine (`CRC32` IEEE via `crc32fast`, `CRC32C` via `crc32c`, `CRC64-XZ` & `CRC16-ARC` via `crc`, `SHA-256` via `sha2`, `BLAKE3` via `blake3`), verification state machine, structured `IntegrityReport` & per-entry failure records. |
| `nova-security` | Destination path canonicalization & containment guard (blocks `..`, absolute paths, Windows drive-relative paths `C:foo`, UNC `\\server\share`, extended prefixes, reserved device names `CON`/`NUL`/`PRN`/`COM1`, ADS `:stream`), symlink/hardlink rejection, archive bomb ratio/size/count/nesting enforcement, and Windows volume free-space verification. |
| `nova-formats` | Magic-byte + extension + compound extension (`.tar.gz`, `.tar.zst`, etc.) format detection; format capability matrix; clean format adapters isolating each third-party crate (`zip`, `zesven`, `rars`, `tar`, `flate2`, `bzip2`, `lzma-rust2`, `zstd`, `cab`, `hadris-iso`, `delharc`, streaming `cpio`, `unarc-rs` ARJ). |
| `nova-engine` | Unified `ArchiveEngine`, `ArchiveReader`, `ArchiveWriter`, and `EngineRegistry` traits that decouple extraction/compression orchestration from concrete library adapters. |
| `nova-extract` | Direct-to-destination streaming extraction pipeline, bounded buffers (default 128 KiB), optional same-volume atomic write+rename, overwrite conflict policies (`Overwrite`, `Skip`, `Rename`, `Error`, `Ask` callback), password provider callback (zeroized in memory), partial-failure continuation for independent entries, solid-archive dependency tracking, and cancellation with temp cleanup. |
| `nova-compress` | Streaming archive creation for verified writable formats (ZIP, 7Z, TAR, TAR.GZ, TAR.BZ2, TAR.XZ, TAR.ZST, GZ, BZ2, XZ, ZST, CAB), consistent compression level mapping (`Store`..`Ultra`), multithreaded compression where supported, AES-256 encryption where supported, split-volume output writer where supported, and post-creation integrity test option. |
| `nova-queue` | Priority task queue (`High`, `Normal`, `Low`), bounded worker concurrency governed by `PerformanceMode` (`Eco`, `Balanced`, `Maximum`), real cooperative pause/resume (only enabled for tasks/adapters that genuinely support safe pause at chunk boundaries), cancellation tokens, real-time throughput/ETA/progress telemetry, and process RAM/CPU snapshots. |
| `nova-storage` | Embedded SQLite (`rusqlite` bundled) with versioned schema migrations for settings, recent archives, task history, and integrity reports. Never stores archive passwords. Graceful corruption recovery (backup + fresh DB rebuild). |
| `nova-platform` | Windows 10/11 integration: Win32 `GetProcessMemoryInfo` (working set & peak working set), `GetDiskFreeSpaceExW`, `\\?\` long-path normalization, thread priority lowering for Eco mode, optional reversible HKCU Explorer context menu & file associations via `winreg` + `SHChangeNotify`, native file/folder pickers via `rfd`, and Windows Toast/notification helper. |
| `nova-ui` | Slint 1.19 Fluent-inspired Windows 11 desktop application with 8 navigation views (Home, Archives, Extraction, Compression, Task Queue, Integrity Reports, Settings, About NOVA with `AboutSlint`), Dark/Light/System themes, English LTR & Arabic RTL dynamic layout mirroring, virtualized archive table for large archives, keyboard shortcuts, and CLI flags for shell context-menu verbs. |

---

## 4. Concurrency, Backpressure & Memory Bounds

- **Streaming Buffer Size:** Configurable `64 KiB`–`1 MiB` (default `128 KiB`) per active stream.
- **No Unbounded Queues:** UI progress updates use a coalescing bounded channel (max 64 messages, rate-limited to ~20 Hz to keep the UI smooth without flooding the event loop).
- **Concurrency Limits by CPU Mode:**
  - **Eco:** 1 active task, 1 compression thread, `THREAD_PRIORITY_BELOW_NORMAL` on Windows.
  - **Balanced (Default):** Up to 2 concurrent I/O tasks, `max(1, cores / 2)` compression workers, normal thread priority.
  - **Maximum:** Up to 4 concurrent tasks (bounded to avoid storage thrashing), `max(1, cores - 1)` compression workers.
- **Secret Hygiene:** Passwords are wrapped in `zeroize::Zeroizing<String>`, never logged by `tracing`, and never written to SQLite.

---

## 5. Technical Risk Register & Mitigations

| Risk | Severity | Mitigation |
| :--- | :--- | :--- |
| Slint lacks automatic global RTL layout mirroring | Medium | Build explicit `is-rtl: bool` reactive binding in Slint global `Locale` singleton; flip sidebar side, horizontal container ordering, text alignment (`right` vs `left`), and icons cleanly for Arabic. |
| Solid archives (7z, RAR5 solid) cannot independently recover files after a mid-block failure | High | Track `is_solid` metadata per archive/folder; classify downstream failures transparently as dependent solid-block failures rather than silent skips. |
| RAR5 format complexity & licensing traps | High | Use clean-room Apache-2.0 `rars` crate isolated behind `nova-formats`; expose RAR/RAR5 strictly as Extraction Only; validate against real archives produced by WinRAR 7.23 (`Rar.exe`). |
| `zip` crate historical CVEs (Zip Slip, AES auth bypass, legacy DoS) | High | Pin `zip >= 9.10.0` (fixes CVE-2025-29787 & CVE-2026-115905..07), disable legacy decoders unless needed, and enforce `nova-security` path validation independently of crate internals. |
| Windows MAX_PATH (260 char) limit during deep extraction | Medium | Convert absolute destination paths to extended-length `\\?\` paths in `nova-platform` when lengths approach 240 chars. |
| Large archive UI freeze (100,000+ entries) | Medium | Enumerate entries on background thread; feed Slint `ListView` through a Rust `Model` with filtering/sorting in Rust so only visible rows are materialized by Slint. |
