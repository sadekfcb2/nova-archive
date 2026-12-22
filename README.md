# NOVA Archive

**NOVA Archive** is a high-performance, memory-safe, Rust-first Windows 10/11 (64-bit) archive manager built with a modular 13-crate Rust workspace and a modern WinRAR-inspired Windows 11 **Slint** desktop interface.

---

## Core Engineering Highlights

- **100% Rust Core & Slint Native UI:** Zero C#, zero .NET, zero Electron/web runtime.
- **Modern Windows 11 WinRAR-Style Workspace (`nova-ui`):** Dual-mode local disk & archive explorer with 27 custom multi-color vector SVG icons, synced Windows 11 Fluent Dark/Light/System themes (`Palette.color-scheme`), **English (LTR) & Arabic (RTL)** dynamic layout mirroring, and classic WinRAR toolbar/status bar ergonomics.
- **Direct-to-Destination Streaming Extraction & Async Drag-Out:**
  - Streams `Archive Reader → Bounded Buffer (64–256 KiB) → Inline Checksum Verifier → Destination Writer` with zero full-archive buffering and zero `%TEMP%` staging copies.
  - Native Windows 11 **asynchronous direct drag-out** (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` + `IDataObjectAsyncCapability` + `IDragSourceHelper` floating drag badge + `SHDoDragDrop`) so files/folders drag straight out to Explorer or Desktop without blocking the UI.
- **Native Windows 11 Modern Right-Click Menu (`nova-shell-ext`):** Pure-Rust 64-bit COM Shell Extension DLL (`IExplorerCommand` + Sparse Package `AppxManifest.xml`) placing **`NOVA Archive >`** directly in the Windows 11 top-level right-click menu with dynamic file-name subcommands (French, Arabic, English auto-localized), fully optional and reversible.
- **Dedicated Multi-Algorithm Integrity Engine (`nova-integrity`):** Verifies `CRC32` (SIMD `crc32fast`), `CRC32C` (hardware SSE4.2), `CRC64-XZ`, `CRC64-ECMA`, `CRC16-ARC`, `CPIO-SUM32`, `SHA-256`, and `BLAKE3`. Explicitly classifies CRC mismatches, wrong passwords, unsupported encryption, truncated archives, missing volumes, damaged headers, permission errors, disk space exhaustion, and solid-block dependencies.
- **Broad, Honest Format Support (`nova-formats` + `nova-engine`):**
  - **Fully Supported (Read + Write):** `ZIP`, `7Z`, `TAR`, `TAR.GZ`/`TGZ`, `TAR.BZ2`, `TAR.XZ`, `TAR.ZST`, `GZIP`, `BZIP2`, `XZ`, `ZST`, `CAB`, `CPIO` (`newc`/`crc`/`odc`)
  - **Extraction & Recovery Only:** `RAR` / `RAR5` (clean-room pure-Rust `rars`, including AES-256 decryption, multi-volume archives, and Reed-Solomon recovery record repair), `ISO` (ISO 9660 / Joliet / Rock Ridge), `LZH`/`LHA`
  - **Partially Supported:** `LZMA` (single-file stream; format carries no CRC), `ARJ` (Method 0 extraction + CRC32)
  - **Unsupported (Honest):** `WIM` (excluded due to LGPL-3.0 `wimlib` restrictions)
- **Defense-in-Depth Security (`nova-security`):** Blocks ZIP Slip, path traversal, absolute/UNC/drive-relative paths, Windows reserved device names (`CON`, `NUL`, `COM1`..), NTFS Alternate Data Streams (`:`), Unicode BiDi spoofing (`U+202E`), symlinks, hardlinks, archive bombs (ratio, single-file size, total size, entry count, nesting depth enforced mid-stream), and disk exhaustion.
- **Task Queue & SQLite Persistence (`nova-queue` + `nova-storage`):** Priority task queue, Eco / Balanced / Maximum CPU modes, genuine cooperative pause/resume, instant cancellation with temp-file cleanup, and bundled SQLite storage for settings, recent archives, task history, and integrity reports (passwords are zeroized in RAM and never stored).
- **Standalone Windows 11 GUI Installer (`nova-installer`):** Single-file self-extracting 64-bit Windows Setup (`NOVA-Archive-Setup-0.1.0-x64.exe`) with bilingual EN/AR wizard, built-in Apps & Features uninstaller, zero background services, and zero telemetry.

---

## Workspace Architecture

```
├── crates/
│   ├── nova-core/       # Domain models, error taxonomy, config, EN/AR i18n
│   ├── nova-integrity/  # Streaming checksums & structured IntegrityReport
│   ├── nova-security/   # Path canonicalization, Zip Slip & archive bomb guards
│   ├── nova-formats/    # Magic/extension detection, capabilities, streaming CPIO/ARJ
│   ├── nova-engine/     # Unified streaming adapters (ZIP, 7Z, RAR/RAR5, TAR.*, CAB, ISO, LZH, ...)
│   ├── nova-extract/    # Extraction orchestration, overwrite policies, partial recovery
│   ├── nova-compress/   # Streaming archive creation, levels, AES-256, split volumes
│   ├── nova-queue/      # Priority scheduler, CPU modes, genuine pause/resume, telemetry
│   ├── nova-storage/    # Bundled SQLite with schema migrations & corruption recovery
│   ├── nova-platform/   # Win32 memory/disk telemetry, \\?\ long paths, async OLE drag-out, shell registration
│   ├── nova-shell-ext/  # Native 64-bit Windows 11 IExplorerCommand COM DLL (`nova_shell_ext.dll`)
│   ├── nova-installer/  # Standalone self-extracting Windows 11 GUI Setup & Uninstaller
│   └── nova-ui/         # Slint Fluent WinRAR-inspired desktop app + CLI/shell dispatcher
├── assets/              # Vector SVG icon suite, PNG/ICO branding & theme tokens
├── tests/               # Integration, formats, security & performance suites
├── benchmarks/          # Reproducible benchmark harness vs 7-Zip & WinRAR
├── docs/                # Architecture, dependency evaluation, licensing, capability matrix
└── installer/           # Windows 11 Sparse Package manifest, Inno Setup & release packager
```

---

## Building, Testing & Packaging

```powershell
# Run all 45 unit, integration, format, security, COM, and performance tests
cargo test --workspace

# Build optimized 64-bit Windows release binaries
cargo build --release -p nova-ui -p nova-shell-ext -p nova-installer

# Launch desktop GUI
.\target\release\nova-archive.exe

# Run reproducible benchmarks against 7-Zip and WinRAR
pwsh -File benchmarks/run_benchmarks.ps1

# Build verified Setup EXE, portable ZIP, and SHA256SUMS under dist/
pwsh -File installer/build-release-package.ps1
```

---

## Documentation & Compliance

- [System Architecture](docs/ARCHITECTURE.md)
- [Dependency Evaluation](docs/DEPENDENCY_EVALUATION.md)
- [Licensing & Compliance Report](docs/LICENSING_REPORT.md)
- [Format Capability Matrix](docs/FORMAT_CAPABILITY_MATRIX.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Benchmark Report](benchmarks/BENCHMARK_REPORT.md)

---

## Copyright / الحقوق

- **English:** All Rights Reserved © SaBou
- **Arabic:** جميع الحقوق محفوظة © SaBou

See [LICENSE](LICENSE) for full rights notice and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party open-source component attributions (including the Slint Royalty-Free Desktop License v2.0).
