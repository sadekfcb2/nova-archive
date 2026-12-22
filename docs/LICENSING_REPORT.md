# NOVA Archive — Licensing & Compliance Report

## 1. Project License Strategy

NOVA Archive's own source code is released under the **Apache License, Version 2.0** (`LICENSE`), while complying with every third-party license condition below. No GPL-only or LGPL-3.0 libraries are linked into the core archive engine.

---

## 2. Special Compliance Audits

### 2.1 Slint UI Toolkit (`slint 1.19.1`, `slint-build 1.19.1`)
- **Upstream SPDX:** `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`
- **Selected Distribution License:** **Slint Royalty-Free Desktop License v2.0** (`LicenseRef-Slint-Royalty-free-2.0`)
- **Scope:** Valid for Desktop (Windows 10/11), Mobile, and Web applications at zero royalty cost. Does **not** require NOVA Archive's codebase to be GPLv3.
- **Mandatory Attribution Compliance:** NOVA Archive embeds the official `AboutSlint` widget inside the **About NOVA** view, accessible directly from the main navigation sidebar, fulfilling Slint's Royalty-Free attribution requirement.

### 2.2 RAR & RAR5 Support (`rars 0.13.4`)
- **Upstream SPDX:** `Apache-2.0`
- **Why `unrar` / `unrar-sys` Was Rejected:** RARLAB's official UnRAR source code carries a custom restrictive license that forbids using the code to reverse-engineer or build RAR compression software and is incompatible with pure OSI-approved permissive licensing.
- **Compliance Position:** NOVA Archive uses `rars` (`bitplane/rars`), an independent, clean-room pure-Rust implementation under `Apache-2.0`. Even so, NOVA Archive enables **Extraction & Recovery Only** for RAR/RAR5 (`default-features = false`, omitting the `write` feature) and explicitly marks RAR archive creation as **Unsupported**.

### 2.3 7-Zip / 7z Support (`zesven 3.2.0` + `lzma-rust2 0.26.1`)
- **Upstream SPDX:** `MIT OR Apache-2.0` (`zesven`), `Apache-2.0` (`lzma-rust2`, ported from public-domain / 0BSD Tukaani XZ for Java).
- **Compliance Position:** No LGPL 7-Zip C++ binaries or `7z.dll` are redistributed or linked. Benchmark scripts invoke the user's separately installed `7z.exe` and `WinRAR.exe` strictly for local comparative benchmarking and never bundle them into NOVA Archive distributions.

### 2.4 WIM Format Exclusion
- **Finding:** The only mature WIM library (`wimlib`) is licensed under **LGPL-3.0** and requires native C FFI.
- **Compliance Position:** Excluded from the dependency graph. WIM is honestly classified as **Unsupported**.

### 2.5 Bundled SQLite (`rusqlite 0.44.0` + `libsqlite3-sys`)
- **Upstream SPDX:** `MIT` (`rusqlite`) + **Public Domain** (`SQLite` C amalgamation).
- **Compliance Position:** Fully permissive with zero copyleft obligations.

---

## 3. Direct Dependency License Inventory

| Crate | Version | License (SPDX) | Copyleft? | Redistribution Notice Needed? |
| :--- | :--- | :--- | :--- | :--- |
| `slint` / `slint-build` | 1.19.1 | `LicenseRef-Slint-Royalty-free-2.0` | No (Desktop) | Yes (`AboutSlint` widget + notice) |
| `zip` | 9.10.0 | `MIT` | No | Copyright & MIT notice |
| `zesven` | 3.2.0 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `rars` | 0.13.4 | `Apache-2.0` | No | Apache-2.0 notice |
| `tar` | 0.4.47 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `flate2` | 1.1.11 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `bzip2` | 0.6.1 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `lzma-rust2` | 0.26.1 | `Apache-2.0` | No | Apache-2.0 notice |
| `zstd` | 0.14.5 | `BSD-3-Clause` | No | BSD-3-Clause notice |
| `cab` | 0.6.0 | `MIT` | No | MIT notice |
| `hadris-iso` | 3.0.0-rc.4 | `MIT` | No | MIT notice |
| `delharc` | 0.8.0 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `crc32fast`, `crc32c`, `crc` | 1.5.6 / 0.6.9 / 3.4.0 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `sha2`, `blake3` | 0.11.3 / 1.8.9 | `MIT OR Apache-2.0` / `CC0-1.0 OR Apache-2.0` | No | Apache/MIT notice |
| `rusqlite` | 0.44.0 | `MIT` (SQLite Public Domain) | No | MIT notice |
| `rayon`, `crossbeam-channel`, `parking_lot` | 1.12.0 / 0.5.17 / 0.13.0 | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `tracing`, `tracing-subscriber`, `tracing-appender` | 0.1.45 / 0.3.24 / 0.2.6 | `MIT` | No | MIT notice |
| `serde`, `serde_json`, `thiserror`, `anyhow`, `chrono`, `zeroize`, `directories`, `filetime`, `tempfile` | Verified | `MIT OR Apache-2.0` | No | Apache/MIT notice |
| `walkdir` | 3.1.1 | `Unlicense OR MIT` | No | None / MIT |
| `windows`, `winreg`, `rfd`, `winresource` | 0.101 / 0.56 / 0.18 / 0.1.34 | `MIT OR Apache-2.0` / `MIT` | No | MIT notice |

All notices are consolidated into `THIRD_PARTY_NOTICES.md` and packaged into the Windows installer.
