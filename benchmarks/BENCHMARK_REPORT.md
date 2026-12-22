# NOVA Archive — Reproducible Benchmark Report

Generated: 2026-12-20 00:59:35 +01:00

## Hardware & Environment
- **OS:** Microsoft Windows NT 10.0.26300.0
- **CPU:** Intel(R) Core(TM) i5-14400F (16 logical processors)
- **RAM:** 31.81 GiB
- **NOVA Build:** Release (`target\release\nova-archive.exe`, `opt-level=3`, `lto=thin`)
- **Reference Archivers:** 7-Zip 25.01 (x64), WinRAR / UnRAR 7.23 (x64)

## Measured Results

| Dataset | Operation | Format | Tool | Wall Time (ms) | Throughput (MiB/s) | Output Size (MiB) | Peak RAM (MiB) | CPU Util (%) | Verified |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| Small (5 MiB, 20 files) | Compress | ZIP (Normal) | NOVA Archive | 894 | 5.59 | 1.79 | 16.65 | 5.2% | PASS |
| Small (5 MiB, 20 files) | Extract | ZIP | NOVA Archive | 267.7 | 18.68 | 5 | 16.67 | 11.7% | PASS |
| Small (5 MiB, 20 files) | Compress | ZIP (Normal) | 7-Zip 25.01 | 90.3 | 55.37 | 1.78 | 89.12 | 311.4% | PASS |
| Small (5 MiB, 20 files) | Extract | ZIP | 7-Zip 25.01 | 108.4 | 46.13 | 5 | 8.23 | 28.8% | PASS |
| Small (5 MiB, 20 files) | Compress | 7Z (LZMA2 Fast) | NOVA Archive | 603.3 | 8.29 | 1.78 | 94.5 | 93.2% | PASS |
| Small (5 MiB, 20 files) | Extract | 7Z | NOVA Archive | 364 | 13.74 | 5 | 22.23 | 25.8% | PASS |
| Small (5 MiB, 20 files) | Compress | 7Z (LZMA2 Fast) | 7-Zip 25.01 | 487.3 | 10.26 | 1.78 | 38.27 | 93% | PASS |
| Small (5 MiB, 20 files) | Extract | 7Z | 7-Zip 25.01 | 130.1 | 38.43 | 5 | 14.79 | 48% | PASS |
| Many Small Files (8 MiB, 1000 files) | Compress | ZIP (Normal) | NOVA Archive | 316.2 | 24.71 | 2.27 | 17.37 | 34.6% | PASS |
| Many Small Files (8 MiB, 1000 files) | Extract | ZIP | NOVA Archive | 808.7 | 9.66 | 7.81 | 16.86 | 69.6% | PASS |
| Many Small Files (8 MiB, 1000 files) | Compress | ZIP (Normal) | 7-Zip 25.01 | 139.6 | 55.96 | 2.31 | 84.87 | 201.5% | PASS |
| Many Small Files (8 MiB, 1000 files) | Extract | ZIP | 7-Zip 25.01 | 623.4 | 12.53 | 7.81 | 8.32 | 60.1% | PASS |
| Medium Mixed (48 MiB, 6 files) | Compress | ZIP (Normal) | NOVA Archive | 543.6 | 88.3 | 21.91 | 16.64 | 51.7% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | ZIP | NOVA Archive | 297.9 | 161.13 | 48 | 16.49 | 31.5% | PASS |
| Medium Mixed (48 MiB, 6 files) | Compress | ZIP (Normal) | 7-Zip 25.01 | 242.5 | 197.94 | 21.81 | 67.73 | 418.8% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | ZIP | 7-Zip 25.01 | 520.6 | 92.2 | 48 | 9.1 | 21% | PASS |
| Medium Mixed (48 MiB, 6 files) | Compress | 7Z (LZMA2 Fast) | NOVA Archive | 3308.2 | 14.51 | 21.94 | 325.48 | 252.7% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | 7Z | NOVA Archive | 1205.5 | 39.82 | 48 | 42.26 | 62.2% | PASS |
| Medium Mixed (48 MiB, 6 files) | Compress | 7Z (LZMA2 Fast) | 7-Zip 25.01 | 2297.7 | 20.89 | 21.94 | 151.45 | 269.3% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | 7Z | 7-Zip 25.01 | 668 | 71.86 | 48 | 17.88 | 88.9% | PASS |
| Medium Mixed (48 MiB, 6 files) | Compress | RAR5 (Normal) | WinRAR 7.23 | 664 | 72.29 | 21.67 | 203.01 | 642.4% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | RAR5 | NOVA Archive | 343.2 | 139.86 | 48 | 37.25 | 31.9% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | RAR5 | WinRAR UnRAR 7.23 | 163.6 | 293.4 | 48 | 28.91 | 219.7% | PASS |
| Medium Mixed (48 MiB, 6 files) | Extract | RAR5 | 7-Zip 25.01 | 202.1 | 237.51 | 48 | 16.89 | 77.3% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress | ZIP (Normal) | NOVA Archive | 1320.6 | 72.69 | 43.84 | 16.63 | 46.1% | PASS |
| Few Large Files (96 MiB, 2 files) | Extract | ZIP | NOVA Archive | 343.4 | 279.56 | 96 | 16.46 | 45.5% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress | ZIP (Normal) | 7-Zip 25.01 | 881.4 | 108.92 | 43.65 | 45.77 | 170.2% | PASS |
| Few Large Files (96 MiB, 2 files) | Extract | ZIP | 7-Zip 25.01 | 691.6 | 138.81 | 96 | 9.1 | 29.4% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress | RAR5 (Normal) | WinRAR 7.23 | 1623.6 | 59.13 | 43.33 | 314.68 | 688.1% | PASS |
| Few Large Files (96 MiB, 2 files) | Extract | RAR5 | NOVA Archive | 326.6 | 293.94 | 96 | 91.47 | 67% | PASS |
| Few Large Files (96 MiB, 2 files) | Extract | RAR5 | WinRAR UnRAR 7.23 | 244 | 393.44 | 96 | 52.88 | 262.5% | PASS |
| Few Large Files (96 MiB, 2 files) | Extract | RAR5 | 7-Zip 25.01 | 346.6 | 276.98 | 96 | 41.14 | 76.6% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress (Threads=1) | TAR.ZST (Normal) | NOVA Archive | 398 | 241.21 | 43.25 | 21.09 | 35.3% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress (Threads=4) | TAR.ZST (Normal) | NOVA Archive | 321.5 | 298.6 | 43.24 | 103.2 | 111.8% | PASS |
| Few Large Files (96 MiB, 2 files) | Compress (Threads=8) | TAR.ZST (Normal) | NOVA Archive | 822.8 | 116.67 | 43.24 | 127.1 | 34.2% | PASS |

## Methodology Notes
- Every tool processed the exact same deterministic generated input directories on the same local volume.
- Peak RAM is measured directly via Windows Process.PeakWorkingSet64.
- Every extraction result was verified for exact file count and byte count equality.
- To reproduce: `pwsh -File benchmarks/run_benchmarks.ps1`
