# NOVA Archive — Windows Installer & Distribution Guide

NOVA Archive provides three clean, zero-telemetry, zero-background-service Windows 10/11 (64-bit) distribution paths:

## 1. Automated Release Package + Native Windows Installer (Works Out-of-the-Box)

```powershell
pwsh -File installer/build-release-package.ps1
```

Produces under `dist/`:
- `dist/NOVA-Archive-v0.1.0-win64/nova-archive.exe` (64-bit optimized native binary with embedded `.ico` & `VERSIONINFO`)
- `dist/NOVA-Archive-v0.1.0-win64/install-nova.ps1` (per-user installer: installs to `%LOCALAPPDATA%\Programs\NOVA Archive`, registers Windows Add/Remove Programs, creates Start Menu shortcut, optional `-DesktopShortcut`, optional `-ContextMenu`)
- `dist/NOVA-Archive-v0.1.0-win64/uninstall-nova.ps1` (cleanly removes context menu entries, shortcuts, Add/Remove Programs entry, and program files)
- `dist/NOVA-Archive-v0.1.0-win64.zip` (portable ZIP distribution)
- `dist/SHA256SUMS.txt` (cryptographic SHA-256 verification hashes)

### Silent or Interactive Install Examples
```powershell
# Standard install (Start Menu shortcut + Add/Remove Programs)
powershell -ExecutionPolicy Bypass -File .\install-nova.ps1

# Install with optional Desktop shortcut and Explorer Context Menu (HKCU, no admin required)
powershell -ExecutionPolicy Bypass -File .\install-nova.ps1 -DesktopShortcut -ContextMenu

# Clean Uninstall
powershell -ExecutionPolicy Bypass -File .\uninstall-nova.ps1
```

## 2. Inno Setup 6 `.exe` Wizard Installer (`installer/nova-archive.iss`)

When [Inno Setup 6](https://jrsoftware.org/isinfo.php) is installed:
```powershell
iscc installer\nova-archive.iss
```
Outputs `dist\installer\NOVA-Archive-Setup-0.1.0-x64.exe` with English & Arabic wizard languages, license display, optional Desktop shortcut, optional HKCU Explorer context menu, and automatic cleanup on uninstall.

## 3. WiX Toolset v4 `.msi` Enterprise Package (`installer/nova-archive.wxs`)

When [WiX v4](https://wixtoolset.org/) is installed:
```powershell
wix build installer\nova-archive.wxs -arch x64 -o dist\NOVA-Archive-0.1.0-x64.msi
```

## Privacy, Licensing & Cleanliness Guarantees
- **No background services or scheduled tasks installed.**
- **No telemetry or analytics.**
- **No unauthorized modification of file associations or Explorer menus** (strictly opt-in and reversible via Settings or uninstaller).
- Includes `LICENSE` (Apache-2.0) and `THIRD_PARTY_NOTICES.md` (including Slint Royalty-Free Desktop License attribution).
