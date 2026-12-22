<#
.SYNOPSIS
    Self-contained Windows 10/11 64-bit per-user installer for NOVA Archive.
    Zero admin privileges required, zero background services, zero telemetry, fully reversible.
#>
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\NOVA Archive",
    [switch]$DesktopShortcut,
    [switch]$ContextMenu,
    [switch]$Quiet
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ExeSource = Join-Path $ScriptDir "nova-archive.exe"
if (-not (Test-Path $ExeSource)) {
    $ExeSource = Join-Path (Split-Path -Parent $ScriptDir) "target\release\nova-archive.exe"
}
if (-not (Test-Path $ExeSource)) {
    throw "Cannot locate nova-archive.exe. Build release first with 'cargo build --release'."
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item $ExeSource (Join-Path $InstallDir "nova-archive.exe") -Force

$DllSource = Join-Path (Split-Path -Parent $ExeSource) "nova_shell_ext.dll"
if (Test-Path $DllSource) {
    Copy-Item $DllSource (Join-Path $InstallDir "nova_shell_ext.dll") -Force
}
$Win11ShellSrc = Join-Path $ScriptDir "win11-shell"
if (-not (Test-Path $Win11ShellSrc)) {
    $Win11ShellSrc = Join-Path (Split-Path -Parent $ScriptDir) "installer\win11-shell"
}
if (Test-Path $Win11ShellSrc) {
    Copy-Item $Win11ShellSrc (Join-Path $InstallDir "win11-shell") -Recurse -Force
}

foreach ($extra in @("LICENSE", "THIRD_PARTY_NOTICES.md", "nova-archive.ico", "uninstall-nova.ps1")) {
    $cand1 = Join-Path $ScriptDir $extra
    $cand2 = Join-Path (Split-Path -Parent $ScriptDir) $extra
    $cand3 = Join-Path (Split-Path -Parent $ScriptDir) "assets\icons\$extra"
    foreach ($c in @($cand1, $cand2, $cand3)) {
        if (Test-Path $c) {
            Copy-Item $c (Join-Path $InstallDir $extra) -Force
            break
        }
    }
}

$InstalledExe = Join-Path $InstallDir "nova-archive.exe"
$InstalledIcon = Join-Path $InstallDir "nova-archive.ico"
$UninstallerScript = Join-Path $InstallDir "uninstall-nova.ps1"

# Start Menu shortcut
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\NOVA Archive"
New-Item -ItemType Directory -Path $StartMenuDir -Force | Out-Null
$Wsh = New-Object -ComObject WScript.Shell
$sc = $Wsh.CreateShortcut((Join-Path $StartMenuDir "NOVA Archive.lnk"))
$sc.TargetPath = $InstalledExe
if (Test-Path $InstalledIcon) { $sc.IconLocation = "$InstalledIcon,0" }
$sc.Description = "NOVA Archive - High-Performance Rust Archive Manager"
$sc.Save()

if ($DesktopShortcut) {
    $desk = $Wsh.CreateShortcut((Join-Path ([Environment]::GetFolderPath("Desktop")) "NOVA Archive.lnk"))
    $desk.TargetPath = $InstalledExe
    if (Test-Path $InstalledIcon) { $desk.IconLocation = "$InstalledIcon,0" }
    $desk.Save()
}

# Register standard Windows Add/Remove Programs (HKCU)
$RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NOVAArchive"
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name "DisplayName" -Value "NOVA Archive"
Set-ItemProperty -Path $RegPath -Name "DisplayVersion" -Value "0.1.0"
Set-ItemProperty -Path $RegPath -Name "Publisher" -Value "SaBou"
Set-ItemProperty -Path $RegPath -Name "InstallLocation" -Value $InstallDir
Set-ItemProperty -Path $RegPath -Name "DisplayIcon" -Value "`"$InstalledExe`",0"
Set-ItemProperty -Path $RegPath -Name "UninstallString" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$UninstallerScript`""
Set-ItemProperty -Path $RegPath -Name "NoModify" -Value 1 -Type DWord
Set-ItemProperty -Path $RegPath -Name "NoRepair" -Value 1 -Type DWord

if ($ContextMenu) {
    & $InstalledExe --install-shell
}

if (-not $Quiet) {
    Write-Host "NOVA Archive installed cleanly to: $InstallDir"
}
