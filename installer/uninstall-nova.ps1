<#
.SYNOPSIS
    Cleanly uninstalls NOVA Archive, removing shortcuts, optional HKCU shell entries, and install files.
#>
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\NOVA Archive"
)

$ErrorActionPreference = "SilentlyContinue"
$InstalledExe = Join-Path $InstallDir "nova-archive.exe"
if (Test-Path $InstalledExe) {
    & $InstalledExe --uninstall-shell | Out-Null
}

Remove-Item (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\NOVA Archive") -Recurse -Force
Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "NOVA Archive.lnk") -Force
Remove-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NOVAArchive" -Recurse -Force
if (Test-Path $InstallDir) {
    Remove-Item $InstallDir -Recurse -Force
}

Write-Host "NOVA Archive has been uninstalled cleanly."
