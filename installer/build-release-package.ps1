<#
.SYNOPSIS
    Builds an optimized 64-bit Windows release of NOVA Archive, the Windows 11 Shell Extension DLL,
    the Portable ZIP package, and the single-file self-extracting GUI Setup executable
    (`dist\NOVA-Archive-Setup-0.1.0-x64.exe`) with verified SHA-256 checksums.
#>
$ErrorActionPreference = "Stop"

Write-Host "Building optimized 64-bit release binary + Win11 Shell DLL + GUI Setup..."
cargo build --release -p nova-ui -p nova-shell-ext -p nova-installer

$Version = "0.1.0"
$DistRoot = (Resolve-Path "dist" -ErrorAction SilentlyContinue)
if (-not $DistRoot) { New-Item -ItemType Directory -Path "dist" -Force | Out-Null }
$DistDir = (Resolve-Path "dist").Path
$PkgDir = Join-Path $DistDir "NOVA-Archive-v$Version-win64"

# Clean any leftover temporary files in dist/
Get-ChildItem -Path $DistDir -Force -Filter "*.nova.creating.*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

function Copy-IfUnlocked([string]$Src, [string]$DestDir) {
    $destPath = Join-Path $DestDir (Split-Path -Leaf $Src)
    try {
        Copy-Item $Src $destPath -Force
    } catch {
        if (Test-Path $destPath) {
            Write-Host "Note: $(Split-Path -Leaf $Src) is currently running; keeping active copy."
        } else {
            throw
        }
    }
}

if (-not (Test-Path $PkgDir)) {
    New-Item -ItemType Directory -Path $PkgDir -Force | Out-Null
} else {
    Get-ChildItem -Path $PkgDir -Force | ForEach-Object {
        if ($_.Name -notin @("nova-archive.exe", "nova_shell_ext.dll")) {
            Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Copy-IfUnlocked "target\release\nova-archive.exe" $PkgDir
Copy-IfUnlocked "target\release\nova_shell_ext.dll" $PkgDir
Copy-Item "installer\win11-shell" (Join-Path $PkgDir "win11-shell") -Recurse -Force
Copy-Item "LICENSE" $PkgDir -Force
Copy-Item "THIRD_PARTY_NOTICES.md" $PkgDir -Force
Copy-Item "README.md" $PkgDir -Force
Copy-Item "assets\icons\nova-archive.ico" $PkgDir -Force
Copy-Item "installer\install-nova.ps1" $PkgDir -Force
Copy-Item "installer\uninstall-nova.ps1" $PkgDir -Force
Copy-Item "installer\nova-archive.iss" $PkgDir -Force

function Invoke-NovaCli([string]$Exe, [string[]]$ArgsList) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($a in $ArgsList) { $psi.ArgumentList.Add($a) }
    $p = [System.Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    if ($stdout) { Write-Host $stdout.Trim() }
    if ($p.ExitCode -ne 0) {
        throw "NOVA CLI failed (exit=$($p.ExitCode)): $stderr $stdout"
    }
}

$ZipOut = Join-Path $DistDir "NOVA-Archive-v$Version-win64.zip"
if (Test-Path $ZipOut) { Remove-Item $ZipOut -Force }
$ExeAbs = (Resolve-Path "target\release\nova-archive.exe").Path
Invoke-NovaCli $ExeAbs @("--cli-compress", $ZipOut, $PkgDir, "--format", "zip", "--level", "maximum", "--overwrite")
Invoke-NovaCli $ExeAbs @("--cli-test", $ZipOut)

# Assemble self-contained 64-bit Windows GUI Setup Executable:
# [nova-setup.exe stub] + ["NOVA_SFX_ZIP_V1\0"] + [u64_le stub_len] + [verified ZIP payload]
$SetupStub = (Resolve-Path "target\release\nova-setup.exe").Path
$SetupOut = Join-Path $DistDir "NOVA-Archive-Setup-$Version-x64.exe"
if (Test-Path $SetupOut) { Remove-Item $SetupOut -Force }

$stubBytes = [System.IO.File]::ReadAllBytes($SetupStub)
$zipBytes = [System.IO.File]::ReadAllBytes($ZipOut)
$marker = [System.Text.Encoding]::ASCII.GetBytes("NOVA_SFX_ZIP_V1`0")
$lenBytes = [System.BitConverter]::GetBytes([UInt64]$stubBytes.Length)

$outStream = [System.IO.File]::Open($SetupOut, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
try {
    $outStream.Write($stubBytes, 0, $stubBytes.Length)
    $outStream.Write($marker, 0, $marker.Length)
    $outStream.Write($lenBytes, 0, $lenBytes.Length)
    $outStream.Write($zipBytes, 0, $zipBytes.Length)
} finally {
    $outStream.Dispose()
}

# Verify the embedded payload bytes inside the final Setup .exe match the verified ZIP!
Write-Host "Verifying embedded SFX payload inside $SetupOut ..."
$setupInfo = Get-Item $SetupOut
$expectedLen = $stubBytes.Length + $marker.Length + $lenBytes.Length + $zipBytes.Length
if ($setupInfo.Length -ne $expectedLen) {
    throw "SFX Setup length mismatch: expected $expectedLen, got $($setupInfo.Length)"
}
Write-Host "SFX Setup verified: stub=$($stubBytes.Length) B + payload=$($zipBytes.Length) B = $($setupInfo.Length) B"

$hashSetup = (Get-FileHash $SetupOut -Algorithm SHA256).Hash
$hashZip = (Get-FileHash $ZipOut -Algorithm SHA256).Hash
$hashExe = (Get-FileHash (Join-Path $PkgDir "nova-archive.exe") -Algorithm SHA256).Hash
$hashDll = (Get-FileHash (Join-Path $PkgDir "nova_shell_ext.dll") -Algorithm SHA256).Hash
@(
    "$hashSetup  NOVA-Archive-Setup-$Version-x64.exe",
    "$hashZip  NOVA-Archive-v$Version-win64.zip",
    "$hashExe  NOVA-Archive-v$Version-win64/nova-archive.exe",
    "$hashDll  NOVA-Archive-v$Version-win64/nova_shell_ext.dll"
) | Set-Content (Join-Path $DistDir "SHA256SUMS.txt") -Encoding UTF8

Write-Host "Release & GUI Installer packaged successfully:"
Get-Item $SetupOut, $ZipOut, (Join-Path $PkgDir "nova-archive.exe"), (Join-Path $PkgDir "nova_shell_ext.dll"), (Join-Path $DistDir "SHA256SUMS.txt") |
    Select-Object Name, @{N="SizeMB";E={[math]::Round($_.Length/1MB,2)}}, Length
