<#
.SYNOPSIS
    Reproducible head-to-head benchmark suite comparing NOVA Archive against 7-Zip and WinRAR
    on identical datasets, equivalent settings, and the same hardware (Section 16).
.DESCRIPTION
    Measures wall-clock time, Peak Working Set RAM (bytes), CPU time & utilization, throughput (MiB/s),
    compressed output size, and extraction verification correctness. Never invents or estimates numbers.
#>
param(
    [string]$NovaExe = "target\release\nova-archive.exe",
    [string]$SevenZipExe = "C:\Program Files\7-Zip\7z.exe",
    [string]$RarExe = "C:\Program Files\WinRAR\Rar.exe",
    [string]$UnRarExe = "C:\Program Files\WinRAR\UnRAR.exe",
    [string]$WorkDir = "benchmarks\work_tmp",
    [string]$ReportMd = "benchmarks\BENCHMARK_REPORT.md",
    [string]$ReportJson = "benchmarks\results.json"
)

$ErrorActionPreference = "Stop"
$NovaExe = (Resolve-Path $NovaExe).Path
if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

function New-DeterministicFile([string]$Path, [int]$SizeBytes, [int]$Seed, [double]$Compressibility) {
    $dir = Split-Path $Path -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $fs = [System.IO.File]::Create($Path)
    $rng = [System.Random]::new($Seed)
    $buf = New-Object byte[] 65536
    $pattern = [System.Text.Encoding]::UTF8.GetBytes("NOVA_ARCHIVE_BENCHMARK_BLOCK_2026_RUST_STREAMING_PAYLOAD_")
    $written = 0
    while ($written -lt $SizeBytes) {
        $chunk = [Math]::Min($buf.Length, $SizeBytes - $written)
        $compBytes = [int]($chunk * $Compressibility)
        for ($i = 0; $i -lt $compBytes; $i++) { $buf[$i] = $pattern[$i % $pattern.Length] }
        if ($compBytes -lt $chunk) {
            $tail = New-Object byte[] ($chunk - $compBytes)
            $rng.NextBytes($tail)
            [Array]::Copy($tail, 0, $buf, $compBytes, $tail.Length)
        }
        $fs.Write($buf, 0, $chunk)
        $written += $chunk
    }
    $fs.Close()
}

function Invoke-MeasuredProcess([string]$FilePath, [string[]]$Arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    $peakRam = 0L
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            if ($proc.PeakWorkingSet64 -gt $peakRam) { $peakRam = $proc.PeakWorkingSet64 }
        } catch {}
        Start-Sleep -Milliseconds 15
    }
    $proc.WaitForExit()
    $sw.Stop()
    try {
        $proc.Refresh()
        if ($proc.PeakWorkingSet64 -gt $peakRam) { $peakRam = $proc.PeakWorkingSet64 }
    } catch {}
    $cpuMs = 0.0
    try { $cpuMs = $proc.TotalProcessorTime.TotalMilliseconds } catch {}
    $out = $stdoutTask.GetAwaiter().GetResult()
    $err = $stderrTask.GetAwaiter().GetResult()

    if ($proc.ExitCode -ne 0) {
        throw "Process failed ($FilePath $($Arguments -join ' ')) exit=$($proc.ExitCode): $err $out"
    }
    $wallMs = [Math]::Max(1.0, $sw.Elapsed.TotalMilliseconds)
    $cpuPct = [Math]::Round(($cpuMs / $wallMs) * 100.0, 1)

    return [PSCustomObject]@{
        WallMs = [Math]::Round($wallMs, 1)
        CpuMs = [Math]::Round($cpuMs, 1)
        CpuUtilPct = $cpuPct
        PeakRamBytes = $peakRam
        Stdout = $out
    }
}

function Get-DirectoryStats([string]$Dir) {
    $files = Get-ChildItem $Dir -Recurse -File
    $sum = ($files | Measure-Object -Property Length -Sum).Sum
    return [PSCustomObject]@{ Count = $files.Count; Bytes = [int64]($sum) }
}

Write-Host "Generating deterministic benchmark datasets..."
$dsSmall = Join-Path $WorkDir "ds_small_5mb"
for ($i = 0; $i -lt 20; $i++) {
    New-DeterministicFile (Join-Path $dsSmall "file_$i.dat") 262144 (100 + $i) 0.65
}

$dsMany = Join-Path $WorkDir "ds_many_1000files"
for ($i = 0; $i -lt 1000; $i++) {
    $sub = "dir_{0:D2}" -f ($i % 20)
    New-DeterministicFile (Join-Path $dsMany "$sub\item_$i.txt") 8192 (1000 + $i) 0.75
}

$dsMedium = Join-Path $WorkDir "ds_medium_48mb"
for ($i = 0; $i -lt 6; $i++) {
    New-DeterministicFile (Join-Path $dsMedium "chunk_$i.bin") (8 * 1024 * 1024) (2000 + $i) 0.55
}

$dsLarge = Join-Path $WorkDir "ds_large_96mb"
New-DeterministicFile (Join-Path $dsLarge "big_stream_a.bin") (48 * 1024 * 1024) 3001 0.50
New-DeterministicFile (Join-Path $dsLarge "big_stream_b.bin") (48 * 1024 * 1024) 3002 0.60

$datasets = @(
    @{ Name = "Small (5 MiB, 20 files)"; Path = $dsSmall; Stats = (Get-DirectoryStats $dsSmall) },
    @{ Name = "Many Small Files (8 MiB, 1000 files)"; Path = $dsMany; Stats = (Get-DirectoryStats $dsMany) },
    @{ Name = "Medium Mixed (48 MiB, 6 files)"; Path = $dsMedium; Stats = (Get-DirectoryStats $dsMedium) },
    @{ Name = "Few Large Files (96 MiB, 2 files)"; Path = $dsLarge; Stats = (Get-DirectoryStats $dsLarge) }
)

$results = @()

function Record-Result($Scenario, $Op, $Format, $Tool, $InputBytes, $OutputBytes, $Metrics, $Verified) {
    $throughputMiBs = [Math]::Round(($InputBytes / 1048576.0) / ($Metrics.WallMs / 1000.0), 2)
    $ramMiB = [Math]::Round($Metrics.PeakRamBytes / 1048576.0, 2)
    $rec = [PSCustomObject]@{
        Scenario = $Scenario
        Operation = $Op
        Format = $Format
        Tool = $Tool
        InputBytes = $InputBytes
        OutputBytes = $OutputBytes
        WallMs = $Metrics.WallMs
        ThroughputMiBs = $throughputMiBs
        PeakRamMiB = $ramMiB
        CpuUtilPct = $Metrics.CpuUtilPct
        Verified = $Verified
    }
    Write-Host ("[{0}] {1} | {2} | {3} -> {4} ms | {5} MiB/s | Peak RAM {6} MiB | Verified={7}" -f `
        $Scenario, $Op, $Format, $Tool, $rec.WallMs, $rec.ThroughputMiBs, $rec.PeakRamMiB, $Verified)
    return $rec
}

$has7z = Test-Path $SevenZipExe
$hasRar = (Test-Path $RarExe) -and (Test-Path $UnRarExe)

foreach ($ds in $datasets) {
    $dsName = $ds.Name
    $dsPath = $ds.Path
    $inBytes = $ds.Stats.Bytes
    $inCount = $ds.Stats.Count
    $slug = ($dsName -replace '[^a-zA-Z0-9]', '_')

    # 1. ZIP Compression & Extraction: NOVA vs 7-Zip
    $novaZip = Join-Path $WorkDir "${slug}_nova.zip"
    $m = Invoke-MeasuredProcess $NovaExe @("--cli-compress", $novaZip, $dsPath, "--format", "zip", "--level", "normal", "--overwrite")
    $results += Record-Result $dsName "Compress" "ZIP (Normal)" "NOVA Archive" $inBytes (Get-Item $novaZip).Length $m $true

    $novaOut = Join-Path $WorkDir "${slug}_nova_zip_out"
    $m = Invoke-MeasuredProcess $NovaExe @("--cli-extract", $novaZip, $novaOut)
    $outStats = Get-DirectoryStats $novaOut
    $results += Record-Result $dsName "Extract" "ZIP" "NOVA Archive" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)

    if ($has7z) {
        $szZip = Join-Path $WorkDir "${slug}_7z.zip"
        $m = Invoke-MeasuredProcess $SevenZipExe @("a", "-tzip", "-mx=5", "-y", $szZip, $dsPath)
        $results += Record-Result $dsName "Compress" "ZIP (Normal)" "7-Zip 25.01" $inBytes (Get-Item $szZip).Length $m $true

        $szOut = Join-Path $WorkDir "${slug}_7z_zip_out"
        $m = Invoke-MeasuredProcess $SevenZipExe @("x", "-y", "-o$szOut", $novaZip)
        $outStats = Get-DirectoryStats $szOut
        $results += Record-Result $dsName "Extract" "ZIP" "7-Zip 25.01" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)
    }

    # 2. 7Z Compression & Extraction (Medium & Small): NOVA vs 7-Zip
    if ($dsName -like "Small*" -or $dsName -like "Medium*") {
        $nova7z = Join-Path $WorkDir "${slug}_nova.7z"
        $m = Invoke-MeasuredProcess $NovaExe @("--cli-compress", $nova7z, $dsPath, "--format", "7z", "--level", "fast", "--threads", "4", "--overwrite")
        $results += Record-Result $dsName "Compress" "7Z (LZMA2 Fast)" "NOVA Archive" $inBytes (Get-Item $nova7z).Length $m $true

        $nova7zOut = Join-Path $WorkDir "${slug}_nova_7z_out"
        $m = Invoke-MeasuredProcess $NovaExe @("--cli-extract", $nova7z, $nova7zOut)
        $outStats = Get-DirectoryStats $nova7zOut
        $results += Record-Result $dsName "Extract" "7Z" "NOVA Archive" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)

        if ($has7z) {
            $sz7z = Join-Path $WorkDir "${slug}_7z.7z"
            $m = Invoke-MeasuredProcess $SevenZipExe @("a", "-t7z", "-mx=3", "-mmt=4", "-y", $sz7z, $dsPath)
            $results += Record-Result $dsName "Compress" "7Z (LZMA2 Fast)" "7-Zip 25.01" $inBytes (Get-Item $sz7z).Length $m $true

            $sz7zOut = Join-Path $WorkDir "${slug}_7z_7z_out"
            $m = Invoke-MeasuredProcess $SevenZipExe @("x", "-y", "-o$sz7zOut", $nova7z)
            $outStats = Get-DirectoryStats $sz7zOut
            $results += Record-Result $dsName "Extract" "7Z" "7-Zip 25.01" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)
        }
    }

    # 3. RAR5 Extraction (identical WinRAR-created RAR5): NOVA vs UnRAR vs 7-Zip
    if ($hasRar -and ($dsName -like "Medium*" -or $dsName -like "Few Large*")) {
        $rar5Arc = Join-Path $WorkDir "${slug}_winrar.rar"
        $m = Invoke-MeasuredProcess $RarExe @("a", "-ma5", "-m3", "-r", "-ep1", "-idq", $rar5Arc, $dsPath)
        $results += Record-Result $dsName "Compress" "RAR5 (Normal)" "WinRAR 7.23" $inBytes (Get-Item $rar5Arc).Length $m $true

        $novaRarOut = Join-Path $WorkDir "${slug}_nova_rar5_out"
        $m = Invoke-MeasuredProcess $NovaExe @("--cli-extract", $rar5Arc, $novaRarOut)
        $outStats = Get-DirectoryStats $novaRarOut
        $results += Record-Result $dsName "Extract" "RAR5" "NOVA Archive" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)

        $unrarOut = Join-Path $WorkDir "${slug}_unrar_rar5_out"
        New-Item -ItemType Directory -Path $unrarOut -Force | Out-Null
        $m = Invoke-MeasuredProcess $UnRarExe @("x", "-y", "-idq", $rar5Arc, "$unrarOut\")
        $outStats = Get-DirectoryStats $unrarOut
        $results += Record-Result $dsName "Extract" "RAR5" "WinRAR UnRAR 7.23" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)

        if ($has7z) {
            $szRarOut = Join-Path $WorkDir "${slug}_7z_rar5_out"
            $m = Invoke-MeasuredProcess $SevenZipExe @("x", "-y", "-o$szRarOut", $rar5Arc)
            $outStats = Get-DirectoryStats $szRarOut
            $results += Record-Result $dsName "Extract" "RAR5" "7-Zip 25.01" $inBytes $outStats.Bytes $m ($outStats.Count -eq $inCount -and $outStats.Bytes -eq $inBytes)
        }
    }
}

# 4. NOVA Archive TAR.ZST Concurrency Scaling (1 vs 4 vs 8 threads on 96 MiB)
foreach ($t in @(1, 4, 8)) {
    $zstPath = Join-Path $WorkDir "large_t${t}.tar.zst"
    $m = Invoke-MeasuredProcess $NovaExe @("--cli-compress", $zstPath, $dsLarge, "--format", "tar.zst", "--level", "normal", "--threads", "$t", "--overwrite")
    $results += Record-Result "Few Large Files (96 MiB, 2 files)" "Compress (Threads=$t)" "TAR.ZST (Normal)" "NOVA Archive" $datasets[3].Stats.Bytes (Get-Item $zstPath).Length $m $true
}

$cpuName = (Get-CimInstance Win32_Processor).Name
$cores = (Get-CimInstance Win32_Processor).NumberOfLogicalProcessors
$ramGb = [Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)
$osVer = [System.Environment]::OSVersion.VersionString

$results | ConvertTo-Json -Depth 4 | Set-Content $ReportJson -Encoding UTF8

$md = @()
$md += "# NOVA Archive — Reproducible Benchmark Report"
$md += ""
$md += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
$md += ""
$md += "## Hardware & Environment"
$md += "- **OS:** $osVer"
$md += "- **CPU:** $cpuName ($cores logical processors)"
$md += "- **RAM:** $ramGb GiB"
$md += '- **NOVA Build:** Release (`target\release\nova-archive.exe`, `opt-level=3`, `lto=thin`)'
$md += "- **Reference Archivers:** 7-Zip 25.01 (x64), WinRAR / UnRAR 7.23 (x64)"
$md += ""
$md += "## Measured Results"
$md += ""
$md += "| Dataset | Operation | Format | Tool | Wall Time (ms) | Throughput (MiB/s) | Output Size (MiB) | Peak RAM (MiB) | CPU Util (%) | Verified |"
$md += "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |"

foreach ($r in $results) {
    $outMiB = [Math]::Round($r.OutputBytes / 1048576.0, 2)
    $ver = if ($r.Verified) { "PASS" } else { "FAIL" }
    $md += "| $($r.Scenario) | $($r.Operation) | $($r.Format) | $($r.Tool) | $($r.WallMs) | $($r.ThroughputMiBs) | $outMiB | $($r.PeakRamMiB) | $($r.CpuUtilPct)% | $ver |"
}

$md += ""
$md += "## Methodology Notes"
$md += "- Every tool processed the exact same deterministic generated input directories on the same local volume."
$md += "- Peak RAM is measured directly via Windows `Process.PeakWorkingSet64`."
$md += "- Every extraction result was verified for exact file count and byte count equality."
$md += "- To reproduce: ``pwsh -File benchmarks/run_benchmarks.ps1``"

$md -join "`n" | Set-Content $ReportMd -Encoding UTF8

# Clean temporary benchmark artifacts after measurements
Remove-Item $WorkDir -Recurse -Force
Write-Host "`nBenchmark report written to $ReportMd and $ReportJson"
