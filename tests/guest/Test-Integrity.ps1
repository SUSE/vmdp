# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-Integrity.ps1 [-Serial data] [-Copies 4] : data integrity under parallel load on NTFS.
# Formats the disk, copies a 1 GiB random file <Copies> times in parallel while DiskSpd (random 4 KiB, 50% writes,
# 8 x QD32, write-through) keeps every queue busy, flushes the volume and checks each copy's SHA-256.
# 4 copies + the 2 GiB DiskSpd file fit the 8 GiB 'data' disk.  PASS = every copy matches.  The disk is wiped (it gets drive letter V:).
param([string]$Serial = 'data', [int]$Copies = 4)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result integrity SKIP "no disk with serial '$Serial'"; return }
if ($d.PartitionStyle -ne 'RAW') { Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false }
$d = Get-Disk -Number $d.Number
Initialize-TestVolume $d V
$src = Join-Path $env:TEMP 'vmdp-rand1g.bin'
if (-not (Test-Path $src)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $buf = New-Object byte[] (4MB)
    $fs = [IO.File]::OpenWrite($src); for ($i = 0; $i -lt 256; $i++) { $rng.GetBytes($buf); $fs.Write($buf, 0, $buf.Length) }; $fs.Close()
}
$h = (Get-FileHash $src -Algorithm SHA256).Hash
$load = Start-Process (Get-DiskSpd) -ArgumentList '-c2G -b4K -r -o32 -t8 -w50 -Sh -d60 V:\load.dat' -PassThru -WindowStyle Hidden
$null = $load.Handle   # keep the handle so ExitCode stays readable
$jobs = 1..$Copies | ForEach-Object { Start-Job -ArgumentList $_, $src -ScriptBlock { param($n, $src) [IO.File]::Copy($src, "V:\copy$n.bin", $true) } }
$jobs | Wait-Job | Receive-Job
$load.WaitForExit()
Write-VolumeCache V
$bad = @(1..$Copies | Where-Object { (Get-FileHash "V:\copy$_.bin" -Algorithm SHA256).Hash -ne $h })
Write-Result integrity $(if (-not $bad) { 'PASS' } else { 'FAIL' }) "$Copies x 1 GiB copies under load, $($bad.Count) mismatched$(if ($bad) { ': copy ' + ($bad -join ',') })"
