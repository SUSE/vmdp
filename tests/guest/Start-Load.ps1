# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Start-Load.ps1 [-Seconds 900] : start the background load used by the disruptive tests (power loss, reset,
# live migration, freeze, pause), as SYSTEM scheduled tasks so they survive the SSH session:
#   vmdp-writer  Durable-Writer.ps1 on T: (the 'trim' disk, NTFS)
#   vmdp-load1   DiskSpd 4 KiB random, 70% writes, 8 threads x QD32, unbuffered + write-through, raw 'data' disk
#   vmdp-load2   DiskSpd 64 KiB random, 50% writes, 4 x QD16, on the first 4Kn virtio-blk disk (if there is one)
# Prints "started: ...; manifest lines: <n>" (new lines from the writer; the host runners require n > 0).
# The raw disks are wiped.  Stop everything and verify with Test-Durability.ps1.
param([int]$Seconds = 900)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$ds = Get-DiskSpd
$data = Get-TestDisk data
if (-not $data) { throw "no disk with serial 'data'" }
$trim = Get-TestDisk trim
if (-not $trim) { throw "no disk with serial 'trim'" }
Initialize-TestVolume $trim T
$k4 = Get-VirtioBlkDisk | Where-Object { $_.LogicalSectorSize -eq 4096 -and $_.Number -ne $trim.Number } | Select-Object -First 1
foreach ($d in @($data, $k4) | Where-Object { $_ }) {
    if ($d.PartitionStyle -ne 'RAW') { Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false }
}
$n0 = @(Get-Content T:\dur\manifest.txt -ErrorAction SilentlyContinue).Count
$tasks = [ordered]@{
    'vmdp-writer' = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\Durable-Writer.ps1`""
    'vmdp-load1'  = "`"$ds`" -c0 -b4K -d$Seconds -t8 -o32 -r -w70 -Sh -Rtext #$($data.Number)"
}
if ($k4) { $tasks['vmdp-load2'] = "`"$ds`" -c0 -b64K -d$Seconds -t4 -o16 -r -w50 -Sh -Rtext #$($k4.Number)" }
foreach ($t in $tasks.Keys) {
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
    schtasks /create /tn $t /tr $tasks[$t] /sc once /st 23:59 /ru SYSTEM /rl HIGHEST /f | Out-Null
    schtasks /run /tn $t | Out-Null
}
$new = 0   # wait until the writer has appended to the manifest
for ($i = 0; $i -lt 30 -and $new -lt 2; $i++) { Start-Sleep 1; $new = @(Get-Content T:\dur\manifest.txt -ErrorAction SilentlyContinue).Count - $n0 }
"started: $($tasks.Keys -join ', '); diskspd processes: $(@(Get-Process diskspd -ErrorAction SilentlyContinue).Count); manifest lines: $new"
