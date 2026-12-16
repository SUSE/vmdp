# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-Durability.ps1 [-Since <datetime>] [-Dir T:\dur] : stop the Start-Load.ps1 load, then check
#   durability   every slot's newest acknowledged write (a "<i> <sha256>" manifest line) reads back with that hash;
#                slots whose newest entry is "<i> -" were being written when the guest died and are skipped
#   chkdsk       chkdsk T: /scan finds no problems
#   storage-log  no warning/error from pvvxblk/pvvxscsi (e.g. 129 reset, 153 retry), disk, NTFS, volmgr, partmgr
#   bugcheck     no bugcheck (Driver Verifier) recorded
# -Since defaults to the last boot.  Run after a power loss, reset, migration, freeze or pause.
param([datetime]$Since = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime, [string]$Dir = 'T:\dur')
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
foreach ($t in 'vmdp-writer', 'vmdp-load1', 'vmdp-load2') { schtasks /end /tn $t 2>$null | Out-Null }
Get-Process diskspd -ErrorAction SilentlyContinue | Stop-Process -Force
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'Durable-Writer' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep 2

$Slots = if (Test-Path "$Dir\slots.txt") { [int](Get-Content "$Dir\slots.txt") } else { 1500 }
$ok = 0; $bad = @(); $missing = @(); $partial = 0; $acked = 0; $inflight = 0; $newest = @{}
$sha = [Security.Cryptography.SHA256]::Create()
foreach ($l in (Get-Content "$Dir\manifest.txt" -ErrorAction SilentlyContinue)) {
    $p = $l -split ' '
    if ($p.Count -ne 2 -or ($p[1] -ne '-' -and $p[1].Length -ne 64)) { $partial++; continue }   # torn last line
    if ($p[1] -ne '-') { $acked++ }
    $newest[[int]$p[0] % $Slots] = $p
}
foreach ($k in $newest.Keys) {
    $p = $newest[$k]
    if ($p[1] -eq '-') { $inflight++; continue }
    $f = "$Dir\s$k.bin"
    if (-not (Test-Path $f)) { $missing += $p[0]; continue }
    $h = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($f))) -replace '-', ''
    if ($h -eq $p[1]) { $ok++ } else { $bad += $p[0] }
}
$last = (Get-Content "$Dir\manifest.txt" -Tail 1 -ErrorAction SilentlyContinue) -split ' ' | Select-Object -First 1
if ($last -match '^\d+$') { Set-Content "$Dir\next.txt" ([int]$last + 1) }
Write-Result durability $(if ($acked -gt 0 -and -not $bad -and -not $missing) { 'PASS' } else { 'FAIL' }) `
    "$acked acknowledged writes; $ok slots verified, $inflight in flight, $($bad.Count) mismatched [$($bad -join ',')], $($missing.Count) missing [$($missing -join ',')], $partial torn line(s)"
Write-Result chkdsk $(if (Test-VolumeClean T) { 'PASS' } else { 'FAIL' }) 'chkdsk T: /scan'
$ev = @(Get-StorageEvents -Since $Since)
Write-Result storage-log $(if (-not $ev) { 'PASS' } else { 'FAIL' }) "$($ev.Count) storage warning/error events since $($Since.ToString('s'))"
$ev | Select-Object -First 10 | Format-Event
$bc = Get-BugcheckCount -Since $Since
Write-Result bugcheck $(if ($bc -eq 0) { 'PASS' } else { 'FAIL' }) "$bc bugcheck(s)"
"unexpected shutdowns recorded (6008, expected after a power loss): $(@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 6008; StartTime = $Since } -ErrorAction SilentlyContinue).Count)"
