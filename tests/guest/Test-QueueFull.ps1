# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-QueueFull.ps1 [-Serial trim] [-Seconds 120] : fill one virtqueue while the other request types run on the
# same disk (virtqueues are per device).
#   - DiskSpd 4 KiB random, 70% writes, 8 threads x QD64, write-through (-Sh), every thread pinned to CPU 0 (-a0):
#     StorPort's per-CPU queue hint points at one queue, so that queue fills when StorPort has more requests
#     outstanding than one queue holds.  Write-through writes take the driver's FUA path (write + flush).
#   - FlushFileBuffers loop on the disk                      -> SYNCHRONIZE CACHE
#   - write 64 MiB, delete, Optimize-Volume -ReTrim loop    -> UNMAP
# PASS = no failed flush/UNMAP/DiskSpd I/O, no storage events, chkdsk clean, no bugcheck.
# To be sure the queue really fills, give the disk a small queue on the host (QEMU: queue-size=16, see
# tests/host/qemu).  With 256-entry queues StorPort's own per-LUN limit usually keeps every queue below full.
# The host side should also confirm the device is still healthy (tests/host/qemu/qmp.py health <dev>).
param([string]$Serial = 'trim', [int]$Seconds = 120)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result queue-full SKIP "no disk with serial '$Serial'"; return }
Initialize-TestVolume $d T
$dev = Get-DevicePath $d
$ds = Get-DiskSpd
"drivers: $(Get-PvDriverInfo); disk $($d.Number) $dev; $Seconds s"
New-Item -ItemType Directory -Force T:\qf | Out-Null
Remove-Item T:\qf\* -Force -ErrorAction SilentlyContinue
$t0 = Get-Date
$out = Join-Path $env:TEMP 'qf-diskspd.txt'
$p = Start-Process -FilePath $ds -PassThru -NoNewWindow -RedirectStandardOutput $out `
    -ArgumentList "-c1G -b4K -r -w70 -t8 -o64 -a0 -Sh -L -d$Seconds -Rtext T:\qf\ds.dat"
$null = $p.Handle   # Start-Process -PassThru: ExitCode is empty unless the handle was opened before exit
$flush = Start-Job -ArgumentList $PSScriptRoot, $dev, $Seconds -ScriptBlock {
    param($root, $dev, $sec)
    Import-Module (Join-Path $root VmdpTest.psm1) -Force
    [VmdpIo]::FlushLoop($dev, $sec)
}
$trim = Start-Job -ArgumentList $Seconds -ScriptBlock {
    param($sec)
    $end = (Get-Date).AddSeconds($sec); $ok = 0; $bad = 0; $msg = ''
    $buf = New-Object byte[] (4MB); (New-Object Random 7).NextBytes($buf)
    while ((Get-Date) -lt $end) {
        try {
            $fs = [IO.File]::Open('T:\qf\trim.bin', 'Create', 'Write', 'None')
            for ($i = 0; $i -lt 16; $i++) { $fs.Write($buf, 0, $buf.Length) }
            $fs.Flush($true); $fs.Close()
            Remove-Item T:\qf\trim.bin
            Optimize-Volume -DriveLetter T -ReTrim -ErrorAction Stop
            $ok++
        } catch { $bad++; $msg = $_.Exception.Message }
    }
    @($ok, $bad, $msg)
}
$p.WaitForExit()
$f = Receive-Job $flush -Wait; $r = Receive-Job $trim -Wait
$txt = Get-Content $out -Raw
$total = ($txt -split "`n" | Select-String '^total:' | Select-Object -First 1) -replace '\s+', ' '
$ios = if ($total -match '^total: \d+ \| (\d+) \|') { [long]$Matches[1] } else { 0 }
Write-Result queue-full/diskspd $(if ($p.ExitCode -eq 0 -and $ios -gt 0 -and $txt -notmatch '(?i)error') { 'PASS' } else { 'FAIL' }) "exit $($p.ExitCode), $ios I/Os"
Write-Result queue-full/flush $(if ($f[1] -eq 0 -and $f[0] -gt 0) { 'PASS' } else { 'FAIL' }) "$($f[0]) SYNCHRONIZE CACHE ok, $($f[1]) failed$(if ($f[1]) { " (last error $($f[2]))" })"
Write-Result queue-full/unmap $(if ($r[1] -eq 0 -and $r[0] -gt 0) { 'PASS' } else { 'FAIL' }) "$($r[0]) ReTrim ok, $($r[1]) failed $($r[2])"
$ev = @(Get-StorageEvents -Since $t0)
Write-Result queue-full/storage-log $(if (-not $ev) { 'PASS' } else { 'FAIL' }) "$($ev.Count) storage events"
$ev | Select-Object -First 10 | Format-Event
Write-Result queue-full/chkdsk $(if (Test-VolumeClean T) { 'PASS' } else { 'FAIL' }) 'chkdsk T: /scan'
$bc = Get-BugcheckCount -Since $t0
Write-Result queue-full/bugcheck $(if ($bc -eq 0) { 'PASS' } else { 'FAIL' }) "$bc"
