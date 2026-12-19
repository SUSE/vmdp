# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-FuaError.ps1 [-Serial errdisk] [-ErrorOffset 100MB] [-GoodOffset 50MB] : a write that fails on the host
# must fail in Windows, also when it is write-through (FUA). All writes are unbuffered 4 KiB;
# "plain" = without FILE_FLAG_WRITE_THROUGH.  The driver emulates FUA as write + flush; the
# flush must not hide the failed write.
# Needs a disk whose writes fail at ErrorOffset on the host:
#   QEMU: tests/host/qemu/run-guest.sh adds 'errdisk' (blkdebug, EIO for writes at 100 MiB)
#   other hosts: a device-mapper table with an 'error' target at that range (see tests/README.md)
# PASS = both writes at ErrorOffset fail and both writes at GoodOffset succeed.
param([string]$Serial = 'errdisk', [long]$ErrorOffset = 100MB, [long]$GoodOffset = 50MB)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result fua-error SKIP "no disk with serial '$Serial'"; return }
$dev = Get-DevicePath $d
$r = [ordered]@{
    'error range, plain'       = [VmdpIo]::Write4K($dev, $ErrorOffset, $false, 0xA1)
    'error range, write-through'  = [VmdpIo]::Write4K($dev, $ErrorOffset + 4096, $true, 0xA2)
    'good range, plain'        = [VmdpIo]::Write4K($dev, $GoodOffset, $false, 0xB1)
    'good range, write-through'   = [VmdpIo]::Write4K($dev, $GoodOffset + 4096, $true, 0xB2)
}
$r.GetEnumerator() | ForEach-Object { "  {0,-28} {1}" -f $_.Key, $_.Value }
$ok = $r['error range, plain'] -ne 'OK' -and $r['error range, write-through'] -ne 'OK' -and
      $r['good range, plain'] -eq 'OK' -and $r['good range, write-through'] -eq 'OK'
Write-Result fua-error $(if ($ok) { 'PASS' } else { 'FAIL' }) "write-through write in the error range: $($r['error range, write-through'])"
