# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-BusReset.ps1 [-Serial data] [-Resets 10] : bus resets while the disk is under load.
# Runs DiskSpd (4 KiB random, 70% writes, 8 x QD32) on the raw disk and sends IOCTL_STORAGE_RESET_BUS every 3 s.
# The driver must complete or retry every outstanding request; DiskSpd must finish without an I/O error and
# the guest must not hang or bugcheck.  The disk is wiped.
param([string]$Serial = 'data', [int]$Resets = 10)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Rb {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(IntPtr h, uint code, byte[] i, uint il, byte[] o, uint ol, out uint r, IntPtr ov);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static int Reset(string dev) {   // IOCTL_STORAGE_RESET_BUS; 0 = ok, else Win32 error
    IntPtr h = CreateFile(dev, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero); byte[] b = new byte[1]; uint r;
    bool ok = DeviceIoControl(h, 0x002D5000, b, 1, null, 0, out r, IntPtr.Zero); int e = Marshal.GetLastWin32Error(); CloseHandle(h);
    return ok ? 0 : e;
  }
}
'@
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result bus-reset SKIP "no disk with serial '$Serial'"; return }
if ($d.PartitionStyle -ne 'RAW') { Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false }
$dev = Get-DevicePath $d
$t0 = Get-Date
$out = Join-Path $env:TEMP 'busreset-diskspd.txt'
$p = Start-Process (Get-DiskSpd) -PassThru -NoNewWindow -RedirectStandardOutput $out `
    -ArgumentList "-c0 -b4K -d$(3 * $Resets + 10) -t8 -o32 -r -w70 -Sh -Rtext #$($d.Number)"
$null = $p.Handle   # Start-Process -PassThru: ExitCode is empty unless the handle was opened before exit
Start-Sleep 5
$res = 1..$Resets | ForEach-Object { $e = [Rb]::Reset($dev); Start-Sleep 3; $e }
$p.WaitForExit()
$txt = Get-Content $out -Raw
$failed = @($res | Where-Object { $_ -ne 0 }).Count
Write-Result bus-reset $(if ($p.ExitCode -eq 0 -and $txt -notmatch '(?i)error' -and (Get-BugcheckCount -Since $t0) -eq 0) { 'PASS' } else { 'FAIL' }) `
    "$Resets resets ($failed refused), DiskSpd exit $($p.ExitCode)"
"storage events (informational; a reset may log event 129): $(@(Get-StorageEvents -Since $t0).Count)"
