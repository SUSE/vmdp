# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-WriteCache.ps1 [-Serial data] : the disk's write cache setting (VIRTIO_BLK_F_CONFIG_WCE).
# Reads it with IOCTL_DISK_GET_CACHE_INFORMATION (disk.sys sends MODE SENSE, caching page), turns it off and on
# again with IOCTL_DISK_SET_CACHE_INFORMATION (MODE SELECT) and reads it back after each change.
# PASS = both changes are accepted and read back.  SKIP when the device does not offer CONFIG_WCE
# (the setting is then reported but not changeable).  The original setting is restored.
# Host check (QEMU): 'info qtree' / x-query-virtio-status shows the writeback flag following the guest.
param([string]$Serial = 'data')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class DiskCache {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inb, uint inl, byte[] outb, uint outl, out uint ret, IntPtr o);
  const uint GET = 0x000740d4, SET = 0x0007c0d8;   // IOCTL_DISK_GET/SET_CACHE_INFORMATION
  static IntPtr Open(string dev) { return CreateFile(dev, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero); }
  public static int Get(string dev) {   // write cache enabled 1/0, -1 = error
    IntPtr h = Open(dev); byte[] b = new byte[24]; uint r;
    bool ok = DeviceIoControl(h, GET, null, 0, b, 24, out r, IntPtr.Zero); CloseHandle(h);
    return ok ? b[2] : -1;
  }
  public static int Set(string dev, bool on) {   // 0 = ok, else Win32 error
    IntPtr h = Open(dev); byte[] b = new byte[24]; uint r;
    if (!DeviceIoControl(h, GET, null, 0, b, 24, out r, IntPtr.Zero)) { int e0 = Marshal.GetLastWin32Error(); CloseHandle(h); return e0; }
    b[2] = (byte)(on ? 1 : 0);
    bool ok = DeviceIoControl(h, SET, b, 24, null, 0, out r, IntPtr.Zero); int e = Marshal.GetLastWin32Error(); CloseHandle(h);
    return ok ? 0 : e;
  }
}
'@
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result write-cache SKIP "no disk with serial '$Serial'"; return }
$dev = Get-DevicePath $d
$orig = [DiskCache]::Get($dev)
"disk $($d.Number): write cache enabled = $orig"
if ($orig -lt 0) { Write-Result write-cache FAIL 'GET_CACHE_INFORMATION failed'; return }
$flip = 1 - $orig
$e1 = [DiskCache]::Set($dev, $flip -eq 1); $r1 = [DiskCache]::Get($dev)
$e2 = [DiskCache]::Set($dev, $orig -eq 1); $r2 = [DiskCache]::Get($dev)
$detail = "set $flip -> error $e1, read back $r1; set $orig -> error $e2, read back $r2"
if ($e1 -eq 0 -and $r1 -eq $flip -and $e2 -eq 0 -and $r2 -eq $orig) { Write-Result write-cache PASS $detail }
elseif ($r1 -eq $orig) { Write-Result write-cache SKIP "setting not changeable (device without CONFIG_WCE?): $detail" }
else { Write-Result write-cache FAIL $detail }
[void][DiskCache]::Set($dev, $orig -eq 1)
