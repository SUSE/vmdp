# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-ScsiCommands.ps1 : send SCSI commands to every pvvxblk disk with IOCTL_SCSI_PASS_THROUGH (read-only
# commands only) and check what the driver answers.  The data buffer is pre-filled with 0xCC so bytes the
# driver did not write are visible.
#
# Checks, per disk:
#   vpd80        page 80 holds the virtio serial number (or a placeholder when the device has none)
#   vpd83-unique page 83 identifiers differ between disks (Windows UniqueId); serial-less disks included
#   vpd-bounded  INQUIRY VPD with an allocation length of 8 returns at most 8 bytes and writes no more
#   rc16         READ CAPACITY(16): logical-per-physical exponent matches the physical sector size Windows
#                reports, bytes 14-31 are zero apart from LBPME/LBPRZ, transfer length <= allocation length
#   b2           Logical Block Provisioning page: LBPU set when the disk accepts UNMAP (discard), provisioning
#                type not 'thin' (virtio-blk cannot report thin provisioning)
#   getlbastatus GET LBA STATUS is rejected (ILLEGAL REQUEST / invalid request), never answered with stale data
#
# Optional -Raw prints the raw responses.
param([switch]$Raw)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force

Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Spt {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inb, uint inl, byte[] outb, uint outl, out uint ret, IntPtr o);
  // SCSI_PASS_THROUGH (x64 layout, 56 bytes), sense buffer at 56 (32 bytes), data at 88.
  // Returns the data buffer; fills srb/scsi status, sense key, ASC and the transfer length.
  public static byte[] Send(string dev, byte[] cdb, int dataLen, out int scsiStatus, out int senseKey, out int asc, out int xfer, out bool ok) {
    byte[] b = new byte[88 + dataLen];
    for (int i = 88; i < b.Length; i++) b[i] = 0xCC;
    BitConverter.GetBytes((ushort)56).CopyTo(b, 0);
    b[6] = (byte)cdb.Length; b[7] = 32; b[8] = 1;                 // CdbLength, SenseInfoLength, SCSI_IOCTL_DATA_IN
    BitConverter.GetBytes((uint)dataLen).CopyTo(b, 12);
    BitConverter.GetBytes((uint)10).CopyTo(b, 16);
    BitConverter.GetBytes((ulong)88).CopyTo(b, 24);
    BitConverter.GetBytes((uint)56).CopyTo(b, 32);
    Array.Copy(cdb, 0, b, 36, cdb.Length);
    IntPtr h = CreateFile(dev, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
    uint ret;
    ok = DeviceIoControl(h, 0x0004D004, b, (uint)b.Length, b, (uint)b.Length, out ret, IntPtr.Zero);   // IOCTL_SCSI_PASS_THROUGH
    CloseHandle(h);
    scsiStatus = b[2]; senseKey = b[56 + 2] & 0xF; asc = b[56 + 12]; xfer = (int)BitConverter.ToUInt32(b, 12);
    byte[] d = new byte[dataLen]; Array.Copy(b, 88, d, 0, dataLen); return d;
  }
}
'@

function Send-Cdb([string]$Dev, [byte[]]$Cdb, [int]$Len) {
    $s = 0; $k = 0; $a = 0; $x = 0; $ok = $false
    $d = [Spt]::Send($Dev, $Cdb, $Len, [ref]$s, [ref]$k, [ref]$a, [ref]$x, [ref]$ok)
    [pscustomobject]@{ Ok = $ok; Scsi = $s; Key = $k; Asc = $a; Xfer = $x; Data = $d }
}
function Hex($a, $n) { ($a[0..([math]::Min($n, $a.Length) - 1)] | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' }

"drivers: $(Get-PvDriverInfo)"
$disks = @(Get-VirtioBlkDisk)
if (-not $disks) { Write-Result scsi SKIP 'no pvvxblk disk'; return }
$ids = @{}
foreach ($d in $disks) {
    $dev = Get-DevicePath $d
    $tag = "disk$($d.Number)($($d.SerialNumber))"

    # page 80: serial
    $r = Send-Cdb $dev ([byte[]](0x12, 1, 0x80, 0, 255, 0)) 255
    $len = $r.Data[3]
    $sn = -join ($r.Data[4..(3 + $len)] | ForEach-Object { [char]$_ })
    $want = if ($d.SerialNumber) { $d.SerialNumber.Trim() } else { '' }
    if ($Raw) { "  $tag vpd-80 xfer=$($r.Xfer) $(Hex $r.Data 28)" }
    if ($want) { Write-Result "vpd80/$tag" $(if ($sn.Trim() -eq $want) { 'PASS' } else { 'FAIL' }) "page 80 '$sn'" }
    else { Write-Result "vpd80/$tag" $(if ($r.Ok -and $r.Scsi -eq 0) { 'PASS' } else { 'FAIL' }) "no serial; page 80 '$sn'" }

    # page 83: identifier, collected for the uniqueness check
    $r = Send-Cdb $dev ([byte[]](0x12, 1, 0x83, 0, 255, 0)) 255
    $plen = $r.Data[3]
    $ids[$tag] = Hex ($r.Data[4..(3 + $plen)]) $plen
    if ($Raw) { "  $tag vpd-83 xfer=$($r.Xfer) $(Hex $r.Data 48)" }
    $tail = $r.Data[(4 + $plen)..($r.Data.Length - 1)] | Where-Object { $_ -ne 0xCC }
    Write-Result "vpd83-len/$tag" $(if ($r.Xfer -eq 4 + $plen -and -not $tail) { 'PASS' } else { 'FAIL' }) "page length $plen, xfer $($r.Xfer)"

    # bounded VPD responses
    foreach ($pg in 0x00, 0x80, 0x83, 0xB0, 0xB2) {
        $r = Send-Cdb $dev ([byte[]](0x12, 1, $pg, 0, 8, 0)) 16
        $over = $r.Data[8..15] | Where-Object { $_ -ne 0xCC }
        $st = if ($r.Xfer -le 8 -and -not $over) { 'PASS' } else { 'FAIL' }
        Write-Result ("vpd-bounded/{0}/{1:X2}" -f $tag, $pg) $st "alloc 8: xfer $($r.Xfer)$(if ($over) { ', wrote past the allocation length' })"
    }

    # READ CAPACITY(16)
    $r = Send-Cdb $dev ([byte[]](0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0)) 32
    if ($Raw) { "  $tag rc16 xfer=$($r.Xfer) $(Hex $r.Data 32)" }
    $bs = ([int]$r.Data[8] -shl 24) -bor ([int]$r.Data[9] -shl 16) -bor ([int]$r.Data[10] -shl 8) -bor $r.Data[11]
    $exp = $r.Data[13] -band 0x0F
    $phys = (Get-PhysicalDisk | Where-Object DeviceId -eq "$($d.Number)").PhysicalSectorSize
    $junk = @($r.Data[16..31] | Where-Object { $_ -ne 0 }).Count + $(if (($r.Data[12] -band 0xF0) -ne 0 -or ($r.Data[14] -band 0x3F) -ne 0 -or $r.Data[15] -ne 0) { 1 } else { 0 })
    $ok = $r.Ok -and $r.Scsi -eq 0 -and $r.Xfer -le 32 -and ($bs * [math]::Pow(2, $exp)) -eq $phys -and $junk -eq 0
    Write-Result "rc16/$tag" $(if ($ok) { 'PASS' } else { 'FAIL' }) "block $bs, exponent $exp, Windows physical $phys, lbpme $(($r.Data[14] -shr 7) -band 1), non-zero reserved bytes $junk"
    $lbpme = ($r.Data[14] -shr 7) -band 1

    # Logical Block Provisioning page
    $r = Send-Cdb $dev ([byte[]](0x12, 1, 0xB2, 0, 255, 0)) 255
    if ($Raw) { "  $tag vpd-b2 xfer=$($r.Xfer) $(Hex $r.Data 8)" }
    $lbpu = ($r.Data[5] -shr 7) -band 1; $ptype = $r.Data[6] -band 7
    $ok = $r.Ok -and $r.Scsi -eq 0 -and $lbpu -eq $lbpme -and $ptype -ne 2
    Write-Result "b2/$tag" $(if ($ok) { 'PASS' } else { 'FAIL' }) "LBPU $lbpu (rc16 LBPME $lbpme), provisioning type $ptype (0 unknown, 1 resource, 2 thin)"

    # GET LBA STATUS must be rejected
    $r = Send-Cdb $dev ([byte[]](0x9E, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0)) 32
    $rejected = (-not $r.Ok) -or ($r.Scsi -eq 2 -and $r.Key -eq 5) -or ($r.Scsi -ne 0 -and $r.Xfer -eq 0)
    Write-Result "getlbastatus/$tag" $(if ($rejected) { 'PASS' } else { 'FAIL' }) "ioctl ok $($r.Ok), scsi 0x$('{0:X2}' -f $r.Scsi), sense key $($r.Key), xfer $($r.Xfer)"
}
$dup = $ids.GetEnumerator() | Group-Object Value | Where-Object Count -gt 1
Write-Result vpd83-unique $(if ($dup) { 'FAIL' } else { 'PASS' }) "$($ids.Count) disks$(if ($dup) { '; duplicates: ' + (($dup | ForEach-Object { $_.Group.Name -join '=' }) -join ', ') })"
$wu = Get-VirtioBlkDisk | Group-Object UniqueId | Where-Object Count -gt 1
Write-Result windows-uniqueid $(if ($wu) { 'FAIL' } else { 'PASS' }) 'Get-Disk UniqueId distinct per disk'
