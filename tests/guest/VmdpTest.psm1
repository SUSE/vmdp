# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Shared helpers for the VMDP guest tests.  Import with:
#   Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
#
# Conventions
# - Disks are found by their virtio serial number (see tests/README.md for the standard disk set).
# - Every test prints "RESULT <test> PASS|FAIL|SKIP <detail>" lines; the runners grep for them.
# - Native calls (CreateFile, DeviceIoControl) are in the [VmdpIo] class below.

Set-StrictMode -Version 2

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VmdpIo {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FlushFileBuffers(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetFilePointerEx(IntPtr h, long distance, IntPtr newPos, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteFile(IntPtr h, IntPtr buf, uint n, out uint written, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int returned, IntPtr overlapped);

    public static readonly IntPtr Invalid = new IntPtr(-1);

    public static IntPtr Open(string dev, uint flags) {
        // GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING
        return CreateFile(dev, 0xC0000000u, 3u, IntPtr.Zero, 3u, flags, IntPtr.Zero);
    }

    // One 4 KiB unbuffered write at offset, optionally FILE_FLAG_WRITE_THROUGH (sent as a FUA write).
    public static string Write4K(string dev, long offset, bool writeThrough, byte fill) {
        uint flags = 0x20000000u | (writeThrough ? 0x80000000u : 0u);
        IntPtr h = Open(dev, flags);
        if (h == Invalid) return "CreateFile error " + Marshal.GetLastWin32Error();
        IntPtr buf = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000u, 4u);
        for (int i = 0; i < 4096; i++) Marshal.WriteByte(buf, i, fill);
        SetFilePointerEx(h, offset, IntPtr.Zero, 0);
        uint w;
        bool ok = WriteFile(h, buf, 4096, out w, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        return ok ? "OK" : "error " + err;
    }

    // FlushFileBuffers on a disk = SCSI SYNCHRONIZE CACHE.  Loops for the given seconds.
    public static long[] FlushLoop(string dev, int seconds) {
        IntPtr h = Open(dev, 0u);
        long ok = 0, bad = 0, lastErr = 0;
        DateTime end = DateTime.Now.AddSeconds(seconds);
        do {
            if (FlushFileBuffers(h)) ok++; else { bad++; lastErr = Marshal.GetLastWin32Error(); }
        } while (DateTime.Now < end);
        CloseHandle(h);
        return new long[] { ok, bad, lastErr };
    }
}
'@

function Write-Result {
    param([Parameter(Mandatory)][string]$Test,
          [Parameter(Mandatory)][ValidateSet('PASS', 'FAIL', 'SKIP')][string]$Status,
          [string]$Detail = '')
    "RESULT $Test $Status $Detail"
}

function Get-TestDisk {
    # The disk with the given virtio serial number, or $null.
    param([Parameter(Mandatory)][string]$Serial)
    $d = Get-Disk | Where-Object { $_.SerialNumber -and $_.SerialNumber.Trim() -eq $Serial } | Select-Object -First 1
    if ($d) {
        if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
        if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
    }
    $d
}

function Get-VirtioBlkDisk {
    # All disks driven by pvvxblk (virtio-blk, PCI 1AF4:1001 or 1AF4:1042).
    Get-Disk | Where-Object { $_.FriendlyName -like '*VirtIo Block*' } | Sort-Object Number
}

function Get-DevicePath { param([Parameter(Mandatory)]$Disk) "\\.\PhysicalDrive$($Disk.Number)" }

function Get-PvDriverInfo {
    # Version of the loaded pvvxblk / pvvxscsi drivers and whether Driver Verifier watches them.
    $out = @()
    foreach ($svc in 'pvvxblk', 'pvvxscsi') {
        $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        $path = Join-Path $env:SystemRoot ($k.ImagePath -replace '^\\SystemRoot\\', '')
        if (-not (Test-Path $path)) { $path = Join-Path $env:SystemRoot $k.ImagePath }
        $ver = if (Test-Path $path) { (Get-Item $path).VersionInfo.FileVersion } else { '?' }
        $hash = if (Test-Path $path) { (Get-FileHash $path).Hash.Substring(0, 12).ToLower() } else { '?' }
        $out += "$svc $ver sha256:$hash"
    }
    $vf = (verifier /querysettings) -join ' '
    $out += 'verifier: ' + ($(if ($vf -match 'pvvx') { 'on for pvvx drivers' } else { 'off' }))
    $out -join '; '
}

function Get-StorageEvents {
    # Warnings and errors from the storage stack in the System log since $Since.
    # storport/pvvx 129 = reset issued, 153 = request retried, disk 7/51/157, Ntfs 55/98/140.
    # 'disk' events name the disk ("... for Disk 3 ..."); only those for disks on a VMDP driver count, so a
    # retry on e.g. the SATA cloud-init disk is not blamed on pvvxblk/pvvxscsi.
    param([Parameter(Mandatory)][datetime]$Since)
    $pv = @(Get-Disk | Where-Object { $_.FriendlyName -like 'SUSE*' -or $_.FriendlyName -like '*VirtIo*' } | ForEach-Object Number)
    $boot = @(Get-Disk | Where-Object IsBoot | ForEach-Object Number)
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $Since; Level = 1, 2, 3 } -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match '^(disk|Ntfs|Microsoft-Windows-Ntfs|storport|Microsoft-Windows-StorPort|pvvxblk|pvvxscsi|volmgr|partmgr)$' } |
        Where-Object {
            if ($_.ProviderName -ne 'disk' -or $_.Message -notmatch 'Disk (\d+)') { return $true }
            $n = [int]$Matches[1]; ($pv -contains $n) -or ($boot -contains $n)
        }
}

function Format-Event {
    param([Parameter(ValueFromPipeline)]$E)
    process {
        $m = ($E.Message -replace '\s+', ' ')
        "  $($E.TimeCreated.ToString('s')) $($E.ProviderName) $($E.Id): $($m.Substring(0, [Math]::Min(160, $m.Length)))"
    }
}

function Get-BugcheckCount {
    param([Parameter(Mandatory)][datetime]$Since)
    @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; StartTime = $Since } -ErrorAction SilentlyContinue).Count
}

function Test-VolumeClean {
    # chkdsk /scan (online, read-only); $true when no problems were found.
    param([Parameter(Mandatory)][string]$Letter)
    $o = chkdsk "${Letter}:" /scan 2>&1
    [bool]($o | Select-String 'found no problems')
}

function Initialize-TestVolume {
    # GPT + NTFS (4 KiB clusters) with the given drive letter on a RAW test disk; reuse an existing partition.
    param([Parameter(Mandatory)]$Disk, [string]$Letter = 'T', [switch]$Reformat)
    if ($Disk.PartitionStyle -eq 'RAW') {
        Initialize-Disk -Number $Disk.Number -PartitionStyle GPT | Out-Null
        New-Partition -DiskNumber $Disk.Number -UseMaximumSize -DriveLetter $Letter | Out-Null
        Format-Volume -DriveLetter $Letter -FileSystem NTFS -AllocationUnitSize 4096 -Confirm:$false | Out-Null
    } else {
        $p = Get-Partition -DiskNumber $Disk.Number | Where-Object Type -eq 'Basic' | Select-Object -First 1
        if ($p -and $p.DriveLetter -ne $Letter) { $p | Set-Partition -NewDriveLetter $Letter }
        if ($Reformat) { Format-Volume -DriveLetter $Letter -FileSystem NTFS -AllocationUnitSize 4096 -Confirm:$false -Force | Out-Null }
    }
}

function Get-DiskSpd {
    # Path of diskspd.exe (installed by Setup-Guest.ps1).
    $p = Join-Path $PSScriptRoot 'bin\diskspd.exe'
    if (-not (Test-Path $p)) { throw "diskspd.exe not found at $p; run Setup-Guest.ps1" }
    $p
}

Export-ModuleMember -Function *
