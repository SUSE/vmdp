# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Install-TestDriver.ps1 -Sys <path\pvvxblk.sys> [-Service pvvxblk] [-Restore] [-Reboot]
# Replace the driver binary the service loads (in the DriverStore) with a test build, keeping the
# original as <name>.orig.sys next to this script.  -Restore puts the original back.
# The new binary is used after a reboot.  Do not use this for the driver of the boot disk unless you
# can recover the guest (keep the boot disk on another controller, see tests/README.md).
param([string]$Sys, [string]$Service = 'pvvxblk', [switch]$Restore, [switch]$Reboot)
$ErrorActionPreference = 'Stop'
$img = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service").ImagePath
$path = Join-Path $env:SystemRoot ($img -replace '^\\SystemRoot\\', '')
if (-not (Test-Path $path)) { $path = Join-Path $env:SystemRoot $img }
$orig = Join-Path $PSScriptRoot "bin\$Service.orig.sys"
New-Item -ItemType Directory -Force (Split-Path $orig) | Out-Null
if (-not (Test-Path $orig)) { Copy-Item $path $orig }
$src = if ($Restore) { $orig } else { $Sys }
if (-not $src -or -not (Test-Path $src)) { throw 'give -Sys <driver.sys> or -Restore' }
takeown /f $path | Out-Null
icacls $path /grant Administrators:F | Out-Null
# The file can be briefly locked (e.g. by an antivirus scan right after it was read): retry.
for ($i = 1; ; $i++) {
    try { Copy-Item $src $path -Force -ErrorAction Stop; break }
    catch { if ($i -ge 10) { throw }; Start-Sleep 3 }
}
"${Service}: $src -> $path (sha256 $((Get-FileHash $path).Hash.Substring(0, 12).ToLower()))"
if ($Reboot) { Restart-Computer -Force }
