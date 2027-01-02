# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Get-DiskSize.ps1 -Serial <s> [-Rescan] : size in bytes Windows reports for the disk (Get-Disk), without sending
# I/O to it.  The host runners use it before/after an online resize; -Rescan forces a storage rescan first.
param([Parameter(Mandatory)][string]$Serial, [switch]$Rescan)
if ($Rescan) { Update-HostStorageCache; Start-Sleep 3 }
(Get-Disk | Where-Object { $_.SerialNumber -and $_.SerialNumber.Trim() -eq $Serial } | Select-Object -First 1).Size
