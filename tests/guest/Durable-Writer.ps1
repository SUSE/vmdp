# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Durable-Writer.ps1 [-Dir T:\dur] [-Slots 1500] : runs until stopped (Start-Load.ps1 starts it as a SYSTEM task).
# For i = 0, 1, 2, ...:
#   1. append "<i> -" to <Dir>\manifest.txt (write-through + flush): write i is in flight
#   2. write <Dir>\s<i % Slots>.bin, 1 MiB of data seeded by i, FILE_FLAG_WRITE_THROUGH + FlushFileBuffers
#   3. append "<i> <sha256>": Windows acknowledged write i as durable
# Slots are reused, so the disk space stays at Slots MiB.  Test-Durability.ps1 checks the newest entry of every slot.
param([string]$Dir = 'T:\dur', [int]$Slots = 1500)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Dir | Out-Null
Set-Content "$Dir\slots.txt" $Slots
$m = [IO.File]::Open("$Dir\manifest.txt", 'Append', 'Write', 'Read')
$i = 0; if (Test-Path "$Dir\next.txt") { $i = [int](Get-Content "$Dir\next.txt") }
$sha = [Security.Cryptography.SHA256]::Create()
function Put([string]$s) { $l = [Text.Encoding]::ASCII.GetBytes("$s`r`n"); $m.Write($l, 0, $l.Length); $m.Flush($true) }
while ($true) {
    $b = New-Object byte[] 1MB; (New-Object Random $i).NextBytes($b)
    Put "$i -"
    $f = [IO.FileStream]::new("$Dir\s$($i % $Slots).bin", [IO.FileMode]::Create, [IO.FileAccess]::Write,
                              [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    $f.Write($b, 0, $b.Length); $f.Flush($true); $f.Close()
    Put "$i $([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '')"
    $i++
    if ($i % 50 -eq 0) { Set-Content "$Dir\next.txt" $i }
}
