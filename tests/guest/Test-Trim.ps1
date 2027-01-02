# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Test-Trim.ps1 [-Serial trim] : discard (UNMAP) on NTFS.  Write 512 MiB, delete it, run Optimize-Volume -ReTrim.
# PASS = ReTrim completes with no Defrag error event.  Needs a host disk that offers discard
# (QEMU discard=unmap; KubeVirt/Harvester volumes that support it).  Without discard Windows does not send UNMAP
# and the result is SKIP.  Also prints the provisioning type Windows derived from the B2 page.
param([string]$Serial = 'trim')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$d = Get-TestDisk $Serial
if (-not $d) { Write-Result trim SKIP "no disk with serial '$Serial'"; return }
Initialize-TestVolume $d T
$d = Get-Disk -Number $d.Number
"disk $($d.Number): Get-Disk ProvisioningType $($d.ProvisioningType); DisableDeleteNotify: $((fsutil behavior query DisableDeleteNotify) -join ' | ')"
$buf = New-Object byte[] (4MB); (New-Object Random 42).NextBytes($buf)
$fs = [IO.File]::Open('T:\fill.bin', 'Create', 'Write', 'None')
for ($i = 0; $i -lt 128; $i++) { $fs.Write($buf, 0, $buf.Length) }
$fs.Flush($true); $fs.Close()
Remove-Item T:\fill.bin
$t0 = Get-Date
try {
    $v = Optimize-Volume -DriveLetter T -ReTrim -Verbose -ErrorAction Stop 4>&1 | Out-String
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Defrag'; StartTime = $t0; Level = 2, 3 } -ErrorAction SilentlyContinue)
    $line = ($v -split "`n" | Select-String 'trimmed|Trim' | Select-Object -First 1) -replace '\s+', ' '
    Write-Result trim $(if (-not $ev) { 'PASS' } else { 'FAIL' }) "ReTrim completed $line$(if ($ev) { '; Defrag event ' + $ev[0].Id })"
} catch {
    if ($_.Exception.Message -match 'not supported|0x8900002D') { Write-Result trim SKIP "volume does not support trim: $($_.Exception.Message)" }
    else { Write-Result trim FAIL "ReTrim failed: $($_.Exception.Message)" }
}
