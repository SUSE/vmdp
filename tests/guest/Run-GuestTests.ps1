# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Run-GuestTests.ps1 [-Tests a,b,...] [-QueueFullSeconds 120] : run the functional (non-disruptive) guest tests
# and print a summary.  Tests whose disk is missing are skipped.  Exit code = number of failed checks.
#   scsi        Test-ScsiCommands.ps1   VPD pages, READ CAPACITY(16), provisioning page, GET LBA STATUS
#   wce         Test-WriteCache.ps1     write cache setting (CONFIG_WCE) via MODE SENSE / MODE SELECT
#   trim        Test-Trim.ps1           UNMAP via ReTrim
#   fua         Test-FuaError.ps1       failed write-through write is reported (needs the 'errdisk')
#   queuefull   Test-QueueFull.ps1      full virtqueue with write-through, flush and UNMAP on the same disk
#   integrity   Test-Integrity.ps1      parallel 1 GiB copies under load, SHA-256 check (wipes 'data')
#   busreset    Test-BusReset.ps1       bus resets under load (wipes 'data')
param([string]$Tests = 'scsi,wce,trim,fua,queuefull,integrity,busreset', [int]$QueueFullSeconds = 120)
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force
$map = [ordered]@{
    scsi = { & "$PSScriptRoot\Test-ScsiCommands.ps1" }
    wce = { & "$PSScriptRoot\Test-WriteCache.ps1" }
    trim = { & "$PSScriptRoot\Test-Trim.ps1" }
    fua = { & "$PSScriptRoot\Test-FuaError.ps1" }
    queuefull = { & "$PSScriptRoot\Test-QueueFull.ps1" -Seconds $QueueFullSeconds }
    integrity = { & "$PSScriptRoot\Test-Integrity.ps1" }
    busreset = { & "$PSScriptRoot\Test-BusReset.ps1" }
}
"VMDP guest tests on $env:COMPUTERNAME, $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
"drivers: $(Get-PvDriverInfo)"
$all = @()
foreach ($t in $Tests -split ',') {
    "== $t"
    $o = try { & $map[$t] 2>&1 | ForEach-Object { "$_" } }
         catch { "RESULT $t FAIL script error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
    $o
    $all += $o | Where-Object { $_ -like 'RESULT *' }
}
$fail = @($all | Where-Object { $_ -match '^RESULT \S+ FAIL' })
"== summary: $(@($all | Where-Object { $_ -match ' PASS' }).Count) pass, $($fail.Count) fail, $(@($all | Where-Object { $_ -match ' SKIP' }).Count) skip"
$fail
exit $fail.Count
