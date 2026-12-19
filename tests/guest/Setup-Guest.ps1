# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# Setup-Guest.ps1 : one-time preparation of a Windows test guest (run as Administrator).
#   -Verifier     enable Driver Verifier (standard flags) for pvvxblk.sys and pvvxscsi.sys (needs a reboot)
#   -TestSigning  allow test-signed drivers (bcdedit testsigning on; needs a reboot, Secure Boot off)
#   -Cert <file>  trust the certificate the test drivers are signed with (Root + TrustedPublisher)
#   -SshKey <file> install OpenSSH Server and authorize this public key for Administrator (for the host runners)
# Always: download DiskSpd into .\bin, bring offline test disks online, print the driver versions.
param([switch]$Verifier, [switch]$TestSigning, [string]$Cert, [string]$SshKey)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot VmdpTest.psm1) -Force

$bin = Join-Path $PSScriptRoot bin
New-Item -ItemType Directory -Force $bin | Out-Null
if (-not (Test-Path "$bin\diskspd.exe")) {
    $zip = Join-Path $env:TEMP diskspd.zip
    curl.exe -sfLo $zip https://github.com/microsoft/diskspd/releases/latest/download/DiskSpd.zip
    Expand-Archive $zip (Join-Path $env:TEMP diskspd) -Force
    Copy-Item (Join-Path $env:TEMP 'diskspd\amd64\diskspd.exe') $bin
}
"diskspd: $((Get-Item "$bin\diskspd.exe").VersionInfo.FileVersion)"

Get-Disk | Where-Object IsOffline | Set-Disk -IsOffline $false
Get-Disk | Where-Object IsReadOnly | Set-Disk -IsReadOnly $false

if ($Cert) {
    Import-Certificate -FilePath $Cert -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $Cert -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
    "trusted test certificate $Cert"
}
if ($TestSigning) { bcdedit /set testsigning on | Out-Null; 'testsigning on (reboot needed)' }
if ($Verifier) { verifier /standard /driver pvvxblk.sys pvvxscsi.sys | Out-Null; 'Driver Verifier set for pvvxblk.sys pvvxscsi.sys (reboot needed)' }

if ($SshKey) {
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null }
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
    New-Item -ItemType Directory -Force (Split-Path $ak) | Out-Null
    Copy-Item $SshKey $ak -Force
    icacls $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
    New-ItemProperty -Path HKLM:\SOFTWARE\OpenSSH -Name DefaultShell -PropertyType String -Force `
        -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' | Out-Null
    Set-Service sshd -StartupType Automatic; Start-Service sshd
    New-NetFirewallRule -Name vmdp-tests-sshd -DisplayName 'sshd (VMDP tests)' -Protocol TCP -LocalPort 22 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    'sshd running, key installed for Administrator'
}

Get-PvDriverInfo
Get-Disk | Sort-Object Number | Format-Table Number, FriendlyName, SerialNumber, Size, LogicalSectorSize, PhysicalSectorSize -AutoSize | Out-String -Width 200
