#requires -Version 5.1
#requires -RunAsAdministrator
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
<#
.SYNOPSIS
  Trusts (or removes) the self-signed certificate that build-msix.ps1 -Mode Test creates,
  so the test MSIX can be installed with Add-AppxPackage. Run in an elevated PowerShell.

.EXAMPLE
  .\packaging\windows\trust-test-cert.ps1
  .\packaging\windows\trust-test-cert.ps1 -Remove
#>
[CmdletBinding()]
param([switch]$Remove)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib.ps1')

if ($Remove) {
    Get-AppxPackage NtfsModeViewer.Test | Remove-AppxPackage
    Get-ChildItem Cert:\LocalMachine\TrustedPeople |
        Where-Object { $_.Subject -eq 'CN=ntfs-mode test' } | Remove-Item
    Write-Host 'Removed the test package and its certificate.' -ForegroundColor Green
    return
}

$cer = Join-Path $Build 'test-cert.cer'
if (-not (Test-Path $cer)) { throw "No test certificate yet. Run build-msix.ps1 -Mode Test first." }
Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
Write-Host 'Test certificate trusted. You can now run Add-AppxPackage on the test MSIX.' -ForegroundColor Green
