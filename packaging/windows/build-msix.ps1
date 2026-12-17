#requires -Version 5.1
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
<#
.SYNOPSIS
  Builds the MSIX package from the frozen viewer.

.PARAMETER Mode
  Test   Local sideload test: a throwaway identity, signed with a self-signed certificate.
  Store  Microsoft Store: your real identity from store.json, left unsigned (the Store signs it).

.PARAMETER FreezeDir
  The frozen viewer folder. Default: .build\windows\freeze (made by build-windows.ps1).

.EXAMPLE
  .\packaging\windows\build-msix.ps1 -Mode Test
  .\packaging\windows\build-msix.ps1 -Mode Store
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Test', 'Store')][string]$Mode,
    [string]$FreezeDir,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib.ps1')

if (-not $FreezeDir) { $FreezeDir = Join-Path $Build 'freeze' }
if (-not $OutDir)    { $OutDir = $Dist }
if (-not (Test-Path (Join-Path $FreezeDir 'ntfs-mode-viewer.exe'))) {
    throw "No frozen viewer in $FreezeDir. Run build-windows.ps1 (or freeze first)."
}

$version     = Get-ViewerVersion
$msixVersion = "$version.0"      # four parts; the Store needs the last one to be 0

if ($Mode -eq 'Store') {
    $cfg = Get-StoreConfig -Strict
    $identity = @{
        IDENTITY_NAME          = $cfg.IdentityName
        PUBLISHER              = $cfg.Publisher
        PUBLISHER_DISPLAY_NAME = $cfg.PublisherDisplayName
        DISPLAY_NAME           = $cfg.DisplayName
    }
} else {
    $cfg = Get-StoreConfig
    $identity = @{
        IDENTITY_NAME          = 'NtfsModeViewer.Test'
        PUBLISHER              = 'CN=ntfs-mode test'
        PUBLISHER_DISPLAY_NAME = 'ntfs-mode test'
        DISPLAY_NAME           = "$($cfg.DisplayName) (test)"
    }
}
$description = if ($cfg.Description) { $cfg.Description } else { 'NTFS forensic triage for disk images and extracted artifacts' }

# ---- Layout: the frozen app, the images, the manifest, and the Store marker.
$layout = Join-Path $Build "msix-layout-$($Mode.ToLower())"
if (Test-Path $layout) { Remove-Item $layout -Recurse -Force }
Copy-Item $FreezeDir $layout -Recurse
Copy-Item (Join-Path $Here 'assets\msix') (Join-Path $layout 'Assets') -Recurse
New-Item -ItemType Directory -Force (Join-Path $layout 'resources') | Out-Null
# The viewer checks for this file to leave out Check for Updates (the Store handles updates).
Set-Content -Path (Join-Path $layout 'resources\store_build') -Value 'Microsoft Store build' -Encoding Ascii

$values = $identity + @{ VERSION = $msixVersion; DESCRIPTION = $description }
$manifest = Expand-Template (Join-Path $Here 'AppxManifest.xml.in') $values
Write-Utf8NoBom (Join-Path $layout 'AppxManifest.xml') $manifest

# ---- Pack.
$makeappx = Find-SdkTool 'makeappx.exe'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$msix = Join-Path $OutDir "ntfs-mode-viewer-$version-x64-$($Mode.ToLower()).msix"
Invoke-Native $makeappx @('pack', '/d', $layout, '/p', $msix, '/o') 'makeappx pack'

# ---- Test mode: sign with a self-signed certificate whose subject equals the publisher.
if ($Mode -eq 'Test') {
    $signtool = Find-SdkTool 'signtool.exe'
    $pfx = Join-Path $Build 'test-cert.pfx'
    $cer = Join-Path $Build 'test-cert.cer'
    $password = 'ntfs-mode-test'          # a throwaway certificate, only trusted on this machine
    if (-not (Test-Path $pfx)) {
        $cert = New-SelfSignedCertificate -Type Custom -Subject $identity.PUBLISHER `
            -KeyUsage DigitalSignature -FriendlyName 'ntfs-mode viewer test' `
            -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(2) `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
        $secure = ConvertTo-SecureString $password -AsPlainText -Force
        Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $secure | Out-Null
        Export-Certificate -Cert $cert -FilePath $cer | Out-Null
    }
    Invoke-Native $signtool @('sign', '/fd', 'SHA256', '/f', $pfx, '/p', $password, $msix) 'signtool sign'

    Write-Host "`nBuilt and signed: $msix" -ForegroundColor Green
    Write-Host 'To install it for testing:'
    Write-Host '  1. In an elevated PowerShell:   .\packaging\windows\trust-test-cert.ps1'
    Write-Host "  2. Then, in any PowerShell:     Add-AppxPackage '$msix'"
    Write-Host '  Remove it again with:           Get-AppxPackage NtfsModeViewer.Test | Remove-AppxPackage'
} else {
    Write-Host "`nBuilt (unsigned, as the Store expects): $msix" -ForegroundColor Green
    Write-Host 'Upload this file in Partner Center: the product, then Packages. The Store signs it.'
}
