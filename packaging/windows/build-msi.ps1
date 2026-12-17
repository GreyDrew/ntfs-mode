#requires -Version 5.1
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
<#
.SYNOPSIS
  Builds the branded MSI with WiX from the frozen viewer.

.DESCRIPTION
  Needs the .NET SDK and the WiX command-line tool, version pinned below:
    dotnet tool install --global wix --version 5.0.2
  Check the license terms of the WiX version you use before relying on it commercially.

.EXAMPLE
  .\packaging\windows\build-msi.ps1
#>
[CmdletBinding()]
param(
    [string]$FreezeDir,
    [string]$OutDir,
    [string]$WixVersion = '5.0.2'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib.ps1')

if (-not $FreezeDir) { $FreezeDir = Join-Path $Build 'freeze' }
if (-not $OutDir)    { $OutDir = $Dist }
if (-not (Test-Path (Join-Path $FreezeDir 'ntfs-mode-viewer.exe'))) {
    throw "No frozen viewer in $FreezeDir. Run build-windows.ps1 (or freeze first)."
}
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    throw "WiX is not installed. Install the .NET SDK, then run: dotnet tool install --global wix --version $WixVersion"
}
$installed = (& wix extension list -g | Out-String)
if ($installed -notmatch 'WixToolset\.UI\.wixext') {
    Invoke-Native 'wix' @('extension', 'add', '-g', "WixToolset.UI.wixext/$WixVersion") 'wix extension add'
}

$version = Get-ViewerVersion
$cfg = Get-StoreConfig
$manufacturer = if (Test-Placeholder $cfg.PublisherDisplayName) { 'Midg.Inc Forensics' } else { $cfg.PublisherDisplayName }

# The wizard's license page needs RTF; make it from LICENSE.
New-Item -ItemType Directory -Force $Build | Out-Null
$licenseText = (Get-Content (Join-Path $Root 'LICENSE') -Raw).Replace('\', '\\').Replace('{', '\{').Replace('}', '\}')
$licenseText = $licenseText -replace "`r?`n", "\par`r`n"
$rtfPath = Join-Path $Build 'license.rtf'
[System.IO.File]::WriteAllText($rtfPath, "{\rtf1\ansi\deff0{\fonttbl{\f0\fnil Segoe UI;}}\fs18 $licenseText}", [System.Text.Encoding]::ASCII)

New-Item -ItemType Directory -Force $OutDir | Out-Null
$msi = Join-Path $OutDir "ntfs-mode-$version-win64.msi"
$wixArgs = @(
    'build', '-arch', 'x64',
    '-ext', 'WixToolset.UI.wixext',
    '-d', "Version=$version",
    '-d', "Manufacturer=$manufacturer",
    '-d', "FreezeDir=$FreezeDir",
    '-d', "IconFile=$(Join-Path $Root 'viewer\assets\icon.ico')",
    '-d', "LicenseRtf=$rtfPath",
    '-d', "BannerBmp=$(Join-Path $Here 'assets\wix\banner.bmp')",
    '-d', "DialogBmp=$(Join-Path $Here 'assets\wix\dialog.bmp')",
    '-o', $msi,
    (Join-Path $Here 'wix\Package.wxs')
)
Invoke-Native 'wix' $wixArgs 'wix build'

Write-Host "`nBuilt: $msi" -ForegroundColor Green
Write-Host "Install with:  msiexec /i `"$msi`" /l*v install.log"
