#requires -Version 5.1
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
<#
.SYNOPSIS
  Freezes the viewer once, then builds the Windows packages from that one folder.

.PARAMETER Targets
  Any of: Msi, MsixTest, MsixStore. Default: Msi, MsixTest.

.PARAMETER Python
  The Python that has cx_Freeze, PySide6 and the engine bridge. Default: viewer\.venv, else python.

.PARAMETER SkipFreeze
  Reuse the folder from the last run.

.EXAMPLE
  .\packaging\windows\build-windows.ps1
  .\packaging\windows\build-windows.ps1 -Targets Msi,MsixTest,MsixStore
#>
[CmdletBinding()]
param(
    [ValidateSet('Msi', 'MsixTest', 'MsixStore')][string[]]$Targets = @('Msi', 'MsixTest'),
    [string]$Python,
    [switch]$SkipFreeze
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib.ps1')

try {
    if (-not $Python) { $Python = Get-DefaultPython }
    $freeze = Join-Path $Build 'freeze'

    if ($SkipFreeze) {
        Write-Host "`n==> Reusing $freeze" -ForegroundColor Cyan
    } else {
        Write-Host "`n==> Freezing the viewer" -ForegroundColor Cyan
        Invoke-Freeze -Python $Python -FreezeDir $freeze
    }

    if ($Targets -contains 'Msi') {
        Write-Host "`n==> MSI" -ForegroundColor Cyan
        & (Join-Path $Here 'build-msi.ps1') -FreezeDir $freeze
    }
    if ($Targets -contains 'MsixTest') {
        Write-Host "`n==> MSIX (test)" -ForegroundColor Cyan
        & (Join-Path $Here 'build-msix.ps1') -Mode Test -FreezeDir $freeze
    }
    if ($Targets -contains 'MsixStore') {
        Write-Host "`n==> MSIX (Store)" -ForegroundColor Cyan
        & (Join-Path $Here 'build-msix.ps1') -Mode Store -FreezeDir $freeze
    }

    Write-Host "`nDone. Packages are in $Dist" -ForegroundColor Green
}
catch {
    Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
