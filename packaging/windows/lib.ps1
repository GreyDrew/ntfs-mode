# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Shared helpers for the Windows packaging scripts. Dot-source it; do not run it directly.

$Here  = $PSScriptRoot
$Root  = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Build = Join-Path $Root '.build\windows'
$Dist  = Join-Path $Root 'dist'

function Get-ViewerVersion {
    $init = Get-Content (Join-Path $Root 'viewer\src\ntfs_mode_viewer\__init__.py') -Raw
    if ($init -match '__version__\s*=\s*"(\d+\.\d+\.\d+)"') { return $Matches[1] }
    throw 'Could not read a three-part __version__ (such as 1.0.0) from viewer\src\ntfs_mode_viewer\__init__.py'
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$What = $Exe
    )
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

# Finds a Windows SDK tool such as makeappx.exe, newest SDK first, then PATH.
function Find-SdkTool {
    param([Parameter(Mandatory)][string]$Name)
    $found = $null
    $bin = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $bin) {
        $found = Get-ChildItem $bin -Directory |
            Where-Object { $_.Name -match '^10\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending |
            ForEach-Object { Join-Path $_.FullName "x64\$Name" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
    }
    if (-not $found) {
        $cmd = Get-Command $Name -ErrorAction SilentlyContinue
        if ($cmd) { $found = $cmd.Source }
    }
    if (-not $found) {
        throw "$Name not found. Install the Windows 10/11 SDK (Visual Studio Installer, Individual components, Windows SDK) and run again."
    }
    return $found
}

function Test-Placeholder {
    param([string]$Value)
    return ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '^(REPLACE|REFERENCE)')
}

# Reads packaging\windows\store.json. With -Strict the four identity values must be filled in.
function Get-StoreConfig {
    param([switch]$Strict)
    $path = Join-Path $Here 'store.json'
    if (-not (Test-Path $path)) { throw "Missing $path" }
    $cfg = Get-Content $path -Raw | ConvertFrom-Json
    if ($Strict) {
        $missing = @('IdentityName', 'Publisher', 'PublisherDisplayName', 'DisplayName') |
            Where-Object { Test-Placeholder $cfg.$_ }
        if ($missing) {
            throw ("packaging\windows\store.json still has placeholders for: " + ($missing -join ', ') +
                   ". Copy them from Partner Center (Product management, Product identity).")
        }
        if ($cfg.Publisher -notmatch '^CN=') { throw "Publisher must start with CN= (copy it exactly from Partner Center)." }
        if ($cfg.IdentityName -notmatch '^[A-Za-z0-9][-.A-Za-z0-9]{2,49}$') { throw "IdentityName '$($cfg.IdentityName)' is not a valid package identity name." }
    }
    return $cfg
}

# Replaces @TOKEN@ in a template with XML-escaped values.
function Expand-Template {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][hashtable]$Values)
    $text = [System.IO.File]::ReadAllText($Path)
    foreach ($key in $Values.Keys) {
        $text = $text.Replace("@$key@", [System.Security.SecurityElement]::Escape([string]$Values[$key]))
    }
    if ($text -match '@[A-Z_]+@') { throw "Unfilled token $($Matches[0]) in $Path" }
    return $text
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

function Get-DefaultPython {
    $venv = Join-Path $Root 'viewer\.venv\Scripts\python.exe'
    if (Test-Path $venv) { return $venv }
    return 'python'
}

# Freezes the viewer (and bundles the command-line tool) into $FreezeDir.
function Invoke-Freeze {
    param([string]$Python, [string]$FreezeDir)
    if (-not (Test-Path (Join-Path $Root 'target\release\ntfs-mode.exe'))) {
        throw 'target\release\ntfs-mode.exe is missing. Build it first: cargo build --release --features image'
    }
    if (Test-Path $FreezeDir) { Remove-Item $FreezeDir -Recurse -Force }
    Push-Location $Root
    try {
        Invoke-Native $Python @('viewer\setup_cxfreeze.py', 'build_exe', '--build-exe', $FreezeDir) 'cx_Freeze build_exe'
    } finally { Pop-Location }
    if (-not (Test-Path (Join-Path $FreezeDir 'ntfs-mode-viewer.exe'))) { throw "The freeze produced no ntfs-mode-viewer.exe in $FreezeDir" }
}
