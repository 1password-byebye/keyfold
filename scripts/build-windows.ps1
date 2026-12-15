<#
.SYNOPSIS
    Build Keyfold for Windows with the browser extension, Native Messaging host,
    and `kf.exe` CLI embedded. Only keyfold-windows.exe is required for normal use.

.EXAMPLE
    .\scripts\build-windows.ps1
#>

[CmdletBinding()]
param(
    [switch]$Offline,
    [string]$OutputExeName = "keyfold-windows.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CoreDir = Join-Path $RepoRoot "core"
$WinDir = Join-Path $RepoRoot "apps\windows"
$OutDir = Join-Path $RepoRoot "dist\windows"

$CargoArgs = @("--release", "--locked")
if ($Offline) {
    $CargoArgs += "--offline"
}

Write-Host "==> [1/3] Building keyfold-native-host.exe and kf.exe (release)..." -ForegroundColor Cyan
Push-Location $CoreDir
try {
    cargo build @CargoArgs -p keyfold-native-host --bin keyfold-native-host
    if ($LASTEXITCODE -ne 0) { throw "keyfold-native-host build failed" }

    cargo build @CargoArgs -p keyfold-cli --bin kf
    if ($LASTEXITCODE -ne 0) { throw "kf CLI build failed" }
} finally {
    Pop-Location
}

$NativeHostBin = Join-Path $CoreDir "target\release\keyfold-native-host.exe"
$CliBin = Join-Path $CoreDir "target\release\kf.exe"
if (-not (Test-Path $NativeHostBin)) { throw "Missing native host binary: $NativeHostBin" }
if (-not (Test-Path $CliBin)) { throw "Missing kf CLI binary: $CliBin" }

Write-Host "==> [2/3] Building keyfold-windows.exe (release) with embedded extension, native host & kf CLI..." -ForegroundColor Cyan
$PreviousBundledHost = $env:KEYFOLD_BUNDLED_HOST
$PreviousBundledCli = $env:KEYFOLD_BUNDLED_CLI
Push-Location $WinDir
try {
    $env:KEYFOLD_BUNDLED_HOST = $NativeHostBin
    $env:KEYFOLD_BUNDLED_CLI = $CliBin
    cargo build @CargoArgs
    if ($LASTEXITCODE -ne 0) { throw "keyfold-windows build failed" }
} finally {
    $env:KEYFOLD_BUNDLED_HOST = $PreviousBundledHost
    $env:KEYFOLD_BUNDLED_CLI = $PreviousBundledCli
    Pop-Location
}

Write-Host "==> [3/3] Packaging dist\windows\..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$BuiltExe = Join-Path $WinDir "target\release\keyfold-windows.exe"
if (-not (Test-Path $BuiltExe)) { throw "Missing Windows executable: $BuiltExe" }

$TargetExe = Join-Path $OutDir $OutputExeName
Copy-Item -Path $BuiltExe -Destination $TargetExe -Force
if ($OutputExeName -ne "keyfold-windows.exe") {
    Copy-Item -Path $BuiltExe -Destination (Join-Path $OutDir "keyfold-windows.exe") -Force
}
Copy-Item -Path $CliBin -Destination (Join-Path $OutDir "kf.exe") -Force
Copy-Item -Path $NativeHostBin -Destination (Join-Path $OutDir "keyfold-native-host.exe") -Force
Copy-Item -Path (Join-Path $RepoRoot "scripts\install-chrome-native-host.ps1") -Destination (Join-Path $OutDir "install-chrome-native-host.ps1") -Force

$ExeSize = (Get-Item $TargetExe).Length
Write-Host ""
Write-Host "✓ Keyfold for Windows bundle ready at: $TargetExe ($([math]::Round($ExeSize / 1MB, 2)) MB)" -ForegroundColor Green
Write-Host "  - $OutputExeName (standalone, embeds browser extension, native host & kf.exe CLI)"
Write-Host "  - kf.exe / keyfold-native-host.exe / install-chrome-native-host.ps1 also copied for local development"
