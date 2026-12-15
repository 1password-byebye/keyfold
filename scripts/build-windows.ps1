<#
.SYNOPSIS
    Build Keyfold for Windows with the browser extension, Native Messaging host,
    and `kf.exe` CLI embedded. Only keyfold-windows.exe is required for normal use.

.EXAMPLE
    .\scripts\build-windows.ps1
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CoreDir = Join-Path $RepoRoot "core"
$WinDir = Join-Path $RepoRoot "apps\windows"
$OutDir = Join-Path $RepoRoot "dist\windows"

Write-Host "==> [1/3] Building keyfold-native-host.exe and kf.exe (release)..." -ForegroundColor Cyan
Push-Location $CoreDir
try {
    cargo build --release -p keyfold-native-host -p keyfold-cli --bin kf
    if ($LASTEXITCODE -ne 0) { throw "keyfold-native-host / kf CLI build failed" }
} finally {
    Pop-Location
}

Write-Host "==> [2/3] Building keyfold-windows.exe (release) with embedded host & kf CLI..." -ForegroundColor Cyan
$PreviousBundledHost = $env:KEYFOLD_BUNDLED_HOST
$PreviousBundledCli = $env:KEYFOLD_BUNDLED_CLI
Push-Location $WinDir
try {
    $env:KEYFOLD_BUNDLED_HOST = Join-Path $CoreDir "target\release\keyfold-native-host.exe"
    $env:KEYFOLD_BUNDLED_CLI = Join-Path $CoreDir "target\release\kf.exe"
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "keyfold-windows build failed" }
} finally {
    $env:KEYFOLD_BUNDLED_HOST = $PreviousBundledHost
    $env:KEYFOLD_BUNDLED_CLI = $PreviousBundledCli
    Pop-Location
}

Write-Host "==> [3/3] Packaging dist\windows\..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item -Path (Join-Path $WinDir "target\release\keyfold-windows.exe") -Destination (Join-Path $OutDir "keyfold-windows.exe") -Force
Copy-Item -Path (Join-Path $CoreDir "target\release\kf.exe") -Destination (Join-Path $OutDir "kf.exe") -Force
Copy-Item -Path (Join-Path $CoreDir "target\release\keyfold-native-host.exe") -Destination (Join-Path $OutDir "keyfold-native-host.exe") -Force
Copy-Item -Path (Join-Path $RepoRoot "scripts\install-chrome-native-host.ps1") -Destination (Join-Path $OutDir "install-chrome-native-host.ps1") -Force

Write-Host ""
Write-Host "✓ Keyfold for Windows bundle ready at: $OutDir" -ForegroundColor Green
Write-Host "  - keyfold-windows.exe       (standalone, includes browser extension & kf CLI one-click installer)"
Write-Host "  - kf.exe                    (standalone Keyfold CLI binary)"
Write-Host "  - keyfold-native-host.exe and install-chrome-native-host.ps1 (optional developer tools)"
