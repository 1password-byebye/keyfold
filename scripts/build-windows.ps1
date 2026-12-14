<#
.SYNOPSIS
    Build a portable release bundle of Keyfold for Windows (`keyfold-windows.exe` +
    `keyfold-native-host.exe` + Chrome HKCU registration helper) into `dist\windows\`.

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

Write-Host "==> [1/3] Building keyfold-native-host.exe (release)..." -ForegroundColor Cyan
Push-Location $CoreDir
try {
    cargo build --release -p keyfold-native-host
    if ($LASTEXITCODE -ne 0) { throw "keyfold-native-host build failed" }
} finally {
    Pop-Location
}

Write-Host "==> [2/3] Building keyfold-windows.exe (release)..." -ForegroundColor Cyan
Push-Location $WinDir
try {
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "keyfold-windows build failed" }
} finally {
    Pop-Location
}

Write-Host "==> [3/3] Packaging dist\windows\..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item -Path (Join-Path $WinDir "target\release\keyfold-windows.exe") -Destination (Join-Path $OutDir "keyfold-windows.exe") -Force
Copy-Item -Path (Join-Path $CoreDir "target\release\keyfold-native-host.exe") -Destination (Join-Path $OutDir "keyfold-native-host.exe") -Force
Copy-Item -Path (Join-Path $RepoRoot "scripts\install-chrome-native-host.ps1") -Destination (Join-Path $OutDir "install-chrome-native-host.ps1") -Force

Write-Host ""
Write-Host "✓ Keyfold for Windows bundle ready at: $OutDir" -ForegroundColor Green
Write-Host "  - keyfold-windows.exe       (Desktop Vault + LAN KFS1 + X-Wing + Named Pipe KFNM1 Bridge)"
Write-Host "  - keyfold-native-host.exe   (Chrome/Edge/Brave Native Messaging Host with DPAPI)"
Write-Host "  - install-chrome-native-host.ps1"
