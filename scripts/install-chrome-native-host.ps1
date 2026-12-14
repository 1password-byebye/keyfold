<#
.SYNOPSIS
    Build and register the Keyfold Rust Chrome Native Messaging Host (`app.keyfold.native_host`)
    on Windows 10/11 for Google Chrome, Microsoft Edge, Brave, and Chromium (HKCU — no Admin needed).

.EXAMPLE
    .\scripts\install-chrome-native-host.ps1 abcdefghijklmnopqrstuvwxyzabcdef
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$ExtensionId,

    [Parameter(Mandatory = $false)]
    [string]$HostBinaryPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($ExtensionId -notmatch '^[a-p]{32}$') {
    Write-Error "Invalid Chrome Extension ID '$ExtensionId' (expected 32 lowercase characters a-p from chrome://extensions)."
    exit 1
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CoreDir = Join-Path $RepoRoot "core"
$InstallDir = Join-Path $env:LOCALAPPDATA "Keyfold\native-host"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if ([string]::IsNullOrWhiteSpace($HostBinaryPath)) {
    Write-Host "==> Building release keyfold-native-host.exe..." -ForegroundColor Cyan
    Push-Location $CoreDir
    try {
        cargo build --release -p keyfold-native-host
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
    $HostBinaryPath = Join-Path $CoreDir "target\release\keyfold-native-host.exe"
}

if (-not (Test-Path $HostBinaryPath)) {
    Write-Error "Native host binary not found at: $HostBinaryPath"
    exit 1
}

$DstBin = Join-Path $InstallDir "keyfold-native-host.exe"
Copy-Item -Path $HostBinaryPath -Destination $DstBin -Force

$HostName = "app.keyfold.native_host"
$ManifestPath = Join-Path $InstallDir "$HostName.json"
$ManifestObj = [ordered]@{
    name            = $HostName
    description     = "Keyfold E2E Encrypted Native Messaging Host (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM)"
    path            = $DstBin
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$ManifestJson = $ManifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "✓ Wrote Native Messaging manifest: $ManifestPath" -ForegroundColor Green

$RegistryTargets = @(
    @{ Name = "Google Chrome";  Path = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName" },
    @{ Name = "Microsoft Edge"; Path = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName" },
    @{ Name = "Brave Browser";  Path = "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName" },
    @{ Name = "Chromium";       Path = "HKCU:\Software\Chromium\NativeMessagingHosts\$HostName" }
)

foreach ($target in $RegistryTargets) {
    New-Item -Path $target.Path -Force | Out-Null
    Set-ItemProperty -Path $target.Path -Name "(Default)" -Value $ManifestPath
    Write-Host "✓ Registered $($target.Name): $($target.Path)" -ForegroundColor Green
}

Write-Host ""
Write-Host "Done! Reload the Keyfold Chrome/Edge extension to establish an encrypted KFNM1 session." -ForegroundColor Cyan
Write-Host "Tip: If Keyfold for Windows Desktop is running, Chrome automatically bridges over Windows Named Pipe (zero localhost ports)."
