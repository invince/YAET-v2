#Requires -Version 5.1
<#
.SYNOPSIS
  Install the latest YAET2 (Yet Another Endpoint Toolkit) on Windows.

.DESCRIPTION
  Downloads the latest NSIS installer from GitHub releases, installs it
  silently for the current user, and installs a `yaet2` CLI shim on PATH.

.EXAMPLE
  irm https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.ps1 | iex
#>

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$Repo       = 'invince/YAET-v2'
$AppName    = 'YAET2'
$BinaryName = 'yaet2.exe'
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
$ShimDir    = Join-Path $env:USERPROFILE '.local\bin'

Write-Host "Fetching latest release information from GitHub..." -ForegroundColor Cyan
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" `
  -Headers @{ 'User-Agent' = 'YAET2-installer'; 'Accept' = 'application/vnd.github+json' }

$asset = $release.assets | Where-Object { $_.name -match '\.exe$' -and $_.name -notmatch '\.sig$' } | Select-Object -First 1
if (-not $asset) {
  throw "No Windows installer found in release $($release.tag_name). Check: https://github.com/$Repo/releases"
}

$tmp = Join-Path $env:TEMP $asset.name
Write-Host "Downloading $($asset.name)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmp

Write-Host "Installing to $InstallDir ..." -ForegroundColor Cyan
$proc = Start-Process -FilePath $tmp -ArgumentList "/S /D=$InstallDir" -Wait -PassThru
if ($proc.ExitCode -ne 0) {
  throw "Installer exited with code $($proc.ExitCode)."
}
Remove-Item $tmp -ErrorAction SilentlyContinue

$exe = Join-Path $InstallDir $BinaryName
if (-not (Test-Path $exe)) {
  $candidates = @(
    $exe,
    (Join-Path $env:LOCALAPPDATA "Programs\$AppName\$BinaryName"),
    (Join-Path $env:ProgramFiles "$AppName\$BinaryName"),
    (Join-Path ${env:ProgramFiles(x86)} "$AppName\$BinaryName")
  )
  $exe = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}
if (-not $exe) {
  throw "Installed binary not found. Check the installer output, then launch $AppName from the Start Menu."
}

# CLI shim
New-Item -ItemType Directory -Force -Path $ShimDir | Out-Null
$shim = Join-Path $ShimDir 'yaet2.cmd'
$shimContent = @"
@echo off
"$exe" %*
"@
Set-Content -Path $shim -Value $shimContent -Encoding ASCII

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
$onPath = ($userPath -split ';') | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $ShimDir.TrimEnd('\')) }
if (-not $onPath) {
  $newPath = ($userPath.TrimEnd(';'))
  if ($newPath) { $newPath += ';' }
  $newPath += $ShimDir
  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
  Write-Host "Added $ShimDir to the user PATH (open a new terminal to use 'yaet2')." -ForegroundColor Yellow
}
$env:Path = "$env:Path;$ShimDir"

Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Launch:  $exe"
Write-Host "CLI:     $shim  (e.g. yaet2 mcp, yaet2 doctor)"
Write-Host ""
Write-Host "Note: the installer may be unsigned, so SmartScreen may warn on first run." -ForegroundColor Yellow
