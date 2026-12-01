#requires -Version 5.1
<#
.SYNOPSIS
  Installs UIIICRDE v4.3 on Windows.
.DESCRIPTION
  Builds from this source tree (or uses an existing build), installs into
  %LOCALAPPDATA%\UIIICRDE, adds Start-menu and desktop shortcuts, and runs the
  governance self-check. No administrator rights are required.
.PARAMETER BuildOnly
  Build but do not install shortcuts.
#>
[CmdletBinding()]
param(
  [switch]$BuildOnly,
  [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$installDir = Join-Path $env:LOCALAPPDATA "UIIICRDE"
$buildDir = Join-Path $root "build\windows-install"

Write-Host "== UIIICRDE v4.3 installer ==" -ForegroundColor Cyan
foreach ($tool in @("cmake", "ninja")) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "$tool is required. Install CMake 3.28+ and Ninja, then rerun."
  }
}
if (-not $env:VCPKG_ROOT -and (Test-Path "C:\dev\vcpkg")) { $env:VCPKG_ROOT = "C:\dev\vcpkg" }

Write-Host "Configuring..." -ForegroundColor Cyan
& cmake -S $root -B $buildDir -G Ninja -DCMAKE_BUILD_TYPE=$Configuration `
  -DUIIICRDE_BUILD_TESTS=OFF -DUIIICRDE_BUILD_DESKTOP=ON
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed." }

Write-Host "Building..." -ForegroundColor Cyan
& cmake --build $buildDir --parallel
if ($LASTEXITCODE -ne 0) { throw "Build failed." }

$cli = Join-Path $buildDir "uiiicrde_cli.exe"
$exe = Join-Path $buildDir "UIIICRDE_v4.exe"
if (-not (Test-Path $cli)) { throw "uiiicrde_cli.exe was not produced." }

Write-Host "Governance self-check..." -ForegroundColor Cyan
& $cli --self-check-governance
if ($LASTEXITCODE -ne 0) { throw "Governance self-check failed." }

if ($BuildOnly) {
  Write-Host "Build complete: $buildDir" -ForegroundColor Green
  return
}

Write-Host "Installing to $installDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item $cli (Join-Path $installDir "uiiicrde_cli.exe") -Force
if (Test-Path $exe) { Copy-Item $exe (Join-Path $installDir "UIIICRDE_v4.exe") -Force }
$uiTarget = Join-Path $installDir "ui"
if (Test-Path $uiTarget) { Remove-Item $uiTarget -Recurse -Force }
Copy-Item (Join-Path $root "ui") $uiTarget -Recurse

$shell = New-Object -ComObject WScript.Shell
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\UIIICRDE"
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
if (Test-Path (Join-Path $installDir "UIIICRDE_v4.exe")) {
  $shortcut = $shell.CreateShortcut((Join-Path $startMenu "UIIICRDE v4.3.lnk"))
  $shortcut.TargetPath = Join-Path $installDir "UIIICRDE_v4.exe"
  $shortcut.WorkingDirectory = $installDir
  $shortcut.Description = "UIIICRDE v4.3 forensic workstation"
  $shortcut.Save()
  $desktop = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath("Desktop")) "UIIICRDE v4.3.lnk"))
  $desktop.TargetPath = Join-Path $installDir "UIIICRDE_v4.exe"
  $desktop.WorkingDirectory = $installDir
  $desktop.Save()
}
$cliShortcut = $shell.CreateShortcut((Join-Path $startMenu "UIIICRDE CLI.lnk"))
$cliShortcut.TargetPath = "powershell.exe"
$cliShortcut.Arguments = "-NoExit -Command `"& '$installDir\uiiicrde_cli.exe' --serve --port 8787`""
$cliShortcut.WorkingDirectory = $installDir
$cliShortcut.Save()

# User PATH entry so `uiiicrde` works from any terminal.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$installDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$installDir", "User")
}

Write-Host ""
Write-Host "UIIICRDE installed." -ForegroundColor Green
Write-Host "  Desktop app : $installDir\UIIICRDE_v4.exe"
Write-Host "  CLI         : $installDir\uiiicrde_cli.exe --serve --port 8787"
Write-Host "  Storage     : $env:LOCALAPPDATA\UIIICRDE\storage"
Write-Host "  Sandbox     : install Docker Desktop for the isolated OSINT terminal."
