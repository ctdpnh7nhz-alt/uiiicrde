#requires -Version 7.0
<#
.SYNOPSIS
  Builds UIIICRDE v4.1 on Windows with MSVC 2022, Ninja and vcpkg.
.DESCRIPTION
  Validates the toolchain, configures the windows-release preset, builds, runs the six
  GoogleTest suites and the CLI governance self-check, then reports artefact paths.
.PARAMETER Configuration
  Release (default) or Debug.
.PARAMETER RunTests
  Run ctest and the governance self-check after building.
.PARAMETER SkipWebView2
  Configure without the desktop host (engine + CLI only).
#>
[CmdletBinding()]
param(
  [ValidateSet("Release", "Debug")]
  [string]$Configuration = "Release",
  [switch]$RunTests,
  [switch]$SkipWebView2
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
  Write-Host "== UIIICRDE v4.1 Windows build ==" -ForegroundColor Cyan

  foreach ($tool in @("cmake", "ninja")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
      throw "$tool was not found on PATH. Install CMake 3.28+ and Ninja."
    }
  }

  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (Test-Path $vswhere) {
    $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $install) { throw "MSVC 2022 C++ build tools were not found." }
    Write-Host "Visual Studio: $install"
  } else {
    Write-Warning "vswhere not found; assuming the MSVC environment is already initialised."
  }

  if (-not $env:VCPKG_ROOT) {
    if (Test-Path "C:\dev\vcpkg") { $env:VCPKG_ROOT = "C:\dev\vcpkg" }
    else { throw "VCPKG_ROOT is not set. Clone vcpkg and set VCPKG_ROOT." }
  }
  Write-Host "vcpkg: $env:VCPKG_ROOT"

  $preset = if ($Configuration -eq "Debug") { "windows-debug" } else { "windows-release" }
  $configureArgs = @("--preset", $preset)
  if ($SkipWebView2) { $configureArgs += "-DUIIICRDE_BUILD_DESKTOP=OFF" }

  Write-Host "Configuring ($preset)..." -ForegroundColor Cyan
  & cmake @configureArgs
  if ($LASTEXITCODE -ne 0) { throw "CMake configure failed." }

  Write-Host "Building..." -ForegroundColor Cyan
  & cmake --build --preset $preset --parallel
  if ($LASTEXITCODE -ne 0) { throw "Build failed." }

  $buildDir = Join-Path $repoRoot "build\$preset"
  if ($RunTests) {
    Write-Host "Running ctest..." -ForegroundColor Cyan
    & ctest --test-dir $buildDir --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

    Write-Host "Governance self-check..." -ForegroundColor Cyan
    & (Join-Path $buildDir "uiiicrde_cli.exe") --self-check-governance
    if ($LASTEXITCODE -ne 0) { throw "Governance self-check failed." }
  }

  Write-Host ""
  Write-Host "Artefacts:" -ForegroundColor Green
  Get-ChildItem -Path $buildDir -Filter "*.exe" -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host ("  " + $_.FullName) }
  Write-Host ""
  Write-Host "Run the desktop shell:  .\build\$preset\UIIICRDE_v4.exe"
  Write-Host "Run headless API:       .\build\$preset\uiiicrde_cli.exe --serve --port 8787"
}
finally {
  Pop-Location
}
