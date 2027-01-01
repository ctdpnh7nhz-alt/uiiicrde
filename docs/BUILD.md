# Build guide

## Requirements

| Component | Windows | Linux |
|-----------|---------|-------|
| Compiler | MSVC 2022 19.38+ (`/W4 /WX`) or Clang-CL | GCC 12+ or Clang 15+ (`-Wall -Wextra -Wpedantic -Werror`) |
| CMake | 3.28+ | 3.28+ |
| Generator | Ninja | Ninja |
| SQLite | vendored amalgamation (default) | vendored amalgamation (default) |
| Tests | GoogleTest via vcpkg or CMake FetchContent | system GTest or FetchContent |
| Optional | WebView2 SDK, vcpkg, NSIS | — |

No Python runtime, Node runtime, database server or network service is required at runtime.

## Windows

```powershell
# 1. toolchain
winget install Kitware.CMake Ninja-build.Ninja Microsoft.VisualStudio.2022.BuildTools
git clone https://github.com/microsoft/vcpkg C:\dev\vcpkg
C:\dev\vcpkg\bootstrap-vcpkg.bat
$env:VCPKG_ROOT = "C:\dev\vcpkg"

# 2. WebView2 SDK (needed only for UIIICRDE_v4.exe)
C:\dev\vcpkg\vcpkg.exe install webview2:x64-windows wil:x64-windows

# 3. configure, build, test
cmake --preset windows-release
cmake --build --preset windows-release
ctest --test-dir build\windows-release --output-on-failure
```

Or use the script, which validates the toolchain and runs the governance self-check:

```powershell
.\scripts\build_windows.ps1 -Configuration Release -RunTests
```

If the WebView2 SDK is absent, CMake emits a warning and builds the engine and CLI without the desktop host;
`UIIICRDE_v4.exe` is then not produced.

### Installer

```powershell
& "C:\Program Files (x86)\NSIS\makensis.exe" scripts\package_installer.nsi
```

The installer places `UIIICRDE_v4.exe`, `uiiicrde_cli.exe` and the `ui/` tree under Program Files, creates a
Start-menu shortcut and registers an uninstaller. Case data stays in `%LOCALAPPDATA%` and is not removed by
uninstall unless the operator deletes it explicitly.

## Linux (headless parity)

```bash
sudo apt-get install -y build-essential cmake ninja-build   # Debian/Ubuntu/CAINE
cmake --preset linux-cli
cmake --build --preset linux-cli -j"$(nproc)"
ctest --test-dir build/linux-cli --output-on-failure
./build/linux-cli/uiiicrde_cli --self-check-governance
```

The desktop target is Windows-only; everything else is identical, including all 105 legacy modules, the storage
schema, the vault (ChaCha20 + HMAC instead of DPAPI), the sandbox and the API.

## Build options

| Option | Default | Effect |
|--------|---------|--------|
| `UIIICRDE_BUILD_TESTS` | `ON` | Build the eleven GoogleTest suites |
| `UIIICRDE_BUILD_CLI` | `ON` | Build `uiiicrde_cli` |
| `UIIICRDE_BUILD_DESKTOP` | `ON` (Windows) | Build `UIIICRDE_v4.exe` |
| `UIIICRDE_USE_SYSTEM_SQLITE` | `OFF` | Link a system/vcpkg SQLite instead of the amalgamation |
| `UIIICRDE_WITH_CURL` | `OFF` | Enable the libcurl HTTPS transport for external OSINT and LLM providers |

## Compiler settings

MSVC: `/W4 /WX /permissive- /Zc:__cplusplus /EHsc /utf-8`, Release `/O2 /GL`.
GCC/Clang: `-Wall -Wextra -Wpedantic -Werror`, C++20 with extensions off.

The SQLite amalgamation is compiled as C11 with warnings suppressed for third-party code only; project code
carries the full warning set.

## CI

- `.github/workflows/ci-windows.yml` — MSVC 2022, vcpkg cache, configure/build/ctest, CLI self-check, artefact
  upload.
- `.github/workflows/ci-linux.yml` — GCC and Clang matrix, configure/build/ctest, self-check, source archive.

Both workflows fail on compiler warnings, test failures and a missing HTTP 423 lock.

CI gates contributors must reproduce locally:

- Fatal warnings: MSVC `/W4 /WX`; GCC/Clang `-Wall -Wextra -Wpedantic -Werror` (GCC below 13 also uses `-Wno-restrict` where configured).
- Forbidden stub markers in `src`, `include`, and `ui`: `grep -RnE '\bTODO\b|\bFIXME\b|not implemented' src include ui` must return nothing.
- Both CTest entries must pass: `uiiicrde_tests` and `uiiicrde_governance_self_check`.
- The CLI governance self-check must pass before artifacts are uploaded.
- Windows uploads the desktop/CLI binaries and UI tree; Linux uploads a versioned source archive derived from `CMakeLists.txt`.

## Packaging

```bash
./scripts/package_release.sh          # builds, tests, writes dist/UIIICRDE-v4.4.0-source.zip + SHA256SUMS.txt
```

The source archive excludes build output, VCS metadata, local storage and secrets. `SHA256SUMS.txt` covers
every artefact in `dist/`.
