cmake_minimum_required(VERSION 3.25)

project(UIIICRDE
  VERSION 4.4.0
  DESCRIPTION "UIIICRDE v4.4 Obsidian Labs local-first 105-module forensic intelligence workstation"
  LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(UIIICRDE_BUILD_TESTS "Build the GoogleTest governance and forensic suites" ON)
option(UIIICRDE_BUILD_CLI "Build the headless CLI" ON)
option(UIIICRDE_BUILD_DESKTOP "Build the Windows WebView2 desktop host" ON)
option(UIIICRDE_USE_SYSTEM_SQLITE "Use a system/vcpkg SQLite instead of the vendored amalgamation" OFF)
option(UIIICRDE_WITH_CURL "Enable the optional libcurl HTTPS transport" OFF)

if(MSVC)
  add_compile_options(/W4 /WX /permissive- /Zc:__cplusplus /EHsc /utf-8)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX UNICODE _UNICODE)
  add_compile_options($<$<CONFIG:Release>:/O2> $<$<CONFIG:Release>:/GL>)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "13")
    add_compile_options(-Wno-restrict)
  endif()
endif()

find_package(Threads REQUIRED)

# ---- SQLite 3 (vendored amalgamation by default, hermetic on every platform) --
if(UIIICRDE_USE_SYSTEM_SQLITE OR NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite3/sqlite3.c")
  find_package(SQLite3 QUIET)
  if(SQLite3_FOUND)
    add_library(uiiicrde_sqlite INTERFACE)
    target_link_libraries(uiiicrde_sqlite INTERFACE SQLite::SQLite3)
  else()
    include(FetchContent)
    FetchContent_Declare(sqlite3_amalgamation
      URL https://www.sqlite.org/2024/sqlite-amalgamation-3470200.zip
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    FetchContent_MakeAvailable(sqlite3_amalgamation)
    add_library(uiiicrde_sqlite STATIC ${sqlite3_amalgamation_SOURCE_DIR}/sqlite3.c)
    target_include_directories(uiiicrde_sqlite PUBLIC ${sqlite3_amalgamation_SOURCE_DIR})
    target_compile_definitions(uiiicrde_sqlite PUBLIC SQLITE_THREADSAFE=1 SQLITE_ENABLE_FTS5 SQLITE_DQS=0 SQLITE_DEFAULT_FOREIGN_KEYS=1)
    if(MSVC)
      target_compile_options(uiiicrde_sqlite PRIVATE /w)
    else()
      target_compile_options(uiiicrde_sqlite PRIVATE -w)
    endif()
  endif()
else()
  add_library(uiiicrde_sqlite STATIC third_party/sqlite3/sqlite3.c)
  target_include_directories(uiiicrde_sqlite PUBLIC third_party/sqlite3)
  target_compile_definitions(uiiicrde_sqlite PUBLIC
    SQLITE_THREADSAFE=1
    SQLITE_ENABLE_FTS5
    SQLITE_DQS=0
    SQLITE_DEFAULT_FOREIGN_KEYS=1)
  if(MSVC)
    target_compile_options(uiiicrde_sqlite PRIVATE /w)
    target_compile_definitions(uiiicrde_sqlite PRIVATE _CRT_SECURE_NO_WARNINGS)
  else()
    target_compile_options(uiiicrde_sqlite PRIVATE -w)
  endif()
endif()

# ---- Core library ------------------------------------------------------------
add_library(uiiicrde_core STATIC
  src/core/json.cpp
  src/core/types.cpp
  src/core/crypto.cpp
  src/core/hasher.cpp
  src/core/paths.cpp
  src/core/dsp.cpp
  src/core/imaging.cpp
  src/core/image_codec.cpp
  src/core/solar.cpp
  src/core/sha3.cpp
  src/core/onion.cpp
  src/core/inflate.cpp
  src/core/pdf_text.cpp
  src/core/thread_pool.cpp
  src/core/process.cpp
  src/net/http_client.cpp
  src/net/curl_client.cpp
  src/net/venice_client.cpp
  src/vault/secret_vault.cpp
  src/vault/auth_manager.cpp
  src/storage/forensic_db.cpp
  src/storage/evidence_ingestor.cpp
  src/modules/governance_enforcer.cpp
  src/modules/module_registry.cpp
  src/modules/module_helpers.cpp
  src/modules/geoint.cpp
  src/modules/masint.cpp
  src/modules/socmint.cpp
  src/modules/finint.cpp
  src/modules/cybint.cpp
  src/modules/hardint.cpp
  src/modules/legal.cpp
  src/modules/osint.cpp
  src/modules/imagery.cpp
  src/modules/osint_extra.cpp
  src/modules/vision.cpp
  src/modules/artifacts.cpp
  src/modules/geo_name.cpp
  src/modules/data_seal.cpp
  src/modules/stego.cpp
  src/modules/aegis_interchange.cpp
  src/modules/aegis_forensics.cpp
  src/providers/provider_catalog.cpp
  src/tools/tool_bridge.cpp
  src/sandbox/case_sandbox.cpp
  src/sandbox/ephemeral_env.cpp
  src/orchestrator/untrusted_evidence.cpp
  src/orchestrator/llm_client.cpp
  src/orchestrator/ai_orchestrator.cpp
  src/orchestrator/agent.cpp
  src/legal/pdf_writer.cpp
  src/api/http_types.cpp
  src/api/router.cpp
  src/api/api_server.cpp
)

target_include_directories(uiiicrde_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite3>
  $<INSTALL_INTERFACE:include>)

target_link_libraries(uiiicrde_core PUBLIC uiiicrde_sqlite Threads::Threads)

if(WIN32)
  target_link_libraries(uiiicrde_core PUBLIC crypt32 bcrypt ws2_32 shlwapi)
else()
  target_link_libraries(uiiicrde_core PUBLIC ${CMAKE_DL_LIBS})
endif()
target_compile_definitions(uiiicrde_core PUBLIC UIIICRDE_VERSION="${PROJECT_VERSION}")
if(UIIICRDE_WITH_CURL)
  find_package(CURL REQUIRED)
  target_link_libraries(uiiicrde_core PUBLIC CURL::libcurl)
  target_compile_definitions(uiiicrde_core PUBLIC UIIICRDE_WITH_CURL=1)
endif()

# ---- Headless CLI ------------------------------------------------------------
if(UIIICRDE_BUILD_CLI AND NOT WIN32)
  add_executable(uiiicrde_cli src/cli/main_cli.cpp)
  target_link_libraries(uiiicrde_cli PRIVATE uiiicrde_core)
  set_target_properties(uiiicrde_cli PROPERTIES OUTPUT_NAME "uiiicrde_cli")
endif()

# ---- Developer vector harness ------------------------------------------------
if(UIIICRDE_BUILD_CLI AND NOT WIN32)
  add_executable(uiiicrde_verify_crypto tools/verify_crypto.cpp)
  target_link_libraries(uiiicrde_verify_crypto PRIVATE uiiicrde_core)

  # Documentation generator: keeps PROVIDERS.md and LAB_TOOLS.md in step with
  # the tables the server actually serves.
  add_executable(uiiicrde_catalogue tools/dump_catalogue.cpp)
  target_link_libraries(uiiicrde_catalogue PRIVATE uiiicrde_core)
endif()

# ---- Windows Win32 + WebView2 desktop host (UIIICRDE_v4.exe) ------------------
if(WIN32 AND UIIICRDE_BUILD_DESKTOP)
  add_executable(UIIICRDE_v4 WIN32
    src/desktop/main_win32.cpp
    src/desktop/webview_host.cpp
    src/desktop/ipc_bridge.cpp
    src/desktop/uiiicrde.rc)
  target_link_libraries(UIIICRDE_v4 PRIVATE uiiicrde_core)
  target_link_libraries(UIIICRDE_v4 PRIVATE dcomp dwmapi comctl32 ole32 shell32 user32 gdi32)
  target_include_directories(UIIICRDE_v4 PRIVATE src/desktop)
  target_compile_definitions(UIIICRDE_v4 PRIVATE UIIICRDE_UI_DIR="${CMAKE_CURRENT_SOURCE_DIR}/ui")
  set_target_properties(UIIICRDE_v4 PROPERTIES
    OUTPUT_NAME "UIIICRDE_v4"
    WIN32_EXECUTABLE TRUE)
  # WebView2 SDK: provided by the vcpkg 'webview2' port or a local WebView2/include tree.
  find_path(WEBVIEW2_INCLUDE_DIR NAMES WebView2.h
    HINTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/include"
          "$ENV{VCPKG_ROOT}/installed/x64-windows/include"
          "$ENV{VCPKG_ROOT}/installed/x64-windows/include/webview2")
  if(WEBVIEW2_INCLUDE_DIR)
    target_include_directories(UIIICRDE_v4 PRIVATE "${WEBVIEW2_INCLUDE_DIR}")
    target_compile_definitions(UIIICRDE_v4 PRIVATE UIIICRDE_HAS_WEBVIEW2=1)
  else()
    message(WARNING "WebView2 SDK not found: the desktop target builds without the Chromium UI host")
  endif()
  # Windows CLI parity (same engine, terminal shell).
  add_executable(uiiicrde_cli src/cli/main_cli.cpp)
  target_link_libraries(uiiicrde_cli PRIVATE uiiicrde_core)
endif()

# ---- Tests -------------------------------------------------------------------
if(UIIICRDE_BUILD_TESTS)
  include(CTest)
  enable_testing()
  add_subdirectory(tests)
endif()

# ---- Install -----------------------------------------------------------------
install(TARGETS uiiicrde_core uiiicrde_sqlite
  ARCHIVE DESTINATION lib
  RUNTIME DESTINATION bin)
if(TARGET uiiicrde_cli)
  install(TARGETS uiiicrde_cli RUNTIME DESTINATION bin)
endif()
if(TARGET UIIICRDE_v4)
  install(TARGETS UIIICRDE_v4 RUNTIME DESTINATION bin)
endif()
install(DIRECTORY ui/ DESTINATION bin/ui)
install(DIRECTORY include/uiiicrde DESTINATION include)

message(STATUS "UIIICRDE ${PROJECT_VERSION} (${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION})")
message(STATUS "  tests:   ${UIIICRDE_BUILD_TESTS}")
message(STATUS "  cli:     ${UIIICRDE_BUILD_CLI}")
message(STATUS "  desktop: ${UIIICRDE_BUILD_DESKTOP} (Windows only)")
