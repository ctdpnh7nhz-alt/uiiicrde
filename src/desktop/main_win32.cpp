// UIIICRDE v4.4.0 — native Win32 + WebView2 desktop shell (UIIICRDE_v4.exe).
#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>

#include <memory>
#include <string>

#include "ipc_bridge.hpp"
#include "webview_host.hpp"

#include "uiiicrde/api/router.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/storage/evidence_ingestor.hpp"
#include "uiiicrde/storage/forensic_db.hpp"
#include "uiiicrde/vault/auth_manager.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace {

using namespace uiiicrde;

constexpr wchar_t kWindowClass[] = L"UIIICRDE_MainWindow";
constexpr wchar_t kWindowTitle[] = L"UIIICRDE v4.4.0 — Forensic Workstation";

struct EngineContext {
  std::unique_ptr<ForensicDatabase> database;
  std::unique_ptr<ModuleRegistry> registry;
  std::unique_ptr<SecretVault> vault;
  std::unique_ptr<EvidenceIngestor> ingestor;
  std::unique_ptr<ApiRouter> router;
  std::unique_ptr<IpcBridge> bridge;
  std::unique_ptr<WebViewHost> webview;
  HICON icon = nullptr;
};

EngineContext g_engine;

std::wstring ExecutableDirectory() {
  wchar_t buffer[MAX_PATH * 2] = {};
  const DWORD length = GetModuleFileNameW(nullptr, buffer, static_cast<DWORD>(std::size(buffer)));
  std::wstring path(buffer, length);
  const std::size_t slash = path.find_last_of(L"\\/");
  return slash == std::wstring::npos ? path : path.substr(0, slash);
}

std::wstring ResolveUiDirectory() {
  const std::wstring beside_executable = ExecutableDirectory() + L"\\ui";
  if (GetFileAttributesW((beside_executable + L"\\index.html").c_str()) != INVALID_FILE_ATTRIBUTES) {
    return beside_executable;
  }
#if defined(UIIICRDE_UI_DIR)
  const std::wstring source_tree = UIIICRDE_UI_DIR;
  if (GetFileAttributesW((source_tree + L"\\index.html").c_str()) != INVALID_FILE_ATTRIBUTES) {
    return source_tree;
  }
#endif
  return beside_executable;
}

bool InitialiseEngine() {
  std::string error;
  if (!paths::ensure_directory(paths::storage_root(), &error)) {
    MessageBoxA(nullptr, error.c_str(), "UIIICRDE storage", MB_ICONERROR | MB_OK);
    return false;
  }
  g_engine.database = std::make_unique<ForensicDatabase>(paths::database_path());
  if (!g_engine.database->ok()) {
    MessageBoxA(nullptr, g_engine.database->last_error().c_str(), "UIIICRDE database",
                MB_ICONERROR | MB_OK);
    return false;
  }
  g_engine.registry = std::make_unique<ModuleRegistry>(ModuleRegistry::create_default());
  g_engine.vault = std::make_unique<SecretVault>(paths::vault_path());
  g_engine.ingestor =
      std::make_unique<EvidenceIngestor>(*g_engine.database, paths::blobs_root());
  AuthManager::instance().rotate();
  g_engine.router = std::make_unique<ApiRouter>(*g_engine.database, *g_engine.registry,
                                                *g_engine.ingestor, *g_engine.vault,
                                                std::filesystem::path(ResolveUiDirectory()));
  g_engine.bridge = std::make_unique<IpcBridge>(*g_engine.router);
  return true;
}

void AttachWebView(HWND window) {
  g_engine.webview = std::make_unique<WebViewHost>();
  g_engine.webview->SetMessageHandler(
      [](const std::string& request) { return g_engine.bridge->Handle(request); });
  const std::wstring token = [&] {
    const std::string narrow = AuthManager::instance().token();
    return std::wstring(narrow.begin(), narrow.end());
  }();
  std::wstring error;
  const std::wstring user_data = paths::storage_root().wstring() + L"\\webview2";
  if (!g_engine.webview->Initialize(window, ResolveUiDirectory(), user_data, token, &error)) {
    MessageBoxW(window, error.c_str(), L"UIIICRDE v4.4.0", MB_ICONERROR | MB_OK);
  }
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
  switch (message) {
    case WM_CREATE:
      AttachWebView(window);
      return 0;
    case WM_SIZE:
      if (g_engine.webview) g_engine.webview->Resize();
      return 0;
    case WM_GETMINMAXINFO: {
      auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
      info->ptMinTrackSize.x = 1120;
      info->ptMinTrackSize.y = 720;
      return 0;
    }
    case WM_DPICHANGED: {
      const auto* suggested = reinterpret_cast<RECT*>(lparam);
      SetWindowPos(window, nullptr, suggested->left, suggested->top,
                   suggested->right - suggested->left, suggested->bottom - suggested->top,
                   SWP_NOZORDER | SWP_NOACTIVATE);
      return 0;
    }
    case WM_CLOSE:
      DestroyWindow(window);
      return 0;
    case WM_DESTROY:
      if (g_engine.webview) g_engine.webview->Close();
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(window, message, wparam, lparam);
  }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show_command) {
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES};
  InitCommonControlsEx(&controls);

  if (!InitialiseEngine()) return 1;

  WNDCLASSEXW window_class{};
  window_class.cbSize = sizeof(WNDCLASSEXW);
  window_class.style = CS_HREDRAW | CS_VREDRAW;
  window_class.lpfnWndProc = WindowProc;
  window_class.hInstance = instance;
  window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  window_class.hbrBackground = CreateSolidBrush(RGB(10, 12, 16));
  window_class.lpszClassName = kWindowClass;
  window_class.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(101));
  window_class.hIconSm = window_class.hIcon;
  if (!RegisterClassExW(&window_class)) return 1;

  RECT work_area{};
  SystemParametersInfoW(SPI_GETWORKAREA, 0, &work_area, 0);
  const int width = (work_area.right - work_area.left) * 86 / 100;
  const int height = (work_area.bottom - work_area.top) * 86 / 100;
  const int x = work_area.left + ((work_area.right - work_area.left) - width) / 2;
  const int y = work_area.top + ((work_area.bottom - work_area.top) - height) / 2;

  HWND window = CreateWindowExW(
      0, kWindowClass, kWindowTitle, WS_OVERLAPPEDWINDOW, x, y, width, height, nullptr, nullptr,
      instance, nullptr);
  if (window == nullptr) return 1;

  ShowWindow(window, show_command);
  UpdateWindow(window);

  MSG message{};
  while (GetMessageW(&message, nullptr, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }

  g_engine.webview.reset();
  g_engine.bridge.reset();
  g_engine.router.reset();
  g_engine.ingestor.reset();
  g_engine.vault.reset();
  g_engine.registry.reset();
  g_engine.database.reset();
  CoUninitialize();
  return static_cast<int>(message.wParam);
}
