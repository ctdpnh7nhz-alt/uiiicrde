#include "webview_host.hpp"

#if defined(_WIN32)

#include <objbase.h>

#include <utility>

#if defined(UIIICRDE_HAS_WEBVIEW2)
#include <WebView2.h>
#endif

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;

namespace {

constexpr wchar_t kVirtualHost[] = L"app.uiiicrde.local";

std::wstring Utf8ToWide(const std::string& text) {
  if (text.empty()) return {};
  const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
  std::wstring wide(static_cast<std::size_t>(length), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), length);
  return wide;
}

std::string WideToUtf8(const std::wstring& text) {
  if (text.empty()) return {};
  const int length = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
  std::string narrow(static_cast<std::size_t>(length), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), narrow.data(), length,
                      nullptr, nullptr);
  return narrow;
}

#if defined(UIIICRDE_HAS_WEBVIEW2)
// The per-launch token is injected before any document script runs. It lives only
// in this renderer process memory and is never written to disk or the console.
std::wstring TokenScript(const std::wstring& token) {
  return L"Object.defineProperty(window, '__UIIICRDE_TOKEN__', { value: '" + token +
         L"', writable: false, configurable: false });";
}

const wchar_t* kBootstrapScript = LR"JS(
(() => {
  const apply = () => {
    document.documentElement.style.setProperty('--glass-enabled', '1');
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', apply);
  else apply();
})();
)JS";
#endif

}  // namespace

WebViewHost::WebViewHost() = default;
WebViewHost::~WebViewHost() = default;

void WebViewHost::SetMessageHandler(MessageHandler handler) {
  message_handler_ = std::move(handler);
}

bool WebViewHost::Initialize(HWND parent, const std::wstring& ui_directory,
                             const std::wstring& user_data_directory,
                             const std::wstring& session_token, std::wstring* error) {
#if !defined(UIIICRDE_HAS_WEBVIEW2)
  if (error != nullptr) {
    *error = L"The WebView2 SDK was not present at build time. Reconfigure with the vcpkg "
             L"'webview2' port or place WebView2.h under third_party/webview2/include.";
  }
  return false;
#else
  parent_ = parent;
  ui_directory_ = ui_directory;
  session_token_ = session_token;

  const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE) {
    if (error != nullptr) *error = L"CoInitializeEx failed.";
    return false;
  }

  ComPtr<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler> handler =
      Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
          [this](HRESULT result, ICoreWebView2Environment* environment) -> HRESULT {
            if (FAILED(result) || environment == nullptr) {
              MessageBoxW(parent_, L"The WebView2 Evergreen Runtime is not installed.\n"
                                   L"Install it from https://developer.microsoft.com/microsoft-edge/webview2/",
                         L"UIIICRDE v4.1", MB_ICONERROR | MB_OK);
              return S_OK;
            }
            std::wstring attach_error;
            if (!AttachController(environment, &attach_error)) {
              MessageBoxW(parent_, attach_error.c_str(), L"UIIICRDE v4.1", MB_ICONERROR | MB_OK);
            }
            return S_OK;
          });

  const HRESULT created = CreateCoreWebView2EnvironmentWithOptions(
      nullptr, user_data_directory.c_str(), nullptr, handler.Get());
  if (FAILED(created)) {
    if (error != nullptr) *error = L"CreateCoreWebView2EnvironmentWithOptions failed (0x" +
                                   std::to_wstring(static_cast<unsigned long>(created)) + L").";
    return false;
  }
  return true;
#endif
}

#if defined(UIIICRDE_HAS_WEBVIEW2)
bool WebViewHost::AttachController(ICoreWebView2Environment* environment, std::wstring* error) {
  environment_ = environment;
  ComPtr<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler> handler =
      Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
          [this](HRESULT result, ICoreWebView2Controller* controller) -> HRESULT {
            if (FAILED(result) || controller == nullptr) {
              MessageBoxW(parent_, L"The WebView2 controller could not be created.",
                          L"UIIICRDE v4.1", MB_ICONERROR | MB_OK);
              return S_OK;
            }
            controller_ = controller;
            controller_->get_CoreWebView2(&webview_);
            if (!webview_) return S_OK;

            RECT bounds{};
            GetClientRect(parent_, &bounds);
            controller_->put_Bounds(bounds);

            ComPtr<ICoreWebView2Settings> settings;
            if (SUCCEEDED(webview_->get_Settings(&settings)) && settings) {
              settings->put_AreDefaultContextMenusEnabled(FALSE);
              settings->put_AreDevToolsEnabled(TRUE);
              settings->put_IsStatusBarEnabled(FALSE);
              settings->put_IsZoomControlEnabled(FALSE);
              settings->put_AreBrowserAcceleratorKeysEnabled(FALSE);
            }

            webview_->SetVirtualHostNameToFolderMapping(
                kVirtualHost, ui_directory_.c_str(),
                COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY_CORS);

            ComPtr<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler> script_handler =
                Callback<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler>(
                    [](HRESULT, LPCWSTR) -> HRESULT { return S_OK; });
            webview_->AddScriptToExecuteOnDocumentCreated(TokenScript(session_token_).c_str(),
                                                          script_handler.Get());
            webview_->AddScriptToExecuteOnDocumentCreated(kBootstrapScript, script_handler.Get());

            ComPtr<ICoreWebView2WebMessageReceivedEventHandler> message_handler =
                Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                    [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                      LPWSTR raw = nullptr;
                      if (FAILED(args->get_WebMessageAsJson(&raw)) || raw == nullptr) return S_OK;
                      std::string request = WideToUtf8(raw);
                      CoTaskMemFree(raw);
                      if (!message_handler_) return S_OK;
                      const std::string response = message_handler_(request);
                      const std::wstring wide = Utf8ToWide(response);
                      webview_->PostWebMessageAsJson(wide.c_str());
                      return S_OK;
                    });
            webview_->add_WebMessageReceived(message_handler.Get(), &message_token_);

            ComPtr<ICoreWebView2NavigationCompletedEventHandler> navigation =
                Callback<ICoreWebView2NavigationCompletedEventHandler>(
                    [this](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs*) -> HRESULT {
                      ready_ = true;
                      return S_OK;
                    });
            EventRegistrationToken navigation_token{};
            webview_->add_NavigationCompleted(navigation.Get(), &navigation_token);

            webview_->Navigate((std::wstring(L"https://") + kVirtualHost + L"/index.html").c_str());
            ApplyWindowChrome();
            return S_OK;
          });
  const HRESULT created = environment_->CreateCoreWebView2Controller(parent_, handler.Get());
  if (FAILED(created)) {
    if (error != nullptr) *error = L"CreateCoreWebView2Controller failed.";
    return false;
  }
  return true;
}
#else
bool WebViewHost::AttachController(ICoreWebView2Environment*, std::wstring*) { return false; }
#endif

void WebViewHost::ApplyWindowChrome() {
  if (parent_ == nullptr) return;
  const BOOL dark = TRUE;
  // DWMWA_USE_IMMERSIVE_DARK_MODE (20 on Windows 10 2004+, 19 on older builds).
  DwmSetWindowAttribute(parent_, 20, &dark, sizeof(dark));
  DwmSetWindowAttribute(parent_, 19, &dark, sizeof(dark));
  // DWMWA_SYSTEMBACKDROP_TYPE (38): 2 = Mica, 3 = Acrylic. Mica on Windows 11.
  const int backdrop = 2;
  DwmSetWindowAttribute(parent_, 38, &backdrop, sizeof(backdrop));
  const COLORREF border = RGB(255, 255, 255);
  DwmSetWindowAttribute(parent_, 34, &border, sizeof(border));
}

void WebViewHost::Resize() {
  if (!controller_ || parent_ == nullptr) return;
  RECT bounds{};
  GetClientRect(parent_, &bounds);
  controller_->put_Bounds(bounds);
}

void WebViewHost::PostJson(const std::string& json) {
  if (!webview_) return;
  const std::wstring wide = Utf8ToWide(json);
  webview_->PostWebMessageAsJson(wide.c_str());
}

void WebViewHost::Close() {
  if (controller_) {
    controller_->Close();
    controller_.Reset();
  }
  webview_.Reset();
  environment_.Reset();
  ready_ = false;
}

#endif  // _WIN32
