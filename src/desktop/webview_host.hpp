// UIIICRDE v4.1 — Win32 host for the Microsoft Edge WebView2 runtime.
#pragma once

#if defined(_WIN32)

#include <windows.h>

#include <functional>
#include <string>

#include <wrl.h>

struct ICoreWebView2;
struct ICoreWebView2Controller;
struct ICoreWebView2Environment;

class WebViewHost {
 public:
  using MessageHandler = std::function<std::string(const std::string&)>;

  WebViewHost();
  ~WebViewHost();

  WebViewHost(const WebViewHost&) = delete;
  WebViewHost& operator=(const WebViewHost&) = delete;

  // Creates the environment and controller asynchronously. Returns false only for
  // immediate argument/COM failures; runtime failures are reported through error.
  bool Initialize(HWND parent, const std::wstring& ui_directory,
                  const std::wstring& user_data_directory, const std::wstring& session_token,
                  std::wstring* error);

  void SetMessageHandler(MessageHandler handler);
  void Resize();
  void PostJson(const std::string& json);
  void Close();
  bool ready() const { return ready_; }

 private:
  bool AttachController(ICoreWebView2Environment* environment, std::wstring* error);
  void ApplyWindowChrome();

  HWND parent_ = nullptr;
  std::wstring ui_directory_;
  std::wstring session_token_;
  MessageHandler message_handler_;
  Microsoft::WRL::ComPtr<ICoreWebView2Environment> environment_;
  Microsoft::WRL::ComPtr<ICoreWebView2Controller> controller_;
  Microsoft::WRL::ComPtr<ICoreWebView2> webview_;
  EventRegistrationToken message_token_{};
  EventRegistrationToken script_token_{};
  bool ready_ = false;
};

#endif  // _WIN32
