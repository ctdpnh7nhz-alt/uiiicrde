// UIIICRDE v4.1 — WebView2 IPC bridge. Messages carry the same JSON contract as
// the loopback API; the router is invoked in-process with the per-launch token.
#pragma once

#if defined(_WIN32)

#include <string>

#include "uiiicrde/api/router.hpp"

class IpcBridge {
 public:
  explicit IpcBridge(uiiicrde::ApiRouter& router);

  // request:  {"requestId":"r1","method":"GET","path":"/api/v1/health","body":{}}
  // response: {"requestId":"r1","status":200,"body":{...}}
  std::string Handle(const std::string& request_json);

 private:
  uiiicrde::ApiRouter& router_;
};

#endif  // _WIN32
