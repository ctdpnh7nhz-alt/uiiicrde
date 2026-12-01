// UIIICRDE v4.1 — per-launch bearer tokens for the loopback API and IPC bridge.
#pragma once

#include <mutex>
#include <string>
#include <string_view>

namespace uiiicrde {

class AuthManager {
 public:
  AuthManager();
  static AuthManager& instance();

  // 256-bit token rendered as 64 lowercase hex characters.
  std::string token() const;
  std::string launch_id() const;
  bool verify(std::string_view candidate) const;
  void rotate();
  // Development-only override used by the headless server preview flag.
  void set_token(std::string token);

 private:
  mutable std::mutex mutex_;
  std::string token_;
  std::string launch_id_;
};

}  // namespace uiiicrde
