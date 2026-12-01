// UIIICRDE v4.1 — authenticated loopback HTTP/1.1 server. Defaults to 127.0.0.1.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

#include "uiiicrde/api/router.hpp"

namespace uiiicrde {

class LocalApiServer {
 public:
  LocalApiServer(ApiRouter& router, std::string bind_address = "127.0.0.1", int port = 0);
  ~LocalApiServer();

  LocalApiServer(const LocalApiServer&) = delete;
  LocalApiServer& operator=(const LocalApiServer&) = delete;

  bool start(std::string* error = nullptr);
  void stop();
  bool running() const { return running_.load(); }
  int port() const { return port_; }
  std::string url() const;
  static bool is_loopback(const std::string& address);

 private:
  void accept_loop();
  void handle_connection(int socket_handle);

  ApiRouter& router_;
  std::string bind_address_;
  int port_ = 0;
  int listen_socket_ = -1;
  std::atomic<bool> running_{false};
  std::thread accept_thread_;
};

}  // namespace uiiicrde
