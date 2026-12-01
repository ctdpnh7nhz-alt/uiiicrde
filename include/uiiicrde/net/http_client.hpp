// UIIICRDE v4.1 — HTTP transport abstraction.
//
// Every outbound request is mediated by ExecutionPolicy::allow_external_transmission
// and recorded in audit_log by the calling module. The portable build speaks
// plain HTTP/1.1 over a socket (enough for a local Ollama endpoint) and offers a
// deterministic replay transport for tests and offline decks. HTTPS requires a
// build with the optional libcurl transport (UIIICRDE_WITH_CURL).
#pragma once

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace uiiicrde {

struct HttpRequestSpec {
  std::string url;
  std::string method = "GET";
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
  int timeout_ms = 8000;
  bool follow_redirects = true;
};

struct HttpResponse {
  bool ok = false;
  int status = 0;
  std::string body;
  std::string error;
  std::string final_url;
};

class HttpClient {
 public:
  virtual ~HttpClient() = default;
  virtual HttpResponse send(const HttpRequestSpec& request) = 0;
  virtual std::string transport_name() const = 0;
};

class ReplayHttpClient final : public HttpClient {
 public:
  void add(std::string url, HttpResponse response);
  void add_json(std::string url, int status, std::string body);
  HttpResponse send(const HttpRequestSpec& request) override;
  std::string transport_name() const override { return "replay"; }
  const std::vector<std::string>& requested_urls() const { return requested_; }
  void clear();

 private:
  std::map<std::string, HttpResponse> responses_;
  std::vector<std::string> requested_;
};

class SocketHttpClient final : public HttpClient {
 public:
  SocketHttpClient() = default;
  HttpResponse send(const HttpRequestSpec& request) override;
  std::string transport_name() const override { return "socket-http1"; }
};

// Process-wide transport used by modules and the orchestrator.
HttpClient* default_http_client();
void set_default_http_client(HttpClient* client);

}  // namespace uiiicrde
