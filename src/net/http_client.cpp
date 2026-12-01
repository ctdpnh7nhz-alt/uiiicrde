#include "uiiicrde/net/http_client.hpp"

#include <cstdlib>

#include "uiiicrde/net/curl_client.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <sstream>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
#endif

namespace uiiicrde {
namespace {

struct ParsedUrl {
  bool ok = false;
  bool secure = false;
  std::string host;
  int port = 80;
  std::string path = "/";
};

ParsedUrl parse_url(const std::string& url) {
  ParsedUrl parsed;
  std::string remainder;
  if (url.rfind("http://", 0) == 0) {
    remainder = url.substr(7);
    parsed.secure = false;
    parsed.port = 80;
  } else if (url.rfind("https://", 0) == 0) {
    remainder = url.substr(8);
    parsed.secure = true;
    parsed.port = 443;
  } else {
    return parsed;
  }
  const std::size_t slash = remainder.find('/');
  std::string authority = slash == std::string::npos ? remainder : remainder.substr(0, slash);
  parsed.path = slash == std::string::npos ? "/" : remainder.substr(slash);
  const std::size_t colon = authority.rfind(':');
  if (colon != std::string::npos) {
    parsed.host = authority.substr(0, colon);
    try {
      parsed.port = std::stoi(authority.substr(colon + 1));
    } catch (...) {
      return parsed;
    }
  } else {
    parsed.host = authority;
  }
  parsed.ok = !parsed.host.empty() && parsed.port > 0 && parsed.port < 65536;
  return parsed;
}

void close_socket(SocketHandle handle) {
#if defined(_WIN32)
  closesocket(handle);
#else
  ::close(handle);
#endif
}

#if defined(_WIN32)
void ensure_winsock() {
  static std::once_flag flag;
  std::call_once(flag, [] {
    WSADATA data{};
    WSAStartup(MAKEWORD(2, 2), &data);
  });
}
#endif

std::string lowercase(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return value;
}

}  // namespace

void ReplayHttpClient::add(std::string url, HttpResponse response) {
  responses_[std::move(url)] = std::move(response);
}

void ReplayHttpClient::add_json(std::string url, int status, std::string body) {
  HttpResponse response;
  response.ok = status >= 200 && status < 300;
  response.status = status;
  response.body = std::move(body);
  response.final_url = url;
  responses_[std::move(url)] = std::move(response);
}

HttpResponse ReplayHttpClient::send(const HttpRequestSpec& request) {
  requested_.push_back(request.url);
  const auto exact = responses_.find(request.url);
  if (exact != responses_.end()) return exact->second;
  for (const auto& entry : responses_) {
    if (request.url.rfind(entry.first, 0) == 0) return entry.second;
  }
  HttpResponse response;
  response.error = "no replay fixture for " + request.url;
  return response;
}

void ReplayHttpClient::clear() {
  responses_.clear();
  requested_.clear();
}

HttpResponse SocketHttpClient::send(const HttpRequestSpec& request) {
  HttpResponse response;
  const ParsedUrl parsed = parse_url(request.url);
  if (!parsed.ok) {
    response.error = "unsupported or malformed URL";
    return response;
  }
  if (parsed.secure) {
    response.error =
        "HTTPS transport is not compiled into this build (rebuild with UIIICRDE_WITH_CURL)";
    return response;
  }
#if defined(_WIN32)
  ensure_winsock();
#endif
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* results = nullptr;
  const std::string port_text = std::to_string(parsed.port);
  if (getaddrinfo(parsed.host.c_str(), port_text.c_str(), &hints, &results) != 0 || results == nullptr) {
    response.error = "DNS resolution failed for " + parsed.host;
    return response;
  }
  SocketHandle handle = kInvalidSocket;
  for (addrinfo* candidate = results; candidate != nullptr; candidate = candidate->ai_next) {
    handle = ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
    if (handle == kInvalidSocket) continue;
    if (::connect(handle, candidate->ai_addr, static_cast<int>(candidate->ai_addrlen)) == 0) break;
    close_socket(handle);
    handle = kInvalidSocket;
  }
  freeaddrinfo(results);
  if (handle == kInvalidSocket) {
    response.error = "TCP connection failed to " + parsed.host + ":" + port_text;
    return response;
  }

#if defined(_WIN32)
  const DWORD timeout = static_cast<DWORD>(std::max(1000, request.timeout_ms));
  setsockopt(handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
  setsockopt(handle, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
  timeval timeout{};
  timeout.tv_sec = std::max(1, request.timeout_ms / 1000);
  timeout.tv_usec = 0;
  setsockopt(handle, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(handle, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif

  std::ostringstream head;
  head << request.method << ' ' << parsed.path << " HTTP/1.1\r\n";
  head << "Host: " << parsed.host << "\r\n";
  head << "Connection: close\r\n";
  head << "User-Agent: UIIICRDE/4.1 (local-first forensic workstation)\r\n";
  bool has_content_type = false;
  for (const auto& header : request.headers) {
    if (lowercase(header.first) == "content-type") has_content_type = true;
    head << header.first << ": " << header.second << "\r\n";
  }
  if (!request.body.empty()) {
    if (!has_content_type) head << "Content-Type: application/json\r\n";
    head << "Content-Length: " << request.body.size() << "\r\n";
  }
  head << "\r\n";
  const std::string head_text = head.str();
  std::string payload = head_text + request.body;
  std::size_t sent = 0;
  while (sent < payload.size()) {
    const int written = static_cast<int>(::send(handle, payload.data() + sent,
                                                static_cast<int>(payload.size() - sent), 0));
    if (written <= 0) break;
    sent += static_cast<std::size_t>(written);
  }
  std::string raw;
  char buffer[8192];
  while (true) {
    const int got = static_cast<int>(::recv(handle, buffer, sizeof(buffer), 0));
    if (got <= 0) break;
    raw.append(buffer, static_cast<std::size_t>(got));
    if (raw.size() > 16u << 20) break;
  }
  close_socket(handle);

  const std::size_t header_end = raw.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    response.error = "malformed HTTP response";
    return response;
  }
  const std::string header_block = raw.substr(0, header_end);
  response.body = raw.substr(header_end + 4);
  const std::size_t status_start = header_block.find(' ');
  if (status_start == std::string::npos) {
    response.error = "malformed HTTP status line";
    return response;
  }
  response.status = std::atoi(header_block.c_str() + status_start + 1);
  response.final_url = request.url;
  response.ok = response.status >= 200 && response.status < 300;
  if (!response.ok && response.body.empty()) {
    response.error = "HTTP status " + std::to_string(response.status);
  }
  return response;
}

namespace {
SocketHttpClient& socket_client() {
  static SocketHttpClient client;
  return client;
}
HttpClient* choose_default_client() {
  const char* forced = std::getenv("UIIICRDE_HTTP_TRANSPORT");
  if (forced != nullptr && std::string(forced) == "socket") return &socket_client();
  if (CurlCliHttpClient::available()) {
    static CurlCliHttpClient curl_client;
    return &curl_client;
  }
  return &socket_client();
}

HttpClient* g_default_client = choose_default_client();
}  // namespace

HttpClient* default_http_client() { return g_default_client; }

void set_default_http_client(HttpClient* client) {
  g_default_client = client == nullptr ? choose_default_client() : client;
}

}  // namespace uiiicrde
