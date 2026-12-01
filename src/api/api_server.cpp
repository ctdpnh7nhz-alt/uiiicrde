#include "uiiicrde/api/api_server.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <sstream>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
#else
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
#endif

namespace uiiicrde {
namespace {

constexpr std::size_t kMaxRequestBytes = 130ull * 1024ull * 1024ull;

void close_socket(SocketHandle handle) {
#if defined(_WIN32)
  closesocket(handle);
  WSACleanup();
#else
  ::close(handle);
#endif
}

std::string reason_phrase(int status) {
  switch (status) {
    case 200:
      return "OK";
    case 201:
      return "Created";
    case 204:
      return "No Content";
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 409:
      return "Conflict";
    case 413:
      return "Payload Too Large";
    case 423:
      return "Locked";
    case 500:
      return "Internal Server Error";
    case 501:
      return "Not Implemented";
    case 504:
      return "Gateway Timeout";
    default:
      return "OK";
  }
}

std::map<std::string, std::string> parse_headers(const std::string& block) {
  std::map<std::string, std::string> headers;
  const auto add_line = [&headers](const std::string& line) {
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) return;
    std::string key = line.substr(0, colon);
    std::string value = line.substr(colon + 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(0, 1);
    while (!value.empty() && (value.back() == '\r' || value.back() == ' ')) value.pop_back();
    if (!key.empty()) headers[key] = value;
  };
  std::size_t position = block.find("\r\n");
  if (position == std::string::npos) return headers;
  position += 2;
  while (position < block.size()) {
    const std::size_t end = block.find("\r\n", position);
    if (end == std::string::npos) {
      // The caller strips the terminating blank line, so the final header is
      // unterminated inside this string: it must still be parsed.
      add_line(block.substr(position));
      break;
    }
    add_line(block.substr(position, end - position));
    position = end + 2;
  }
  return headers;
}

}  // namespace

bool LocalApiServer::is_loopback(const std::string& address) {
  return address == "127.0.0.1" || address == "localhost" || address == "::1";
}

LocalApiServer::LocalApiServer(ApiRouter& router, std::string bind_address, int port)
    : router_(router), bind_address_(std::move(bind_address)), port_(port) {}

LocalApiServer::~LocalApiServer() { stop(); }

std::string LocalApiServer::url() const {
  return "http://" + (bind_address_ == "0.0.0.0" ? "127.0.0.1" : bind_address_) + ":" +
         std::to_string(port_);
}

bool LocalApiServer::start(std::string* error) {
  if (running_.load()) return true;
#if defined(_WIN32)
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
    if (error != nullptr) *error = "WSAStartup failed";
    return false;
  }
#endif
  const SocketHandle handle = ::socket(AF_INET, SOCK_STREAM, 0);
  if (handle == kInvalidSocket) {
    if (error != nullptr) *error = "socket() failed";
    return false;
  }
  int reuse = 1;
  setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(port_));
  if (bind_address_ == "0.0.0.0") {
    address.sin_addr.s_addr = INADDR_ANY;
  } else {
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  }
  if (::bind(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    if (error != nullptr) *error = "bind() failed on port " + std::to_string(port_);
    close_socket(handle);
    return false;
  }
  if (::listen(handle, 32) != 0) {
    if (error != nullptr) *error = "listen() failed";
    close_socket(handle);
    return false;
  }
  sockaddr_in bound{};
  socklen_t length = sizeof(bound);
  if (getsockname(handle, reinterpret_cast<sockaddr*>(&bound), &length) == 0) {
    port_ = ntohs(bound.sin_port);
  }
#if defined(_WIN32)
  listen_socket_ = static_cast<int>(handle);
#else
  listen_socket_ = handle;
#endif
  running_.store(true);
  accept_thread_ = std::thread([this] { accept_loop(); });
  return true;
}

void LocalApiServer::stop() {
  if (!running_.exchange(false)) return;
  if (listen_socket_ >= 0) {
#if defined(_WIN32)
    closesocket(static_cast<SocketHandle>(listen_socket_));
#else
    ::shutdown(listen_socket_, SHUT_RDWR);
    ::close(listen_socket_);
#endif
    listen_socket_ = -1;
  }
  if (accept_thread_.joinable()) accept_thread_.join();
}

void LocalApiServer::accept_loop() {
  while (running_.load()) {
#if defined(_WIN32)
    const SocketHandle listener = static_cast<SocketHandle>(listen_socket_);
#else
    const SocketHandle listener = listen_socket_;
#endif
    if (listener == kInvalidSocket) break;
    sockaddr_in client{};
    socklen_t length = sizeof(client);
    const SocketHandle connection =
        ::accept(listener, reinterpret_cast<sockaddr*>(&client), &length);
    if (connection == kInvalidSocket) {
      if (!running_.load()) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      continue;
    }
    std::thread([this, connection] {
      handle_connection(static_cast<int>(connection));
    }).detach();
  }
}

void LocalApiServer::handle_connection(int socket_value) {
  const SocketHandle handle = static_cast<SocketHandle>(socket_value);
  std::string raw;
  char buffer[16384];
  std::size_t header_end = std::string::npos;
  std::size_t content_length = 0;
  while (true) {
    const int got = static_cast<int>(::recv(handle, buffer, sizeof(buffer), 0));
    if (got <= 0) break;
    raw.append(buffer, static_cast<std::size_t>(got));
    if (raw.size() > kMaxRequestBytes) break;
    if (header_end == std::string::npos) {
      header_end = raw.find("\r\n\r\n");
      if (header_end != std::string::npos) {
        const auto headers = parse_headers(raw.substr(0, header_end));
        const auto it = headers.find("Content-Length");
        if (it != headers.end()) content_length = static_cast<std::size_t>(std::atoll(it->second.c_str()));
        if (content_length > kMaxRequestBytes) break;
      }
    }
    if (header_end != std::string::npos && raw.size() >= header_end + 4 + content_length) break;
  }

  HttpResponseData response;
  if (header_end == std::string::npos) {
    response = HttpResponseData::error(400, "HTTP_MALFORMED", "incomplete request headers");
  } else if (raw.size() > kMaxRequestBytes) {
    response = HttpResponseData::error(413, "PAYLOAD_TOO_LARGE", "request body exceeds 130 MiB");
  } else {
    const std::string head = raw.substr(0, header_end);
    const std::size_t first_space = head.find(' ');
    HttpRequest request;
    if (first_space != std::string::npos) {
      request.method = head.substr(0, first_space);
      const std::size_t second_space = head.find(' ', first_space + 1);
      const std::string target = head.substr(first_space + 1, second_space - first_space - 1);
      const std::size_t query_at = target.find('?');
      request.path = query_at == std::string::npos ? target : target.substr(0, query_at);
      request.query = query_at == std::string::npos ? "" : target.substr(query_at + 1);
    }
    request.headers = parse_headers(head);
    request.body = raw.substr(header_end + 4, content_length);
    try {
      response = router_.handle(request);
    } catch (const std::exception& exception) {
      response = HttpResponseData::error(500, "ROUTER_EXCEPTION", exception.what());
    } catch (...) {
      response = HttpResponseData::error(500, "ROUTER_EXCEPTION", "unknown router failure");
    }
  }

  std::ostringstream output;
  output << "HTTP/1.1 " << response.status << ' ' << reason_phrase(response.status) << "\r\n";
  output << "Content-Length: " << response.body.size() << "\r\n";
  output << "Connection: close\r\n";
  output << "X-Frame-Options: SAMEORIGIN\r\n";
  output << "Referrer-Policy: no-referrer\r\n";
  if (response.headers.find("Content-Type") == response.headers.end()) {
    output << "Content-Type: application/json; charset=utf-8\r\n";
  }
  for (const auto& header : response.headers) {
    output << header.first << ": " << header.second << "\r\n";
  }
  output << "\r\n";
  const std::string head = output.str();
  std::size_t sent = 0;
  const std::string payload = head + response.body;
  while (sent < payload.size()) {
    const int written = static_cast<int>(::send(handle, payload.data() + sent,
                                                static_cast<int>(payload.size() - sent), 0));
    if (written <= 0) break;
    sent += static_cast<std::size_t>(written);
  }
  close_socket(handle);
}

}  // namespace uiiicrde
