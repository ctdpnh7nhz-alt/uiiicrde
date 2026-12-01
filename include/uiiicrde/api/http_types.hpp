// UIIICRDE v4.1 — loopback HTTP contracts.
#pragma once

#include <map>
#include <string>
#include <string_view>

#include "uiiicrde/core/json.hpp"
#include "uiiicrde/core/types.hpp"

namespace uiiicrde {

struct HttpRequest {
  std::string method;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::string body;
  std::string remote_addr;

  std::string header(std::string_view name) const;
  Json json_body() const;
  std::string query_value(std::string_view name) const;
};

struct HttpResponseData {
  int status = 200;
  std::string body;
  std::map<std::string, std::string> headers;

  static HttpResponseData json(int status, const Json& body);
  static HttpResponseData text(int status, std::string body,
                               std::string content_type = "text/plain; charset=utf-8");
  static HttpResponseData error(int status, std::string code, std::string message);
  static HttpResponseData file(const std::string& content, std::string content_type);
};

}  // namespace uiiicrde
