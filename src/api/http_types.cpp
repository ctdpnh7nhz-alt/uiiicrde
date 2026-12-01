#include "uiiicrde/api/http_types.hpp"

#include <algorithm>
#include <cctype>

namespace uiiicrde {

std::string HttpRequest::header(std::string_view name) const {
  const std::string needle = [&] {
    std::string lower(name);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return lower;
  }();
  for (const auto& entry : headers) {
    std::string key = entry.first;
    std::transform(key.begin(), key.end(), key.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (key == needle) return entry.second;
  }
  return {};
}

Json HttpRequest::json_body() const {
  if (body.empty()) return Json::object();
  const auto parsed = Json::parse(body);
  return parsed.value_or(Json::object());
}

std::string HttpRequest::query_value(std::string_view name) const {
  const std::string needle(name);
  std::size_t position = 0;
  while (position < query.size()) {
    const std::size_t end = std::min(query.find('&', position), query.size());
    const std::string pair = query.substr(position, end - position);
    const std::size_t equals = pair.find('=');
    const std::string key = equals == std::string::npos ? pair : pair.substr(0, equals);
    if (key == needle) {
      return equals == std::string::npos ? std::string() : pair.substr(equals + 1);
    }
    position = end + 1;
  }
  return {};
}

HttpResponseData HttpResponseData::json(int status, const Json& body) {
  HttpResponseData response;
  response.status = status;
  response.body = body.dump();
  response.headers["Content-Type"] = "application/json; charset=utf-8";
  response.headers["Cache-Control"] = "no-store";
  response.headers["X-Content-Type-Options"] = "nosniff";
  return response;
}

HttpResponseData HttpResponseData::text(int status, std::string body, std::string content_type) {
  HttpResponseData response;
  response.status = status;
  response.body = std::move(body);
  response.headers["Content-Type"] = std::move(content_type);
  response.headers["Cache-Control"] = "no-store";
  return response;
}

HttpResponseData HttpResponseData::error(int status, std::string code, std::string message) {
  Json body = Json::object();
  body["success"] = false;
  body["error"] = Json::object();
  body["error"]["code"] = std::move(code);
  body["error"]["message"] = std::move(message);
  body["error"]["http_status"] = status;
  return json(status, body);
}

HttpResponseData HttpResponseData::file(const std::string& content, std::string content_type) {
  HttpResponseData response;
  response.status = 200;
  response.body = content;
  response.headers["Content-Type"] = std::move(content_type);
  response.headers["Cache-Control"] = "no-cache";
  return response;
}

}  // namespace uiiicrde
