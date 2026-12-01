// UIIICRDE v4.1 — HTTPS transport via the system curl binary.
//
// The portable build has no TLS stack of its own. When libcurl is not compiled in
// (UIIICRDE_WITH_CURL), this transport shells out to the platform curl with a
// private config file so API keys never appear in the process argument list.
#pragma once

#include <string>

#include "uiiicrde/net/http_client.hpp"

namespace uiiicrde {

class CurlCliHttpClient final : public HttpClient {
 public:
  HttpResponse send(const HttpRequestSpec& request) override;
  std::string transport_name() const override { return "curl-cli"; }
  static bool available();
  static std::string executable_path();
};

}  // namespace uiiicrde
