// UIIICRDE v4.1 — LLM client. Local Ollama is the default; Venice, OpenRouter,
// 7API and Gemini are reachable only when the execution policy explicitly allows
// external transmission, and their keys live in the DPAPI vault.
#pragma once

#include <string>
#include <vector>

#include "uiiicrde/core/json.hpp"
#include "uiiicrde/core/types.hpp"
#include "uiiicrde/net/http_client.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace uiiicrde {

struct LlmMessage {
  std::string role;
  std::string content;
};

struct LlmResponse {
  bool ok = false;
  std::string provider;
  std::string model;
  std::string content;
  std::string error;
  int http_status = 0;
  Json raw = Json::object();
  Json to_json() const;
};

class LlmClient {
 public:
  LlmClient(const SecretVault* vault, HttpClient* http);

  LlmResponse complete(const std::vector<LlmMessage>& messages, const ExecutionPolicy& policy,
                       Json options = Json::object());

  std::string resolve_provider(Json options) const;
  static std::string local_endpoint();
  static std::string endpoint_for(const std::string& provider);
  static std::string secret_name_for(const std::string& provider);
  bool provider_available(const std::string& provider) const;

 private:
  const SecretVault* vault_ = nullptr;
  HttpClient* http_ = nullptr;
};

}  // namespace uiiicrde
