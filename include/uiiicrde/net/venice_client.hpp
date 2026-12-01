// UIIICRDE v4.1 — Venice AI client (OpenAI-compatible chat completions with
// function calling, built-in web search/scraping and reasoning effort).
#pragma once

#include <string>
#include <vector>

#include "uiiicrde/core/json.hpp"
#include "uiiicrde/core/types.hpp"
#include "uiiicrde/net/http_client.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace uiiicrde {

struct VeniceTool {
  std::string name;
  std::string description;
  Json parameters = Json::object();
};

struct VeniceToolCall {
  std::string id;
  std::string name;
  Json arguments = Json::object();
  std::string raw_arguments;
};

struct VeniceTurn {
  bool ok = false;
  int http_status = 0;
  std::string model;
  std::string content;
  std::string thinking;
  std::string finish_reason;
  std::string error;
  std::vector<VeniceToolCall> tool_calls;
  Json usage = Json::object();
  Json raw = Json::object();
  bool e2ee = false;
  bool web_search_disabled = false;
};

class VeniceClient {
 public:
  VeniceClient(HttpClient* http, const SecretVault* vault);

  VeniceTurn chat(const std::vector<Json>& messages, const std::vector<VeniceTool>& tools,
                  const ExecutionPolicy& policy, const Json& options = Json::object());

  static std::string base_url();
  static std::string endpoint();
  static std::string default_model();
  // Venice is the only model provider; vision runs on the same endpoint with
  // multimodal message content. Override with UIIICRDE_VENICE_VISION_MODEL.
  static std::string vision_model();
  static Json venice_parameters(const Json& options);
  std::string resolve_key(std::string* error) const;

 private:
  HttpClient* http_ = nullptr;
  const SecretVault* vault_ = nullptr;
};

}  // namespace uiiicrde
