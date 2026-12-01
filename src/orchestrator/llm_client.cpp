#include "uiiicrde/orchestrator/llm_client.hpp"

#include <algorithm>

namespace uiiicrde {

Json LlmResponse::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  json["provider"] = provider;
  json["model"] = model;
  json["http_status"] = http_status;
  if (!error.empty()) json["error"] = error;
  json["content_bytes"] = static_cast<std::int64_t>(content.size());
  return json;
}

LlmClient::LlmClient(const SecretVault* vault, HttpClient* http) : vault_(vault), http_(http) {}

std::string LlmClient::local_endpoint() {
  return "http://127.0.0.1:11434/v1/chat/completions";
}

std::string LlmClient::endpoint_for(const std::string& provider) {
  if (provider == "local" || provider == "ollama") return local_endpoint();
  if (provider == "venice") return "https://api.venice.ai/api/v1/chat/completions";
  if (provider == "openrouter") return "https://openrouter.ai/api/v1/chat/completions";
  if (provider == "sevenapi" || provider == "7api") return "https://api.7api.ai/v1/chat/completions";
  if (provider == "gemini") {
    return "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions";
  }
  return {};
}

std::string LlmClient::secret_name_for(const std::string& provider) {
  if (provider == "venice") return "venice";
  if (provider == "openrouter") return "openrouter";
  if (provider == "sevenapi" || provider == "7api") return "sevenapi";
  if (provider == "gemini") return "gemini";
  return {};
}

std::string LlmClient::resolve_provider(Json options) const {
  const std::string requested = options.at("provider").as_string_or("");
  if (!requested.empty()) return requested;
  if (options.at("use_external").as_bool(false)) {
    for (const char* provider : {"venice", "openrouter", "sevenapi", "gemini"}) {
      if (provider_available(provider)) return provider;
    }
  }
  return "local";
}

bool LlmClient::provider_available(const std::string& provider) const {
  if (provider == "local" || provider == "ollama") return true;
  if (vault_ == nullptr) return false;
  const std::string name = secret_name_for(provider);
  if (name.empty()) return false;
  return vault_->has_secret(name);
}

LlmResponse LlmClient::complete(const std::vector<LlmMessage>& messages,
                                const ExecutionPolicy& policy, Json options) {
  LlmResponse response;
  if (http_ == nullptr) {
    response.error = "no HTTP transport is attached";
    return response;
  }
  const std::string provider = resolve_provider(options);
  const std::string endpoint = endpoint_for(provider);
  if (endpoint.empty()) {
    response.error = "unknown LLM provider '" + provider + "'";
    return response;
  }
  response.provider = provider;
  const std::string model =
      options.at("model").as_string_or(provider == "local" ? "llama3.2" : "default");
  response.model = model;

  if (provider != "local" && provider != "ollama") {
    if (!policy.allow_external_transmission) {
      response.error =
          "external LLM provider blocked: allow_external_transmission is false";
      return response;
    }
    if (!provider_available(provider)) {
      response.error = "provider '" + provider + "' has no key stored in the vault";
      return response;
    }
  }

  Json body = Json::object();
  body["model"] = model;
  Json message_array = Json::array();
  for (const LlmMessage& message : messages) {
    Json item = Json::object();
    item["role"] = message.role;
    item["content"] = message.content;
    message_array.push_back(item);
  }
  body["messages"] = message_array;
  body["temperature"] = options.at("temperature").is_number() ? options.at("temperature").as_double() : 0.15;
  body["stream"] = false;

  HttpRequestSpec request;
  request.url = endpoint;
  request.method = "POST";
  request.body = body.dump();
  request.timeout_ms = static_cast<int>(
      options.at("timeout_ms").as_int64(provider == "local" ? 30000 : 60000));
  request.headers.emplace_back("Content-Type", "application/json");
  if (provider != "local" && provider != "ollama" && vault_ != nullptr) {
    std::string error;
    const auto key = vault_->load_secret(secret_name_for(provider), &error);
    if (!key.has_value()) {
      response.error = "vault read failed: " + error;
      return response;
    }
    request.headers.emplace_back("Authorization", "Bearer " + *key);
  }
  const HttpResponse http_response = http_->send(request);
  response.http_status = http_response.status;
  if (!http_response.ok) {
    response.error = http_response.error.empty()
                         ? "provider returned HTTP " + std::to_string(http_response.status)
                         : http_response.error;
    return response;
  }
  const auto parsed = Json::parse(http_response.body);
  if (!parsed.has_value()) {
    response.error = "provider returned a non-JSON body";
    return response;
  }
  response.raw = *parsed;
  const Json& content = parsed->at("choices").at(0).at("message").at("content");
  if (!content.is_string()) {
    response.error = "provider response did not contain choices[0].message.content";
    return response;
  }
  response.content = content.as_string();
  response.ok = true;
  return response;
}

}  // namespace uiiicrde
