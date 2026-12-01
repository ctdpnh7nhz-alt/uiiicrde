#include "uiiicrde/net/venice_client.hpp"

#include <cstdlib>

namespace uiiicrde {
namespace {

std::string env_or(const char* name, const std::string& fallback) {
  const char* value = std::getenv(name);
  return value == nullptr || *value == '\0' ? fallback : std::string(value);
}

}  // namespace

VeniceClient::VeniceClient(HttpClient* http, const SecretVault* vault)
    : http_(http), vault_(vault) {}

std::string VeniceClient::base_url() { return "https://api.venice.ai/api/v1"; }

std::string VeniceClient::endpoint() { return base_url() + "/chat/completions"; }

std::string VeniceClient::default_model() {
  return env_or("UIIICRDE_VENICE_MODEL", "e2ee-deepseek-v4-1-flash-1017-abliterated");
}

std::string VeniceClient::vision_model() {
  return env_or("UIIICRDE_VENICE_VISION_MODEL", "qwen3-vl-235b-a22b");
}

Json VeniceClient::venice_parameters(const Json& options) {
  Json parameters = Json::object();
  parameters["enable_web_search"] = options.at("web_search").as_string_or("auto");
  parameters["enable_web_scraping"] = options.at("web_scraping").as_bool(true);
  parameters["enable_web_citations"] = options.at("citations").as_bool(true);
  parameters["include_venice_system_prompt"] = false;
  parameters["strip_thinking_response"] = false;
  parameters["disable_thinking"] = !options.at("thinking").as_bool(true);
  return parameters;
}

std::string VeniceClient::resolve_key(std::string* error) const {
  std::string vault_error;
  if (vault_ != nullptr) {
    const auto stored = vault_->load_secret("VENICE_API_KEY", &vault_error);
    if (stored.has_value() && !stored->empty()) return *stored;
  }
  const std::string from_env = env_or("VENICE_API_KEY", "");
  if (!from_env.empty()) return from_env;
  if (error != nullptr) {
    *error = "No analysis gateway credential is configured. Add it under Settings → Gateway "
             "(stored encrypted) or export VENICE_API_KEY.";
  }
  return {};
}

VeniceTurn VeniceClient::chat(const std::vector<Json>& messages, const std::vector<VeniceTool>& tools,
                              const ExecutionPolicy& policy, const Json& options) {
  VeniceTurn turn;
  turn.model = options.at("model").as_string_or(default_model());
  turn.e2ee = turn.model.rfind("e2ee-", 0) == 0;

  if (!policy.allow_external_transmission) {
    turn.http_status = static_cast<int>(HttpStatus::Forbidden);
    turn.error = "EXTERNAL_TRANSMISSION_BLOCKED: enable external transmission for this run before "
                 "calling Venice AI.";
    return turn;
  }
  std::string key_error;
  const std::string key = resolve_key(&key_error);
  if (key.empty()) {
    turn.http_status = static_cast<int>(HttpStatus::BadRequest);
    turn.error = key_error;
    return turn;
  }
  if (http_ == nullptr) {
    turn.error = "HTTP_TRANSPORT_UNAVAILABLE";
    return turn;
  }

  Json body = Json::object();
  body["model"] = turn.model;
  body["messages"] = Json::array();
  for (const Json& message : messages) body["messages"].push_back(message);
  body["tools"] = Json::array();
  for (const VeniceTool& tool : tools) {
    Json definition = Json::object();
    definition["type"] = "function";
    definition["function"]["name"] = tool.name;
    definition["function"]["description"] = tool.description;
    definition["function"]["parameters"] = tool.parameters;
    body["tools"].push_back(definition);
  }
  if (!tools.empty()) {
    body["tool_choice"] = options.at("tool_choice").as_string_or("auto");
    body["parallel_tool_calls"] = false;
  }
  body["temperature"] = options.at("temperature").as_double(0.2);
  body["max_tokens"] = options.at("max_tokens").as_int64(4096);
  body["reasoning_effort"] = options.at("reasoning_effort").as_string_or("high");
  Json parameters = venice_parameters(options);
  if (turn.e2ee) {
    // E2EE models deliberately disable Venice's system prompt and web search.
    parameters["enable_web_search"] = "off";
    parameters["enable_web_scraping"] = false;
    turn.web_search_disabled = true;
  }
  body["venice_parameters"] = parameters;

  HttpRequestSpec request;
  request.url = endpoint();
  request.method = "POST";
  request.timeout_ms = static_cast<int>(options.at("timeout_ms").as_int64(120000));
  request.headers = {{"Authorization", "Bearer " + key},
                     {"Content-Type", "application/json"},
                     {"Accept", "application/json"}};
  request.body = body.dump();
  const HttpResponse response = http_->send(request);
  turn.http_status = response.status;
  if (!response.ok) {
    turn.error = response.error.empty()
                     ? "Venice AI returned HTTP " + std::to_string(response.status) + ": " +
                           response.body.substr(0, 400)
                     : response.error;
    const auto error_body = Json::parse(response.body);
    if (error_body.has_value() && error_body->at("error").is_object()) {
      const std::string message = error_body->at("error").at("message").as_string_or("");
      if (!message.empty()) turn.error = message;
    }
    return turn;
  }
  const auto parsed = Json::parse(response.body);
  if (!parsed.has_value()) {
    turn.error = "VENICE_RESPONSE_NOT_JSON";
    return turn;
  }
  turn.raw = *parsed;
  turn.usage = parsed->at("usage");
  const Json& choice = parsed->at("choices").at(0);
  turn.finish_reason = choice.at("finish_reason").as_string_or("");
  const Json& message = choice.at("message");
  turn.content = message.at("content").as_string_or("");
  if (turn.content.empty() && message.at("content").is_array()) {
    for (const Json& part : message.at("content").items()) {
      if (part.at("text").is_string()) turn.content += part.at("text").as_string();
    }
  }
  turn.thinking = message.at("reasoning_content").as_string_or("");
  if (turn.thinking.empty()) turn.thinking = message.at("reasoning").as_string_or("");
  if (turn.thinking.empty()) turn.thinking = message.at("thinking").as_string_or("");
  for (const Json& call : message.at("tool_calls").items()) {
    VeniceToolCall parsed_call;
    parsed_call.id = call.at("id").as_string_or("");
    parsed_call.name = call.at("function").at("name").as_string_or("");
    parsed_call.raw_arguments = call.at("function").at("arguments").as_string_or("{}");
    const auto arguments = Json::parse(parsed_call.raw_arguments);
    parsed_call.arguments = arguments.has_value() ? *arguments : Json::object();
    if (!parsed_call.name.empty()) turn.tool_calls.push_back(std::move(parsed_call));
  }
  turn.ok = true;
  return turn;
}

}  // namespace uiiicrde
