#include "ipc_bridge.hpp"

#if defined(_WIN32)

#include "uiiicrde/vault/auth_manager.hpp"

using namespace uiiicrde;

IpcBridge::IpcBridge(ApiRouter& router) : router_(router) {}

std::string IpcBridge::Handle(const std::string& request_json) {
  const auto parsed = Json::parse(request_json);
  Json response = Json::object();
  if (!parsed.has_value() || !parsed->is_object()) {
    response["requestId"] = "";
    response["status"] = 400;
    response["body"]["success"] = false;
    response["body"]["error"]["code"] = "IPC_MALFORMED";
    response["body"]["error"]["message"] = "IPC payload must be a JSON object";
    return response.dump();
  }
  const Json& message = *parsed;
  const std::string request_id = message.at("requestId").as_string_or("");
  response["requestId"] = request_id;

  HttpRequest request;
  request.method = message.at("method").as_string_or("GET");
  request.path = message.at("path").as_string_or("");
  request.query = message.at("query").as_string_or("");
  request.remote_addr = "webview2-ipc";
  // The desktop host is a trusted same-origin shell: it attaches the per-launch
  // bearer token itself, so the token never needs to cross the JS boundary for IPC.
  request.headers["X-UIIICRDE-Token"] = AuthManager::instance().token();
  if (message.at("body").is_object() || message.at("body").is_array()) {
    request.body = message.at("body").dump();
  }

  if (request.path.rfind("/api/", 0) != 0) {
    response["status"] = 403;
    response["body"]["success"] = false;
    response["body"]["error"]["code"] = "IPC_PATH_REJECTED";
    response["body"]["error"]["message"] = "the IPC bridge serves /api/ routes only";
    return response.dump();
  }

  HttpResponseData result;
  try {
    result = router_.handle(request);
  } catch (const std::exception& exception) {
    result = HttpResponseData::error(500, "IPC_EXCEPTION", exception.what());
  } catch (...) {
    result = HttpResponseData::error(500, "IPC_EXCEPTION", "unknown bridge failure");
  }

  response["status"] = result.status;
  const auto body = Json::parse(result.body);
  response["body"] = body.has_value() ? *body : Json(result.body);
  return response.dump();
}

#endif  // _WIN32
