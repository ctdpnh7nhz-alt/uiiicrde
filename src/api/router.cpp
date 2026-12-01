#include "uiiicrde/api/router.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <set>
#include <thread>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/orchestrator/agent.hpp"
#include "uiiicrde/orchestrator/ai_orchestrator.hpp"
#include "uiiicrde/providers/provider_catalog.hpp"
#include "uiiicrde/sandbox/case_sandbox.hpp"
#include "uiiicrde/tools/tool_bridge.hpp"
#include "uiiicrde/vault/auth_manager.hpp"

namespace uiiicrde {
namespace {

std::vector<std::string> split_path(const std::string& path) {
  std::vector<std::string> segments;
  std::string current;
  for (const char c : path) {
    if (c == '/') {
      if (!current.empty()) segments.push_back(current);
      current.clear();
    } else {
      current.push_back(c);
    }
  }
  if (!current.empty()) segments.push_back(current);
  return segments;
}

bool ends_with_ci(const std::string& value, const std::string& suffix) {
  if (value.size() < suffix.size()) return false;
  std::string tail = value.substr(value.size() - suffix.size());
  std::transform(tail.begin(), tail.end(), tail.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return tail == suffix;
}

std::string sanitize_filename(std::string name) {
  const std::size_t separator = name.find_last_of("/\\");
  if (separator != std::string::npos) name.erase(0, separator + 1);
  std::string clean;
  for (const char character : name) {
    const unsigned char code = static_cast<unsigned char>(character);
    if (code < 0x20) continue;
    if (character == ':' || character == '*' || character == '?' || character == '"' ||
        character == '<' || character == '>' || character == '|') {
      continue;
    }
    clean.push_back(character);
  }
  clean = modules::trim(clean);
  if (clean.empty() || clean == "." || clean == "..") clean = "evidence.bin";
  if (clean.size() > 160) clean.resize(160);
  return clean;
}

std::string content_type_for(const std::filesystem::path& path) {
  const std::string extension = [&] {
    std::string value = path.extension().string();
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
  }();
  if (extension == ".html" || extension == ".htm") return "text/html; charset=utf-8";
  if (extension == ".css") return "text/css; charset=utf-8";
  if (extension == ".js") return "text/javascript; charset=utf-8";
  if (extension == ".json") return "application/json; charset=utf-8";
  if (extension == ".svg") return "image/svg+xml";
  if (extension == ".woff2") return "font/woff2";
  if (extension == ".woff") return "font/woff";
  if (extension == ".png") return "image/png";
  if (extension == ".jpg" || extension == ".jpeg") return "image/jpeg";
  if (extension == ".ico") return "image/x-icon";
  return "application/octet-stream";
}

}  // namespace

ApiRouter::ApiRouter(ForensicDatabase& database, ModuleRegistry& registry,
                     EvidenceIngestor& ingestor, SecretVault& vault,
                     std::filesystem::path ui_root)
    : database_(database),
      registry_(registry),
      ingestor_(ingestor),
      vault_(vault),
      ui_root_(std::move(ui_root)),
      started_millis_(unix_millis_now()) {}

ExecutionPolicy ApiRouter::policy_from_json(const Json& json) {
  ExecutionPolicy policy;
  policy.allow_external_transmission = json.at("allow_external_transmission").as_bool(false);
  policy.permit_warrant_unlock = json.at("permit_warrant_unlock").as_bool(false);
  policy.warrant_bundle_sha256 = json.at("warrant_bundle_sha256").as_string_or("");
  policy.founder_signature = json.at("founder_signature").as_string_or("");
  policy.founder_signature_secondary = json.at("founder_signature_secondary").as_string_or("");
  policy.authorized_by = json.at("authorized_by").as_string_or("analyst");
  policy.notes = json.at("notes").as_string_or("");
  return policy;
}

HttpResponseData ApiRouter::handle(const HttpRequest& request) {
  if (request.path.rfind("/api/", 0) == 0) {
    const std::string token = request.header("X-UIIICRDE-Token");
    if (!AuthManager::instance().verify(token)) {
      return HttpResponseData::error(401, "UNAUTHORIZED",
                                     "missing or invalid X-UIIICRDE-Token bearer token");
    }
    return handle_api(request);
  }
  if (request.method != "GET") {
    return HttpResponseData::error(405, "METHOD_NOT_ALLOWED", "static layer is read-only");
  }
  return handle_static(request);
}

HttpResponseData ApiRouter::handle_static(const HttpRequest& request) {
  std::string relative = request.path == "/" ? "index.html" : request.path;
  if (!relative.empty() && relative.front() == '/') relative.erase(0, 1);
  if (relative.find("..") != std::string::npos) {
    return HttpResponseData::error(400, "PATH_REJECTED", "path traversal rejected");
  }
  const std::filesystem::path candidate = ui_root_ / relative;
  if (!paths::is_within(ui_root_, candidate)) {
    return HttpResponseData::error(403, "PATH_OUTSIDE_UI", "path outside the UI root");
  }
  std::ifstream input(candidate, std::ios::binary);
  if (!input) {
    return HttpResponseData::error(404, "UI_FILE_NOT_FOUND", "no such UI asset: " + relative);
  }
  std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  return HttpResponseData::file(content, content_type_for(candidate));
}

HttpResponseData ApiRouter::health() {
  Json body = Json::object();
  body["success"] = true;
  body["product"] = kProductName;
  body["version"] = kProductVersion;
  body["codename"] = kProductCodename;
  body["uptime_ms"] = unix_millis_now() - started_millis_;
  body["hardware_threads"] = static_cast<std::int64_t>(std::thread::hardware_concurrency());
  body["modules_registered"] = static_cast<std::int64_t>(registry_.size());
  body["locked_modules"] = Json::array();
  for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
    body["locked_modules"].push_back(module_id);
  }
  body["local_only"] = true;
  body["storage_root"] = paths::storage_root().generic_string();
  body["vault_backend"] = vault_.using_dpapi() ? "windows-dpapi" : "chacha20-hmac";
  body["sqlite"] = "3.50.4-amalgamation";
  body["dossier_schema"] = kDossierSchemaVersion;
  return HttpResponseData::json(200, body);
}

bool ApiRouter::case_exists(const std::string& case_id) const {
  return database_.get_case(case_id).has_value();
}

std::vector<EvidenceRef> ApiRouter::evidence_refs(const std::string& case_id) const {
  std::vector<EvidenceRef> refs;
  for (const EvidenceRecord& record : database_.list_evidence(case_id)) {
    refs.push_back(record.to_ref());
  }
  return refs;
}

void ApiRouter::persist_findings(const std::string& case_id, const ModuleResult& result) {
  std::set<std::string> existing;
  for (const FindingRecord& record : database_.list_findings(case_id)) {
    existing.insert(record.title + '\x1f' + record.value);
  }
  for (const Finding& finding : result.findings) {
    const std::string identity = finding.title + '\x1f' + finding.value;
    if (!existing.insert(identity).second) continue;
    database_.insert_finding(case_id, 0, result.module_id, result.module_name,
                             std::string(to_string(finding.tier)), finding.title, finding.value,
                             finding.confidence,
                             finding.source.has_value() ? finding.source->url : "",
                             finding.source.has_value() ? finding.source->retrieved_utc : "");
  }
}

HttpResponseData ApiRouter::create_case(const Json& body) {
  const std::string title = body.at("title").as_string_or("");
  if (title.empty() || title.size() > 200) {
    return HttpResponseData::error(400, "CASE_TITLE_INVALID",
                                   "title is required and must be <= 200 characters");
  }
  const std::string case_id = database_.create_case(
      title, body.at("summary").as_string_or(""),
      body.at("created_by").as_string_or("analyst"),
      body.at("classification").as_string_or("UNCLASSIFIED"));
  if (case_id.empty()) {
    return HttpResponseData::error(500, "CASE_CREATE_FAILED", database_.last_error());
  }
  database_.log_audit(body.at("created_by").as_string_or("analyst"), "CASE_CREATE", case_id);
  const auto record = database_.get_case(case_id);
  Json response = Json::object();
  response["success"] = true;
  response["case"] = record.has_value() ? record->to_json() : Json::object();
  return HttpResponseData::json(201, response);
}

HttpResponseData ApiRouter::list_cases() {
  Json array = Json::array();
  for (const CaseRecord& record : database_.list_cases()) array.push_back(record.to_json());
  Json body = Json::object();
  body["success"] = true;
  body["cases"] = array;
  body["count"] = static_cast<std::int64_t>(array.size());
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::ingest_evidence(const std::string& case_id,
                                            const HttpRequest& request) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  const Json body = request.json_body();
  std::filesystem::path source;
  std::filesystem::path temporary;
  if (body.at("path").is_string()) {
    source = body.at("path").as_string();
  } else if (!request.body.empty() && !request.header("X-UIIICRDE-Filename").empty()) {
    std::string error;
    const std::filesystem::path staging =
        paths::storage_root() / "incoming" / crypto::random_token_hex(8);
    if (!paths::ensure_directory(staging.parent_path(), &error)) {
      return HttpResponseData::error(500, "STAGING_FAILED", error);
    }
    temporary = staging;
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) {
      return HttpResponseData::error(500, "STAGING_FAILED", "cannot stage uploaded evidence");
    }
    output.write(request.body.data(), static_cast<std::streamsize>(request.body.size()));
    source = temporary;
  } else {
    return HttpResponseData::error(400, "EVIDENCE_SOURCE_REQUIRED",
                                   "supply {\"path\":\"...\"} or a binary body with "
                                   "X-UIIICRDE-Filename");
  }
  std::string media_type = body.at("media_type").as_string_or("");
  std::string original_name;
  if (temporary.empty()) {
    original_name = source.filename().string();
  } else {
    original_name = sanitize_filename(request.header("X-UIIICRDE-Filename"));
    if (media_type.empty()) {
      media_type = request.header("Content-Type");
      const std::size_t terminator = media_type.find(';');
      if (terminator != std::string::npos) media_type.resize(terminator);
      media_type = modules::trim(media_type);
    }
    // A browser may declare a generic type; the bytes are authoritative.
    const std::string detected = EvidenceIngestor::detect_media_type(source);
    if (detected != "application/octet-stream" &&
        (media_type.empty() || media_type == "application/octet-stream" ||
         media_type == "text/plain")) {
      media_type = detected;
    } else if (media_type.empty() || media_type == "application/octet-stream") {
      if (ends_with_ci(original_name, ".txt") || ends_with_ci(original_name, ".log") ||
          ends_with_ci(original_name, ".md")) {
        media_type = "text/plain";
      } else if (ends_with_ci(original_name, ".csv")) {
        media_type = "text/csv";
      } else if (ends_with_ci(original_name, ".json")) {
        media_type = "application/json";
      } else if (ends_with_ci(original_name, ".eml")) {
        media_type = "message/rfc822";
      }
    }
  }
  const auto result = ingestor_.ingest(case_id, source, body.at("actor").as_string_or("analyst"),
                                       media_type, body.at("notes").as_string_or(""),
                                       original_name);
  if (!temporary.empty()) {
    std::error_code ec;
    std::filesystem::remove(temporary, ec);
  }
  if (!result.ok) {
    return HttpResponseData::error(static_cast<int>(result.http_status), result.error.code,
                                   result.error.message);
  }
  Json response = Json::object();
  response["success"] = true;
  response["duplicate"] = result.duplicate;
  response["evidence"] = result.record.to_json();
  response["has_valid_human_review"] = database_.has_valid_human_review(case_id);
  return HttpResponseData::json(static_cast<int>(result.http_status), response);
}

HttpResponseData ApiRouter::custody(const std::string& case_id) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  std::string error;
  const bool chain_ok = database_.verify_custody_chain(case_id, &error);
  Json events = Json::array();
  for (const CustodyEvent& event : database_.custody_ledger(case_id)) {
    events.push_back(event.to_json());
  }
  Json body = Json::object();
  body["success"] = true;
  body["case_id"] = case_id;
  body["chain_valid"] = chain_ok;
  body["chain_error"] = error;
  body["events"] = events;
  Json evidence = Json::array();
  for (const EvidenceRecord& record : database_.list_evidence(case_id)) {
    evidence.push_back(record.to_json());
  }
  body["evidence"] = evidence;
  body["has_valid_human_review"] = database_.has_valid_human_review(case_id);
  body["evidence_digest"] = database_.current_evidence_digest(case_id);
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::review(const std::string& case_id, const Json& body) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  const std::string reviewer = body.at("reviewer").as_string_or("");
  const std::string statement = body.at("statement").as_string_or("");
  if (reviewer.empty() || statement.empty()) {
    return HttpResponseData::error(400, "REVIEW_FIELDS_REQUIRED",
                                   "reviewer and statement are required");
  }
  if (database_.list_evidence(case_id).empty()) {
    return HttpResponseData::error(409, "REVIEW_NO_EVIDENCE",
                                   "cannot sign off a case with no evidence");
  }
  const std::int64_t id = database_.record_human_review(case_id, reviewer, statement);
  if (id == 0) {
    return HttpResponseData::error(500, "REVIEW_PERSIST_FAILED", database_.last_error());
  }
  database_.append_custody_event(case_id, 0, "HUMAN_REVIEW", reviewer, statement);
  database_.log_audit(reviewer, "HUMAN_REVIEW", "review " + std::to_string(id));
  const auto review_record = database_.latest_human_review(case_id);
  Json response = Json::object();
  response["success"] = true;
  response["review"] = review_record.has_value() ? review_record->to_json() : Json::object();
  return HttpResponseData::json(201, response);
}

HttpResponseData ApiRouter::modules() const {
  Json array = Json::array();
  for (const ModuleDescriptor& descriptor : registry_.list_all()) {
    array.push_back(descriptor.to_json());
  }
  const auto counts = registry_.status_counts();
  Json body = Json::object();
  body["success"] = true;
  body["modules"] = array;
  body["count"] = static_cast<std::int64_t>(array.size());
  body["status_counts"] = Json::object();
  body["status_counts"]["FUNCTIONAL"] =
      static_cast<std::int64_t>(counts.at(ModuleStatus::Functional));
  body["status_counts"]["PARTIAL"] = static_cast<std::int64_t>(counts.at(ModuleStatus::Partial));
  body["status_counts"]["LOCKED_HTTP_423"] =
      static_cast<std::int64_t>(counts.at(ModuleStatus::LockedHttp423));
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::run_module(int module_id, const Json& body) {
  const std::string case_id = body.at("case_id").as_string_or("");
  if (!case_id.empty() && !case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  ModuleContext context;
  context.case_id = case_id;
  context.params = body.at("params");
  context.policy = policy_from_json(body.at("policy"));
  context.actor = context.policy.authorized_by.empty() ? "analyst" : context.policy.authorized_by;
  context.database = &database_;
  if (!case_id.empty()) {
    context.evidence = evidence_refs(case_id);
    context.workspace = paths::case_workspace(case_id);
  }
  const SecretVault* vault = &vault_;
  context.secret_lookup = [vault](const std::string& name) {
    std::string error;
    return vault->load_secret(name, &error);
  };
  const ModuleResult result = registry_.dispatch(module_id, context);
  if (!case_id.empty() && result.success) {
    persist_findings(case_id, result);
    database_.append_custody_event(case_id, 0, "MODULE_EXECUTED", context.actor,
                                   "module=" + std::to_string(module_id) + " name=" +
                                       result.module_name);
  }
  database_.log_audit(context.actor, "MODULE_RUN", std::to_string(module_id),
                      context.policy.allow_external_transmission ? "external-opt-in" : "local-only",
                      crypto::to_hex(crypto::sha256(body.dump())));
  Json response = Json::object();
  response["success"] = result.success;
  response["result"] = result.to_json();
  if (!result.error.ok()) response["error"] = result.error.to_json();
  return HttpResponseData::json(static_cast<int>(result.http_status), response);
}

HttpResponseData ApiRouter::orchestrate(const Json& body) {
  const std::string case_id = body.at("case_id").as_string_or("");
  const std::string prompt = body.at("prompt").as_string_or("");
  if (case_id.empty() || prompt.empty()) {
    return HttpResponseData::error(400, "ORCHESTRATOR_INPUT_REQUIRED",
                                   "case_id and prompt are required");
  }
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  ExecutionPolicy policy = policy_from_json(body.at("policy"));
  if (!body.at("policy").is_object() && body.at("allow_external_transmission").is_bool()) {
    policy.allow_external_transmission = body.at("allow_external_transmission").as_bool();
  }
  AiOrchestrator orchestrator(registry_, &database_, &vault_, default_http_client());
  OrchestratorReport report =
      orchestrator.run(case_id, prompt, policy, evidence_refs(case_id),
                       body.at("use_llm").as_bool(true), body.at("llm"));
  Json response = Json::object();
  response["success"] = report.ok;
  response["report"] = report.to_json();
  if (!report.error.ok()) response["error"] = report.error.to_json();
  return HttpResponseData::json(static_cast<int>(report.http_status), response);
}

HttpResponseData ApiRouter::agent_tools() const {
  Json tools = Json::array();
  for (const VeniceTool& tool : AgentOrchestrator::tools()) {
    Json item = Json::object();
    item["name"] = tool.name;
    item["description"] = tool.description;
    item["parameters"] = tool.parameters;
    tools.push_back(item);
  }
  Json body = Json::object();
  body["success"] = true;
  body["provider"] = "analysis-gateway";
  body["tools"] = tools;
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::gateway_settings() const {
  Json body = Json::object();
  body["success"] = true;
  body["configured"] = vault_.has_secret("VENICE_API_KEY");
  body["endpoint"] = "api.venice.ai";
  body["tls"] = true;
  body["credential_storage"] = vault_.using_dpapi() ? "windows-dpapi" : "chacha20-hmac-0600";
  body["capabilities"] = Json::object();
  body["capabilities"]["web_retrieval"] = true;
  body["capabilities"]["document_reading"] = true;
  body["capabilities"]["isolated_terminal"] = true;
  HttpClient* client = default_http_client();
  body["transport"] = client == nullptr ? "unavailable" : client->transport_name();
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::update_gateway(const HttpRequest& request) {
  const std::string actor = "ui-analyst";
  if (request.method == "DELETE") {
    std::string error;
    if (!vault_.delete_secret("VENICE_API_KEY", &error)) {
      return HttpResponseData::error(500, "CREDENTIAL_DELETE_FAILED", error);
    }
    database_.log_audit(actor, "GATEWAY_CREDENTIAL_REMOVED", "gateway", "vault", "-");
    Json body = Json::object();
    body["success"] = true;
    body["configured"] = false;
    return HttpResponseData::json(200, body);
  }
  const Json payload = request.json_body();
  std::string credential = payload.at("credential").as_string_or("");
  while (!credential.empty() && (credential.front() == ' ' || credential.front() == '\n' ||
                                 credential.front() == '\r' || credential.front() == '\t')) {
    credential.erase(credential.begin());
  }
  while (!credential.empty() && (credential.back() == ' ' || credential.back() == '\n' ||
                                 credential.back() == '\r' || credential.back() == '\t')) {
    credential.pop_back();
  }
  if (credential.size() < 16 || credential.size() > 512) {
    return HttpResponseData::error(400, "CREDENTIAL_INVALID",
                                   "the access credential must be 16-512 characters");
  }
  std::string error;
  if (!vault_.store_secret("VENICE_API_KEY", credential, &error)) {
    return HttpResponseData::error(500, "CREDENTIAL_STORE_FAILED", error);
  }
  credential.assign(credential.size(), '\0');
  database_.log_audit(actor, "GATEWAY_CREDENTIAL_STORED", "gateway", "vault",
                      crypto::to_hex(crypto::sha256("gateway-credential-stored")));
  Json body = Json::object();
  body["success"] = true;
  body["configured"] = true;
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::test_gateway() const {
  const auto key = vault_.load_secret("VENICE_API_KEY");
  if (!key.has_value() || key->empty()) {
    return HttpResponseData::error(409, "GATEWAY_NOT_CONFIGURED",
                                   "add an access credential before testing the gateway");
  }
  HttpClient* client = default_http_client();
  if (client == nullptr) {
    return HttpResponseData::error(503, "GATEWAY_TRANSPORT_UNAVAILABLE",
                                   "no HTTPS transport is available on this host");
  }
  HttpRequestSpec request;
  request.url = VeniceClient::base_url() + "/models";
  request.method = "GET";
  request.timeout_ms = 20000;
  request.headers = {{"Authorization", "Bearer " + *key},
                     {"Accept", "application/json"},
                     {"User-Agent", "UIIICRDE/4.3 (gateway check)"}};
  const auto started = unix_millis_now();
  const HttpResponse response = client->send(request);
  Json body = Json::object();
  body["success"] = response.ok;
  body["status"] = response.status;
  body["latency_ms"] = unix_millis_now() - started;
  if (!response.ok) {
    body["error"] = Json::object();
    body["error"]["code"] = "GATEWAY_UNREACHABLE";
    body["error"]["message"] = response.error.empty()
                                    ? "gateway returned HTTP " + std::to_string(response.status)
                                    : response.error;
  }
  database_.log_audit("ui-analyst", "GATEWAY_TEST", "gateway",
                      response.ok ? "reachable" : "failed",
                      std::to_string(response.status));
  return HttpResponseData::json(response.ok ? 200 : 502, body);
}

HttpResponseData ApiRouter::sweep(const std::string& case_id, const Json& body) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  ModuleContext context;
  context.case_id = case_id;
  context.policy = policy_from_json(body.at("policy"));
  context.actor = context.policy.authorized_by.empty() ? "ui-analyst" : context.policy.authorized_by;
  context.database = &database_;
  context.evidence = evidence_refs(case_id);
  context.workspace = paths::case_workspace(case_id);
  const SecretVault* vault = &vault_;
  context.secret_lookup = [vault](const std::string& name) {
    std::string error;
    return vault->load_secret(name, &error);
  };

  Json findings = Json::array();
  Json modules = Json::array();
  int text_documents = 0;
  int pdf_pages = 0;
  int indicators = 0;
  int documents = 0;
  int succeeded = 0;
  const std::string mode = body.at("mode").as_string_or("standard");
  std::vector<int> module_ids;
  for (const Json& value : body.at("module_ids").items()) {
    const int id = static_cast<int>(value.as_int64(0));
    if (id >= 1 && id <= 80) module_ids.push_back(id);
  }
  if (module_ids.empty()) {
    module_ids = mode == "deep" ? std::vector<int>{62, 64, 65, 66, 68, 71, 73, 80}
                                 : std::vector<int>{56, 60};
  }
  for (const int module_id : module_ids) {
    const ModuleResult result = registry_.dispatch(module_id, context);
    Json entry = Json::object();
    entry["module_id"] = module_id;
    entry["ok"] = result.success;
    entry["findings"] = static_cast<std::int64_t>(result.findings.size());
    entry["duration_ms"] = result.duration_ms;
    if (!result.error.ok()) entry["error"] = result.error.code;
    modules.push_back(entry);
    if (result.success) ++succeeded;
    if (!result.success) continue;
    persist_findings(case_id, result);
    for (const Finding& finding : result.findings) findings.push_back(finding.to_json());
    if (module_id == 56) {
      text_documents += static_cast<int>(result.meta.at("text_documents").as_int64(0));
      pdf_pages += static_cast<int>(result.meta.at("pdf_pages").as_int64(0));
      indicators += static_cast<int>(result.meta.at("indicator_total").as_int64(0));
    }
    if (module_id == 60) {
      documents += static_cast<int>(result.meta.at("documents_parsed").as_int64(0));
    }
  }
  if (!findings.empty()) {
    database_.append_custody_event(case_id, 0, "LOCAL_SWEEP", context.actor,
                                   "evidence=" + std::to_string(context.evidence.size()) +
                                       " findings=" + std::to_string(findings.size()));
  }

  std::string narrative;
  if (context.evidence.empty()) {
    narrative = "This case has no evidence yet. Add a PDF, image or text file and I will read it, "
                "classify the indicators and build the timeline.";
  } else {
    narrative = "I reviewed " + std::to_string(context.evidence.size()) + " evidence object" +
                (context.evidence.size() == 1 ? "" : "s") + " on this workstation.";
    if (!documents && !text_documents && !pdf_pages) {
      narrative += " No text layer was recoverable yet; the objects are hashed, chained and ready "
                   "for the isolated analysis terminal.";
    } else {
      narrative += " I recovered text from " + std::to_string(text_documents) + " document" +
                   (text_documents == 1 ? "" : "s");
      if (pdf_pages > 0) {
        narrative += " (" + std::to_string(pdf_pages) + " PDF page" +
                     (pdf_pages == 1 ? "" : "s") + ")";
      }
      narrative += " and classified " + std::to_string(indicators) + " indicators.";
    }
    narrative += " Every finding below keeps its provenance tier; external claims are only made "
                 "after an explicit retrieval.";
  }

  if (mode == "deep" && !context.evidence.empty()) {
    narrative = "Deep evidence pass on " + std::to_string(context.evidence.size()) + " object" +
                (context.evidence.size() == 1 ? "" : "s") + ": " +
                std::to_string(succeeded) + " of " + std::to_string(module_ids.size()) +
                " passes completed and " + std::to_string(findings.size()) +
                " findings were added. Passes that need a date, a coordinate or an installed "
                "tool report why they stopped instead of guessing.";
  }

  Json response = Json::object();
  response["success"] = true;
  response["findings"] = findings;
  response["modules"] = modules;
  response["narrative"] = narrative;
  response["evidence_count"] = static_cast<std::int64_t>(context.evidence.size());
  return HttpResponseData::json(200, response);
}

HttpResponseData ApiRouter::agent_run(const Json& body) {
  const std::string case_id = body.at("case_id").as_string_or("");
  const std::string prompt = body.at("prompt").as_string_or("");
  if (case_id.empty() || prompt.empty()) {
    return HttpResponseData::error(400, "AGENT_INPUT_REQUIRED",
                                   "case_id and prompt are required");
  }
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  ExecutionPolicy policy = policy_from_json(body.at("policy"));
  if (!body.at("policy").is_object() && body.at("allow_external_transmission").is_bool()) {
    policy.allow_external_transmission = body.at("allow_external_transmission").as_bool();
  }
  if (policy.authorized_by.empty()) policy.authorized_by = "ui-analyst";
  AgentOrchestrator agent(registry_, &database_, &vault_, default_http_client());
  const AgentReport report =
      agent.run(case_id, prompt, policy, evidence_refs(case_id), body.at("options"));
  Json response = Json::object();
  response["success"] = report.ok;
  response["report"] = report.to_json();
  if (!report.error.ok()) response["error"] = report.error.to_json();
  return HttpResponseData::json(static_cast<int>(report.http_status), response);
}

HttpResponseData ApiRouter::sandbox_exec(const Json& body) {
  const std::string case_id = body.at("case_id").as_string_or("");
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  std::vector<std::string> argv;
  for (const Json& item : body.at("argv").items()) {
    if (item.is_string()) argv.push_back(item.as_string());
  }
  if (argv.empty()) {
    return HttpResponseData::error(400, "SANDBOX_ARGV_REQUIRED", "argv array is required");
  }
  const int timeout_ms = static_cast<int>(body.at("timeout_ms").as_int64(10000));
  CaseSandbox sandbox(paths::case_workspace(case_id));
  const SandboxResult result = sandbox.execute(argv, timeout_ms);
  Json argv_json = Json::array();
  for (const std::string& argument : argv) argv_json.push_back(argument);
  database_.record_sandbox_exec(case_id, body.at("actor").as_string_or("analyst"), argv.front(),
                                argv_json.dump(), result.exit_code, result.duration_ms,
                                result.timed_out, result.stdout_sha256, result.stderr_sha256);
  database_.log_audit(body.at("actor").as_string_or("analyst"), "SANDBOX_EXEC", argv.front(),
                      "case-workspace", result.stdout_sha256);
  Json response = Json::object();
  response["success"] = result.ok;
  response["result"] = result.to_json();
  return HttpResponseData::json(static_cast<int>(result.http_status), response);
}

HttpResponseData ApiRouter::store_secret(const Json& body) {
  const std::string name = body.at("name").as_string_or("");
  const std::string value = body.at("value").as_string_or("");
  if (!SecretVault::is_valid_secret_name(name) || value.empty()) {
    return HttpResponseData::error(400, "SECRET_INVALID",
                                   "name must match [A-Za-z0-9_.-]{1,64} and value must be "
                                   "non-empty");
  }
  std::string error;
  if (!vault_.store_secret(name, value, &error)) {
    return HttpResponseData::error(400, "SECRET_STORE_FAILED", error);
  }
  database_.log_audit(body.at("actor").as_string_or("analyst"), "VAULT_STORE", name, "vault",
                      crypto::to_hex(crypto::sha256("stored:" + name)));
  HttpResponseData response;
  response.status = 204;
  return response;
}

HttpResponseData ApiRouter::list_secrets() const {
  Json names = Json::array();
  for (const std::string& name : vault_.list_secret_names()) names.push_back(name);
  Json body = Json::object();
  body["success"] = true;
  body["names"] = names;
  body["backend"] = vault_.using_dpapi() ? "windows-dpapi" : "chacha20-hmac";
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::dossier(const std::string& case_id, const Json& body) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  ModuleContext context;
  context.case_id = case_id;
  context.evidence = evidence_refs(case_id);
  context.policy = policy_from_json(body.at("policy"));
  context.actor = body.at("actor").as_string_or("analyst");
  context.database = &database_;
  context.workspace = paths::case_workspace(case_id);
  const ModuleResult result = registry_.dispatch(55, context);
  Json response = Json::object();
  response["success"] = result.success;
  response["result"] = result.to_json();
  if (!result.error.ok()) response["error"] = result.error.to_json();
  const int status = result.success ? static_cast<int>(HttpStatus::Created)
                                    : static_cast<int>(result.http_status);
  return HttpResponseData::json(status, response);
}


HttpResponseData ApiRouter::dossier_pdf(const std::string& case_id) {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  const std::filesystem::path workspace = paths::case_workspace(case_id);
  std::filesystem::path latest_pdf;
  std::filesystem::file_time_type latest_time{};
  std::error_code ec;
  if (std::filesystem::exists(workspace, ec)) {
    for (const auto& entry : std::filesystem::directory_iterator(workspace, ec)) {
      if (entry.is_regular_file(ec) && entry.path().extension() == ".pdf") {
        const auto mtime = entry.last_write_time(ec);
        if (latest_pdf.empty() || mtime > latest_time) {
          latest_pdf = entry.path();
          latest_time = mtime;
        }
      }
    }
  }
  if (latest_pdf.empty()) {
    ModuleContext context;
    context.case_id = case_id;
    context.evidence = evidence_refs(case_id);
    context.actor = "analyst";
    context.database = &database_;
    context.workspace = workspace;
    const ModuleResult result = registry_.dispatch(55, context);
    if (!result.success) {
      return HttpResponseData::error(static_cast<int>(result.http_status),
                                     result.error.code.empty() ? "DOSSIER_FAILED" : result.error.code,
                                     result.error.message);
    }
    if (std::filesystem::exists(workspace, ec)) {
      for (const auto& entry : std::filesystem::directory_iterator(workspace, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == ".pdf") {
          const auto mtime = entry.last_write_time(ec);
          if (latest_pdf.empty() || mtime > latest_time) {
            latest_pdf = entry.path();
            latest_time = mtime;
          }
        }
      }
    }
  }
  if (latest_pdf.empty()) {
    return HttpResponseData::error(404, "DOSSIER_PDF_NOT_FOUND", "no sealed PDF dossier found");
  }
  std::ifstream input(latest_pdf, std::ios::binary);
  if (!input.is_open()) {
    return HttpResponseData::error(500, "IO_ERROR", "unable to read sealed PDF dossier");
  }
  std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  HttpResponseData resp = HttpResponseData::file(std::move(bytes), "application/pdf");
  resp.headers["Content-Disposition"] = "attachment; filename=\"" + case_id + "-dossier.pdf\"";
  return resp;
}

HttpResponseData ApiRouter::findings(const std::string& case_id) const {
  if (!case_exists(case_id)) {
    return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
  }
  Json array = Json::array();
  for (const FindingRecord& record : database_.list_findings(case_id)) {
    array.push_back(record.to_json());
  }
  Json body = Json::object();
  body["success"] = true;
  body["findings"] = array;
  body["count"] = static_cast<std::int64_t>(array.size());
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::audit(const HttpRequest& request) const {
  const std::int64_t limit = std::max<std::int64_t>(1, std::min<std::int64_t>(
      500, std::strtoll(request.query_value("limit").c_str(), nullptr, 10) == 0
               ? 100
               : std::strtoll(request.query_value("limit").c_str(), nullptr, 10)));
  Json array = Json::array();
  for (const Json& entry : database_.audit_entries(static_cast<std::size_t>(limit))) {
    array.push_back(entry);
  }
  Json body = Json::object();
  body["success"] = true;
  body["entries"] = array;
  return HttpResponseData::json(200, body);
}

HttpResponseData ApiRouter::handle_api(const HttpRequest& request) {
  const std::vector<std::string> segments = split_path(request.path);
  if (segments.size() >= 2 && segments[0] == "api" && segments[1] == "v1") {
    if (segments.size() == 3 && segments[2] == "health") return health();
    if (segments.size() == 3 && segments[2] == "modules") return modules();
    if (segments.size() == 3 && segments[2] == "cases") {
      if (request.method == "GET") return list_cases();
      if (request.method == "POST") return create_case(request.json_body());
    }
    if (segments.size() == 3 && segments[2] == "audit") return audit(request);
    if (segments.size() == 3 && segments[2] == "providers") {
      const SecretVault* vault = &vault_;
      const auto is_configured = [vault](const std::string& name) {
        std::string error;
        if (vault->has_secret(name)) return true;
        const char* environment = std::getenv(name.c_str());
        return environment != nullptr && *environment != '\0';
      };
      Json body = provider_catalogue_json(is_configured);
      body["success"] = true;
      return HttpResponseData::json(200, body);
    }
    if (segments.size() == 3 && segments[2] == "tools" && request.method == "GET") {
      Json body = lab_tool_catalogue_json();
      body["success"] = true;
      return HttpResponseData::json(200, body);
    }
    if (segments.size() == 4 && segments[2] == "tools" && segments[3] == "run" &&
        request.method == "POST") {
      const Json body = request.json_body();
      const std::string case_id = body.at("case_id").as_string_or("");
      if (!case_exists(case_id)) {
        return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
      }
      const std::vector<EvidenceRef> evidence = evidence_refs(case_id);
      if (evidence.empty()) {
        return HttpResponseData::error(400, "EVIDENCE_REQUIRED", "this case has no evidence yet");
      }
      const std::int64_t evidence_id = body.at("evidence_id").as_int64(0);
      const EvidenceRef* chosen = nullptr;
      for (const EvidenceRef& reference : evidence) {
        if (reference.id == evidence_id) chosen = &reference;
      }
      if (chosen == nullptr) chosen = &evidence.front();
      const int timeout_ms = static_cast<int>(body.at("timeout_ms").as_int64(20000));
      std::string error;
      // Evidence blobs live in the content-addressed store, not inside the case
      // workspace, so the confinement root is the store itself.
      const auto result = run_lab_tool(body.at("tool").as_string_or(""), chosen->blob_path,
                                       paths::storage_root(), timeout_ms, &error);
      if (!result.has_value()) {
        return HttpResponseData::error(400, "LAB_TOOL_REFUSED", error);
      }
      Json response = Json::object();
      response["success"] = result->ok;
      response["evidence"] = chosen->to_json();
      response["result"] = result->to_json();
      database_.log_audit("ui-analyst", "LAB_TOOL_RUN", body.at("tool").as_string_or(""),
                          case_id, result->stdout_sha256);
      return HttpResponseData::json(result->ok ? 200 : 422, response);
    }
    if (segments.size() >= 3 && segments[2] == "modules" && segments.size() == 5 &&
        segments[4] == "run" && request.method == "POST") {
      return run_module(std::atoi(segments[3].c_str()), request.json_body());
    }
    if (segments.size() >= 4 && segments[2] == "cases") {
      const std::string& case_id = segments[3];
      if (segments.size() == 4 && request.method == "GET") {
        const auto record = database_.get_case(case_id);
        if (!record.has_value()) {
          return HttpResponseData::error(404, "CASE_NOT_FOUND", "no case with id " + case_id);
        }
        Json body = Json::object();
        body["success"] = true;
        body["case"] = record->to_json();
        return HttpResponseData::json(200, body);
      }
      if (segments.size() == 5 && segments[4] == "evidence") {
        return ingest_evidence(case_id, request);
      }
      if (segments.size() == 5 && segments[4] == "custody") return custody(case_id);
      if (segments.size() == 5 && segments[4] == "review") {
        return review(case_id, request.json_body());
      }
      if (segments.size() == 5 && segments[4] == "dossier") {
        return dossier(case_id, request.json_body());
      }
      if (segments.size() == 6 && segments[4] == "dossier" && segments[5] == "pdf" && request.method == "GET") {
        return dossier_pdf(case_id);
      }
      if (segments.size() == 5 && segments[4] == "findings") return findings(case_id);
      if (segments.size() == 5 && segments[4] == "sweep" && request.method == "POST") {
        return sweep(case_id, request.json_body());
      }
      if (segments.size() == 5 && segments[4] == "deep-review" && request.method == "POST") {
        Json body = request.json_body();
        body["mode"] = "deep";
        return sweep(case_id, body);
      }
    }
    if (segments.size() == 4 && segments[2] == "orchestrator" && segments[3] == "run") {
      return orchestrate(request.json_body());
    }
    if (segments.size() >= 3 && segments[2] == "agent") {
      if (segments.size() == 4 && segments[3] == "tools") return agent_tools();
      if (segments.size() == 4 && segments[3] == "run" && request.method == "POST") {
        return agent_run(request.json_body());
      }
    }
    if (segments.size() == 4 && segments[2] == "sandbox" && segments[3] == "exec") {
      return sandbox_exec(request.json_body());
    }
    if (segments.size() == 4 && segments[2] == "vault" && segments[3] == "secrets") {
      if (request.method == "GET") return list_secrets();
      if (request.method == "POST") return store_secret(request.json_body());
    }
    if (segments.size() == 4 && segments[2] == "settings" && segments[3] == "gateway") {
      if (request.method == "GET") return gateway_settings();
      if (request.method == "PUT" || request.method == "POST" || request.method == "DELETE") {
        return update_gateway(request);
      }
    }
    if (segments.size() == 5 && segments[2] == "settings" && segments[3] == "gateway" &&
        segments[4] == "test" && request.method == "POST") {
      return test_gateway();
    }
  }
  return HttpResponseData::error(404, "ROUTE_NOT_FOUND", "no API route matches " + request.path);
}

}  // namespace uiiicrde
