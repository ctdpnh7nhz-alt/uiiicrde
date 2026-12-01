// UIIICRDE v4.1 — authenticated API router shared by the WebView2 bridge and the
// loopback HTTP server. Every /api/v1 route requires X-UIIICRDE-Token.
#pragma once

#include <filesystem>
#include <string>

#include "uiiicrde/api/http_types.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/storage/evidence_ingestor.hpp"
#include "uiiicrde/storage/forensic_db.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace uiiicrde {

class ApiRouter {
 public:
  ApiRouter(ForensicDatabase& database, ModuleRegistry& registry, EvidenceIngestor& ingestor,
            SecretVault& vault, std::filesystem::path ui_root);

  HttpResponseData handle(const HttpRequest& request);
  static ExecutionPolicy policy_from_json(const Json& json);

 private:
  HttpResponseData handle_api(const HttpRequest& request);
  HttpResponseData handle_static(const HttpRequest& request);
  HttpResponseData health();
  HttpResponseData create_case(const Json& body);
  HttpResponseData list_cases();
  HttpResponseData ingest_evidence(const std::string& case_id, const HttpRequest& request);
  HttpResponseData custody(const std::string& case_id);
  HttpResponseData review(const std::string& case_id, const Json& body);
  HttpResponseData modules() const;
  HttpResponseData run_module(int module_id, const Json& body);
  HttpResponseData orchestrate(const Json& body);
  HttpResponseData agent_run(const Json& body);
  HttpResponseData agent_tools() const;
  HttpResponseData gateway_settings() const;
  HttpResponseData update_gateway(const HttpRequest& request);
  HttpResponseData test_gateway() const;
  HttpResponseData sweep(const std::string& case_id, const Json& body);
  HttpResponseData sandbox_exec(const Json& body);
  HttpResponseData store_secret(const Json& body);
  HttpResponseData list_secrets() const;
  HttpResponseData dossier(const std::string& case_id, const Json& body);
  HttpResponseData dossier_pdf(const std::string& case_id);
  HttpResponseData findings(const std::string& case_id) const;
  HttpResponseData audit(const HttpRequest& request) const;
  std::vector<EvidenceRef> evidence_refs(const std::string& case_id) const;
  void persist_findings(const std::string& case_id, const ModuleResult& result);
  bool case_exists(const std::string& case_id) const;

  ForensicDatabase& database_;
  ModuleRegistry& registry_;
  EvidenceIngestor& ingestor_;
  SecretVault& vault_;
  std::filesystem::path ui_root_;
  std::int64_t started_millis_ = 0;
};

}  // namespace uiiicrde
