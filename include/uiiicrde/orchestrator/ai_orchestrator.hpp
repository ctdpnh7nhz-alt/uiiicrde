// UIIICRDE v4.1 — dual-pass orchestrator: plan/dispatch, then verify every claim
// against raw DIRECT_OBSERVATION module output.
#pragma once

#include <string>
#include <vector>

#include "uiiicrde/core/types.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/orchestrator/llm_client.hpp"

namespace uiiicrde {

struct OrchestratorReport {
  bool ok = false;
  HttpStatus http_status = HttpStatus::Ok;
  Error error;
  std::string case_id;
  std::string plan_summary;
  std::vector<int> planned_modules;
  std::vector<ModuleResult> module_results;
  std::vector<Finding> direct_observations;
  std::vector<Finding> external_records;
  std::vector<Finding> hypotheses;
  std::vector<std::string> warnings;
  std::string llm_provider;
  std::string llm_narrative;
  bool verification_passed = false;
  bool blocked_locked_module_request = false;
  Json to_json() const;
  std::vector<Finding> all_findings() const;
};

class AiOrchestrator {
 public:
  AiOrchestrator(ModuleRegistry& registry, ForensicDatabase* database,
                 const SecretVault* vault = nullptr, HttpClient* http = nullptr);

  OrchestratorReport run(const std::string& case_id, const std::string& prompt,
                         const ExecutionPolicy& policy, const std::vector<EvidenceRef>& evidence,
                         bool use_llm = true, Json llm_options = Json::object());

  // Deterministic keyword planner; always excludes locked module ids.
  static std::vector<int> plan_modules(const std::string& prompt);
  static bool prompt_requests_locked_module(const std::string& prompt);
  static std::string build_evidence_bundle(const std::vector<EvidenceRef>& evidence);

 private:
  ModuleRegistry& registry_;
  ForensicDatabase* database_ = nullptr;
  const SecretVault* vault_ = nullptr;
  HttpClient* http_ = nullptr;
};

}  // namespace uiiicrde
