// UIIICRDE v4.1 — autonomous investigator agent.
//
// The model plans, selects tools, reads results and iterates. Every tool call is
// governed: locked modules are unreachable, external access requires explicit
// opt-in, terminal work runs in a throwaway container, and evidence text is
// nonce-wrapped before it reaches the model.
#pragma once

#include <string>
#include <vector>

#include "uiiicrde/core/types.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/net/http_client.hpp"
#include "uiiicrde/net/venice_client.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {

struct AgentStep {
  int index = 0;
  std::string tool;
  std::string summary;
  bool ok = false;
  int http_status = 200;
  int duration_ms = 0;
  Json arguments = Json::object();
  Json to_json() const;
};

struct AgentReport {
  bool ok = false;
  HttpStatus http_status = HttpStatus::Ok;
  Error error;
  std::string case_id;
  std::string provider = "venice-ai";
  std::string model;
  std::string narrative;
  std::string thinking;
  std::vector<AgentStep> steps;
  std::vector<Finding> findings;
  std::vector<std::string> warnings;
  bool blocked_locked_module_request = false;
  bool verification_passed = false;
  bool e2ee = false;
  std::int64_t prompt_tokens = 0;
  std::int64_t completion_tokens = 0;
  Json to_json() const;
};

class AgentOrchestrator {
 public:
  AgentOrchestrator(ModuleRegistry& registry, ForensicDatabase* database, SecretVault* vault,
                    HttpClient* http);

  AgentReport run(const std::string& case_id, const std::string& prompt,
                  const ExecutionPolicy& policy, const std::vector<EvidenceRef>& evidence,
                  Json options = Json::object());

  static std::vector<VeniceTool> tools();
  static std::string system_prompt();

 private:
  ModuleRegistry& registry_;
  ForensicDatabase* database_ = nullptr;
  SecretVault* vault_ = nullptr;
  HttpClient* http_ = nullptr;
};

}  // namespace uiiicrde
