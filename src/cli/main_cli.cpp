// UIIICRDE v4.1 — headless CLI (Linux/CAINE parity and Windows diagnostics).
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "uiiicrde/api/api_server.hpp"
#include "uiiicrde/api/router.hpp"
#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/orchestrator/agent.hpp"
#include "uiiicrde/orchestrator/ai_orchestrator.hpp"
#include "uiiicrde/storage/evidence_ingestor.hpp"
#include "uiiicrde/storage/forensic_db.hpp"
#include "uiiicrde/vault/auth_manager.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace {

using namespace uiiicrde;

void print_usage() {
  std::cout
      << "UIIICRDE v4.4.0 (Obsidian Labs) - local-first forensic workstation CLI\n\n"
      << "  --self-check-governance       verify 105 modules, status counts and HTTP 423 locks\n"
      << "  --list-modules                print the module catalogue as JSON\n"
      << "  --serve [--port N] [--bind A]  start the authenticated loopback API and UI\n"
      << "  --create-case TITLE           create a case and print its id\n"
      << "  --ingest CASE PATH            ingest evidence into a case\n"
      << "  --run-module ID --case C [--params JSON] [--evidence PATH]...\n"
      << "  --orchestrate CASE PROMPT     run the dual-pass orchestrator\n"
      << "  --agent CASE PROMPT [--allow-external] [--model ID] [--reasoning high]\n"
      << "                                run the tool-calling investigator (Venice AI)\n"
      << "  --agent-tools                 print the investigator tool schemas\n"
      << "  --http-probe URL              test the active HTTP transport (HTTPS included)\n"
      << "  --dossier CASE                run VerumSeal for a case\n"
      << "  --health                      print engine health JSON\n"
      << "  --storage                     print the storage root\n";
}

struct Engine {
  ForensicDatabase database{paths::database_path()};
  ModuleRegistry registry = ModuleRegistry::create_default();
  SecretVault vault{paths::vault_path()};
  EvidenceIngestor ingestor{database, paths::blobs_root()};
};

int self_check_governance() {
  Engine engine;
  const auto descriptors = engine.registry.list_all();
  const auto counts = engine.registry.status_counts();
  int failures = 0;
  if (descriptors.size() != 105) {
    std::cerr << "FAIL: registry has " << descriptors.size() << " modules, expected 105\n";
    ++failures;
  }
  for (int id = 1; id <= 105; ++id) {
    if (!engine.registry.has(id)) {
      std::cerr << "FAIL: module " << id << " missing\n";
      ++failures;
    }
  }
  if (counts.at(ModuleStatus::Functional) != 75) {
    std::cerr << "FAIL: FUNCTIONAL count " << counts.at(ModuleStatus::Functional) << " != 75\n";
    ++failures;
  }
  if (counts.at(ModuleStatus::Partial) != 22) {
    std::cerr << "FAIL: PARTIAL count " << counts.at(ModuleStatus::Partial) << " != 22\n";
    ++failures;
  }
  if (counts.at(ModuleStatus::LockedHttp423) != 8) {
    std::cerr << "FAIL: LOCKED count " << counts.at(ModuleStatus::LockedHttp423) << " != 8\n";
    ++failures;
  }
  ExecutionPolicy policy;
  policy.allow_external_transmission = true;
  for (const int id : GovernanceEnforcer::locked_module_ids()) {
    ModuleContext context;
    context.params["allow_external_transmission"] = true;
    context.params["bypass"] = true;
    context.policy = policy;
    const ModuleResult result = engine.registry.dispatch(id, context);
    if (result.http_status != HttpStatus::Locked || result.success) {
      std::cerr << "FAIL: module " << id << " did not return HTTP 423\n";
      ++failures;
    }
  }
  if (failures == 0) {
    std::cout << "GOVERNANCE SELF-CHECK PASSED: " << descriptors.size() << " modules, "
              << counts.at(ModuleStatus::Functional) << " functional, "
              << counts.at(ModuleStatus::Partial) << " partial, "
              << counts.at(ModuleStatus::LockedHttp423)
              << " locked at HTTP 423, no bypass honoured.\n";
  }
  return failures == 0 ? 0 : 1;
}

std::string json_pretty(const Json& json) { return json.dump(2); }

ModuleContext context_for(Engine& engine, const std::string& case_id,
                          const ExecutionPolicy& policy) {
  ModuleContext context;
  context.case_id = case_id;
  context.policy = policy;
  context.database = &engine.database;
  if (!case_id.empty()) {
    context.evidence = [&] {
      std::vector<EvidenceRef> refs;
      for (const EvidenceRecord& record : engine.database.list_evidence(case_id)) {
        refs.push_back(record.to_ref());
      }
      return refs;
    }();
    context.workspace = paths::case_workspace(case_id);
  }
  const SecretVault* vault = &engine.vault;
  context.secret_lookup = [vault](const std::string& name) {
    std::string error;
    return vault->load_secret(name, &error);
  };
  return context;
}

int serve(int port, const std::string& bind_address, const std::string& ui_dir,
          const std::string& token_override) {
  Engine engine;
  if (token_override.empty()) {
    AuthManager::instance().rotate();
  } else {
    AuthManager::instance().set_token(token_override);
  }
  ApiRouter router(engine.database, engine.registry, engine.ingestor, engine.vault,
                   ui_dir.empty() ? paths::ui_root() : std::filesystem::path(ui_dir));
  LocalApiServer server(router, bind_address, port);
  std::string error;
  if (!server.start(&error)) {
    std::cerr << "server failed to start: " << error << "\n";
    return 1;
  }
  std::cout << "UIIICRDE v" << kProductVersion << " API listening on " << server.url() << "\n";
  std::cout << "Token: " << AuthManager::instance().token() << "\n";
  std::cout << "UI: " << server.url() << "/#token=" << AuthManager::instance().token() << "\n";
  std::cout << "Storage: " << paths::storage_root().generic_string() << "\n";
  std::cout << "External transmission: DISABLED by default (per-request opt-in only)\n";
  std::cout.flush();
  if (!LocalApiServer::is_loopback(bind_address)) {
    std::cerr << "WARNING: bound to " << bind_address
              << " for local UI preview only; do not expose this port to untrusted networks\n";
  }
  while (server.running()) {
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> arguments(argv + 1, argv + argc);
  if (arguments.empty()) {
    print_usage();
    return 0;
  }
  const auto flag_value = [&](const std::string& flag, const std::string& fallback) {
    for (std::size_t i = 0; i + 1 < arguments.size(); ++i) {
      if (arguments[i] == flag) return arguments[i + 1];
    }
    return fallback;
  };
  const auto has = [&](const std::string& flag) {
    return std::find(arguments.begin(), arguments.end(), flag) != arguments.end();
  };

  if (has("--help") || has("-h")) {
    print_usage();
    return 0;
  }
  if (has("--storage")) {
    std::cout << paths::storage_root().generic_string() << "\n";
    return 0;
  }
  if (has("--self-check-governance")) return self_check_governance();

  Engine engine;
  if (!engine.database.ok()) {
    std::cerr << "database unavailable: " << engine.database.last_error() << "\n";
    return 1;
  }

  if (has("--list-modules")) {
    Json array = Json::array();
    for (const ModuleDescriptor& descriptor : engine.registry.list_all()) {
      array.push_back(descriptor.to_json());
    }
    std::cout << json_pretty(array) << "\n";
    return 0;
  }
  if (has("--health")) {
    Json body = Json::object();
    body["product"] = kProductName;
    body["version"] = kProductVersion;
    body["modules"] = static_cast<std::int64_t>(engine.registry.size());
    body["storage_root"] = paths::storage_root().generic_string();
    body["vault_backend"] = engine.vault.using_dpapi() ? "windows-dpapi" : "chacha20-hmac";
    body["local_only"] = true;
    body["external_transmission"] = false;
    std::cout << json_pretty(body) << "\n";
    return 0;
  }
  if (has("--serve")) {
    const int port = std::atoi(flag_value("--port", "8787").c_str());
    return serve(port, flag_value("--bind", "127.0.0.1"), flag_value("--ui", ""),
                 flag_value("--dev-token", ""));
  }
  if (has("--create-case")) {
    const std::string title = flag_value("--create-case", "Untitled case");
    const std::string case_id = engine.database.create_case(title, "", "cli");
    if (case_id.empty()) {
      std::cerr << "case creation failed: " << engine.database.last_error() << "\n";
      return 1;
    }
    std::cout << case_id << "\n";
    return 0;
  }
  if (has("--ingest")) {
    const std::string case_id = flag_value("--ingest", "");
    std::string path;
    for (std::size_t i = 0; i + 1 < arguments.size(); ++i) {
      if (arguments[i] == "--ingest") path = arguments[i + 1];
    }
    if (case_id.empty()) {
      std::cerr << "--ingest requires CASE followed by PATH\n";
      return 1;
    }
    std::string evidence_path;
    bool after_case = false;
    for (std::size_t i = 0; i < arguments.size(); ++i) {
      if (arguments[i] == "--ingest") {
        after_case = i + 2 < arguments.size();
        if (after_case) evidence_path = arguments[i + 2];
        break;
      }
    }
    if (evidence_path.empty()) {
      std::cerr << "--ingest requires CASE followed by PATH\n";
      return 1;
    }
    const auto result = engine.ingestor.ingest(case_id, evidence_path, "cli");
    if (!result.ok) {
      std::cerr << result.error.code << ": " << result.error.message << "\n";
      return 1;
    }
    std::cout << json_pretty(result.record.to_json()) << "\n";
    return 0;
  }
  if (has("--run-module")) {
    const int module_id = std::atoi(flag_value("--run-module", "0").c_str());
    const std::string case_id = flag_value("--case", "");
    const std::string params_text = flag_value("--params", "{}");
    ExecutionPolicy policy;
    policy.authorized_by = "cli";
    ModuleContext context = context_for(engine, case_id, policy);
    if (const auto parsed = Json::parse(params_text)) context.params = *parsed;
    for (std::size_t i = 0; i + 1 < arguments.size(); ++i) {
      if (arguments[i] != "--evidence") continue;
      EvidenceRef ref;
      ref.name = std::filesystem::path(arguments[i + 1]).filename().string();
      const DualDigest digest = DualHasher::hash_file_checked(arguments[i + 1]);
      ref.sha256 = digest.sha256;
      ref.blake3 = digest.blake3;
      ref.blob_path = arguments[i + 1];
      std::error_code ec;
      ref.byte_size = static_cast<std::int64_t>(std::filesystem::file_size(arguments[i + 1], ec));
      context.evidence.push_back(std::move(ref));
    }
    const ModuleResult result = engine.registry.dispatch(module_id, context);
    std::cout << json_pretty(result.to_json()) << "\n";
    return result.http_status == HttpStatus::Ok ? 0 : 2;
  }
  if (has("--orchestrate")) {
    std::string case_id;
    std::string prompt;
    for (std::size_t i = 0; i + 2 < arguments.size(); ++i) {
      if (arguments[i] == "--orchestrate") {
        case_id = arguments[i + 1];
        prompt = arguments[i + 2];
        break;
      }
    }
    if (case_id.empty() || prompt.empty()) {
      std::cerr << "--orchestrate requires CASE PROMPT\n";
      return 1;
    }
    ExecutionPolicy policy;
    policy.authorized_by = "cli";
    AiOrchestrator orchestrator(engine.registry, &engine.database, &engine.vault,
                                default_http_client());
    const auto report = orchestrator.run(case_id, prompt, policy,
                                         context_for(engine, case_id, policy).evidence, false);
    std::cout << json_pretty(report.to_json()) << "\n";
    return report.ok ? 0 : 1;
  }
  if (has("--agent")) {
    std::string case_id;
    std::string prompt;
    for (std::size_t i = 0; i + 2 < arguments.size(); ++i) {
      if (arguments[i] == "--agent") {
        case_id = arguments[i + 1];
        prompt = arguments[i + 2];
        break;
      }
    }
    if (case_id.empty() || prompt.empty()) {
      std::cerr << "--agent requires CASE PROMPT\n";
      return 1;
    }
    ExecutionPolicy policy;
    policy.authorized_by = "cli";
    policy.allow_external_transmission = has("--allow-external");
    Json options = Json::object();
    options["model"] = flag_value("--model", "");
    if (flag_value("--model", "").empty()) options["model"] = VeniceClient::default_model();
    options["reasoning_effort"] = flag_value("--reasoning", "high");
    options["max_steps"] = std::atoi(flag_value("--max-steps", "12").c_str());
    AgentOrchestrator agent(engine.registry, &engine.database, &engine.vault,
                            default_http_client());
    const auto report =
        agent.run(case_id, prompt, policy, context_for(engine, case_id, policy).evidence, options);
    std::cout << json_pretty(report.to_json()) << "\n";
    return report.ok ? 0 : 1;
  }
  if (has("--http-probe")) {
    const std::string url = flag_value("--http-probe", "");
    if (url.empty()) {
      std::cerr << "--http-probe requires a URL\n";
      return 1;
    }
    HttpRequestSpec request;
    request.url = url;
    request.method = "GET";
    request.timeout_ms = 20000;
    request.headers = {{"Accept", "application/json"}};
    const HttpResponse response = default_http_client()->send(request);
    Json body = Json::object();
    body["transport"] = default_http_client()->transport_name();
    body["ok"] = response.ok;
    body["status"] = response.status;
    body["bytes"] = static_cast<std::int64_t>(response.body.size());
    body["error"] = response.error;
    body["preview"] = response.body.substr(0, 300);
    std::cout << json_pretty(body) << "\n";
    return response.status == 0 ? 1 : 0;
  }
  if (has("--agent-tools")) {
    Json tools = Json::array();
    for (const VeniceTool& tool : AgentOrchestrator::tools()) {
      Json item = Json::object();
      item["name"] = tool.name;
      item["description"] = tool.description;
      tools.push_back(item);
    }
    std::cout << json_pretty(tools) << "\n";
    return 0;
  }
  if (has("--dossier")) {
    const std::string case_id = flag_value("--dossier", "");
    ExecutionPolicy policy;
    policy.authorized_by = "cli";
    const ModuleResult result =
        engine.registry.dispatch(55, context_for(engine, case_id, policy));
    std::cout << json_pretty(result.to_json()) << "\n";
    return result.success ? 0 : 2;
  }

  print_usage();
  return 1;
}
