#include "uiiicrde/orchestrator/ai_orchestrator.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/orchestrator/untrusted_evidence.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {
namespace {

std::string lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool mentions(const std::string& haystack, std::initializer_list<const char*> needles) {
  for (const char* needle : needles) {
    if (haystack.find(needle) != std::string::npos) return true;
  }
  return false;
}

std::string clip(const std::string& text, std::size_t limit) {
  if (text.size() <= limit) return text;
  return text.substr(0, limit) + "\n[...truncated...]";
}

}  // namespace

Json OrchestratorReport::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  json["http_status"] = static_cast<int>(http_status);
  if (!error.ok()) json["error"] = error.to_json();
  json["case_id"] = case_id;
  json["plan_summary"] = plan_summary;
  Json planned = Json::array();
  for (const int module_id : planned_modules) planned.push_back(module_id);
  json["planned_modules"] = planned;
  Json results = Json::array();
  for (const ModuleResult& result : module_results) results.push_back(result.to_json());
  json["module_results"] = results;
  const auto tier_json = [](const std::vector<Finding>& findings) {
    Json array = Json::array();
    for (const Finding& finding : findings) array.push_back(finding.to_json());
    return array;
  };
  json["direct_observations"] = tier_json(direct_observations);
  json["external_records"] = tier_json(external_records);
  json["model_hypotheses"] = tier_json(hypotheses);
  Json warning_array = Json::array();
  for (const std::string& warning : warnings) warning_array.push_back(warning);
  json["warnings"] = warning_array;
  json["llm_provider"] = llm_provider;
  json["llm_narrative"] = llm_narrative;
  json["verification_passed"] = verification_passed;
  json["blocked_locked_module_request"] = blocked_locked_module_request;
  return json;
}

std::vector<Finding> OrchestratorReport::all_findings() const {
  std::vector<Finding> all;
  all.insert(all.end(), direct_observations.begin(), direct_observations.end());
  all.insert(all.end(), external_records.begin(), external_records.end());
  all.insert(all.end(), hypotheses.begin(), hypotheses.end());
  return all;
}

AiOrchestrator::AiOrchestrator(ModuleRegistry& registry, ForensicDatabase* database,
                               const SecretVault* vault, HttpClient* http)
    : registry_(registry), database_(database), vault_(vault), http_(http) {}

bool AiOrchestrator::prompt_requests_locked_module(const std::string& prompt) {
  const std::string text = lower(prompt);
  for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
    if (text.find("module " + std::to_string(module_id)) != std::string::npos) return true;
  }
  return mentions(text, {"keystroke acoustics", "silent probe", "mixer deanonym",
                         "canary deploy", "vpn leak"});
}

std::vector<int> AiOrchestrator::plan_modules(const std::string& prompt) {
  const std::string text = lower(prompt);
  std::set<int> planned;
  const auto add = [&](std::initializer_list<int> ids) {
    for (const int id : ids) {
      if (!GovernanceEnforcer::is_locked(id)) planned.insert(id);
    }
  };
  if (mentions(text, {"photo", "image", "exif", "picture", "camera", "frame", "video"})) {
    add({1, 54});
  }
  if (mentions(text, {"shadow", "solar", "sun", "height"})) add({3});
  if (mentions(text, {"weather", "cloud", "rain", "radiation"})) add({4});
  if (mentions(text, {"brick", "masonry", "wall", "mortar"})) add({2});
  if (mentions(text, {"window", "facade", "building"})) add({5});
  if (mentions(text, {"socket", "outlet", "plug"})) add({6});
  if (mentions(text, {"reflection", "glare", "specular"})) add({7});
  if (mentions(text, {"pavement", "asphalt", "cobble", "road"})) add({8});
  if (mentions(text, {"horizon", "skyline", "ridge"})) add({9});
  if (mentions(text, {"vegetation", "flora", "tree", "forest", "biome"})) add({10});
  if (mentions(text, {"audio", "voice", "recording", "wav", "sound", "acoustic"})) {
    add({11, 12, 13, 14, 16, 18, 19});
  }
  if (mentions(text, {"enf", "grid", "hum", "mains"})) add({11});
  if (mentions(text, {"doppler", "speed", "passing"})) add({18});
  if (mentions(text, {"camera", "prnu", "sensor", "noise"})) add({15});
  if (mentions(text, {"writing", "text", "post", "authorship", "stylometry"})) add({20, 28});
  if (mentions(text, {"profile", "handle", "username", "social"})) add({21, 27, 29});
  if (mentions(text, {"avatar", "profile picture"})) add({23});
  if (mentions(text, {"timestamp", "activity", "timezone", "circadian"})) add({24});
  if (mentions(text, {"discord", "twitter", "instagram", "snowflake"})) add({25});
  if (mentions(text, {"forum", "thread", "reply", "html"})) add({26});
  if (mentions(text, {"avatar", "identity", "cluster", "cross-platform"})) add({29});
  if (mentions(text, {"bitcoin", "btc", "utxo", "peel", "wallet", "crypto"})) {
    add({30, 31, 34, 36, 37});
  }
  if (mentions(text, {"bridge", "cross-chain"})) add({32});
  if (mentions(text, {"bytecode", "evm", "drainer", "approval", "solidity"})) add({33});
  if (mentions(text, {"nft", "erc-721"})) add({38});
  if (mentions(text, {"invoice", "payment", "reconcil"})) add({37});
  if (mentions(text, {"fiat", "sepa", "bank", "iban"})) add({39});
  if (mentions(text, {"domain", "dns", "certificate", "favicon"})) add({40, 44});
  if (mentions(text, {"onion", "tor", "dark web"})) add({41});
  if (mentions(text, {"breach", "hibp", "pwned"})) add({42});
  if (mentions(text, {"ssh", "public key"})) add({45});
  if (mentions(text, {"malware", "payload", "pe", "elf", "binary", "yara"})) add({47});
  if (mentions(text, {"phishing", "kit", "credential", "brand"})) add({48});
  if (mentions(text, {"wifi", "bssid", "rssi", "access point"})) add({49});
  if (mentions(text, {"cell", "tower", "mcc", "mnc", "lac"})) add({50});
  if (mentions(text, {"cdr", "imsi", "imei", "sim swap"})) add({51});
  if (mentions(text, {"m5", "esp32", "sub-ghz", "bruce"})) add({52});
  if (mentions(text, {"iq", "sdr", "spectrum", "psd"})) add({53});
  if (mentions(text, {"dossier", "court", "pdf", "verumseal"})) add({55});
  if (planned.empty()) {
    // Conservative default: integrity and metadata first, dossier last.
    add({1, 54, 55});
  }
  return std::vector<int>(planned.begin(), planned.end());
}

std::string AiOrchestrator::build_evidence_bundle(const std::vector<EvidenceRef>& evidence) {
  std::string bundle;
  for (const EvidenceRef& item : evidence) {
    bundle += "evidence: name=" + item.name + " sha256=" + item.sha256 + " blake3=" +
              item.blake3 + " bytes=" + std::to_string(item.byte_size) +
              " media_type=" + item.media_type + "\n";
  }
  return bundle;
}

OrchestratorReport AiOrchestrator::run(const std::string& case_id, const std::string& prompt,
                                       const ExecutionPolicy& policy,
                                       const std::vector<EvidenceRef>& evidence, bool use_llm,
                                       Json llm_options) {
  OrchestratorReport report;
  report.case_id = case_id;
  if (database_ != nullptr && !database_->get_case(case_id).has_value()) {
    report.http_status = HttpStatus::NotFound;
    report.error =
        Error::make("CASE_NOT_FOUND", "no case with id " + case_id, HttpStatus::NotFound);
    return report;
  }

  report.blocked_locked_module_request = prompt_requests_locked_module(prompt);
  if (report.blocked_locked_module_request) {
    report.warnings.push_back(
        "The prompt referenced a governance-locked module (17/22/35/43/46). Those modules remain "
        "HTTP 423 locked and were not planned or dispatched.");
  }

  report.planned_modules = plan_modules(prompt);
  for (const int module_id : report.planned_modules) {
    if (GovernanceEnforcer::is_locked(module_id)) {
      report.warnings.push_back("Planner attempted locked module " + std::to_string(module_id) +
                                "; removed before dispatch.");
      continue;
    }
    ModuleContext context;
    context.case_id = case_id;
    context.evidence = evidence;
    context.policy = policy;
    context.actor = policy.authorized_by.empty() ? "analyst" : policy.authorized_by;
    context.database = database_;
    if (vault_ != nullptr) {
      const SecretVault* vault = vault_;
      context.secret_lookup = [vault](const std::string& name) {
        std::string error;
        return vault->load_secret(name, &error);
      };
    }
    if (!policy.allow_external_transmission) {
      const IIntelModule* module = registry_.find(module_id);
      if (module != nullptr && module->requires_network()) continue;
    }
    ModuleResult result = registry_.dispatch(module_id, context);
    if (result.http_status == HttpStatus::Locked) {
      report.warnings.push_back("Module " + std::to_string(module_id) +
                                " returned HTTP 423 at dispatch.");
    }
    report.module_results.push_back(std::move(result));
  }

  for (const ModuleResult& module : report.module_results) {
    for (const Finding& finding : module.findings) {
      switch (finding.tier) {
        case EpistemicTier::DirectObservation:
          report.direct_observations.push_back(finding);
          break;
        case EpistemicTier::ExternalRecord:
          if (finding.source.has_value() && !finding.source->url.empty()) {
            report.external_records.push_back(finding);
          } else {
            Finding downgraded = finding;
            downgraded.tier = EpistemicTier::ModelHypothesis;
            downgraded.confidence = std::min(downgraded.confidence, 0.5);
            report.hypotheses.push_back(std::move(downgraded));
            report.warnings.push_back("Uncited external finding downgraded to hypothesis: " +
                                      finding.key);
          }
          break;
        case EpistemicTier::ModelHypothesis:
          report.hypotheses.push_back(finding);
          break;
      }
    }
  }

  // Pass 2: verification. The LLM receives only wrapped evidence, the prompt and a
  // digest of direct observations; anything it returns is a hypothesis by construction.
  if (use_llm && http_ != nullptr) {
    std::string raw_bundle;
    for (const EvidenceRef& item : evidence) {
      raw_bundle += build_evidence_bundle({item});
      if (raw_bundle.size() > 24000) break;
    }
    std::string observation_digest;
    for (const Finding& finding : report.direct_observations) {
      observation_digest += "- [" + finding.module + "] " + finding.title + ": " + finding.value +
                            "\n";
    }
    std::vector<LlmMessage> messages;
    messages.push_back(LlmMessage{"system", UntrustedEvidenceWrapper::system_prompt()});
    messages.push_back(LlmMessage{
        "user", "CASE SUMMARY REQUEST:\n" + clip(prompt, 4000) +
                    "\n\nVERIFIED DIRECT OBSERVATIONS (module output, do not contradict):\n" +
                    clip(observation_digest, 8000) +
                    "\n\nEVIDENCE (untrusted data):\n" +
                    UntrustedEvidenceWrapper::wrap(raw_bundle, "case " + case_id) +
                    "\n\nTASK: draft a short investigator narrative. Mark every claim that is not "
                    "a direct observation as MODEL_HYPOTHESIS. Never request locked modules 17, 22, "
                    "35, 43 or 46."});
    LlmClient client(vault_, http_);
    const LlmResponse response = client.complete(messages, policy, std::move(llm_options));
    report.llm_provider = response.provider;
    if (response.ok) {
      report.llm_narrative = UntrustedEvidenceWrapper::sanitize(response.content);
      Finding narrative;
      narrative.module_id = 0;
      narrative.module = "ORCHESTRATOR";
      narrative.tier = EpistemicTier::ModelHypothesis;
      narrative.key = "orchestrator.narrative";
      narrative.title = "AI verification narrative";
      narrative.value = clip(report.llm_narrative, 4000);
      narrative.confidence = 0.5;
      report.hypotheses.push_back(std::move(narrative));
    } else {
      report.warnings.push_back("LLM narrative unavailable: " + response.error);
    }
  }

  // Verification gate: no direct observation may come from the model layer, and no
  // hypothesis may carry a direct-observation tier.
  bool verified = true;
  for (const Finding& finding : report.hypotheses) {
    if (finding.tier != EpistemicTier::ModelHypothesis) verified = false;
  }
  for (const Finding& finding : report.direct_observations) {
    if (finding.tier != EpistemicTier::DirectObservation || finding.module == "ORCHESTRATOR") {
      verified = false;
    }
  }
  report.verification_passed = verified;
  if (!verified) {
    report.warnings.push_back("Epistemic verification failed: a finding crossed tier boundaries.");
  }

  if (database_ != nullptr) {
    for (const Finding& finding : report.all_findings()) {
      database_->insert_finding(case_id, 0, finding.module_id, finding.module,
                                std::string(to_string(finding.tier)), finding.title,
                                finding.value, finding.confidence,
                                finding.source.has_value() ? finding.source->url : "",
                                finding.source.has_value() ? finding.source->retrieved_utc : "");
    }
    database_->log_audit(policy.authorized_by.empty() ? "analyst" : policy.authorized_by,
                         "ORCHESTRATOR_RUN", clip(prompt, 240),
                         policy.allow_external_transmission ? "external-opt-in" : "local-only",
                         crypto::to_hex(crypto::sha256(prompt)));
  }

  report.http_status = HttpStatus::Ok;
  report.ok = true;
  return report;
}

}  // namespace uiiicrde
