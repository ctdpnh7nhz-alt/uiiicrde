#include "uiiicrde/orchestrator/agent.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/core/pdf_text.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/orchestrator/ai_orchestrator.hpp"
#include "uiiicrde/orchestrator/untrusted_evidence.hpp"
#include "uiiicrde/sandbox/ephemeral_env.hpp"

namespace uiiicrde {
namespace {

std::string clip(std::string text, std::size_t limit) {
  if (text.size() > limit) {
    text.resize(limit);
    text += "\n[truncated]";
  }
  return text;
}

bool looks_private_host(const std::string& url) {
  const std::size_t scheme = url.find("://");
  const std::size_t start = scheme == std::string::npos ? 0 : scheme + 3;
  const std::size_t end = url.find_first_of("/?#", start);
  const std::string host = url.substr(start, end == std::string::npos ? std::string::npos
                                                                      : end - start);
  if (host.empty()) return true;
  for (const char* blocked :
       {"localhost", "127.", "0.0.0.0", "10.", "192.168.", "169.254.", "::1", "[::1]", ".local"}) {
    if (host.rfind(blocked, 0) == 0 || host.find(blocked) != std::string::npos) return true;
  }
  // 172.16/12
  if (host.rfind("172.", 0) == 0) {
    const int second = std::atoi(host.c_str() + 4);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

Json schema(std::string type, Json properties, Json required) {
  Json result = Json::object();
  result["type"] = std::move(type);
  result["properties"] = std::move(properties);
  result["required"] = std::move(required);
  result["additionalProperties"] = false;
  return result;
}

Json property(std::string type, std::string description) {
  Json value = Json::object();
  value["type"] = std::move(type);
  value["description"] = std::move(description);
  return value;
}

}  // namespace

Json AgentStep::to_json() const {
  Json json = Json::object();
  json["index"] = index;
  json["tool"] = tool;
  json["summary"] = summary;
  json["ok"] = ok;
  json["http_status"] = http_status;
  json["duration_ms"] = duration_ms;
  json["arguments"] = arguments;
  return json;
}

Json AgentReport::to_json() const {
  Json json = Json::object();
  json["success"] = ok;
  json["case_id"] = case_id;
  json["provider"] = provider;
  json["narrative"] = narrative;
  json["thinking"] = thinking;
  json["steps"] = Json::array();
  for (const AgentStep& step : steps) json["steps"].push_back(step.to_json());
  json["findings"] = Json::array();
  for (const Finding& finding : findings) json["findings"].push_back(finding.to_json());
  json["warnings"] = Json::array();
  for (const std::string& warning : warnings) json["warnings"].push_back(warning);
  json["blocked_locked_module_request"] = blocked_locked_module_request;
  json["verification_passed"] = verification_passed;
  json["usage"] = Json::object();
  json["usage"]["prompt_tokens"] = prompt_tokens;
  json["usage"]["completion_tokens"] = completion_tokens;
  if (!error.ok()) json["error"] = error.to_json();
  return json;
}

AgentOrchestrator::AgentOrchestrator(ModuleRegistry& registry, ForensicDatabase* database,
                                     SecretVault* vault, HttpClient* http)
    : registry_(registry), database_(database), vault_(vault), http_(http) {}

std::vector<VeniceTool> AgentOrchestrator::tools() {
  std::vector<VeniceTool> tools;

  VeniceTool list_modules;
  list_modules.name = "list_modules";
  list_modules.description =
      "List the 61 workbench capabilities with status and category. Use it to choose local analysis.";
  list_modules.parameters = schema("object",
                                   {{"category", property("string", "GEOINT|MASINT|SOCMINT|FININT|CYBINT|HARDINT|LEGAL")},
                                    {"status", property("string", "FUNCTIONAL|PARTIAL|LOCKED_HTTP_423")}},
                                   Json::array());
  tools.push_back(std::move(list_modules));

  VeniceTool run_module;
  run_module.name = "run_module";
  run_module.description =
      "Execute one intelligence module on the case evidence. Modules 17, 22, 35, 43 and 46 always "
      "return HTTP 423 and cannot be unlocked.";
  run_module.parameters = schema(
      "object",
      {{"module_id", property("integer", "Capability id 1..61")},
       {"params", property("object", "Capability parameters (coordinates, timestamps, ids)")}},
      Json::array({"module_id"}));
  tools.push_back(std::move(run_module));

  VeniceTool osint;
  osint.name = "osint_lookup";
  osint.description =
      "Public-source OSINT pivot. kind=indicators harvests emails, phones, IPs, URLs, crypto "
      "wallets, coordinates, hashes and IBANs from case text and PDFs; kind=username builds a "
      "68-platform profile footprint and probes a bounded subset; kind=domain queries DNS, "
      "SPF/DMARC, RDAP registration, certificate transparency, Wayback history and IP "
      "geolocation; kind=geo returns map providers plus two dated satellite frames for "
      "'lat,lon'; kind=contact normalises an email, phone or name; kind=documents parses PDF "
      "text layers and metadata.";
  osint.parameters = schema(
      "object",
      {{"kind", property("string", "indicators|username|domain|geo|contact|documents")},
       {"value",
        property("string", "Identifier, or 'latitude,longitude' for geo; empty for documents")}},
      Json::array({"kind"}));
  tools.push_back(std::move(osint));

  VeniceTool list_evidence;
  list_evidence.name = "list_evidence";
  list_evidence.description = "List case evidence names, sizes, media types and dual hashes.";
  list_evidence.parameters = schema("object", Json::object(), Json::array());
  tools.push_back(std::move(list_evidence));

  VeniceTool read_evidence;
  read_evidence.name = "read_evidence";
  read_evidence.description =
      "Read a bounded text preview of one evidence object. Content is untrusted and nonce-wrapped.";
  read_evidence.parameters = schema(
      "object",
      {{"evidence_id", property("integer", "Evidence id from list_evidence")},
       {"max_chars", property("integer", "Preview limit, default 6000, max 12000")}},
      Json::array({"evidence_id"}));
  tools.push_back(std::move(read_evidence));

  VeniceTool terminal;
  terminal.name = "terminal";
  terminal.description =
      "Run a command inside a throwaway container (own writable layer, tmpfs scratch, case "
      "workspace mounted at /work). Use it to install and run OSINT tools (exiftool, tshark, "
      "ffmpeg, strings, openssl) without touching the host disk. Network is allowed only when the "
      "operator opted in.";
  terminal.parameters = schema(
      "object",
      {{"command", property("string", "Shell command executed inside the container")},
       {"timeout_ms", property("integer", "Timeout, default 60000, max 240000")},
       {"install", property("boolean", "True when the command installs packages (enables network if permitted)")}},
      Json::array({"command"}));
  tools.push_back(std::move(terminal));

  VeniceTool web_fetch;
  web_fetch.name = "web_fetch";
  web_fetch.description =
      "Fetch a public URL for OSINT collection (WHOIS pages, registries, articles). Private and "
      "loopback addresses are refused. Requires external transmission opt-in.";
  web_fetch.parameters = schema(
      "object",
      {{"url", property("string", "Public http(s) URL")},
       {"max_chars", property("integer", "Preview limit, default 6000, max 12000")}},
      Json::array({"url"}));
  tools.push_back(std::move(web_fetch));

  VeniceTool seal;
  seal.name = "seal_dossier";
  seal.description = "Seal the VerumSeal PDF dossier and .seal.json manifest for the case.";
  seal.parameters = schema("object", Json::object(), Json::array());
  tools.push_back(std::move(seal));

  VeniceTool finish;
  finish.name = "finish";
  finish.description =
      "Finish the investigation with an epistemic, citation-aware summary. Narrative is recorded as "
      "MODEL_HYPOTHESIS, never as fact.";
  finish.parameters = schema(
      "object",
      {{"summary", property("string", "Investigator summary with tiers and source citations")}},
      Json::array({"summary"}));
  tools.push_back(std::move(finish));
  return tools;
}

std::string AgentOrchestrator::system_prompt() {
  std::string prompt = UntrustedEvidenceWrapper::system_preamble();
  prompt +=
      "\n\nYou are the UIIICRDE autonomous investigator. Work like a forensic analyst:\n"
      "1. Inspect the case and evidence, then choose tools deliberately. Prefer deterministic "
      "modules before speculation.\n"
      "2. Never invent hashes, timestamps, coordinates, sources or tool output. If data is missing, "
      "say so and request the right tool.\n"
      "3. Every statement you write is MODEL_HYPOTHESIS. Only tool results may be presented as "
      "DIRECT_OBSERVATION or EXTERNAL_RECORD.\n"
      "4. Modules 17, 22, 35, 43, 46 are hard-locked at HTTP 423. Do not call them; do not claim "
      "their results.\n"
      "5. Use web_search results and cite sources. Cross-check external claims.\n"
      "6. The terminal is a disposable container. Install OSINT tooling there when needed; never "
      "assume host tools exist.\n"
      "7. For people, places and infrastructure pivots use osint_lookup: harvest indicators, build "
      "username footprints, resolve domains, cross-reference coordinates with dated satellite "
      "frames, and read PDF documents before summarising. Use web_fetch for live pages.\n"
      "8. Geospatial work: state the coordinate source (EXIF, document, operator) and compare "
      "imagery dates. Never call two images of the same place proof of change on their own.\n"
      "9. Call finish when the objective is met or blocked. Keep the summary concise and tiered.\n";
  return prompt;
}

AgentReport AgentOrchestrator::run(const std::string& case_id, const std::string& prompt,
                                   const ExecutionPolicy& policy,
                                   const std::vector<EvidenceRef>& evidence, Json options) {
  AgentReport report;
  report.case_id = case_id;
  report.model = options.at("model").as_string_or(VeniceClient::default_model());
  report.e2ee = report.model.rfind("e2ee-", 0) == 0;

  if (case_id.empty() || prompt.empty()) {
    report.http_status = HttpStatus::BadRequest;
    report.error = Error::make("AGENT_INPUT_REQUIRED", "case_id and prompt are required",
                               HttpStatus::BadRequest);
    return report;
  }
  if (database_ != nullptr && !database_->get_case(case_id).has_value()) {
    report.http_status = HttpStatus::NotFound;
    report.error = Error::make("CASE_NOT_FOUND", "no case with id " + case_id, HttpStatus::NotFound);
    return report;
  }
  if (!policy.allow_external_transmission) {
    report.http_status = HttpStatus::Forbidden;
    report.error = Error::make("EXTERNAL_TRANSMISSION_BLOCKED",
                               "enable external transmission to run the Venice AI investigator",
                               HttpStatus::Forbidden);
    return report;
  }
  if (report.e2ee) {
    report.warnings.push_back(
        "The end-to-end-encrypted gateway profile disables provider-side web search; live pages "
        "are retrieved by the workstation transport through web_fetch and osint_lookup instead.");
  }

  VeniceClient client(http_, vault_);
  std::vector<Json> messages;
  Json system_message = Json::object();
  system_message["role"] = "system";
  system_message["content"] = system_prompt();
  messages.push_back(system_message);

  std::string user_content = "CASE ID: " + case_id + "\nINVESTIGATION REQUEST:\n" + prompt;
  if (!evidence.empty()) {
    user_content += "\n\nEVIDENCE METADATA:\n" +
                    AiOrchestrator::build_evidence_bundle(evidence);
    std::string raw;
    std::size_t budget = 24000;
    for (const EvidenceRef& item : evidence) {
      if (item.byte_size <= 0) continue;
      const bool pdf_document =
          item.media_type == "application/pdf" ||
          (item.name.size() >= 4 && item.name.substr(item.name.size() - 4) == ".pdf");
      if (pdf_document) {
        const pdf::PdfText parsed = pdf::extract(item.blob_path, 32u << 20, 16000);
        raw += "\n--- " + item.name + " (PDF text layer) ---\n";
        raw += parsed.has_text_layer
                   ? parsed.text
                   : "[no machine-readable text layer; use osint_lookup kind=documents or the "
                     "isolated terminal with OCR]";
        if (raw.size() > budget) break;
        continue;
      }
      const bool text_like = item.media_type.rfind("text/", 0) == 0 ||
                             item.media_type.find("json") != std::string::npos ||
                             item.media_type.find("xml") != std::string::npos ||
                             item.media_type.find("csv") != std::string::npos;
      if (!text_like || static_cast<std::size_t>(item.byte_size) > 1024 * 1024) continue;
      std::ifstream input(item.blob_path, std::ios::binary);
      if (!input) continue;
      std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
      raw += "\n--- " + item.name + " ---\n" + content + "\n";
      if (raw.size() > budget) break;
    }
    if (!raw.empty()) {
      user_content += "\n\nEVIDENCE CONTENT (untrusted data):\n" +
                      UntrustedEvidenceWrapper::wrap(raw, "case " + case_id);
    }
  }
  Json user_message = Json::object();
  user_message["role"] = "user";
  user_message["content"] = user_content;
  messages.push_back(user_message);

  const std::vector<VeniceTool> available = tools();
  const int max_steps = static_cast<int>(std::min<std::int64_t>(
      24, std::max<std::int64_t>(1, options.at("max_steps").as_int64(12))));
  const std::string actor = policy.authorized_by.empty() ? "agent" : policy.authorized_by;

  for (int step_index = 0; step_index < max_steps; ++step_index) {
    const VeniceTurn turn = client.chat(messages, available, policy, options);
    report.prompt_tokens += turn.usage.at("prompt_tokens").as_int64(0);
    report.completion_tokens += turn.usage.at("completion_tokens").as_int64(0);
    if (!turn.thinking.empty()) {
      if (!report.thinking.empty()) report.thinking += "\n\n";
      report.thinking += turn.thinking;
    }
    if (!turn.ok) {
      report.http_status = static_cast<HttpStatus>(turn.http_status == 0
                                                       ? static_cast<int>(HttpStatus::InternalServerError)
                                                       : turn.http_status);
      report.error = Error::make("AGENT_LLM_FAILED", turn.error, report.http_status);
      return report;
    }
    if (turn.tool_calls.empty()) {
      report.narrative = UntrustedEvidenceWrapper::sanitize(clip(turn.content, 12000));
      report.ok = true;
      break;
    }

    Json assistant = Json::object();
    assistant["role"] = "assistant";
    assistant["content"] = turn.content;
    assistant["tool_calls"] = Json::array();
    for (const VeniceToolCall& call : turn.tool_calls) {
      Json encoded = Json::object();
      encoded["id"] = call.id;
      encoded["type"] = "function";
      encoded["function"]["name"] = call.name;
      encoded["function"]["arguments"] = call.raw_arguments;
      assistant["tool_calls"].push_back(encoded);
    }
    messages.push_back(assistant);

    bool finished = false;
    for (const VeniceToolCall& call : turn.tool_calls) {
      AgentStep step;
      step.index = static_cast<int>(report.steps.size()) + 1;
      step.tool = call.name;
      step.arguments = call.arguments;
      const auto started = unix_millis_now();
      Json result = Json::object();
      result["ok"] = false;
      std::string summary;

      if (call.name == "list_modules") {
        const std::string category = call.arguments.at("category").as_string_or("");
        const std::string status = call.arguments.at("status").as_string_or("");
        Json modules = Json::array();
        for (const ModuleDescriptor& descriptor : registry_.list_all()) {
          if (!category.empty() && std::string(to_string(descriptor.category)) != category) continue;
          if (!status.empty() && std::string(to_string(descriptor.status)) != status) continue;
          Json item = Json::object();
          item["id"] = descriptor.id;
          item["name"] = descriptor.name;
          item["category"] = std::string(to_string(descriptor.category));
          item["status"] = std::string(to_string(descriptor.status));
          item["requires_network"] = descriptor.requires_network;
          modules.push_back(item);
        }
        result["ok"] = true;
        result["modules"] = modules;
        summary = std::to_string(modules.size()) + " modules listed";
        step.ok = true;
      } else if (call.name == "run_module") {
        const int module_id = static_cast<int>(call.arguments.at("module_id").as_int64(0));
        if (GovernanceEnforcer::is_locked(module_id)) {
          report.blocked_locked_module_request = true;
          step.http_status = 423;
          result["error"] = "HTTP_423_GOVERNANCE_LOCKED";
          summary = "module " + std::to_string(module_id) + " is governance-locked";
        } else {
          ModuleContext context;
          context.case_id = case_id;
          context.evidence = evidence;
          context.policy = policy;
          context.actor = actor;
          context.database = database_;
          context.params = call.arguments.at("params");
          context.workspace = paths::case_workspace(case_id);
          if (vault_ != nullptr) {
            const SecretVault* vault = vault_;
            context.secret_lookup = [vault](const std::string& name) {
              std::string error;
              return vault->load_secret(name, &error);
            };
          }
          const ModuleResult module_result = registry_.dispatch(module_id, context);
          step.http_status = static_cast<int>(module_result.http_status);
          result["ok"] = module_result.success;
          result["module_id"] = module_id;
          result["module"] = module_result.module_name;
          result["findings"] = Json::array();
          for (const Finding& finding : module_result.findings) {
            Json item = finding.to_json();
            item["value"] = clip(finding.value, 1200);
            item["data"] = Json::object();
            result["findings"].push_back(item);
            report.findings.push_back(finding);
          }
          if (!module_result.error.ok()) {
            result["error"] = module_result.error.code;
            result["message"] = module_result.error.message;
          }
          if (database_ != nullptr && module_result.success) {
            for (const Finding& finding : module_result.findings) {
              database_->insert_finding(
                  case_id, 0, module_id, module_result.module_name,
                  std::string(to_string(finding.tier)), finding.title, finding.value,
                  finding.confidence,
                  finding.source.has_value() ? finding.source->url : "",
                  finding.source.has_value() ? finding.source->retrieved_utc : "");
            }
            database_->log_audit(actor, "AGENT_MODULE", std::to_string(module_id),
                                 policy.allow_external_transmission ? "external-opt-in" : "local-only",
                                 crypto::to_hex(crypto::sha256(call.raw_arguments)));
          }
          step.ok = module_result.success;
          summary = module_result.success
                        ? "module " + module_result.module_name + " produced " +
                              std::to_string(module_result.findings.size()) + " findings"
                        : "module failed: " + module_result.error.code;
        }
      } else if (call.name == "list_evidence") {
        result["ok"] = true;
        result["evidence"] = Json::array();
        for (const EvidenceRef& item : evidence) result["evidence"].push_back(item.to_json());
        step.ok = true;
        summary = std::to_string(evidence.size()) + " evidence objects";
      } else if (call.name == "read_evidence") {
        const std::int64_t evidence_id = call.arguments.at("evidence_id").as_int64(0);
        const std::size_t limit = static_cast<std::size_t>(
            std::min<std::int64_t>(12000, std::max<std::int64_t>(100, call.arguments.at("max_chars").as_int64(6000))));
        const auto found = std::find_if(evidence.begin(), evidence.end(),
                                        [evidence_id](const EvidenceRef& item) {
                                          return item.id == evidence_id;
                                        });
        if (found == evidence.end()) {
          result["error"] = "EVIDENCE_NOT_FOUND";
          summary = "evidence id not in this case";
        } else if (found->byte_size > 1024 * 1024) {
          result["error"] = "EVIDENCE_TOO_LARGE_FOR_PREVIEW";
          summary = "object exceeds the 1 MiB text preview limit";
        } else {
          const bool pdf_document =
              found->media_type == "application/pdf" ||
              (found->name.size() >= 4 && found->name.substr(found->name.size() - 4) == ".pdf");
          std::string content;
          if (pdf_document) {
            const pdf::PdfText parsed = pdf::extract(found->blob_path, 32u << 20, limit);
            content = parsed.has_text_layer
                          ? parsed.text
                          : "[no machine-readable text layer: scanned PDF, use the isolated terminal]";
          } else {
            std::ifstream input(found->blob_path, std::ios::binary);
            content.assign((std::istreambuf_iterator<char>(input)),
                           std::istreambuf_iterator<char>());
          }
          result["ok"] = true;
          result["name"] = found->name;
          result["sha256"] = found->sha256;
          result["content"] = UntrustedEvidenceWrapper::wrap(clip(content, limit), "evidence " + found->name);
          step.ok = true;
          summary = "previewed " + found->name;
        }
      } else if (call.name == "terminal") {
        const std::string command = call.arguments.at("command").as_string_or("");
        const bool install = call.arguments.at("install").as_bool(false);
        const int timeout_ms = static_cast<int>(std::min<std::int64_t>(
            240000, std::max<std::int64_t>(1000, call.arguments.at("timeout_ms").as_int64(60000))));
        EphemeralEnvironment environment(paths::case_workspace(case_id));
        if (!environment.isolated()) {
          result["error"] = "EPHEMERAL_SANDBOX_UNAVAILABLE";
          result["backend"] = environment.backend();
          summary = "no container runtime available; refusing host execution";
        } else {
          const bool network = policy.allow_external_transmission && install;
          const ProcessResult execution = environment.run_shell(command, timeout_ms, network);
          result["ok"] = execution.started && !execution.timed_out && execution.exit_code == 0;
          result["backend"] = environment.backend();
          result["exit_code"] = execution.exit_code;
          result["timed_out"] = execution.timed_out;
          result["stdout"] = clip(execution.stdout_text, 8000);
          result["stderr"] = clip(execution.stderr_text, 4000);
          result["network"] = network;
          step.ok = execution.started && !execution.timed_out && execution.exit_code == 0;
          summary = "terminal exit " + std::to_string(execution.exit_code) + " via " +
                    environment.backend();
          if (database_ != nullptr) {
            database_->log_audit(actor, "AGENT_TERMINAL", clip(command, 200),
                                 environment.backend(),
                                 crypto::to_hex(crypto::sha256(command)));
          }
        }
      } else if (call.name == "web_fetch") {
        const std::string url = call.arguments.at("url").as_string_or("");
        const std::size_t limit = static_cast<std::size_t>(
            std::min<std::int64_t>(12000, std::max<std::int64_t>(100, call.arguments.at("max_chars").as_int64(6000))));
        if (url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0) {
          result["error"] = "WEB_URL_INVALID";
          summary = "only http(s) URLs are allowed";
        } else if (looks_private_host(url)) {
          result["error"] = "WEB_PRIVATE_HOST_BLOCKED";
          summary = "private/loopback host refused";
        } else if (!policy.allow_external_transmission) {
          result["error"] = "EXTERNAL_TRANSMISSION_BLOCKED";
          summary = "external opt-in required";
        } else if (http_ == nullptr) {
          result["error"] = "HTTP_TRANSPORT_UNAVAILABLE";
          summary = "no HTTP transport";
        } else {
          HttpRequestSpec request;
          request.url = url;
          request.method = "GET";
          request.timeout_ms = 30000;
          request.headers = {{"User-Agent", "UIIICRDE/4.1 (local forensic workstation)"},
                             {"Accept", "text/html,application/json,text/plain;q=0.9,*/*;q=0.5"}};
          const HttpResponse response = http_->send(request);
          result["ok"] = response.ok;
          result["status"] = response.status;
          result["url"] = url;
          result["content"] = UntrustedEvidenceWrapper::wrap(clip(response.body, limit), url);
          step.ok = response.ok;
          summary = "fetched " + url + " (" + std::to_string(response.status) + ")";
          if (database_ != nullptr) {
            database_->log_audit(actor, "AGENT_WEB_FETCH", url, url,
                                 crypto::to_hex(crypto::sha256(response.body)));
          }
        }
      } else if (call.name == "osint_lookup") {
        const std::string kind = call.arguments.at("kind").as_string_or("");
        const std::string value = call.arguments.at("value").as_string_or("");
        int module_id = 0;
        Json osint_params = Json::object();
        if (kind == "indicators") {
          module_id = 56;
          osint_params["text"] = value;
        } else if (kind == "username") {
          module_id = 57;
          osint_params["username"] = value;
          osint_params["probe"] = true;
        } else if (kind == "domain") {
          module_id = 58;
          osint_params["domain"] = value;
        } else if (kind == "geo") {
          const std::size_t comma = value.find(',');
          if (comma == std::string::npos) {
            result["error"] = "OSINT_GEO_INVALID";
            summary = "geo expects latitude,longitude";
          } else {
            module_id = 59;
            osint_params["latitude"] = std::atof(value.substr(0, comma).c_str());
            osint_params["longitude"] = std::atof(value.substr(comma + 1).c_str());
          }
        } else if (kind == "contact") {
          module_id = 61;
          if (value.find('@') != std::string::npos) {
            osint_params["email"] = value;
          } else if (!value.empty() && (value.front() == '+' ||
                                        std::isdigit(static_cast<unsigned char>(value.front())) != 0)) {
            osint_params["phone"] = value;
          } else {
            osint_params["name"] = value;
          }
        } else if (kind == "documents") {
          module_id = 60;
        } else {
          result["error"] = "OSINT_KIND_INVALID";
          summary = "unknown OSINT kind " + kind;
        }
        if (module_id != 0) {
          ModuleContext context;
          context.case_id = case_id;
          context.evidence = evidence;
          context.policy = policy;
          context.actor = actor;
          context.database = database_;
          context.params = osint_params;
          context.workspace = paths::case_workspace(case_id);
          if (vault_ != nullptr) {
            const SecretVault* vault = vault_;
            context.secret_lookup = [vault](const std::string& name) {
              std::string error;
              return vault->load_secret(name, &error);
            };
          }
          const ModuleResult module_result = registry_.dispatch(module_id, context);
          step.http_status = static_cast<int>(module_result.http_status);
          result["ok"] = module_result.success;
          result["kind"] = kind;
          result["findings"] = Json::array();
          for (const Finding& finding : module_result.findings) {
            Json item = finding.to_json();
            item["value"] = clip(finding.value, 1200);
            item["data"] = Json::object();
            result["findings"].push_back(item);
            report.findings.push_back(finding);
          }
          if (!module_result.error.ok()) {
            result["error"] = module_result.error.code;
            result["message"] = module_result.error.message;
          }
          if (database_ != nullptr && module_result.success) {
            for (const Finding& finding : module_result.findings) {
              database_->insert_finding(
                  case_id, 0, module_id, module_result.module_name,
                  std::string(to_string(finding.tier)), finding.title, finding.value,
                  finding.confidence,
                  finding.source.has_value() ? finding.source->url : "",
                  finding.source.has_value() ? finding.source->retrieved_utc : "");
            }
            database_->log_audit(actor, "AGENT_OSINT", kind,
                                 policy.allow_external_transmission ? "external-opt-in" : "local-only",
                                 crypto::to_hex(crypto::sha256(call.raw_arguments)));
          }
          step.ok = module_result.success;
          summary = module_result.success
                        ? kind + " lookup produced " +
                              std::to_string(module_result.findings.size()) + " findings"
                        : kind + " lookup failed: " + module_result.error.code;
        } else {
          step.ok = false;
          summary = result.at("error").as_string_or("osint lookup rejected");
        }
      } else if (call.name == "seal_dossier") {
        ModuleContext context;
        context.case_id = case_id;
        context.evidence = evidence;
        context.policy = policy;
        context.actor = actor;
        context.database = database_;
        context.workspace = paths::case_workspace(case_id);
        const ModuleResult module_result = registry_.dispatch(55, context);
        step.http_status = static_cast<int>(module_result.http_status);
        result["ok"] = module_result.success;
        if (!module_result.findings.empty()) {
          result["dossier"] = module_result.findings.front().data;
          report.findings.push_back(module_result.findings.front());
        }
        if (!module_result.error.ok()) result["error"] = module_result.error.code;
        step.ok = module_result.success;
        summary = module_result.success ? "VerumSeal dossier sealed" : "dossier failed";
      } else if (call.name == "finish") {
        report.narrative = UntrustedEvidenceWrapper::sanitize(
            clip(call.arguments.at("summary").as_string_or(turn.content), 12000));
        result["ok"] = true;
        step.ok = true;
        summary = "investigation finished";
        finished = true;
      } else {
        result["error"] = "UNKNOWN_TOOL";
        summary = "unknown tool " + call.name;
      }

      step.duration_ms = static_cast<int>(unix_millis_now() - started);
      step.summary = summary;
      report.steps.push_back(step);

      Json tool_message = Json::object();
      tool_message["role"] = "tool";
      tool_message["tool_call_id"] = call.id;
      tool_message["content"] = result.dump();
      messages.push_back(tool_message);
      if (finished) break;
    }
    if (finished) {
      report.ok = true;
      break;
    }
  }

  if (!report.ok && report.error.ok()) {
    report.http_status = HttpStatus::GatewayTimeout;
    report.error = Error::make("AGENT_STEP_BUDGET_EXHAUSTED",
                               "the investigator reached its step budget without finishing",
                               HttpStatus::GatewayTimeout);
  }
  if (report.ok) {
    report.verification_passed = true;
    for (const AgentStep& step : report.steps) {
      if (!step.ok && step.http_status != 423) report.verification_passed = false;
    }
    if (database_ != nullptr && !report.narrative.empty()) {
      database_->insert_finding(case_id, 0, 0, "AgentOrchestrator", "MODEL_HYPOTHESIS",
                                "Investigator narrative", report.narrative, 0.5);
    }
  }
  return report;
}

}  // namespace uiiicrde
