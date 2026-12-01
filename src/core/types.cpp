#include "uiiicrde/core/types.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>

namespace uiiicrde {

std::string_view to_string(EpistemicTier tier) {
  switch (tier) {
    case EpistemicTier::DirectObservation:
      return "DIRECT_OBSERVATION";
    case EpistemicTier::ExternalRecord:
      return "EXTERNAL_RECORD";
    case EpistemicTier::ModelHypothesis:
      return "MODEL_HYPOTHESIS";
  }
  return "MODEL_HYPOTHESIS";
}

std::optional<EpistemicTier> epistemic_tier_from_string(std::string_view text) {
  if (text == "DIRECT_OBSERVATION") return EpistemicTier::DirectObservation;
  if (text == "EXTERNAL_RECORD") return EpistemicTier::ExternalRecord;
  if (text == "MODEL_HYPOTHESIS") return EpistemicTier::ModelHypothesis;
  return std::nullopt;
}

std::string_view to_string(ModuleStatus status) {
  switch (status) {
    case ModuleStatus::Functional:
      return "FUNCTIONAL";
    case ModuleStatus::Partial:
      return "PARTIAL";
    case ModuleStatus::LockedHttp423:
      return "LOCKED_HTTP_423";
  }
  return "PARTIAL";
}

std::optional<ModuleStatus> module_status_from_string(std::string_view text) {
  if (text == "FUNCTIONAL") return ModuleStatus::Functional;
  if (text == "PARTIAL") return ModuleStatus::Partial;
  if (text == "LOCKED_HTTP_423") return ModuleStatus::LockedHttp423;
  return std::nullopt;
}

std::string_view to_string(ModuleCategory category) {
  switch (category) {
    case ModuleCategory::Geoint:
      return "GEOINT";
    case ModuleCategory::Masint:
      return "MASINT";
    case ModuleCategory::Socmint:
      return "SOCMINT";
    case ModuleCategory::Finint:
      return "FININT";
    case ModuleCategory::Cybint:
      return "CYBINT";
    case ModuleCategory::Hardint:
      return "HARDINT";
    case ModuleCategory::Legal:
      return "LEGAL";
  }
  return "LEGAL";
}

std::optional<ModuleCategory> category_from_string(std::string_view text) {
  if (text == "GEOINT") return ModuleCategory::Geoint;
  if (text == "MASINT") return ModuleCategory::Masint;
  if (text == "SOCMINT") return ModuleCategory::Socmint;
  if (text == "FININT") return ModuleCategory::Finint;
  if (text == "CYBINT") return ModuleCategory::Cybint;
  if (text == "HARDINT") return ModuleCategory::Hardint;
  if (text == "LEGAL") return ModuleCategory::Legal;
  return std::nullopt;
}

std::string_view to_string(HttpStatus status) {
  switch (status) {
    case HttpStatus::Ok:
      return "200 OK";
    case HttpStatus::Created:
      return "201 Created";
    case HttpStatus::NoContent:
      return "204 No Content";
    case HttpStatus::BadRequest:
      return "400 Bad Request";
    case HttpStatus::Unauthorized:
      return "401 Unauthorized";
    case HttpStatus::Forbidden:
      return "403 Forbidden";
    case HttpStatus::NotFound:
      return "404 Not Found";
    case HttpStatus::MethodNotAllowed:
      return "405 Method Not Allowed";
    case HttpStatus::Conflict:
      return "409 Conflict";
    case HttpStatus::PayloadTooLarge:
      return "413 Payload Too Large";
    case HttpStatus::Locked:
      return "423 Locked";
    case HttpStatus::InternalServerError:
      return "500 Internal Server Error";
    case HttpStatus::NotImplemented:
      return "501 Not Implemented";
    case HttpStatus::GatewayTimeout:
      return "504 Gateway Timeout";
  }
  return "500 Internal Server Error";
}

Error Error::make(std::string code, std::string message, HttpStatus status) {
  Error error;
  error.code = std::move(code);
  error.message = std::move(message);
  error.http_status = status;
  return error;
}

Json Error::to_json() const {
  Json json = Json::object();
  json["code"] = code;
  json["message"] = message;
  json["http_status"] = static_cast<int>(http_status);
  return json;
}

Json SourceRef::to_json() const {
  Json json = Json::object();
  json["url"] = url;
  json["retrieved_utc"] = retrieved_utc;
  return json;
}

Json Finding::to_json() const {
  Json json = Json::object();
  json["module_id"] = module_id;
  json["module"] = module;
  json["tier"] = std::string(to_string(tier));
  json["key"] = key;
  json["title"] = title;
  json["value"] = value;
  json["data"] = data;
  json["confidence"] = confidence;
  if (source.has_value()) json["source"] = source->to_json();
  return json;
}

ModuleResult ModuleResult::locked(int module_id, std::string module_name) {
  ModuleResult result;
  result.module_id = module_id;
  result.module_name = std::move(module_name);
  result.status = ModuleStatus::LockedHttp423;
  result.success = false;
  result.http_status = HttpStatus::Locked;
  result.error = Error::make("HTTP_423_GOVERNANCE_LOCKED",
                             "Module " + std::to_string(module_id) + " is hard-locked at the "
                             "governance boundary (HTTP 423). A cryptographically verified legal "
                             "warrant bundle and founder dual-signature are required; no runtime "
                             "flag, API parameter or prompt may unlock it.",
                             HttpStatus::Locked);
  return result;
}

ModuleResult ModuleResult::failure(int module_id, std::string module_name, Error error) {
  ModuleResult result;
  result.module_id = module_id;
  result.module_name = std::move(module_name);
  result.success = false;
  result.http_status = error.http_status;
  result.error = std::move(error);
  return result;
}

ModuleResult ModuleResult::rejected(int module_id, std::string module_name, HttpStatus status,
                                    Error error) {
  ModuleResult result = failure(module_id, std::move(module_name), std::move(error));
  result.http_status = status;
  return result;
}

std::vector<Finding> ModuleResult::findings_by_tier(EpistemicTier tier) const {
  std::vector<Finding> filtered;
  for (const Finding& finding : findings) {
    if (finding.tier == tier) filtered.push_back(finding);
  }
  return filtered;
}

Json ModuleResult::to_json() const {
  Json json = Json::object();
  json["module_id"] = module_id;
  json["module_name"] = module_name;
  json["status"] = std::string(to_string(status));
  json["success"] = success;
  json["http_status"] = static_cast<int>(http_status);
  json["duration_ms"] = duration_ms;
  if (!error.ok()) json["error"] = error.to_json();
  Json findings_json = Json::array();
  for (const Finding& finding : findings) findings_json.push_back(finding.to_json());
  json["findings"] = findings_json;
  json["meta"] = meta;
  return json;
}

Json EvidenceRef::to_json() const {
  Json json = Json::object();
  json["id"] = id;
  json["case_id"] = case_id;
  json["name"] = name;
  json["sha256"] = sha256;
  json["blake3"] = blake3;
  json["byte_size"] = byte_size;
  json["media_type"] = media_type;
  json["blob_path"] = blob_path.generic_string();
  return json;
}

Json ExecutionPolicy::to_json() const {
  Json json = Json::object();
  json["allow_external_transmission"] = allow_external_transmission;
  json["permit_warrant_unlock"] = permit_warrant_unlock;
  json["warrant_bundle_sha256"] = warrant_bundle_sha256;
  json["founder_dual_signature_present"] =
      !founder_signature.empty() && !founder_signature_secondary.empty();
  json["authorized_by"] = authorized_by;
  return json;
}

std::string utc_from_unix_millis(std::int64_t millis) {
  const std::time_t seconds = static_cast<std::time_t>(millis / 1000);
  const std::int64_t remainder = millis % 1000;
  std::tm utc{};
#if defined(_WIN32)
  gmtime_s(&utc, &seconds);
#else
  gmtime_r(&seconds, &utc);
#endif
  char buffer[48];
  std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min,
                utc.tm_sec, static_cast<int>(remainder));
  return buffer;
}

std::int64_t unix_millis_now() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string utc_now_iso8601() { return utc_from_unix_millis(unix_millis_now()); }

}  // namespace uiiicrde
