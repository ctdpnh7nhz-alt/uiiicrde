// UIIICRDE v4.1 — core value contracts shared by every subsystem.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/json.hpp"

namespace uiiicrde {

class ForensicDatabase;

inline constexpr char kProductName[] = "UIIICRDE";
inline constexpr char kProductVersion[] = "4.4.0";
inline constexpr char kProductCodename[] = "OBSIDIAN LABS";
inline constexpr char kDossierSchemaVersion[] = "verumseal/1";

// Hard ceiling for a single evidence object (128 MiB, 134,217,728 bytes).
inline constexpr std::size_t kMaxEvidenceBytes = 128ull * 1024ull * 1024ull;

enum class EpistemicTier { DirectObservation, ExternalRecord, ModelHypothesis };
std::string_view to_string(EpistemicTier tier);
std::optional<EpistemicTier> epistemic_tier_from_string(std::string_view text);

enum class ModuleStatus { Functional, Partial, LockedHttp423 };
std::string_view to_string(ModuleStatus status);
std::optional<ModuleStatus> module_status_from_string(std::string_view text);

enum class ModuleCategory { Geoint, Masint, Socmint, Finint, Cybint, Hardint, Legal };
std::string_view to_string(ModuleCategory category);
std::optional<ModuleCategory> category_from_string(std::string_view text);

enum class HttpStatus : int {
  Ok = 200,
  Created = 201,
  NoContent = 204,
  BadRequest = 400,
  Unauthorized = 401,
  Forbidden = 403,
  NotFound = 404,
  MethodNotAllowed = 405,
  Conflict = 409,
  PayloadTooLarge = 413,
  Locked = 423,
  InternalServerError = 500,
  NotImplemented = 501,
  GatewayTimeout = 504,
};
std::string_view to_string(HttpStatus status);

struct Error {
  std::string code;
  std::string message;
  HttpStatus http_status = HttpStatus::InternalServerError;

  bool ok() const noexcept { return code.empty(); }
  static Error none() { return Error{}; }
  static Error make(std::string code, std::string message, HttpStatus status);
  Json to_json() const;
};

struct SourceRef {
  std::string url;
  std::string retrieved_utc;
  Json to_json() const;
};

// One epistemically classified statement produced by a module.
struct Finding {
  int module_id = 0;
  std::string module;
  EpistemicTier tier = EpistemicTier::DirectObservation;
  std::string key;
  std::string title;
  std::string value;
  Json data = Json::object();
  double confidence = 1.0;
  std::optional<SourceRef> source;

  Json to_json() const;
};

struct ModuleResult {
  int module_id = 0;
  std::string module_name;
  ModuleStatus status = ModuleStatus::Functional;
  bool success = false;
  HttpStatus http_status = HttpStatus::Ok;
  Error error;
  std::vector<Finding> findings;
  std::int64_t duration_ms = 0;
  Json meta = Json::object();

  static ModuleResult locked(int module_id, std::string module_name);
  static ModuleResult failure(int module_id, std::string module_name, Error error);
  static ModuleResult rejected(int module_id, std::string module_name, HttpStatus status,
                               Error error);
  std::vector<Finding> findings_by_tier(EpistemicTier tier) const;
  Json to_json() const;
};

struct EvidenceRef {
  std::int64_t id = 0;
  std::string case_id;
  std::string name;
  std::string sha256;
  std::string blake3;
  std::int64_t byte_size = 0;
  std::string media_type;
  std::filesystem::path blob_path;
  Json to_json() const;
};

// Per-session execution policy. External transmission is OFF unless a human
// explicitly opts in; there is no default-open path anywhere in the codebase.
struct ExecutionPolicy {
  bool allow_external_transmission = false;
  bool permit_warrant_unlock = false;
  std::string warrant_bundle_sha256;
  std::string founder_signature;
  std::string founder_signature_secondary;
  std::string authorized_by;
  std::string notes;

  Json to_json() const;
};

struct ModuleContext {
  std::string case_id;
  std::filesystem::path workspace;
  std::vector<EvidenceRef> evidence;
  Json params = Json::object();
  ExecutionPolicy policy;
  std::string actor = "analyst";
  std::size_t max_input_bytes = kMaxEvidenceBytes;
  ForensicDatabase* database = nullptr;
  // Resolves DPAPI-vault secrets by name without exposing plaintext to the UI.
  std::function<std::optional<std::string>(const std::string&)> secret_lookup;
};

// UTC helpers (ISO-8601 with millisecond precision, always suffixed 'Z').
std::string utc_now_iso8601();
std::string utc_from_unix_millis(std::int64_t millis);
std::int64_t unix_millis_now();

}  // namespace uiiicrde
