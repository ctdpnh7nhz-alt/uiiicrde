// UIIICRDE v4.1 — hard governance gatekeeper. Modules 17, 22, 35, 43 and 46 are
// compiled as LOCKED_HTTP_423 and can never be dispatched by flags or payloads.
#pragma once

#include <array>
#include <cstddef>
#include <functional>
#include <string>

#include "uiiicrde/core/types.hpp"

namespace uiiicrde {

struct Authorization {
  bool allowed = false;
  HttpStatus http_status = HttpStatus::Locked;
  Error error;
};

class GovernanceEnforcer {
 public:
  static const std::array<int, 5>& locked_module_ids();
  static bool is_locked(int module_id) noexcept;
  static std::size_t locked_count() noexcept;

  // The only path to execute a restricted module: both signatures must verify
  // through an externally registered offline warrant verifier. Default: deny.
  using WarrantVerifier = std::function<bool(const std::string& bundle_sha256,
                                             const std::string& founder_signature,
                                             const std::string& second_signature,
                                             std::string* reason)>;
  static void set_warrant_verifier(WarrantVerifier verifier);
  static bool warrants_enabled() noexcept;
  static void reset_warrant_verifier();

  static Authorization authorize(int module_id, const ExecutionPolicy& policy);
  static ModuleResult locked_result(int module_id, std::string module_name);
};

}  // namespace uiiicrde
