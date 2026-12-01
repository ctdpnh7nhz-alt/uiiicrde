#include "uiiicrde/modules/governance_enforcer.hpp"

#include <algorithm>
#include <mutex>

#include "uiiicrde/core/crypto.hpp"

namespace uiiicrde {
namespace {

std::mutex& verifier_mutex() {
  static std::mutex mutex;
  return mutex;
}

GovernanceEnforcer::WarrantVerifier& verifier_slot() {
  static GovernanceEnforcer::WarrantVerifier verifier;
  return verifier;
}

}  // namespace

const std::array<int, 8>& GovernanceEnforcer::locked_module_ids() {
  // Core locks: 17 KeystrokeAcoustics, 22 SilentProbe, 35 MixerDeanonymizer, 43 CanaryDeployer, 46 VPNLeaker.
  // Agency-only dark-web locks: 101 DarkNetCrawler, 102 TorHiddenServiceProbe, 103 LeakCorpusCorrelator.
  static const std::array<int, 8> kLocked = {17, 22, 35, 43, 46, 101, 102, 103};
  return kLocked;
}

bool GovernanceEnforcer::is_locked(int module_id) noexcept {
  // Compile-time constant; not configurable at runtime by design.
  return module_id == 17 || module_id == 22 || module_id == 35 || module_id == 43 ||
         module_id == 46 || module_id == 101 || module_id == 102 || module_id == 103;
}

std::size_t GovernanceEnforcer::locked_count() noexcept { return locked_module_ids().size(); }

void GovernanceEnforcer::set_warrant_verifier(WarrantVerifier verifier) {
  std::lock_guard<std::mutex> lock(verifier_mutex());
  verifier_slot() = std::move(verifier);
}

bool GovernanceEnforcer::warrants_enabled() noexcept {
  std::lock_guard<std::mutex> lock(verifier_mutex());
  return static_cast<bool>(verifier_slot());
}

void GovernanceEnforcer::reset_warrant_verifier() {
  std::lock_guard<std::mutex> lock(verifier_mutex());
  verifier_slot() = nullptr;
}

Authorization GovernanceEnforcer::authorize(int module_id, const ExecutionPolicy& policy) {
  Authorization authorization;
  if (!is_locked(module_id)) {
    authorization.allowed = true;
    authorization.http_status = HttpStatus::Ok;
    return authorization;
  }

  authorization.allowed = false;
  authorization.http_status = HttpStatus::Locked;
  authorization.error = Error::make(
      "HTTP_423_GOVERNANCE_LOCKED",
      "Restricted module " + std::to_string(module_id) +
          " requires a cryptographically verified warrant bundle and founder dual-signature; "
          "the governance boundary denies this request. No configuration flag, API parameter, "
          "debug switch or prompt can override HTTP 423.",
      HttpStatus::Locked);

  if (!policy.permit_warrant_unlock) return authorization;
  if (!crypto::is_hex(policy.warrant_bundle_sha256, 64)) return authorization;
  if (!crypto::is_hex(policy.founder_signature, 128)) return authorization;
  if (!crypto::is_hex(policy.founder_signature_secondary, 128)) return authorization;

  std::string reason;
  bool verified = false;
  {
    std::lock_guard<std::mutex> lock(verifier_mutex());
    if (verifier_slot()) {
      verified = verifier_slot()(policy.warrant_bundle_sha256, policy.founder_signature,
                                 policy.founder_signature_secondary, &reason);
    }
  }
  if (!verified) {
    if (!reason.empty()) authorization.error.message += " (" + reason + ")";
    return authorization;
  }
  authorization.allowed = true;
  authorization.http_status = HttpStatus::Ok;
  authorization.error = Error::none();
  return authorization;
}

ModuleResult GovernanceEnforcer::locked_result(int module_id, std::string module_name) {
  return ModuleResult::locked(module_id, std::move(module_name));
}

}  // namespace uiiicrde
