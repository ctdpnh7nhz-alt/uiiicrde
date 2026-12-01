// UIIICRDE v4.3 — the 80-module intelligence bus contract.
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/types.hpp"
#include "uiiicrde/net/http_client.hpp"

namespace uiiicrde {

class ForensicDatabase;

class IIntelModule {
 public:
  virtual ~IIntelModule() = default;
  virtual int id() const noexcept = 0;
  virtual std::string_view name() const noexcept = 0;
  virtual ModuleCategory category() const noexcept = 0;
  virtual ModuleStatus status() const noexcept = 0;
  virtual std::string_view summary() const noexcept = 0;
  virtual std::string_view algorithm() const noexcept = 0;
  virtual bool requires_network() const noexcept = 0;
  virtual ModuleResult run(const ModuleContext& context) const = 0;
};

struct ModuleDescriptor {
  int id = 0;
  std::string name;
  ModuleCategory category = ModuleCategory::Geoint;
  ModuleStatus status = ModuleStatus::Functional;
  std::string summary;
  std::string algorithm;
  bool requires_network = false;
  bool locked() const { return status == ModuleStatus::LockedHttp423; }
  Json to_json() const;
};

Finding make_finding(int module_id, std::string_view module_name, EpistemicTier tier,
                     std::string key, std::string title, std::string value,
                     Json data = Json::object(), double confidence = 1.0,
                     std::optional<SourceRef> source = std::nullopt);

std::string module_label(ModuleCategory category, int module_id);

// Base class holding immutable metadata and small result helpers.
class ModuleBase : public IIntelModule {
 public:
  ModuleBase(int id, std::string name, ModuleCategory category, ModuleStatus status,
             std::string summary, std::string algorithm, bool requires_network);

  int id() const noexcept override { return id_; }
  std::string_view name() const noexcept override { return name_; }
  ModuleCategory category() const noexcept override { return category_; }
  ModuleStatus status() const noexcept override { return status_; }
  std::string_view summary() const noexcept override { return summary_; }
  std::string_view algorithm() const noexcept override { return algorithm_; }
  bool requires_network() const noexcept override { return requires_network_; }

 protected:
  ModuleResult begin() const;
  ModuleResult fail(HttpStatus status, std::string code, std::string message) const;
  ModuleResult no_evidence() const;
  ModuleResult network_unavailable() const;
  ModuleResult bad_parameters(std::string detail) const;

  Finding direct(std::string key, std::string title, std::string value,
                 Json data = Json::object(), double confidence = 1.0) const;
  Finding hypothesis(std::string key, std::string title, std::string value, Json data,
                     double confidence) const;
  Finding external(std::string key, std::string title, std::string value, std::string url,
                   std::string retrieved_utc, Json data = Json::object()) const;

  std::string label() const { return module_label(category_, id_); }

 private:
  int id_;
  std::string name_;
  ModuleCategory category_;
  ModuleStatus status_;
  std::string summary_;
  std::string algorithm_;
  bool requires_network_;
};

void register_geoint_modules(class ModuleRegistry& registry);
void register_masint_modules(class ModuleRegistry& registry);
void register_socmint_modules(class ModuleRegistry& registry);
void register_finint_modules(class ModuleRegistry& registry);
void register_cybint_modules(class ModuleRegistry& registry);
void register_hardint_modules(class ModuleRegistry& registry);
void register_legal_modules(class ModuleRegistry& registry);
void register_imagery_modules(class ModuleRegistry& registry);
void register_osint_extra_modules(class ModuleRegistry& registry);
void register_vision_modules(class ModuleRegistry& registry);
void register_artifact_modules(class ModuleRegistry& registry);
void register_geo_name_modules(class ModuleRegistry& registry);
void register_data_seal_modules(class ModuleRegistry& registry);
void register_stego_modules(class ModuleRegistry& registry);
void register_aegis_interchange_modules(class ModuleRegistry& registry);
void register_aegis_forensics_modules(class ModuleRegistry& registry);
void register_all_modules(class ModuleRegistry& registry);

}  // namespace uiiicrde
