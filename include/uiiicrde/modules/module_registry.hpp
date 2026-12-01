// UIIICRDE v4.3 — registry of all 80 intelligence modules.
#pragma once

#include <cstddef>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "uiiicrde/modules/module_interface.hpp"

namespace uiiicrde {

class ModuleRegistry {
 public:
  ModuleRegistry() = default;
  ModuleRegistry(const ModuleRegistry&) = delete;
  ModuleRegistry& operator=(const ModuleRegistry&) = delete;
  ModuleRegistry(ModuleRegistry&&) noexcept = default;
  ModuleRegistry& operator=(ModuleRegistry&&) noexcept = default;

  void add(std::unique_ptr<IIntelModule> module);
  const IIntelModule* find(int module_id) const;
  bool has(int module_id) const;
  std::size_t size() const { return modules_.size(); }

  std::vector<ModuleDescriptor> list_all() const;
  std::vector<ModuleDescriptor> list_by_category(ModuleCategory category) const;
  std::map<ModuleStatus, std::size_t> status_counts() const;

  // Governance-gated dispatch: returns HTTP 423 for restricted modules before any
  // module code runs, and 403 when a network module is invoked while external
  // transmission is disabled.
  ModuleResult dispatch(int module_id, const ModuleContext& context) const;

  // Factory that registers exactly the 55 specified modules.
  static ModuleRegistry create_default();

 private:
  std::map<int, std::unique_ptr<IIntelModule>> modules_;
};

}  // namespace uiiicrde
