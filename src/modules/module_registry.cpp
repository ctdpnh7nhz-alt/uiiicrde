#include "uiiicrde/modules/module_registry.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/osint.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {

Json ModuleDescriptor::to_json() const {
  Json json = Json::object();
  json["id"] = id;
  json["name"] = name;
  json["category"] = std::string(to_string(category));
  json["status"] = std::string(to_string(status));
  json["summary"] = summary;
  json["algorithm"] = algorithm;
  json["requires_network"] = requires_network;
  json["locked"] = locked();
  if (locked()) {
    json["governance"] = Json::object();
    json["governance"]["http_status"] = 423;
    json["governance"]["error_code"] = "HTTP_423_GOVERNANCE_LOCKED";
    json["governance"]["requires"] = "verified_warrant_bundle+founder_dual_signature";
  }
  return json;
}

Finding make_finding(int module_id, std::string_view module_name, EpistemicTier tier,
                     std::string key, std::string title, std::string value, Json data,
                     double confidence, std::optional<SourceRef> source) {
  Finding finding;
  finding.module_id = module_id;
  finding.module = std::string(module_name);
  finding.tier = tier;
  finding.key = std::move(key);
  finding.title = std::move(title);
  finding.value = std::move(value);
  finding.data = std::move(data);
  finding.confidence = confidence;
  finding.source = std::move(source);
  return finding;
}

std::string module_label(ModuleCategory category, int module_id) {
  char buffer[24];
  std::snprintf(buffer, sizeof(buffer), "%s-%02d", std::string(to_string(category)).c_str(),
                module_id);
  return buffer;
}

ModuleBase::ModuleBase(int id, std::string name, ModuleCategory category, ModuleStatus status,
                       std::string summary, std::string algorithm, bool requires_network)
    : id_(id),
      name_(std::move(name)),
      category_(category),
      status_(status),
      summary_(std::move(summary)),
      algorithm_(std::move(algorithm)),
      requires_network_(requires_network) {}

ModuleResult ModuleBase::begin() const {
  ModuleResult result;
  result.module_id = id_;
  result.module_name = name_;
  result.status = status_;
  result.success = false;
  result.http_status = HttpStatus::Ok;
  return result;
}

ModuleResult ModuleBase::fail(HttpStatus status, std::string code, std::string message) const {
  ModuleResult result = begin();
  result.http_status = status;
  result.error = Error::make(std::move(code), std::move(message), status);
  result.success = false;
  return result;
}

ModuleResult ModuleBase::no_evidence() const {
  return fail(HttpStatus::BadRequest, "EVIDENCE_REQUIRED",
              "this module needs at least one local evidence object of a supported type");
}

ModuleResult ModuleBase::network_unavailable() const {
  return fail(HttpStatus::Forbidden, "EXTERNAL_TRANSMISSION_DISABLED",
              "external network transmission is disabled (ExecutionPolicy::"
              "allow_external_transmission == false)");
}

ModuleResult ModuleBase::bad_parameters(std::string detail) const {
  return fail(HttpStatus::BadRequest, "MODULE_PARAMETERS_INVALID", std::move(detail));
}

Finding ModuleBase::direct(std::string key, std::string title, std::string value, Json data,
                           double confidence) const {
  const std::string module = label();
  return make_finding(id_, module, EpistemicTier::DirectObservation, std::move(key),
                      std::move(title), std::move(value), std::move(data), confidence);
}

Finding ModuleBase::hypothesis(std::string key, std::string title, std::string value, Json data,
                               double confidence) const {
  const std::string module = label();
  return make_finding(id_, module, EpistemicTier::ModelHypothesis, std::move(key), std::move(title),
                      std::move(value), std::move(data), confidence);
}

Finding ModuleBase::external(std::string key, std::string title, std::string value, std::string url,
                             std::string retrieved_utc, Json data) const {
  const std::string module = label();
  SourceRef source;
  source.url = std::move(url);
  source.retrieved_utc = std::move(retrieved_utc);
  return make_finding(id_, module, EpistemicTier::ExternalRecord, std::move(key), std::move(title),
                      std::move(value), std::move(data), 1.0, source);
}

void ModuleRegistry::add(std::unique_ptr<IIntelModule> module) {
  if (!module) return;
  const int id = module->id();
  modules_[id] = std::move(module);
}

const IIntelModule* ModuleRegistry::find(int module_id) const {
  const auto it = modules_.find(module_id);
  return it == modules_.end() ? nullptr : it->second.get();
}

bool ModuleRegistry::has(int module_id) const { return modules_.find(module_id) != modules_.end(); }

std::vector<ModuleDescriptor> ModuleRegistry::list_all() const {
  std::vector<ModuleDescriptor> descriptors;
  descriptors.reserve(modules_.size());
  for (const auto& entry : modules_) {
    const IIntelModule& module = *entry.second;
    ModuleDescriptor descriptor;
    descriptor.id = module.id();
    descriptor.name = std::string(module.name());
    descriptor.category = module.category();
    descriptor.status = module.status();
    descriptor.summary = std::string(module.summary());
    descriptor.algorithm = std::string(module.algorithm());
    descriptor.requires_network = module.requires_network();
    descriptors.push_back(std::move(descriptor));
  }
  return descriptors;
}

std::vector<ModuleDescriptor> ModuleRegistry::list_by_category(ModuleCategory category) const {
  std::vector<ModuleDescriptor> descriptor_list = list_all();
  descriptor_list.erase(std::remove_if(descriptor_list.begin(), descriptor_list.end(),
                                       [&](const ModuleDescriptor& descriptor) {
                                         return descriptor.category != category;
                                       }),
                        descriptor_list.end());
  return descriptor_list;
}

std::map<ModuleStatus, std::size_t> ModuleRegistry::status_counts() const {
  std::map<ModuleStatus, std::size_t> counts;
  counts[ModuleStatus::Functional] = 0;
  counts[ModuleStatus::Partial] = 0;
  counts[ModuleStatus::LockedHttp423] = 0;
  for (const auto& entry : modules_) ++counts[entry.second->status()];
  return counts;
}

ModuleResult ModuleRegistry::dispatch(int module_id, const ModuleContext& context) const {
  const IIntelModule* module = find(module_id);
  if (module == nullptr) {
    ModuleResult result;
    result.module_id = module_id;
    result.success = false;
    result.http_status = HttpStatus::NotFound;
    result.error = Error::make("MODULE_NOT_FOUND", "no module registered with this id",
                               HttpStatus::NotFound);
    return result;
  }

  const Authorization authorization = GovernanceEnforcer::authorize(module_id, context.policy);
  if (!authorization.allowed) {
    return ModuleResult::locked(module_id, std::string(module->name()));
  }
  if (module->requires_network() && !context.policy.allow_external_transmission) {
    ModuleResult result = ModuleResult::failure(
        module_id, std::string(module->name()),
        Error::make("EXTERNAL_TRANSMISSION_DISABLED",
                    "module requires external network access but "
                    "allow_external_transmission is false",
                    HttpStatus::Forbidden));
    result.status = module->status();
    return result;
  }

  const auto started = std::chrono::steady_clock::now();
  ModuleResult result;
  try {
    result = module->run(context);
  } catch (const std::exception& exception) {
    result = ModuleResult::failure(
        module_id, std::string(module->name()),
        Error::make("MODULE_EXCEPTION", exception.what(), HttpStatus::InternalServerError));
  } catch (...) {
    result = ModuleResult::failure(
        module_id, std::string(module->name()),
        Error::make("MODULE_EXCEPTION", "unknown module failure", HttpStatus::InternalServerError));
  }
  result.module_id = module_id;
  result.module_name = std::string(module->name());
  result.status = module->status();
  result.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - started)
                           .count();
  for (Finding& finding : result.findings) {
    finding.module_id = module_id;
    finding.module = module_label(module->category(), module_id);
    if (finding.tier == EpistemicTier::ExternalRecord && !finding.source.has_value()) {
      // External records without a citation are downgraded to hypotheses: the
      // epistemic separation mandate forbids uncited external claims.
      finding.tier = EpistemicTier::ModelHypothesis;
      finding.confidence = std::min(finding.confidence, 0.5);
    }
  }
  return result;
}

ModuleRegistry ModuleRegistry::create_default() {
  ModuleRegistry registry;
  register_all_modules(registry);
  return registry;
}

void register_all_modules(ModuleRegistry& registry) {
  register_geoint_modules(registry);
  register_masint_modules(registry);
  register_socmint_modules(registry);
  register_finint_modules(registry);
  register_cybint_modules(registry);
  register_hardint_modules(registry);
  register_legal_modules(registry);
  register_osint_modules(registry);
  register_imagery_modules(registry);
  register_osint_extra_modules(registry);
  register_vision_modules(registry);
  register_artifact_modules(registry);
  register_geo_name_modules(registry);
  register_data_seal_modules(registry);
  register_stego_modules(registry);
  register_aegis_interchange_modules(registry);
  register_aegis_forensics_modules(registry);
}

}  // namespace uiiicrde
