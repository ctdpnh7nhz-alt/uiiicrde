#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

const std::map<std::string, std::size_t> kExpectedDisciplines = {
    {"GEOINT", 20}, {"MASINT", 14}, {"SOCMINT", 15}, {"FININT", 13},
    {"CYBINT", 28}, {"HARDINT", 8}, {"LEGAL", 7}};

TEST(ModulesRegistry, RegistersEveryModuleExactlyOnce) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  EXPECT_EQ(registry.size(), 105u);
  const auto descriptors = registry.list_all();
  ASSERT_EQ(descriptors.size(), 105u);

  std::set<int> ids;
  std::set<std::string> names;
  for (const ModuleDescriptor& descriptor : descriptors) {
    EXPECT_TRUE(ids.insert(descriptor.id).second) << "duplicate id " << descriptor.id;
    EXPECT_TRUE(names.insert(descriptor.name).second) << "duplicate name " << descriptor.name;
    EXPECT_FALSE(descriptor.name.empty());
    EXPECT_FALSE(descriptor.summary.empty());
    EXPECT_FALSE(descriptor.algorithm.empty());
    EXPECT_GE(descriptor.id, 1);
    EXPECT_LE(descriptor.id, 105);
  }
  for (int id = 1; id <= 105; ++id) {
    EXPECT_TRUE(ids.count(id) == 1) << "missing module " << id;
    EXPECT_TRUE(registry.has(id)) << "registry lookup failed for " << id;
  }
}

TEST(ModulesRegistry, StatusCountsMatchTheSpecification) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const auto counts = registry.status_counts();
  ASSERT_EQ(counts.size(), 3u);
  EXPECT_EQ(counts.at(ModuleStatus::Functional), 74u);
  EXPECT_EQ(counts.at(ModuleStatus::Partial), 23u);
  EXPECT_EQ(counts.at(ModuleStatus::LockedHttp423), 8u);
  EXPECT_EQ(counts.at(ModuleStatus::Functional) + counts.at(ModuleStatus::Partial) +
                counts.at(ModuleStatus::LockedHttp423),
            105u);
}

TEST(ModulesRegistry, CategoryDistributionMatchesTheCatalogue) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  std::size_t total = 0;
  for (const auto& [name, expected] : kExpectedDisciplines) {
    const auto category = category_from_string(name);
    ASSERT_TRUE(category.has_value()) << name;
    const auto modules = registry.list_by_category(*category);
    EXPECT_EQ(modules.size(), expected) << name;
    total += modules.size();
    for (const ModuleDescriptor& descriptor : modules) {
      EXPECT_EQ(descriptor.category, *category);
    }
  }
  EXPECT_EQ(total, 105u);
}

TEST(ModulesRegistry, V43ModulesAreRegistered) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const std::map<int, std::string> expected = {{72, "VisionDesk"}, {73, "CarveLens"},
                                               {74, "OfficeTrace"}, {75, "MailTrace"},
                                               {76, "GeoTrack"}, {77, "NameGuard"},
                                               {78, "DbLens"}, {79, "AddressSeal"},
                                               {80, "StegoTriage"}};
  for (const auto& [id, name] : expected) {
    const IIntelModule* module = registry.find(id);
    ASSERT_NE(module, nullptr) << "module " << id;
    EXPECT_EQ(std::string(module->name()), name);
    EXPECT_NE(module->status(), ModuleStatus::LockedHttp423);
  }
  EXPECT_TRUE(registry.find(72)->requires_network());
  EXPECT_FALSE(registry.find(73)->requires_network());
  EXPECT_FALSE(registry.find(80)->requires_network());
}

TEST(ModulesRegistry, DeepEvidenceModulesAreRegistered) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const std::map<int, std::string> expected = {{62, "SceneCensus"}, {63, "SolarLock"},
                                               {64, "PaletteWeave"}, {65, "GlazingGrid"},
                                               {66, "SpliceTrace"}, {67, "CameraHunt"},
                                               {68, "LabBench"}};
  for (const auto& [id, name] : expected) {
    const IIntelModule* module = registry.find(id);
    ASSERT_NE(module, nullptr) << "module " << id;
    EXPECT_EQ(std::string(module->name()), name);
    EXPECT_NE(module->status(), ModuleStatus::LockedHttp423);
  }
  EXPECT_TRUE(registry.find(67)->requires_network());
  EXPECT_FALSE(registry.find(62)->requires_network());
  EXPECT_EQ(std::string(registry.find(69)->name()), "OnionSeal");
  EXPECT_EQ(std::string(registry.find(70)->name()), "DorkForge");
  EXPECT_EQ(std::string(registry.find(71)->name()), "ChronoWeave");
}

TEST(ModulesRegistry, OsintExpansionModulesAreRegistered) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const std::map<int, std::string> expected = {
      {56, "SignalGrep"},  {57, "MeshTrace"},    {58, "DomainLens"},
      {59, "MapWeave"},    {60, "DossierParse"}, {61, "ContactWeave"}};
  for (const auto& [id, name] : expected) {
    const IIntelModule* module = registry.find(id);
    ASSERT_NE(module, nullptr) << "module " << id;
    EXPECT_EQ(std::string(module->name()), name);
    EXPECT_NE(module->status(), ModuleStatus::LockedHttp423);
  }
  EXPECT_EQ(registry.find(59)->category(), ModuleCategory::Geoint);
  EXPECT_EQ(registry.find(60)->category(), ModuleCategory::Legal);
  EXPECT_EQ(registry.find(57)->category(), ModuleCategory::Socmint);
}

TEST(ModulesRegistry, LockedFlagsAgreeWithTheGovernanceEnforcer) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  for (const ModuleDescriptor& descriptor : registry.list_all()) {
    const bool locked = descriptor.status == ModuleStatus::LockedHttp423;
    EXPECT_EQ(locked, GovernanceEnforcer::is_locked(descriptor.id))
        << "module " << descriptor.id << " " << descriptor.name;
    if (locked) {
      EXPECT_TRUE(descriptor.locked());
    }
  }
}

TEST(ModulesRegistry, SpecificModuleIdentitiesAreStable) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const std::map<int, std::string> expected = {
      {1, "ChronoFrame"},   {3, "ShadowCalc"},    {11, "GridHum"},
      {17, "KeystrokeAcoustics"}, {23, "AvatarDecompress"}, {25, "SnowflakeTimer"},
      {30, "PeelBreaker"},  {34, "MempoolSentry"}, {35, "MixerDeanonymizer"},
      {40, "ShieldPierce"}, {46, "VPNLeaker"},    {53, "SDRSpectrumAnalyzer"},
      {55, "VerumSeal"}};
  for (const auto& [id, name] : expected) {
    const IIntelModule* module = registry.find(id);
    ASSERT_NE(module, nullptr) << "module " << id;
    EXPECT_EQ(std::string(module->name()), name) << "module " << id;
  }
  EXPECT_EQ(std::string(registry.find(55)->name()), "VerumSeal");
  EXPECT_EQ(registry.find(55)->category(), ModuleCategory::Legal);
  EXPECT_EQ(registry.find(55)->status(), ModuleStatus::Functional);
}

}  // namespace
}  // namespace uiiicrde
