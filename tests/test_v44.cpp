#include <gtest/gtest.h>

#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

TEST(V44ObsidianLabs, CaseUcoExporterEmitsJsonLdGraph) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.case_id = "CASE-OBS-1";
  const ModuleResult res = registry.dispatch(81, ctx);
  ASSERT_TRUE(res.success);
  ASSERT_EQ(res.findings.size(), 1u);
  EXPECT_EQ(res.findings[0].tier, EpistemicTier::DirectObservation);
  EXPECT_FALSE(res.findings[0].data.at("investigation_id").as_string().empty());
}

TEST(V44ObsidianLabs, Stix2BundleEmitterExtractsIndicators) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["text"] = "Suspect contacted admin@example.org from 185.220.101.1";
  const ModuleResult res = registry.dispatch(82, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_GE(res.findings[0].data.at("indicator_count").as_int64(), 2);
}

TEST(V44ObsidianLabs, NistCfttValidatorPassesAllVectors) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const ModuleResult res = registry.dispatch(83, ModuleContext{});
  ASSERT_TRUE(res.success);
  EXPECT_TRUE(res.findings[0].data.at("overall_pass").as_bool());
}

TEST(V44ObsidianLabs, SbomAttestorEmitsCycloneDx) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const ModuleResult res = registry.dispatch(84, ModuleContext{});
  ASSERT_TRUE(res.success);
  EXPECT_EQ(res.findings[0].data.at("sbom").at("bomFormat").as_string(), "CycloneDX");
}

TEST(V44ObsidianLabs, QrPayloadDecoderFlagsPunycodePhishing) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["payload"] = "https://xn--pypal-4ve.com/login";
  const ModuleResult res = registry.dispatch(90, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_TRUE(res.findings[0].data.at("elevated_risk").as_bool());
}

TEST(V44ObsidianLabs, TorRelayMatcherMatchesOfflineSnapshot) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["ip"] = "185.220.101.1";
  ctx.params["snapshot"] = "185.220.101.1,Exit,2026-11-30\n";
  const ModuleResult res = registry.dispatch(96, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_TRUE(res.findings[0].data.at("is_tor_exit_match").as_bool());
}

TEST(V44ObsidianLabs, AisAdsbTrackAuditDetectsDarkGap) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["track_csv"] = "epoch,lat,lon\n1700000000,42.248,3.120\n1700010000,42.348,3.220\n";
  const ModuleResult res = registry.dispatch(98, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_EQ(res.findings[0].data.at("dark_gaps_over_2h").as_int64(), 1);
}

TEST(V44ObsidianLabs, SanctionsEntityScreenDetectsFuzzyMatch) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["query"] = "VIKTOR PETROV";
  ctx.params["sanctions_list"] = "JOHN DOE\nVIKTOR PETROFF\n";
  const ModuleResult res = registry.dispatch(99, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_TRUE(res.findings[0].data.at("hit").as_bool());
}

TEST(V44ObsidianLabs, UrlRedirectUnshortenerStripsTracking) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["url"] = "https://example.org/item?id=7&utm_source=ig&fbclid=abc";
  const ModuleResult res = registry.dispatch(100, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_EQ(res.findings[0].data.at("clean_url").as_string(), "https://example.org/item?id=7");
}

TEST(V44ObsidianLabs, TimelineFusionEngineSortsChronologically) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext ctx;
  ctx.params["events"] = "2026-11-30T14:00:00Z|EML|B\n2026-11-30T08:00:00Z|EXIF|A\n";
  const ModuleResult res = registry.dispatch(105, ctx);
  ASSERT_TRUE(res.success);
  EXPECT_EQ(res.findings[0].data.at("first_utc").as_string(), "2026-11-30T08:00:00Z");
  EXPECT_EQ(res.findings[0].data.at("last_utc").as_string(), "2026-11-30T14:00:00Z");
}

}  // namespace
}  // namespace uiiicrde
