// UIIICRDE v4.3 — solar geometry, connection catalogue and laboratory bridge.
#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <set>
#include <string>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/onion.hpp"
#include "uiiicrde/core/sha3.hpp"
#include "uiiicrde/core/solar.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/providers/provider_catalog.hpp"
#include "uiiicrde/tools/tool_bridge.hpp"

namespace {

// 2026-03-20T12:00:00Z, the March equinox.
constexpr std::int64_t kEquinoxNoonMillis = 1774008000000LL;

std::string fixture_path() {
  return std::string(UIIICRDE_TEST_FIXTURES) + "/baseline-128.jpg";
}

}  // namespace

TEST(SolarGeometry, EquinoxNoonAtTheEquatorPutsTheSunNearZenith) {
  const uiiicrde::SolarPosition sun = uiiicrde::solar_position(0.0, 0.0, kEquinoxNoonMillis);
  EXPECT_GT(sun.elevation_deg, 85.0);
  EXPECT_LT(sun.elevation_deg, 90.1);
  EXPECT_NEAR(sun.declination_deg, 0.0, 1.5);
}

TEST(SolarGeometry, ShadowRatioAndDaylightPhaseAreConsistent) {
  EXPECT_NEAR(uiiicrde::solar_shadow_ratio(45.0), 1.0, 0.01);
  EXPECT_GT(uiiicrde::solar_shadow_ratio(15.0), 3.0);
  EXPECT_DOUBLE_EQ(uiiicrde::solar_shadow_ratio(-2.0), 0.0);
  EXPECT_EQ(uiiicrde::solar_daylight_phase(-30.0), "night (sun 18 deg or more below the horizon)");
  EXPECT_EQ(uiiicrde::solar_daylight_phase(40.0), "daylight");
}

TEST(SolarGeometry, ShadowElevationInvertsToAPlausibleLatitude) {
  const uiiicrde::SolarLatitudeBand band = uiiicrde::solar_latitude_candidates(45.0, kEquinoxNoonMillis);
  ASSERT_TRUE(band.valid);
  // At the equinox a 45-degree sun is possible anywhere between 45 N and 45 S.
  EXPECT_NEAR(band.northern_deg, 45.0, 3.0);
  EXPECT_NEAR(band.southern_deg, -45.0, 3.0);
}

TEST(Sha3, MatchesTheFips202EmptyStringVector) {
  const auto digest = uiiicrde::crypto::sha3_256(std::string_view());
  EXPECT_EQ(uiiicrde::crypto::to_hex(digest.data(), digest.size()),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
}

TEST(OnionAddress, DerivesAndValidatesAV3Address) {
  std::array<std::uint8_t, 32> key{};
  for (std::size_t index = 0; index < key.size(); ++index) {
    key[index] = static_cast<std::uint8_t>(index);
  }
  std::string checksum_input = ".onion checksum";
  checksum_input.append(reinterpret_cast<const char*>(key.data()), key.size());
  checksum_input.push_back(3);
  const auto digest = uiiicrde::crypto::sha3_256(checksum_input);
  std::vector<std::uint8_t> payload(key.begin(), key.end());
  payload.push_back(digest[0]);
  payload.push_back(digest[1]);
  payload.push_back(3);
  static const char* alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  std::string host;
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const std::uint8_t byte : payload) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      host.push_back(alphabet[(buffer >> bits) & 0x1F]);
    }
  }
  if (bits > 0) host.push_back(alphabet[(buffer << (5 - bits)) & 0x1F]);
  ASSERT_EQ(host.size(), 56u);
  const uiiicrde::onion::OnionAddress parsed = uiiicrde::onion::parse_onion(host + ".onion");
  EXPECT_TRUE(parsed.valid) << parsed.reason;
  EXPECT_EQ(parsed.version, 3);
  std::string mistyped = host;
  mistyped[10] = mistyped[10] == 'a' ? 'b' : 'a';
  EXPECT_FALSE(uiiicrde::onion::parse_onion(mistyped).valid);
  const std::vector<std::string> found =
      uiiicrde::onion::extract_onion_hosts("contact " + host + ".onion for details");
  ASSERT_EQ(found.size(), 1u);
  EXPECT_EQ(found[0], host);
}

TEST(ProviderCatalogue, EveryConnectionIsDescribedOnceAndHonestly) {
  const auto& specs = uiiicrde::provider_specs();
  EXPECT_GE(specs.size(), 60u);
  std::set<std::string> ids;
  std::size_t wired = 0;
  for (const uiiicrde::ProviderSpec& spec : specs) {
    EXPECT_TRUE(ids.insert(spec.id).second) << "duplicate provider " << spec.id;
    EXPECT_FALSE(spec.name.empty());
    EXPECT_FALSE(spec.category.empty());
    EXPECT_FALSE(spec.purpose.empty());
    EXPECT_FALSE(spec.docs_url.empty());
    EXPECT_TRUE(spec.docs_url.rfind("https://", 0) == 0) << spec.id;
    for (const std::string& variable : spec.env_vars) {
      EXPECT_FALSE(variable.empty());
      for (const char character : variable) {
        EXPECT_TRUE((character >= 'A' && character <= 'Z') || character == '_' ||
                    (character >= '0' && character <= '9'))
            << spec.id << " env var " << variable;
      }
    }
    if (spec.wired) ++wired;
  }
  EXPECT_GE(wired, 8u);
}

TEST(ProviderCatalogue, JsonNeverRevealsAKeyValue) {
  const uiiicrde::Json json = uiiicrde::provider_catalogue_json([](const std::string&) { return false; });
  EXPECT_GT(json.at("total").as_int64(), 0);
  EXPECT_TRUE(json.at("providers").is_array());
  const std::string serialized = json.dump();
  EXPECT_EQ(serialized.find("Bearer "), std::string::npos);
  EXPECT_NE(serialized.find("missing_env_vars"), std::string::npos);
}

TEST(LabBridge, CatalogueListsToolsAndResolvesRealBinaries) {
  const auto& specs = uiiicrde::lab_tool_specs();
  EXPECT_GE(specs.size(), 12u);
  const uiiicrde::Json catalogue = uiiicrde::lab_tool_catalogue_json();
  EXPECT_EQ(catalogue.at("total").as_int64(), static_cast<std::int64_t>(specs.size()));
  const auto file = uiiicrde::detect_lab_tool("file");
  ASSERT_TRUE(file.has_value());
#ifdef _WIN32
  // No portable guarantee; skip the binary assertion there.
#else
  EXPECT_TRUE(file->available);
  const auto strings = uiiicrde::detect_lab_tool("strings");
  ASSERT_TRUE(strings.has_value());
  EXPECT_TRUE(strings->available);
#endif
}

#ifndef _WIN32
TEST(LabBridge, RunsFileAgainstEvidenceInsideTheWorkspace) {
  std::string error;
  const auto result = uiiicrde::run_lab_tool("file", fixture_path(), UIIICRDE_TEST_FIXTURES, 10000, &error);
  ASSERT_TRUE(result.has_value()) << error;
  EXPECT_TRUE(result->ok) << result->error;
  EXPECT_NE(result->stdout_preview.find("JPEG"), std::string::npos);
  EXPECT_EQ(result->stdout_sha256.size(), 64u);
}

TEST(LabBridge, RefusesEvidenceOutsideTheWorkspace) {
  std::string error;
  const auto result = uiiicrde::run_lab_tool("file", "/etc/hostname", UIIICRDE_TEST_FIXTURES, 5000, &error);
  EXPECT_FALSE(result.has_value());
  EXPECT_NE(error.find("escapes"), std::string::npos);
}
#endif

TEST(DeepEvidenceModules, SceneCensusMeasuresARealJpeg) {
  uiiicrde::ModuleContext context;
  context.case_id = "test-case";
  context.workspace = UIIICRDE_TEST_FIXTURES;
  uiiicrde::EvidenceRef evidence;
  evidence.case_id = context.case_id;
  evidence.name = "baseline-128.jpg";
  evidence.sha256 = std::string(64, 'a');
  evidence.media_type = "image/jpeg";
  evidence.blob_path = fixture_path();
  context.evidence.push_back(evidence);
  const uiiicrde::ModuleRegistry registry = uiiicrde::ModuleRegistry::create_default();
  const uiiicrde::ModuleResult result = registry.dispatch(62, context);
  ASSERT_TRUE(result.success) << result.error.message;
  ASSERT_FALSE(result.findings.empty());
  bool saw_resolution = false;
  for (const uiiicrde::Finding& finding : result.findings) {
    if (finding.key.rfind("census.resolution", 0) == 0) saw_resolution = true;
    EXPECT_FALSE(finding.value.empty());
  }
  EXPECT_TRUE(saw_resolution);
}

TEST(DeepEvidenceModules, SolarLockReadsExifOrParameters) {
  uiiicrde::ModuleContext context;
  context.case_id = "test-case";
  context.params = uiiicrde::Json::object();
  context.params["latitude"] = 51.5074;
  context.params["longitude"] = -0.1278;
  context.params["timestamp_utc"] = "2026-03-20T15:00:00Z";
  const uiiicrde::ModuleRegistry registry = uiiicrde::ModuleRegistry::create_default();
  const uiiicrde::ModuleResult result = registry.dispatch(63, context);
  ASSERT_TRUE(result.success) << result.error.message;
  ASSERT_FALSE(result.findings.empty());
  EXPECT_EQ(result.findings.front().key, "solar.position");
}
