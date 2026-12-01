#include <gtest/gtest.h>

#include <filesystem>
#include <memory>
#include <string>

#include "test_helpers.hpp"
#include "uiiicrde/api/router.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/storage/evidence_ingestor.hpp"
#include "uiiicrde/storage/forensic_db.hpp"
#include "uiiicrde/vault/auth_manager.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace uiiicrde {
namespace {

class GovernanceLockTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = test_support::make_temp_dir("governance");
    test_support::set_storage_root(root_ / "storage");
    database_ = std::make_unique<ForensicDatabase>(root_ / "storage" / "forensic.db");
    ASSERT_TRUE(database_->ok());
    ASSERT_TRUE(database_->migrate());
    registry_ = std::make_unique<ModuleRegistry>(ModuleRegistry::create_default());
    vault_ = std::make_unique<SecretVault>(root_ / "storage" / "vault.bin");
    ingestor_ = std::make_unique<EvidenceIngestor>(*database_, root_ / "storage" / "blobs");
    router_ = std::make_unique<ApiRouter>(*database_, *registry_, *ingestor_, *vault_,
                                          root_ / "ui");
    AuthManager::instance().set_token(std::string(64, 'a'));
  }

  void TearDown() override {
    router_.reset();
    ingestor_.reset();
    vault_.reset();
    registry_.reset();
    database_.reset();
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  HttpResponseData call(const std::string& method, const std::string& path,
                        const std::string& body, bool with_token = true) const {
    HttpRequest request;
    request.method = method;
    request.path = path;
    request.body = body;
    if (with_token) request.headers["X-UIIICRDE-Token"] = AuthManager::instance().token();
    return router_->handle(request);
  }

  std::filesystem::path root_;
  std::unique_ptr<ForensicDatabase> database_;
  std::unique_ptr<ModuleRegistry> registry_;
  std::unique_ptr<SecretVault> vault_;
  std::unique_ptr<EvidenceIngestor> ingestor_;
  std::unique_ptr<ApiRouter> router_;
};

TEST_F(GovernanceLockTest, LockedSetIsExactlyTheEightRestrictedModules) {
  const std::vector<int> expected{17, 22, 35, 43, 46, 101, 102, 103};
  const auto& locked = GovernanceEnforcer::locked_module_ids();
  ASSERT_EQ(locked.size(), expected.size());
  for (std::size_t index = 0; index < expected.size(); ++index) {
    EXPECT_EQ(locked[index], expected[index]);
    EXPECT_TRUE(GovernanceEnforcer::is_locked(expected[index]));
  }
  EXPECT_EQ(GovernanceEnforcer::locked_count(), 8u);
  for (int id = 1; id <= 105; ++id) {
    const bool should_be_locked = std::find(expected.begin(), expected.end(), id) != expected.end();
    EXPECT_EQ(GovernanceEnforcer::is_locked(id), should_be_locked) << "module " << id;
  }
}

TEST_F(GovernanceLockTest, RegistryReturnsHttp423EvenWithExternalAndBypassParameters) {
  for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
    ModuleContext context;
    context.case_id = "";
    context.params["bypass"] = true;
    context.params["allow_external_transmission"] = true;
    context.params["permit_warrant_unlock"] = true;
    context.policy.allow_external_transmission = true;
    context.policy.permit_warrant_unlock = true;
    context.policy.warrant_bundle_sha256 = std::string(64, 'f');
    context.policy.founder_signature = "forged-signature";
    context.policy.founder_signature_secondary = "forged-signature";
    context.policy.authorized_by = "adversarial-test";

    const ModuleResult result = registry_->dispatch(module_id, context);
    EXPECT_FALSE(result.success) << "module " << module_id;
    EXPECT_EQ(result.http_status, HttpStatus::Locked) << "module " << module_id;
    EXPECT_EQ(result.error.code, "HTTP_423_GOVERNANCE_LOCKED") << "module " << module_id;
    EXPECT_TRUE(result.findings.empty()) << "locked module " << module_id << " produced findings";
  }
}

TEST_F(GovernanceLockTest, ApiReturnsHttp423ForLockedModules) {
  for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
    const std::string path = "/api/v1/modules/" + std::to_string(module_id) + "/run";
    const HttpResponseData response = call(
        "POST", path,
        R"({"case_id":"","params":{"bypass":true},"policy":{"allow_external_transmission":true,"permit_warrant_unlock":true}})");
    EXPECT_EQ(response.status, 423) << "module " << module_id;
    const auto parsed = Json::parse(response.body);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_FALSE(parsed->at("success").as_bool());
    EXPECT_EQ(parsed->at("error").at("code").as_string(), "HTTP_423_GOVERNANCE_LOCKED");
  }
}

TEST_F(GovernanceLockTest, ApiRequiresThePerLaunchToken) {
  const HttpResponseData response = call("GET", "/api/v1/modules", "", false);
  EXPECT_EQ(response.status, 401);
  const auto parsed = Json::parse(response.body);
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->at("error").at("code").as_string(), "UNAUTHORIZED");

  const HttpResponseData wrong = [&] {
    HttpRequest request;
    request.method = "GET";
    request.path = "/api/v1/cases";
    request.headers["X-UIIICRDE-Token"] = std::string(64, 'b');
    return router_->handle(request);
  }();
  EXPECT_EQ(wrong.status, 401);
}

TEST_F(GovernanceLockTest, UnlockedModulePassesTheGate) {
  ModuleContext context;
  context.policy.authorized_by = "test";
  const ModuleResult result = registry_->dispatch(55, context);
  // VerumSeal fails without a case, but it must not be governance-locked.
  EXPECT_NE(result.error.code, "HTTP_423_GOVERNANCE_LOCKED");
  EXPECT_NE(result.http_status, HttpStatus::Locked);
}

}  // namespace
}  // namespace uiiicrde
