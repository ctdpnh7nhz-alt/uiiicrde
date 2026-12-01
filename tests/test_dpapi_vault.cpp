#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "test_helpers.hpp"
#include "uiiicrde/vault/secret_vault.hpp"

namespace uiiicrde {
namespace {

class VaultTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = test_support::make_temp_dir("vault");
    vault_ = std::make_unique<SecretVault>(root_ / "secrets.vault");
  }

  void TearDown() override {
    vault_.reset();
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  std::filesystem::path root_;
  std::unique_ptr<SecretVault> vault_;
};

TEST_F(VaultTest, StoresRoundTripsAndDeletesASecret) {
  const std::string name = "test_venice_key";
  const std::string plaintext = "venice-secret-value-42-do-not-leak";
  std::string error;
  ASSERT_TRUE(vault_->store_secret(name, plaintext, &error)) << error;
  EXPECT_TRUE(vault_->has_secret(name));

  const auto loaded = vault_->load_secret(name, &error);
  ASSERT_TRUE(loaded.has_value()) << error;
  EXPECT_EQ(*loaded, plaintext);

  const auto names = vault_->list_secret_names();
  EXPECT_EQ(std::count(names.begin(), names.end(), name), 1);
  EXPECT_TRUE(vault_->delete_secret(name, &error)) << error;
  EXPECT_FALSE(vault_->has_secret(name));
  EXPECT_FALSE(vault_->load_secret(name).has_value());
}

TEST_F(VaultTest, OnDiskBytesNeverContainPlaintext) {
  const std::string name = "HIBP_API_KEY";
  const std::string plaintext = "plaintext-must-not-appear-on-disk-7f3a";
  ASSERT_TRUE(vault_->store_secret(name, plaintext));
  const std::string raw = test_support::read_file(vault_->path());
  ASSERT_FALSE(raw.empty());
  EXPECT_EQ(raw.find(plaintext), std::string::npos);
  EXPECT_EQ(raw.find("plaintext-must-not-appear"), std::string::npos);
  EXPECT_EQ(test_support::read_file(vault_->path()).find(plaintext), std::string::npos);
}

TEST_F(VaultTest, NameListingNeverLeaksValues) {
  ASSERT_TRUE(vault_->store_secret("OPENROUTER_API_KEY", "sk-or-v1-very-secret-value"));
  ASSERT_TRUE(vault_->store_secret("GEMINI_API_KEY", "AIzaSy-very-secret-value"));
  const auto names = vault_->list_secret_names();
  EXPECT_EQ(names.size(), 2u);
  for (const std::string& name : names) {
    EXPECT_EQ(name.find("very-secret"), std::string::npos);
    EXPECT_LE(name.size(), 64u);
  }
}

TEST_F(VaultTest, RejectsInvalidSecretNamesAndEmptyValues) {
  EXPECT_FALSE(SecretVault::is_valid_secret_name(""));
  EXPECT_FALSE(SecretVault::is_valid_secret_name("bad name"));
  EXPECT_FALSE(SecretVault::is_valid_secret_name(std::string(65, 'x')));
  EXPECT_FALSE(SecretVault::is_valid_secret_name("../escape"));
  EXPECT_TRUE(SecretVault::is_valid_secret_name("VENICE_API_KEY"));
  EXPECT_TRUE(SecretVault::is_valid_secret_name("provider.key-2"));

  std::string error;
  EXPECT_FALSE(vault_->store_secret("bad name", "value", &error));
  EXPECT_FALSE(error.empty());
}

TEST_F(VaultTest, BlobProtectionRoundTripsAndDetectsTampering) {
  const std::vector<std::uint8_t> plaintext{'i', 'p', 'c', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
  std::string error;
  const auto sealed = vault_->protect_blob(plaintext, &error);
  ASSERT_TRUE(sealed.has_value()) << error;
  EXPECT_NE(*sealed, plaintext);

  const auto opened = vault_->unprotect_blob(*sealed, &error);
  ASSERT_TRUE(opened.has_value()) << error;
  EXPECT_EQ(*opened, plaintext);

  std::vector<std::uint8_t> tampered = *sealed;
  tampered.back() ^= 0xFFu;
  EXPECT_FALSE(vault_->unprotect_blob(tampered).has_value());
}

#if !defined(_WIN32)
TEST_F(VaultTest, KeyFileIsOwnerReadWriteOnly) {
  ASSERT_TRUE(vault_->store_secret("SEVENAPI_API_KEY", "seven-secret"));
  const std::filesystem::path key_file = root_ / "secrets.vault.key";
  ASSERT_TRUE(std::filesystem::exists(key_file));
  struct stat info {};
  ASSERT_EQ(stat(key_file.c_str(), &info), 0);
  EXPECT_EQ(info.st_mode & (S_IRWXG | S_IRWXO), 0u);
  EXPECT_EQ(info.st_mode & S_IRUSR, S_IRUSR);
}
#endif

}  // namespace
}  // namespace uiiicrde
