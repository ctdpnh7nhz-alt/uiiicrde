#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "test_helpers.hpp"
#include "uiiicrde/sandbox/case_sandbox.hpp"

namespace uiiicrde {
namespace {

class SandboxSecurityTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = test_support::make_temp_dir("sandbox");
    workspace_ = root_ / "case";
    std::error_code ec;
    std::filesystem::create_directories(workspace_, ec);
    test_support::write_file(workspace_ / "sample.txt", "sandbox evidence sample\n");
    test_support::write_file(root_ / "outside.txt", "must never be readable\n");
  }

  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  std::filesystem::path root_;
  std::filesystem::path workspace_;
};

TEST_F(SandboxSecurityTest, AllowlistContainsOnlyForensicUtilities) {
  const auto allowlist = CaseSandbox::default_allowlist();
  ASSERT_FALSE(allowlist.empty());
  EXPECT_TRUE(CaseSandbox::is_allowlisted("sha256sum", allowlist));
  EXPECT_TRUE(CaseSandbox::is_allowlisted("strings", allowlist));
  EXPECT_TRUE(CaseSandbox::is_allowlisted("openssl", allowlist));
  EXPECT_TRUE(CaseSandbox::is_allowlisted("nslookup", allowlist));
  EXPECT_FALSE(CaseSandbox::is_allowlisted("bash", allowlist));
  EXPECT_FALSE(CaseSandbox::is_allowlisted("cmd.exe", allowlist));
  EXPECT_FALSE(CaseSandbox::is_allowlisted("powershell", allowlist));
  EXPECT_FALSE(CaseSandbox::is_allowlisted("rm", allowlist));
  EXPECT_FALSE(CaseSandbox::is_allowlisted("curl", allowlist));
}

TEST_F(SandboxSecurityTest, ShellMetacharactersAreDetected) {
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("& whoami"));
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("file; id"));
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("`whoami`"));
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("$(id)"));
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("a | b"));
  EXPECT_TRUE(CaseSandbox::contains_shell_metacharacters("line\nnext"));
  EXPECT_FALSE(CaseSandbox::contains_shell_metacharacters("evidence-01.jpg"));
  EXPECT_FALSE(CaseSandbox::contains_shell_metacharacters("50.1234,8.5678"));
}

TEST_F(SandboxSecurityTest, AllowlistedCommandRunsInsideCaseRoot) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult version = sandbox.execute({"sha256sum", "--version"});
  if (!version.ok && version.error.message.find("not installed") != std::string::npos) {
    GTEST_SKIP() << "sha256sum is not installed in this environment";
  }
  ASSERT_TRUE(version.ok) << version.error.code << ": " << version.error.message;
  EXPECT_EQ(version.http_status, HttpStatus::Ok);
  EXPECT_EQ(version.exit_code, 0);
  EXPECT_FALSE(version.stdout_text.empty());
  EXPECT_EQ(version.stdout_sha256.size(), 64u);

  const SandboxResult hash = sandbox.execute({"sha256sum", "sample.txt"});
  ASSERT_TRUE(hash.ok) << hash.error.message;
  EXPECT_NE(hash.stdout_text.find("sample.txt"), std::string::npos);
  EXPECT_GE(hash.stdout_text.size(), 64u);
}

TEST_F(SandboxSecurityTest, NonAllowlistedToolIsRejected) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult result = sandbox.execute({"bash", "-c", "whoami"});
  EXPECT_FALSE(result.ok);
  EXPECT_EQ(result.error.code, "SANDBOX_TOOL_NOT_ALLOWLISTED");
  EXPECT_EQ(result.http_status, HttpStatus::Forbidden);
}

TEST_F(SandboxSecurityTest, AbsoluteHostPathToolIsRejected) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult shell = sandbox.execute({"/bin/sh", "-c", "whoami"});
  EXPECT_FALSE(shell.ok);
  EXPECT_EQ(shell.error.code, "SANDBOX_TOOL_NOT_ALLOWLISTED");

  const SandboxResult windows =
      sandbox.execute({"C:\\Windows\\System32\\cmd.exe", "/c", "whoami"});
  EXPECT_FALSE(windows.ok);
  EXPECT_EQ(windows.error.code, "SANDBOX_TOOL_NOT_ALLOWLISTED");
}

TEST_F(SandboxSecurityTest, PathTraversalIsRejected) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult result = sandbox.execute({"sha256sum", "../outside.txt"});
  EXPECT_FALSE(result.ok);
  EXPECT_EQ(result.http_status, HttpStatus::Forbidden);
  EXPECT_TRUE(result.error.code == "SANDBOX_PATH_ESCAPE" ||
              result.error.code == "SANDBOX_METACHARACTER_REJECTED")
      << result.error.code;

  const SandboxResult absolute = sandbox.execute({"sha256sum", "/etc/passwd"});
  EXPECT_FALSE(absolute.ok);
  EXPECT_EQ(absolute.http_status, HttpStatus::Forbidden);
  EXPECT_TRUE(absolute.error.code == "SANDBOX_PATH_ESCAPE" ||
              absolute.error.code == "SANDBOX_METACHARACTER_REJECTED")
      << absolute.error.code;
}

TEST_F(SandboxSecurityTest, MetacharacterArgumentIsRejected) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult result = sandbox.execute({"strings", "sample.txt && whoami"});
  EXPECT_FALSE(result.ok);
  EXPECT_EQ(result.error.code, "SANDBOX_METACHARACTER_REJECTED");
  EXPECT_EQ(result.http_status, HttpStatus::Forbidden);

  const SandboxResult backtick = sandbox.execute({"strings", "`id`"});
  EXPECT_FALSE(backtick.ok);
  EXPECT_EQ(backtick.error.code, "SANDBOX_METACHARACTER_REJECTED");
}

TEST_F(SandboxSecurityTest, EmptyCommandIsRejected) {
  CaseSandbox sandbox(workspace_);
  const SandboxResult result = sandbox.execute({});
  EXPECT_FALSE(result.ok);
  EXPECT_EQ(result.error.code, "SANDBOX_EMPTY_COMMAND");
}

}  // namespace
}  // namespace uiiicrde
