// UIIICRDE v4.1 — case-scoped sandbox for allowlisted forensic CLI utilities.
// Path canonicalisation, shell-metacharacter rejection, bounded timeout and
// process-tree termination. Never invokes a shell.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "uiiicrde/core/types.hpp"

namespace uiiicrde {

struct SandboxResult {
  bool ok = false;
  HttpStatus http_status = HttpStatus::Ok;
  Error error;
  int exit_code = -1;
  bool timed_out = false;
  int duration_ms = 0;
  std::string stdout_text;
  std::string stderr_text;
  std::string stdout_sha256;
  std::string stderr_sha256;
  Json to_json() const;
};

class CaseSandbox {
 public:
  explicit CaseSandbox(std::filesystem::path case_root,
                       std::vector<std::string> allowlist = default_allowlist());

  SandboxResult execute(const std::vector<std::string>& argv, int timeout_ms = 10000) const;

  static std::vector<std::string> default_allowlist();
  static bool is_allowlisted(const std::string& tool, const std::vector<std::string>& allowlist);
  static bool contains_shell_metacharacters(const std::string& argument);
  static std::string canonicalize_tool(const std::string& argv0);

  const std::filesystem::path& case_root() const { return case_root_; }
  const std::vector<std::string>& allowlist() const { return allowlist_; }

 private:
  bool validate_argv(const std::vector<std::string>& argv, SandboxResult& result) const;

  std::filesystem::path case_root_;
  std::vector<std::string> allowlist_;
};

}  // namespace uiiicrde
