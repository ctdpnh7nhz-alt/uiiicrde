// UIIICRDE v4.3 — laboratory tool bridge.
//
// The workstation does not pretend to re-implement forty years of forensic
// tooling. It knows which command-line instruments exist on this machine, what
// each one adds, and runs them under a fixed, non-negotiable contract:
//
//   * argv only, never a shell; no user-supplied flags, no globbing;
//   * the evidence path must resolve inside the case workspace;
//   * bounded timeout, bounded captured output, whole process group killed;
//   * stdout and stderr are hashed so the report can prove what was read;
//   * a missing binary is reported as missing, never simulated.
//
// Tools that generate artefacts or speak to the network are deliberately absent
// from the manifest until an adapter can confine them.
#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/json.hpp"

namespace uiiicrde {

struct ToolSpec {
  std::string id;
  std::string name;
  std::string binary;
  std::string category;
  std::string purpose;
  std::string input_kind;  // image, pdf, audio, video, database, archive, any
  std::vector<std::string> arguments;  // tokens; {input} and {stem} are substituted
  int timeout_ms = 20000;
  bool network = false;
};

struct ToolAvailability {
  ToolSpec spec;
  bool available = false;
  std::string path;

  Json to_json() const;
};

struct ToolRunResult {
  bool ok = false;
  std::string tool_id;
  std::string binary_path;
  std::string error;
  int exit_code = -1;
  int duration_ms = 0;
  bool timed_out = false;
  std::string stdout_preview;
  std::string stderr_preview;
  std::string stdout_sha256;
  std::string stderr_sha256;
  std::size_t stdout_bytes = 0;
  std::size_t stderr_bytes = 0;

  Json to_json() const;
};

const std::vector<ToolSpec>& lab_tool_specs();

std::optional<ToolSpec> find_lab_tool(std::string_view id);

// Resolve a binary on PATH without executing it.
std::optional<std::string> resolve_binary(const std::string& binary);

std::optional<ToolAvailability> detect_lab_tool(std::string_view id);

Json lab_tool_catalogue_json();

// Run one tool against one evidence file. Returns std::nullopt and fills `error`
// when the request itself is invalid (unknown tool, missing binary, path escape).
std::optional<ToolRunResult> run_lab_tool(std::string_view id,
                                          const std::filesystem::path& evidence_path,
                                          const std::filesystem::path& workspace,
                                          int timeout_ms, std::string* error = nullptr);

}  // namespace uiiicrde
