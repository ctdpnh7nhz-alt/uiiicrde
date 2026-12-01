// UIIICRDE v4.1 — bounded child-process execution with captured output.
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace uiiicrde {

struct ProcessResult {
  bool started = false;
  bool timed_out = false;
  int exit_code = -1;
  int duration_ms = 0;
  std::string stdout_text;
  std::string stderr_text;
  std::string error;
  std::size_t stdout_truncated = 0;
};

// Runs argv directly (never through a shell) with a bounded timeout, killing the
// whole process group on expiry. Output is capped at 1 MiB per stream.
ProcessResult run_process(const std::vector<std::string>& argv, int timeout_ms,
                          const std::filesystem::path& working_directory = {});

}  // namespace uiiicrde
