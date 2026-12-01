// UIIICRDE v4.1 — ephemeral, disk-isolated execution environment for OSINT tooling.
//
// The terminal runs inside a throwaway container (Docker/Podman) with its own
// writable layer, tmpfs scratch space and no host bind mounts other than the
// case workspace. Package installs live in the container layer and vanish when
// the process exits, so an agency analyst never installs tools on the host disk.
//
// When no container runtime is available the environment refuses to execute
// rather than silently falling back to the host (reduced-isolation fallback is
// explicit and reported as such).
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "uiiicrde/core/process.hpp"
#include "uiiicrde/core/types.hpp"

namespace uiiicrde {

class EphemeralEnvironment {
 public:
  explicit EphemeralEnvironment(std::filesystem::path workspace,
                                std::string backend = detect_backend());

  // Shell script inside the container. Only valid for container backends.
  ProcessResult run_shell(const std::string& script, int timeout_ms, bool allow_network) const;
  ProcessResult run_argv(const std::vector<std::string>& argv, int timeout_ms,
                         bool allow_network) const;

  static std::string detect_backend();
  static bool container_available();
  static std::string default_image();
  const std::string& backend() const { return backend_; }
  bool isolated() const;

 private:
  ProcessResult execute(const std::vector<std::string>& command, int timeout_ms) const;

  std::filesystem::path workspace_;
  std::string backend_;
};

}  // namespace uiiicrde
