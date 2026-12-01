#include "uiiicrde/sandbox/ephemeral_env.hpp"

#include <algorithm>
#include <cstdlib>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"

namespace uiiicrde {
namespace {

std::string env_or(const char* name, const std::string& fallback) {
  const char* value = std::getenv(name);
  return value == nullptr || *value == '\0' ? fallback : std::string(value);
}

bool executable_exists(const std::string& path) {
  std::error_code ec;
  return std::filesystem::exists(path, ec) && !std::filesystem::is_directory(path, ec);
}

}  // namespace

EphemeralEnvironment::EphemeralEnvironment(std::filesystem::path workspace, std::string backend)
    : workspace_(std::move(workspace)), backend_(std::move(backend)) {}

std::string EphemeralEnvironment::default_image() {
  return env_or("UIIICRDE_SANDBOX_IMAGE", "debian:stable-slim");
}

std::string EphemeralEnvironment::detect_backend() {
  const std::string forced = env_or("UIIICRDE_SANDBOX_BACKEND", "");
  if (forced == "docker" || forced == "podman") return forced;
  if (executable_exists("/usr/bin/podman") || executable_exists("/usr/local/bin/podman")) {
    return "podman";
  }
  if (executable_exists("/usr/bin/docker") || executable_exists("/usr/local/bin/docker") ||
      executable_exists("C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe")) {
    return "docker";
  }
  return "none";
}

bool EphemeralEnvironment::container_available() { return detect_backend() != "none"; }

bool EphemeralEnvironment::isolated() const { return backend_ == "docker" || backend_ == "podman"; }

ProcessResult EphemeralEnvironment::execute(const std::vector<std::string>& command,
                                            int timeout_ms) const {
  std::error_code ec;
  std::filesystem::create_directories(workspace_, ec);
  return run_process(command, timeout_ms, workspace_);
}

ProcessResult EphemeralEnvironment::run_argv(const std::vector<std::string>& argv, int timeout_ms,
                                             bool allow_network) const {
  if (argv.empty()) {
    ProcessResult result;
    result.error = "EPHEMERAL_EMPTY_COMMAND";
    return result;
  }
  if (!isolated()) {
    ProcessResult result;
    result.error =
        "EPHEMERAL_SANDBOX_UNAVAILABLE: install Docker Desktop (Windows) or docker/podman "
        "(Linux) to run an isolated terminal. Refusing to execute on the host disk.";
    return result;
  }
  std::vector<std::string> command{backend_, "run", "--rm", "--name",
                                   "uiiicrde-" + crypto::random_token_hex(6), "--workdir", "/work",
                                   "--tmpfs", "/tmp:rw,size=512m", "--tmpfs", "/run:rw,size=64m",
                                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                                   "--pids-limit", "256", "--memory", "1g", "--network",
                                   allow_network ? "bridge" : "none"};
  command.push_back("--volume");
  command.push_back(workspace_.generic_string() + ":/work");
  command.push_back(default_image());
  command.insert(command.end(), argv.begin(), argv.end());
  return execute(command, timeout_ms);
}

ProcessResult EphemeralEnvironment::run_shell(const std::string& script, int timeout_ms,
                                              bool allow_network) const {
  if (script.empty()) {
    ProcessResult result;
    result.error = "EPHEMERAL_EMPTY_COMMAND";
    return result;
  }
  return run_argv({"/bin/sh", "-lc", script}, timeout_ms, allow_network);
}

}  // namespace uiiicrde
