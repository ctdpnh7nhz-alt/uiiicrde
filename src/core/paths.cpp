#include "uiiicrde/core/paths.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>

#if defined(_WIN32)
#include <windows.h>
#include <shlobj.h>
#else
#include <unistd.h>
#endif

namespace uiiicrde::paths {
namespace {

std::string env_value(const char* name) {
  const char* value = std::getenv(name);
  return value == nullptr ? std::string() : std::string(value);
}

}  // namespace

std::filesystem::path home_directory() {
#if defined(_WIN32)
  const std::string profile = env_value("USERPROFILE");
  if (!profile.empty()) return std::filesystem::path(profile);
  return std::filesystem::path("C:\\Users\\Public");
#else
  const std::string home = env_value("HOME");
  if (!home.empty()) return std::filesystem::path(home);
  return std::filesystem::path("/tmp");
#endif
}

std::filesystem::path storage_root_override() {
  const std::string override_path = env_value("UIIICRDE_STORAGE_ROOT");
  return override_path.empty() ? std::filesystem::path() : std::filesystem::path(override_path);
}

std::filesystem::path storage_root() {
  const std::filesystem::path override_path = storage_root_override();
  if (!override_path.empty()) return override_path;
#if defined(_WIN32)
  const std::string local_app_data = env_value("LOCALAPPDATA");
  if (!local_app_data.empty()) {
    return std::filesystem::path(local_app_data) / "UIIICRDE" / "storage";
  }
  return home_directory() / "AppData" / "Local" / "UIIICRDE" / "storage";
#else
  const std::string xdg = env_value("XDG_DATA_HOME");
  if (!xdg.empty()) return std::filesystem::path(xdg) / "uiiicrde" / "storage";
  return home_directory() / ".local" / "share" / "uiiicrde" / "storage";
#endif
}

std::filesystem::path database_path() { return storage_root() / "uiiicrde.sqlite3"; }
std::filesystem::path blobs_root() { return storage_root() / "blobs"; }
std::filesystem::path vault_path() { return storage_root() / "vault" / "secrets.vault"; }
std::filesystem::path audit_log_path() { return storage_root() / "logs" / "audit.jsonl"; }
std::filesystem::path workspace_root() { return storage_root() / "workspaces"; }

std::filesystem::path case_workspace(const std::string& case_id) {
  return workspace_root() / sanitize_case_id(case_id);
}

std::filesystem::path executable_directory() {
#if defined(_WIN32)
  wchar_t buffer[MAX_PATH] = {};
  const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
  if (length == 0) return std::filesystem::current_path();
  return std::filesystem::path(buffer).parent_path();
#else
  std::error_code ec;
  const std::filesystem::path exe = std::filesystem::read_symlink("/proc/self/exe", ec);
  if (ec) return std::filesystem::current_path();
  return exe.parent_path();
#endif
}

std::filesystem::path ui_root() {
  const std::string override_path = env_value("UIIICRDE_UI_DIR");
  if (!override_path.empty()) return std::filesystem::path(override_path);
  const std::filesystem::path beside_exe = executable_directory() / "ui";
  std::error_code ec;
  if (std::filesystem::is_directory(beside_exe, ec)) return beside_exe;
  return std::filesystem::current_path() / "ui";
}

bool ensure_directory(const std::filesystem::path& path, std::string* error) {
  std::error_code ec;
  if (std::filesystem::is_directory(path, ec)) return true;
  std::filesystem::create_directories(path, ec);
  if (ec) {
    if (error != nullptr) *error = "cannot create directory " + path.string() + ": " + ec.message();
    return false;
  }
#if !defined(_WIN32)
  std::filesystem::permissions(path, std::filesystem::perms::owner_all,
                              std::filesystem::perm_options::replace, ec);
#endif
  return true;
}

std::string sanitize_case_id(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  for (const char c : raw) {
    const auto uc = static_cast<unsigned char>(c);
    if (std::isalnum(uc) != 0) {
      out.push_back(static_cast<char>(std::tolower(uc)));
    } else if (c == '-' || c == '_' || c == '.') {
      out.push_back(c);
    } else {
      out.push_back('-');
    }
  }
  if (out.empty()) out = "case";
  if (out.size() > 64) out.resize(64);
  return out;
}

bool is_safe_case_id(std::string_view raw) {
  if (raw.empty() || raw.size() > 64) return false;
  for (const char c : raw) {
    const auto uc = static_cast<unsigned char>(c);
    const bool allowed = std::isalnum(uc) != 0 || c == '-' || c == '_';
    if (!allowed) return false;
  }
  return true;
}

bool is_within(const std::filesystem::path& parent, const std::filesystem::path& candidate) {
  std::error_code ec;
  const std::filesystem::path canonical_parent = std::filesystem::weakly_canonical(parent, ec);
  if (ec) return false;
  const std::filesystem::path canonical_candidate =
      std::filesystem::weakly_canonical(candidate, ec);
  if (ec) return false;
  auto parent_it = canonical_parent.begin();
  auto candidate_it = canonical_candidate.begin();
  for (; parent_it != canonical_parent.end(); ++parent_it, ++candidate_it) {
    if (candidate_it == canonical_candidate.end()) return false;
    if (*parent_it != *candidate_it) return false;
  }
  return true;
}

}  // namespace uiiicrde::paths
