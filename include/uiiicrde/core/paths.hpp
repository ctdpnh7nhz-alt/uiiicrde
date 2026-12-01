// UIIICRDE v4.1 — local-first storage path policy. No path in this program may
// resolve outside the per-user UIIICRDE storage root unless a human overrides it.
#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace uiiicrde::paths {

std::filesystem::path home_directory();
std::filesystem::path storage_root();
std::filesystem::path storage_root_override();
std::filesystem::path database_path();
std::filesystem::path blobs_root();
std::filesystem::path vault_path();
std::filesystem::path audit_log_path();
std::filesystem::path workspace_root();
std::filesystem::path case_workspace(const std::string& case_id);
std::filesystem::path executable_directory();
std::filesystem::path ui_root();

bool ensure_directory(const std::filesystem::path& path, std::string* error = nullptr);
std::string sanitize_case_id(std::string_view raw);
bool is_safe_case_id(std::string_view raw);
bool is_within(const std::filesystem::path& parent, const std::filesystem::path& candidate);

}  // namespace uiiicrde::paths
