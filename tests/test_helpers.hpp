#pragma once

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"

namespace uiiicrde::test_support {

inline std::filesystem::path make_temp_dir(const std::string& label) {
  const std::filesystem::path path =
      std::filesystem::temp_directory_path() /
      ("uiiicrde-" + label + "-" + crypto::random_token_hex(6));
  std::error_code ec;
  std::filesystem::create_directories(path, ec);
  return path;
}

inline void set_storage_root(const std::filesystem::path& path) {
#if defined(_WIN32)
  _putenv_s("UIIICRDE_STORAGE_ROOT", path.string().c_str());
#else
  setenv("UIIICRDE_STORAGE_ROOT", path.string().c_str(), 1);
#endif
}

inline void write_file(const std::filesystem::path& path, const std::string& content) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(content.data(), static_cast<std::streamsize>(content.size()));
}

inline std::string read_file(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

}  // namespace uiiicrde::test_support
