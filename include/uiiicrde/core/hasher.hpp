// UIIICRDE v4.1 — dual forensic digest (SHA-256 + BLAKE3) for every evidence object.
#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

#include "uiiicrde/core/json.hpp"

namespace uiiicrde {

struct DualDigest {
  std::string sha256;
  std::string blake3;

  bool empty() const noexcept { return sha256.empty() || blake3.empty(); }
  bool operator==(const DualDigest& other) const = default;
  Json to_json() const;
};

class DualHasher {
 public:
  static DualDigest hash_bytes(const void* data, std::size_t length);
  static DualDigest hash_bytes(std::string_view text);
  static DualDigest hash_file(const std::filesystem::path& path);
  // Returns an empty dual digest when the file cannot be read.
  static DualDigest hash_file_checked(const std::filesystem::path& path);
  // Hashes a file in bounded 1 MiB blocks (constant memory) while refusing
  // inputs above the 128 MiB evidence ceiling.
  static DualDigest hash_file_bounded(const std::filesystem::path& path, std::size_t max_bytes);
};

}  // namespace uiiicrde
