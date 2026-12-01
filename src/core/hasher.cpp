#include "uiiicrde/core/hasher.hpp"

#include <fstream>
#include <vector>

#include "uiiicrde/core/crypto.hpp"

namespace uiiicrde {

Json DualDigest::to_json() const {
  Json json = Json::object();
  json["sha256"] = sha256;
  json["blake3"] = blake3;
  return json;
}

DualDigest DualHasher::hash_bytes(const void* data, std::size_t length) {
  DualDigest digest;
  digest.sha256 = crypto::to_hex(crypto::sha256(data, length));
  digest.blake3 = crypto::to_hex(crypto::blake3(data, length));
  return digest;
}

DualDigest DualHasher::hash_bytes(std::string_view text) {
  return hash_bytes(text.data(), text.size());
}

DualDigest DualHasher::hash_file_checked(const std::filesystem::path& path) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) return DualDigest{};
  std::ifstream input(path, std::ios::binary);
  if (!input) return DualDigest{};

  crypto::Sha256Stream sha;
  crypto::Blake3Stream blake;
  std::vector<char> buffer(1u << 20);
  while (input) {
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::streamsize got = input.gcount();
    if (got > 0) {
      sha.update(buffer.data(), static_cast<std::size_t>(got));
      blake.update(buffer.data(), static_cast<std::size_t>(got));
    }
  }
  if (input.bad()) return DualDigest{};

  DualDigest digest;
  digest.sha256 = crypto::to_hex(sha.finish());
  digest.blake3 = crypto::to_hex(blake.finish());
  return digest;
}

DualDigest DualHasher::hash_file_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  if (ec || size > max_bytes) return DualDigest{};
  return hash_file_checked(path);
}

DualDigest DualHasher::hash_file(const std::filesystem::path& path) {
  return hash_file_checked(path);
}

}  // namespace uiiicrde
