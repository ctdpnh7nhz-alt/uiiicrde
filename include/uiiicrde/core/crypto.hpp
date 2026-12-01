// UIIICRDE v4.1 — self-contained cryptographic primitives (no external TLS or
// crypto provider required for hashing, sealing and token generation).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace uiiicrde::crypto {

using Digest32 = std::array<std::uint8_t, 32>;
using Digest16 = std::array<std::uint8_t, 16>;

Digest32 sha256(const void* data, std::size_t length);
Digest32 sha256(std::string_view text);
Digest32 sha256_file(const std::filesystem::path& path);
std::optional<Digest32> sha256_file_checked(const std::filesystem::path& path);

Digest32 blake3(const void* data, std::size_t length);
Digest32 blake3(std::string_view text);
Digest32 blake3_file(const std::filesystem::path& path);
std::optional<Digest32> blake3_file_checked(const std::filesystem::path& path);

Digest16 md5(const void* data, std::size_t length);
std::uint32_t murmur3_32(const void* data, std::size_t length, std::uint32_t seed = 0);

Digest32 hmac_sha256(const void* key, std::size_t key_length, const void* message,
                     std::size_t message_length);
Digest32 hmac_sha256(std::string_view key, std::string_view message);

std::string to_hex(const std::uint8_t* data, std::size_t length);
template <std::size_t N>
std::string to_hex(const std::array<std::uint8_t, N>& digest) {
  return to_hex(digest.data(), digest.size());
}
std::string to_hex(std::string_view raw);
std::string base64_encode(const void* data, std::size_t length);
std::string base64_encode(std::string_view text);
std::vector<std::uint8_t> base64_decode(std::string_view text);
std::vector<std::uint8_t> from_hex(std::string_view hex);
bool is_hex(std::string_view hex, std::size_t expected_chars = 0);
bool constant_time_equals(std::string_view left, std::string_view right);

std::vector<std::uint8_t> random_bytes(std::size_t count);
std::string random_token_hex(std::size_t byte_count = 32);

std::vector<std::uint8_t> chacha20_xor(const std::array<std::uint8_t, 32>& key,
                                       const std::array<std::uint8_t, 12>& nonce,
                                       std::uint32_t counter, const std::uint8_t* data,
                                       std::size_t length);

struct SealedBlob {
  std::array<std::uint8_t, 12> nonce{};
  std::vector<std::uint8_t> ciphertext;
  Digest32 tag{};
};

SealedBlob seal(const Digest32& key, const std::uint8_t* data, std::size_t length);
std::optional<std::vector<std::uint8_t>> open(const Digest32& key, const SealedBlob& blob);

// Streaming SHA-256 used by the dual hasher.
class Sha256Stream {
 public:
  Sha256Stream();
  void update(const void* data, std::size_t length);
  Digest32 finish();

 private:
  void compress(const std::uint8_t* block);

  std::array<std::uint32_t, 8> state_{};
  std::array<std::uint8_t, 64> buffer_{};
  std::size_t buffer_length_ = 0;
  std::uint64_t total_length_ = 0;
  bool finished_ = false;
};

// Streaming BLAKE3 (tree mode, 32-byte output).
class Blake3Stream {
 public:
  Blake3Stream();
  void update(const void* data, std::size_t length);
  Digest32 finish();

 private:
  void finalize_chunk();
  void push_chaining_value(const std::array<std::uint32_t, 8>& cv, std::uint64_t total_chunks);

  std::array<std::uint8_t, 1024> chunk_{};
  std::size_t chunk_length_ = 0;
  std::uint64_t chunk_counter_ = 0;
  std::uint64_t completed_chunks_ = 0;
  std::array<std::array<std::uint32_t, 8>, 54> stack_{};
  std::size_t stack_length_ = 0;
  bool finished_ = false;
};

}  // namespace uiiicrde::crypto
