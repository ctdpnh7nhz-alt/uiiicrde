#include "uiiicrde/core/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

namespace uiiicrde::crypto {
namespace {

constexpr std::uint32_t kSha256RoundConstants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

constexpr std::uint32_t kMd5RoundConstants[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au,
    0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u,
    0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
    0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
    0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u,
    0xffeff47du, 0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u};

constexpr std::uint32_t kMd5Shifts[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

inline std::uint32_t rotr32(std::uint32_t value, int bits) {
  return (value >> bits) | (value << (32 - bits));
}

inline std::uint32_t rotl32(std::uint32_t value, int bits) {
  return (value << bits) | (value >> (32 - bits));
}

inline std::uint32_t load_be32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

inline std::uint32_t load_le32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

inline void store_be32(std::uint8_t* p, std::uint32_t value) {
  p[0] = static_cast<std::uint8_t>(value >> 24);
  p[1] = static_cast<std::uint8_t>(value >> 16);
  p[2] = static_cast<std::uint8_t>(value >> 8);
  p[3] = static_cast<std::uint8_t>(value);
}

inline void store_le32(std::uint8_t* p, std::uint32_t value) {
  p[0] = static_cast<std::uint8_t>(value);
  p[1] = static_cast<std::uint8_t>(value >> 8);
  p[2] = static_cast<std::uint8_t>(value >> 16);
  p[3] = static_cast<std::uint8_t>(value >> 24);
}

void sha256_compress(std::array<std::uint32_t, 8>& state, const std::uint8_t* block) {
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i) w[i] = load_be32(block + i * 4);
  for (int i = 16; i < 64; ++i) {
    const std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (int i = 0; i < 64; ++i) {
    const std::uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    const std::uint32_t ch = (e & f) ^ ((~e) & g);
    const std::uint32_t temp1 = h + s1 + ch + kSha256RoundConstants[i] + w[i];
    const std::uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t temp2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

inline std::uint32_t md5_rotate(std::uint32_t value, std::uint32_t bits) {
  return (value << bits) | (value >> (32 - bits));
}

void md5_compress(std::array<std::uint32_t, 4>& state, const std::uint8_t* block) {
  std::uint32_t m[16];
  for (int i = 0; i < 16; ++i) {
    m[i] = static_cast<std::uint32_t>(block[i * 4]) |
           (static_cast<std::uint32_t>(block[i * 4 + 1]) << 8) |
           (static_cast<std::uint32_t>(block[i * 4 + 2]) << 16) |
           (static_cast<std::uint32_t>(block[i * 4 + 3]) << 24);
  }
  std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  for (int i = 0; i < 64; ++i) {
    std::uint32_t f = 0;
    int g = 0;
    if (i < 16) {
      f = (b & c) | ((~b) & d);
      g = i;
    } else if (i < 32) {
      f = (d & b) | ((~d) & c);
      g = (5 * i + 1) % 16;
    } else if (i < 48) {
      f = b ^ c ^ d;
      g = (3 * i + 5) % 16;
    } else {
      f = c ^ (b | (~d));
      g = (7 * i) % 16;
    }
    const std::uint32_t tmp = d;
    d = c;
    c = b;
    b = b + md5_rotate(a + f + kMd5RoundConstants[i] + m[g], kMd5Shifts[i]);
    a = tmp;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
}

// ---- BLAKE3 internals -------------------------------------------------------

constexpr std::uint32_t kB3Iv[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                                    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
constexpr std::uint8_t kB3Permutation[16] = {2, 6, 3, 10, 7, 0, 4, 13,
                                             1, 11, 12, 5, 9, 14, 15, 8};
constexpr std::uint32_t kB3ChunkStart = 1u << 0;
constexpr std::uint32_t kB3ChunkEnd = 1u << 1;
constexpr std::uint32_t kB3Parent = 1u << 2;
constexpr std::uint32_t kB3Root = 1u << 3;

inline void b3_mix(std::uint32_t* s, int a, int b, int c, int d, std::uint32_t mx,
                   std::uint32_t my) {
  s[a] = s[a] + s[b] + mx;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = s[c] + s[d];
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = s[a] + s[b] + my;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = s[c] + s[d];
  s[b] = rotr32(s[b] ^ s[c], 7);
}

void b3_compress(const std::uint32_t cv[8], const std::uint32_t block[16], std::uint64_t counter,
                 std::uint32_t block_length, std::uint32_t flags, std::uint32_t out[16]) {
  std::uint32_t s[16];
  for (int i = 0; i < 8; ++i) s[i] = cv[i];
  for (int i = 0; i < 4; ++i) s[8 + i] = kB3Iv[i];
  s[12] = static_cast<std::uint32_t>(counter & 0xffffffffull);
  s[13] = static_cast<std::uint32_t>(counter >> 32);
  s[14] = block_length;
  s[15] = flags;

  std::uint32_t m[16];
  std::memcpy(m, block, sizeof(m));
  for (int round = 0; round < 7; ++round) {
    b3_mix(s, 0, 4, 8, 12, m[0], m[1]);
    b3_mix(s, 1, 5, 9, 13, m[2], m[3]);
    b3_mix(s, 2, 6, 10, 14, m[4], m[5]);
    b3_mix(s, 3, 7, 11, 15, m[6], m[7]);
    b3_mix(s, 0, 5, 10, 15, m[8], m[9]);
    b3_mix(s, 1, 6, 11, 12, m[10], m[11]);
    b3_mix(s, 2, 7, 8, 13, m[12], m[13]);
    b3_mix(s, 3, 4, 9, 14, m[14], m[15]);
    if (round != 6) {
      std::uint32_t permuted[16];
      for (int i = 0; i < 16; ++i) permuted[i] = m[kB3Permutation[i]];
      std::memcpy(m, permuted, sizeof(m));
    }
  }
  for (int i = 0; i < 8; ++i) {
    out[i] = s[i] ^ s[i + 8];
    out[i + 8] = s[i + 8] ^ cv[i];
  }
}

void b3_load_block(const std::uint8_t* data, std::size_t length, std::uint32_t words[16]) {
  std::uint8_t padded[64] = {};
  if (length > 0) std::memcpy(padded, data, length);
  for (int i = 0; i < 16; ++i) words[i] = load_le32(padded + i * 4);
}

struct B3Output {
  std::uint32_t cv[8];
  std::uint32_t block[16];
  std::uint64_t counter;
  std::uint32_t block_length;
  std::uint32_t flags;

  std::array<std::uint32_t, 8> chaining_value() const {
    std::uint32_t out[16];
    b3_compress(cv, block, counter, block_length, flags, out);
    std::array<std::uint32_t, 8> result{};
    for (int i = 0; i < 8; ++i) result[i] = out[i];
    return result;
  }

  Digest32 root_hash() const {
    std::uint32_t out[16];
    b3_compress(cv, block, 0, block_length, flags | kB3Root, out);
    Digest32 digest{};
    for (int i = 0; i < 8; ++i) store_le32(digest.data() + i * 4, out[i]);
    return digest;
  }
};

std::array<std::uint32_t, 8> b3_parent_cv(const std::array<std::uint32_t, 8>& left,
                                          const std::array<std::uint32_t, 8>& right) {
  std::uint32_t block[16];
  for (int i = 0; i < 8; ++i) block[i] = left[i];
  for (int i = 0; i < 8; ++i) block[8 + i] = right[i];
  std::uint32_t out[16];
  b3_compress(kB3Iv, block, 0, 64, kB3Parent, out);
  std::array<std::uint32_t, 8> cv{};
  for (int i = 0; i < 8; ++i) cv[i] = out[i];
  return cv;
}

B3Output b3_parent_output(const std::array<std::uint32_t, 8>& left,
                          const std::array<std::uint32_t, 8>& right) {
  B3Output output{};
  for (int i = 0; i < 8; ++i) output.cv[i] = kB3Iv[i];
  for (int i = 0; i < 8; ++i) output.block[i] = left[i];
  for (int i = 0; i < 8; ++i) output.block[8 + i] = right[i];
  output.counter = 0;
  output.block_length = 64;
  output.flags = kB3Parent;
  return output;
}

B3Output b3_chunk_output(const std::uint8_t* data, std::size_t length, std::uint64_t index) {
  std::array<std::uint32_t, 8> cv{};
  for (int i = 0; i < 8; ++i) cv[i] = kB3Iv[i];
  const std::size_t blocks = length == 0 ? 1 : (length + 63) / 64;
  B3Output output{};
  for (std::size_t b = 0; b < blocks; ++b) {
    const std::size_t offset = b * 64;
    const std::size_t remaining = offset < length ? length - offset : 0;
    const std::size_t block_length = remaining > 64 ? 64 : remaining;
    std::uint32_t words[16];
    b3_load_block(data + offset, block_length, words);
    const std::uint32_t flags = (b == 0 ? kB3ChunkStart : 0) |
                                (b + 1 == blocks ? kB3ChunkEnd : 0);
    if (b + 1 == blocks) {
      output = B3Output{};
      for (int i = 0; i < 8; ++i) output.cv[i] = cv[i];
      std::memcpy(output.block, words, sizeof(words));
      output.counter = index;
      output.block_length = static_cast<std::uint32_t>(block_length);
      output.flags = flags;
    } else {
      std::uint32_t out[16];
      b3_compress(cv.data(), words, index, static_cast<std::uint32_t>(block_length), flags, out);
      for (int i = 0; i < 8; ++i) cv[i] = out[i];
    }
  }
  return output;
}

}  // namespace

Digest32 sha256(const void* data, std::size_t length) {
  Sha256Stream stream;
  stream.update(data, length);
  return stream.finish();
}

Digest32 sha256(std::string_view text) { return sha256(text.data(), text.size()); }

Digest32 blake3(const void* data, std::size_t length) {
  Blake3Stream stream;
  stream.update(data, length);
  return stream.finish();
}

Digest32 blake3(std::string_view text) { return blake3(text.data(), text.size()); }

std::optional<Digest32> sha256_file_checked(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return std::nullopt;
  Sha256Stream stream;
  std::vector<char> buffer(1u << 20);
  while (input) {
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::streamsize got = input.gcount();
    if (got > 0) stream.update(buffer.data(), static_cast<std::size_t>(got));
  }
  if (input.bad()) return std::nullopt;
  return stream.finish();
}

std::optional<Digest32> blake3_file_checked(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return std::nullopt;
  Blake3Stream stream;
  std::vector<char> buffer(1u << 20);
  while (input) {
    input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const std::streamsize got = input.gcount();
    if (got > 0) stream.update(buffer.data(), static_cast<std::size_t>(got));
  }
  if (input.bad()) return std::nullopt;
  return stream.finish();
}

Digest32 sha256_file(const std::filesystem::path& path) {
  const auto digest = sha256_file_checked(path);
  return digest.value_or(Digest32{});
}

Digest32 blake3_file(const std::filesystem::path& path) {
  const auto digest = blake3_file_checked(path);
  return digest.value_or(Digest32{});
}

Digest16 md5(const void* data, std::size_t length) {
  std::array<std::uint32_t, 4> state = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  std::vector<std::uint8_t> padded;
  const std::size_t with_marker = length + 1;
  const std::size_t padded_length = ((with_marker + 8 + 63) / 64) * 64;
  padded.assign(padded_length, 0);
  if (length > 0) std::memcpy(padded.data(), bytes, length);
  padded[length] = 0x80;
  const std::uint64_t bit_length = static_cast<std::uint64_t>(length) * 8ull;
  for (int i = 0; i < 8; ++i) {
    padded[padded_length - 8 + i] = static_cast<std::uint8_t>(bit_length >> (8 * i));
  }
  for (std::size_t offset = 0; offset < padded_length; offset += 64) {
    md5_compress(state, padded.data() + offset);
  }
  Digest16 digest{};
  for (int i = 0; i < 4; ++i) store_le32(digest.data() + i * 4, state[i]);
  return digest;
}

std::uint32_t murmur3_32(const void* data, std::size_t length, std::uint32_t seed) {
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  std::uint32_t hash = seed;
  const std::size_t blocks = length / 4;
  for (std::size_t i = 0; i < blocks; ++i) {
    std::uint32_t k = load_le32(bytes + i * 4);
    k *= 0xcc9e2d51u;
    k = rotl32(k, 15);
    k *= 0x1b873593u;
    hash ^= k;
    hash = rotl32(hash, 13);
    hash = hash * 5u + 0xe6546b64u;
  }
  const std::size_t tail = blocks * 4;
  std::uint32_t k = 0;
  switch (length & 3u) {
    case 3:
      k ^= static_cast<std::uint32_t>(bytes[tail + 2]) << 16;
      [[fallthrough]];
    case 2:
      k ^= static_cast<std::uint32_t>(bytes[tail + 1]) << 8;
      [[fallthrough]];
    case 1:
      k ^= static_cast<std::uint32_t>(bytes[tail]);
      k *= 0xcc9e2d51u;
      k = rotl32(k, 15);
      k *= 0x1b873593u;
      hash ^= k;
      break;
    default:
      break;
  }
  hash ^= static_cast<std::uint32_t>(length);
  hash ^= hash >> 16;
  hash *= 0x85ebca6bu;
  hash ^= hash >> 13;
  hash *= 0xc2b2ae35u;
  hash ^= hash >> 16;
  return hash;
}

Digest32 hmac_sha256(const void* key, std::size_t key_length, const void* message,
                     std::size_t message_length) {
  std::array<std::uint8_t, 64> key_block{};
  if (key_length > 64) {
    const Digest32 hashed = sha256(key, key_length);
    std::memcpy(key_block.data(), hashed.data(), hashed.size());
  } else if (key_length > 0) {
    std::memcpy(key_block.data(), key, key_length);
  }
  std::array<std::uint8_t, 64> inner{};
  std::array<std::uint8_t, 64> outer{};
  for (std::size_t i = 0; i < 64; ++i) {
    inner[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36u);
    outer[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5cu);
  }
  Sha256Stream stream;
  stream.update(inner.data(), inner.size());
  stream.update(message, message_length);
  const Digest32 inner_digest = stream.finish();
  Sha256Stream outer_stream;
  outer_stream.update(outer.data(), outer.size());
  outer_stream.update(inner_digest.data(), inner_digest.size());
  return outer_stream.finish();
}

Digest32 hmac_sha256(std::string_view key, std::string_view message) {
  return hmac_sha256(key.data(), key.size(), message.data(), message.size());
}

std::string to_hex(const std::uint8_t* data, std::size_t length) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.resize(length * 2);
  for (std::size_t i = 0; i < length; ++i) {
    out[i * 2] = kDigits[data[i] >> 4];
    out[i * 2 + 1] = kDigits[data[i] & 0x0fu];
  }
  return out;
}

std::string to_hex(std::string_view raw) {
  return to_hex(reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size());
}

std::string base64_encode(const void* data, std::size_t length) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  std::string out;
  out.reserve(((length + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 2 < length) {
    const std::uint32_t triple = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                 (static_cast<std::uint32_t>(bytes[i + 1]) << 8) | bytes[i + 2];
    out.push_back(kAlphabet[(triple >> 18) & 0x3f]);
    out.push_back(kAlphabet[(triple >> 12) & 0x3f]);
    out.push_back(kAlphabet[(triple >> 6) & 0x3f]);
    out.push_back(kAlphabet[triple & 0x3f]);
    i += 3;
  }
  if (i < length) {
    std::uint32_t triple = static_cast<std::uint32_t>(bytes[i]) << 16;
    const bool two = i + 1 < length;
    if (two) triple |= static_cast<std::uint32_t>(bytes[i + 1]) << 8;
    out.push_back(kAlphabet[(triple >> 18) & 0x3f]);
    out.push_back(kAlphabet[(triple >> 12) & 0x3f]);
    out.push_back(two ? kAlphabet[(triple >> 6) & 0x3f] : '=');
    out.push_back('=');
  }
  return out;
}

std::string base64_encode(std::string_view text) {
  return base64_encode(text.data(), text.size());
}

std::vector<std::uint8_t> base64_decode(std::string_view text) {
  const auto value_of = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::vector<std::uint8_t> out;
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const char c : text) {
    if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
    const int v = value_of(c);
    if (v < 0) continue;
    buffer = (buffer << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xff));
    }
  }
  return out;
}

std::vector<std::uint8_t> from_hex(std::string_view hex) {
  std::vector<std::uint8_t> out;
  if (hex.size() % 2 != 0) return out;
  out.reserve(hex.size() / 2);
  const auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int high = nibble(hex[i]);
    const int low = nibble(hex[i + 1]);
    if (high < 0 || low < 0) return {};
    out.push_back(static_cast<std::uint8_t>((high << 4) | low));
  }
  return out;
}

bool is_hex(std::string_view hex, std::size_t expected_chars) {
  if (expected_chars != 0 && hex.size() != expected_chars) return false;
  for (const char c : hex) {
    const bool digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!digit) return false;
  }
  return true;
}

bool constant_time_equals(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) return false;
  unsigned char diff = 0;
  for (std::size_t i = 0; i < left.size(); ++i) {
    diff |= static_cast<unsigned char>(left[i] ^ right[i]);
  }
  return diff == 0;
}

std::vector<std::uint8_t> random_bytes(std::size_t count) {
  std::vector<std::uint8_t> out(count);
  if (count == 0) return out;
#if defined(_WIN32)
  if (BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    out.clear();
    return out;
  }
  return out;
#else
  std::size_t filled = 0;
#if defined(__linux__)
  while (filled < count) {
    const ssize_t got = ::getrandom(out.data() + filled, count - filled, 0);
    if (got <= 0) break;
    filled += static_cast<std::size_t>(got);
  }
  if (filled == count) return out;
#endif
  const int fd = ::open("/dev/urandom", O_RDONLY);
  if (fd < 0) {
    out.assign(count, 0);
    return out;
  }
  while (filled < count) {
    const ssize_t got = ::read(fd, out.data() + filled, count - filled);
    if (got <= 0) break;
    filled += static_cast<std::size_t>(got);
  }
  ::close(fd);
  if (filled != count) out.assign(count, 0);
  return out;
#endif
}

std::string random_token_hex(std::size_t byte_count) {
  const std::vector<std::uint8_t> bytes = random_bytes(byte_count);
  return to_hex(bytes.data(), bytes.size());
}

namespace {

inline void chacha_quarter_round(std::uint32_t& a, std::uint32_t& b, std::uint32_t& c,
                                 std::uint32_t& d) {
  a += b;
  d ^= a;
  d = rotl32(d, 16);
  c += d;
  b ^= c;
  b = rotl32(b, 12);
  a += b;
  d ^= a;
  d = rotl32(d, 8);
  c += d;
  b ^= c;
  b = rotl32(b, 7);
}

void chacha20_block(const std::array<std::uint8_t, 32>& key, std::uint32_t counter,
                    const std::array<std::uint8_t, 12>& nonce, std::uint8_t out[64]) {
  std::uint32_t state[16];
  state[0] = 0x61707865u;
  state[1] = 0x3320646eu;
  state[2] = 0x79622d32u;
  state[3] = 0x6b206574u;
  for (int i = 0; i < 8; ++i) state[4 + i] = load_le32(key.data() + i * 4);
  state[12] = counter;
  for (int i = 0; i < 3; ++i) state[13 + i] = load_le32(nonce.data() + i * 4);

  std::uint32_t working[16];
  std::memcpy(working, state, sizeof(state));
  for (int round = 0; round < 10; ++round) {
    chacha_quarter_round(working[0], working[4], working[8], working[12]);
    chacha_quarter_round(working[1], working[5], working[9], working[13]);
    chacha_quarter_round(working[2], working[6], working[10], working[14]);
    chacha_quarter_round(working[3], working[7], working[11], working[15]);
    chacha_quarter_round(working[0], working[5], working[10], working[15]);
    chacha_quarter_round(working[1], working[6], working[11], working[12]);
    chacha_quarter_round(working[2], working[7], working[8], working[13]);
    chacha_quarter_round(working[3], working[4], working[9], working[14]);
  }
  for (int i = 0; i < 16; ++i) store_le32(out + i * 4, working[i] + state[i]);
}

}  // namespace

std::vector<std::uint8_t> chacha20_xor(const std::array<std::uint8_t, 32>& key,
                                       const std::array<std::uint8_t, 12>& nonce,
                                       std::uint32_t counter, const std::uint8_t* data,
                                       std::size_t length) {
  std::vector<std::uint8_t> out(length);
  std::uint8_t block[64];
  std::size_t offset = 0;
  while (offset < length) {
    chacha20_block(key, counter, nonce, block);
    const std::size_t take = std::min<std::size_t>(64, length - offset);
    for (std::size_t i = 0; i < take; ++i) out[offset + i] = data[offset + i] ^ block[i];
    offset += take;
    ++counter;
  }
  return out;
}

SealedBlob seal(const Digest32& key, const std::uint8_t* data, std::size_t length) {
  SealedBlob blob;
  const std::vector<std::uint8_t> nonce = random_bytes(blob.nonce.size());
  std::memcpy(blob.nonce.data(), nonce.data(), blob.nonce.size());
  blob.ciphertext = chacha20_xor(key, blob.nonce, 1, data, length);
  std::string mac_input(reinterpret_cast<const char*>(blob.nonce.data()), blob.nonce.size());
  mac_input.append(reinterpret_cast<const char*>(blob.ciphertext.data()), blob.ciphertext.size());
  blob.tag = hmac_sha256(key.data(), key.size(), mac_input.data(), mac_input.size());
  return blob;
}

std::optional<std::vector<std::uint8_t>> open(const Digest32& key, const SealedBlob& blob) {
  std::string mac_input(reinterpret_cast<const char*>(blob.nonce.data()), blob.nonce.size());
  mac_input.append(reinterpret_cast<const char*>(blob.ciphertext.data()), blob.ciphertext.size());
  const Digest32 expected = hmac_sha256(key.data(), key.size(), mac_input.data(), mac_input.size());
  if (std::memcmp(expected.data(), blob.tag.data(), expected.size()) != 0) return std::nullopt;
  return chacha20_xor(key, blob.nonce, 1, blob.ciphertext.data(), blob.ciphertext.size());
}

// ---- Streaming hashers ------------------------------------------------------

Sha256Stream::Sha256Stream() {
  state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
}

void Sha256Stream::compress(const std::uint8_t* block) { sha256_compress(state_, block); }

void Sha256Stream::update(const void* data, std::size_t length) {
  if (length == 0) return;
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  total_length_ += length;
  std::size_t offset = 0;
  if (buffer_length_ > 0) {
    const std::size_t take = std::min<std::size_t>(64 - buffer_length_, length);
    std::memcpy(buffer_.data() + buffer_length_, bytes, take);
    buffer_length_ += take;
    offset += take;
    if (buffer_length_ == 64) {
      compress(buffer_.data());
      buffer_length_ = 0;
    }
  }
  while (length - offset >= 64) {
    compress(bytes + offset);
    offset += 64;
  }
  if (offset < length) {
    std::memcpy(buffer_.data(), bytes + offset, length - offset);
    buffer_length_ = length - offset;
  }
}

Digest32 Sha256Stream::finish() {
  Digest32 digest{};
  if (finished_) {
    for (int i = 0; i < 8; ++i) store_be32(digest.data() + i * 4, state_[i]);
    return digest;
  }
  const std::uint64_t bit_length = total_length_ * 8ull;
  std::uint8_t padding[128] = {};
  padding[0] = 0x80;
  const std::size_t pad_length = buffer_length_ < 56 ? 56 - buffer_length_ : 120 - buffer_length_;
  update(padding, pad_length);
  std::uint8_t length_bytes[8];
  for (int i = 0; i < 8; ++i) length_bytes[i] = static_cast<std::uint8_t>(bit_length >> (56 - 8 * i));
  update(length_bytes, 8);
  for (int i = 0; i < 8; ++i) store_be32(digest.data() + i * 4, state_[i]);
  finished_ = true;
  return digest;
}

Blake3Stream::Blake3Stream() = default;

void Blake3Stream::push_chaining_value(const std::array<std::uint32_t, 8>& cv,
                                       std::uint64_t total_chunks) {
  std::array<std::uint32_t, 8> current = cv;
  std::uint64_t count = total_chunks;
  while ((count & 1ull) == 0 && stack_length_ > 0) {
    current = b3_parent_cv(stack_[stack_length_ - 1], current);
    --stack_length_;
    count >>= 1;
  }
  if (stack_length_ < stack_.size()) stack_[stack_length_++] = current;
}

void Blake3Stream::finalize_chunk() {
  const B3Output output = b3_chunk_output(chunk_.data(), chunk_.size(), chunk_counter_);
  ++chunk_counter_;
  ++completed_chunks_;
  push_chaining_value(output.chaining_value(), completed_chunks_);
  chunk_length_ = 0;
}

void Blake3Stream::update(const void* data, std::size_t length) {
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  std::size_t offset = 0;
  while (offset < length) {
    if (chunk_length_ == chunk_.size()) finalize_chunk();
    const std::size_t take = std::min<std::size_t>(chunk_.size() - chunk_length_, length - offset);
    std::memcpy(chunk_.data() + chunk_length_, bytes + offset, take);
    chunk_length_ += take;
    offset += take;
  }
}

Digest32 Blake3Stream::finish() {
  if (!finished_) {
    B3Output output = b3_chunk_output(chunk_.data(), chunk_length_, chunk_counter_);
    for (std::size_t i = stack_length_; i > 0; --i) {
      output = b3_parent_output(stack_[i - 1], output.chaining_value());
    }
    return output.root_hash();
  }
  B3Output output = b3_chunk_output(chunk_.data(), chunk_length_, chunk_counter_);
  for (std::size_t i = stack_length_; i > 0; --i) {
    output = b3_parent_output(stack_[i - 1], output.chaining_value());
  }
  return output.root_hash();
}

}  // namespace uiiicrde::crypto
