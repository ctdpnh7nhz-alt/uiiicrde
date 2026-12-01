#include "uiiicrde/core/sha3.hpp"

#include <cstring>

namespace uiiicrde::crypto {
namespace {

constexpr std::size_t kRate = 136;  // 1600 - 2 * 256 bits, in bytes

std::uint64_t rotate_left(std::uint64_t value, int bits) {
  if (bits == 0) return value;
  return (value << bits) | (value >> (64 - bits));
}

void keccak_f1600(std::uint64_t* state) {
  static constexpr std::uint64_t kRoundConstants[24] = {
      0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
      0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
      0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
      0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
      0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
      0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
      0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
      0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
  // Rotation offsets indexed by x + 5y.
  static constexpr int kRotations[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3, 10, 43,
                                         25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};
  std::uint64_t lanes[25];
  std::memcpy(lanes, state, sizeof(lanes));
  for (int round = 0; round < 24; ++round) {
    std::uint64_t column[5];
    for (int x = 0; x < 5; ++x) {
      column[x] = lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20];
    }
    for (int x = 0; x < 5; ++x) {
      const std::uint64_t delta = column[(x + 4) % 5] ^ rotate_left(column[(x + 1) % 5], 1);
      for (int y = 0; y < 5; ++y) lanes[x + 5 * y] ^= delta;
    }
    std::uint64_t moved[25];
    for (int x = 0; x < 5; ++x) {
      for (int y = 0; y < 5; ++y) {
        const int source = x + 5 * y;
        const int target = y + 5 * ((2 * x + 3 * y) % 5);
        moved[target] = rotate_left(lanes[source], kRotations[source]);
      }
    }
    for (int x = 0; x < 5; ++x) {
      for (int y = 0; y < 5; ++y) {
        const int index = x + 5 * y;
        lanes[index] = moved[index] ^ ((~moved[(x + 1) % 5 + 5 * y]) & moved[(x + 2) % 5 + 5 * y]);
      }
    }
    lanes[0] ^= kRoundConstants[round];
  }
  std::memcpy(state, lanes, sizeof(lanes));
}

}  // namespace

namespace {

std::array<std::uint8_t, 32> sponge256(const void* data, std::size_t length,
                                      std::uint8_t domain_byte) {
  std::uint64_t state[25] = {};
  const std::uint8_t* bytes = static_cast<const std::uint8_t*>(data);
  std::size_t offset = 0;
  while (length - offset >= kRate) {
    for (std::size_t index = 0; index < kRate; ++index) {
      const std::size_t lane = index / 8;
      const std::size_t shift = (index % 8) * 8;
      state[lane] ^= static_cast<std::uint64_t>(bytes[offset + index]) << shift;
    }
    keccak_f1600(state);
    offset += kRate;
  }
  // Final block: remaining bytes, padding 0x06 ... 0x80.
  std::array<std::uint8_t, kRate> final_block{};
  const std::size_t remaining = length - offset;
  if (remaining > 0) std::memcpy(final_block.data(), bytes + offset, remaining);
  final_block[remaining] ^= domain_byte;
  final_block[kRate - 1] ^= 0x80;
  for (std::size_t index = 0; index < kRate; ++index) {
    const std::size_t lane = index / 8;
    const std::size_t shift = (index % 8) * 8;
    state[lane] ^= static_cast<std::uint64_t>(final_block[index]) << shift;
  }
  keccak_f1600(state);
  std::array<std::uint8_t, 32> digest{};
  for (std::size_t index = 0; index < 32; ++index) {
    digest[index] = static_cast<std::uint8_t>((state[index / 8] >> ((index % 8) * 8)) & 0xFF);
  }
  return digest;
}

}  // namespace

std::array<std::uint8_t, 32> sha3_256(const void* data, std::size_t length) {
  return sponge256(data, length, 0x06);
}

std::array<std::uint8_t, 32> sha3_256(std::string_view text) {
  return sha3_256(text.data(), text.size());
}

std::array<std::uint8_t, 32> keccak256(const void* data, std::size_t length) {
  return sponge256(data, length, 0x01);
}

std::array<std::uint8_t, 32> keccak256(std::string_view text) {
  return keccak256(text.data(), text.size());
}

}  // namespace uiiicrde::crypto
