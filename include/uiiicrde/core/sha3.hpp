// UIIICRDE v4.3 — SHA3-256 (FIPS 202), needed for .onion v3 address checksums.
// Self-contained Keccak-f[1600]; no OpenSSL, no native dependency.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace uiiicrde::crypto {

std::array<std::uint8_t, 32> sha3_256(const void* data, std::size_t length);
std::array<std::uint8_t, 32> sha3_256(std::string_view text);

// Original Keccak-256, as used by Ethereum (EIP-55 checksums, selectors).
// Identical sponge, different domain-separation byte: 0x01 instead of 0x06.
std::array<std::uint8_t, 32> keccak256(const void* data, std::size_t length);
std::array<std::uint8_t, 32> keccak256(std::string_view text);

}  // namespace uiiicrde::crypto
