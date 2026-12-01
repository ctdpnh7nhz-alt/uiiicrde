#include "uiiicrde/core/onion.hpp"

#include <algorithm>
#include <cctype>
#include <optional>

#include "uiiicrde/core/sha3.hpp"

namespace uiiicrde::onion {
namespace {

constexpr char kBase32Alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";

int base32_value(char character) {
  for (int index = 0; index < 32; ++index) {
    if (kBase32Alphabet[index] == character) return index;
  }
  return -1;
}

std::optional<std::vector<std::uint8_t>> base32_decode(std::string_view text) {
  std::vector<std::uint8_t> output;
  output.reserve(text.size() * 5 / 8);
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const char character : text) {
    const int value = base32_value(character);
    if (value < 0) return std::nullopt;
    buffer = (buffer << 5) | static_cast<std::uint32_t>(value);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xFF));
    }
  }
  return output;
}

std::string to_hex(const std::uint8_t* data, std::size_t length) {
  static const char* digits = "0123456789abcdef";
  std::string text;
  for (std::size_t index = 0; index < length; ++index) {
    text.push_back(digits[data[index] >> 4]);
    text.push_back(digits[data[index] & 0x0F]);
  }
  return text;
}

}  // namespace

OnionAddress parse_onion(std::string_view text) {
  OnionAddress address;
  std::string host(text);
  std::transform(host.begin(), host.end(), host.begin(),
                 [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
  const std::string suffix = ".onion";
  if (host.size() > suffix.size() && host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0) {
    host.resize(host.size() - suffix.size());
  }
  address.host = host;
  if (host.size() == 16) {
    address.legacy_v2 = true;
    address.reason =
        "legacy 16-character v2 address: the v2 rendezvous protocol was retired, so it can no "
        "longer resolve; treat it as historical only";
    (void)base32_decode(host);
    return address;
  }
  if (host.size() != 56) {
    address.reason = "expected a 56-character v3 host or a 16-character legacy v2 host, got " +
                     std::to_string(host.size());
    return address;
  }
  const auto decoded = base32_decode(host);
  if (!decoded.has_value() || decoded->size() != 35) {
    address.reason = "host is not valid RFC 4648 base32";
    return address;
  }
  std::copy(decoded->begin(), decoded->begin() + 32, address.public_key.begin());
  address.checksum[0] = (*decoded)[32];
  address.checksum[1] = (*decoded)[33];
  address.version = (*decoded)[34];
  address.checksum_hex = to_hex(address.checksum.data(), address.checksum.size());
  std::string checksum_input = ".onion checksum";
  checksum_input.append(reinterpret_cast<const char*>(address.public_key.data()), 32);
  checksum_input.push_back(static_cast<char>(address.version));
  const auto expected = crypto::sha3_256(checksum_input);
  address.expected_checksum_hex = to_hex(expected.data(), 2);
  if (address.version != 3) {
    address.reason = "address declares rendezvous version " + std::to_string(address.version) +
                     ", but only version 3 is currently servable";
    return address;
  }
  if (address.checksum_hex != address.expected_checksum_hex) {
    address.reason = "checksum mismatch: the address was mistyped or fabricated (expected " +
                     address.expected_checksum_hex + ", found " + address.checksum_hex + ")";
    return address;
  }
  address.valid = true;
  return address;
}

std::vector<std::string> extract_onion_hosts(std::string_view text) {
  std::vector<std::string> hosts;
  std::string lowered(text);
  std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                 [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
  std::size_t position = 0;
  while (position < lowered.size()) {
    if (base32_value(lowered[position]) < 0) {
      ++position;
      continue;
    }
    const std::size_t start = position;
    while (position < lowered.size() && base32_value(lowered[position]) >= 0) ++position;
    const std::size_t length = position - start;
    if (length != 16 && length != 56) continue;
    if (lowered.compare(position, 6, ".onion") != 0) continue;
    const std::string host = lowered.substr(start, length);
    if (std::find(hosts.begin(), hosts.end(), host) == hosts.end()) hosts.push_back(host);
    position += 6;
  }
  return hosts;
}

}  // namespace uiiicrde::onion
