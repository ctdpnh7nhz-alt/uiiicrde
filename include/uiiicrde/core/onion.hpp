// UIIICRDE v4.3 — offline .onion address validation.
//
// Dark-web evidence usually arrives as text: a chat log, a seized note, a pasted
// link. Before anything else the address itself has to be checked, because a
// single wrong character sends an investigator to an unrelated service and a
// fabricated address wastes a warrant. This is pure arithmetic: RFC 4648 base32,
// SHA3-256 and the v3 checksum defined in the Tor rendezvous specification.
//
// No network, no Tor process, no crawling. The workstation validates and
// canonicalises what it was given.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace uiiicrde::onion {

struct OnionAddress {
  bool valid = false;
  bool legacy_v2 = false;
  int version = 0;
  std::string host;      // lower-case hostname without the .onion suffix
  std::string reason;    // why it is invalid, when it is
  std::array<std::uint8_t, 32> public_key{};
  std::array<std::uint8_t, 2> checksum{};
  std::string checksum_hex;
  std::string expected_checksum_hex;
};

// Accepts "host.onion" or a bare host. Case-insensitive.
OnionAddress parse_onion(std::string_view text);

// Every candidate .onion host in a blob of text, lower-cased and de-duplicated.
std::vector<std::string> extract_onion_hosts(std::string_view text);

}  // namespace uiiicrde::onion
