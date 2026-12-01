// UIIICRDE v4.1 — OSINT expansion: indicator harvesting, username footprint,
// domain/DNS/RDAP/archive intelligence, map & satellite cross-reference, PDF
// document parsing and contact intelligence.
//
// Design rules carried over from the v4.0 hard laws:
//   * every network call is gated by ExecutionPolicy::allow_external_transmission;
//   * every external claim carries the URL and the UTC retrieval time;
//   * nothing is written outside the case workspace or the vault;
//   * no scraping of private, authenticated or loopback resources.
#include "uiiicrde/modules/osint.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/pdf_text.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_interface.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/net/http_client.hpp"

namespace uiiicrde {
namespace {

using modules::join;
using modules::param_bool;
using modules::param_double;
using modules::param_int64;
using modules::param_string;
using modules::read_text;
using modules::to_lower;

constexpr std::size_t kMaxCorpus = 8u << 20;

bool ends_with_ci(std::string_view value, std::string_view suffix) {
  if (value.size() < suffix.size()) return false;
  return to_lower(value.substr(value.size() - suffix.size())) == to_lower(suffix);
}

bool is_pdf(const EvidenceRef& evidence) {
  return evidence.media_type == "application/pdf" || ends_with_ci(evidence.name, ".pdf");
}

std::string percent_encode(std::string_view value) {
  static const char* kHex = "0123456789ABCDEF";
  std::string out;
  for (const unsigned char character : value) {
    if ((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
        (character >= '0' && character <= '9') || character == '-' || character == '_' ||
        character == '.' || character == '~') {
      out.push_back(static_cast<char>(character));
    } else {
      out.push_back('%');
      out.push_back(kHex[character >> 4]);
      out.push_back(kHex[character & 0x0F]);
    }
  }
  return out;
}

std::string base64_encode(const std::vector<std::uint8_t>& bytes) {
  static const char* kAlphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((bytes.size() + 2) / 3) * 4);
  std::size_t index = 0;
  while (index + 2 < bytes.size()) {
    const std::uint32_t block = (static_cast<std::uint32_t>(bytes[index]) << 16) |
                                (static_cast<std::uint32_t>(bytes[index + 1]) << 8) |
                                static_cast<std::uint32_t>(bytes[index + 2]);
    out.push_back(kAlphabet[(block >> 18) & 0x3F]);
    out.push_back(kAlphabet[(block >> 12) & 0x3F]);
    out.push_back(kAlphabet[(block >> 6) & 0x3F]);
    out.push_back(kAlphabet[block & 0x3F]);
    index += 3;
  }
  if (index < bytes.size()) {
    std::uint32_t block = static_cast<std::uint32_t>(bytes[index]) << 16;
    if (index + 1 < bytes.size()) block |= static_cast<std::uint32_t>(bytes[index + 1]) << 8;
    out.push_back(kAlphabet[(block >> 18) & 0x3F]);
    out.push_back(kAlphabet[(block >> 12) & 0x3F]);
    out.push_back(index + 1 < bytes.size() ? kAlphabet[(block >> 6) & 0x3F] : '=');
    out.push_back('=');
  }
  return out;
}

struct HttpOutcome {
  bool ok = false;
  int status = 0;
  std::string body;
  std::string error;
};

HttpOutcome http_get(const std::string& url, int timeout_ms = 20000,
                     const std::string& accept = "application/json, text/plain;q=0.9, */*;q=0.5") {
  HttpOutcome outcome;
  HttpClient* client = default_http_client();
  if (client == nullptr) {
    outcome.error = "no HTTP transport";
    return outcome;
  }
  HttpRequestSpec request;
  request.url = url;
  request.method = "GET";
  request.timeout_ms = timeout_ms;
  request.headers = {{"User-Agent", "UIIICRDE/4.1 (local forensic workstation; OSINT module)"},
                     {"Accept", accept}};
  const HttpResponse response = client->send(request);
  outcome.ok = response.ok;
  outcome.status = response.status;
  outcome.body = response.body;
  outcome.error = response.error;
  return outcome;
}

std::string json_string(const Json& json, std::string_view key, const std::string& fallback = "") {
  return json.at(key).as_string_or(fallback);
}

std::string url_host_of(std::string domain) {
  domain = modules::trim(domain);
  const std::size_t scheme = domain.find("://");
  if (scheme != std::string::npos) domain.erase(0, scheme + 3);
  const std::size_t slash = domain.find_first_of("/?#");
  if (slash != std::string::npos) domain.resize(slash);
  const std::size_t at = domain.find('@');
  if (at != std::string::npos) domain.erase(0, at + 1);
  const std::size_t colon = domain.find(':');
  if (colon != std::string::npos) domain.resize(colon);
  domain = to_lower(domain);
  if (domain.rfind("www.", 0) == 0) domain.erase(0, 4);
  while (!domain.empty() && domain.back() == '.') domain.pop_back();
  return domain;
}

bool valid_domain(const std::string& domain) {
  if (domain.size() < 4 || domain.size() > 253) return false;
  if (domain.find('.') == std::string::npos) return false;
  if (domain.find("..") != std::string::npos) return false;
  bool label_has_char = false;
  for (const char character : domain) {
    if (character == '.') {
      if (!label_has_char) return false;
      label_has_char = false;
      continue;
    }
    const bool allowed = (character >= 'a' && character <= 'z') ||
                         (character >= '0' && character <= '9') || character == '-';
    if (!allowed) return false;
    label_has_char = true;
  }
  return label_has_char;
}

std::string today_utc(int minus_days) {
  const std::time_t now = std::time(nullptr);
  const std::time_t shifted = now - static_cast<std::time_t>(minus_days) * 86400;
  std::tm utc{};
#if defined(_WIN32)
  gmtime_s(&utc, &shifted);
#else
  gmtime_r(&shifted, &utc);
#endif
  char buffer[64];
  std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02d", utc.tm_year + 1900, utc.tm_mon + 1,
                utc.tm_mday);
  return buffer;
}

std::string hash_sha256(const std::string& text) {
  return crypto::to_hex(crypto::sha256(text));
}

// ---- compact MD5 for Gravatar-style avatar lookups -------------------------
// Overlapping base58/hex scans can return a suffix of a longer match (for example
// a Bitcoin address without its leading '1'). Keep only maximal values.
std::vector<std::string> drop_suffixes(const std::vector<std::string>& values) {
  std::vector<std::string> kept;
  for (std::size_t index = 0; index < values.size(); ++index) {
    bool covered = false;
    for (std::size_t other = 0; other < values.size() && !covered; ++other) {
      if (index == other || values[other].size() <= values[index].size()) continue;
      covered = values[other].compare(values[other].size() - values[index].size(),
                                      values[index].size(), values[index]) == 0;
    }
    if (!covered) kept.push_back(values[index]);
  }
  return kept;
}

std::string md5_hex(std::string_view input) {
  static constexpr std::uint32_t kShift[64] = {
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
  static constexpr std::uint32_t kTable[64] = {
      0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
      0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
      0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
      0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
      0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
      0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
      0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
      0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
      0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
      0xeb86d391};

  std::vector<std::uint8_t> message(input.begin(), input.end());
  const std::uint64_t bit_length = static_cast<std::uint64_t>(message.size()) * 8;
  message.push_back(0x80);
  while (message.size() % 64 != 56) message.push_back(0);
  for (int index = 0; index < 8; ++index) {
    message.push_back(static_cast<std::uint8_t>((bit_length >> (8 * index)) & 0xFF));
  }

  std::uint32_t a0 = 0x67452301;
  std::uint32_t b0 = 0xefcdab89;
  std::uint32_t c0 = 0x98badcfe;
  std::uint32_t d0 = 0x10325476;
  for (std::size_t chunk = 0; chunk < message.size(); chunk += 64) {
    std::uint32_t words[16];
    for (int word = 0; word < 16; ++word) {
      const std::size_t offset = chunk + static_cast<std::size_t>(word) * 4;
      words[word] = static_cast<std::uint32_t>(message[offset]) |
                    (static_cast<std::uint32_t>(message[offset + 1]) << 8) |
                    (static_cast<std::uint32_t>(message[offset + 2]) << 16) |
                    (static_cast<std::uint32_t>(message[offset + 3]) << 24);
    }
    std::uint32_t a = a0;
    std::uint32_t b = b0;
    std::uint32_t c = c0;
    std::uint32_t d = d0;
    for (std::uint32_t step = 0; step < 64; ++step) {
      std::uint32_t function = 0;
      std::uint32_t index = 0;
      if (step < 16) {
        function = (b & c) | (~b & d);
        index = step;
      } else if (step < 32) {
        function = (d & b) | (~d & c);
        index = (5 * step + 1) % 16;
      } else if (step < 48) {
        function = b ^ c ^ d;
        index = (3 * step + 5) % 16;
      } else {
        function = c ^ (b | ~d);
        index = (7 * step) % 16;
      }
      const std::uint32_t rotated =
          ((a + function + kTable[step] + words[index]) << kShift[step]) |
          ((a + function + kTable[step] + words[index]) >> (32 - kShift[step]));
      const std::uint32_t next = b + rotated;
      a = d;
      d = c;
      c = b;
      b = next;
    }
    a0 += a;
    b0 += b;
    c0 += c;
    d0 += d;
  }
  std::uint32_t digest[4] = {a0, b0, c0, d0};
  std::string out;
  out.reserve(32);
  for (const std::uint32_t word : digest) {
    for (int byte = 0; byte < 4; ++byte) {
      char buffer[3];
      std::snprintf(buffer, sizeof(buffer), "%02x", (word >> (8 * byte)) & 0xFF);
      out += buffer;
    }
  }
  return out;
}

// ---- indicator scanning ----------------------------------------------------

bool is_hex_char(char value) {
  return std::isxdigit(static_cast<unsigned char>(value)) != 0;
}

std::vector<std::string> scan_pattern(const std::string& text, std::size_t length,
                                      bool require_hex_prefix = false) {
  std::vector<std::string> found;
  std::size_t index = 0;
  while (index < text.size()) {
    if (!is_hex_char(text[index])) {
      ++index;
      continue;
    }
    std::size_t end = index;
    while (end < text.size() && is_hex_char(text[end])) ++end;
    if (end - index == length) {
      const bool boundary_before = index == 0 || !std::isalnum(static_cast<unsigned char>(text[index - 1]));
      const bool boundary_after = end >= text.size() || !std::isalnum(static_cast<unsigned char>(text[end]));
      if (boundary_before && boundary_after) {
        std::string value = to_lower(text.substr(index, length));
        if (!require_hex_prefix || value.find_first_not_of("0123456789") != std::string::npos) {
          found.push_back(std::move(value));
        }
      }
    }
    index = end;
  }
  return found;
}

std::vector<std::string> scan_phones(const std::string& text) {
  std::vector<std::string> phones;
  std::size_t index = 0;
  while (index < text.size()) {
    const bool starts = text[index] == '+' ||
                        (std::isdigit(static_cast<unsigned char>(text[index])) != 0 &&
                         (index == 0 || std::isdigit(static_cast<unsigned char>(text[index - 1])) == 0));
    if (!starts) {
      ++index;
      continue;
    }
    std::size_t end = index;
    std::string digits;
    if (text[end] == '+') {
      digits.push_back('+');
      ++end;
    }
    while (end < text.size()) {
      const char character = text[end];
      if (std::isdigit(static_cast<unsigned char>(character)) != 0) {
        digits.push_back(character);
        ++end;
        continue;
      }
      if ((character == ' ' || character == '-' || character == '(' || character == ')') &&
          end + 1 < text.size() &&
          std::isdigit(static_cast<unsigned char>(text[end + 1])) != 0) {
        ++end;
        continue;
      }
      break;
    }
    const std::size_t digit_count = static_cast<std::size_t>(
        std::count_if(digits.begin(), digits.end(), [](char c) { return c >= '0' && c <= '9'; }));
    if (digit_count >= 8 && digit_count <= 15 && (digits.front() == '+' || digit_count >= 10)) {
      phones.push_back(digits);
    }
    index = end > index ? end : index + 1;
  }
  std::sort(phones.begin(), phones.end());
  phones.erase(std::unique(phones.begin(), phones.end()), phones.end());
  return phones;
}

bool iban_checksum(const std::string& raw) {
  std::string compact;
  for (const char character : raw) {
    if (std::isalnum(static_cast<unsigned char>(character)) != 0) {
      compact.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(character))));
    }
  }
  if (compact.size() < 15 || compact.size() > 34) return false;
  if (std::isalpha(static_cast<unsigned char>(compact[0])) == 0 ||
      std::isalpha(static_cast<unsigned char>(compact[1])) == 0 ||
      std::isdigit(static_cast<unsigned char>(compact[2])) == 0 ||
      std::isdigit(static_cast<unsigned char>(compact[3])) == 0) {
    return false;
  }
  const std::string rotated = compact.substr(4) + compact.substr(0, 4);
  int remainder = 0;
  for (const char character : rotated) {
    if (std::isdigit(static_cast<unsigned char>(character)) != 0) {
      remainder = (remainder * 10 + (character - '0')) % 97;
    } else {
      const int value = character - 'A' + 10;
      remainder = (remainder * 100 + value) % 97;
    }
  }
  return remainder == 1;
}

std::vector<std::string> scan_ibans(const std::string& text) {
  std::vector<std::string> ibans;
  std::size_t index = 0;
  while (index + 15 < text.size()) {
    if (std::isalpha(static_cast<unsigned char>(text[index])) == 0 ||
        std::isalpha(static_cast<unsigned char>(text[index + 1])) == 0 ||
        std::isdigit(static_cast<unsigned char>(text[index + 2])) == 0 ||
        std::isdigit(static_cast<unsigned char>(text[index + 3])) == 0) {
      ++index;
      continue;
    }
    std::size_t end = index;
    while (end < text.size() && end - index < 34 &&
           std::isalnum(static_cast<unsigned char>(text[end])) != 0) {
      ++end;
    }
    const std::string candidate = text.substr(index, end - index);
    if (iban_checksum(candidate)) ibans.push_back(candidate);
    index = end > index ? end : index + 1;
  }
  std::sort(ibans.begin(), ibans.end());
  ibans.erase(std::unique(ibans.begin(), ibans.end()), ibans.end());
  return ibans;
}

std::vector<std::string> scan_mac(const std::string& text) {
  std::vector<std::string> macs;
  const auto is_sep = [](char c) { return c == ':' || c == '-'; };
  for (std::size_t index = 0; index + 17 <= text.size(); ++index) {
    bool match = true;
    for (int group = 0; group < 6 && match; ++group) {
      const std::size_t base = index + static_cast<std::size_t>(group) * 3;
      if (!is_hex_char(text[base]) || !is_hex_char(text[base + 1])) match = false;
      if (group < 5 && !is_sep(text[base + 2])) match = false;
    }
    if (match) macs.push_back(to_lower(text.substr(index, 17)));
  }
  std::sort(macs.begin(), macs.end());
  macs.erase(std::unique(macs.begin(), macs.end()), macs.end());
  return macs;
}

std::vector<std::string> scan_jwts(const std::string& text) {
  std::vector<std::string> tokens;
  const std::string prefix = "eyJ";
  std::size_t index = text.find(prefix);
  while (index != std::string::npos) {
    std::size_t end = index;
    int dots = 0;
    while (end < text.size()) {
      const char character = text[end];
      const bool allowed = std::isalnum(static_cast<unsigned char>(character)) != 0 ||
                           character == '-' || character == '_' || character == '.';
      if (!allowed) break;
      if (character == '.') ++dots;
      ++end;
    }
    if (dots == 2 && end - index >= 40) tokens.push_back(text.substr(index, end - index));
    index = text.find(prefix, index + 3);
  }
  return tokens;
}

struct Coordinate {
  double latitude = 0.0;
  double longitude = 0.0;
};

std::vector<Coordinate> scan_coordinates(const std::string& text) {
  std::vector<Coordinate> coordinates;
  std::size_t index = 0;
  while (index < text.size()) {
    if (std::isdigit(static_cast<unsigned char>(text[index])) == 0 &&
        text[index] != '-' && text[index] != '+') {
      ++index;
      continue;
    }
    std::size_t first_end = index;
    while (first_end < text.size() &&
           (std::isdigit(static_cast<unsigned char>(text[first_end])) != 0 ||
            text[first_end] == '.' || text[first_end] == '-' || text[first_end] == '+')) {
      ++first_end;
    }
    const std::string first = text.substr(index, first_end - index);
    if (first.find('.') == std::string::npos) {
      index = first_end + 1;
      continue;
    }
    std::size_t cursor = first_end;
    while (cursor < text.size() &&
           (text[cursor] == ',' || text[cursor] == ' ' || text[cursor] == ';')) {
      ++cursor;
    }
    std::size_t second_end = cursor;
    while (second_end < text.size() &&
           (std::isdigit(static_cast<unsigned char>(text[second_end])) != 0 ||
            text[second_end] == '.' || text[second_end] == '-' || text[second_end] == '+')) {
      ++second_end;
    }
    if (second_end > cursor) {
      try {
        const double latitude = std::stod(first);
        const double longitude = std::stod(text.substr(cursor, second_end - cursor));
        if (std::abs(latitude) <= 90.0 && std::abs(longitude) <= 180.0 &&
            (std::abs(latitude) > 0.0001 || std::abs(longitude) > 0.0001)) {
          coordinates.push_back({latitude, longitude});
        }
      } catch (...) {
      }
    }
    index = second_end > first_end ? second_end : first_end + 1;
  }
  return coordinates;
}

struct Platform {
  const char* name;
  const char* url;
};

constexpr std::array<Platform, 68> kPlatforms = {{
    {"GitHub", "https://github.com/{username}"},
    {"GitLab", "https://gitlab.com/{username}"},
    {"Bitbucket", "https://bitbucket.org/{username}"},
    {"X", "https://x.com/{username}"},
    {"Instagram", "https://www.instagram.com/{username}/"},
    {"TikTok", "https://www.tiktok.com/@{username}"},
    {"Reddit", "https://www.reddit.com/user/{username}"},
    {"YouTube", "https://www.youtube.com/@{username}"},
    {"Twitch", "https://www.twitch.tv/{username}"},
    {"Steam", "https://steamcommunity.com/id/{username}"},
    {"Telegram", "https://t.me/{username}"},
    {"Facebook", "https://www.facebook.com/{username}"},
    {"LinkedIn", "https://www.linkedin.com/in/{username}"},
    {"Pinterest", "https://www.pinterest.com/{username}/"},
    {"Tumblr", "https://{username}.tumblr.com"},
    {"Medium", "https://medium.com/@{username}"},
    {"Substack", "https://{username}.substack.com"},
    {"Dev.to", "https://dev.to/{username}"},
    {"Hashnode", "https://hashnode.com/@{username}"},
    {"Kaggle", "https://www.kaggle.com/{username}"},
    {"Keybase", "https://keybase.io/{username}"},
    {"Hacker News", "https://news.ycombinator.com/user?id={username}"},
    {"Lobsters", "https://lobste.rs/u/{username}"},
    {"Stack Overflow", "https://stackoverflow.com/users/{username}"},
    {"npm", "https://www.npmjs.com/~{username}"},
    {"PyPI", "https://pypi.org/user/{username}/"},
    {"Docker Hub", "https://hub.docker.com/u/{username}"},
    {"Hugging Face", "https://huggingface.co/{username}"},
    {"Behance", "https://www.behance.net/{username}"},
    {"Dribbble", "https://dribbble.com/{username}"},
    {"Figma", "https://www.figma.com/@{username}"},
    {"SoundCloud", "https://soundcloud.com/{username}"},
    {"Spotify", "https://open.spotify.com/user/{username}"},
    {"Bandcamp", "https://bandcamp.com/{username}"},
    {"Vimeo", "https://vimeo.com/{username}"},
    {"Flickr", "https://www.flickr.com/people/{username}"},
    {"500px", "https://500px.com/p/{username}"},
    {"Patreon", "https://www.patreon.com/{username}"},
    {"Ko-fi", "https://ko-fi.com/{username}"},
    {"Buy Me a Coffee", "https://www.buymeacoffee.com/{username}"},
    {"Etsy", "https://www.etsy.com/shop/{username}"},
    {"eBay", "https://www.ebay.com/usr/{username}"},
    {"Grailed", "https://www.grailed.com/{username}"},
    {"Strava", "https://www.strava.com/athletes/{username}"},
    {"Goodreads", "https://www.goodreads.com/{username}"},
    {"Letterboxd", "https://letterboxd.com/{username}/"},
    {"MyAnimeList", "https://myanimelist.net/profile/{username}"},
    {"Roblox", "https://www.roblox.com/users/profile?username={username}"},
    {"Chess.com", "https://www.chess.com/member/{username}"},
    {"Lichess", "https://lichess.org/@/{username}"},
    {"Duolingo", "https://www.duolingo.com/profile/{username}"},
    {"Codeforces", "https://codeforces.com/profile/{username}"},
    {"LeetCode", "https://leetcode.com/{username}/"},
    {"HackerRank", "https://www.hackerrank.com/{username}"},
    {"Replit", "https://replit.com/@{username}"},
    {"CodePen", "https://codepen.io/{username}"},
    {"Product Hunt", "https://www.producthunt.com/@{username}"},
    {"About.me", "https://about.me/{username}"},
    {"WordPress", "https://{username}.wordpress.com"},
    {"Mastodon", "https://mastodon.social/@{username}"},
    {"Bluesky", "https://bsky.app/profile/{username}.bsky.social"},
    {"Threads", "https://www.threads.net/@{username}"},
    {"VK", "https://vk.com/{username}"},
    {"OK.ru", "https://ok.ru/{username}"},
    {"Weibo", "https://weibo.com/{username}"},
    {"Gravatar", "https://gravatar.com/{username}"},
    {"HackerOne", "https://hackerone.com/{username}"},
    {"Bugcrowd", "https://bugcrowd.com/{username}"},
}};

std::string expand_username(const std::string& pattern, const std::string& username) {
  std::string out;
  const std::string token = "{username}";
  std::size_t index = 0;
  while (index < pattern.size()) {
    if (pattern.compare(index, token.size(), token) == 0) {
      out += username;
      index += token.size();
      continue;
    }
    out.push_back(pattern[index]);
    ++index;
  }
  return out;
}

// ---- modules ---------------------------------------------------------------

class SignalGrep final : public ModuleBase {
 public:
  SignalGrep()
      : ModuleBase(56, "SignalGrep", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Classifies indicators from case text and PDF text layers: emails, phone "
                   "numbers, IPs, URLs, crypto wallets, coordinates, hashes, MAC addresses, IBANs "
                   "and JWTs.",
                   "bounded tokenizer with validators (IBAN mod-97, coordinate bounds, phone "
                   "length) and SHA-256-bound evidence",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string corpus = param_string(context, "text");
    if (corpus.size() > kMaxCorpus) corpus.resize(kMaxCorpus);
    int text_documents = corpus.empty() ? 0 : 1;
    int pdf_documents = 0;
    int pdf_pages = 0;

    for (const EvidenceRef* evidence : modules::text_evidence(context)) {
      if (corpus.size() >= kMaxCorpus) break;
      corpus += "\n";
      corpus += read_text(context, *evidence, 2u << 20);
      ++text_documents;
    }
    for (const EvidenceRef* evidence : modules::evidence_where(context, is_pdf)) {
      if (corpus.size() >= kMaxCorpus) break;
      const pdf::PdfText parsed = pdf::extract(evidence->blob_path, 32u << 20, 2u << 20);
      if (!parsed.ok) continue;
      pdf_pages += parsed.page_count;
      if (!parsed.text.empty()) {
        corpus += "\n";
        corpus += parsed.text;
        ++pdf_documents;
      }
    }
    if (corpus.empty()) return no_evidence();
    if (corpus.size() > kMaxCorpus) corpus.resize(kMaxCorpus);

    const std::vector<std::string> emails = modules::extract_emails(corpus);
    const std::vector<std::string> urls = modules::extract_urls(corpus);
    const std::vector<std::string> domains = modules::extract_domains(corpus);
    const std::vector<std::string> ipv4 = modules::extract_ipv4(corpus);
    const std::vector<std::string> btc = drop_suffixes(modules::extract_btc_addresses(corpus));
    const std::vector<std::string> eth = drop_suffixes(modules::extract_eth_addresses(corpus));
    const std::vector<std::string> monero =
        drop_suffixes(modules::extract_monero_addresses(corpus));
    const std::vector<std::string> onions = modules::extract_onion_hosts(corpus);
    const std::vector<std::string> telegram = modules::extract_telegram_bot_tokens(corpus);
    const std::vector<std::string> ssh_keys = modules::extract_ssh_public_keys(corpus);
    const std::vector<std::string> phones = scan_phones(corpus);
    const std::vector<std::string> macs = scan_mac(corpus);
    const std::vector<std::string> ibans = scan_ibans(corpus);
    const std::vector<std::string> jwts = scan_jwts(corpus);
    const std::vector<std::string> sha256_hashes = scan_pattern(corpus, 64);
    const std::vector<std::string> sha1_hashes = scan_pattern(corpus, 40);
    const std::vector<std::string> md5_hashes = scan_pattern(corpus, 32);
    const std::vector<Coordinate> coordinates = scan_coordinates(corpus);

    const auto emit = [&](const std::string& key, const std::string& title,
                          const std::vector<std::string>& values, double confidence) {
      if (values.empty()) return;
      // The same literal often appears in several documents; report it once.
      std::vector<std::string> unique;
      for (const std::string& value : values) {
        if (std::find(unique.begin(), unique.end(), value) == unique.end()) unique.push_back(value);
      }
      Json data = Json::object();
      data["count"] = static_cast<std::int64_t>(unique.size());
      data["values"] = Json::array();
      for (std::size_t index = 0; index < unique.size() && index < 50; ++index) {
        data["values"].push_back(unique[index]);
      }
      result.findings.push_back(
          direct(key, title, join(unique, ", ", 12), std::move(data), confidence));
    };

    emit("indicator.email", "Email addresses", emails, 0.95);
    emit("indicator.phone", "Phone numbers (normalised digits)", phones, 0.7);
    emit("indicator.ipv4", "IPv4 addresses", ipv4, 0.95);
    emit("indicator.url", "URLs", urls, 0.9);
    emit("indicator.domain", "Domains", domains, 0.85);
    emit("indicator.crypto.btc", "Bitcoin addresses", btc, 0.95);
    emit("indicator.crypto.eth", "Ethereum addresses", eth, 0.95);
    emit("indicator.crypto.xmr", "Monero addresses", monero, 0.95);
    emit("indicator.onion", "Tor v3 onion services", onions, 0.9);
    emit("indicator.telegram_token", "Telegram bot tokens", telegram, 0.9);
    emit("indicator.ssh_key", "SSH public keys", ssh_keys, 0.95);
    emit("indicator.mac", "MAC addresses", macs, 0.9);
    emit("indicator.iban", "IBANs (mod-97 verified)", ibans, 0.97);
    emit("indicator.jwt", "JSON Web Tokens", jwts, 0.8);
    emit("indicator.hash.sha256", "SHA-256 digests", sha256_hashes, 0.7);
    emit("indicator.hash.sha1", "SHA-1 digests", sha1_hashes, 0.7);
    emit("indicator.hash.md5", "MD5 digests", md5_hashes, 0.7);

    std::set<std::pair<long long, long long>> seen;
    for (const Coordinate& coordinate : coordinates) {
      const long long key_lat = static_cast<long long>(std::llround(coordinate.latitude * 10000));
      const long long key_lon = static_cast<long long>(std::llround(coordinate.longitude * 10000));
      if (!seen.insert({key_lat, key_lon}).second) continue;
      Json data = Json::object();
      data["latitude"] = coordinate.latitude;
      data["longitude"] = coordinate.longitude;
      char buffer[64];
      std::snprintf(buffer, sizeof(buffer), "%.5f,%.5f", coordinate.latitude,
                    coordinate.longitude);
      data["query"] = buffer;
      data["maps_url"] = "https://www.google.com/maps/@" + std::string(buffer) + ",17z/data=!3m1!1e3";
      char label[64];
      std::snprintf(label, sizeof(label), "%.5f, %.5f", coordinate.latitude,
                    coordinate.longitude);
      result.findings.push_back(direct("indicator.coordinate", "Geolocation candidate", label,
                                       std::move(data), 0.6));
    }

    const std::size_t total = emails.size() + phones.size() + ipv4.size() + urls.size() +
                              domains.size() + btc.size() + eth.size() + coordinates.size() +
                              sha256_hashes.size() + ibans.size();
    result.meta["corpus_chars"] = static_cast<std::int64_t>(corpus.size());
    result.meta["text_documents"] = text_documents;
    result.meta["pdf_documents"] = pdf_documents;
    result.meta["pdf_pages"] = pdf_pages;
    result.meta["indicator_total"] = static_cast<std::int64_t>(total);
    result.meta["corpus_sha256"] = hash_sha256(corpus);
    result.meta["note"] =
        "Phone numbers are digit strings, not validated subscriptions; coordinates require a "
        "decimal pair and are candidates, not confirmed locations.";
    result.success = true;
    return result;
  }
};

class MeshTrace final : public ModuleBase {
 public:
  MeshTrace()
      : ModuleBase(57, "MeshTrace", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Builds a canonical profile-URL footprint for a username across 66 public "
                   "platforms and optionally probes a bounded subset for HTTP presence.",
                   "deterministic URL construction + bounded HEAD/GET presence probe with "
                   "soft-404 caveat",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string username = param_string(context, "username");
    if (username.empty()) return bad_parameters("username is required");
    if (username.size() > 64) return bad_parameters("username must be <= 64 characters");
    for (const char character : username) {
      const bool allowed = std::isalnum(static_cast<unsigned char>(character)) != 0 ||
                           character == '.' || character == '_' || character == '-';
      if (!allowed) return bad_parameters("username may only contain letters, digits, '.', '_' or '-'");
    }
    const std::string encoded = percent_encode(username);

    Json links = Json::array();
    for (const Platform& platform : kPlatforms) {
      Json link = Json::object();
      link["platform"] = platform.name;
      link["url"] = expand_username(platform.url, encoded);
      links.push_back(link);
    }
    Json links_data = Json::object();
    links_data["count"] = static_cast<std::int64_t>(links.size());
    links_data["profiles"] = links;
    result.findings.push_back(direct("username.links", "Candidate profile endpoints",
                                     std::to_string(links.size()) + " platforms for @" + username,
                                     std::move(links_data), 0.9));

    const bool egress = context.policy.allow_external_transmission;
    const bool probe = egress && param_bool(context, "probe", true);
    Json probes = Json::array();
    int present = 0;
    int absent = 0;
    int restricted = 0;
    int unknown = 0;
    if (probe) {
      const std::size_t limit = static_cast<std::size_t>(
          std::min<std::int64_t>(24, std::max<std::int64_t>(1, param_int64(context, "max_probes", 14))));
      const std::string retrieved = utc_now_iso8601();
      for (std::size_t index = 0; index < kPlatforms.size() && index < limit; ++index) {
        const std::string url = expand_username(kPlatforms[index].url, encoded);
        const HttpOutcome response = http_get(url, 9000, "text/html,application/json;q=0.9,*/*;q=0.5");
        const std::string outcome = !response.ok && response.status == 0
                                        ? "unreachable"
                                        : response.status == 200
                                              ? "http_200"
                                              : response.status == 404 || response.status == 410
                                                    ? "absent"
                                                    : response.status == 403 || response.status == 429
                                                          ? "restricted"
                                                          : "unknown";
        Json item = Json::object();
        item["platform"] = kPlatforms[index].name;
        item["url"] = url;
        item["status"] = response.status;
        item["outcome"] = outcome;
        probes.push_back(item);
        if (outcome == "http_200") {
          ++present;
          Json evidence_data = Json::object();
          evidence_data["platform"] = kPlatforms[index].name;
          evidence_data["status"] = response.status;
          evidence_data["verification"] = "http_200_profile_endpoint";
          evidence_data["caveat"] = "HTTP 200 can be a soft-404 landing page; confirm manually";
          result.findings.push_back(external(
              "username.present", "Profile endpoint answered, unverified", kPlatforms[index].name,
              url, retrieved, std::move(evidence_data)));
        } else if (outcome == "absent") {
          ++absent;
        } else if (outcome == "restricted") {
          ++restricted;
        } else {
          ++unknown;
        }
      }
    }

    Json probe_summary = Json::object();
    probe_summary["probed"] = probe;
    probe_summary["present_unverified"] = present;
    probe_summary["absent"] = absent;
    probe_summary["restricted"] = restricted;
    probe_summary["unknown"] = unknown;
    probe_summary["results"] = probes;
    result.findings.push_back(direct("username.probe", "Presence probe summary",
                                     probe ? std::to_string(present) + " endpoints answered HTTP 200 of " +
                                                 std::to_string(probes.size())
                                           : "probing disabled (external transmission off)",
                                     std::move(probe_summary), 0.8));
    result.meta["platforms"] = static_cast<std::int64_t>(kPlatforms.size());
    result.meta["probed"] = probe;
    result.meta["note"] =
        "Presence is inferred from public HTTP status only. No authentication, CAPTCHA bypass or "
        "private endpoint is used; a 200 response is not proof of identity.";
    result.success = true;
    return result;
  }
};

std::vector<std::string> dns_query(const std::string& name, const std::string& type, int* status) {
  std::vector<std::string> values;
  const std::string url = "https://cloudflare-dns.com/dns-query?name=" + percent_encode(name) +
                          "&type=" + type;
  const HttpOutcome response = http_get(url, 12000, "application/dns-json");
  if (!response.ok) {
    if (status != nullptr) *status = response.status;
    return values;
  }
  const auto parsed = Json::parse(response.body);
  if (!parsed.has_value()) return values;
  if (status != nullptr) *status = static_cast<int>(parsed->at("Status").as_int64(0));
  for (const Json& answer : parsed->at("Answer").items()) {
    const std::string data = json_string(answer, "data");
    if (!data.empty()) values.push_back(data);
  }
  return values;
}

class DomainLens final : public ModuleBase {
 public:
  DomainLens()
      : ModuleBase(58, "DomainLens", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Domain and IP intelligence from public sources: DNS over HTTPS, SPF/DMARC, "
                   "RDAP registration, certificate-transparency subdomains, Wayback history and IP "
                   "geolocation.",
                   "DoH JSON + RDAP + crt.sh + Wayback availability + ipwho.is, every record "
                   "cited with retrieval time",
                   true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string raw = param_string(context, "domain");
    if (raw.empty()) {
      for (const EvidenceRef* evidence : modules::text_evidence(context)) {
        const std::string text = read_text(context, *evidence, 256u << 10);
        const std::vector<std::string> emails = modules::extract_emails(text);
        if (!emails.empty()) {
          raw = emails.front().substr(emails.front().find('@') + 1);
          break;
        }
      }
    }
    const std::string domain = url_host_of(raw);
    if (!valid_domain(domain)) return bad_parameters("a valid domain (example.com) is required");

    const std::string retrieved = utc_now_iso8601();
    int last_status = 0;
    bool any_success = false;

    const auto record = [&](const std::string& key, const std::string& title,
                            const std::vector<std::string>& values, const std::string& source,
                            Json extra = Json::object()) {
      if (values.empty()) return;
      extra["count"] = static_cast<std::int64_t>(values.size());
      extra["values"] = Json::array();
      for (const std::string& value : values) extra["values"].push_back(value);
      result.findings.push_back(external(key, title, join(values, "\n", 25), source, retrieved,
                                         std::move(extra)));
      any_success = true;
    };

    const std::string doh = "https://cloudflare-dns.com/dns-query?name=";
    record("dns.a", "A records", dns_query(domain, "A", &last_status), doh + domain + "&type=A");
    record("dns.aaaa", "AAAA records", dns_query(domain, "AAAA", &last_status),
           doh + domain + "&type=AAAA");
    record("dns.mx", "MX records", dns_query(domain, "MX", &last_status),
           doh + domain + "&type=MX");
    record("dns.ns", "NS records", dns_query(domain, "NS", &last_status),
           doh + domain + "&type=NS");
    record("dns.cname", "CNAME records", dns_query(domain, "CNAME", &last_status),
           doh + domain + "&type=CNAME");
    const std::vector<std::string> txt = dns_query(domain, "TXT", &last_status);
    record("dns.txt", "TXT records", txt, doh + domain + "&type=TXT");

    std::vector<std::string> spf;
    for (const std::string& value : txt) {
      if (value.rfind("v=spf1", 0) == 0) spf.push_back(value);
    }
    record("dns.spf", "SPF policy", spf, doh + domain + "&type=TXT");
    record("dns.dmarc", "DMARC policy", dns_query("_dmarc." + domain, "TXT", &last_status),
           doh + "_dmarc." + domain + "&type=TXT");

    const std::string rdap_url = "https://rdap.org/domain/" + domain;
    const HttpOutcome rdap = http_get(rdap_url, 20000);
    if (rdap.ok) {
      const auto parsed = Json::parse(rdap.body);
      if (parsed.has_value()) {
        std::vector<std::string> events;
        for (const Json& event : parsed->at("events").items()) {
          const std::string action = json_string(event, "eventAction");
          const std::string date = json_string(event, "eventDate");
          if (!action.empty()) events.push_back(action + ": " + date);
        }
        record("whois.events", "Registration events", events, rdap_url);
        std::vector<std::string> statuses;
        for (const Json& entry : parsed->at("status").items()) {
          if (entry.is_string()) statuses.push_back(entry.as_string());
        }
        record("whois.status", "Registry status", statuses, rdap_url);
        std::vector<std::string> nameservers;
        for (const Json& entry : parsed->at("nameservers").items()) {
          const std::string name = json_string(entry, "ldhName");
          if (!name.empty()) nameservers.push_back(to_lower(name));
        }
        record("whois.nameservers", "Delegated nameservers", nameservers, rdap_url);
        std::vector<std::string> registrar;
        for (const Json& entity : parsed->at("entities").items()) {
          bool is_registrar = false;
          for (const Json& role : entity.at("roles").items()) {
            if (role.is_string() && role.as_string() == "registrar") is_registrar = true;
          }
          if (!is_registrar) continue;
          const std::string handle = json_string(entity, "handle");
          if (!handle.empty()) registrar.push_back(handle);
          for (const Json& entry : entity.at("vcardArray").at(1).items()) {
            if (entry.at(0).is_string() && entry.at(0).as_string() == "fn") {
              const std::string name = entry.at(3).as_string_or("");
              if (!name.empty()) registrar.push_back(name);
            }
          }
        }
        record("whois.registrar", "Registrar", registrar, rdap_url);
      }
    }

    const std::string crt_url = "https://crt.sh/?q=%25." + percent_encode(domain) + "&output=json";
    const HttpOutcome crt = http_get(crt_url, 25000);
    if (crt.ok && crt.body.size() < (4u << 20)) {
      const auto parsed = Json::parse(crt.body);
      if (parsed.has_value()) {
        std::set<std::string> names;
        Json certificates = Json::array();
        for (const Json& entry : parsed->items()) {
          std::string name_value = json_string(entry, "name_value");
          std::string cursor = name_value;
          std::size_t newline = cursor.find('\n');
          while (newline != std::string::npos) {
            const std::string piece = to_lower(modules::trim(cursor.substr(0, newline)));
            if (!piece.empty() && piece.find("..") == std::string::npos) names.insert(piece);
            cursor.erase(0, newline + 1);
            newline = cursor.find('\n');
          }
          const std::string piece = to_lower(modules::trim(cursor));
          if (!piece.empty()) names.insert(piece);
          if (certificates.size() < 8) {
            Json certificate = Json::object();
            certificate["name"] = chain_first_line(name_value);
            certificate["issuer"] = json_string(entry, "issuer_name");
            certificate["not_before"] = json_string(entry, "not_before");
            certificates.push_back(std::move(certificate));
          }
        }
        std::vector<std::string> subdomains(names.begin(), names.end());
        Json extra = Json::object();
        extra["certificates"] = certificates;
        record("ct.subdomains", "Certificate-transparency names", subdomains, crt_url,
               std::move(extra));
      }
    }

    const std::string wayback_url =
        "https://archive.org/wayback/available?url=" + percent_encode(domain);
    const HttpOutcome wayback = http_get(wayback_url, 15000);
    if (wayback.ok) {
      const auto parsed = Json::parse(wayback.body);
      if (parsed.has_value()) {
        const Json& closest = parsed->at("archived_snapshots").at("closest");
        if (closest.is_object()) {
          Json extra = Json::object();
          extra["timestamp"] = json_string(closest, "timestamp");
          extra["snapshot_url"] = json_string(closest, "url");
          result.findings.push_back(external(
              "archive.snapshot", "Wayback machine snapshot",
              json_string(closest, "timestamp") + " · " + json_string(closest, "url"),
              wayback_url, retrieved, std::move(extra)));
          any_success = true;
        }
      }
    }

    const std::vector<std::string> addresses = dns_query(domain, "A", &last_status);
    if (!addresses.empty()) {
      const std::string ip = addresses.front();
      const std::string geo_url = "https://ipwho.is/" + percent_encode(ip);
      const HttpOutcome geo = http_get(geo_url, 15000);
      if (geo.ok) {
        const auto parsed = Json::parse(geo.body);
        if (parsed.has_value() && parsed->at("success").as_bool(false)) {
          Json extra = Json::object();
          extra["ip"] = ip;
          extra["country"] = json_string(*parsed, "country");
          extra["region"] = json_string(*parsed, "region");
          extra["city"] = json_string(*parsed, "city");
          extra["latitude"] = parsed->at("latitude").as_double(0.0);
          extra["longitude"] = parsed->at("longitude").as_double(0.0);
          extra["isp"] = json_string(parsed->at("connection"), "isp");
          extra["asn"] = parsed->at("connection").at("asn").as_int64(0);
          result.findings.push_back(external(
              "ip.geolocation", "Hosting IP geolocation",
              json_string(*parsed, "city") + ", " + json_string(*parsed, "country"), geo_url,
              retrieved, std::move(extra)));
          any_success = true;
        }
      }
    }

    if (!any_success) {
      return fail(HttpStatus::GatewayTimeout, "EXTERNAL_LOOKUP_FAILED",
                  "no public source answered for " + domain +
                      (last_status != 0 ? " (last DNS status " + std::to_string(last_status) + ")"
                                        : ""));
    }
    result.meta["domain"] = domain;
    result.meta["sources"] = Json::array({"cloudflare-dns", "rdap.org", "crt.sh", "archive.org",
                                          "ipwho.is"});
    result.meta["note"] =
        "Registration and DNS data are external records that change over time; the retrieval "
        "timestamp is part of the citation.";
    result.success = true;
    return result;
  }

 private:
  static std::string chain_first_line(const std::string& value) {
    const std::size_t newline = value.find('\n');
    return newline == std::string::npos ? value : value.substr(0, newline);
  }
};

class MapWeave final : public ModuleBase {
 public:
  MapWeave()
      : ModuleBase(59, "MapWeave", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Cross-references coordinates across Google, OpenStreetMap, Esri, Bing, "
                   "Sentinel and NASA, and pulls two dated satellite frames for visual change "
                   "review.",
                   "provider deep links + NASA GIBS/Esri WMS-export frames with SHA-256 binding",
                   true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    double latitude = param_double(context, "latitude", 0.0);
    double longitude = param_double(context, "longitude", 0.0);
    if (std::abs(latitude) < 1e-9 && std::abs(longitude) < 1e-9) {
      const std::string query = param_string(context, "coordinates");
      const std::vector<Coordinate> parsed = scan_coordinates(query);
      if (parsed.empty()) {
        return bad_parameters("latitude and longitude (WGS84 decimal degrees) are required");
      }
      latitude = parsed.front().latitude;
      longitude = parsed.front().longitude;
    }
    if (std::abs(latitude) > 90.0 || std::abs(longitude) > 180.0) {
      return bad_parameters("latitude must be within -90..90 and longitude within -180..180");
    }

    char point[64];
    std::snprintf(point, sizeof(point), "%.6f,%.6f", latitude, longitude);
    char fixed[32];
    std::snprintf(fixed, sizeof(fixed), "%.5f", latitude);
    const std::string lat = fixed;
    std::snprintf(fixed, sizeof(fixed), "%.5f", longitude);
    const std::string lon = fixed;

    Json providers = Json::array();
    const auto add_provider = [&](const char* name, const std::string& url, const char* kind) {
      Json item = Json::object();
      item["name"] = name;
      item["url"] = url;
      item["kind"] = kind;
      providers.push_back(item);
    };
    add_provider("Google Maps (satellite)",
                 "https://www.google.com/maps/@" + lat + "," + lon + ",18z/data=!3m1!1e3",
                 "satellite");
    add_provider("Google Maps (street view)",
                 "https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=" + lat + "," + lon,
                 "street");
    add_provider("Google Earth (historical imagery)",
                 "https://earth.google.com/web/@" + lat + "," + lon + ",0a,1200d,35y,0h,0t,0r",
                 "history");
    add_provider("OpenStreetMap", "https://www.openstreetmap.org/#map=18/" + lat + "/" + lon,
                 "map");
    add_provider("Esri World Imagery",
                 "https://www.arcgis.com/home/webmap/viewer.html?webmap=&center=" + lon + "," + lat +
                     "&level=17",
                 "satellite");
    add_provider("Bing Maps (aerial)",
                 "https://www.bing.com/maps?cp=" + lat + "~" + lon + "&lvl=18&style=a", "satellite");
    add_provider("Yandex Maps (satellite)",
                 "https://yandex.com/maps/?ll=" + lon + "%2C" + lat + "&z=18&l=sat", "satellite");
    add_provider("Sentinel Hub EO Browser",
                 "https://apps.sentinel-hub.com/eo-browser/?lat=" + lat + "&lng=" + lon + "&zoom=16",
                 "satellite");
    add_provider("NASA Worldview",
                 "https://worldview.earthdata.nasa.gov/?v=" + std::to_string(longitude - 0.05) +
                     "," + std::to_string(latitude - 0.05) + "," +
                     std::to_string(longitude + 0.05) + "," +
                     std::to_string(latitude + 0.05) + "&l=Reference_Labels_15m(hidden),Reference_Features_15m(hidden),Coastlines_15m,VIIRS_SNPP_CorrectedReflectance_TrueColor",
                 "satellite");
    add_provider("Copernicus Browser",
                 "https://browser.dataspace.copernicus.eu/?zoom=16&lat=" + lat + "&lng=" + lon,
                 "satellite");
    add_provider("SunCalc (shadow geometry)",
                 "https://www.suncalc.org/#/" + lat + "," + lon + ",17", "analysis");

    Json link_data = Json::object();
    link_data["count"] = static_cast<std::int64_t>(providers.size());
    link_data["latitude"] = latitude;
    link_data["longitude"] = longitude;
    link_data["providers"] = providers;
    result.findings.push_back(direct("geo.providers", "Map and satellite cross-reference",
                                     "10 services for " + std::string(point), std::move(link_data),
                                     1.0));

    const double span = std::max(0.004, std::min(0.05, param_double(context, "span_degrees", 0.008)));
    char bbox[128];
    std::snprintf(bbox, sizeof(bbox), "%.6f,%.6f,%.6f,%.6f", longitude - span, latitude - span,
                  longitude + span, latitude + span);
    const std::string date_a = param_string(context, "date_a", today_utc(16));
    const std::string date_b = param_string(context, "date_b", today_utc(2));

    const auto fetch_frame = [&](const std::string& provider, const std::string& url,
                                 const std::string& date) {
      const HttpOutcome frame = http_get(url, 30000, "image/jpeg,image/png;q=0.9,*/*;q=0.5");
      if (!frame.ok || frame.body.empty()) return;
      if (frame.body.size() > 1200000) return;
      Json data = Json::object();
      data["provider"] = provider;
      data["date"] = date;
      data["bbox"] = bbox;
      data["bytes"] = static_cast<std::int64_t>(frame.body.size());
      data["sha256"] = crypto::to_hex(
          crypto::sha256(frame.body.data(), frame.body.size()));
      const std::vector<std::uint8_t> bytes(frame.body.begin(), frame.body.end());
      data["image_base64"] = base64_encode(bytes);
      data["image_url"] = url;
      result.findings.push_back(external(
          "geo.frame", "Satellite frame · " + provider,
          date + " · " + std::to_string(frame.body.size()) + " bytes · sha256 " +
              data["sha256"].as_string().substr(0, 16),
          url, utc_now_iso8601(), std::move(data)));
    };

    if (param_bool(context, "collect_frames", true)) {
      for (const std::string& date : {date_a, date_b}) {
        fetch_frame("NASA GIBS / VIIRS true colour",
                    "https://gibs.earthdata.nasa.gov/wms/epsg4326/best/wms.cgi?SERVICE=WMS&"
                    "REQUEST=GetMap&VERSION=1.1.1&LAYERS=VIIRS_SNPP_CorrectedReflectance_TrueColor"
                    "&STYLE=&FORMAT=image/jpeg&SRS=EPSG:4326&BBOX=" +
                        std::string(bbox) + "&WIDTH=640&HEIGHT=640&TIME=" + date,
                    date);
      }
      fetch_frame("Esri World Imagery (latest)",
                  "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/"
                  "export?bbox=" +
                      std::string(bbox) +
                      "&bboxSR=4326&imageSR=4326&size=640,640&format=jpg&f=image",
                  "latest");
    }

    result.meta["latitude"] = latitude;
    result.meta["longitude"] = longitude;
    result.meta["date_a"] = date_a;
    result.meta["date_b"] = date_b;
    result.meta["bbox"] = bbox;
    result.meta["note"] =
        "Frames are dated public satellite products, not live surveillance. Cloud cover and "
        "revisit gaps can make two dates look different without ground change.";
    result.success = true;
    return result;
  }
};

class DossierParse final : public ModuleBase {
 public:
  DossierParse()
      : ModuleBase(60, "DossierParse", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Extracts text, page counts and document metadata from case PDFs so the "
                   "investigator can read them; reports scanned documents honestly.",
                   "PDF object walk + in-tree DEFLATE + text-operator decoder", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::vector<const EvidenceRef*> documents = modules::evidence_where(context, is_pdf);
    if (documents.empty()) return no_evidence();

    int parsed_documents = 0;
    int scanned_documents = 0;
    int pages = 0;
    std::size_t characters = 0;
    Json manifest = Json::array();
    for (const EvidenceRef* evidence : documents) {
      pdf::PdfText parsed = pdf::extract(evidence->blob_path);
      Json entry = Json::object();
      entry["name"] = evidence->name;
      entry["sha256"] = evidence->sha256;
      entry["pages"] = parsed.page_count;
      entry["characters"] = static_cast<std::int64_t>(parsed.characters);
      entry["text_layer"] = parsed.has_text_layer;
      if (!parsed.ok && !parsed.error.empty()) entry["error"] = parsed.error;
      manifest.push_back(entry);

      if (!parsed.ok) continue;
      ++parsed_documents;
      pages += parsed.page_count;
      characters += parsed.characters;

      Json metadata = Json::object();
      for (const auto& [key, value] : parsed.info) metadata[key] = value;
      Json document_data = Json::object();
      document_data["name"] = evidence->name;
      document_data["pages"] = parsed.page_count;
      document_data["characters"] = static_cast<std::int64_t>(parsed.characters);
      document_data["text_layer"] = parsed.has_text_layer;
      document_data["metadata"] = metadata;
      result.findings.push_back(direct(
          "pdf.document", "PDF document parsed",
          evidence->name + " · " + std::to_string(parsed.page_count) + " page" +
              (parsed.page_count == 1 ? "" : "s"),
          std::move(document_data), 0.98));

      if (!metadata.empty()) {
        Json metadata_finding = Json::object();
        metadata_finding["metadata"] = metadata;
        result.findings.push_back(direct("pdf.metadata", "Document metadata",
                                         join({json_string(metadata, "Title"),
                                               json_string(metadata, "Author"),
                                               json_string(metadata, "Producer")},
                                              " · ", 3),
                                         std::move(metadata_finding), 0.95));
      }

      if (parsed.has_text_layer) {
        std::string excerpt = parsed.text;
        const std::size_t limit = static_cast<std::size_t>(
            std::min<std::int64_t>(12000, std::max<std::int64_t>(500, param_int64(context, "excerpt_chars", 6000))));
        bool truncated = false;
        if (excerpt.size() > limit) {
          excerpt.resize(limit);
          truncated = true;
        }
        Json text_data = Json::object();
        text_data["name"] = evidence->name;
        text_data["characters"] = static_cast<std::int64_t>(parsed.characters);
        text_data["truncated"] = truncated;
        text_data["text"] = excerpt;
        result.findings.push_back(direct(
            "pdf.text", "Extracted text layer",
            excerpt.substr(0, 240) + (excerpt.size() > 240 ? "…" : ""), std::move(text_data),
            0.9));
      } else {
        ++scanned_documents;
        result.findings.push_back(hypothesis(
            "pdf.no_text_layer", "No machine-readable text layer",
            evidence->name + ": " + (parsed.error.empty() ? "no text operators found" : parsed.error),
            Json::object(), 0.4));
      }
    }

    Json summary = Json::object();
    summary["documents"] = static_cast<std::int64_t>(documents.size());
    summary["parsed"] = parsed_documents;
    summary["scanned_without_text"] = scanned_documents;
    summary["pages"] = pages;
    summary["characters"] = static_cast<std::int64_t>(characters);
    summary["manifest"] = manifest;
    result.findings.push_back(direct("pdf.summary", "Document intake summary",
                                     std::to_string(parsed_documents) + " of " +
                                         std::to_string(documents.size()) + " documents parsed",
                                     std::move(summary), 0.95));
    result.meta["documents"] = static_cast<std::int64_t>(documents.size());
    result.meta["documents_parsed"] = static_cast<std::int64_t>(parsed_documents);
    result.meta["pages"] = pages;
    result.meta["characters"] = static_cast<std::int64_t>(characters);
    result.meta["note"] =
        "Text is extracted deterministically; no OCR is performed. A scanned PDF stays visible as "
        "evidence with its dual hashes even when no text layer exists.";
    result.success = true;
    return result;
  }
};

struct CountryCode {
  const char* code;
  const char* country;
};

constexpr std::array<CountryCode, 62> kCountryCodes = {{
    {"1", "United States / Canada"}, {"7", "Russia / Kazakhstan"}, {"20", "Egypt"},
    {"27", "South Africa"},          {"30", "Greece"},               {"31", "Netherlands"},
    {"32", "Belgium"},               {"33", "France"},               {"34", "Spain"},
    {"36", "Hungary"},               {"39", "Italy"},                {"40", "Romania"},
    {"41", "Switzerland"},           {"43", "Austria"},              {"44", "United Kingdom"},
    {"45", "Denmark"},               {"46", "Sweden"},               {"47", "Norway"},
    {"48", "Poland"},                {"49", "Germany"},              {"51", "Peru"},
    {"52", "Mexico"},                {"54", "Argentina"},            {"55", "Brazil"},
    {"56", "Chile"},                 {"57", "Colombia"},             {"60", "Malaysia"},
    {"61", "Australia"},             {"62", "Indonesia"},            {"63", "Philippines"},
    {"64", "New Zealand"},           {"65", "Singapore"},            {"66", "Thailand"},
    {"81", "Japan"},                 {"82", "South Korea"},          {"84", "Vietnam"},
    {"86", "China"},                 {"90", "Turkey"},               {"91", "India"},
    {"92", "Pakistan"},              {"94", "Sri Lanka"},            {"95", "Myanmar"},
    {"98", "Iran"},                  {"212", "Morocco"},             {"213", "Algeria"},
    {"216", "Tunisia"},              {"218", "Libya"},               {"220", "Gambia"},
    {"233", "Ghana"},                {"234", "Nigeria"},             {"254", "Kenya"},
    {"255", "Tanzania"},             {"256", "Uganda"},              {"263", "Zimbabwe"},
    {"351", "Portugal"},             {"353", "Ireland"},             {"358", "Finland"},
    {"370", "Lithuania"},            {"371", "Latvia"},              {"380", "Ukraine"},
    {"420", "Czechia"},              {"971", "United Arab Emirates"},
}};

class ContactWeave final : public ModuleBase {
 public:
  ContactWeave()
      : ModuleBase(61, "ContactWeave", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Contact intelligence: normalises email and phone identifiers, derives "
                   "country/region, Gravatar existence and deterministic search pivots.",
                   "E.164 parsing with a calling-code table, MD5 Gravatar lookup, query "
                   "constructors",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string email = param_string(context, "email");
    std::string phone = param_string(context, "phone");
    std::string name = param_string(context, "name");

    if (email.empty() && phone.empty() && name.empty()) {
      for (const EvidenceRef* evidence : modules::text_evidence(context)) {
        const std::string text = read_text(context, *evidence, 256u << 10);
        const std::vector<std::string> emails = modules::extract_emails(text);
        if (!emails.empty() && email.empty()) email = emails.front();
        const std::vector<std::string> phones = scan_phones(text);
        if (!phones.empty() && phone.empty()) phone = phones.front();
      }
    }
    if (email.empty() && phone.empty() && name.empty()) {
      return bad_parameters("supply email, phone or name (or add text evidence containing one)");
    }

    if (!email.empty()) {
      email = to_lower(modules::trim(email));
      if (email.size() > 254 || email.find('@') == std::string::npos) {
        return bad_parameters("email is not a valid address");
      }
      const std::string local = email.substr(0, email.find('@'));
      const std::string domain = email.substr(email.find('@') + 1);
      const std::string provider = domain == "gmail.com"        ? "Google Gmail"
                                   : domain == "outlook.com" || domain == "hotmail.com"
                                       ? "Microsoft"
                                   : domain == "proton.me" || domain == "protonmail.com"
                                       ? "Proton"
                                   : domain == "yahoo.com"      ? "Yahoo"
                                   : domain == "icloud.com"     ? "Apple iCloud"
                                                                : "custom domain";
      const std::string gravatar = md5_hex(email);
      Json data = Json::object();
      data["email"] = email;
      data["local_part"] = local;
      data["domain"] = domain;
      data["provider"] = provider;
      data["gravatar_hash"] = gravatar;
      data["gravatar_url"] = "https://gravatar.com/avatar/" + gravatar + "?d=404";
      data["hIBP_url"] = "https://haveibeenpwned.com/account/" + percent_encode(email);
      result.findings.push_back(
          direct("contact.email", "Email identifier normalised", email, std::move(data), 0.95));

      if (context.policy.allow_external_transmission) {
        const std::string url = "https://gravatar.com/avatar/" + gravatar + "?d=404";
        const HttpOutcome avatar = http_get(url, 12000, "image/*,*/*;q=0.5");
        if (avatar.status == 200) {
          Json avatar_data = Json::object();
          avatar_data["gravatar_hash"] = gravatar;
          avatar_data["status"] = avatar.status;
          avatar_data["verification"] = "gravatar_http_200";
          result.findings.push_back(external("contact.gravatar", "Gravatar profile exists",
                                             email, "https://gravatar.com/" + gravatar,
                                             utc_now_utc(), std::move(avatar_data)));
        } else if (avatar.status == 404) {
          result.findings.push_back(hypothesis("contact.gravatar", "No Gravatar for this address",
                                               "HTTP 404 at gravatar.com/avatar/" + gravatar,
                                               Json::object(), 0.7));
        }
      }
    }

    if (!phone.empty()) {
      std::string digits;
      for (const char character : phone) {
        if (std::isdigit(static_cast<unsigned char>(character)) != 0) digits.push_back(character);
      }
      if (digits.size() < 8 || digits.size() > 15) {
        return bad_parameters("phone must contain 8-15 digits");
      }
      std::string country = "unknown";
      std::string code;
      for (const CountryCode& entry : kCountryCodes) {
        const std::string candidate = entry.code;
        if (digits.rfind(candidate, 0) == 0 && candidate.size() > code.size()) {
          code = candidate;
          country = entry.country;
        }
      }
      const std::string e164 = "+" + digits;
      Json data = Json::object();
      data["e164"] = e164;
      data["country"] = country;
      data["calling_code"] = code.empty() ? "" : "+" + code;
      data["national_number"] = code.empty() ? digits : digits.substr(code.size());
      data["links"] = Json::array({std::string("https://wa.me/") + digits,
                                   std::string("https://t.me/") + digits,
                                   "https://www.google.com/search?q=%22" + digits + "%22",
                                   "https://www.truecaller.com/search/global/" + digits});
      result.findings.push_back(direct("contact.phone", "Phone identifier normalised",
                                       e164 + (country == "unknown" ? "" : " · " + country),
                                       std::move(data), 0.9));
    }

    if (!name.empty()) {
      const std::string trimmed = modules::trim(name);
      if (trimmed.size() < 2) return bad_parameters("name is too short");
      const std::string encoded = percent_encode(trimmed);
      Json variants = Json::array();
      const std::vector<std::string> parts = modules::split(trimmed, ' ');
      if (parts.size() >= 2) {
        variants.push_back(parts.front() + " " + parts.back());
        variants.push_back(parts.back() + " " + parts.front());
        variants.push_back(std::string(1, parts.front()[0]) + ". " + parts.back());
        variants.push_back(parts.front() + " " + std::string(1, parts.back()[0]) + ".");
        variants.push_back(parts.front() + parts.back());
      }
      Json data = Json::object();
      data["name"] = trimmed;
      data["variants"] = variants;
      data["queries"] = Json::array(
          {std::string("https://www.google.com/search?q=%22") + encoded + "%22",
           std::string("https://www.bing.com/search?q=%22") + encoded + "%22",
           std::string("https://yandex.com/search/?text=%22") + encoded + "%22",
           std::string("https://duckduckgo.com/?q=%22") + encoded + "%22",
           std::string("https://www.linkedin.com/search/results/people/?keywords=") + encoded,
           std::string("https://www.facebook.com/search/people/?q=") + encoded,
           std::string("https://x.com/search?q=%22") + encoded + "%22&f=user"});
      result.findings.push_back(direct("contact.name", "Name search constructors", trimmed,
                                       std::move(data), 0.9));

      if (!email.empty() && email.find('@') != std::string::npos && parts.size() >= 2) {
        const std::string domain = email.substr(email.find('@') + 1);
        const std::string first = to_lower(parts.front());
        const std::string last = to_lower(parts.back());
        Json permutations = Json::array();
        for (const std::string& pattern :
             {first + "." + last, first + last, std::string(1, first[0]) + last,
              first + "." + std::string(1, last[0]), first + "_" + last}) {
          permutations.push_back(pattern + "@" + domain);
        }
        Json permutation_data = Json::object();
        permutation_data["domain"] = domain;
        permutation_data["addresses"] = permutations;
        result.findings.push_back(
            direct("contact.email_permutations", "Corporate address permutations",
                   std::to_string(permutations.size()) + " patterns at " + domain,
                   std::move(permutation_data), 0.6));
      }
    }

    result.meta["note"] =
        "Identifier normalisation is deterministic. Country attribution comes from the calling "
        "code prefix and does not prove the subscriber's location.";
    result.success = true;
    return result;
  }

 private:
  static std::string utc_now_utc() { return utc_now_iso8601(); }
};

}  // namespace

void register_osint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<SignalGrep>());
  registry.add(std::make_unique<MeshTrace>());
  registry.add(std::make_unique<DomainLens>());
  registry.add(std::make_unique<MapWeave>());
  registry.add(std::make_unique<DossierParse>());
  registry.add(std::make_unique<ContactWeave>());
}

}  // namespace uiiicrde
