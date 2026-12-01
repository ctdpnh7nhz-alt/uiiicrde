#include "uiiicrde/modules/module_helpers.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fstream>
#include <set>

namespace uiiicrde::modules {
namespace {

bool has_media_type(const EvidenceRef& evidence, std::string_view prefix) {
  return evidence.media_type.rfind(prefix, 0) == 0;
}

bool is_text_extension(std::string_view name) {
  const auto dot = name.rfind('.');
  if (dot == std::string_view::npos) return false;
  const std::string extension = to_lower(name.substr(dot + 1));
  static const std::set<std::string> kText = {"txt", "log",  "csv",  "json", "html", "htm",
                                              "eml", "xml",  "md",   "js",   "css",  "pem",
                                              "crt", "pub",  "yaml", "yml",  "sql",  "ini",
                                              "conf", "php", "py",   "sh"};
  return kText.count(extension) != 0;
}

std::string strip_trailing(const std::string& value) {
  std::size_t end = value.size();
  while (end > 0 && (value[end - 1] == '"' || value[end - 1] == '\'' || value[end - 1] == ')' ||
                     value[end - 1] == ']' || value[end - 1] == '}' || value[end - 1] == '.' ||
                     value[end - 1] == ',' || value[end - 1] == ';')) {
    --end;
  }
  return value.substr(0, end);
}

std::string strip_leading(const std::string& value) {
  std::size_t start = 0;
  while (start < value.size() && (value[start] == '"' || value[start] == '\'' || value[start] == '(' ||
                                  value[start] == '<' || value[start] == '[' || value[start] == '{')) {
    ++start;
  }
  return value.substr(start);
}

std::vector<std::string> unique_preserve(std::vector<std::string> values, std::size_t limit = 256) {
  std::vector<std::string> unique;
  std::set<std::string> seen;
  for (std::string& value : values) {
    if (value.empty()) continue;
    if (!seen.insert(value).second) continue;
    unique.push_back(std::move(value));
    if (unique.size() >= limit) break;
  }
  return unique;
}

std::string read_file_prefix(const std::filesystem::path& path, std::size_t max_bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return {};
  std::string buffer(max_bytes, '\0');
  input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
  buffer.resize(static_cast<std::size_t>(input.gcount()));
  return buffer;
}

}  // namespace

std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string trim(std::string_view text) {
  std::size_t start = 0;
  std::size_t end = text.size();
  while (start < end && std::isspace(static_cast<unsigned char>(text[start])) != 0) ++start;
  while (end > start && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) --end;
  return std::string(text.substr(start, end - start));
}

std::vector<std::string> split(std::string_view text, char delimiter) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t end = text.find(delimiter, start);
    if (end == std::string_view::npos) {
      parts.emplace_back(text.substr(start));
      break;
    }
    parts.emplace_back(text.substr(start, end - start));
    start = end + 1;
  }
  return parts;
}

std::vector<std::string> split_lines(std::string_view text) {
  std::vector<std::string> lines;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t end = text.find('\n', start);
    if (end == std::string_view::npos) end = text.size();
    std::string line(text.substr(start, end - start));
    if (!line.empty() && line.back() == '\r') line.pop_back();
    lines.push_back(std::move(line));
    if (end == text.size()) break;
    start = end + 1;
  }
  return lines;
}

std::string join(const std::vector<std::string>& values, std::string_view separator,
                 std::size_t limit) {
  std::string out;
  const std::size_t count = std::min(values.size(), limit);
  for (std::size_t i = 0; i < count; ++i) {
    if (i != 0) out += separator;
    out += values[i];
  }
  if (values.size() > count) out += std::string(separator) + "...";
  return out;
}

std::optional<double> parse_double(std::string_view text) {
  const std::string value = trim(text);
  if (value.empty()) return std::nullopt;
  char* end = nullptr;
  const double parsed = std::strtod(value.c_str(), &end);
  if (end == nullptr || *end != '\0') return std::nullopt;
  return parsed;
}

std::optional<std::int64_t> parse_int64(std::string_view text) {
  const std::string value = trim(text);
  if (value.empty()) return std::nullopt;
  char* end = nullptr;
  const long long parsed = std::strtoll(value.c_str(), &end, 10);
  if (end == nullptr || *end != '\0') return std::nullopt;
  return static_cast<std::int64_t>(parsed);
}

std::optional<std::int64_t> parse_iso8601_millis(std::string_view text) {
  const std::string value = trim(text);
  if (value.size() < 19) return std::nullopt;
  std::tm tm{};
  int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
  if (std::sscanf(value.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &year, &month, &day, &hour, &minute,
                  &second) != 6) {
    if (std::sscanf(value.c_str(), "%4d-%2d-%2d %2d:%2d:%2d", &year, &month, &day, &hour, &minute,
                    &second) != 6) {
      return std::nullopt;
    }
  }
  tm.tm_year = year - 1900;
  tm.tm_mon = month - 1;
  tm.tm_mday = day;
  tm.tm_hour = hour;
  tm.tm_min = minute;
  tm.tm_sec = second;
#if defined(_WIN32)
  const std::time_t seconds = _mkgmtime(&tm);
#else
  const std::time_t seconds = timegm(&tm);
#endif
  if (seconds == static_cast<std::time_t>(-1)) return std::nullopt;
  std::int64_t millis = static_cast<std::int64_t>(seconds) * 1000;
  const std::size_t dot = value.find('.');
  if (dot != std::string::npos && dot + 1 < value.size()) {
    int fraction = 0;
    int digits = 0;
    for (std::size_t i = dot + 1; i < value.size() && digits < 3; ++i, ++digits) {
      if (value[i] < '0' || value[i] > '9') break;
      fraction = fraction * 10 + (value[i] - '0');
    }
    while (digits < 3) {
      fraction *= 10;
      ++digits;
    }
    millis += fraction;
  }
  return millis;
}

Json param(const ModuleContext& context, std::string_view key, Json fallback) {
  const Json& value = context.params.at(key);
  return value.is_null() ? std::move(fallback) : value;
}

double param_double(const ModuleContext& context, std::string_view key, double fallback) {
  const Json& value = context.params.at(key);
  if (value.is_number()) return value.as_double();
  if (value.is_string()) {
    const auto parsed = parse_double(value.as_string());
    return parsed.value_or(fallback);
  }
  return fallback;
}

std::int64_t param_int64(const ModuleContext& context, std::string_view key,
                         std::int64_t fallback) {
  const Json& value = context.params.at(key);
  if (value.is_number()) return value.as_int64();
  if (value.is_string()) {
    const auto parsed = parse_int64(value.as_string());
    return parsed.value_or(fallback);
  }
  return fallback;
}

std::string param_string(const ModuleContext& context, std::string_view key, std::string fallback) {
  const Json& value = context.params.at(key);
  return value.is_string() ? value.as_string() : std::move(fallback);
}

bool param_bool(const ModuleContext& context, std::string_view key, bool fallback) {
  const Json& value = context.params.at(key);
  return value.is_bool() ? value.as_bool() : fallback;
}

std::vector<std::string> param_string_array(const ModuleContext& context, std::string_view key) {
  std::vector<std::string> values;
  const Json& array = context.params.at(key);
  if (!array.is_array()) {
    if (array.is_string()) values.push_back(array.as_string());
    return values;
  }
  for (const Json& item : array.items()) {
    if (item.is_string()) values.push_back(item.as_string());
    else if (item.is_number()) values.push_back(std::to_string(item.as_int64()));
  }
  return values;
}

bool looks_like_text(const EvidenceRef& evidence) {
  return has_media_type(evidence, "text/") || has_media_type(evidence, "application/json") ||
         has_media_type(evidence, "message/") || has_media_type(evidence, "application/xml") ||
         is_text_extension(evidence.name);
}

bool looks_like_image(const EvidenceRef& evidence) {
  return has_media_type(evidence, "image/") || [&] {
    const std::string name = to_lower(evidence.name);
    return name.size() > 4 && (name.rfind(".jpg") == name.size() - 4 ||
                               name.rfind(".png") == name.size() - 4 ||
                               name.rfind(".bmp") == name.size() - 4 ||
                               name.rfind(".pgm") == name.size() - 4 ||
                               name.rfind(".ppm") == name.size() - 4);
  }();
}

bool looks_like_audio(const EvidenceRef& evidence) {
  return has_media_type(evidence, "audio/") || [&] {
    const std::string name = to_lower(evidence.name);
    return name.size() > 4 && name.rfind(".wav") == name.size() - 4;
  }();
}

bool looks_like_csv(const EvidenceRef& evidence) {
  const std::string name = to_lower(evidence.name);
  return name.size() > 4 && name.rfind(".csv") == name.size() - 4;
}

std::vector<const EvidenceRef*> evidence_where(const ModuleContext& context,
                                               bool (*predicate)(const EvidenceRef&)) {
  std::vector<const EvidenceRef*> selected;
  for (const EvidenceRef& evidence : context.evidence) {
    if (predicate == nullptr || predicate(evidence)) selected.push_back(&evidence);
  }
  return selected;
}

std::vector<const EvidenceRef*> text_evidence(const ModuleContext& context) {
  return evidence_where(context, looks_like_text);
}

std::vector<const EvidenceRef*> image_evidence(const ModuleContext& context) {
  return evidence_where(context, looks_like_image);
}

std::vector<const EvidenceRef*> audio_evidence(const ModuleContext& context) {
  return evidence_where(context, looks_like_audio);
}

std::optional<std::vector<std::uint8_t>> read_bytes(const ModuleContext& context,
                                                    const EvidenceRef& evidence,
                                                    std::size_t max_bytes) {
  std::error_code ec;
  const auto size = std::filesystem::file_size(evidence.blob_path, ec);
  if (ec || size > max_bytes) return std::nullopt;
  std::ifstream input(evidence.blob_path, std::ios::binary);
  if (!input) return std::nullopt;
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  bytes.resize(static_cast<std::size_t>(input.gcount()));
  if (bytes.empty()) return std::nullopt;
  (void)context;
  return bytes;
}

std::string read_text(const ModuleContext& context, const EvidenceRef& evidence,
                      std::size_t max_bytes) {
  const std::size_t limit = std::min(max_bytes, context.max_input_bytes);
  return read_file_prefix(evidence.blob_path, limit);
}

std::optional<imaging::ImageInfo> inspect(const ModuleContext& context,
                                          const EvidenceRef& evidence) {
  (void)context;
  const imaging::ImageInfo info = imaging::inspect_image(evidence.blob_path);
  if (!info.ok) return std::nullopt;
  return info;
}

std::optional<imaging::GrayImage> load_gray(const ModuleContext& context,
                                            const EvidenceRef& evidence) {
  (void)context;
  std::string error;
  return imaging::load_image(evidence.blob_path, &error);
}

std::optional<imaging::RgbImage> load_rgb(const ModuleContext& context,
                                          const EvidenceRef& evidence) {
  (void)context;
  std::string error;
  return imaging::load_rgb_image(evidence.blob_path, &error);
}

std::optional<std::size_t> CsvTable::column(std::string_view name) const {
  const std::string needle = to_lower(trim(name));
  for (std::size_t i = 0; i < header.size(); ++i) {
    if (to_lower(trim(header[i])) == needle) return i;
  }
  return std::nullopt;
}

std::string CsvTable::cell(std::size_t row, std::string_view name) const {
  const auto index = column(name);
  if (!index.has_value() || row >= rows.size() || *index >= rows[row].size()) return {};
  return rows[row][*index];
}

std::string CsvTable::cell(std::size_t row, std::size_t column_index) const {
  if (row >= rows.size() || column_index >= rows[row].size()) return {};
  return rows[row][column_index];
}

CsvTable parse_csv(std::string_view text, char delimiter) {
  CsvTable table;
  const std::vector<std::string> lines = split_lines(text);
  if (lines.empty()) return table;
  const auto split_row = [&](const std::string& line) {
    std::vector<std::string> cells;
    std::string current;
    bool quoted = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
      const char c = line[i];
      if (quoted) {
        if (c == '"' && i + 1 < line.size() && line[i + 1] == '"') {
          current.push_back('"');
          ++i;
        } else if (c == '"') {
          quoted = false;
        } else {
          current.push_back(c);
        }
        continue;
      }
      if (c == '"') {
        quoted = true;
      } else if (c == delimiter) {
        cells.push_back(trim(current));
        current.clear();
      } else {
        current.push_back(c);
      }
    }
    cells.push_back(trim(current));
    return cells;
  };
  table.header = split_row(lines.front());
  if (!table.header.empty() && table.header.front().size() >= 3 &&
      static_cast<unsigned char>(table.header.front()[0]) == 0xEF) {
    table.header.front().erase(0, 3);
  }
  for (std::size_t i = 1; i < lines.size(); ++i) {
    if (trim(lines[i]).empty()) continue;
    table.rows.push_back(split_row(lines[i]));
  }
  return table;
}

std::vector<std::string> extract_emails(std::string_view text) {
  std::vector<std::string> found;
  std::size_t position = 0;
  while (true) {
    const std::size_t at = text.find('@', position);
    if (at == std::string_view::npos) break;
    std::size_t start = at;
    while (start > 0) {
      const char c = text[start - 1];
      const bool local = std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '.' || c == '_' ||
                         c == '%' || c == '+' || c == '-';
      if (!local) break;
      --start;
    }
    std::size_t end = at + 1;
    while (end < text.size()) {
      const char c = text[end];
      const bool domain = std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '.' || c == '-';
      if (!domain) break;
      ++end;
    }
    if (start < at && end > at + 3) {
      const std::string candidate(text.substr(start, end - start));
      if (candidate.find('.') != std::string::npos &&
          candidate.rfind("example.", 0) == std::string::npos) {
        found.push_back(candidate);
      }
    }
    position = at + 1;
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_urls(std::string_view text) {
  std::vector<std::string> found;
  static const std::array<const char*, 4> kSchemes = {"https://", "http://", "ftp://", "ws://"};
  for (const char* scheme : kSchemes) {
    std::size_t position = 0;
    while (true) {
      const std::size_t at = text.find(scheme, position);
      if (at == std::string_view::npos) break;
      std::size_t end = at;
      while (end < text.size()) {
        const char c = text[end];
        const bool url_char = std::isalnum(static_cast<unsigned char>(c)) != 0 || c == ':' ||
                              c == '/' || c == '.' || c == '-' || c == '_' || c == '?' ||
                              c == '&' || c == '=' || c == '%' || c == '#' || c == '~' ||
                              c == '+';
        if (!url_char) break;
        ++end;
      }
      found.push_back(strip_trailing(std::string(text.substr(at, end - at))));
      position = end;
    }
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_domains(std::string_view text) {
  std::vector<std::string> found;
  for (const std::string& url : extract_urls(text)) {
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) continue;
    std::string host = url.substr(scheme_end + 3);
    const std::size_t slash = host.find('/');
    if (slash != std::string::npos) host = host.substr(0, slash);
    const std::size_t colon = host.find(':');
    if (colon != std::string::npos) host = host.substr(0, colon);
    if (!host.empty()) found.push_back(to_lower(host));
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_ipv4(std::string_view text) {
  std::vector<std::string> found;
  for (std::size_t i = 0; i + 7 <= text.size(); ++i) {
    std::size_t end = i;
    int octets = 0;
    int value = 0;
    bool ok = true;
    std::string candidate;
    while (end < text.size() && octets < 4) {
      if (text[end] < '0' || text[end] > '9') {
        ok = false;
        break;
      }
      value = 0;
      int digits = 0;
      while (end < text.size() && text[end] >= '0' && text[end] <= '9') {
        value = value * 10 + (text[end] - '0');
        candidate.push_back(text[end]);
        ++end;
        ++digits;
      }
      if (digits > 3 || value > 255) {
        ok = false;
        break;
      }
      ++octets;
      if (octets < 4) {
        if (end >= text.size() || text[end] != '.') {
          ok = false;
          break;
        }
        candidate.push_back('.');
        ++end;
      }
    }
    if (ok && octets == 4) {
      found.push_back(candidate);
      i = end;
    }
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_btc_addresses(std::string_view text) {
  std::vector<std::string> found;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != '1' && text[i] != '3' && text[i] != 'b' && text[i] != 'B') continue;
    std::size_t end = i;
    std::string candidate;
    while (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) != 0)) {
      candidate.push_back(text[end]);
      ++end;
    }
    if (candidate.size() < 26 || candidate.size() > 62) continue;
    bool plausible = true;
    for (const char c : candidate) {
      const std::string allowed = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      if (allowed.find(c) == std::string::npos && !(candidate.rfind("bc1", 0) == 0 && (c == '0' || c == 'q'))) {
        plausible = false;
        break;
      }
    }
    if (plausible) found.push_back(candidate);
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_eth_addresses(std::string_view text) {
  std::vector<std::string> found;
  for (std::size_t i = 0; i + 42 <= text.size(); ++i) {
    if (text[i] != '0' || (text[i + 1] != 'x' && text[i + 1] != 'X')) continue;
    bool ok = true;
    for (std::size_t j = i + 2; j < i + 42; ++j) {
      if (std::isxdigit(static_cast<unsigned char>(text[j])) == 0) {
        ok = false;
        break;
      }
    }
    if (ok) found.emplace_back(text.substr(i, 42));
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_monero_addresses(std::string_view text) {
  std::vector<std::string> found;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != '4' && text[i] != '8' && text[i] != '9') continue;
    std::size_t end = i;
    std::string candidate;
    while (end < text.size() && std::isalnum(static_cast<unsigned char>(text[end])) != 0) {
      candidate.push_back(text[end]);
      ++end;
    }
    if (candidate.size() >= 95 && candidate.size() <= 106) found.push_back(candidate);
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_onion_hosts(std::string_view text) {
  std::vector<std::string> found;
  const std::string lowered = to_lower(text);
  std::size_t position = 0;
  while (true) {
    const std::size_t at = lowered.find(".onion", position);
    if (at == std::string::npos) break;
    std::size_t start = at;
    while (start > 0) {
      const char c = lowered[start - 1];
      const bool host_char = std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '.' || c == '-';
      if (!host_char) break;
      --start;
    }
    const std::string host = lowered.substr(start, at - start) + ".onion";
    if (host.size() > 6) found.push_back(host);
    position = at + 6;
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_ssh_public_keys(std::string_view text) {
  std::vector<std::string> found;
  const std::vector<std::string> lines = split_lines(text);
  for (const std::string& line : lines) {
    const std::string trimmed = trim(line);
    if (trimmed.rfind("ssh-", 0) == 0 || trimmed.rfind("ecdsa-sha2-", 0) == 0) {
      found.push_back(trimmed);
    }
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_pem_blocks(std::string_view text) {
  std::vector<std::string> blocks;
  std::size_t position = 0;
  while (true) {
    const std::size_t begin = text.find("-----BEGIN ", position);
    if (begin == std::string_view::npos) break;
    const std::size_t end = text.find("-----END ", begin + 11);
    if (end == std::string_view::npos) break;
    const std::size_t end_line = text.find("-----", end + 9);
    const std::size_t block_end = end_line == std::string_view::npos ? text.size() : end_line + 5;
    blocks.emplace_back(text.substr(begin, block_end - begin));
    position = block_end;
  }
  return blocks;
}

std::vector<std::string> extract_telegram_bot_tokens(std::string_view text) {
  std::vector<std::string> found;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (std::isdigit(static_cast<unsigned char>(text[i])) == 0) continue;
    std::size_t end = i;
    while (end < text.size() && std::isdigit(static_cast<unsigned char>(text[end])) != 0) ++end;
    if (end == i || end >= text.size() || text[end] != ':') continue;
    std::size_t secret_end = end + 1;
    while (secret_end < text.size() &&
           (std::isalnum(static_cast<unsigned char>(text[secret_end])) != 0 || text[secret_end] == '_' || text[secret_end] == '-')) {
      ++secret_end;
    }
    const std::string candidate(text.substr(i, secret_end - i));
    if (secret_end - end >= 30 && end - i >= 8) found.push_back(candidate);
    i = secret_end;
  }
  return unique_preserve(std::move(found));
}

std::vector<std::string> extract_javascript_endpoints(std::string_view text) {
  std::vector<std::string> found;
  for (const std::string& url : extract_urls(text)) found.push_back(url);
  const std::string lowered = to_lower(text);
  for (const char* needle : {"action=\"", "action='", "fetch(\"", "fetch('", "endpoint"}) {
    std::size_t position = 0;
    while (true) {
      const std::size_t at = lowered.find(needle, position);
      if (at == std::string::npos) break;
      std::size_t start = at + std::strlen(needle);
      const bool quoted = start > 0 && (text[start - 1] == '"' || text[start - 1] == '\'');
      std::size_t end = start;
      while (end < text.size() && text[end] != '\n' && text[end] != '"' && text[end] != '\'' &&
             text[end] != ')' && text[end] != ';') {
        ++end;
      }
      if (quoted && end > start + 2) {
        const std::string endpoint = strip_trailing(strip_leading(trim(text.substr(start, end - start))));
        if (endpoint.find_first_of("/:.") != std::string::npos) found.push_back(endpoint);
      }
      position = at + std::strlen(needle);
    }
  }
  return unique_preserve(std::move(found));
}

double shannon_entropy(const std::vector<std::uint8_t>& bytes) {
  if (bytes.empty()) return 0.0;
  std::array<std::size_t, 256> histogram{};
  for (const std::uint8_t value : bytes) ++histogram[value];
  double entropy = 0.0;
  const double total = static_cast<double>(bytes.size());
  for (const std::size_t count : histogram) {
    if (count == 0) continue;
    const double p = static_cast<double>(count) / total;
    entropy -= p * std::log2(p);
  }
  return entropy;
}

std::string hex_preview(const std::vector<std::uint8_t>& bytes, std::size_t max_bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  const std::size_t count = std::min(bytes.size(), max_bytes);
  std::string out;
  out.reserve(count * 2);
  for (std::size_t i = 0; i < count; ++i) {
    out.push_back(kDigits[bytes[i] >> 4]);
    out.push_back(kDigits[bytes[i] & 0x0f]);
  }
  return out;
}

double cosine_similarity(const std::vector<double>& left, const std::vector<double>& right) {
  if (left.size() != right.size() || left.empty()) return 0.0;
  double dot = 0.0, norm_left = 0.0, norm_right = 0.0;
  for (std::size_t i = 0; i < left.size(); ++i) {
    dot += left[i] * right[i];
    norm_left += left[i] * left[i];
    norm_right += right[i] * right[i];
  }
  if (norm_left <= 0.0 || norm_right <= 0.0) return 0.0;
  return dot / (std::sqrt(norm_left) * std::sqrt(norm_right));
}

std::vector<double> ascii_frequency_vector(std::string_view text) {
  std::array<double, 128> histogram{};
  for (const char raw : text) {
    const auto c = static_cast<unsigned char>(raw);
    if (c < 128) histogram[c] += 1.0;
  }
  const double total = std::max(1.0, static_cast<double>(text.size()));
  std::vector<double> vector(histogram.begin(), histogram.end());
  for (double& value : vector) value /= total;
  return vector;
}

}  // namespace uiiicrde::modules
