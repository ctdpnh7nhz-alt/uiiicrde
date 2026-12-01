#include "uiiicrde/core/pdf_text.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <optional>
#include <string_view>
#include <vector>

#include "uiiicrde/core/inflate.hpp"

namespace uiiicrde::pdf {
namespace {

bool is_pdf_space(char value) {
  return value == ' ' || value == '\r' || value == '\n' || value == '\t' || value == '\f' ||
         value == '\0';
}

int hex_value(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

std::string decode_hex_string(std::string_view raw) {
  std::string out;
  int high = -1;
  for (const char character : raw) {
    const int value = hex_value(character);
    if (value < 0) continue;
    if (high < 0) {
      high = value;
    } else {
      out.push_back(static_cast<char>((high << 4) | value));
      high = -1;
    }
  }
  if (high >= 0) out.push_back(static_cast<char>(high << 4));
  return out;
}

std::string normalize(std::string text) {
  std::string out;
  out.reserve(text.size());
  int newlines = 0;
  bool pending_space = false;
  for (const char character : text) {
    if (character == '\r') continue;
    if (character == '\n') {
      while (!out.empty() && out.back() == ' ') out.pop_back();
      if (newlines < 2) out.push_back('\n');
      ++newlines;
      pending_space = false;
      continue;
    }
    if (character == ' ' || character == '\t') {
      pending_space = !out.empty() && out.back() != '\n';
      continue;
    }
    const unsigned char code = static_cast<unsigned char>(character);
    if (code < 0x20 && character != '\n') continue;
    if (pending_space) {
      out.push_back(' ');
      pending_space = false;
    }
    out.push_back(character);
    newlines = 0;
  }
  while (!out.empty() && out.back() == '\n') out.pop_back();
  return out;
}

// Walks a decoded content stream and collects the text-showing operators.
std::string text_from_content(const std::string& content, std::size_t max_chars) {
  std::string line;
  std::string pending;
  int array_depth = 0;
  std::size_t index = 0;
  const std::size_t size = content.size();
  while (index < size && line.size() < max_chars) {
    const char character = content[index];
    if (character == '(') {
      std::size_t depth = 1;
      std::size_t end = index + 1;
      while (end < size && depth > 0) {
        if (content[end] == '\\') {
          end += 2;
          continue;
        }
        if (content[end] == '(') ++depth;
        if (content[end] == ')') --depth;
        ++end;
      }
      pending += decode_literal_string(content.substr(index, end - index));
      index = end;
      continue;
    }
    if (character == '<' && index + 1 < size && content[index + 1] != '<') {
      const std::size_t end = content.find('>', index + 1);
      if (end == std::string::npos) break;
      pending += decode_hex_string(std::string_view(content).substr(index + 1, end - index - 1));
      index = end + 1;
      continue;
    }
    if (character == '[') {
      ++array_depth;
      ++index;
      continue;
    }
    if (character == ']') {
      array_depth = std::max(0, array_depth - 1);
      ++index;
      continue;
    }
    if ((character >= '0' && character <= '9') || character == '-' || character == '+') {
      std::size_t end = index;
      while (end < size && (std::isdigit(static_cast<unsigned char>(content[end])) != 0 ||
                            content[end] == '-' || content[end] == '+' || content[end] == '.')) {
        ++end;
      }
      const std::string number = content.substr(index, end - index);
      if (array_depth > 0 && !pending.empty() && number.size() < 6) {
        try {
          if (std::stod(number) <= -100.0) pending.push_back(' ');
        } catch (...) {
        }
      }
      index = end;
      continue;
    }
    if (content.compare(index, 2, "Tj") == 0) {
      line += pending;
      pending.clear();
      index += 2;
      continue;
    }
    if (content.compare(index, 2, "TJ") == 0) {
      line += pending;
      pending.clear();
      index += 2;
      continue;
    }
    if (content.compare(index, 2, "Td") == 0 || content.compare(index, 2, "TD") == 0 ||
        content.compare(index, 2, "T*") == 0 || content.compare(index, 2, "ET") == 0 ||
        content.compare(index, 2, "Tm") == 0) {
      if (!pending.empty()) {
        line += pending;
        pending.clear();
      }
      line += '\n';
      index += 2;
      continue;
    }
    ++index;
  }
  if (!pending.empty()) line += pending;
  return normalize(line);
}

int count_pages(const std::string& data) {
  int pages = 0;
  for (std::size_t index = 0; index + 6 < data.size(); ++index) {
    if (data.compare(index, 5, "/Type") != 0) continue;
    std::size_t cursor = index + 5;
    while (cursor < data.size() && is_pdf_space(data[cursor])) ++cursor;
    if (data.compare(cursor, 5, "/Page") != 0) continue;
    const std::size_t after = cursor + 5;
    if (after < data.size() && (data[after] == 's' || data[after] == 'S')) continue;
    ++pages;
  }
  return pages;
}

std::optional<std::string> dictionary_string(const std::string& data, std::string_view key) {
  const std::string needle = ([](std::string_view k){ std::string s; s.reserve(k.size() + 1); s.push_back('/'); s.append(k); return s; }(key));
  std::size_t index = data.find(needle);
  while (index != std::string::npos) {
    std::size_t cursor = index + needle.size();
    while (cursor < data.size() && is_pdf_space(data[cursor])) ++cursor;
    if (cursor >= data.size()) return std::nullopt;
    if (data[cursor] == '(') {
      std::size_t depth = 1;
      std::size_t end = cursor + 1;
      while (end < data.size() && depth > 0) {
        if (data[end] == '\\') {
          end += 2;
          continue;
        }
        if (data[end] == '(') ++depth;
        if (data[end] == ')') --depth;
        ++end;
      }
      return decode_literal_string(data.substr(cursor, end - cursor));
    }
    if (data[cursor] == '<' && cursor + 1 < data.size() && data[cursor + 1] != '<') {
      const std::size_t end = data.find('>', cursor + 1);
      if (end == std::string::npos) return std::nullopt;
      return decode_hex_string(std::string_view(data).substr(cursor + 1, end - cursor - 1));
    }
    index = data.find(needle, index + needle.size());
  }
  return std::nullopt;
}

std::size_t count_occurrences(const std::string& haystack, std::string_view needle) {
  std::size_t count = 0;
  std::size_t index = 0;
  while ((index = haystack.find(needle, index)) != std::string::npos) {
    ++count;
    index += needle.size();
  }
  return count;
}

}  // namespace

std::string decode_literal_string(const std::string& raw) {
  std::string out;
  std::size_t index = 0;
  int depth = 1;
  if (!raw.empty() && raw.front() == '(') ++index;
  while (index < raw.size()) {
    const char character = raw[index];
    if (character == '\\') {
      ++index;
      if (index >= raw.size()) break;
      const char escaped = raw[index++];
      switch (escaped) {
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case '(':
        case ')':
        case '\\':
          out.push_back(escaped);
          break;
        default:
          if (escaped >= '0' && escaped <= '7') {
            int value = escaped - '0';
            int digits = 1;
            while (digits < 3 && index < raw.size() && raw[index] >= '0' && raw[index] <= '7') {
              value = value * 8 + (raw[index] - '0');
              ++index;
              ++digits;
            }
            out.push_back(static_cast<char>(value & 0xFF));
          } else {
            out.push_back(escaped);
          }
          break;
      }
      continue;
    }
    if (character == '(') {
      ++depth;
      out.push_back(character);
      ++index;
      continue;
    }
    if (character == ')') {
      --depth;
      ++index;
      if (depth <= 0) break;
      out.push_back(character);
      continue;
    }
    out.push_back(character);
    ++index;
  }
  return out;
}

PdfText extract(const std::filesystem::path& path, std::size_t max_bytes, std::size_t max_text) {
  PdfText result;
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    result.error = "cannot open PDF";
    return result;
  }
  std::string data((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  if (data.empty()) {
    result.error = "empty PDF";
    return result;
  }
  if (data.size() > max_bytes) data.resize(max_bytes);
  if (data.rfind("%PDF-", 0) != 0) {
    result.error = "not a PDF (missing %PDF header)";
    return result;
  }
  if (count_occurrences(data, "/Encrypt") > 0) {
    result.error = "encrypted PDF: text extraction refused";
    return result;
  }

  result.page_count = count_pages(data);

  std::string text;
  std::size_t decoded_streams = 0;
  std::size_t failed_streams = 0;
  std::size_t cursor = 0;
  while (cursor < data.size() && text.size() < max_text) {
    const std::size_t stream_at = data.find("stream", cursor);
    if (stream_at == std::string::npos) break;
    cursor = stream_at + 6;
    // Reject "endstream" matches and inline-image pseudo streams.
    if (stream_at >= 3 && data.compare(stream_at - 3, 3, "end") == 0) continue;

    const std::size_t window_start = stream_at > 900 ? stream_at - 900 : 0;
    const std::string dictionary = data.substr(window_start, stream_at - window_start);
    if (dictionary.find("/Image") != std::string::npos ||
        dictionary.find("/Subtype/Image") != std::string::npos) {
      continue;
    }
    const bool flate = dictionary.find("/FlateDecode") != std::string::npos;
    const bool other_filter = dictionary.find("/Filter") != std::string::npos && !flate;

    std::size_t begin = cursor;
    if (begin < data.size() && data[begin] == '\r') ++begin;
    if (begin < data.size() && data[begin] == '\n') ++begin;
    const std::size_t end = data.find("endstream", begin);
    if (end == std::string::npos || end <= begin) break;
    cursor = end + 9;

    std::string content;
    if (flate) {
      std::string error;
      const auto decoded = inflate::zlib(
          std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data() + begin),
                                        end - begin),
          max_text * 8, &error);
      if (!decoded.has_value()) {
        ++failed_streams;
        continue;
      }
      content.assign(decoded->begin(), decoded->end());
      ++decoded_streams;
    } else if (other_filter) {
      continue;
    } else {
      content = data.substr(begin, end - begin);
    }
    if (content.find("Tj") == std::string::npos && content.find("TJ") == std::string::npos) {
      continue;
    }
    const std::string block = text_from_content(content, max_text - text.size());
    if (block.empty()) continue;
    if (!text.empty()) text.push_back('\n');
    text += block;
  }

  for (const char* key : {"Title", "Author", "Subject", "Creator", "Producer", "CreationDate",
                          "ModDate"}) {
    const auto value = dictionary_string(data, key);
    if (value.has_value() && !value->empty()) result.info[key] = *value;
  }

  if (text.size() > max_text) text.resize(max_text);
  result.text = std::move(text);
  result.characters = result.text.size();
  result.has_text_layer = result.characters > 0;
  result.ok = true;
  if (!result.has_text_layer) {
    result.error = decoded_streams == 0 && failed_streams == 0
                       ? "no text layer found (scanned PDF or image-only content)"
                       : "text layer could not be decoded";
  }
  return result;
}

}  // namespace uiiicrde::pdf
