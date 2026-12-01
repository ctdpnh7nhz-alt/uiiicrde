#include "uiiicrde/core/json.hpp"

#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace uiiicrde {
namespace {

const Json& null_instance() {
  static const Json kNull;
  return kNull;
}

void append_escaped(std::string& out, const std::string& text) {
  out.push_back('"');
  for (const char raw : text) {
    const auto c = static_cast<unsigned char>(raw);
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buffer[8];
          std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(c));
          out += buffer;
        } else {
          out.push_back(raw);
        }
    }
  }
  out.push_back('"');
}

std::string format_number(double value) {
  if (!std::isfinite(value)) return "null";
  if (std::floor(value) == value && std::fabs(value) < 1e15) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%lld", static_cast<long long>(value));
    return buffer;
  }
  char buffer[40];
  std::snprintf(buffer, sizeof(buffer), "%.17g", value);
  return buffer;
}

class Parser {
 public:
  Parser(std::string_view text, std::string* error) : text_(text), error_(error) {}

  std::optional<Json> parse_document() {
    skip_space();
    Json value;
    if (!parse_value(value, 0)) return std::nullopt;
    skip_space();
    if (position_ != text_.size()) {
      fail("trailing characters after JSON document");
      return std::nullopt;
    }
    return value;
  }

 private:
  void fail(const std::string& message) {
    if (error_ != nullptr && error_->empty()) {
      *error_ = message + " at offset " + std::to_string(position_);
    }
  }

  void skip_space() {
    while (position_ < text_.size()) {
      const char c = text_[position_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++position_;
      } else {
        break;
      }
    }
  }

  bool consume(char expected) {
    if (position_ < text_.size() && text_[position_] == expected) {
      ++position_;
      return true;
    }
    return false;
  }

  bool parse_value(Json& out, int depth) {
    if (depth > 128) {
      fail("JSON nesting too deep");
      return false;
    }
    skip_space();
    if (position_ >= text_.size()) {
      fail("unexpected end of JSON input");
      return false;
    }
    switch (text_[position_]) {
      case '{':
        return parse_object(out, depth);
      case '[':
        return parse_array(out, depth);
      case '"': {
        std::string value;
        if (!parse_string(value)) return false;
        out = Json(std::move(value));
        return true;
      }
      case 't':
        if (text_.substr(position_, 4) == "true") {
          position_ += 4;
          out = Json(true);
          return true;
        }
        fail("invalid literal");
        return false;
      case 'f':
        if (text_.substr(position_, 5) == "false") {
          position_ += 5;
          out = Json(false);
          return true;
        }
        fail("invalid literal");
        return false;
      case 'n':
        if (text_.substr(position_, 4) == "null") {
          position_ += 4;
          out = Json();
          return true;
        }
        fail("invalid literal");
        return false;
      default:
        return parse_number(out);
    }
  }

  bool parse_object(Json& out, int depth) {
    out = Json::object();
    ++position_;  // '{'
    skip_space();
    if (consume('}')) return true;
    while (true) {
      skip_space();
      if (position_ >= text_.size() || text_[position_] != '"') {
        fail("expected object key string");
        return false;
      }
      std::string key;
      if (!parse_string(key)) return false;
      skip_space();
      if (!consume(':')) {
        fail("expected ':' after object key");
        return false;
      }
      Json value;
      if (!parse_value(value, depth + 1)) return false;
      out[std::move(key)] = std::move(value);
      skip_space();
      if (consume(',')) continue;
      if (consume('}')) return true;
      fail("expected ',' or '}' in object");
      return false;
    }
  }

  bool parse_array(Json& out, int depth) {
    out = Json::array();
    ++position_;  // '['
    skip_space();
    if (consume(']')) return true;
    while (true) {
      Json value;
      if (!parse_value(value, depth + 1)) return false;
      out.push_back(std::move(value));
      skip_space();
      if (consume(',')) continue;
      if (consume(']')) return true;
      fail("expected ',' or ']' in array");
      return false;
    }
  }

  bool parse_string(std::string& out) {
    if (!consume('"')) {
      fail("expected string");
      return false;
    }
    out.clear();
    while (position_ < text_.size()) {
      const char c = text_[position_++];
      if (c == '"') return true;
      if (c != '\\') {
        out.push_back(c);
        continue;
      }
      if (position_ >= text_.size()) {
        fail("unterminated escape sequence");
        return false;
      }
      const char escape = text_[position_++];
      switch (escape) {
        case '"':
          out.push_back('"');
          break;
        case '\\':
          out.push_back('\\');
          break;
        case '/':
          out.push_back('/');
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          if (position_ + 4 > text_.size()) {
            fail("truncated \\u escape");
            return false;
          }
          const std::string hex(text_.substr(position_, 4));
          position_ += 4;
          unsigned code = 0;
          for (const char digit : hex) {
            code <<= 4;
            if (digit >= '0' && digit <= '9') {
              code |= static_cast<unsigned>(digit - '0');
            } else if (digit >= 'a' && digit <= 'f') {
              code |= static_cast<unsigned>(digit - 'a' + 10);
            } else if (digit >= 'A' && digit <= 'F') {
              code |= static_cast<unsigned>(digit - 'A' + 10);
            } else {
              fail("invalid \\u escape");
              return false;
            }
          }
          if (code < 0x80) {
            out.push_back(static_cast<char>(code));
          } else if (code < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (code >> 6)));
            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
          } else {
            out.push_back(static_cast<char>(0xE0 | (code >> 12)));
            out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
          }
          break;
        }
        default:
          fail("unsupported escape sequence");
          return false;
      }
    }
    fail("unterminated string");
    return false;
  }

  bool parse_number(Json& out) {
    const std::size_t start = position_;
    if (position_ < text_.size() && (text_[position_] == '-' || text_[position_] == '+')) {
      ++position_;
    }
    bool digits = false;
    while (position_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[position_]))) {
      ++position_;
      digits = true;
    }
    if (position_ < text_.size() && text_[position_] == '.') {
      ++position_;
      while (position_ < text_.size() &&
             std::isdigit(static_cast<unsigned char>(text_[position_]))) {
        ++position_;
        digits = true;
      }
    }
    if (digits && position_ < text_.size() &&
        (text_[position_] == 'e' || text_[position_] == 'E')) {
      ++position_;
      if (position_ < text_.size() && (text_[position_] == '-' || text_[position_] == '+')) {
        ++position_;
      }
      while (position_ < text_.size() &&
             std::isdigit(static_cast<unsigned char>(text_[position_]))) {
        ++position_;
      }
    }
    if (!digits) {
      fail("expected JSON value");
      return false;
    }
    const std::string token(text_.substr(start, position_ - start));
    out = Json(std::strtod(token.c_str(), nullptr));
    return true;
  }

  std::string_view text_;
  std::string* error_ = nullptr;
  std::size_t position_ = 0;
};

}  // namespace

Json Json::array() {
  Json value;
  value.type_ = Type::Array;
  return value;
}

Json Json::object() {
  Json value;
  value.type_ = Type::Object;
  return value;
}

Json Json::array(std::initializer_list<Json> values) {
  Json value = array();
  value.array_.assign(values.begin(), values.end());
  return value;
}

const std::string& Json::as_string() const noexcept {
  static const std::string kEmpty;
  return type_ == Type::String ? string_ : kEmpty;
}

std::vector<std::string> Json::keys() const {
  std::vector<std::string> names;
  names.reserve(object_.size());
  for (const auto& entry : object_) names.push_back(entry.first);
  return names;
}

bool Json::contains(std::string_view key) const {
  return object_.find(std::string(key)) != object_.end();
}

const Json& Json::at(std::string_view key) const noexcept {
  if (type_ != Type::Object) return null_instance();
  const auto it = object_.find(std::string(key));
  return it == object_.end() ? null_instance() : it->second;
}

const Json& Json::at(std::size_t index) const noexcept {
  if (type_ != Type::Array || index >= array_.size()) return null_instance();
  return array_[index];
}

Json& Json::operator[](std::string key) {
  if (type_ != Type::Object) {
    type_ = Type::Object;
    object_.clear();
  }
  return object_[std::move(key)];
}

Json& Json::operator[](std::size_t index) {
  if (type_ != Type::Array) {
    type_ = Type::Array;
    array_.clear();
  }
  if (index >= array_.size()) array_.resize(index + 1);
  return array_[index];
}

void Json::push_back(Json value) {
  if (type_ != Type::Array) {
    type_ = Type::Array;
    array_.clear();
  }
  array_.push_back(std::move(value));
}

Json& Json::set(std::string key, Json value) {
  (*this)[std::move(key)] = std::move(value);
  return *this;
}

std::size_t Json::size() const noexcept {
  switch (type_) {
    case Type::Array:
      return array_.size();
    case Type::Object:
      return object_.size();
    case Type::String:
      return string_.size();
    case Type::Null:
      return 0;
    default:
      return 1;
  }
}

void Json::dump_into(std::string& out, int indent, int depth) const {
  const auto newline = [&](int level) {
    if (indent <= 0) return;
    out.push_back('\n');
    out.append(static_cast<std::size_t>(indent * level), ' ');
  };
  switch (type_) {
    case Type::Null:
      out += "null";
      break;
    case Type::Bool:
      out += bool_ ? "true" : "false";
      break;
    case Type::Number:
      out += format_number(number_);
      break;
    case Type::String:
      append_escaped(out, string_);
      break;
    case Type::Array: {
      if (array_.empty()) {
        out += "[]";
        break;
      }
      out.push_back('[');
      bool first = true;
      for (const Json& item : array_) {
        if (!first) out.push_back(',');
        first = false;
        newline(depth + 1);
        item.dump_into(out, indent, depth + 1);
      }
      newline(depth);
      out.push_back(']');
      break;
    }
    case Type::Object: {
      if (object_.empty()) {
        out += "{}";
        break;
      }
      out.push_back('{');
      bool first = true;
      for (const auto& entry : object_) {
        if (!first) out.push_back(',');
        first = false;
        newline(depth + 1);
        append_escaped(out, entry.first);
        out.push_back(':');
        if (indent > 0) out.push_back(' ');
        entry.second.dump_into(out, indent, depth + 1);
      }
      newline(depth);
      out.push_back('}');
      break;
    }
  }
}

std::string Json::dump(int indent) const {
  std::string out;
  out.reserve(128);
  dump_into(out, indent, 0);
  return out;
}

std::optional<Json> Json::parse(std::string_view text, std::string* error) {
  if (error != nullptr) error->clear();
  Parser parser(text, error);
  return parser.parse_document();
}

}  // namespace uiiicrde
