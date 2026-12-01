// UIIICRDE v4.1 — dependency-free JSON value used by the IPC bridge, REST API,
// orchestrator payloads and module findings.
#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace uiiicrde {

class Json {
 public:
  enum class Type { Null, Bool, Number, String, Array, Object };

  Json() noexcept = default;
  Json(std::nullptr_t) noexcept {}
  Json(bool value) : type_(Type::Bool), bool_(value) {}
  Json(int value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(long value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(long long value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(unsigned value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(unsigned long value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(unsigned long long value) : type_(Type::Number), number_(static_cast<double>(value)) {}
  Json(double value) : type_(Type::Number), number_(value) {}
  Json(const char* value) : type_(Type::String), string_(value == nullptr ? "" : value) {}
  Json(std::string value) : type_(Type::String), string_(std::move(value)) {}
  Json(std::string_view value) : type_(Type::String), string_(value) {}
  Json(std::initializer_list<std::pair<std::string, Json>> values) : type_(Type::Object) {
    for (const auto& [key, value] : values) object_[key] = value;
  }

  static Json array();
  static Json object();
  static Json array(std::initializer_list<Json> values);

  Type type() const noexcept { return type_; }
  bool is_null() const noexcept { return type_ == Type::Null; }
  bool is_bool() const noexcept { return type_ == Type::Bool; }
  bool is_number() const noexcept { return type_ == Type::Number; }
  bool is_string() const noexcept { return type_ == Type::String; }
  bool is_array() const noexcept { return type_ == Type::Array; }
  bool is_object() const noexcept { return type_ == Type::Object; }

  bool as_bool(bool fallback = false) const noexcept {
    return type_ == Type::Bool ? bool_ : fallback;
  }
  double as_double(double fallback = 0.0) const noexcept {
    if (type_ == Type::Number) return number_;
    if (type_ == Type::Bool) return bool_ ? 1.0 : 0.0;
    return fallback;
  }
  std::int64_t as_int64(std::int64_t fallback = 0) const noexcept {
    if (type_ != Type::Number) return fallback;
    return static_cast<std::int64_t>(number_ < 0.0 ? number_ - 0.5 : number_ + 0.5);
  }
  std::size_t as_size(std::size_t fallback = 0) const noexcept {
    const std::int64_t value = as_int64(static_cast<std::int64_t>(fallback));
    return value < 0 ? fallback : static_cast<std::size_t>(value);
  }
  const std::string& as_string() const noexcept;
  std::string as_string_or(std::string fallback) const {
    return type_ == Type::String ? string_ : std::move(fallback);
  }

  const std::vector<Json>& items() const noexcept { return array_; }
  const std::map<std::string, Json>& members() const noexcept { return object_; }
  std::vector<std::string> keys() const;
  bool contains(std::string_view key) const;
  const Json& at(std::string_view key) const noexcept;
  const Json& at(std::size_t index) const noexcept;

  Json& operator[](std::string key);
  Json& operator[](const char* key) { return (*this)[std::string(key)]; }
  Json& operator[](std::size_t index);
  Json& operator[](int index) { return (*this)[static_cast<std::size_t>(index)]; }

  void push_back(Json value);
  Json& set(std::string key, Json value);
  std::size_t size() const noexcept;
  bool empty() const noexcept { return size() == 0; }

  std::string dump(int indent = 0) const;
  static std::optional<Json> parse(std::string_view text, std::string* error = nullptr);

  bool operator==(const Json& other) const = default;

 private:
  void dump_into(std::string& out, int indent, int depth) const;

  Type type_ = Type::Null;
  bool bool_ = false;
  double number_ = 0.0;
  std::string string_;
  std::vector<Json> array_;
  std::map<std::string, Json> object_;
};

}  // namespace uiiicrde
