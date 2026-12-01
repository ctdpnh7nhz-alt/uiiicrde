// UIIICRDE v4.1 — untrusted-evidence isolation for every LLM prompt.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace uiiicrde {

class UntrustedEvidenceWrapper {
 public:
  static std::string generate_nonce();

  // Replaces attempts to open/close evidence tags with visible, inert markers.
  static std::string sanitize(std::string_view text);
  static std::size_t neutralised_tags(std::string_view text);

  static std::string wrap(std::string_view evidence_text, std::string_view source_label);

  static std::string system_preamble();
  static std::string system_prompt();

  static constexpr std::size_t kMaxWrappedBytes = 96ull * 1024ull;

 private:
  static std::string escape_attribute(std::string_view value);
};

}  // namespace uiiicrde
