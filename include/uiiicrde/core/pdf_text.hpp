// UIIICRDE v4.1 — bounded PDF text-layer extraction.
//
// Reads unencrypted PDFs without a third-party library: it walks stream objects,
// inflates FlateDecode content with the in-tree DEFLATE decoder, and interprets
// the text-showing operators (Tj, TJ, ', "). Scanned PDFs without a text layer
// are reported honestly instead of being silently treated as empty.
#pragma once

#include <cstddef>
#include <filesystem>
#include <map>
#include <string>

namespace uiiicrde::pdf {

struct PdfText {
  bool ok = false;
  bool has_text_layer = false;
  int page_count = 0;
  std::size_t characters = 0;
  std::string text;
  std::map<std::string, std::string> info;
  std::string error;
};

PdfText extract(const std::filesystem::path& path, std::size_t max_bytes = 32u << 20,
                std::size_t max_text = 4u << 20);

// Extracts literal and hex strings from a PDF content stream or dictionary.
std::string decode_literal_string(const std::string& raw);

}  // namespace uiiicrde::pdf
