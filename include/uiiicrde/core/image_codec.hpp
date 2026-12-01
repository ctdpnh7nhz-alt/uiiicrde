// UIIICRDE v4.3 — in-tree pixel decoders for the two containers that actually
// arrive from the field: baseline JPEG (phone/camera stills) and PNG
// (screenshots, exports, chat attachments).
//
// Why this exists: v4.1 could read EXIF out of a JPEG but not a single pixel, so
// every geometric, lighting or palette measurement silently skipped real
// photographs. These decoders turn a photograph into RGB the rest of the imaging
// layer can measure. No native dependency, no external binary, deterministic.
//
// Scope, stated plainly:
//   * JPEG: 8-bit baseline and extended-sequential Huffman frames (SOF0/SOF1),
//     grayscale and YCbCr 3-component, 4:4:4 / 4:2:2 / 4:2:0 / 4:1:1 sampling,
//     restart markers, 1-4 quantisation tables. Progressive (SOF2), arithmetic
//     coded and CMYK/YCCK frames are reported as unsupported with a precise
//     reason instead of being guessed at.
//   * PNG: non-interlaced, bit depths 1/2/4/8/16, colour types 0/2/3/4/6.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/core/json.hpp"

namespace uiiicrde::imaging {

// Structural view of a JPEG file, without entropy decoding. Used by the
// compression / provenance modules: quantisation tables, sampling factors,
// metadata segments and scan count are the parts that survive re-saving and
// that betray an edit pipeline.
struct JpegStructure {
  bool ok = false;
  std::string error;
  bool baseline = false;
  bool progressive = false;
  bool arithmetic = false;
  int precision = 0;
  int width = 0;
  int height = 0;
  int components = 0;
  bool has_jfif = false;
  bool has_exif = false;
  bool has_xmp = false;
  bool has_icc = false;
  bool has_adobe = false;
  bool has_thumbnail = false;
  int restart_interval = 0;
  int scan_count = 0;
  std::size_t app_bytes = 0;
  std::size_t entropy_bytes = 0;
  std::vector<std::array<std::uint16_t, 64>> quant_tables;
  std::vector<std::array<int, 3>> component_sampling;  // h, v, quant table id

  Json to_json() const;
};

// Decode a 128x128-or-any baseline JPEG into RGB. Returns std::nullopt and sets
// `error` for unsupported or corrupt input; never returns a partial image.
std::optional<RgbImage> decode_jpeg(std::span<const std::uint8_t> bytes,
                                    std::string* error = nullptr);

// Decode a non-interlaced PNG into RGB (alpha is dropped, palette expanded).
std::optional<RgbImage> decode_png(std::span<const std::uint8_t> bytes,
                                   std::string* error = nullptr);

// Structural view of a JPEG. Always returns a structure; check `ok`.
JpegStructure inspect_jpeg(std::span<const std::uint8_t> bytes);

}  // namespace uiiicrde::imaging
