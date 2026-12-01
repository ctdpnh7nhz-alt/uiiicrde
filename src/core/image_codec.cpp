#include "uiiicrde/core/image_codec.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "uiiicrde/core/inflate.hpp"

namespace uiiicrde::imaging {
namespace {

constexpr int kMaxPixels = 40'000'000;
constexpr double kPi = 3.14159265358979323846;

// Natural (row-major) index for each coefficient in the zig-zag stream.
constexpr int kZigZag[64] = {
    0,  1,  8,  16, 9,  2,  3,  10, 17, 24, 32, 25, 18, 11, 4,  5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6,  7,  14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63};

std::uint16_t read_be16(const std::uint8_t* data) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[0]) << 8) | data[1]);
}

std::uint32_t read_be32(const std::uint8_t* data) {
  return (static_cast<std::uint32_t>(data[0]) << 24) | (static_cast<std::uint32_t>(data[1]) << 16) |
         (static_cast<std::uint32_t>(data[2]) << 8) | static_cast<std::uint32_t>(data[3]);
}

void set_error(std::string* error, std::string message) {
  if (error != nullptr) *error = std::move(message);
}

// ---------------------------------------------------------------- bit reader --

class BitReader {
 public:
  BitReader(const std::uint8_t* data, std::size_t size) : cursor_(data), end_(data + size) {}

  int get_bit() {
    if (bits_left_ == 0) {
      const int next = next_byte();
      if (next < 0) return -1;
      buffer_ = static_cast<std::uint32_t>(next);
      bits_left_ = 8;
    }
    --bits_left_;
    return static_cast<int>((buffer_ >> bits_left_) & 1u);
  }

  int get_bits(int count) {
    int value = 0;
    for (int index = 0; index < count; ++index) {
      const int bit = get_bit();
      if (bit < 0) return -1;
      value = (value << 1) | bit;
    }
    return value;
  }

  void align() { bits_left_ = 0; }

  // Entropy-coded segments are separated by RSTn markers that are not part of
  // the bit stream; skip one and resynchronise on a byte boundary.
  bool skip_restart() {
    align();
    while (cursor_ + 1 < end_) {
      if (cursor_[0] == 0xFF && cursor_[1] >= 0xD0 && cursor_[1] <= 0xD7) {
        cursor_ += 2;
        return true;
      }
      ++cursor_;
    }
    return false;
  }

 private:
  int next_byte() {
    while (cursor_ < end_) {
      const std::uint8_t value = *cursor_++;
      if (value != 0xFF) return value;
      if (cursor_ >= end_) return -1;
      const std::uint8_t marker = *cursor_;
      if (marker == 0x00) {
        ++cursor_;
        return 0xFF;
      }
      if (marker >= 0xD0 && marker <= 0xD7) {
        ++cursor_;
        continue;
      }
      return -1;  // a real marker ends the scan
    }
    return -1;
  }

  const std::uint8_t* cursor_;
  const std::uint8_t* end_;
  std::uint32_t buffer_ = 0;
  int bits_left_ = 0;
};

// Canonical Huffman table (JPEG Annex C / F.2.2.3).
struct HuffmanTable {
  bool valid = false;
  std::array<int, 17> counts{};
  std::array<std::uint8_t, 256> symbols{};
  std::array<int, 17> min_code{};
  std::array<int, 17> max_code{};
  std::array<int, 17> value_offset{};

  bool build() {
    int code = 0;
    int offset = 0;
    for (int length = 1; length <= 16; ++length) {
      min_code[static_cast<std::size_t>(length)] = code;
      max_code[static_cast<std::size_t>(length)] =
          counts[static_cast<std::size_t>(length)] == 0 ? -1 : code + counts[static_cast<std::size_t>(length)] - 1;
      value_offset[static_cast<std::size_t>(length)] = offset;
      offset += counts[static_cast<std::size_t>(length)];
      code = (code + counts[static_cast<std::size_t>(length)]) << 1;
    }
    valid = offset > 0;
    return valid;
  }

  int decode(BitReader& reader) const {
    int code = 0;
    for (int length = 1; length <= 16; ++length) {
      const int bit = reader.get_bit();
      if (bit < 0) return -1;
      code = (code << 1) | bit;
      const int low = min_code[static_cast<std::size_t>(length)];
      const int high = max_code[static_cast<std::size_t>(length)];
      if (high >= 0 && code >= low && code <= high) {
        const int index = value_offset[static_cast<std::size_t>(length)] + code - low;
        if (index < 0 || index >= 256) return -1;
        return symbols[static_cast<std::size_t>(index)];
      }
    }
    return -1;
  }
};

int extend_sign(int value, int bits) {
  if (bits == 0) return 0;
  if (value < (1 << (bits - 1))) return value - ((1 << bits) - 1);
  return value;
}

const std::array<std::array<float, 8>, 8>& idct_table() {
  static const std::array<std::array<float, 8>, 8> table = [] {
    std::array<std::array<float, 8>, 8> values{};
    for (int frequency = 0; frequency < 8; ++frequency) {
      const double scale = frequency == 0 ? 1.0 / std::sqrt(2.0) : 1.0;
      for (int position = 0; position < 8; ++position) {
        const double angle = (2.0 * position + 1.0) * frequency * kPi / 16.0;
        values[static_cast<std::size_t>(frequency)][static_cast<std::size_t>(position)] =
            static_cast<float>(0.5 * scale * std::cos(angle));
      }
    }
    return values;
  }();
  return table;
}

void inverse_dct(const std::int32_t* coefficients, std::uint8_t* output, int stride) {
  const auto& table = idct_table();
  float rows[64];
  for (int y = 0; y < 8; ++y) {
    for (int x = 0; x < 8; ++x) {
      float sum = 0.0F;
      for (int u = 0; u < 8; ++u) {
        sum += table[static_cast<std::size_t>(u)][static_cast<std::size_t>(x)] *
               static_cast<float>(coefficients[y * 8 + u]);
      }
      rows[y * 8 + x] = sum;
    }
  }
  for (int x = 0; x < 8; ++x) {
    for (int y = 0; y < 8; ++y) {
      float sum = 0.0F;
      for (int v = 0; v < 8; ++v) {
        sum += table[static_cast<std::size_t>(v)][static_cast<std::size_t>(y)] *
               rows[v * 8 + x];
      }
      const long rounded = std::lround(sum) + 128;
      output[static_cast<std::size_t>(y) * static_cast<std::size_t>(stride) +
             static_cast<std::size_t>(x)] =
          static_cast<std::uint8_t>(std::clamp<long>(rounded, 0, 255));
    }
  }
}

struct JpegComponent {
  int id = 0;
  int h = 1;
  int v = 1;
  int quant_id = 0;
  int dc_table = 0;
  int ac_table = 0;
  int stride = 0;
  int plane_height = 0;
  std::vector<std::uint8_t> plane;
};

struct DecodeFrame {
  JpegStructure structure;
  std::array<std::array<std::uint16_t, 64>, 4> quant{};
  std::array<bool, 4> quant_valid{};
  std::array<HuffmanTable, 4> dc{};
  std::array<HuffmanTable, 4> ac{};
  std::vector<JpegComponent> components;
  int max_h = 1;
  int max_v = 1;
  std::size_t scan_offset = 0;
  std::size_t scan_end = 0;

  std::uint16_t quantized(int table, int index) const {
    if (table < 0 || table >= 4 || !quant_valid[static_cast<std::size_t>(table)]) return 1;
    return quant[static_cast<std::size_t>(table)][static_cast<std::size_t>(index)];
  }
};

// Walk the marker segments up to the first SOS and fill `frame`. Returns false
// with a human-readable reason for containers we deliberately do not decode.
bool parse_jpeg_header(std::span<const std::uint8_t> bytes, DecodeFrame& frame, std::string* error) {
  JpegStructure& structure = frame.structure;
  if (bytes.size() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8) {
    structure.error = "missing JPEG start-of-image marker";
    set_error(error, structure.error);
    return false;
  }
  std::size_t position = 2;
  while (position + 1 < bytes.size()) {
    if (bytes[position] != 0xFF) {
      ++position;
      continue;
    }
    std::size_t marker_position = position;
    while (marker_position < bytes.size() && bytes[marker_position] == 0xFF) ++marker_position;
    if (marker_position >= bytes.size()) break;
    const std::uint8_t marker = bytes[marker_position];
    position = marker_position + 1;
    if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue;
    if (marker == 0xD9) break;
    if (position + 2 > bytes.size()) break;
    const std::size_t length = read_be16(bytes.data() + position);
    if (length < 2 || position + length > bytes.size()) {
      structure.error = "truncated JPEG segment";
      set_error(error, structure.error);
      return false;
    }
    const std::uint8_t* segment = bytes.data() + position + 2;
    const std::size_t segment_size = length - 2;
    position += length;

    if (marker == 0xDB) {  // DQT
      std::size_t cursor = 0;
      while (cursor < segment_size) {
        const std::uint8_t header = segment[cursor++];
        const int precision_bits = header >> 4;
        const int table_id = header & 0x0F;
        if (table_id < 0 || table_id >= 4) break;
        const std::size_t needed = precision_bits == 0 ? 64 : 128;
        if (cursor + needed > segment_size) break;
        for (int index = 0; index < 64; ++index) {
          const std::uint16_t value =
              precision_bits == 0 ? segment[cursor + static_cast<std::size_t>(index)]
                                  : read_be16(segment + cursor + static_cast<std::size_t>(index) * 2);
          frame.quant[static_cast<std::size_t>(table_id)]
                     [static_cast<std::size_t>(kZigZag[index])] = value;
        }
        frame.quant_valid[static_cast<std::size_t>(table_id)] = true;
        cursor += needed;
      }
      continue;
    }
    if (marker == 0xC4) {  // DHT
      std::size_t cursor = 0;
      while (cursor < segment_size) {
        const std::uint8_t header = segment[cursor++];
        const int table_class = header >> 4;
        const int table_id = header & 0x0F;
        if (table_id < 0 || table_id >= 4) break;
        if (cursor + 16 > segment_size) break;
        HuffmanTable table;
        int total = 0;
        for (int index = 0; index < 16; ++index) {
          table.counts[static_cast<std::size_t>(index) + 1] = segment[cursor + static_cast<std::size_t>(index)];
          total += table.counts[static_cast<std::size_t>(index) + 1];
        }
        cursor += 16;
        if (total > 256 || cursor + static_cast<std::size_t>(total) > segment_size) break;
        for (int index = 0; index < total; ++index) {
          table.symbols[static_cast<std::size_t>(index)] = segment[cursor + static_cast<std::size_t>(index)];
        }
        cursor += static_cast<std::size_t>(total);
        table.build();
        if (table_class == 0) {
          frame.dc[static_cast<std::size_t>(table_id)] = table;
        } else {
          frame.ac[static_cast<std::size_t>(table_id)] = table;
        }
      }
      continue;
    }
    if (marker == 0xC0 || marker == 0xC1) {
      if (segment_size < 6) continue;
      structure.baseline = marker == 0xC0;
      structure.precision = segment[0];
      structure.height = static_cast<int>(read_be16(segment + 1));
      structure.width = static_cast<int>(read_be16(segment + 3));
      structure.components = segment[5];
      if (segment_size < 6 + static_cast<std::size_t>(structure.components) * 3) {
        structure.error = "truncated JPEG frame header";
        set_error(error, structure.error);
        return false;
      }
      frame.components.clear();
      for (int index = 0; index < structure.components; ++index) {
        const std::uint8_t* entry = segment + 6 + static_cast<std::size_t>(index) * 3;
        JpegComponent component;
        component.id = entry[0];
        component.h = entry[1] >> 4;
        component.v = entry[1] & 0x0F;
        component.quant_id = entry[2];
        if (component.h < 1 || component.h > 4 || component.v < 1 || component.v > 4) {
          structure.error = "invalid JPEG sampling factor";
          set_error(error, structure.error);
          return false;
        }
        frame.max_h = std::max(frame.max_h, component.h);
        frame.max_v = std::max(frame.max_v, component.v);
        frame.components.push_back(component);
        std::array<int, 3> sampling{};
        sampling[0] = component.h;
        sampling[1] = component.v;
        sampling[2] = component.quant_id;
        structure.component_sampling.push_back(sampling);
      }
      for (int table = 0; table < 4; ++table) {
        if (frame.quant_valid[static_cast<std::size_t>(table)]) {
          structure.quant_tables.push_back(frame.quant[static_cast<std::size_t>(table)]);
        }
      }
      continue;
    }
    if (marker == 0xC2) {
      structure.progressive = true;
      structure.error = "progressive JPEG (SOF2) is not decoded in-tree";
      set_error(error, structure.error);
      return false;
    }
    if (marker >= 0xC3 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) {
      structure.arithmetic = true;
      structure.error = "arithmetic-coded or lossless JPEG is not decoded in-tree";
      set_error(error, structure.error);
      return false;
    }
    if (marker == 0xDD && segment_size >= 2) {
      structure.restart_interval = static_cast<int>(read_be16(segment));
      continue;
    }
    if (marker >= 0xE0 && marker <= 0xEF) {
      structure.app_bytes += segment_size;
      if (marker == 0xE0 && segment_size >= 5 && std::memcmp(segment, "JFIF", 4) == 0) {
        structure.has_jfif = true;
      }
      if (marker == 0xE1) {
        if (segment_size >= 6 && std::memcmp(segment, "Exif", 4) == 0) {
          structure.has_exif = true;
          for (std::size_t index = 6; index + 1 < segment_size; ++index) {
            if (segment[index] == 0xFF && segment[index + 1] == 0xD8) {
              structure.has_thumbnail = true;
              break;
            }
          }
        }
        if (segment_size >= 29 && std::memcmp(segment, "http://ns.adobe.com/xap/1.0/", 28) == 0) {
          structure.has_xmp = true;
        }
      }
      if (marker == 0xE2 && segment_size >= 11 && std::memcmp(segment, "ICC_PROFILE", 11) == 0) {
        structure.has_icc = true;
      }
      if (marker == 0xEE && segment_size >= 5 && std::memcmp(segment, "Adobe", 5) == 0) {
        structure.has_adobe = true;
      }
      continue;
    }
    if (marker == 0xDA) {  // SOS
      if (segment_size < 1) {
        structure.error = "truncated JPEG scan header";
        set_error(error, structure.error);
        return false;
      }
      const int scan_components = segment[0];
      if (segment_size < 1 + static_cast<std::size_t>(scan_components) * 2 + 3) {
        structure.error = "truncated JPEG scan header";
        set_error(error, structure.error);
        return false;
      }
      for (int index = 0; index < scan_components; ++index) {
        const int id = segment[1 + static_cast<std::size_t>(index) * 2];
        const int tables = segment[2 + static_cast<std::size_t>(index) * 2];
        for (JpegComponent& component : frame.components) {
          if (component.id != id) continue;
          component.dc_table = tables >> 4;
          component.ac_table = tables & 0x0F;
        }
      }
      ++structure.scan_count;
      frame.scan_offset = position;
      std::size_t cursor = position;
      while (cursor + 1 < bytes.size()) {
        if (bytes[cursor] == 0xFF) {
          const std::uint8_t next = bytes[cursor + 1];
          if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
            cursor += 2;
            continue;
          }
          break;
        }
        ++cursor;
      }
      frame.scan_end = cursor;
      structure.entropy_bytes = cursor - position;
      structure.ok = true;
      structure.error.clear();
      return true;
    }
  }
  structure.error = "JPEG has no scan (SOS) segment";
  set_error(error, structure.error);
  return false;
}

float sample_plane(const JpegComponent& component, int ratio_x, int ratio_y, int x, int y) {
  const int width = component.stride;
  const int height = component.plane_height;
  if (ratio_x == 1 && ratio_y == 1) {
    return static_cast<float>(component.plane[static_cast<std::size_t>(y) * static_cast<std::size_t>(width) +
                                            static_cast<std::size_t>(x)]);
  }
  const float source_x = (static_cast<float>(x) + 0.5F) / static_cast<float>(ratio_x) - 0.5F;
  const float source_y = (static_cast<float>(y) + 0.5F) / static_cast<float>(ratio_y) - 0.5F;
  const int x0 = static_cast<int>(std::floor(source_x));
  const int y0 = static_cast<int>(std::floor(source_y));
  const float tx = source_x - static_cast<float>(x0);
  const float ty = source_y - static_cast<float>(y0);
  const auto fetch = [&](int sx, int sy) {
    const int cx = std::clamp(sx, 0, width - 1);
    const int cy = std::clamp(sy, 0, height - 1);
    return static_cast<float>(
        component.plane[static_cast<std::size_t>(cy) * static_cast<std::size_t>(width) +
                        static_cast<std::size_t>(cx)]);
  };
  const float top = fetch(x0, y0) * (1.0F - tx) + fetch(x0 + 1, y0) * tx;
  const float bottom = fetch(x0, y0 + 1) * (1.0F - tx) + fetch(x0 + 1, y0 + 1) * tx;
  return top * (1.0F - ty) + bottom * ty;
}

bool decode_scan(std::span<const std::uint8_t> bytes, DecodeFrame& frame, std::string* error) {
  const JpegStructure& structure = frame.structure;
  const int mcus_x = (structure.width + 8 * frame.max_h - 1) / (8 * frame.max_h);
  const int mcus_y = (structure.height + 8 * frame.max_v - 1) / (8 * frame.max_v);
  const std::int64_t pixels = static_cast<std::int64_t>(mcus_x) * frame.max_h * 8 *
                              static_cast<std::int64_t>(mcus_y) * frame.max_v * 8;
  if (pixels > kMaxPixels) {
    set_error(error, "JPEG decodes to more than 40 megapixels; resize it first");
    return false;
  }
  for (JpegComponent& component : frame.components) {
    component.stride = mcus_x * component.h * 8;
    component.plane_height = mcus_y * component.v * 8;
    component.plane.assign(static_cast<std::size_t>(component.stride) *
                               static_cast<std::size_t>(component.plane_height),
                           0);
  }
  BitReader reader(bytes.data() + frame.scan_offset, frame.scan_end - frame.scan_offset);
  std::array<int, 4> dc_prediction{};
  int mcu_index = 0;
  bool failed = false;
  for (int my = 0; my < mcus_y && !failed; ++my) {
    for (int mx = 0; mx < mcus_x && !failed; ++mx) {
      if (structure.restart_interval > 0 && mcu_index > 0 &&
          mcu_index % structure.restart_interval == 0) {
        if (!reader.skip_restart()) {
          failed = true;
          break;
        }
        dc_prediction.fill(0);
      }
      for (JpegComponent& component : frame.components) {
        const HuffmanTable& dc_table = frame.dc[static_cast<std::size_t>(component.dc_table)];
        const HuffmanTable& ac_table = frame.ac[static_cast<std::size_t>(component.ac_table)];
        if (!dc_table.valid || !ac_table.valid) {
          set_error(error, "JPEG references a Huffman table that was never defined");
          return false;
        }
        for (int block_y = 0; block_y < component.v && !failed; ++block_y) {
          for (int block_x = 0; block_x < component.h && !failed; ++block_x) {
            std::int32_t coefficients[64] = {};
            const int dc_length = dc_table.decode(reader);
            if (dc_length < 0) {
              failed = true;
              break;
            }
            if (dc_length > 16) {
              failed = true;
              break;
            }
            const int raw_dc = reader.get_bits(dc_length);
            if (raw_dc < 0) {
              failed = true;
              break;
            }
            const int component_index = static_cast<int>(&component - frame.components.data());
            dc_prediction[static_cast<std::size_t>(component_index)] += extend_sign(raw_dc, dc_length);
            coefficients[0] = dc_prediction[static_cast<std::size_t>(component_index)] *
                              static_cast<std::int32_t>(frame.quantized(component.quant_id, 0));
            int coefficient = 1;
            while (coefficient < 64) {
              const int symbol = ac_table.decode(reader);
              if (symbol < 0) {
                failed = true;
                break;
              }
              const int run = symbol >> 4;
              const int size = symbol & 0x0F;
              if (size == 0) {
                if (run == 15) {
                  coefficient += 16;
                  continue;
                }
                break;  // end of block
              }
              coefficient += run;
              if (coefficient >= 64) break;
              const int raw = reader.get_bits(size);
              if (raw < 0) {
                failed = true;
                break;
              }
              coefficients[static_cast<std::size_t>(kZigZag[coefficient])] =
                  static_cast<std::int32_t>(extend_sign(raw, size)) *
                  static_cast<std::int32_t>(frame.quantized(component.quant_id, coefficient));
              ++coefficient;
            }
            if (failed) break;
            const int origin_x = (mx * component.h + block_x) * 8;
            const int origin_y = (my * component.v + block_y) * 8;
            inverse_dct(coefficients,
                        component.plane.data() +
                            static_cast<std::size_t>(origin_y) * static_cast<std::size_t>(component.stride) +
                            static_cast<std::size_t>(origin_x),
                        component.stride);
          }
        }
      }
      ++mcu_index;
    }
  }
  if (failed) {
    set_error(error, "truncated or corrupt JPEG entropy data");
    return false;
  }
  return true;
}

RgbImage to_rgb(const DecodeFrame& frame) {
  RgbImage image;
  image.width = frame.structure.width;
  image.height = frame.structure.height;
  image.pixels.resize(static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height) * 3);
  if (frame.components.empty()) return image;
  const int ratio_c0_x = frame.max_h / frame.components[0].h;
  const int ratio_c0_y = frame.max_v / frame.components[0].v;
  const bool color = frame.components.size() >= 3;
  int ratio_x[2] = {1, 1};
  int ratio_y[2] = {1, 1};
  if (color) {
    ratio_x[0] = frame.max_h / frame.components[1].h;
    ratio_y[0] = frame.max_v / frame.components[1].v;
    ratio_x[1] = frame.max_h / frame.components[2].h;
    ratio_y[1] = frame.max_v / frame.components[2].v;
  }
  for (int y = 0; y < image.height; ++y) {
    for (int x = 0; x < image.width; ++x) {
      const float luminance = sample_plane(frame.components[0], ratio_c0_x, ratio_c0_y, x, y);
      float red = luminance;
      float green = luminance;
      float blue = luminance;
      if (color) {
        const float cb = sample_plane(frame.components[1], ratio_x[0], ratio_y[0], x, y) - 128.0F;
        const float cr = sample_plane(frame.components[2], ratio_x[1], ratio_y[1], x, y) - 128.0F;
        red = luminance + 1.402F * cr;
        green = luminance - 0.344136F * cb - 0.714136F * cr;
        blue = luminance + 1.772F * cb;
      }
      const std::size_t target = (static_cast<std::size_t>(y) * static_cast<std::size_t>(image.width) +
                                  static_cast<std::size_t>(x)) *
                                 3;
      image.pixels[target] = static_cast<std::uint8_t>(std::clamp<long>(std::lround(red), 0, 255));
      image.pixels[target + 1] = static_cast<std::uint8_t>(std::clamp<long>(std::lround(green), 0, 255));
      image.pixels[target + 2] = static_cast<std::uint8_t>(std::clamp<long>(std::lround(blue), 0, 255));
    }
  }
  return image;
}

// ---------------------------------------------------------------------- PNG --

int png_channels(int color_type) {
  switch (color_type) {
    case 0: return 1;  // grayscale
    case 2: return 3;  // truecolour
    case 3: return 1;  // palette index
    case 4: return 2;  // grayscale + alpha
    case 6: return 4;  // truecolour + alpha
    default: return 0;
  }
}

int paeth_predictor(int left, int up, int up_left) {
  const int estimate = left + up - up_left;
  const int distance_left = std::abs(estimate - left);
  const int distance_up = std::abs(estimate - up);
  const int distance_up_left = std::abs(estimate - up_left);
  if (distance_left <= distance_up && distance_left <= distance_up_left) return left;
  if (distance_up <= distance_up_left) return up;
  return up_left;
}

}  // namespace

Json JpegStructure::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  if (!error.empty()) json["error"] = error;
  json["baseline"] = baseline;
  json["progressive"] = progressive;
  json["arithmetic"] = arithmetic;
  json["precision"] = precision;
  json["width"] = width;
  json["height"] = height;
  json["components"] = components;
  json["has_jfif"] = has_jfif;
  json["has_exif"] = has_exif;
  json["has_xmp"] = has_xmp;
  json["has_icc"] = has_icc;
  json["has_adobe"] = has_adobe;
  json["has_thumbnail"] = has_thumbnail;
  json["restart_interval"] = restart_interval;
  json["scan_count"] = scan_count;
  json["app_bytes"] = static_cast<std::int64_t>(app_bytes);
  json["entropy_bytes"] = static_cast<std::int64_t>(entropy_bytes);
  Json tables = Json::array();
  for (const auto& table : quant_tables) {
    Json values = Json::array();
    for (const std::uint16_t value : table) values.push_back(static_cast<std::int64_t>(value));
    tables.push_back(values);
  }
  json["quant_tables"] = tables;
  json["table_count"] = static_cast<std::int64_t>(quant_tables.size());
  Json sampling = Json::array();
  for (const auto& entry : component_sampling) {
    Json values = Json::array();
    for (const int value : entry) values.push_back(value);
    sampling.push_back(values);
  }
  json["component_sampling"] = sampling;
  return json;
}

JpegStructure inspect_jpeg(std::span<const std::uint8_t> bytes) {
  DecodeFrame frame;
  std::string error;
  if (!parse_jpeg_header(bytes, frame, &error)) {
    if (frame.structure.error.empty()) frame.structure.error = error;
    return frame.structure;
  }
  // A header-only walk leaves `ok` set by the SOS handler; that is what callers
  // want: structure known, pixels untouched.
  return frame.structure;
}

std::optional<RgbImage> decode_jpeg(std::span<const std::uint8_t> bytes, std::string* error) {
  DecodeFrame frame;
  if (!parse_jpeg_header(bytes, frame, error)) return std::nullopt;
  if (frame.structure.width <= 0 || frame.structure.height <= 0) {
    set_error(error, "JPEG frame has no usable dimensions");
    return std::nullopt;
  }
  if (frame.structure.components != 1 && frame.structure.components != 3) {
    set_error(error, "JPEG with " + std::to_string(frame.structure.components) +
                         " components (CMYK/YCCK) is not decoded in-tree");
    return std::nullopt;
  }
  if (!decode_scan(bytes, frame, error)) return std::nullopt;
  return to_rgb(frame);
}

std::optional<RgbImage> decode_png(std::span<const std::uint8_t> bytes, std::string* error) {
  static const std::uint8_t kSignature[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
  if (bytes.size() < 33 || std::memcmp(bytes.data(), kSignature, 8) != 0) {
    set_error(error, "not a PNG file");
    return std::nullopt;
  }
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  int bit_depth = 0;
  int color_type = -1;
  int interlace = 0;
  std::vector<std::uint8_t> compressed;
  std::vector<std::uint8_t> palette;
  std::size_t position = 8;
  bool saw_header = false;
  while (position + 8 <= bytes.size()) {
    const std::uint32_t length = read_be32(bytes.data() + position);
    if (position + 12 + static_cast<std::size_t>(length) > bytes.size()) {
      set_error(error, "truncated PNG chunk");
      return std::nullopt;
    }
    const std::string type(reinterpret_cast<const char*>(bytes.data() + position + 4), 4);
    const std::uint8_t* chunk = bytes.data() + position + 8;
    if (type == "IHDR") {
      if (length < 13) {
        set_error(error, "truncated PNG header");
        return std::nullopt;
      }
      width = read_be32(chunk);
      height = read_be32(chunk + 4);
      bit_depth = chunk[8];
      color_type = chunk[9];
      interlace = chunk[12];
      saw_header = true;
    } else if (type == "PLTE") {
      palette.assign(chunk, chunk + length);
    } else if (type == "IDAT") {
      compressed.insert(compressed.end(), chunk, chunk + length);
    } else if (type == "IEND") {
      break;
    }
    position += 12 + static_cast<std::size_t>(length);
  }
  if (!saw_header) {
    set_error(error, "PNG has no IHDR chunk");
    return std::nullopt;
  }
  if (interlace != 0) {
    set_error(error, "interlaced (Adam7) PNG is not decoded in-tree");
    return std::nullopt;
  }
  const int channels = png_channels(color_type);
  if (channels == 0) {
    set_error(error, "unsupported PNG colour type");
    return std::nullopt;
  }
  if (bit_depth != 1 && bit_depth != 2 && bit_depth != 4 && bit_depth != 8 && bit_depth != 16) {
    set_error(error, "unsupported PNG bit depth");
    return std::nullopt;
  }
  if (width == 0 || height == 0 ||
      static_cast<std::int64_t>(width) * static_cast<std::int64_t>(height) > kMaxPixels) {
    set_error(error, "PNG dimensions exceed the 40 megapixel decode ceiling");
    return std::nullopt;
  }
  if (color_type == 3 && palette.empty()) {
    set_error(error, "palette PNG has no PLTE chunk");
    return std::nullopt;
  }
  const std::size_t bits_per_pixel = static_cast<std::size_t>(channels) * static_cast<std::size_t>(bit_depth);
  const std::size_t bytes_per_pixel = std::max<std::size_t>(1, (bits_per_pixel + 7) / 8);
  const std::size_t stride = (static_cast<std::size_t>(width) * bits_per_pixel + 7) / 8;
  const std::size_t raw_size = static_cast<std::size_t>(height) * (stride + 1);
  std::string inflate_error;
  const auto raw = inflate::zlib(compressed, raw_size, &inflate_error);
  if (!raw.has_value()) {
    set_error(error, "PNG image data could not be inflated: " + inflate_error);
    return std::nullopt;
  }
  if (raw->size() < raw_size) {
    set_error(error, "PNG image data is shorter than its declared dimensions");
    return std::nullopt;
  }

  // Undo the per-scanline filters (PNG spec section 9).
  std::vector<std::uint8_t> raster(static_cast<std::size_t>(height) * stride, 0);
  for (std::uint32_t y = 0; y < height; ++y) {
    const std::uint8_t filter = (*raw)[static_cast<std::size_t>(y) * (stride + 1)];
    const std::uint8_t* source = raw->data() + static_cast<std::size_t>(y) * (stride + 1) + 1;
    std::uint8_t* target = raster.data() + static_cast<std::size_t>(y) * stride;
    const std::uint8_t* previous = y == 0 ? nullptr : raster.data() + static_cast<std::size_t>(y - 1) * stride;
    for (std::size_t x = 0; x < stride; ++x) {
      const int left = x >= bytes_per_pixel ? target[x - bytes_per_pixel] : 0;
      const int up = previous != nullptr ? previous[x] : 0;
      const int up_left = previous != nullptr && x >= bytes_per_pixel ? previous[x - bytes_per_pixel] : 0;
      int value = source[x];
      switch (filter) {
        case 0: break;
        case 1: value += left; break;
        case 2: value += up; break;
        case 3: value += (left + up) / 2; break;
        case 4: value += paeth_predictor(left, up, up_left); break;
        default:
          set_error(error, "PNG uses an unknown scanline filter");
          return std::nullopt;
      }
      target[x] = static_cast<std::uint8_t>(value & 0xFF);
    }
  }

  RgbImage image;
  image.width = static_cast<int>(width);
  image.height = static_cast<int>(height);
  image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 3);
  const int max_sample = (1 << bit_depth) - 1;
  const auto read_sample = [&](const std::uint8_t* row, std::size_t index) -> int {
    if (bit_depth == 8) return row[index];
    if (bit_depth == 16) return static_cast<int>(read_be16(row + index * 2));
    const std::size_t bit_offset = index * static_cast<std::size_t>(bit_depth);
    const std::size_t byte_index = bit_offset / 8;
    const int shift = 8 - static_cast<int>(bit_offset % 8) - bit_depth;
    return (row[byte_index] >> shift) & (max_sample);
  };
  const auto scale = [&](int value) -> std::uint8_t {
    if (bit_depth == 8) return static_cast<std::uint8_t>(value);
    if (bit_depth == 16) return static_cast<std::uint8_t>(value >> 8);
    return static_cast<std::uint8_t>(value * 255 / max_sample);
  };
  for (std::uint32_t y = 0; y < height; ++y) {
    const std::uint8_t* row = raster.data() + static_cast<std::size_t>(y) * stride;
    for (std::uint32_t x = 0; x < width; ++x) {
      std::uint8_t red = 0;
      std::uint8_t green = 0;
      std::uint8_t blue = 0;
      if (color_type == 2 || color_type == 6) {
        red = scale(read_sample(row, static_cast<std::size_t>(x) * channels));
        green = scale(read_sample(row, static_cast<std::size_t>(x) * channels + 1));
        blue = scale(read_sample(row, static_cast<std::size_t>(x) * channels + 2));
      } else if (color_type == 3) {
        const std::size_t index = static_cast<std::size_t>(read_sample(row, x));
        if (index * 3 + 2 < palette.size()) {
          red = palette[index * 3];
          green = palette[index * 3 + 1];
          blue = palette[index * 3 + 2];
        }
      } else {
        red = scale(read_sample(row, static_cast<std::size_t>(x) * channels));
        green = red;
        blue = red;
      }
      const std::size_t target = (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) +
                                  static_cast<std::size_t>(x)) *
                                 3;
      image.pixels[target] = red;
      image.pixels[target + 1] = green;
      image.pixels[target + 2] = blue;
    }
  }
  return image;
}

}  // namespace uiiicrde::imaging
