#include "uiiicrde/core/imaging.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <numbers>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/image_codec.hpp"

namespace uiiicrde::imaging {
namespace {

constexpr double kPi = std::numbers::pi;

std::uint16_t read_le16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}
std::uint32_t read_le32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}
std::uint16_t read_be16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}
std::uint32_t read_be32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

std::vector<std::uint8_t> read_prefix(const std::filesystem::path& path, std::size_t bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return {};
  std::vector<std::uint8_t> buffer(bytes);
  input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(bytes));
  buffer.resize(static_cast<std::size_t>(input.gcount()));
  return buffer;
}

std::optional<GrayImage> decode_bmp(const std::vector<std::uint8_t>& data) {
  if (data.size() < 54 || data[0] != 'B' || data[1] != 'M') return std::nullopt;
  const std::uint32_t pixel_offset = read_le32(data.data() + 10);
  const std::uint32_t dib_size = read_le32(data.data() + 14);
  if (dib_size < 40) return std::nullopt;
  const std::int32_t width = static_cast<std::int32_t>(read_le32(data.data() + 18));
  const std::int32_t height_raw = static_cast<std::int32_t>(read_le32(data.data() + 22));
  const std::uint16_t bits = read_le16(data.data() + 28);
  const std::uint32_t compression = read_le32(data.data() + 30);
  if (width <= 0 || height_raw == 0 || compression != 0) return std::nullopt;
  const bool top_down = height_raw < 0;
  const int height = top_down ? -height_raw : height_raw;
  if (bits != 24 && bits != 32) return std::nullopt;
  const std::size_t bytes_per_pixel = bits / 8;
  const std::size_t stride = ((static_cast<std::size_t>(width) * bytes_per_pixel + 3) / 4) * 4;
  if (pixel_offset + stride * static_cast<std::size_t>(height) > data.size()) return std::nullopt;

  GrayImage image;
  image.width = width;
  image.height = height;
  image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
  for (int y = 0; y < height; ++y) {
    const int source_y = top_down ? y : height - 1 - y;
    const std::uint8_t* row = data.data() + pixel_offset + static_cast<std::size_t>(source_y) * stride;
    for (int x = 0; x < width; ++x) {
      const std::uint8_t* pixel = row + static_cast<std::size_t>(x) * bytes_per_pixel;
      const int blue = pixel[0];
      const int green = pixel[1];
      const int red = pixel[2];
      image.pixels[static_cast<std::size_t>(y) * width + x] =
          static_cast<std::uint8_t>((red * 299 + green * 587 + blue * 114) / 1000);
    }
  }
  return image;
}

std::optional<GrayImage> decode_pnm(const std::vector<std::uint8_t>& data) {
  if (data.size() < 3 || data[0] != 'P' || (data[1] != '5' && data[1] != '6')) return std::nullopt;
  const bool color = data[1] == '6';
  std::size_t position = 2;
  const auto skip = [&]() {
    while (position < data.size()) {
      const char c = static_cast<char>(data[position]);
      if (c == '#') {
        while (position < data.size() && data[position] != '\n') ++position;
      } else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++position;
      } else {
        break;
      }
    }
  };
  const auto read_number = [&]() -> long {
    skip();
    long value = 0;
    bool any = false;
    while (position < data.size() && data[position] >= '0' && data[position] <= '9') {
      value = value * 10 + (data[position] - '0');
      ++position;
      any = true;
    }
    return any ? value : -1;
  };
  const long width = read_number();
  const long height = read_number();
  const long max_value = read_number();
  if (width <= 0 || height <= 0 || max_value <= 0 || max_value > 65535) return std::nullopt;
  ++position;  // single whitespace before raster
  const std::size_t channels = color ? 3 : 1;
  const std::size_t bytes_per_sample = max_value > 255 ? 2 : 1;
  const std::size_t needed = static_cast<std::size_t>(width) * static_cast<std::size_t>(height) *
                             channels * bytes_per_sample;
  if (position + needed > data.size()) return std::nullopt;

  GrayImage image;
  image.width = static_cast<int>(width);
  image.height = static_cast<int>(height);
  image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
  const std::uint8_t* raster = data.data() + position;
  for (std::size_t i = 0; i < image.pixels.size(); ++i) {
    int red = 0, green = 0, blue = 0;
    if (bytes_per_sample == 2) {
      const std::size_t base = i * channels * 2;
      if (color) {
        red = read_be16(raster + base);
        green = read_be16(raster + base + 2);
        blue = read_be16(raster + base + 4);
      } else {
        red = green = blue = read_be16(raster + base);
      }
      const double scale = 255.0 / static_cast<double>(max_value);
      red = static_cast<int>(red * scale);
      green = static_cast<int>(green * scale);
      blue = static_cast<int>(blue * scale);
    } else {
      const std::size_t base = i * channels;
      if (color) {
        red = raster[base];
        green = raster[base + 1];
        blue = raster[base + 2];
      } else {
        red = green = blue = raster[base];
      }
      if (max_value != 255) {
        const double scale = 255.0 / static_cast<double>(max_value);
        red = static_cast<int>(red * scale);
        green = static_cast<int>(green * scale);
        blue = static_cast<int>(blue * scale);
      }
    }
    image.pixels[i] = static_cast<std::uint8_t>(std::clamp((red * 299 + green * 587 + blue * 114) / 1000, 0, 255));
  }
  return image;
}

struct TiffReader {
  const std::vector<std::uint8_t>& data;
  std::size_t base = 0;
  bool little = true;

  std::uint16_t u16(std::size_t offset) const {
    if (base + offset + 2 > data.size()) return 0;
    const std::uint8_t* p = data.data() + base + offset;
    return little ? read_le16(p) : read_be16(p);
  }
  std::uint32_t u32(std::size_t offset) const {
    if (base + offset + 4 > data.size()) return 0;
    const std::uint8_t* p = data.data() + base + offset;
    return little ? read_le32(p) : read_be32(p);
  }
};

std::string tiff_ascii(const TiffReader& tiff, std::size_t value_offset, std::uint32_t count,
                       bool inline_value) {
  std::string out;
  if (count == 0 || count > 512) return out;
  const std::size_t start = inline_value ? value_offset : tiff.u32(value_offset);
  for (std::uint32_t i = 0; i < count; ++i) {
    if (tiff.base + start + i >= tiff.data.size()) break;
    const char c = static_cast<char>(tiff.data[tiff.base + start + i]);
    if (c == '\0') break;
    out.push_back(c);
  }
  return out;
}

double tiff_rational(const TiffReader& tiff, std::size_t value_offset, bool inline_value) {
  const std::size_t start = inline_value ? value_offset : tiff.u32(value_offset);
  const std::uint32_t numerator = tiff.u32(start);
  const std::uint32_t denominator = tiff.u32(start + 4);
  if (denominator == 0) return 0.0;
  return static_cast<double>(numerator) / static_cast<double>(denominator);
}

struct ExifData {
  bool present = false;
  bool has_gps = false;
  double latitude = 0.0;
  double longitude = 0.0;
  std::map<std::string, std::string> tags;
};

double dms_to_degrees(const TiffReader& tiff, std::size_t value_offset) {
  const std::size_t start = tiff.u32(value_offset);
  const double degrees = tiff_rational(tiff, start, true);
  const double minutes = tiff_rational(tiff, start + 8, true);
  const double seconds = tiff_rational(tiff, start + 16, true);
  return degrees + minutes / 60.0 + seconds / 3600.0;
}

void parse_ifd(const TiffReader& tiff, std::size_t ifd_offset, ExifData& exif, int depth,
               bool gps_ifd) {
  if (depth > 4 || ifd_offset == 0) return;
  const std::uint16_t entries = tiff.u16(ifd_offset);
  if (entries > 512) return;
  for (std::uint16_t i = 0; i < entries; ++i) {
    const std::size_t entry = ifd_offset + 2 + static_cast<std::size_t>(i) * 12;
    const std::uint16_t tag = tiff.u16(entry);
    const std::uint16_t type = tiff.u16(entry + 2);
    const std::uint32_t count = tiff.u32(entry + 4);
    const std::size_t value_offset = entry + 8;
    const bool inline_value = type == 3 || type == 4 ? count <= 1 : count <= 4;

    if (tag == 0x8769 || tag == 0x8825) {
      parse_ifd(tiff, tiff.u32(value_offset), exif, depth + 1, tag == 0x8825);
      continue;
    }
    if (gps_ifd) {
      if (tag == 1) {
        exif.tags["GPSLatitudeRef"] = tiff_ascii(tiff, value_offset, count, true);
      } else if (tag == 2) {
        exif.latitude = dms_to_degrees(tiff, value_offset);
      } else if (tag == 3) {
        exif.tags["GPSLongitudeRef"] = tiff_ascii(tiff, value_offset, count, true);
      } else if (tag == 4) {
        exif.longitude = dms_to_degrees(tiff, value_offset);
      } else if (tag == 5) {
        exif.tags["GPSAltitudeRef"] = std::to_string(tiff.u16(value_offset));
      } else if (tag == 6) {
        exif.tags["GPSAltitude"] = std::to_string(tiff_rational(tiff, value_offset, false));
      }
      continue;
    }
    switch (tag) {
      case 0x010F:
        exif.tags["Make"] = tiff_ascii(tiff, value_offset, count, inline_value);
        break;
      case 0x0110:
        exif.tags["Model"] = tiff_ascii(tiff, value_offset, count, inline_value);
        break;
      case 0x0112:
        exif.tags["Orientation"] = std::to_string(tiff.u16(value_offset));
        break;
      case 0x0131:
        exif.tags["Software"] = tiff_ascii(tiff, value_offset, count, inline_value);
        break;
      case 0x0132:
        exif.tags["DateTime"] = tiff_ascii(tiff, value_offset, count, inline_value);
        break;
      case 0x9003:
        exif.tags["DateTimeOriginal"] = tiff_ascii(tiff, value_offset, count, inline_value);
        break;
      case 0x829A:
        exif.tags["ExposureTime"] = std::to_string(tiff_rational(tiff, value_offset, false));
        break;
      case 0x829D:
        exif.tags["FNumber"] = std::to_string(tiff_rational(tiff, value_offset, false));
        break;
      case 0x8827:
        exif.tags["ISO"] = std::to_string(tiff.u16(value_offset));
        break;
      case 0x920A:
        exif.tags["FocalLength"] = std::to_string(tiff_rational(tiff, value_offset, false));
        break;
      case 0xA002:
        exif.tags["PixelWidth"] = std::to_string(tiff.u32(value_offset));
        break;
      case 0xA003:
        exif.tags["PixelHeight"] = std::to_string(tiff.u32(value_offset));
        break;
      default:
        break;
    }
  }
}

ExifData read_exif(const std::vector<std::uint8_t>& data) {
  ExifData exif;
  std::size_t position = 2;
  while (position + 4 <= data.size()) {
    if (data[position] != 0xFF) {
      ++position;
      continue;
    }
    const std::uint8_t marker = data[position + 1];
    if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      position += 2;
      continue;
    }
    if (marker == 0xDA || marker == 0xD9) break;  // start of scan / end of image
    if (position + 4 > data.size()) break;
    const std::uint16_t length = read_be16(data.data() + position + 2);
    if (length < 2 || position + 2 + length > data.size()) break;
    const std::uint8_t* segment = data.data() + position + 4;
    const std::size_t payload = length - 2;
    if (marker == 0xE1 && payload > 6 && std::memcmp(segment, "Exif\0\0", 6) == 0) {
      const std::size_t tiff_base = position + 10;
      if (tiff_base + 8 > data.size()) break;
      TiffReader tiff{data, tiff_base, true};
      if (data[tiff_base] == 'M' && data[tiff_base + 1] == 'M') {
        tiff.little = false;
      } else if (data[tiff_base] == 'I' && data[tiff_base + 1] == 'I') {
        tiff.little = true;
      } else {
        break;
      }
      const std::uint16_t magic = tiff.u16(2);
      if (magic != 42) break;
      const std::uint32_t ifd0 = tiff.u32(4);
      exif.present = true;
      parse_ifd(tiff, ifd0, exif, 0, false);
      exif.has_gps = exif.latitude != 0.0 || exif.longitude != 0.0;
      if (exif.tags.count("GPSLatitudeRef") != 0 && exif.tags["GPSLatitudeRef"] == "S") {
        exif.latitude = -exif.latitude;
      }
      if (exif.tags.count("GPSLongitudeRef") != 0 && exif.tags["GPSLongitudeRef"] == "W") {
        exif.longitude = -exif.longitude;
      }
      break;
    }
    position += 2 + length;
  }
  return exif;
}

bool jpeg_dimensions(const std::vector<std::uint8_t>& data, int& width, int& height) {
  std::size_t position = 2;
  while (position + 9 < data.size()) {
    if (data[position] != 0xFF) {
      ++position;
      continue;
    }
    const std::uint8_t marker = data[position + 1];
    if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      position += 2;
      continue;
    }
    if (marker == 0xDA) break;
    const std::uint16_t length = read_be16(data.data() + position + 2);
    if (length < 2) break;
    const bool is_sof = (marker >= 0xC0 && marker <= 0xCF) && marker != 0xC4 && marker != 0xC8 &&
                        marker != 0xCC;
    if (is_sof && position + 9 < data.size()) {
      height = read_be16(data.data() + position + 5);
      width = read_be16(data.data() + position + 7);
      return width > 0 && height > 0;
    }
    position += 2 + length;
  }
  return false;
}

std::string media_format(const std::vector<std::uint8_t>& data) {
  if (data.size() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) return "jpeg";
  if (data.size() >= 8 && std::memcmp(data.data(), "\x89PNG\r\n\x1a\n", 8) == 0) return "png";
  if (data.size() >= 2 && data[0] == 'B' && data[1] == 'M') return "bmp";
  if (data.size() >= 2 && data[0] == 'P' && (data[1] == '5' || data[1] == '6')) return "pnm";
  if (data.size() >= 4 && std::memcmp(data.data(), "GIF8", 4) == 0) return "gif";
  if (data.size() >= 4 && std::memcmp(data.data(), "%PDF", 4) == 0) return "pdf";
  return "unknown";
}

double shannon_entropy(const GrayImage& image) {
  std::array<std::size_t, 256> histogram{};
  for (const std::uint8_t value : image.pixels) ++histogram[value];
  double entropy = 0.0;
  const double total = static_cast<double>(image.pixels.size());
  for (const std::size_t count : histogram) {
    if (count == 0) continue;
    const double p = static_cast<double>(count) / total;
    entropy -= p * std::log2(p);
  }
  return entropy;
}

}  // namespace


std::optional<RgbImage> load_rgb_image(const std::filesystem::path& path, std::string* error) {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  if (ec) {
    if (error != nullptr) *error = "cannot stat image";
    return std::nullopt;
  }
  if (size > 128ull * 1024ull * 1024ull) {
    if (error != nullptr) *error = "image exceeds the 128 MiB evidence ceiling";
    return std::nullopt;
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    if (error != nullptr) *error = "cannot open image";
    return std::nullopt;
  }
  std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
  input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
  data.resize(static_cast<std::size_t>(input.gcount()));

  // BMP 24/32-bit uncompressed.
  if (data.size() >= 54 && data[0] == 'B' && data[1] == 'M') {
    const std::uint32_t pixel_offset = read_le32(data.data() + 10);
    const std::int32_t width = static_cast<std::int32_t>(read_le32(data.data() + 18));
    const std::int32_t raw_height = static_cast<std::int32_t>(read_le32(data.data() + 22));
    const std::uint16_t bits = read_le16(data.data() + 28);
    const std::uint32_t compression = read_le32(data.data() + 30);
    if (width > 0 && raw_height != 0 && compression == 0 && (bits == 24 || bits == 32)) {
      const bool top_down = raw_height < 0;
      const int height = top_down ? -raw_height : raw_height;
      const std::size_t bpp = bits / 8;
      const std::size_t stride = ((static_cast<std::size_t>(width) * bpp + 3) / 4) * 4;
      if (pixel_offset + stride * static_cast<std::size_t>(height) <= data.size()) {
        RgbImage image;
        image.width = width;
        image.height = height;
        image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 3);
        for (int y = 0; y < height; ++y) {
          const int source_y = top_down ? y : height - 1 - y;
          const std::uint8_t* row =
              data.data() + pixel_offset + static_cast<std::size_t>(source_y) * stride;
          for (int x = 0; x < width; ++x) {
            const std::uint8_t* pixel = row + static_cast<std::size_t>(x) * bpp;
            const std::size_t target =
                (static_cast<std::size_t>(y) * static_cast<std::size_t>(width) + static_cast<std::size_t>(x)) * 3;
            image.pixels[target] = pixel[2];
            image.pixels[target + 1] = pixel[1];
            image.pixels[target + 2] = pixel[0];
          }
        }
        return image;
      }
    }
  }

  // PPM (P6) / PGM (P5) raster.
  if (data.size() >= 3 && data[0] == 'P' && (data[1] == '5' || data[1] == '6')) {
    const bool color = data[1] == '6';
    std::size_t position = 2;
    const auto skip = [&]() {
      while (position < data.size()) {
        const char c = static_cast<char>(data[position]);
        if (c == '#') {
          while (position < data.size() && data[position] != '\n') ++position;
        } else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
          ++position;
        } else {
          break;
        }
      }
    };
    const auto number = [&]() -> long {
      skip();
      long value = 0;
      bool any = false;
      while (position < data.size() && data[position] >= '0' && data[position] <= '9') {
        value = value * 10 + (data[position] - '0');
        ++position;
        any = true;
      }
      return any ? value : -1;
    };
    const long width = number();
    const long height = number();
    const long max_value = number();
    if (width > 0 && height > 0 && max_value > 0 && max_value <= 65535) {
      ++position;
      const std::size_t channels = color ? 3 : 1;
      const std::size_t sample_bytes = max_value > 255 ? 2 : 1;
      const std::size_t needed = static_cast<std::size_t>(width) * static_cast<std::size_t>(height) *
                                 channels * sample_bytes;
      if (position + needed <= data.size()) {
        RgbImage image;
        image.width = static_cast<int>(width);
        image.height = static_cast<int>(height);
        image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 3);
        const std::uint8_t* raster = data.data() + position;
        const double scale = 255.0 / static_cast<double>(max_value);
        for (std::size_t i = 0; i < static_cast<std::size_t>(width) * static_cast<std::size_t>(height); ++i) {
          int values[3] = {0, 0, 0};
          for (std::size_t channel = 0; channel < channels; ++channel) {
            const std::size_t index = (i * channels + channel) * sample_bytes;
            const int raw = sample_bytes == 2 ? static_cast<int>(read_be16(raster + index))
                                              : static_cast<int>(raster[index]);
            values[color ? channel : 0] = static_cast<int>(raw * scale);
          }
          const std::size_t target = i * 3;
          image.pixels[target] = static_cast<std::uint8_t>(std::clamp(values[0], 0, 255));
          image.pixels[target + 1] = static_cast<std::uint8_t>(
              std::clamp(color ? values[1] : values[0], 0, 255));
          image.pixels[target + 2] = static_cast<std::uint8_t>(
              std::clamp(color ? values[2] : values[0], 0, 255));
        }
        return image;
      }
    }
  }
  // JPEG (baseline) and PNG are what actually arrive from phones, screenshots
  // and chat exports, so they are decoded here instead of being metadata-only.
  if (data.size() >= 3 && data[0] == 0xFF && data[1] == 0xD8) {
    std::string decode_error;
    if (auto jpeg = decode_jpeg(data, &decode_error)) return jpeg;
    if (error != nullptr) *error = decode_error;
    return std::nullopt;
  }
  if (data.size() >= 8 && std::memcmp(data.data(), "\x89PNG\r\n\x1a\n", 8) == 0) {
    std::string decode_error;
    if (auto png = decode_png(data, &decode_error)) return png;
    if (error != nullptr) *error = decode_error;
    return std::nullopt;
  }
  if (error != nullptr) {
    *error = "pixel decoding supports BMP, PGM/PPM, baseline JPEG and PNG";
  }
  return std::nullopt;
}

GrayImage to_gray(const RgbImage& image) {
  GrayImage gray;
  if (!image.valid()) return gray;
  gray.width = image.width;
  gray.height = image.height;
  gray.pixels.resize(static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height));
  for (std::size_t i = 0; i < gray.pixels.size(); ++i) {
    const int red = image.pixels[i * 3];
    const int green = image.pixels[i * 3 + 1];
    const int blue = image.pixels[i * 3 + 2];
    gray.pixels[i] = static_cast<std::uint8_t>((red * 299 + green * 587 + blue * 114) / 1000);
  }
  return gray;
}

std::optional<GrayImage> load_image(const std::filesystem::path& path, std::string* error) {
  std::error_code ec;
  const auto size = std::filesystem::file_size(path, ec);
  if (ec) {
    if (error != nullptr) *error = "cannot stat image: " + ec.message();
    return std::nullopt;
  }
  if (size > 128ull * 1024ull * 1024ull) {
    if (error != nullptr) *error = "image exceeds the 128 MiB evidence ceiling";
    return std::nullopt;
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    if (error != nullptr) *error = "cannot open image";
    return std::nullopt;
  }
  std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
  input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
  data.resize(static_cast<std::size_t>(input.gcount()));

  if (auto bmp = decode_bmp(data)) return bmp;
  if (auto pnm = decode_pnm(data)) return pnm;
  const std::string container = media_format(data);
  if (container == "jpeg" || container == "png") {
    std::string decode_error;
    std::optional<RgbImage> rgb = container == "jpeg" ? decode_jpeg(data, &decode_error)
                                                       : decode_png(data, &decode_error);
    if (rgb.has_value()) return to_gray(*rgb);
    if (error != nullptr) *error = decode_error;
    return std::nullopt;
  }
  if (error != nullptr) {
    *error = "unsupported image container: " + container;
  }
  return std::nullopt;
}

GrayImage resize_box(const GrayImage& image, int width, int height) {
  GrayImage output;
  if (!image.valid() || width <= 0 || height <= 0) return output;
  output.width = width;
  output.height = height;
  output.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
  for (int y = 0; y < height; ++y) {
    const int y0 = y * image.height / height;
    const int y1 = std::max(y0 + 1, (y + 1) * image.height / height);
    for (int x = 0; x < width; ++x) {
      const int x0 = x * image.width / width;
      const int x1 = std::max(x0 + 1, (x + 1) * image.width / width);
      long sum = 0;
      long count = 0;
      for (int sy = y0; sy < std::min(y1, image.height); ++sy) {
        for (int sx = x0; sx < std::min(x1, image.width); ++sx) {
          sum += image.at(sx, sy);
          ++count;
        }
      }
      output.pixels[static_cast<std::size_t>(y) * width + x] =
          static_cast<std::uint8_t>(count == 0 ? 0 : sum / count);
    }
  }
  return output;
}

GrayImage sobel_magnitude(const GrayImage& image) {
  GrayImage output;
  if (!image.valid()) return output;
  output.width = image.width;
  output.height = image.height;
  output.pixels.assign(image.pixels.size(), 0);
  for (int y = 1; y + 1 < image.height; ++y) {
    for (int x = 1; x + 1 < image.width; ++x) {
      const int gx = -image.at(x - 1, y - 1) - 2 * image.at(x - 1, y) - image.at(x - 1, y + 1) +
                     image.at(x + 1, y - 1) + 2 * image.at(x + 1, y) + image.at(x + 1, y + 1);
      const int gy = -image.at(x - 1, y - 1) - 2 * image.at(x, y - 1) - image.at(x + 1, y - 1) +
                     image.at(x - 1, y + 1) + 2 * image.at(x, y + 1) + image.at(x + 1, y + 1);
      const int magnitude = static_cast<int>(std::sqrt(static_cast<double>(gx * gx + gy * gy)));
      output.pixels[static_cast<std::size_t>(y) * image.width + x] =
          static_cast<std::uint8_t>(std::min(255, magnitude));
    }
  }
  return output;
}

GrayImage threshold_edges(const GrayImage& image, std::uint8_t threshold) {
  GrayImage output = image;
  for (std::uint8_t& pixel : output.pixels) {
    pixel = pixel >= threshold ? 255 : 0;
  }
  return output;
}

std::uint64_t dhash64(const GrayImage& image) {
  if (!image.valid()) return 0;
  const GrayImage resized = resize_box(image, 9, 8);
  std::uint64_t hash = 0;
  int bit = 0;
  for (int y = 0; y < 8; ++y) {
    for (int x = 0; x < 8; ++x) {
      const bool brighter = resized.at(x, y) > resized.at(x + 1, y);
      if (brighter) hash |= (1ull << bit);
      ++bit;
    }
  }
  return hash;
}

int hamming_distance(std::uint64_t left, std::uint64_t right) {
  std::uint64_t diff = left ^ right;
  int count = 0;
  while (diff != 0) {
    diff &= diff - 1;
    ++count;
  }
  return count;
}

double mean_intensity(const GrayImage& image) {
  if (image.pixels.empty()) return 0.0;
  double sum = 0.0;
  for (const std::uint8_t value : image.pixels) sum += value;
  return sum / static_cast<double>(image.pixels.size());
}

double contrast_stddev(const GrayImage& image) {
  if (image.pixels.size() < 2) return 0.0;
  const double mean = mean_intensity(image);
  double sum = 0.0;
  for (const std::uint8_t value : image.pixels) {
    const double delta = static_cast<double>(value) - mean;
    sum += delta * delta;
  }
  return std::sqrt(sum / static_cast<double>(image.pixels.size() - 1));
}

Json ImageInfo::to_json() const {
  Json json = Json::object();
  json["ok"] = ok;
  if (!error.empty()) json["error"] = error;
  json["format"] = format;
  json["width"] = width;
  json["height"] = height;
  json["byte_size"] = byte_size;
  json["has_exif"] = has_exif;
  json["has_gps"] = has_gps;
  if (has_gps) {
    json["gps_latitude"] = gps_latitude;
    json["gps_longitude"] = gps_longitude;
  }
  Json tag_json = Json::object();
  for (const auto& entry : tags) tag_json[entry.first] = entry.second;
  json["tags"] = tag_json;
  return json;
}

ImageInfo inspect_image(const std::filesystem::path& path) {
  ImageInfo info;
  std::error_code ec;
  info.byte_size = std::filesystem::file_size(path, ec);
  if (ec) {
    info.error = "cannot stat file";
    return info;
  }
  const std::vector<std::uint8_t> data = read_prefix(path, std::min<std::uint64_t>(info.byte_size, 4ull << 20));
  if (data.empty()) {
    info.error = "empty or unreadable file";
    return info;
  }
  info.format = media_format(data);
  if (info.format == "jpeg") {
    jpeg_dimensions(data, info.width, info.height);
    const ExifData exif = read_exif(data);
    info.has_exif = exif.present;
    info.tags = exif.tags;
    info.has_gps = exif.has_gps;
    info.gps_latitude = exif.latitude;
    info.gps_longitude = exif.longitude;
  } else if (info.format == "png" && data.size() >= 24) {
    info.width = static_cast<int>(read_be32(data.data() + 16));
    info.height = static_cast<int>(read_be32(data.data() + 20));
  } else if (info.format == "bmp" && data.size() >= 26) {
    info.width = static_cast<int>(read_le32(data.data() + 18));
    const std::int32_t raw_height = static_cast<std::int32_t>(read_le32(data.data() + 22));
    info.height = raw_height < 0 ? -raw_height : raw_height;
  } else if (info.format == "pnm") {
    std::size_t position = 2;
    const auto skip = [&]() {
      while (position < data.size()) {
        const char c = static_cast<char>(data[position]);
        if (c == '#') {
          while (position < data.size() && data[position] != '\n') ++position;
        } else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
          ++position;
        } else {
          break;
        }
      }
    };
    const auto number = [&]() -> long {
      skip();
      long value = 0;
      bool any = false;
      while (position < data.size() && data[position] >= '0' && data[position] <= '9') {
        value = value * 10 + (data[position] - '0');
        ++position;
        any = true;
      }
      return any ? value : -1;
    };
    info.width = static_cast<int>(number());
    info.height = static_cast<int>(number());
  } else if (info.format == "gif" && data.size() >= 10) {
    info.width = read_le16(data.data() + 6);
    info.height = read_le16(data.data() + 8);
  }
  info.ok = info.width > 0 && info.height > 0;
  if (!info.ok && info.error.empty()) info.error = "unrecognised or truncated image header";
  return info;
}

HoughResult hough_lines(const GrayImage& edges, std::size_t max_lines) {
  HoughResult result;
  if (!edges.valid()) return result;
  const int diagonal = static_cast<int>(std::ceil(std::sqrt(static_cast<double>(edges.width) *
                                                           edges.width + edges.height * edges.height)));
  const int rho_bins = diagonal * 2 + 1;
  constexpr int kThetaBins = 180;
  std::vector<int> accumulator(static_cast<std::size_t>(kThetaBins) * static_cast<std::size_t>(rho_bins), 0);
  std::vector<double> cos_table(kThetaBins), sin_table(kThetaBins);
  for (int t = 0; t < kThetaBins; ++t) {
    const double theta = kPi * static_cast<double>(t) / static_cast<double>(kThetaBins);
    cos_table[t] = std::cos(theta);
    sin_table[t] = std::sin(theta);
  }
  for (int y = 0; y < edges.height; ++y) {
    for (int x = 0; x < edges.width; ++x) {
      if (edges.at(x, y) < 128) continue;
      for (int t = 0; t < kThetaBins; ++t) {
        const int rho = static_cast<int>(std::lround(x * cos_table[t] + y * sin_table[t])) + diagonal;
        ++accumulator[static_cast<std::size_t>(t) * static_cast<std::size_t>(rho_bins) +
                      static_cast<std::size_t>(rho)];
      }
    }
  }
  std::vector<std::pair<int, std::pair<int, int>>> candidates;  // votes, (theta, rho)
  for (int t = 0; t < kThetaBins; ++t) {
    for (int r = 1; r + 1 < rho_bins; ++r) {
      const int votes = accumulator[static_cast<std::size_t>(t) * static_cast<std::size_t>(rho_bins) +
                                     static_cast<std::size_t>(r)];
      if (votes < 24) continue;
      const int neighbours =
          accumulator[static_cast<std::size_t>(t) * static_cast<std::size_t>(rho_bins) + static_cast<std::size_t>(r - 1)] +
          accumulator[static_cast<std::size_t>(t) * static_cast<std::size_t>(rho_bins) + static_cast<std::size_t>(r + 1)];
      if (votes >= neighbours) candidates.push_back({votes, {t, r - diagonal}});
    }
  }
  std::sort(candidates.begin(), candidates.end(),
            [](const auto& a, const auto& b) { return a.first > b.first; });
  if (candidates.size() > max_lines) candidates.resize(max_lines);
  std::vector<double> angles;
  std::vector<double> rhos;
  for (const auto& candidate : candidates) {
    const double theta = static_cast<double>(candidate.second.first) * (180.0 / kThetaBins);
    result.lines_rho_theta.emplace_back(static_cast<double>(candidate.second.second), theta);
    angles.push_back(theta);
    rhos.push_back(static_cast<double>(candidate.second.second));
  }
  result.line_count = candidates.size();
  if (angles.empty()) return result;

  // Dominant orientation: fold to 0..90 and take the mean of the strongest half.
  std::vector<double> folded;
  for (double angle : angles) {
    while (angle >= 90.0) angle -= 90.0;
    folded.push_back(angle);
  }
  const std::size_t strongest = std::max<std::size_t>(1, folded.size() / 2);
  double angle_sum = 0.0;
  for (std::size_t i = 0; i < strongest; ++i) angle_sum += folded[i];
  result.dominant_angle_deg = angle_sum / static_cast<double>(strongest);

  // Spacing between parallel lines of the dominant family.
  std::vector<double> family;
  for (std::size_t i = 0; i < result.lines_rho_theta.size() && i < strongest; ++i) {
    double delta = std::fabs(folded[i] - result.dominant_angle_deg);
    if (delta <= 6.0) family.push_back(result.lines_rho_theta[i].first);
  }
  std::sort(family.begin(), family.end());
  double spacing_sum = 0.0;
  for (std::size_t i = 1; i < family.size(); ++i) {
    const double gap = family[i] - family[i - 1];
    if (gap > 1.0) {
      result.spacings_px.push_back(gap);
      spacing_sum += gap;
    }
  }
  if (!result.spacings_px.empty()) {
    result.mean_spacing_px = spacing_sum / static_cast<double>(result.spacings_px.size());
    double variance = 0.0;
    for (const double gap : result.spacings_px) {
      variance += (gap - result.mean_spacing_px) * (gap - result.mean_spacing_px);
    }
    result.spacing_stddev_px =
        std::sqrt(variance / static_cast<double>(result.spacings_px.size()));
    const double cv = result.mean_spacing_px > 0.0 ? result.spacing_stddev_px / result.mean_spacing_px : 1.0;
    result.periodic = result.spacings_px.size() >= 3 && cv < 0.35;
  }
  return result;
}

FacadeGrid facade_grid(const HoughResult& hough, int image_width, int image_height) {
  FacadeGrid grid;
  if (image_width <= 0 || image_height <= 0) return grid;
  for (const auto& line : hough.lines_rho_theta) {
    const double theta = line.second;
    if (std::fabs(theta - 90.0) <= 8.0) {
      ++grid.vertical_lines;
    } else if (theta <= 8.0 || theta >= 172.0) {
      ++grid.horizontal_lines;
    }
  }
  const double expected_vertical = static_cast<double>(image_width) / 96.0;
  grid.vertical_symmetry =
      expected_vertical > 0.0 ? std::min(1.0, static_cast<double>(grid.vertical_lines) / expected_vertical) : 0.0;
  grid.cell_aspect =
      hough.mean_spacing_px > 0.0 ? static_cast<double>(image_width) / hough.mean_spacing_px : 0.0;
  return grid;
}

TextureStats texture_stats(const GrayImage& image) {
  TextureStats stats;
  if (!image.valid()) return stats;
  stats.entropy = shannon_entropy(image);
  const GrayImage magnitude = sobel_magnitude(image);
  double sum = 0.0;
  std::size_t edges = 0;
  for (const std::uint8_t value : magnitude.pixels) {
    sum += value;
    if (value >= 96) ++edges;
  }
  stats.mean_gradient = sum / static_cast<double>(magnitude.pixels.size());
  stats.edge_density = static_cast<double>(edges) / static_cast<double>(magnitude.pixels.size());
  // Gabor-like energy: variance of 8x8 block means (periodic texture proxy).
  std::vector<double> block_means;
  for (int y = 0; y + 8 <= image.height; y += 8) {
    for (int x = 0; x + 8 <= image.width; x += 8) {
      double block_sum = 0.0;
      for (int by = 0; by < 8; ++by) {
        for (int bx = 0; bx < 8; ++bx) block_sum += image.at(x + bx, y + by);
      }
      block_means.push_back(block_sum / 64.0);
    }
  }
  if (block_means.size() > 1) {
    double mean = 0.0;
    for (const double value : block_means) mean += value;
    mean /= static_cast<double>(block_means.size());
    double variance = 0.0;
    for (const double value : block_means) variance += (value - mean) * (value - mean);
    stats.gabor_like_energy = variance / static_cast<double>(block_means.size());
  }
  return stats;
}

}  // namespace uiiicrde::imaging
