// UIIICRDE v4.3 — pixel decoder tests.
//
// The JPEG fixture is a 128x128 baseline still; the PNG fixture is assembled in
// the test from a stored (uncompressed) zlib stream so the expected RGB values
// are known exactly, byte for byte.
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "uiiicrde/core/image_codec.hpp"
#include "uiiicrde/core/imaging.hpp"

namespace {

std::vector<std::uint8_t> read_fixture(const std::string& name) {
  const std::string path = std::string(UIIICRDE_TEST_FIXTURES) + "/" + name;
  std::ifstream input(path, std::ios::binary);
  if (!input) return {};
  return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input),
                                   std::istreambuf_iterator<char>());
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
  out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

// A minimal, spec-valid PNG with one stored (BTYPE=00) deflate block. CRC fields
// are written as zero because the decoder deliberately does not verify them.
std::vector<std::uint8_t> make_png(int width, int height, const std::vector<std::uint8_t>& rgb) {
  std::vector<std::uint8_t> raw;
  raw.reserve(static_cast<std::size_t>(height) * (1 + static_cast<std::size_t>(width) * 3));
  for (int y = 0; y < height; ++y) {
    raw.push_back(0);  // filter type: none
    const auto begin = rgb.begin() + static_cast<std::ptrdiff_t>(y) * width * 3;
    raw.insert(raw.end(), begin, begin + static_cast<std::ptrdiff_t>(width) * 3);
  }
  std::vector<std::uint8_t> zlib = {0x78, 0x01};
  std::size_t position = 0;
  do {
    const std::size_t chunk = std::min<std::size_t>(65535, raw.size() - position);
    const bool final_block = position + chunk >= raw.size();
    zlib.push_back(final_block ? 1 : 0);
    zlib.push_back(static_cast<std::uint8_t>(chunk & 0xFF));
    zlib.push_back(static_cast<std::uint8_t>((chunk >> 8) & 0xFF));
    const std::uint16_t complement = static_cast<std::uint16_t>(~chunk);
    zlib.push_back(static_cast<std::uint8_t>(complement & 0xFF));
    zlib.push_back(static_cast<std::uint8_t>((complement >> 8) & 0xFF));
    zlib.insert(zlib.end(), raw.begin() + static_cast<std::ptrdiff_t>(position),
                raw.begin() + static_cast<std::ptrdiff_t>(position + chunk));
    position += chunk;
    if (final_block) break;
  } while (true);
  std::uint32_t low = 1;
  std::uint32_t high = 0;
  for (const std::uint8_t value : raw) {
    low = (low + value) % 65521;
    high = (high + low) % 65521;
  }
  zlib.push_back(static_cast<std::uint8_t>((high >> 8) & 0xFF));
  zlib.push_back(static_cast<std::uint8_t>(high & 0xFF));
  zlib.push_back(static_cast<std::uint8_t>((low >> 8) & 0xFF));
  zlib.push_back(static_cast<std::uint8_t>(low & 0xFF));

  std::vector<std::uint8_t> png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
  const auto chunk = [&](const char* type, const std::vector<std::uint8_t>& payload) {
    append_u32(png, static_cast<std::uint32_t>(payload.size()));
    png.insert(png.end(), type, type + 4);
    png.insert(png.end(), payload.begin(), payload.end());
    append_u32(png, 0);
  };
  std::vector<std::uint8_t> header;
  append_u32(header, static_cast<std::uint32_t>(width));
  append_u32(header, static_cast<std::uint32_t>(height));
  header.push_back(8);  // bit depth
  header.push_back(2);  // truecolour
  header.push_back(0);  // deflate
  header.push_back(0);  // adaptive filtering
  header.push_back(0);  // no interlace
  chunk("IHDR", header);
  chunk("IDAT", zlib);
  chunk("IEND", {});
  return png;
}

}  // namespace

TEST(ImageCodec, DecodesBaselineJpegToPixels) {
  const std::vector<std::uint8_t> bytes = read_fixture("baseline-128.jpg");
  ASSERT_FALSE(bytes.empty());
  std::string error;
  const auto image = uiiicrde::imaging::decode_jpeg(bytes, &error);
  ASSERT_TRUE(image.has_value()) << error;
  EXPECT_EQ(image->width, 128);
  EXPECT_EQ(image->height, 128);
  ASSERT_TRUE(image->valid());
  const uiiicrde::imaging::GrayImage gray = uiiicrde::imaging::to_gray(*image);
  const double mean = uiiicrde::imaging::mean_intensity(gray);
  EXPECT_GT(mean, 10.0);
  EXPECT_LT(mean, 245.0);
  // A decoded photograph must carry real structure, not a flat buffer.
  EXPECT_GT(uiiicrde::imaging::contrast_stddev(gray), 10.0);
  EXPECT_NE(uiiicrde::imaging::dhash64(gray), 0u);
}

TEST(ImageCodec, ReportsJpegStructure) {
  const std::vector<std::uint8_t> bytes = read_fixture("baseline-128.jpg");
  ASSERT_FALSE(bytes.empty());
  const uiiicrde::imaging::JpegStructure structure = uiiicrde::imaging::inspect_jpeg(bytes);
  EXPECT_TRUE(structure.ok);
  EXPECT_TRUE(structure.baseline);
  EXPECT_FALSE(structure.progressive);
  EXPECT_EQ(structure.width, 128);
  EXPECT_EQ(structure.height, 128);
  EXPECT_EQ(structure.components, 3);
  EXPECT_EQ(structure.precision, 8);
  EXPECT_EQ(structure.scan_count, 1);
  EXPECT_EQ(structure.component_sampling.size(), 3u);
  EXPECT_GE(structure.quant_tables.size(), 1u);
  EXPECT_GT(structure.entropy_bytes, 0u);
}

TEST(ImageCodec, RejectsTruncatedAndForeignInput) {
  std::vector<std::uint8_t> bytes = read_fixture("baseline-128.jpg");
  ASSERT_FALSE(bytes.empty());
  bytes.resize(bytes.size() / 3);
  std::string error;
  EXPECT_FALSE(uiiicrde::imaging::decode_jpeg(bytes, &error).has_value());
  EXPECT_FALSE(error.empty());
  const std::vector<std::uint8_t> not_an_image = {'h', 'e', 'l', 'l', 'o'};
  EXPECT_FALSE(uiiicrde::imaging::decode_png(not_an_image, &error).has_value());
}

TEST(ImageCodec, DecodesPngExactly) {
  const std::vector<std::uint8_t> pixels = {
      255, 0,   0,   0,   255, 0,   0,   0,   255, 255, 255, 255,
      10,  20,  30,  40,  50,  60,  70,  80,  90,  100, 110, 120};
  const std::vector<std::uint8_t> png = make_png(4, 2, pixels);
  ASSERT_FALSE(png.empty());
  std::string error;
  const auto image = uiiicrde::imaging::decode_png(png, &error);
  ASSERT_TRUE(image.has_value()) << error;
  ASSERT_EQ(image->width, 4);
  ASSERT_EQ(image->height, 2);
  ASSERT_TRUE(image->valid());
  for (std::size_t index = 0; index < pixels.size(); ++index) {
    EXPECT_EQ(image->pixels[index], pixels[index]) << "byte " << index;
  }
}

TEST(ImageCodec, LoadsJpegAndPngThroughTheImagingFacade) {
  const std::vector<std::uint8_t> jpeg = read_fixture("baseline-128.jpg");
  ASSERT_FALSE(jpeg.empty());
  const std::vector<std::uint8_t> pixels = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  const std::vector<std::uint8_t> png = make_png(2, 2, pixels);
  ASSERT_FALSE(png.empty());
  const std::string jpeg_path = testing::TempDir() + "codec-jpeg.jpg";
  const std::string png_path = testing::TempDir() + "codec-png.png";
  {
    std::ofstream(jpeg_path, std::ios::binary).write(reinterpret_cast<const char*>(jpeg.data()),
                                                     static_cast<std::streamsize>(jpeg.size()));
    std::ofstream(png_path, std::ios::binary).write(reinterpret_cast<const char*>(png.data()),
                                                    static_cast<std::streamsize>(png.size()));
  }
  std::string error;
  const auto from_jpeg = uiiicrde::imaging::load_rgb_image(jpeg_path, &error);
  ASSERT_TRUE(from_jpeg.has_value()) << error;
  EXPECT_EQ(from_jpeg->width, 128);
  const auto grayscale = uiiicrde::imaging::load_image(jpeg_path, &error);
  ASSERT_TRUE(grayscale.has_value()) << error;
  EXPECT_EQ(grayscale->width, 128);
  const auto from_png = uiiicrde::imaging::load_rgb_image(png_path, &error);
  ASSERT_TRUE(from_png.has_value()) << error;
  EXPECT_EQ(from_png->pixels[0], 1);
  EXPECT_EQ(from_png->pixels[11], 12);
  std::error_code ec;
  std::filesystem::remove(jpeg_path, ec);
  std::filesystem::remove(png_path, ec);
}
