// UIIICRDE v4.1 — pure C++ imaging primitives (no OpenCV required): BMP/PGM/PPM
// decoding, JPEG metadata extraction, EXIF GPS, dHash and Hough line analysis.
#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "uiiicrde/core/json.hpp"

namespace uiiicrde::imaging {

struct GrayImage {
  int width = 0;
  int height = 0;
  std::vector<std::uint8_t> pixels;

  bool valid() const noexcept { return width > 0 && height > 0 && width * height == static_cast<int>(pixels.size()); }
  std::uint8_t at(int x, int y) const { return pixels[static_cast<std::size_t>(y) * width + x]; }
};

struct RgbImage {
  int width = 0;
  int height = 0;
  std::vector<std::uint8_t> pixels;  // RGB, 3 bytes per pixel

  bool valid() const noexcept {
    return width > 0 && height > 0 && pixels.size() == static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 3;
  }
  std::uint8_t at(int x, int y, int channel) const {
    return pixels[(static_cast<std::size_t>(y) * static_cast<std::size_t>(width) + static_cast<std::size_t>(x)) * 3 + static_cast<std::size_t>(channel)];
  }
};

std::optional<GrayImage> load_image(const std::filesystem::path& path, std::string* error = nullptr);
std::optional<RgbImage> load_rgb_image(const std::filesystem::path& path, std::string* error = nullptr);
GrayImage to_gray(const RgbImage& image);
GrayImage resize_box(const GrayImage& image, int width, int height);
GrayImage sobel_magnitude(const GrayImage& image);
GrayImage threshold_edges(const GrayImage& image, std::uint8_t threshold);
std::uint64_t dhash64(const GrayImage& image);
int hamming_distance(std::uint64_t left, std::uint64_t right);
double mean_intensity(const GrayImage& image);
double contrast_stddev(const GrayImage& image);

struct ImageInfo {
  bool ok = false;
  std::string error;
  std::string format;
  int width = 0;
  int height = 0;
  std::uint64_t byte_size = 0;
  bool has_exif = false;
  bool has_gps = false;
  double gps_latitude = 0.0;
  double gps_longitude = 0.0;
  std::map<std::string, std::string> tags;
  Json to_json() const;
};

ImageInfo inspect_image(const std::filesystem::path& path);

struct HoughResult {
  std::size_t line_count = 0;
  double dominant_angle_deg = 0.0;
  double mean_spacing_px = 0.0;
  double spacing_stddev_px = 0.0;
  std::vector<double> spacings_px;
  std::vector<std::pair<double, double>> lines_rho_theta;  // (rho, theta in degrees)
  bool periodic = false;
};

HoughResult hough_lines(const GrayImage& edges, std::size_t max_lines = 48);

struct FacadeGrid {
  std::size_t vertical_lines = 0;
  std::size_t horizontal_lines = 0;
  double vertical_symmetry = 0.0;
  double cell_aspect = 0.0;
};

FacadeGrid facade_grid(const HoughResult& hough, int image_width, int image_height);

struct TextureStats {
  double entropy = 0.0;
  double gabor_like_energy = 0.0;
  double edge_density = 0.0;
  double mean_gradient = 0.0;
};

TextureStats texture_stats(const GrayImage& image);

}  // namespace uiiicrde::imaging
