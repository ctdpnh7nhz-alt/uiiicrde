// UIIICRDE v4.3 — deep-evidence imagery modules 62-68.
//
// These modules exist for one situation: an analyst has a photograph and almost
// nothing else. Every number below is measured from decoded pixels, EXIF or a
// cited external record. Nothing is inferred about a person's identity: the
// workstation characterises the scene, the light, the geometry, the compression
// history and the surrounding public cameras, and a human decides what it means.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <numbers>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/image_codec.hpp"
#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/core/solar.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/net/http_client.hpp"
#include "uiiicrde/providers/provider_catalog.hpp"
#include "uiiicrde/tools/tool_bridge.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

constexpr double kPi = std::numbers::pi;
constexpr double kDeg = 180.0 / kPi;

std::string evidence_key(std::string_view prefix, const EvidenceRef& evidence) {
  return std::string(prefix) + "." + evidence.sha256.substr(0, 8);
}

imaging::RgbImage downsample_rgb(const imaging::RgbImage& image, int max_dimension) {
  if (!image.valid() || max_dimension <= 0) return {};
  const int longest = std::max(image.width, image.height);
  if (longest <= max_dimension) return image;
  const double factor = static_cast<double>(max_dimension) / static_cast<double>(longest);
  imaging::RgbImage output;
  output.width = std::max(1, static_cast<int>(static_cast<double>(image.width) * factor));
  output.height = std::max(1, static_cast<int>(static_cast<double>(image.height) * factor));
  output.pixels.resize(static_cast<std::size_t>(output.width) *
                       static_cast<std::size_t>(output.height) * 3);
  for (int y = 0; y < output.height; ++y) {
    const int source_y = std::min(image.height - 1, y * image.height / output.height);
    for (int x = 0; x < output.width; ++x) {
      const int source_x = std::min(image.width - 1, x * image.width / output.width);
      const std::size_t target =
          (static_cast<std::size_t>(y) * static_cast<std::size_t>(output.width) +
           static_cast<std::size_t>(x)) * 3;
      const std::size_t source =
          (static_cast<std::size_t>(source_y) * static_cast<std::size_t>(image.width) +
           static_cast<std::size_t>(source_x)) * 3;
      output.pixels[target] = image.pixels[source];
      output.pixels[target + 1] = image.pixels[source + 1];
      output.pixels[target + 2] = image.pixels[source + 2];
    }
  }
  return output;
}

std::array<double, 3> hsv_from_rgb(double red, double green, double blue) {
  const double max_value = std::max({red, green, blue});
  const double min_value = std::min({red, green, blue});
  const double delta = max_value - min_value;
  double hue = 0.0;
  if (delta > 1e-9) {
    if (max_value == red) {
      hue = 60.0 * std::fmod((green - blue) / delta, 6.0);
    } else if (max_value == green) {
      hue = 60.0 * (((blue - red) / delta) + 2.0);
    } else {
      hue = 60.0 * (((red - green) / delta) + 4.0);
    }
  }
  if (hue < 0.0) hue += 360.0;
  const double saturation = max_value <= 1e-9 ? 0.0 : delta / max_value;
  return {hue, saturation, max_value};
}

std::string color_family(double red, double green, double blue) {
  const std::array<double, 3> hsv = hsv_from_rgb(red / 255.0, green / 255.0, blue / 255.0);
  const double hue = hsv[0];
  const double saturation = hsv[1];
  const double value = hsv[2];
  if (value < 0.10) return "black";
  if (value > 0.92 && saturation < 0.08) return "white";
  if (saturation < 0.12) return value < 0.45 ? "dark grey" : "grey";
  if (hue < 15.0 || hue >= 345.0) return "red";
  if (hue < 40.0) return value < 0.5 ? "brown" : "orange";
  if (hue < 70.0) return "yellow";
  if (hue < 165.0) return "green";
  if (hue < 195.0) return "cyan";
  if (hue < 260.0) return "blue";
  if (hue < 300.0) return "purple";
  return "pink";
}

double percentile_from_histogram(const std::array<std::uint64_t, 256>& histogram,
                                 std::uint64_t total, double fraction) {
  if (total == 0) return 0.0;
  const std::uint64_t target = static_cast<std::uint64_t>(fraction * static_cast<double>(total));
  std::uint64_t running = 0;
  for (int index = 0; index < 256; ++index) {
    running += histogram[static_cast<std::size_t>(index)];
    if (running >= target) return static_cast<double>(index);
  }
  return 255.0;
}

double histogram_mean(const std::array<std::uint64_t, 256>& histogram, std::uint64_t total) {
  if (total == 0) return 0.0;
  double sum = 0.0;
  for (int index = 0; index < 256; ++index) {
    sum += static_cast<double>(index) * static_cast<double>(histogram[static_cast<std::size_t>(index)]);
  }
  return sum / static_cast<double>(total);
}

double laplacian_variance(const imaging::GrayImage& gray) {
  if (!gray.valid() || gray.width < 3 || gray.height < 3) return 0.0;
  double sum = 0.0;
  double sum_squares = 0.0;
  std::size_t count = 0;
  for (int y = 1; y + 1 < gray.height; ++y) {
    for (int x = 1; x + 1 < gray.width; ++x) {
      const double value = static_cast<double>(gray.at(x - 1, y)) +
                           static_cast<double>(gray.at(x + 1, y)) +
                           static_cast<double>(gray.at(x, y - 1)) +
                           static_cast<double>(gray.at(x, y + 1)) -
                           4.0 * static_cast<double>(gray.at(x, y));
      sum += value;
      sum_squares += value * value;
      ++count;
    }
  }
  if (count == 0) return 0.0;
  const double mean = sum / static_cast<double>(count);
  return sum_squares / static_cast<double>(count) - mean * mean;
}

// Median absolute high-pass residual, scaled to a Gaussian sigma estimate.
double noise_sigma(const imaging::GrayImage& gray) {
  if (!gray.valid() || gray.width < 3 || gray.height < 3) return 0.0;
  std::vector<double> residuals;
  residuals.reserve(static_cast<std::size_t>(gray.width) * static_cast<std::size_t>(gray.height) / 4);
  for (int y = 1; y + 1 < gray.height; y += 2) {
    for (int x = 1; x + 1 < gray.width; x += 2) {
      const double centre = static_cast<double>(gray.at(x, y));
      const double average = (static_cast<double>(gray.at(x - 1, y)) +
                              static_cast<double>(gray.at(x + 1, y)) +
                              static_cast<double>(gray.at(x, y - 1)) +
                              static_cast<double>(gray.at(x, y + 1))) /
                             4.0;
      residuals.push_back(centre - average);
    }
  }
  if (residuals.empty()) return 0.0;
  const auto middle = residuals.begin() + static_cast<std::ptrdiff_t>(residuals.size() / 2);
  std::nth_element(residuals.begin(), middle, residuals.end());
  return *middle * 1.4826;
}

// Hasler-Suesstrunk colourfulness metric: how much hue variation the frame holds.
double colorfulness(const imaging::RgbImage& image) {
  if (!image.valid()) return 0.0;
  double mean_rg = 0.0;
  double mean_yb = 0.0;
  double square_rg = 0.0;
  double square_yb = 0.0;
  const std::size_t pixels = static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height);
  for (std::size_t index = 0; index < pixels; ++index) {
    const double red = image.pixels[index * 3];
    const double green = image.pixels[index * 3 + 1];
    const double blue = image.pixels[index * 3 + 2];
    const double rg = red - green;
    const double yb = 0.5 * (red + green) - blue;
    mean_rg += rg;
    mean_yb += yb;
    square_rg += rg * rg;
    square_yb += yb * yb;
  }
  const double count = static_cast<double>(pixels);
  mean_rg /= count;
  mean_yb /= count;
  const double var_rg = square_rg / count - mean_rg * mean_rg;
  const double var_yb = square_yb / count - mean_yb * mean_yb;
  return std::sqrt(std::max(0.0, var_rg + var_yb)) +
         0.3 * std::sqrt(std::max(0.0, mean_rg * mean_rg + mean_yb * mean_yb));
}

// Energy on the 8-pixel JPEG block grid divided by off-grid energy. Values well
// above 1 mean the frame carries a strong 8-pixel period, which is what a
// re-save and some splices leave behind.
double grid_energy_ratio(const imaging::GrayImage& gray) {
  if (!gray.valid() || gray.width < 24 || gray.height < 24) return 0.0;
  double on_grid = 0.0;
  double off_grid = 0.0;
  std::size_t on_count = 0;
  std::size_t off_count = 0;
  for (int y = 1; y < gray.height; ++y) {
    for (int x = 1; x < gray.width; ++x) {
      const double horizontal = std::abs(static_cast<double>(gray.at(x, y)) -
                                         static_cast<double>(gray.at(x - 1, y)));
      const double vertical = std::abs(static_cast<double>(gray.at(x, y)) -
                                       static_cast<double>(gray.at(x, y - 1)));
      const double energy = horizontal + vertical;
      if (x % 8 == 0 || y % 8 == 0) {
        on_grid += energy;
        ++on_count;
      } else {
        off_grid += energy;
        ++off_count;
      }
    }
  }
  const double on_mean = on_count == 0 ? 0.0 : on_grid / static_cast<double>(on_count);
  const double off_mean = off_count == 0 ? 1.0 : off_grid / static_cast<double>(off_count);
  if (off_mean <= 1e-6) return 0.0;
  return on_mean / off_mean;
}

struct ColorCluster {
  int red = 0;
  int green = 0;
  int blue = 0;
  double share = 0.0;
};

std::vector<ColorCluster> dominant_colors(const imaging::RgbImage& image, int wanted) {
  std::vector<std::array<double, 3>> samples;
  const std::size_t pixels = static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height);
  const std::size_t stride = std::max<std::size_t>(1, pixels / 20000);
  for (std::size_t index = 0; index < pixels; index += stride) {
    samples.push_back({static_cast<double>(image.pixels[index * 3]),
                       static_cast<double>(image.pixels[index * 3 + 1]),
                       static_cast<double>(image.pixels[index * 3 + 2])});
  }
  if (samples.empty()) return {};
  std::vector<std::array<double, 3>> centers;
  centers.push_back(samples[0]);
  while (static_cast<int>(centers.size()) < wanted) {
    double best_distance = -1.0;
    std::array<double, 3> best = samples[0];
    for (const auto& sample : samples) {
      double nearest = 1e18;
      for (const auto& centre : centers) {
        const double dr = sample[0] - centre[0];
        const double dg = sample[1] - centre[1];
        const double db = sample[2] - centre[2];
        nearest = std::min(nearest, dr * dr + dg * dg + db * db);
      }
      if (nearest > best_distance) {
        best_distance = nearest;
        best = sample;
      }
    }
    centers.push_back(best);
  }
  std::vector<std::size_t> assignment(samples.size(), 0);
  for (int iteration = 0; iteration < 12; ++iteration) {
    for (std::size_t index = 0; index < samples.size(); ++index) {
      double best_distance = 1e18;
      std::size_t best = 0;
      for (std::size_t centre = 0; centre < centers.size(); ++centre) {
        const double dr = samples[index][0] - centers[centre][0];
        const double dg = samples[index][1] - centers[centre][1];
        const double db = samples[index][2] - centers[centre][2];
        const double distance = dr * dr + dg * dg + db * db;
        if (distance < best_distance) {
          best_distance = distance;
          best = centre;
        }
      }
      assignment[index] = best;
    }
    std::vector<std::array<double, 3>> sums(centers.size(), {0.0, 0.0, 0.0});
    std::vector<std::size_t> counts(centers.size(), 0);
    for (std::size_t index = 0; index < samples.size(); ++index) {
      const std::size_t centre = assignment[index];
      for (int channel = 0; channel < 3; ++channel) {
        sums[centre][static_cast<std::size_t>(channel)] += samples[index][static_cast<std::size_t>(channel)];
      }
      ++counts[centre];
    }
    for (std::size_t centre = 0; centre < centers.size(); ++centre) {
      if (counts[centre] == 0) continue;
      for (int channel = 0; channel < 3; ++channel) {
        centers[centre][static_cast<std::size_t>(channel)] /=
            static_cast<double>(counts[centre]);
      }
    }
  }
  std::vector<std::size_t> counts(centers.size(), 0);
  for (const std::size_t centre : assignment) ++counts[centre];
  std::vector<ColorCluster> clusters;
  clusters.reserve(centers.size());
  for (std::size_t centre = 0; centre < centers.size(); ++centre) {
    if (counts[centre] == 0) continue;
    ColorCluster cluster;
    cluster.red = static_cast<int>(std::lround(centers[centre][0]));
    cluster.green = static_cast<int>(std::lround(centers[centre][1]));
    cluster.blue = static_cast<int>(std::lround(centers[centre][2]));
    cluster.share = static_cast<double>(counts[centre]) / static_cast<double>(samples.size());
    clusters.push_back(cluster);
  }
  std::sort(clusters.begin(), clusters.end(),
            [](const ColorCluster& left, const ColorCluster& right) { return left.share > right.share; });
  if (clusters.size() > static_cast<std::size_t>(wanted)) clusters.resize(static_cast<std::size_t>(wanted));
  return clusters;
}

double skin_tone_fraction(const imaging::RgbImage& image) {
  const std::size_t pixels = static_cast<std::size_t>(image.width) * static_cast<std::size_t>(image.height);
  if (pixels == 0) return 0.0;
  const std::size_t stride = std::max<std::size_t>(1, pixels / 200000);
  std::size_t sampled = 0;
  std::size_t skin = 0;
  for (std::size_t index = 0; index < pixels; index += stride) {
    const double red = image.pixels[index * 3];
    const double green = image.pixels[index * 3 + 1];
    const double blue = image.pixels[index * 3 + 2];
    const double luminance = 0.299 * red + 0.587 * green + 0.114 * blue;
    const double cb = 128.0 - 0.168736 * red - 0.331264 * green + 0.5 * blue;
    const double cr = 128.0 + 0.5 * red - 0.418688 * green - 0.081312 * blue;
    if (luminance > 55.0 && cb >= 77.0 && cb <= 127.0 && cr >= 133.0 && cr <= 173.0) ++skin;
    ++sampled;
  }
  return sampled == 0 ? 0.0 : static_cast<double>(skin) / static_cast<double>(sampled);
}

std::string family_of_region(const imaging::RgbImage& image, int first_row, int last_row) {
  double red = 0.0;
  double green = 0.0;
  double blue = 0.0;
  std::size_t count = 0;
  for (int y = std::max(0, first_row); y < std::min(image.height, last_row); ++y) {
    for (int x = 0; x < image.width; ++x) {
      const std::size_t index = (static_cast<std::size_t>(y) * static_cast<std::size_t>(image.width) +
                                 static_cast<std::size_t>(x)) * 3;
      red += image.pixels[index];
      green += image.pixels[index + 1];
      blue += image.pixels[index + 2];
      ++count;
    }
  }
  if (count == 0) return "unknown";
  return color_family(red / static_cast<double>(count), green / static_cast<double>(count),
                      blue / static_cast<double>(count));
}

std::int64_t days_from_civil(int year, unsigned month, unsigned day) {
  year -= month <= 2;
  const int era = (year >= 0 ? year : year - 399) / 400;
  const unsigned year_of_era = static_cast<unsigned>(year - era * 400);
  const int adjusted_month = static_cast<int>(month) + (month > 2 ? -3 : 9);
  const unsigned day_of_year =
      static_cast<unsigned>((153 * adjusted_month + 2) / 5) + day - 1u;
  const unsigned day_of_era = year_of_era * 365u + year_of_era / 4u - year_of_era / 100u + day_of_year;
  return static_cast<std::int64_t>(era) * 146097 + static_cast<std::int64_t>(day_of_era) - 719468;
}

std::optional<std::int64_t> parse_exif_datetime(const std::string& text) {
  int year = 0;
  int month = 0;
  int day = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;
  if (std::sscanf(text.c_str(), "%d:%d:%d %d:%d:%d", &year, &month, &day, &hour, &minute, &second) != 6) {
    return std::nullopt;
  }
  if (year < 1900 || month < 1 || month > 12 || day < 1 || day > 31 || hour < 0 || hour > 23) {
    return std::nullopt;
  }
  const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
  return (days * 86400 + hour * 3600 + minute * 60 + second) * 1000;
}

std::optional<std::string> tag_value(const std::map<std::string, std::string>& tags,
                                     const std::string& key) {
  const auto entry = tags.find(key);
  if (entry == tags.end() || entry->second.empty()) return std::nullopt;
  return entry->second;
}

std::optional<std::string> provider_key(const ModuleContext& context, const std::string& name) {
  if (context.secret_lookup) {
    const std::optional<std::string> stored = context.secret_lookup(name);
    if (stored.has_value() && !stored->empty()) return stored;
  }
  const char* environment = std::getenv(name.c_str());
  if (environment != nullptr && *environment != '\0') return std::string(environment);
  return std::nullopt;
}

struct HttpOutcome {
  bool ok = false;
  int status = 0;
  std::string body;
  std::string error;
};

HttpOutcome http_get(const std::string& url, const std::vector<std::pair<std::string, std::string>>& headers,
                     int timeout_ms = 15000) {
  HttpOutcome outcome;
  HttpClient* client = default_http_client();
  if (client == nullptr) {
    outcome.error = "no HTTP transport on this host";
    return outcome;
  }
  HttpRequestSpec request;
  request.url = url;
  request.method = "GET";
  request.timeout_ms = timeout_ms;
  request.headers = headers;
  request.headers.emplace_back("User-Agent", "UIIICRDE/4.3 (local forensic workstation)");
  request.headers.emplace_back("Accept", "application/json");
  const HttpResponse response = client->send(request);
  outcome.ok = response.ok;
  outcome.status = response.status;
  outcome.body = response.body;
  outcome.error = response.error;
  return outcome;
}

std::optional<double> json_number(const Json& object, const std::string& key) {
  const Json& value = object.at(key);
  if (value.is_number()) return value.as_double();
  return std::nullopt;
}

const Json* first_array(const Json& root, std::initializer_list<const char*> keys) {
  if (root.is_array()) return &root;
  for (const char* key : keys) {
    const Json& value = root.at(key);
    if (value.is_array()) return &value;
  }
  return nullptr;
}

std::string first_string(const Json& object, std::initializer_list<const char*> keys) {
  for (const char* key : keys) {
    const Json& value = object.at(key);
    if (value.is_string() && !value.as_string().empty()) return value.as_string();
  }
  return {};
}

std::optional<std::pair<double, double>> camera_coordinates(const Json& object) {
  const Json& location = object.at("location");
  const Json& coordinates = object.at("coordinates");
  const std::array<const Json*, 3> candidates = {&location, &coordinates, &object};
  for (const Json* candidate : candidates) {
    const std::optional<double> latitude = json_number(*candidate, "lat");
    const std::optional<double> longitude = json_number(*candidate, "lon");
    if (latitude.has_value() && longitude.has_value()) return std::make_pair(*latitude, *longitude);
    const std::optional<double> latitude_long = json_number(*candidate, "latitude");
    const std::optional<double> longitude_long = json_number(*candidate, "longitude");
    if (latitude_long.has_value() && longitude_long.has_value()) {
      return std::make_pair(*latitude_long, *longitude_long);
    }
  }
  return std::nullopt;
}

// ----------------------------------------------------------------- module 62 --

class SceneCensus final : public ModuleBase {
 public:
  SceneCensus()
      : ModuleBase(62, "SceneCensus", ModuleCategory::Masint, ModuleStatus::Functional,
                   "Full-frame pixel census: exposure, shadows, noise, sharpness, colour, block grid",
                   "Decoded RGB + luminance histogram + high-pass noise + Laplacian variance + "
                   "8-pixel grid energy, all deterministic",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_rgb(context, *evidence);
      if (!image.has_value() || !image->valid()) continue;
      any = true;
      const imaging::GrayImage gray = imaging::to_gray(*image);
      const std::size_t pixels = static_cast<std::size_t>(image->width) * static_cast<std::size_t>(image->height);
      std::array<std::uint64_t, 256> histogram{};
      std::uint64_t deep_shadow = 0;
      std::uint64_t clipped_black = 0;
      std::uint64_t clipped_white = 0;
      for (const std::uint8_t value : gray.pixels) {
        ++histogram[value];
        if (value < 32) ++deep_shadow;
        if (value <= 2) ++clipped_black;
        if (value >= 253) ++clipped_white;
      }
      const double mean = histogram_mean(histogram, pixels);
      const double median = percentile_from_histogram(histogram, pixels, 0.5);
      const double low = percentile_from_histogram(histogram, pixels, 0.02);
      const double high = percentile_from_histogram(histogram, pixels, 0.98);
      const double shadow_share = pixels == 0 ? 0.0 : static_cast<double>(deep_shadow) / static_cast<double>(pixels);
      const double sharpness = laplacian_variance(gray);
      const double noise = noise_sigma(gray);
      const double colour = colorfulness(*image);
      const double grid = grid_energy_ratio(gray);
      const double aspect = image->height == 0 ? 0.0
                                              : static_cast<double>(image->width) / static_cast<double>(image->height);

      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["evidence_name"] = evidence->name;
      data["width"] = image->width;
      data["height"] = image->height;
      data["megapixels"] = static_cast<double>(pixels) / 1'000'000.0;
      data["aspect_ratio"] = aspect;
      data["mean_luminance"] = mean;
      data["median_luminance"] = median;
      data["p02_luminance"] = low;
      data["p98_luminance"] = high;
      data["dynamic_range_levels"] = high - low;
      data["deep_shadow_share"] = shadow_share;
      data["clipped_black_share"] = pixels == 0 ? 0.0 : static_cast<double>(clipped_black) / static_cast<double>(pixels);
      data["clipped_white_share"] = pixels == 0 ? 0.0 : static_cast<double>(clipped_white) / static_cast<double>(pixels);
      data["laplacian_variance"] = sharpness;
      data["noise_sigma"] = noise;
      data["colorfulness"] = colour;
      data["grid_energy_ratio"] = grid;
      std::size_t distinct = 0;
      for (const std::uint64_t bin : histogram) {
        if (bin != 0) ++distinct;
      }
      data["distinct_luminance_levels"] = static_cast<std::int64_t>(distinct);

      result.findings.push_back(direct(
          evidence_key("census.resolution", *evidence), "Frame size and shape",
          std::to_string(image->width) + " x " + std::to_string(image->height) + " px, aspect " +
              std::to_string(aspect) + ":1",
          data));
      result.findings.push_back(direct(
          evidence_key("census.exposure", *evidence), "Exposure of the frame",
          "mean " + std::to_string(mean) + ", median " + std::to_string(median) + ", p2 " +
              std::to_string(low) + ", p98 " + std::to_string(high),
          data));
      if (shadow_share > 0.25) {
        result.findings.push_back(hypothesis(
            evidence_key("census.shadow_headroom", *evidence),
            "Most of the frame sits in deep shadow",
            std::to_string(shadow_share * 100.0) +
                "% of pixels are below 32 of 255; a linear lift of the shadows will expose detail "
                "that is present in the file but invisible on screen",
            data, std::min(0.95, 0.5 + shadow_share)));
      }
      if (clipped_black > 0 || clipped_white > 0) {
        result.findings.push_back(hypothesis(
            evidence_key("census.clipping", *evidence), "Clipped tones limit what can be recovered",
            std::to_string(clipped_black) + " black-clipped and " + std::to_string(clipped_white) +
                " white-clipped pixels carry no recoverable detail",
            data, 0.9));
      }
      result.findings.push_back(direct(
          evidence_key("census.sharpness", *evidence), "Focus and noise",
          "Laplacian variance " + std::to_string(sharpness) + ", noise sigma " + std::to_string(noise),
          data));
      result.findings.push_back(direct(
          evidence_key("census.colour", *evidence), "Colour content",
          "colourfulness " + std::to_string(colour),
          data));
      result.findings.push_back(direct(
          evidence_key("census.grid", *evidence), "8-pixel block grid strength",
          "on-grid energy is " + std::to_string(grid) + "x the off-grid energy",
          data));
    }
    if (!any) return no_evidence();
    result.success = true;
    result.meta["images_measured"] = static_cast<std::int64_t>(result.findings.size());
    return result;
  }
};

// ----------------------------------------------------------------- module 63 --

class SolarLock final : public ModuleBase {
 public:
  SolarLock()
      : ModuleBase(63, "SolarLock", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Sun position, daylight phase and shadow consistency for a photo's claimed "
                   "time and place",
                   "NOAA solar position plus shadow-ratio inversion; optional reverse "
                   "chronolocation to a latitude band",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    double latitude = param_double(context, "latitude", 999.0);
    double longitude = param_double(context, "longitude", 999.0);
    std::int64_t millis = 0;
    std::string timestamp_source = "parameters";
    const std::string declared = param_string(context, "timestamp_utc", param_string(context, "datetime_utc", ""));
    if (!declared.empty()) {
      const auto parsed = modules::parse_iso8601_millis(declared);
      if (!parsed.has_value()) return bad_parameters("timestamp_utc must be ISO-8601 UTC");
      millis = *parsed;
    }
    std::string exif_name;
    if (latitude > 90.0 || latitude < -90.0 || longitude > 180.0 || longitude < -180.0 || millis == 0) {
      for (const EvidenceRef* evidence : image_evidence(context)) {
        const auto info = inspect(context, *evidence);
        if (!info.has_value() || !info->ok) continue;
        if ((latitude > 90.0 || latitude < -90.0) && info->has_gps) {
          latitude = info->gps_latitude;
          longitude = info->gps_longitude;
          exif_name = evidence->name;
          timestamp_source = "EXIF GPS";
        }
        if (millis == 0) {
          const auto original = tag_value(info->tags, "DateTimeOriginal");
          const auto fallback = tag_value(info->tags, "DateTime");
          const auto parsed = original.has_value() ? parse_exif_datetime(*original)
                                                   : (fallback.has_value() ? parse_exif_datetime(*fallback)
                                                                           : std::nullopt);
          if (parsed.has_value()) {
            millis = *parsed;
            if (exif_name.empty()) exif_name = evidence->name;
            timestamp_source = original.has_value() ? "EXIF DateTimeOriginal (treated as UTC)"
                                                    : "EXIF DateTime (treated as UTC)";
          }
        }
      }
    }
    if (latitude > 90.0 || latitude < -90.0 || longitude > 180.0 || longitude < -180.0) {
      return bad_parameters(
          "latitude/longitude were not supplied and no image in the case carries EXIF GPS");
    }
    if (millis == 0) {
      return bad_parameters("no capture time supplied and no EXIF DateTime in the case images");
    }
    const SolarPosition sun = solar_position(latitude, longitude, millis);
    Json data = Json::object();
    data["latitude"] = latitude;
    data["longitude"] = longitude;
    data["timestamp_utc"] = utc_from_unix_millis(millis);
    data["timestamp_source"] = timestamp_source;
    if (!exif_name.empty()) data["evidence_name"] = exif_name;
    data["solar_declination_deg"] = sun.declination_deg;
    data["solar_elevation_deg"] = sun.elevation_deg;
    data["solar_azimuth_deg"] = sun.azimuth_deg;
    data["equation_of_time_min"] = sun.equation_of_time_min;
    data["daylight_phase"] = solar_daylight_phase(sun.elevation_deg);
    const double ratio = solar_shadow_ratio(sun.elevation_deg);
    data["unit_shadow_ratio"] = ratio;

    result.findings.push_back(direct(
        "solar.position", "Sun at the claimed place and time",
        "elevation " + std::to_string(sun.elevation_deg) + " deg, azimuth " +
            std::to_string(sun.azimuth_deg) + " deg (" + solar_daylight_phase(sun.elevation_deg) + ")",
        data));
    if (ratio > 0.0) {
      result.findings.push_back(direct(
          "solar.expected_shadow", "Shadow a 1 m object would cast",
          std::to_string(ratio) + " m long, pointing away from azimuth " +
              std::to_string(sun.azimuth_deg) + " deg",
          data));
    }

    const double observed_azimuth = param_double(context, "observed_shadow_azimuth_deg", -1.0);
    if (observed_azimuth >= 0.0 && observed_azimuth <= 360.0) {
      const double sun_from_shadow = std::fmod(observed_azimuth + 180.0, 360.0);
      double difference = std::fabs(sun_from_shadow - sun.azimuth_deg);
      if (difference > 180.0) difference = 360.0 - difference;
      Json shadow_data = data;
      shadow_data["observed_shadow_azimuth_deg"] = observed_azimuth;
      shadow_data["implied_sun_azimuth_deg"] = sun_from_shadow;
      shadow_data["azimuth_difference_deg"] = difference;
      result.findings.push_back(direct(
          "solar.shadow_azimuth_hypothesis", "Measured shadow direction against the sun",
          std::to_string(difference) + " deg difference",
          shadow_data));
      result.findings.push_back(hypothesis(
          "solar.time_consistency",
          difference <= 20.0 ? "Shadow direction is consistent with the claimed capture time"
                             : "Shadow direction is not consistent with the claimed capture time",
          difference <= 20.0
              ? "a 20 deg tolerance covers lens distortion and shadow-end measurement error"
              : "either the timestamp, the location or the shadow reading is wrong; all three "
                "must be re-checked before this frame is used",
          shadow_data, difference <= 20.0 ? 0.8 : 0.75));
    }

    const double observed_ratio = param_double(context, "observed_shadow_ratio", -1.0);
    if (observed_ratio > 0.0 && sun.elevation_deg > 1.0) {
      const double observed_elevation = std::atan(1.0 / observed_ratio) * kDeg;
      Json ratio_data = data;
      ratio_data["observed_shadow_ratio"] = observed_ratio;
      ratio_data["observed_elevation_deg"] = observed_elevation;
      ratio_data["elevation_difference_deg"] = observed_elevation - sun.elevation_deg;
      result.findings.push_back(direct(
          "solar.shadow_ratio_hypothesis", "Sun elevation implied by the measured shadow",
          std::to_string(observed_elevation) + " deg implied vs " +
              std::to_string(sun.elevation_deg) + " deg computed",
          ratio_data));
      const SolarLatitudeBand band = solar_latitude_candidates(observed_elevation, millis);
      if (band.valid) {
        Json band_data = ratio_data;
        band_data["southern_latitude_deg"] = band.southern_deg;
        band_data["northern_latitude_deg"] = band.northern_deg;
        band_data["solar_declination_deg"] = band.declination_deg;
        result.findings.push_back(hypothesis(
            "solar.latitude_band", "Latitude band implied by shadow length alone",
            "about " + std::to_string(band.northern_deg) + " N or " +
                std::to_string(band.southern_deg) + " S, before any other clue is applied",
            band_data, 0.4));
      }
    }
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 64 --

class PaletteWeave final : public ModuleBase {
 public:
  PaletteWeave()
      : ModuleBase(64, "PaletteWeave", ModuleCategory::Masint, ModuleStatus::Functional,
                   "Colour palette, garment zones, skin-tone share and white balance of a frame",
                   "Deterministic k-means palette in RGB, HSV family naming, YCbCr tone rule, "
                   "gray-world white balance",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto full = load_rgb(context, *evidence);
      if (!full.has_value() || !full->valid()) continue;
      any = true;
      const imaging::RgbImage image = downsample_rgb(*full, 256);
      const std::vector<ColorCluster> palette = dominant_colors(image, 8);
      Json palette_json = Json::array();
      for (const ColorCluster& cluster : palette) {
        Json entry = Json::object();
        entry["rgb"] = "#" + [&] {
          char buffer[8];
          std::snprintf(buffer, sizeof(buffer), "%02x%02x%02x", cluster.red, cluster.green, cluster.blue);
          return std::string(buffer);
        }();
        entry["family"] = color_family(cluster.red, cluster.green, cluster.blue);
        entry["share"] = cluster.share;
        palette_json.push_back(entry);
      }
      const std::string top_region = family_of_region(image, 0, image.height / 3);
      const std::string middle_region = family_of_region(image, image.height / 3, (image.height * 2) / 3);
      const std::string bottom_region = family_of_region(image, (image.height * 2) / 3, image.height);
      double red_sum = 0.0;
      double green_sum = 0.0;
      double blue_sum = 0.0;
      for (std::size_t index = 0; index < image.pixels.size(); index += 3) {
        red_sum += image.pixels[index];
        green_sum += image.pixels[index + 1];
        blue_sum += image.pixels[index + 2];
      }
      const double pixels = static_cast<double>(image.pixels.size() / 3);
      const double red_mean = red_sum / pixels;
      const double green_mean = green_sum / pixels;
      const double blue_mean = blue_sum / pixels;
      const double overall = (red_mean + green_mean + blue_mean) / 3.0;
      const double warm_bias = (red_mean - blue_mean) / std::max(1.0, overall);
      const std::string white_balance = warm_bias > 0.12 ? "warm (tungsten or low indoor light)"
                                        : warm_bias < -0.10 ? "cool (daylight shade or fluorescent)"
                                                            : "near neutral";

      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["evidence_name"] = evidence->name;
      data["palette"] = palette_json;
      data["top_region_family"] = top_region;
      data["middle_region_family"] = middle_region;
      data["bottom_region_family"] = bottom_region;
      data["skin_tone_fraction"] = skin_tone_fraction(image);
      data["red_mean"] = red_mean;
      data["green_mean"] = green_mean;
      data["blue_mean"] = blue_mean;
      data["warm_bias"] = warm_bias;
      data["white_balance"] = white_balance;

      result.findings.push_back(direct(
          evidence_key("palette.dominant", *evidence), "Dominant colours in the frame",
          [&] {
            std::string summary;
            for (std::size_t index = 0; index < palette.size() && index < 4; ++index) {
              if (!summary.empty()) summary += ", ";
              summary += color_family(palette[index].red, palette[index].green, palette[index].blue);
              summary += " " + std::to_string(static_cast<int>(std::lround(palette[index].share * 100.0))) + "%";
            }
            return summary;
          }(),
          data));
      result.findings.push_back(direct(
          evidence_key("palette.zones", *evidence), "Colour by vertical zone",
          "top " + top_region + ", middle " + middle_region + ", bottom " + bottom_region,
          data));
      result.findings.push_back(hypothesis(
          evidence_key("palette.garment_regions", *evidence), "Likely clothing and furniture zones",
          "the lower third is dominated by " + bottom_region + " and the upper third by " + top_region +
              "; treat this as a starting point for a human description, not as a garment identification",
          data, 0.35));
      result.findings.push_back(direct(
          evidence_key("palette.white_balance", *evidence), "Colour cast of the illumination",
          white_balance + " (red-blue bias " + std::to_string(warm_bias) + ")",
          data));
      result.findings.push_back(hypothesis(
          evidence_key("palette.skin_tones", *evidence), "Skin-tone pixels present",
          std::to_string(static_cast<int>(std::lround(skin_tone_fraction(image) * 100.0))) +
              "% of sampled pixels fall in the standard YCbCr skin-tone box; this is a colour "
              "measurement, not a face detection and not an identification",
          data, 0.5));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 65 --

class GlazingGrid final : public ModuleBase {
 public:
  GlazingGrid()
      : ModuleBase(65, "GlazingGrid", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Window and facade geometry: pane grid, mullion pitch, sky share, horizon and "
                   "symmetry",
                   "Sobel edges + Hough line classification + luminance profile across rows",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto full = load_rgb(context, *evidence);
      if (!full.has_value() || !full->valid()) continue;
      any = true;
      const imaging::RgbImage image = downsample_rgb(*full, 512);
      const imaging::GrayImage gray = imaging::to_gray(image);
      const imaging::HoughResult hough =
          imaging::hough_lines(imaging::threshold_edges(imaging::sobel_magnitude(gray), 60));
      std::size_t vertical = 0;
      std::size_t horizontal = 0;
      for (const auto& line : hough.lines_rho_theta) {
        double angle = std::fmod(line.second, 180.0);
        if (angle < 0.0) angle += 180.0;
        const double to_vertical = std::min(angle, 180.0 - angle);
        const double to_horizontal = std::fabs(angle - 90.0);
        if (to_vertical <= 12.0) ++vertical;
        else if (to_horizontal <= 12.0) ++horizontal;
      }

      double sky = 0.0;
      std::size_t sky_samples = 0;
      const int sky_rows = std::max(1, image.height / 3);
      for (int y = 0; y < sky_rows; ++y) {
        for (int x = 0; x < image.width; x += 2) {
          const std::size_t index = (static_cast<std::size_t>(y) * static_cast<std::size_t>(image.width) +
                                     static_cast<std::size_t>(x)) * 3;
          const std::array<double, 3> hsv = hsv_from_rgb(image.pixels[index] / 255.0,
                                                         image.pixels[index + 1] / 255.0,
                                                         image.pixels[index + 2] / 255.0);
          if (hsv[2] > 0.62 && hsv[1] < 0.25) sky += 1.0;
          ++sky_samples;
        }
      }
      const double sky_share = sky_samples == 0 ? 0.0 : sky / static_cast<double>(sky_samples);

      std::vector<double> row_means;
      row_means.reserve(static_cast<std::size_t>(image.height));
      for (int y = 0; y < image.height; ++y) {
        double sum = 0.0;
        for (int x = 0; x < image.width; ++x) sum += gray.at(x, y);
        row_means.push_back(sum / static_cast<double>(image.width));
      }
      int horizon_row = 0;
      double horizon_strength = 0.0;
      for (std::size_t y = 1; y + 1 < row_means.size(); ++y) {
        if (static_cast<double>(y) > static_cast<double>(row_means.size()) * 0.75) break;
        const double difference = std::fabs(row_means[y + 1] - row_means[y - 1]);
        if (difference > horizon_strength) {
          horizon_strength = difference;
          horizon_row = static_cast<int>(y);
        }
      }
      double symmetry_difference = 0.0;
      std::size_t symmetry_samples = 0;
      for (int y = 0; y < gray.height; y += 2) {
        for (int x = 0; x < gray.width / 2; x += 2) {
          symmetry_difference += std::abs(static_cast<double>(gray.at(x, y)) -
                                          static_cast<double>(gray.at(gray.width - 1 - x, y)));
          ++symmetry_samples;
        }
      }
      const double symmetry = symmetry_samples == 0
                                  ? 0.0
                                  : 1.0 - (symmetry_difference / static_cast<double>(symmetry_samples)) / 255.0;

      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["evidence_name"] = evidence->name;
      data["vertical_lines"] = static_cast<std::int64_t>(vertical);
      data["horizontal_lines"] = static_cast<std::int64_t>(horizontal);
      data["mean_line_spacing_px"] = hough.mean_spacing_px;
      data["spacing_stddev_px"] = hough.spacing_stddev_px;
      data["periodic"] = hough.periodic;
      data["sky_share_top_third"] = sky_share;
      data["horizon_row"] = horizon_row;
      data["horizon_row_fraction"] =
          image.height == 0 ? 0.0 : static_cast<double>(horizon_row) / static_cast<double>(image.height);
      data["horizon_strength"] = horizon_strength;
      data["vertical_symmetry"] = symmetry;

      result.findings.push_back(direct(
          evidence_key("glazing.grid", *evidence), "Straight-line structure",
          std::to_string(vertical) + " near-vertical and " + std::to_string(horizontal) +
              " near-horizontal lines, mean spacing " + std::to_string(hough.mean_spacing_px) + " px",
          data));
      result.findings.push_back(direct(
          evidence_key("glazing.horizon", *evidence), "Likely horizon or sill line",
          "row " + std::to_string(horizon_row) + " of " + std::to_string(image.height) + " (strength " +
              std::to_string(horizon_strength) + ")",
          data));
      result.findings.push_back(hypothesis(
          evidence_key("glazing.window_hypothesis", *evidence), "Window or facade interpretation",
          sky_share > 0.18 && vertical + horizontal >= 6
              ? "a bright low-saturation band above a regular line grid is consistent with a window "
                "wall; pane pitch is " + std::to_string(hough.mean_spacing_px) + " px in this crop"
              : "no window-like bright band with a regular grid was found; the frame is more likely "
                "an interior wall, a doorway or a close-up",
          data, sky_share > 0.18 && vertical + horizontal >= 6 ? 0.6 : 0.35));
      result.findings.push_back(direct(
          evidence_key("glazing.symmetry", *evidence), "Left-right symmetry",
          std::to_string(symmetry),
          data));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 66 --

class SpliceTrace final : public ModuleBase {
 public:
  SpliceTrace()
      : ModuleBase(66, "SpliceTrace", ModuleCategory::Masint, ModuleStatus::Functional,
                   "Provenance and re-save forensics: JPEG tables, thumbnail, metadata consistency, "
                   "block periodicity",
                   "Marker and quantisation-table parsing, EXIF cross-check against decoded "
                   "dimensions, 8-pixel grid energy",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto info = inspect(context, *evidence);
      const auto bytes = read_bytes(context, *evidence, 8u << 20);
      if (!info.has_value() || !info->ok || !bytes.has_value()) continue;
      any = true;
      Json data = info->to_json();
      data["evidence_sha256"] = evidence->sha256;
      data["container"] = info->format;

      std::string software;
      std::string camera;
      if (const auto value = tag_value(info->tags, "Software"); value.has_value()) software = *value;
      const auto make = tag_value(info->tags, "Make");
      const auto model = tag_value(info->tags, "Model");
      if (make.has_value() || model.has_value()) {
        camera = (make.has_value() ? *make : "") + " " + (model.has_value() ? *model : "");
      }
      result.findings.push_back(direct(
          evidence_key("trace.metadata", *evidence), "Metadata carried by the file",
          std::string(info->has_exif ? "EXIF present" : "no EXIF") +
              (info->has_gps ? ", GPS present" : ", no GPS") +
              (camera.empty() ? ", no camera identity" : ", camera " + camera),
          data));

      bool declared_mismatch = false;
      const auto declared_width = tag_value(info->tags, "PixelWidth");
      const auto declared_height = tag_value(info->tags, "PixelHeight");
      if (declared_width.has_value() && declared_height.has_value()) {
        const auto width = modules::parse_int64(*declared_width);
        const auto height = modules::parse_int64(*declared_height);
        declared_mismatch = width.has_value() && height.has_value() &&
                            (*width != info->width || *height != info->height);
      }
      if (declared_mismatch || (!software.empty() && camera.empty())) {
        Json mismatch = data;
        mismatch["declared_pixel_width"] = declared_width.value_or("");
        mismatch["declared_pixel_height"] = declared_height.value_or("");
        mismatch["decoded_pixel_width"] = info->width;
        mismatch["decoded_pixel_height"] = info->height;
        mismatch["software_tag"] = software;
        mismatch["camera_tag"] = camera;
        result.findings.push_back(hypothesis(
            evidence_key("trace.edit_pipeline", *evidence), "Evidence of an editing or export pipeline",
            declared_mismatch
                ? "the EXIF pixel dimensions do not match the decoded frame: the file was resized "
                  "or cropped after capture"
                : "a Software tag is present with no camera identity; the frame was most likely "
                  "processed or exported by an application",
            mismatch, 0.85));
      } else if (!software.empty()) {
        result.findings.push_back(hypothesis(
            evidence_key("trace.software_tag", *evidence), "Software tag present",
            software + " was recorded in the file",
            data, 0.9));
      }

      if (info->format == "jpeg" && bytes->size() > 16) {
        const imaging::JpegStructure structure = imaging::inspect_jpeg(*bytes);
        Json jpeg_data = data;
        jpeg_data["jpeg"] = structure.to_json();
        std::string table_hash;
        if (!structure.quant_tables.empty()) {
          std::string raw;
          for (const auto& table : structure.quant_tables) {
            for (const std::uint16_t value : table) {
              raw.push_back(static_cast<char>(value & 0xFF));
              raw.push_back(static_cast<char>((value >> 8) & 0xFF));
            }
          }
          table_hash = crypto::to_hex(crypto::sha256(raw));
          jpeg_data["quant_table_sha256"] = table_hash;
        }
        result.findings.push_back(direct(
            evidence_key("trace.jpeg_structure", *evidence), "JPEG encoding structure",
            std::to_string(structure.quant_tables.size()) + " quantisation table(s), " +
                std::to_string(structure.scan_count) + " scan(s), " +
                std::to_string(structure.app_bytes) + " metadata bytes" +
                (structure.has_thumbnail ? ", embedded thumbnail present" : ", no thumbnail"),
            jpeg_data));
        if (!table_hash.empty()) {
          result.findings.push_back(direct(
              evidence_key("trace.quantisation", *evidence), "Quantisation-table fingerprint",
              table_hash, jpeg_data));
        }
        if (structure.has_thumbnail) {
          result.findings.push_back(hypothesis(
              evidence_key("trace.thumbnail", *evidence), "Embedded thumbnail can be compared",
              "the file carries a preview image; if the preview and the full frame differ, the "
              "frame was edited after the preview was written",
              jpeg_data, 0.6));
        }
      }

      if (const auto image = load_gray(context, *evidence); image.has_value()) {
        const double grid = grid_energy_ratio(*image);
        Json grid_data = data;
        grid_data["grid_energy_ratio"] = grid;
        result.findings.push_back(direct(
            evidence_key("trace.block_grid", *evidence), "Block-grid periodicity",
            std::to_string(grid) + "x",
            grid_data));
        if (grid > 1.25) {
          result.findings.push_back(hypothesis(
              evidence_key("trace.resave", *evidence), "Possible re-save or composite",
              "the 8-pixel block grid is stronger than the surrounding gradients, which happens "
              "when a JPEG is decoded and saved again, or when a region is pasted in",
              grid_data, std::min(0.8, 0.4 + (grid - 1.0))));
        }
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 67 --

class CameraHunt final : public ModuleBase {
 public:
  CameraHunt()
      : ModuleBase(67, "CameraHunt", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Public cameras near a point, with dated frames and manual reverse-image leads",
                   "Provider adapters (Windy, OpenWebcamDB, OpenEye) plus documented manual "
                   "search links; no private or credential-protected feeds",
                   true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    double latitude = param_double(context, "latitude", 999.0);
    double longitude = param_double(context, "longitude", 999.0);
    for (const EvidenceRef* evidence : image_evidence(context)) {
      if (latitude <= 90.0 && latitude >= -90.0 && longitude <= 180.0 && longitude >= -180.0) break;
      const auto info = inspect(context, *evidence);
      if (info.has_value() && info->ok && info->has_gps) {
        latitude = info->gps_latitude;
        longitude = info->gps_longitude;
      }
    }
    if (latitude > 90.0 || latitude < -90.0 || longitude > 180.0 || longitude < -180.0) {
      return bad_parameters(
          "latitude/longitude were not supplied and no image in the case carries EXIF GPS");
    }
    const double radius_km = std::clamp(param_double(context, "radius_km", 2.0), 0.1, 50.0);
    const double delta_latitude = radius_km / 111.0;
    const double delta_longitude = radius_km / (111.0 * std::max(0.05, std::cos(latitude / kDeg)));

    Json data = Json::object();
    data["latitude"] = latitude;
    data["longitude"] = longitude;
    data["radius_km"] = radius_km;
    data["openstreetmap_url"] =
        "https://www.openstreetmap.org/#map=16/" + std::to_string(latitude) + "/" + std::to_string(longitude);
    data["google_maps_url"] = "https://www.google.com/maps/@" + std::to_string(latitude) + "," +
                              std::to_string(longitude) + ",17z";
    Json open_portals = Json::array();
    auto add_portal = [&](const char* name, const std::string& url, const char* scope) {
      Json p = Json::object();
      p["name"] = name;
      p["url"] = url;
      p["scope"] = scope;
      open_portals.push_back(std::move(p));
    };
    add_portal("Windy Public Webcams Map",
               "https://www.windy.com/-Webcams/webcams?" + std::to_string(latitude) + "," + std::to_string(longitude) + ",12",
               "Global open weather & city cams");
    add_portal("OpenWebcamDB Map",
               "https://openwebcamdb.com/map?lat=" + std::to_string(latitude) + "&lng=" + std::to_string(longitude) + "&zoom=12",
               "Global open directory");
    add_portal("OpenStreetMap Public Surveillance Nodes",
               "https://overpass-turbo.eu/?Q=" + std::string("node[man_made=surveillance](around:") +
                   std::to_string(static_cast<int>(radius_km * 1000.0)) + "," +
                   std::to_string(latitude) + "," + std::to_string(longitude) + ");out;&R",
               "Crowd-mapped OSM camera locations");
    add_portal("SkylineWebcams World Directory", "https://www.skylinewebcams.com/en/webcam.html", "Public city & harbor streams");
    add_portal("EarthCam Public Network", "https://www.earthcam.com/mapsearch/", "Public landmarks & traffic");
    add_portal("US 511 / DOT Public Traffic Cams", "https://www.fhwa.dot.gov/trafficinfo/", "Official US state DOT feeds");
    add_portal("Spain DGT Public Road Cams", "https://infocar.dgt.es/etraffic/", "Official Spanish highway feeds");
    data["open_public_portals"] = std::move(open_portals);

    struct Adapter {
      const char* provider;
      const char* env;
      std::string url;
      std::string header_name;
    };
    const std::string latitude_text = std::to_string(latitude);
    const std::string longitude_text = std::to_string(longitude);
    const std::vector<Adapter> adapters = {
        {"windy-webcams", "WINDY_API_KEY",
         "https://api.windy.com/webcams/api/v3/webcams?lat=" + latitude_text + "&lon=" + longitude_text +
             "&radius=" + std::to_string(static_cast<int>(radius_km * 1000.0)) +
             "&limit=12&include=location,images,urls",
         "x-windy-api-key"},
        {"openwebcamdb", "OPENWEBCAMDB_API_KEY",
         "https://openwebcamdb.com/api/v1/webcams?lat_min=" + std::to_string(latitude - delta_latitude) +
             "&lat_max=" + std::to_string(latitude + delta_latitude) + "&lng_min=" +
             std::to_string(longitude - delta_longitude) + "&lng_max=" +
             std::to_string(longitude + delta_longitude) + "&per_page=12",
         "Authorization"},
        {"openeye", "OPENEYE_API_KEY",
         "https://api.openeye.cam/v1/catalog/map?bbox=" + std::to_string(longitude - delta_longitude) + "," +
             std::to_string(latitude - delta_latitude) + "," + std::to_string(longitude + delta_longitude) +
             "," + std::to_string(latitude + delta_latitude) + "&limit=12",
         "Authorization"},
    };

    std::size_t providers_configured = 0;
    std::size_t cameras_found = 0;
    Json provider_status = Json::array();
    for (const Adapter& adapter : adapters) {
      Json status = Json::object();
      status["provider"] = adapter.provider;
      status["env_var"] = adapter.env;
      const std::optional<std::string> key = provider_key(context, adapter.env);
      if (!key.has_value()) {
        status["configured"] = false;
        status["result"] = "not configured";
        provider_status.push_back(status);
        continue;
      }
      ++providers_configured;
      status["configured"] = true;
      std::string header_value = *key;
      if (std::string_view(adapter.header_name) == "Authorization") header_value = "Bearer " + *key;
      const HttpOutcome response = http_get(adapter.url, {{adapter.header_name, header_value}});
      const std::string retrieved = utc_now_iso8601();
      status["http_status"] = response.status;
      if (!response.ok) {
        status["result"] = response.error.empty() ? "request failed" : response.error;
        provider_status.push_back(status);
        continue;
      }
      const auto parsed = Json::parse(response.body);
      const Json* items = parsed.has_value() ? first_array(*parsed, {"webcams", "items", "results", "data"}) : nullptr;
      if (items == nullptr) {
        status["result"] = "response did not contain a camera list";
        provider_status.push_back(status);
        continue;
      }
      std::size_t accepted = 0;
      Json cameras = Json::array();
      for (const Json& item : items->items()) {
        if (accepted >= 12) break;
        const std::string title = first_string(item, {"title", "name", "location_name", "view"});
        const std::optional<std::pair<double, double>> point = camera_coordinates(item);
        Json camera = Json::object();
        camera["title"] = title.empty() ? "unnamed camera" : title;
        if (point.has_value()) {
          camera["latitude"] = point->first;
          camera["longitude"] = point->second;
        }
        const std::string link = first_string(item, {"url", "player", "link", "stream"});
        if (!link.empty()) camera["url"] = link;
        cameras.push_back(camera);
        ++accepted;
      }
      ++cameras_found;
      status["cameras"] = cameras;
      status["count"] = static_cast<std::int64_t>(accepted);
      status["retrieved_utc"] = retrieved;
      provider_status.push_back(status);
      if (accepted > 0) {
        result.findings.push_back(external(
            std::string("camera.") + adapter.provider, "Public cameras near the point",
            std::to_string(accepted) + " camera(s) within " + std::to_string(radius_km) + " km",
            adapter.url, retrieved, status));
      }
    }
    data["providers"] = provider_status;

    result.findings.push_back(direct(
        "camera.coverage", "Camera sweep result",
        std::to_string(providers_configured) + " provider(s) configured, " +
            std::to_string(cameras_found) + " returned a camera list",
        data));
    if (providers_configured == 0) {
      result.findings.push_back(hypothesis(
          "camera.keys_missing", "Camera providers need keys before live retrieval",
          "no camera provider is configured; add WINDY_API_KEY, OPENWEBCAMDB_API_KEY or "
          "OPENEYE_API_KEY in Settings to pull dated frames. The map links in this finding work "
          "without any key",
          data, 0.95));
    }

    // Reverse-image search still requires a human step, because the engines
    // accept an uploaded file rather than a local path. The workstation hands
    // over the exact artefacts that make that step fast and auditable.
    std::string hash_note;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_rgb(context, *evidence);
      if (!image.has_value() || !image->valid()) continue;
      const std::uint64_t hash = imaging::dhash64(imaging::to_gray(*image));
      char buffer[24];
      std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(hash));
      hash_note += std::string(hash_note.empty() ? "" : ", ") + evidence->name + " dHash " + buffer;
      break;
    }
    Json manual = data;
    manual["engines"] = Json::array();
    for (const char* engine : {"https://lens.google.com/", "https://yandex.com/images/",
                               "https://tineye.com/", "https://www.bing.com/visualsearch"}) {
      manual["engines"].push_back(engine);
    }
    if (!hash_note.empty()) manual["perceptual_hash"] = hash_note;
    result.findings.push_back(hypothesis(
        "camera.reverse_image_leads", "Reverse-image check is a manual step",
        "upload the frame to one of the linked engines and record the retrieval time; the "
        "perceptual hash below is what the workstation uses to match the frame across cases",
        manual, 0.5));
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 68 --

class LabBench final : public ModuleBase {
 public:
  LabBench()
      : ModuleBase(68, "LabBench", ModuleCategory::Masint, ModuleStatus::Functional,
                   "Runs installed forensic command-line tools over evidence under a fixed contract",
                   "PATH detection, argv-only execution, workspace confinement, bounded timeout, "
                   "SHA-256 of captured output",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    if (context.evidence.empty()) return no_evidence();
    Json catalogue = lab_tool_catalogue_json();
    result.meta["lab"] = catalogue;

    const std::string requested = param_string(context, "tool", "");
    const std::string requested_evidence = param_string(context, "evidence", "");
    const int timeout_ms = static_cast<int>(param_int64(context, "timeout_ms", 20000));

    const auto run_one = [&](const ToolSpec& spec, const EvidenceRef& evidence) {
      std::string error;
      const auto outcome = run_lab_tool(spec.id, evidence.blob_path, context.workspace, timeout_ms, &error);
      Json data = Json::object();
      data["evidence_sha256"] = evidence.sha256;
      data["evidence_name"] = evidence.name;
      if (!outcome.has_value()) {
        data["error"] = error;
        result.findings.push_back(hypothesis(
            evidence_key("lab." + spec.id, evidence), spec.name + " was not run",
            error, data, 0.9));
        return;
      }
      data["result"] = outcome->to_json();
      if (!outcome->ok) {
        result.findings.push_back(hypothesis(
            evidence_key("lab." + spec.id, evidence), spec.name + " did not complete",
            outcome->error, data, 0.9));
        return;
      }
      result.findings.push_back(direct(
          evidence_key("lab." + spec.id, evidence), spec.name + " output",
          outcome->stdout_preview.empty() ? "(no stdout)" : outcome->stdout_preview, data));
    };

    if (!requested.empty()) {
      const std::optional<ToolSpec> spec = find_lab_tool(requested);
      if (!spec.has_value()) return bad_parameters("unknown tool id; see /api/v1/tools");
      for (const EvidenceRef& evidence : context.evidence) {
        if (!requested_evidence.empty() && evidence.name != requested_evidence &&
            evidence.sha256.rfind(requested_evidence, 0) != 0) {
          continue;
        }
        run_one(*spec, evidence);
        break;
      }
    } else {
      // Default pass: identify each object with file(1), which is cheap, exact
      // and available almost everywhere. The full availability census rides in
      // meta so the interface can show what else this machine can do.
      const std::optional<ToolSpec> spec = find_lab_tool("file");
      if (spec.has_value()) {
        std::size_t processed = 0;
        for (const EvidenceRef& evidence : context.evidence) {
          if (processed >= 8) break;
          run_one(*spec, evidence);
          ++processed;
        }
      }
      const Json& tools = catalogue.at("tools");
      Json available = Json::array();
      for (const Json& tool : tools.items()) {
        if (tool.at("available").as_bool(false)) available.push_back(tool.at("id"));
      }
      Json census = Json::object();
      census["installed"] = available;
      census["total"] = catalogue.at("total");
      census["available"] = catalogue.at("available");
      result.findings.push_back(direct(
          "lab.availability", "Forensic tools available on this machine",
          std::to_string(catalogue.at("available").as_int64()) + " of " +
              std::to_string(catalogue.at("total").as_int64()) + " manifest tools are installed",
          census));
    }
    result.success = true;
    return result;
  }
};

}  // namespace

void register_imagery_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<SceneCensus>());
  registry.add(std::make_unique<SolarLock>());
  registry.add(std::make_unique<PaletteWeave>());
  registry.add(std::make_unique<GlazingGrid>());
  registry.add(std::make_unique<SpliceTrace>());
  registry.add(std::make_unique<CameraHunt>());
  registry.add(std::make_unique<LabBench>());
}

}  // namespace uiiicrde
