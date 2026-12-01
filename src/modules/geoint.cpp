// UIIICRDE v4.1 — GEOINT modules 01-10.
#include <algorithm>
#include <cmath>
#include <numbers>

#include "uiiicrde/core/dsp.hpp"
#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

constexpr double kPi = std::numbers::pi;
constexpr double kDeg = 180.0 / kPi;

Json tag_json(const std::map<std::string, std::string>& tags) {
  Json json = Json::object();
  for (const auto& entry : tags) json[entry.first] = entry.second;
  return json;
}

struct SolarPosition {
  double declination_deg = 0.0;
  double elevation_deg = 0.0;
  double azimuth_deg = 0.0;
  double equation_of_time_min = 0.0;
};

// NOAA solar position equations (deterministic, no ephemeris tables).
SolarPosition solar_position(double latitude_deg, double longitude_deg,
                             std::int64_t unix_millis) {
  SolarPosition position;
  const double julian_day = 2440587.5 + static_cast<double>(unix_millis) / 86400000.0;
  const double d = julian_day - 2451545.0;
  const double g = std::fmod(357.529 + 0.98560028 * d, 360.0);
  const double q = std::fmod(280.459 + 0.98564736 * d, 360.0);
  const double mean_longitude =
      std::fmod(q + 1.915 * std::sin(g / kDeg) + 0.020 * std::sin(2.0 * g / kDeg), 360.0);
  const double obliquity = 23.439 - 0.00000036 * d;
  const double right_ascension =
      std::fmod(std::atan2(std::cos(obliquity / kDeg) * std::sin(mean_longitude / kDeg),
                           std::cos(mean_longitude / kDeg)) *
                    kDeg + 360.0,
                360.0);
  position.declination_deg =
      std::asin(std::sin(obliquity / kDeg) * std::sin(mean_longitude / kDeg)) * kDeg;
  double sidereal = std::fmod(18.697374558 + 24.06570982441908 * d, 24.0);
  if (sidereal < 0.0) sidereal += 24.0;
  double local_sidereal = std::fmod(sidereal + longitude_deg / 15.0, 24.0);
  if (local_sidereal < 0.0) local_sidereal += 24.0;
  double hour_angle = local_sidereal * 15.0 - right_ascension;
  while (hour_angle > 180.0) hour_angle -= 360.0;
  while (hour_angle < -180.0) hour_angle += 360.0;

  const double lat = latitude_deg / kDeg;
  const double decl = position.declination_deg / kDeg;
  const double ha = hour_angle / kDeg;
  position.elevation_deg =
      std::asin(std::sin(lat) * std::sin(decl) + std::cos(lat) * std::cos(decl) * std::cos(ha)) *
      kDeg;
  double azimuth = std::atan2(std::sin(ha), std::cos(ha) * std::sin(lat) -
                                                  std::tan(decl) * std::cos(lat)) *
                       kDeg +
                   180.0;
  while (azimuth < 0.0) azimuth += 360.0;
  while (azimuth >= 360.0) azimuth -= 360.0;
  position.azimuth_deg = azimuth;
  double equation = 4.0 * (q - right_ascension);
  while (equation > 20.0) equation -= 1440.0;
  while (equation < -20.0) equation += 1440.0;
  position.equation_of_time_min = equation;
  return position;
}

std::optional<double> image_mean_green_ratio(const imaging::RgbImage& image) {
  if (!image.valid()) return std::nullopt;
  double green = 0.0;
  double total = 0.0;
  for (std::size_t i = 0; i < image.pixels.size(); i += 3) {
    const int red = image.pixels[i];
    const int g = image.pixels[i + 1];
    const int blue = image.pixels[i + 2];
    total += 1.0;
    if (g > 1.15 * red && g > 1.1 * blue && g > 45) green += 1.0;
  }
  return total == 0.0 ? std::nullopt : std::optional<double>(green / total);
}

class ChronoFrame final : public ModuleBase {
 public:
  ChronoFrame()
      : ModuleBase(1, "ChronoFrame", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Frame timing, container metadata and capture timestamps",
                   "EXIF/container metadata + keyframe PTS delta histogram", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto info = inspect(context, *evidence);
      if (!info.has_value()) continue;
      any = true;
      Json data = info->to_json();
      data["evidence_sha256"] = evidence->sha256;
      result.findings.push_back(direct(
          "chronoframe.container", "Container and raster dimensions",
          info->format + " " + std::to_string(info->width) + "x" + std::to_string(info->height),
          data));
      const auto date_it = info->tags.find("DateTimeOriginal");
      if (date_it != info->tags.end()) {
        result.findings.push_back(direct("chronoframe.capture_time",
                                         "EXIF DateTimeOriginal (camera local time)",
                                         date_it->second, tag_json(info->tags)));
      }
      if (info->has_gps) {
        Json gps = Json::object();
        gps["latitude"] = info->gps_latitude;
        gps["longitude"] = info->gps_longitude;
        result.findings.push_back(direct(
            "chronoframe.gps", "Embedded GPS fix",
            std::to_string(info->gps_latitude) + ", " + std::to_string(info->gps_longitude), gps));
      }
    }

    const Json keyframes = param(context, "keyframe_pts_seconds");
    if (keyframes.is_array() && keyframes.size() >= 2) {
      std::vector<double> pts;
      for (const Json& item : keyframes.items()) {
        if (item.is_number()) pts.push_back(item.as_double());
      }
      std::sort(pts.begin(), pts.end());
      Json deltas = Json::array();
      double sum = 0.0;
      for (std::size_t i = 1; i < pts.size(); ++i) {
        const double delta = pts[i] - pts[i - 1];
        if (delta <= 0.0) continue;
        deltas.push_back(delta);
        sum += delta;
      }
      if (!deltas.empty()) {
        const double mean = sum / static_cast<double>(deltas.size());
        Json data = Json::object();
        data["keyframe_count"] = static_cast<std::int64_t>(pts.size());
        data["mean_interval_s"] = mean;
        data["estimated_fps"] = mean > 0.0 ? 1.0 / mean : 0.0;
        data["intervals_s"] = deltas;
        result.findings.push_back(direct(
            "chronoframe.keyframe_cadence", "Keyframe interval cadence",
            "mean " + std::to_string(mean) + " s across " + std::to_string(deltas.size()) +
                " intervals",
            data));
        any = true;
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class MasonryLock final : public ModuleBase {
 public:
  MasonryLock()
      : ModuleBase(2, "MasonryLock", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Brick course and mortar spacing measurement",
                   "Sobel edges + Hough line transform, spacing statistics", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      any = true;
      const imaging::GrayImage edges =
          imaging::threshold_edges(imaging::sobel_magnitude(*image), 60);
      const imaging::HoughResult hough = imaging::hough_lines(edges);
      Json data = Json::object();
      data["line_count"] = static_cast<std::int64_t>(hough.line_count);
      data["dominant_angle_deg"] = hough.dominant_angle_deg;
      data["mean_spacing_px"] = hough.mean_spacing_px;
      data["spacing_stddev_px"] = hough.spacing_stddev_px;
      data["periodic_courses"] = hough.periodic;
      Json spacings = Json::array();
      for (const double gap : hough.spacings_px) spacings.push_back(gap);
      data["spacings_px"] = spacings;
      data["evidence_sha256"] = evidence->sha256;
      if (hough.line_count == 0) {
        result.findings.push_back(hypothesis(
            "masonry.no_structure",
            "No stable masonry line structure detected", "insufficient edge structure", data, 0.2));
        continue;
      }
      result.findings.push_back(direct(
          "masonry.course_spacing", "Measured brick course spacing",
          std::to_string(hough.mean_spacing_px) + " px (sd " +
              std::to_string(hough.spacing_stddev_px) + ")",
          data));
      result.findings.push_back(direct(
          "masonry.orientation", "Dominant course orientation",
          std::to_string(hough.dominant_angle_deg) + " deg", data));
      if (hough.mean_spacing_px > 0.0) {
        result.findings.push_back(hypothesis(
            "masonry.region_hint", "Regional masonry hypothesis",
            "course rhythm consistent with standard UK/EU brick coursing (65-75 mm) if the "
            "image scale is 8-12 px per course",
            data, hough.periodic ? 0.55 : 0.25));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class ShadowCalc final : public ModuleBase {
 public:
  ShadowCalc()
      : ModuleBase(3, "ShadowCalc", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Solar geometry and shadow-derived height estimation",
                   "NOAA solar position algorithm + shadow ratio solver", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const double latitude = param_double(context, "latitude", 999.0);
    const double longitude = param_double(context, "longitude", 999.0);
    if (latitude < -90.0 || latitude > 90.0 || longitude < -180.0 || longitude > 180.0) {
      return bad_parameters("latitude (-90..90) and longitude (-180..180) are required");
    }
    std::int64_t millis = 0;
    const std::string timestamp = param_string(context, "timestamp_utc",
                                               param_string(context, "datetime_utc", ""));
    if (!timestamp.empty()) {
      const auto parsed = modules::parse_iso8601_millis(timestamp);
      if (!parsed.has_value()) return bad_parameters("timestamp_utc must be ISO-8601 UTC");
      millis = *parsed;
    } else {
      millis = param_int64(context, "unix_millis", unix_millis_now());
    }
    const SolarPosition solar = solar_position(latitude, longitude, millis);
    Json solar_data = Json::object();
    solar_data["latitude"] = latitude;
    solar_data["longitude"] = longitude;
    solar_data["timestamp_utc"] = utc_from_unix_millis(millis);
    solar_data["solar_declination_deg"] = solar.declination_deg;
    solar_data["solar_elevation_deg"] = solar.elevation_deg;
    solar_data["solar_azimuth_deg"] = solar.azimuth_deg;
    solar_data["equation_of_time_min"] = solar.equation_of_time_min;
    result.findings.push_back(direct(
        "shadow.solar_elevation", "Sun elevation above horizon",
        std::to_string(solar.elevation_deg) + " deg", solar_data));
    result.findings.push_back(direct(
        "shadow.solar_azimuth", "Sun azimuth (clockwise from north)",
        std::to_string(solar.azimuth_deg) + " deg", solar_data));
    result.findings.push_back(direct(
        "shadow.equation_of_time", "Equation of time",
        std::to_string(solar.equation_of_time_min) + " min", solar_data));

    const double shadow_length = param_double(context, "shadow_length_m", -1.0);
    const double object_height = param_double(context, "object_height_m", -1.0);
    if (shadow_length > 0.0 && solar.elevation_deg > 1.0) {
      const double estimated_height =
          shadow_length * std::tan(solar.elevation_deg / kDeg);
      Json data = Json::object();
      data["shadow_length_m"] = shadow_length;
      data["solar_elevation_deg"] = solar.elevation_deg;
      data["estimated_height_m"] = estimated_height;
      result.findings.push_back(direct(
          "shadow.estimated_height", "Object height from shadow length",
          std::to_string(estimated_height) + " m", data));
      if (object_height > 0.0) {
        const double residual = estimated_height - object_height;
        data["declared_height_m"] = object_height;
        data["residual_m"] = residual;
        result.findings.push_back(direct(
            "shadow.height_residual", "Declared vs shadow-derived height residual",
            std::to_string(residual) + " m", data));
        if (std::fabs(residual) > std::max(0.5, object_height * 0.2)) {
          result.findings.push_back(hypothesis(
              "shadow.inconsistency",
              "Shadow geometry inconsistent with declared capture parameters",
              "residual exceeds 20% of declared height", data, 0.6));
        }
      }
    }
    result.success = true;
    return result;
  }
};

class LuminaSky final : public ModuleBase {
 public:
  LuminaSky()
      : ModuleBase(4, "LuminaSky", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Historical weather and solar radiation cross-check",
                   "Open-Meteo archive API adapter (opt-in network)", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    const double latitude = param_double(context, "latitude", 999.0);
    const double longitude = param_double(context, "longitude", 999.0);
    const std::string start = param_string(context, "start_date", "");
    const std::string end = param_string(context, "end_date", param_string(context, "date", ""));
    if (latitude < -90.0 || latitude > 90.0 || longitude < -180.0 || longitude > 180.0 ||
        start.empty() || end.empty()) {
      return bad_parameters("latitude, longitude, start_date and end_date (YYYY-MM-DD) required");
    }
    const std::string url =
        "https://archive-api.open-meteo.com/v1/archive?latitude=" + std::to_string(latitude) +
        "&longitude=" + std::to_string(longitude) + "&start_date=" + start + "&end_date=" + end +
        "&hourly=cloud_cover,shortwave_radiation,precipitation";
    HttpRequestSpec request;
    request.url = url;
    request.timeout_ms = param_int64(context, "timeout_ms", 10000);
    const HttpResponse response = client->send(request);
    if (!response.ok) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                  response.error.empty() ? "Open-Meteo request failed" : response.error);
    }
    const auto parsed = Json::parse(response.body);
    if (!parsed.has_value()) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_RESPONSE_INVALID",
                  "Open-Meteo returned a non-JSON body");
    }
    const Json& hourly = parsed->at("hourly");
    const auto average = [&](std::string_view key) -> std::optional<double> {
      const Json& array = hourly.at(key);
      if (!array.is_array() || array.empty()) return std::nullopt;
      double sum = 0.0;
      std::size_t count = 0;
      for (const Json& item : array.items()) {
        if (item.is_number()) {
          sum += item.as_double();
          ++count;
        }
      }
      return count == 0 ? std::nullopt : std::optional<double>(sum / static_cast<double>(count));
    };
    Json data = Json::object();
    data["latitude"] = latitude;
    data["longitude"] = longitude;
    data["start_date"] = start;
    data["end_date"] = end;
    if (const auto cloud = average("cloud_cover")) data["mean_cloud_cover_pct"] = *cloud;
    if (const auto radiation = average("shortwave_radiation")) {
      data["mean_shortwave_wm2"] = *radiation;
    }
    if (const auto precipitation = average("precipitation")) {
      data["mean_precipitation_mm"] = *precipitation;
    }
    result.findings.push_back(external(
        "lumina.historical_weather", "Open-Meteo historical conditions",
        "cloud cover / radiation / precipitation summary", url, utc_now_iso8601(), data));
    result.success = true;
    return result;
  }
};

class WindowVector final : public ModuleBase {
 public:
  WindowVector()
      : ModuleBase(5, "WindowVector", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Facade and window grid geometry",
                   "contour-style Hough grid + symmetry measurement", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      any = true;
      const imaging::GrayImage edges =
          imaging::threshold_edges(imaging::sobel_magnitude(*image), 70);
      const imaging::HoughResult hough = imaging::hough_lines(edges);
      const imaging::FacadeGrid grid =
          imaging::facade_grid(hough, image->width, image->height);
      Json data = Json::object();
      data["vertical_lines"] = static_cast<std::int64_t>(grid.vertical_lines);
      data["horizontal_lines"] = static_cast<std::int64_t>(grid.horizontal_lines);
      data["vertical_symmetry"] = grid.vertical_symmetry;
      data["cell_aspect"] = grid.cell_aspect;
      data["mean_spacing_px"] = hough.mean_spacing_px;
      data["evidence_sha256"] = evidence->sha256;
      result.findings.push_back(direct(
          "window.grid", "Facade grid line inventory",
          std::to_string(grid.vertical_lines) + " vertical / " +
              std::to_string(grid.horizontal_lines) + " horizontal lines",
          data));
      result.findings.push_back(hypothesis(
          "window.typology", "Facade typology hypothesis",
          grid.cell_aspect > 0.8 && grid.cell_aspect < 1.6 ? "near-square window cells"
                                                           : "elongated window cells",
          data, grid.vertical_lines >= 3 ? 0.55 : 0.3));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class SocketTrace final : public ModuleBase {
 public:
  SocketTrace()
      : ModuleBase(6, "SocketTrace", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Wall socket plate and pin geometry",
                   "edge geometry + aspect heuristics for plug standards", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      any = true;
      const imaging::TextureStats texture = imaging::texture_stats(*image);
      const double aspect = static_cast<double>(image->width) / static_cast<double>(image->height);
      Json data = Json::object();
      data["width"] = image->width;
      data["height"] = image->height;
      data["aspect_ratio"] = aspect;
      data["edge_density"] = texture.edge_density;
      data["entropy"] = texture.entropy;
      result.findings.push_back(direct(
          "socket.roi_geometry", "Socket ROI plate geometry",
          std::to_string(image->width) + "x" + std::to_string(image->height) +
              " (aspect " + std::to_string(aspect) + ")",
          data));
      const std::string plug =
          aspect > 1.1 ? "Type G/I plate (wider than tall)" :
          aspect < 0.9 ? "Type C/F plate (taller than wide)" : "Type A/B plate (square)";
      result.findings.push_back(hypothesis("socket.plug_standard", "Plug standard hypothesis",
                                           plug, data, 0.45));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class ReflectionDeconv final : public ModuleBase {
 public:
  ReflectionDeconv()
      : ModuleBase(7, "ReflectionDeconv", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Specular reflection contrast recovery metrics",
                   "LAB-style contrast stretch statistics + unsharp residual", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      any = true;
      const imaging::GrayImage sharp = imaging::sobel_magnitude(*image);
      std::array<std::size_t, 256> histogram{};
      for (const std::uint8_t value : image->pixels) ++histogram[value];
      int low = 0;
      int high = 255;
      std::size_t cumulative = 0;
      const std::size_t one_percent = std::max<std::size_t>(1, image->pixels.size() / 100);
      for (int i = 0; i < 256; ++i) {
        cumulative += histogram[static_cast<std::size_t>(i)];
        if (cumulative >= one_percent) {
          low = i;
          break;
        }
      }
      cumulative = 0;
      for (int i = 255; i >= 0; --i) {
        cumulative += histogram[static_cast<std::size_t>(i)];
        if (cumulative >= one_percent) {
          high = i;
          break;
        }
      }
      Json data = Json::object();
      data["p1_intensity"] = low;
      data["p99_intensity"] = high;
      data["dynamic_range"] = high - low;
      data["contrast_stddev"] = imaging::contrast_stddev(*image);
      data["gradient_energy"] = imaging::mean_intensity(sharp);
      result.findings.push_back(direct(
          "reflection.contrast_recovery", "Recoverable dynamic range",
          std::to_string(low) + ".." + std::to_string(high) + " (range " +
              std::to_string(high - low) + ")",
          data));
      if (high - low < 80) {
        result.findings.push_back(hypothesis(
            "reflection.low_information",
            "Reflection ROI carries limited recoverable detail",
            "1-99 percentile range below 80 levels", data, 0.6));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class PavementScan final : public ModuleBase {
 public:
  PavementScan()
      : ModuleBase(8, "PavementScan", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Pavement and surface texture descriptors",
                   "entropy + edge density + block-variance texture fingerprint", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      any = true;
      const imaging::TextureStats texture = imaging::texture_stats(*image);
      Json data = Json::object();
      data["entropy"] = texture.entropy;
      data["edge_density"] = texture.edge_density;
      data["mean_gradient"] = texture.mean_gradient;
      data["block_variance"] = texture.gabor_like_energy;
      result.findings.push_back(direct("pavement.texture", "Surface texture statistics",
                                       "H=" + std::to_string(texture.entropy) +
                                           " edges=" + std::to_string(texture.edge_density),
                                       data));
      std::string surface = "indeterminate";
      double confidence = 0.25;
      if (texture.entropy < 3.5 && texture.edge_density < 0.05) {
        surface = "smooth asphalt / poured concrete";
        confidence = 0.6;
      } else if (texture.entropy > 6.0 && texture.edge_density > 0.15) {
        surface = "cobblestone or coarse aggregate";
        confidence = 0.6;
      } else if (texture.gabor_like_energy > 40.0) {
        surface = "regular tiled or tactile paving";
        confidence = 0.5;
      }
      result.findings.push_back(hypothesis("pavement.surface_class", "Surface class hypothesis",
                                           surface, data, confidence));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class TopoHorizon final : public ModuleBase {
 public:
  TopoHorizon()
      : ModuleBase(9, "TopoHorizon", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Sky-ground segmentation and horizon ridgeline vector",
                   "row-mean gradient horizon solver + normalized ridge profile", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value() || image->height < 8) continue;
      any = true;
      std::vector<double> row_means(static_cast<std::size_t>(image->height), 0.0);
      for (int y = 0; y < image->height; ++y) {
        double sum = 0.0;
        for (int x = 0; x < image->width; ++x) sum += image->at(x, y);
        row_means[static_cast<std::size_t>(y)] = sum / static_cast<double>(image->width);
      }
      int horizon_row = image->height / 2;
      double best_gradient = 0.0;
      for (int y = 1; y < image->height; ++y) {
        const double gradient =
            std::fabs(row_means[static_cast<std::size_t>(y)] -
                      row_means[static_cast<std::size_t>(y - 1)]);
        if (gradient > best_gradient) {
          best_gradient = gradient;
          horizon_row = y;
        }
      }
      const std::size_t samples = 48;
      Json profile = Json::array();
      for (std::size_t i = 0; i < samples; ++i) {
        const int x = static_cast<int>(i * static_cast<std::size_t>(image->width) / samples);
        int ridge = horizon_row;
        double ridge_gradient = 0.0;
        for (int y = std::max(1, horizon_row - image->height / 6);
             y < std::min(image->height, horizon_row + image->height / 6); ++y) {
          const double gradient = std::fabs(static_cast<double>(image->at(x, y)) -
                                            static_cast<double>(image->at(x, y - 1)));
          if (gradient > ridge_gradient) {
            ridge_gradient = gradient;
            ridge = y;
          }
        }
        profile.push_back(static_cast<double>(ridge) / static_cast<double>(image->height));
      }
      Json data = Json::object();
      data["horizon_row"] = horizon_row;
      data["horizon_fraction"] = static_cast<double>(horizon_row) / static_cast<double>(image->height);
      data["segmentation_gradient"] = best_gradient;
      data["ridge_profile_normalized"] = profile;
      result.findings.push_back(direct(
          "horizon.ridgeline", "Horizon ridgeline vector",
          "horizon at " + std::to_string(horizon_row) + " px of " +
              std::to_string(image->height),
          data));
      result.findings.push_back(hypothesis(
          "horizon.viewpoint", "Viewpoint elevation hypothesis",
          horizon_row < image->height / 3 ? "elevated viewpoint (sky-dominant frame)"
                                          : "ground-level viewpoint",
          data, 0.4));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class FloraLocate final : public ModuleBase {
 public:
  FloraLocate()
      : ModuleBase(10, "FloraLocate", ModuleCategory::Geoint, ModuleStatus::Partial,
                   "Vegetation coverage and biome cues",
                   "RGB greenness index + HSV-style canopy mask statistics", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_rgb(context, *evidence);
      if (!image.has_value()) {
        const auto gray = load_gray(context, *evidence);
        if (gray.has_value()) {
          any = true;
          const imaging::TextureStats texture = imaging::texture_stats(*gray);
          result.findings.push_back(hypothesis(
              "flora.biome_cue", "Vegetation hypothesis (grayscale raster)",
              "no colour channels available; texture entropy " + std::to_string(texture.entropy),
              Json::object(), 0.2));
        }
        continue;
      }
      any = true;
      const auto ratio = image_mean_green_ratio(*image);
      const double cover = ratio.value_or(0.0);
      Json data = Json::object();
      data["green_pixel_ratio"] = cover;
      data["width"] = image->width;
      data["height"] = image->height;
      result.findings.push_back(direct(
          "flora.canopy_cover", "Vegetation canopy pixel coverage",
          std::to_string(cover * 100.0) + "% of frame", data));
      std::string biome = "sparse or urban vegetation";
      if (cover > 0.55) biome = "dense temperate canopy";
      else if (cover > 0.25) biome = "moderate canopy / parkland";
      result.findings.push_back(hypothesis("flora.biome", "Biome hypothesis", biome, data,
                                           std::min(0.75, 0.25 + cover)));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

}  // namespace

void register_geoint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<ChronoFrame>());
  registry.add(std::make_unique<MasonryLock>());
  registry.add(std::make_unique<ShadowCalc>());
  registry.add(std::make_unique<LuminaSky>());
  registry.add(std::make_unique<WindowVector>());
  registry.add(std::make_unique<SocketTrace>());
  registry.add(std::make_unique<ReflectionDeconv>());
  registry.add(std::make_unique<PavementScan>());
  registry.add(std::make_unique<TopoHorizon>());
  registry.add(std::make_unique<FloraLocate>());
}

}  // namespace uiiicrde
