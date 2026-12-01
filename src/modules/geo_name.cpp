// UIIICRDE v4.3 — modules 76-77: place and name forgery.
//
//   76 GeoTrack  — reads GPX/KML tracks and answers: how far, how fast, where,
//                  and is any leg physically impossible?
//   77 NameGuard — decodes punycode domains, converts look-alike Cyrillic and
//                  Greek letters to Latin, and reports homograph risk.
//
// Both are offline. Neither resolves a person.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <map>
#include <numbers>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

constexpr double kPi = std::numbers::pi;
constexpr double kEarthRadiusKm = 6371.0088;

double haversine_km(double lat1, double lon1, double lat2, double lon2) {
  const double phi1 = lat1 * kPi / 180.0;
  const double phi2 = lat2 * kPi / 180.0;
  const double dphi = (lat2 - lat1) * kPi / 180.0;
  const double dlambda = (lon2 - lon1) * kPi / 180.0;
  const double a = std::sin(dphi / 2.0) * std::sin(dphi / 2.0) +
                   std::cos(phi1) * std::cos(phi2) * std::sin(dlambda / 2.0) *
                       std::sin(dlambda / 2.0);
  return 2.0 * kEarthRadiusKm * std::asin(std::min(1.0, std::sqrt(a)));
}

struct TrackPoint {
  double lat = 0.0;
  double lon = 0.0;
  std::optional<std::int64_t> millis;
};

std::optional<double> attribute_double(std::string_view tag, std::string_view name) {
  const std::string needle = std::string(name) + "=\"";
  const std::size_t position = tag.find(needle);
  if (position == std::string_view::npos) return std::nullopt;
  const std::size_t start = position + needle.size();
  const std::size_t end = tag.find('"', start);
  if (end == std::string_view::npos) return std::nullopt;
  return parse_double(tag.substr(start, end - start));
}

std::vector<TrackPoint> parse_gpx(std::string_view text) {
  std::vector<TrackPoint> points;
  std::size_t position = 0;
  while (points.size() < 50000) {
    const std::size_t marker = text.find("<trkpt", position);
    const std::size_t waypoint = text.find("<wpt", position);
    std::size_t start = marker;
    if (start == std::string_view::npos || (waypoint != std::string_view::npos && waypoint < start)) {
      start = waypoint;
    }
    if (start == std::string_view::npos) break;
    const std::size_t tag_end = text.find('>', start);
    if (tag_end == std::string_view::npos) break;
    const std::string_view tag = text.substr(start, tag_end - start);
    const auto lat = attribute_double(tag, "lat");
    const auto lon = attribute_double(tag, "lon");
    position = tag_end + 1;
    if (!lat.has_value() || !lon.has_value()) continue;
    TrackPoint point;
    point.lat = *lat;
    point.lon = *lon;
    const std::size_t time_close = text.find("</time>", position);
    const std::size_t time_open = text.find("<time>", position);
    if (time_open != std::string_view::npos && time_close != std::string_view::npos &&
        time_open < time_close && time_close - time_open < 64) {
      const std::string raw(text.substr(time_open + 6, time_close - time_open - 6));
      point.millis = parse_iso8601_millis(raw);
    }
    points.push_back(point);
  }
  return points;
}

std::vector<TrackPoint> parse_kml(std::string_view text) {
  std::vector<TrackPoint> points;
  std::size_t position = 0;
  while (points.size() < 50000) {
    const std::size_t open = text.find("<coordinates>", position);
    if (open == std::string_view::npos) break;
    const std::size_t close = text.find("</coordinates>", open);
    if (close == std::string_view::npos) break;
    const std::string block(text.substr(open + 13, close - open - 13));
    for (const std::string& tuple : split(block, ' ')) {
      const std::vector<std::string> parts = split(tuple, ',');
      if (parts.size() < 2) continue;
      const auto lon = parse_double(parts[0]);
      const auto lat = parse_double(parts[1]);
      if (!lon.has_value() || !lat.has_value()) continue;
      TrackPoint point;
      point.lat = *lat;
      point.lon = *lon;
      points.push_back(point);
      if (points.size() >= 50000) break;
    }
    position = close + 14;
  }
  return points;
}

class GeoTrack final : public ModuleBase {
 public:
  GeoTrack()
      : ModuleBase(76, "GeoTrack", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Summarises a GPX/KML track: extent, distance, duration, speed and impossible legs",
                   "Namespace-agnostic trkpt/wpt/coordinates parse + haversine + time-delta speed check",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      // .gpx and .kml are sniffed as application/octet-stream often enough that
      // relying on media type would silently skip the file.
      const auto bytes = read_bytes(context, *evidence, 16u << 20);
      if (!bytes.has_value() || bytes->size() < 32) continue;
      const std::string text(bytes->begin(), bytes->end());
      if (text.find("<trkpt") == std::string::npos && text.find("<wpt") == std::string::npos &&
          text.find("<coordinates>") == std::string::npos) {
        continue;
      }
      std::vector<TrackPoint> points = parse_gpx(text);
      std::string format = "gpx";
      if (points.size() < 2) {
        points = parse_kml(text);
        format = "kml";
      }
      if (points.size() < 2) continue;
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);

      double min_lat = points.front().lat;
      double max_lat = points.front().lat;
      double min_lon = points.front().lon;
      double max_lon = points.front().lon;
      double distance = 0.0;
      double fastest_kmh = 0.0;
      std::size_t timed_legs = 0;
      std::size_t impossible = 0;
      for (std::size_t index = 0; index < points.size(); ++index) {
        min_lat = std::min(min_lat, points[index].lat);
        max_lat = std::max(max_lat, points[index].lat);
        min_lon = std::min(min_lon, points[index].lon);
        max_lon = std::max(max_lon, points[index].lon);
        if (index == 0) continue;
        const double leg = haversine_km(points[index - 1].lat, points[index - 1].lon,
                                        points[index].lat, points[index].lon);
        distance += leg;
        if (points[index - 1].millis.has_value() && points[index].millis.has_value()) {
          const double seconds =
              static_cast<double>(*points[index].millis - *points[index - 1].millis) / 1000.0;
          if (seconds > 0.0) {
            const double kmh = (leg / seconds) * 3600.0;
            fastest_kmh = std::max(fastest_kmh, kmh);
            ++timed_legs;
            if (kmh > 900.0) ++impossible;
          }
        }
      }
      std::optional<double> hours;
      if (points.front().millis.has_value() && points.back().millis.has_value()) {
        const double seconds = static_cast<double>(*points.back().millis - *points.front().millis) / 1000.0;
        if (seconds > 0.0) hours = seconds / 3600.0;
      }

      Json data = Json::object();
      data["format"] = format;
      data["points"] = static_cast<std::int64_t>(points.size());
      data["bbox"] = Json::array();
      data["bbox"].push_back(min_lat);
      data["bbox"].push_back(min_lon);
      data["bbox"].push_back(max_lat);
      data["bbox"].push_back(max_lon);
      data["distance_km"] = distance;
      data["duration_hours"] = hours.has_value() ? Json(*hours) : Json();
      data["fastest_kmh"] = fastest_kmh;
      data["avg_kmh"] = hours.has_value() && *hours > 0.0 ? Json(distance / *hours) : Json();
      data["tier_note"] = "Coordinates are self-declared by the file; corroborate with imagery.";
      result.findings.push_back(direct(
          "geo.track." + key, "Track summary",
          std::to_string(points.size()) + " points, " + std::to_string(static_cast<int>(distance)) +
              " km, max " + std::to_string(static_cast<int>(fastest_kmh)) + " km/h",
          data));

      Json bbox = Json::object();
      bbox["south"] = min_lat;
      bbox["west"] = min_lon;
      bbox["north"] = max_lat;
      bbox["east"] = max_lon;
      bbox["span_km"] = haversine_km(min_lat, min_lon, max_lat, max_lon);
      result.findings.push_back(direct("geo.bbox." + key, "Extent", "bounding box", bbox));

      if (impossible > 0) {
        Json anomaly = Json::object();
        anomaly["legs_over_900_kmh"] = static_cast<std::int64_t>(impossible);
        anomaly["timed_legs"] = static_cast<std::int64_t>(timed_legs);
        result.findings.push_back(hypothesis(
            "geo.anomaly." + key, "Physically impossible leg",
            std::to_string(impossible) + " leg(s) faster than 900 km/h", anomaly, 0.75));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ------------------------------------------------------------- punycode

std::optional<std::u32string> punycode_decode(std::string_view input) {
  std::u32string output;
  std::size_t position = 0;
  const std::size_t dash = input.rfind('-');
  if (dash != std::string_view::npos) {
    for (std::size_t index = 0; index < dash; ++index) {
      if (static_cast<unsigned char>(input[index]) >= 0x80) return std::nullopt;
      output.push_back(static_cast<char32_t>(input[index]));
    }
    position = dash + 1;
  }
  std::uint32_t n = 128;
  std::uint32_t i = 0;
  std::uint32_t bias = 72;
  while (position < input.size()) {
    const std::uint32_t old_i = i;
    std::uint32_t weight = 1;
    for (std::uint32_t k = 36;; k += 36) {
      if (position >= input.size()) return std::nullopt;
      const char character = input[position++];
      std::uint32_t digit = 0;
      if (character >= 'a' && character <= 'z') {
        digit = static_cast<std::uint32_t>(character - 'a');
      } else if (character >= 'A' && character <= 'Z') {
        digit = static_cast<std::uint32_t>(character - 'A');
      } else if (character >= '0' && character <= '9') {
        digit = 26u + static_cast<std::uint32_t>(character - '0');
      } else {
        return std::nullopt;
      }
      if (digit > (0x7FFFFFFFu - i) / weight) return std::nullopt;
      i += digit * weight;
      const std::uint32_t threshold = k <= bias ? 1u : (k >= bias + 26u ? 26u : k - bias);
      if (digit < threshold) break;
      weight *= 36u - threshold;
      if (weight > 0x7FFFFFFFu) return std::nullopt;
    }
    const std::uint32_t length = static_cast<std::uint32_t>(output.size()) + 1u;
    std::uint32_t delta = old_i == 0 ? i / 700u : i / 2u;
    delta += delta / length;
    std::uint32_t k = 0;
    while (delta > 455u) {
      delta /= 35u;
      k += 36u;
    }
    bias = k + (36u * delta) / (delta + 38u);
    n += i / length;
    i %= length;
    if (n > 0x10FFFFu) return std::nullopt;
    output.insert(output.begin() + static_cast<std::ptrdiff_t>(i), static_cast<char32_t>(n));
    ++i;
  }
  return output;
}

std::string utf8_from_u32(const std::u32string& text) {
  std::string out;
  for (const char32_t code : text) {
    if (code <= 0x7F) {
      out.push_back(static_cast<char>(code));
    } else if (code <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | (code >> 6)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else if (code <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | (code >> 12)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (code >> 18)));
      out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    }
  }
  return out;
}

std::string latin_skeleton(const std::u32string& text) {
  std::string out;
  for (const char32_t code : text) {
    char32_t mapped = code;
    switch (code) {
      // Cyrillic look-alikes.
      case 0x0430: mapped = U'a'; break;
      case 0x0435: mapped = U'e'; break;
      case 0x043E: mapped = U'o'; break;
      case 0x0440: mapped = U'p'; break;
      case 0x0441: mapped = U'c'; break;
      case 0x0445: mapped = U'x'; break;
      case 0x0443: mapped = U'y'; break;
      case 0x0456: mapped = U'i'; break;
      case 0x0455: mapped = U's'; break;
      case 0x0458: mapped = U'j'; break;
      case 0x04CF: mapped = U'l'; break;
      case 0x0501: mapped = U'd'; break;
      case 0x04BB: mapped = U'h'; break;
      // Greek look-alikes.
      case 0x03B1: mapped = U'a'; break;
      case 0x03BF: mapped = U'o'; break;
      case 0x03B9: mapped = U'i'; break;
      case 0x03BA: mapped = U'k'; break;
      case 0x03BD: mapped = U'v'; break;
      case 0x03C1: mapped = U'p'; break;
      case 0x03C4: mapped = U't'; break;
      case 0x03C5: mapped = U'u'; break;
      case 0x03C7: mapped = U'x'; break;
      case 0x03B5: mapped = U'e'; break;
      default: break;
    }
    if (mapped <= 0x7F) {
      out.push_back(static_cast<char>(mapped));
    } else {
      out.push_back('?');
    }
  }
  return out;
}

bool is_ascii_latin(const std::u32string& text) {
  for (const char32_t code : text) {
    if (code > 0x7F) return false;
  }
  return true;
}

const std::vector<std::string>& protected_brands() {
  static const std::vector<std::string> kBrands = {
      "google",  "apple",   "microsoft", "paypal",  "amazon",    "binance", "coinbase",
      "netflix", "github",  "dropbox",   "steam",   "instagram", "facebook", "whatsapp",
      "telegram", "metamask", "wallet",  "bank",    "outlook",   "office",  "icloud",
  };
  return kBrands;
}

// Domains in free text, including bare ones ("login at xn--80ak6aa92e.com").
std::vector<std::string> domains_in_text(std::string_view text) {
  std::vector<std::string> found;
  std::string token;
  const auto flush = [&]() {
    std::string value = token;
    token.clear();
    if (value.empty()) return;
    const std::size_t scheme = value.find("://");
    if (scheme != std::string::npos) value = value.substr(scheme + 3);
    const std::size_t slash = value.find('/');
    if (slash != std::string::npos) value = value.substr(0, slash);
    const std::size_t at = value.rfind('@');
    if (at != std::string::npos) value = value.substr(at + 1);
    while (!value.empty() && (value.back() == '.' || value.back() == ':')) value.pop_back();
    const std::size_t dot = value.rfind('.');
    if (dot == std::string::npos || dot + 2 > value.size()) return;
    const std::string suffix = to_lower(value.substr(dot + 1));
    if (suffix.size() < 2 || suffix.size() > 24) return;
    for (const char character : suffix) {
      if (!((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9'))) return;
    }
    found.push_back(to_lower(value));
  };
  for (const char character : text) {
    const bool separator = character == ' ' || character == '\n' || character == '\t' ||
                           character == '"' || character == '<' || character == '>' ||
                           character == '(' || character == ')' || character == ',' ||
                           character == ';' || character == '\'' || character == '`';
    if (separator) {
      flush();
    } else {
      token.push_back(character);
    }
    if (found.size() >= 64) break;
  }
  flush();
  std::sort(found.begin(), found.end());
  found.erase(std::unique(found.begin(), found.end()), found.end());
  return found;
}

std::size_t levenshtein(std::string_view left, std::string_view right) {
  std::vector<std::size_t> previous(right.size() + 1);
  std::vector<std::size_t> current(right.size() + 1);
  for (std::size_t index = 0; index <= right.size(); ++index) previous[index] = index;
  for (std::size_t row = 1; row <= left.size(); ++row) {
    current[0] = row;
    for (std::size_t column = 1; column <= right.size(); ++column) {
      const std::size_t cost = left[row - 1] == right[column - 1] ? 0 : 1;
      current[column] = std::min({previous[column] + 1, current[column - 1] + 1,
                                  previous[column - 1] + cost});
    }
    previous = current;
  }
  return previous[right.size()];
}

class NameGuard final : public ModuleBase {
 public:
  NameGuard()
      : ModuleBase(77, "NameGuard", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Decodes punycode domains and flags mixed-script homograph look-alikes",
                   "RFC 3492 punycode decode + Cyrillic/Greek confusable fold + brand proximity",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    std::size_t inspected = 0;
    std::size_t suspicious = 0;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      const auto bytes = read_bytes(context, *evidence, 4u << 20);
      if (!bytes.has_value() || bytes->empty()) continue;
      const std::string text(bytes->begin(), bytes->end());
      const std::vector<std::string> domains = domains_in_text(text);
      if (domains.empty()) continue;
      any = true;
      Json report = Json::array();
      for (const std::string& domain : domains) {
        ++inspected;
        const std::vector<std::string> labels = split(domain, '.');
        bool mixed = false;
        std::vector<std::string> decoded_labels;
        std::string skeleton;
        for (const std::string& label : labels) {
          if (label.rfind("xn--", 0) == 0) {
            const auto decoded = punycode_decode(label.substr(4));
            if (!decoded.has_value()) {
              decoded_labels.push_back(label + " (undecodable)");
              continue;
            }
            const std::string utf8 = utf8_from_u32(*decoded);
            decoded_labels.push_back(utf8);
            if (!is_ascii_latin(*decoded)) mixed = true;
            skeleton += latin_skeleton(*decoded);
          } else {
            bool non_ascii = false;
            for (const unsigned char character : label) {
              if (character >= 0x80) non_ascii = true;
            }
            if (non_ascii) mixed = true;
            decoded_labels.push_back(label);
            skeleton += label;
          }
          skeleton += ".";
        }
        if (!skeleton.empty() && skeleton.back() == '.') skeleton.pop_back();
        std::string brand_hit;
        std::size_t best = 99;
        const std::string base = split(skeleton, '.')[0];
        for (const std::string& brand : protected_brands()) {
          const std::size_t distance = levenshtein(base, brand);
          if (distance < best) {
            best = distance;
            brand_hit = brand;
          }
        }
        const bool looks_like_brand = best <= 1;
        if (mixed || looks_like_brand) {
          ++suspicious;
          Json item = Json::object();
          item["domain"] = domain;
          item["decoded"] = join(decoded_labels, ".");
          item["skeleton"] = skeleton;
          item["mixed_script"] = mixed;
          item["near_brand"] = looks_like_brand ? Json(brand_hit) : Json();
          item["edit_distance"] = static_cast<std::int64_t>(best);
          report.push_back(item);
          result.findings.push_back(hypothesis(
              "name.homograph." + evidence->sha256.substr(0, 8) + "." +
                  std::to_string(report.items().size()),
              "Possible homograph domain", domain + " → " + skeleton, item,
              mixed && looks_like_brand ? 0.8 : 0.55));
        }
      }
      if (!report.items().empty()) {
        Json data = Json::object();
        data["domains"] = report;
        data["inspected"] = static_cast<std::int64_t>(inspected);
        result.findings.push_back(direct("name.report." + evidence->sha256.substr(0, 8),
                                         "Internationalised domains decoded",
                                         std::to_string(report.items().size()) + " of " +
                                             std::to_string(domains.size()) + " flagged",
                                         data));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    result.meta["domains_inspected"] = static_cast<std::int64_t>(inspected);
    result.meta["flagged"] = static_cast<std::int64_t>(suspicious);
    return result;
  }
};

}  // namespace

void register_geo_name_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<GeoTrack>());
  registry.add(std::make_unique<NameGuard>());
}

}  // namespace uiiicrde
