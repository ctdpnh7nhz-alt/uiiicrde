#include "uiiicrde/core/solar.hpp"

#include <algorithm>
#include <cmath>
#include <numbers>

namespace uiiicrde {
namespace {

constexpr double kPi = std::numbers::pi;
constexpr double kDeg = 180.0 / kPi;

}  // namespace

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
  position.declination_deg = std::asin(std::sin(obliquity / kDeg) * std::sin(mean_longitude / kDeg)) * kDeg;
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
      std::asin(std::sin(lat) * std::sin(decl) + std::cos(lat) * std::cos(decl) * std::cos(ha)) * kDeg;
  double azimuth = std::atan2(std::sin(ha), std::cos(ha) * std::sin(lat) - std::tan(decl) * std::cos(lat)) *
                       kDeg + 180.0;
  while (azimuth < 0.0) azimuth += 360.0;
  while (azimuth >= 360.0) azimuth -= 360.0;
  position.azimuth_deg = azimuth;
  double equation = 4.0 * (q - right_ascension);
  while (equation > 20.0) equation -= 1440.0;
  while (equation < -20.0) equation += 1440.0;
  position.equation_of_time_min = equation;
  return position;
}

double solar_shadow_ratio(double elevation_deg) {
  if (elevation_deg <= 0.5) return 0.0;  // sun on or below the horizon: no cast shadow
  return 1.0 / std::tan(elevation_deg / kDeg);
}

std::string solar_daylight_phase(double elevation_deg) {
  if (elevation_deg >= 6.0) return "daylight";
  if (elevation_deg >= 0.0) return "civil twilight (golden hour)";
  if (elevation_deg >= -6.0) return "civil twilight";
  if (elevation_deg >= -12.0) return "nautical twilight";
  if (elevation_deg >= -18.0) return "astronomical twilight";
  return "night (sun 18 deg or more below the horizon)";
}

SolarLatitudeBand solar_latitude_candidates(double elevation_deg, std::int64_t unix_millis) {
  SolarLatitudeBand band;
  if (elevation_deg < -1.0 || elevation_deg > 90.0) return band;
  const SolarPosition position = solar_position(0.0, 0.0, unix_millis);
  band.declination_deg = position.declination_deg;
  // The highest the sun can stand at latitude L on this date is 90 - |L - dec|
  // at local noon. Reaching the observed elevation therefore requires
  // |L - dec| <= 90 - elevation: one continuous band around the subsolar point.
  const double half_width = 90.0 - elevation_deg;
  if (half_width < 0.0) return band;
  band.northern_deg = std::clamp(band.declination_deg + half_width, -90.0, 90.0);
  band.southern_deg = std::clamp(band.declination_deg - half_width, -90.0, 90.0);
  band.valid = true;
  return band;
}

}  // namespace uiiicrde
