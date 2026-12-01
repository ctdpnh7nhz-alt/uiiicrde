// UIIICRDE v4.3 — NOAA solar position, shared by the GEOINT and imagery
// modules. One implementation, used by both, so a shadow measurement and a
// scene-light reconstruction can never disagree about where the sun was.
#pragma once

#include <cstdint>
#include <string>

namespace uiiicrde {

struct SolarPosition {
  double declination_deg = 0.0;
  double elevation_deg = 0.0;
  double azimuth_deg = 0.0;  // clockwise from true north
  double equation_of_time_min = 0.0;
};

SolarPosition solar_position(double latitude_deg, double longitude_deg,
                             std::int64_t unix_millis);

// Length of a shadow cast by a unit-height object, in the same unit.
double solar_shadow_ratio(double elevation_deg);

// Civil / nautical / astronomical twilight and daylight, as a stable label.
std::string solar_daylight_phase(double elevation_deg);

// Latitude bands where the sun could stand at `elevation_deg` on the given day
// and UTC instant, for the two hemispheres. This is the chronolocation inverse:
// elevation is observable from a shadow, date is usually known from metadata.
struct SolarLatitudeBand {
  bool valid = false;
  double southern_deg = 0.0;
  double northern_deg = 0.0;
  double declination_deg = 0.0;
};
SolarLatitudeBand solar_latitude_candidates(double elevation_deg, std::int64_t unix_millis);

}  // namespace uiiicrde
