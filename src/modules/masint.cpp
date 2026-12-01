// UIIICRDE v4.1 — MASINT modules 11-19.
#include <algorithm>
#include <cmath>
#include <numeric>
#include <numbers>

#include "uiiicrde/core/dsp.hpp"
#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

constexpr double kPi = std::numbers::pi;

double db(double ratio) { return 20.0 * std::log10(std::max(ratio, 1e-9)); }

struct LoadedClip {
  dsp::WavClip clip;
  const EvidenceRef* evidence = nullptr;
};

std::vector<LoadedClip> load_clips(const ModuleContext& context, std::size_t max_frames) {
  std::vector<LoadedClip> clips;
  for (const EvidenceRef* evidence : audio_evidence(context)) {
    dsp::WavClip clip = dsp::decode_wav(evidence->blob_path, max_frames);
    if (!clip.ok) continue;
    clips.push_back(LoadedClip{std::move(clip), evidence});
  }
  return clips;
}

imaging::GrayImage median_residual(const imaging::GrayImage& image) {
  imaging::GrayImage residual;
  if (!image.valid()) return residual;
  residual.width = image.width;
  residual.height = image.height;
  residual.pixels.assign(image.pixels.size(), 0);
  std::array<std::uint8_t, 9> window{};
  for (int y = 1; y + 1 < image.height; ++y) {
    for (int x = 1; x + 1 < image.width; ++x) {
      std::size_t index = 0;
      for (int dy = -1; dy <= 1; ++dy) {
        for (int dx = -1; dx <= 1; ++dx) {
          window[index++] = image.at(x + dx, y + dy);
        }
      }
      std::array<std::uint8_t, 9> sorted = window;
      std::sort(sorted.begin(), sorted.end());
      const int median = sorted[4];
      const int value = static_cast<int>(image.at(x, y)) - median + 128;
      residual.pixels[static_cast<std::size_t>(y) * image.width + x] =
          static_cast<std::uint8_t>(std::clamp(value, 0, 255));
    }
  }
  return residual;
}

double normalized_cross_correlation(const imaging::GrayImage& left,
                                    const imaging::GrayImage& right) {
  if (!left.valid() || !right.valid()) return 0.0;
  const int width = std::min(left.width, right.width);
  const int height = std::min(left.height, right.height);
  if (width < 2 || height < 2) return 0.0;
  double mean_left = 0.0;
  double mean_right = 0.0;
  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < width; ++x) {
      mean_left += left.at(x, y);
      mean_right += right.at(x, y);
    }
  }
  const double count = static_cast<double>(width) * static_cast<double>(height);
  mean_left /= count;
  mean_right /= count;
  double numerator = 0.0, denominator_left = 0.0, denominator_right = 0.0;
  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < width; ++x) {
      const double l = static_cast<double>(left.at(x, y)) - mean_left;
      const double r = static_cast<double>(right.at(x, y)) - mean_right;
      numerator += l * r;
      denominator_left += l * l;
      denominator_right += r * r;
    }
  }
  if (denominator_left <= 0.0 || denominator_right <= 0.0) return 0.0;
  return numerator / std::sqrt(denominator_left * denominator_right);
}

class GridHum final : public ModuleBase {
 public:
  GridHum()
      : ModuleBase(11, "GridHum", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Electrical network frequency (ENF) peak tracking",
                   "PCM decode + FFT around 50/60 Hz with harmonic corroboration", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 60ull);
    if (clips.empty()) return no_evidence();
    for (const LoadedClip& loaded : clips) {
      const dsp::EnfResult fifty = dsp::analyze_enf(loaded.clip.mono, loaded.clip.sample_rate, 50.0);
      const dsp::EnfResult sixty = dsp::analyze_enf(loaded.clip.mono, loaded.clip.sample_rate, 60.0);
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["sample_rate"] = loaded.clip.sample_rate;
      data["channels"] = loaded.clip.channels;
      data["duration_seconds"] =
          static_cast<double>(loaded.clip.frame_count) / static_cast<double>(loaded.clip.sample_rate);
      data["enf_50hz"] = Json::object();
      data["enf_50hz"]["peak_hz"] = fifty.peak_hz;
      data["enf_50hz"]["snr_db"] = fifty.snr_db;
      data["enf_50hz"]["band_energy_ratio"] = fifty.band_energy_ratio;
      data["enf_50hz"]["detected"] = fifty.found;
      data["enf_60hz"] = Json::object();
      data["enf_60hz"]["peak_hz"] = sixty.peak_hz;
      data["enf_60hz"]["snr_db"] = sixty.snr_db;
      data["enf_60hz"]["band_energy_ratio"] = sixty.band_energy_ratio;
      data["enf_60hz"]["detected"] = sixty.found;
      result.findings.push_back(direct(
          "enf.measurement", "ENF spectral measurement",
          "50 Hz SNR " + std::to_string(fifty.snr_db) + " dB / 60 Hz SNR " +
              std::to_string(sixty.snr_db) + " dB",
          data));
      const dsp::EnfResult& best = fifty.snr_db >= sixty.snr_db ? fifty : sixty;
      if (best.found) {
        Json best_data = Json::object();
        best_data["peak_hz"] = best.peak_hz;
        best_data["snr_db"] = best.snr_db;
        best_data["harmonic_ratio"] = best.harmonic_ratio;
        best_data["nominal_hz"] = best.nominal_hz;
        result.findings.push_back(hypothesis(
            "enf.region", "Electrical grid region hypothesis",
            best.nominal_hz == 50.0 ? "50 Hz grid region (Europe/Africa/Asia)"
                                    : "60 Hz grid region (Americas/parts of Asia)",
            best_data, 0.55));
      } else {
        result.findings.push_back(hypothesis(
            "enf.region", "ENF region hypothesis unavailable",
            "no stable 50/60 Hz component above the detection floor", data, 0.1));
      }
    }
    result.success = true;
    return result;
  }
};

class VocalPrism final : public ModuleBase {
 public:
  VocalPrism()
      : ModuleBase(12, "VocalPrism", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Four-band vocal stem separation",
                   "RBJ biquad bandpass filterbank + stem WAV export", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 90ull);
    if (clips.empty()) return no_evidence();
    struct Band {
      const char* name;
      double low_hz;
      double high_hz;
    };
    static constexpr Band kBands[4] = {{"sub_bass", 20.0, 120.0},
                                       {"formant", 300.0, 3400.0},
                                       {"presence", 3400.0, 6000.0},
                                       {"air", 6000.0, 12000.0}};
    for (const LoadedClip& loaded : clips) {
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["sample_rate"] = loaded.clip.sample_rate;
      data["bands"] = Json::object();
      for (const Band& band : kBands) {
        const std::vector<float> stem =
            dsp::bandpass(loaded.clip.mono, loaded.clip.sample_rate, band.low_hz, band.high_hz);
        const double level = band.high_hz >= 12000.0
                                 ? db(dsp::rms(stem) * 2.0)
                                 : db(dsp::rms(stem) * 1.5);
        Json band_json = Json::object();
        band_json["low_hz"] = band.low_hz;
        band_json["high_hz"] = band.high_hz;
        band_json["rms_db"] = level;
        band_json["zero_crossing_rate"] = dsp::zero_crossing_rate(stem);
        band_json["samples"] = static_cast<std::int64_t>(stem.size());
        data["bands"][band.name] = band_json;
        if (!context.workspace.empty() && !stem.empty()) {
          std::string error;
          const std::filesystem::path directory = context.workspace / "vocalprism";
          if (paths::ensure_directory(directory, &error)) {
            const std::string name =
                std::string("stem_") + band.name + "_" + loaded.evidence->sha256.substr(0, 12) + ".wav";
            const std::filesystem::path destination = directory / name;
            if (dsp::write_wav_mono(destination, stem, loaded.clip.sample_rate)) {
              band_json["stem_path"] = destination.generic_string();
            }
          }
        }
      }
      result.findings.push_back(direct("vocal.band_energy", "Band-limited stem energy", "4 bands",
                                       data));
    }
    result.success = true;
    return result;
  }
};

class VoiceUnmask final : public ModuleBase {
 public:
  VoiceUnmask()
      : ModuleBase(13, "VoiceUnmask", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Pitch-shift and formant anomaly diagnostics",
                   "frame-wise tonal tracking + jitter/noise statistics", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 60ull);
    if (clips.empty()) return no_evidence();
    for (const LoadedClip& loaded : clips) {
      const auto sweeps = dsp::track_tonal_sweeps(loaded.clip.mono, loaded.clip.sample_rate, 80.0,
                                                  400.0, 2048);
      std::vector<double> pitches;
      for (const dsp::TonalSweep& sweep : sweeps) {
        pitches.push_back(sweep.start_hz);
        pitches.push_back(sweep.end_hz);
      }
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["tracked_segments"] = static_cast<std::int64_t>(sweeps.size());
      double jitter = 0.0;
      if (pitches.size() >= 2) {
        for (std::size_t i = 1; i < pitches.size(); ++i) {
          jitter += std::fabs(pitches[i] - pitches[i - 1]);
        }
        jitter /= static_cast<double>(pitches.size() - 1);
      }
      const double mean_pitch =
          pitches.empty()
              ? 0.0
              : std::accumulate(pitches.begin(), pitches.end(), 0.0) /
                    static_cast<double>(pitches.size());
      const double relative_jitter = mean_pitch > 0.0 ? jitter / mean_pitch : 0.0;
      data["mean_f0_hz"] = mean_pitch;
      data["absolute_jitter_hz"] = jitter;
      data["relative_jitter"] = relative_jitter;
      result.findings.push_back(direct(
          "voice.pitch_statistics", "Pitch and jitter statistics",
          "mean f0 " + std::to_string(mean_pitch) + " Hz, jitter " +
              std::to_string(relative_jitter * 100.0) + "%",
          data));
      if (!pitches.empty()) {
        const double anomaly = std::min(1.0, relative_jitter * 4.0);
        result.findings.push_back(hypothesis(
            "voice.synthetic_anomaly", "Pitch-manipulation anomaly score",
            std::to_string(anomaly), data, std::max(0.15, anomaly)));
      }
    }
    result.success = true;
    return result;
  }
};

class ReverbGeometry final : public ModuleBase {
 public:
  ReverbGeometry()
      : ModuleBase(14, "ReverbGeometry", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Room decay time and volume bounds",
                   "Schroeder backward integration (T30) + Sabine volume estimate", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 60ull);
    if (clips.empty()) return no_evidence();
    for (const LoadedClip& loaded : clips) {
      const dsp::Rt60Result rt60 = dsp::estimate_rt60(loaded.clip.mono, loaded.clip.sample_rate);
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["measured"] = rt60.measured;
      data["rt60_seconds"] = rt60.rt60_seconds;
      data["decay_slope_db_per_s"] = rt60.decay_slope_db_per_s;
      data["estimated_volume_m3"] = rt60.estimated_room_volume_m3;
      result.findings.push_back(direct(
          "reverb.rt60", "RT60 decay estimate",
          rt60.measured ? std::to_string(rt60.rt60_seconds) + " s" : "not measurable", data));
      if (rt60.measured) {
        result.findings.push_back(hypothesis(
            "reverb.room_volume", "Room volume hypothesis",
            std::to_string(rt60.estimated_room_volume_m3) + " m3 (Sabine, 0.2 mean absorption)",
            data, 0.45));
      } else {
        result.findings.push_back(hypothesis(
            "reverb.room_volume", "Room volume unavailable",
            "impulse response too short or too noisy for a -5..-35 dB slope", data, 0.1));
      }
    }
    result.success = true;
    return result;
  }
};

class SiliconTrace final : public ModuleBase {
 public:
  SiliconTrace()
      : ModuleBase(15, "SiliconTrace", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Sensor noise residual correlation (PRNU proxy)",
                   "3x3 median residual + normalized cross-correlation", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto images = image_evidence(context);
    if (images.size() < 2) return no_evidence();
    std::vector<std::pair<const EvidenceRef*, imaging::GrayImage>> residuals;
    for (std::size_t i = 0; i < std::min<std::size_t>(images.size(), 8); ++i) {
      const auto image = load_gray(context, *images[i]);
      if (!image.has_value()) continue;
      residuals.emplace_back(images[i], median_residual(*image));
    }
    if (residuals.size() < 2) return no_evidence();
    double best = -1.0;
    std::size_t best_left = 0;
    std::size_t best_right = 1;
    for (std::size_t i = 0; i < residuals.size(); ++i) {
      for (std::size_t j = i + 1; j < residuals.size(); ++j) {
        const double ncc = normalized_cross_correlation(residuals[i].second, residuals[j].second);
        if (ncc > best) {
          best = ncc;
          best_left = i;
          best_right = j;
        }
      }
    }
    Json data = Json::object();
    data["pair_left"] = residuals[best_left].first->sha256;
    data["pair_right"] = residuals[best_right].first->sha256;
    data["residual_ncc"] = best;
    data["compared_images"] = static_cast<std::int64_t>(residuals.size());
    result.findings.push_back(direct(
        "silicon.residual_correlation", "Noise residual cross-correlation",
        std::to_string(best), data));
    result.findings.push_back(hypothesis(
        "silicon.common_camera", "Common sensor hypothesis",
        best >= 0.35 ? "residuals consistent with a shared camera pipeline"
                     : "no shared sensor evidence above threshold",
        data, best >= 0.35 ? std::min(0.85, 0.4 + best) : 0.2));
    result.success = true;
    return result;
  }
};

class SirenChime final : public ModuleBase {
 public:
  SirenChime()
      : ModuleBase(16, "SirenChime", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Emergency siren tonal profile",
                   "FFT tonal sweep extraction and sweep-shape classification", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 30ull);
    if (clips.empty()) return no_evidence();
    for (const LoadedClip& loaded : clips) {
      const auto sweeps =
          dsp::track_tonal_sweeps(loaded.clip.mono, loaded.clip.sample_rate, 300.0, 4000.0, 2048);
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["sweep_count"] = static_cast<std::int64_t>(sweeps.size());
      Json sweep_json = Json::array();
      std::vector<double> deltas;
      for (const dsp::TonalSweep& sweep : sweeps) {
        Json item = Json::object();
        item["start_hz"] = sweep.start_hz;
        item["end_hz"] = sweep.end_hz;
        item["duration_s"] = sweep.duration_seconds;
        sweep_json.push_back(item);
        deltas.push_back(sweep.end_hz - sweep.start_hz);
      }
      data["sweeps"] = sweep_json;
      result.findings.push_back(direct(
          "siren.tonal_profile", "Tonal sweep inventory",
          std::to_string(sweeps.size()) + " tonal segments", data));
      if (!deltas.empty()) {
        const std::size_t rising =
            static_cast<std::size_t>(std::count_if(deltas.begin(), deltas.end(),
                                                   [](double delta) { return delta > 20.0; }));
        const std::size_t falling =
            static_cast<std::size_t>(std::count_if(deltas.begin(), deltas.end(),
                                                   [](double delta) { return delta < -20.0; }));
        std::string profile = "indeterminate";
        if (rising > 0 && falling == 0) profile = "European Hi-Lo two-tone"; 
        else if (falling > 0 && rising == 0) profile = "US yelp/wail descending sweep";
        else if (rising > 0 && falling > 0) profile = "mixed two-tone pattern";
        result.findings.push_back(hypothesis("siren.region_profile", "Siren profile hypothesis",
                                             profile, data, 0.5));
      }
    }
    result.success = true;
    return result;
  }
};

class KeystrokeAcoustics final : public ModuleBase {
 public:
  KeystrokeAcoustics()
      : ModuleBase(17, "KeystrokeAcoustics", ModuleCategory::Masint, ModuleStatus::LockedHttp423,
                   "Acoustic keystroke inference (restricted)", "HARD-LOCKED AT GOVERNANCE BOUNDARY",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    (void)context;
    return ModuleResult::locked(id(), std::string(name()));
  }
};

class DopplerSpeed final : public ModuleBase {
 public:
  DopplerSpeed()
      : ModuleBase(18, "DopplerSpeed", ModuleCategory::Masint, ModuleStatus::Functional,
                   "Acoustic Doppler velocity solver",
                   "v = c(f_approach - f_recede)/(f_approach + f_recede)", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    double approach = param_double(context, "f_approach_hz", -1.0);
    double recede = param_double(context, "f_recede_hz", -1.0);
    const double speed_of_sound = param_double(context, "speed_of_sound_ms", 343.0);
    std::string source_kind = "declared peaks";
    if (approach <= 0.0 || recede <= 0.0) {
      const auto clips = load_clips(context, 48000ull * 30ull);
      if (clips.empty()) {
        return bad_parameters("f_approach_hz and f_recede_hz are required (or supply a WAV clip)");
      }
      const auto sweeps =
          dsp::track_tonal_sweeps(clips.front().clip.mono, clips.front().clip.sample_rate, 200.0,
                                  6000.0, 4096);
      if (sweeps.empty()) {
        return bad_parameters("no tonal sweeps could be tracked in the supplied clip");
      }
      approach = sweeps.front().start_hz;
      recede = sweeps.front().end_hz;
      if (approach < recede) std::swap(approach, recede);
      source_kind = "tracked tonal sweep";
    }
    const double velocity = dsp::doppler_velocity_ms(approach, recede, speed_of_sound);
    Json data = Json::object();
    data["f_approach_hz"] = approach;
    data["f_recede_hz"] = recede;
    data["speed_of_sound_ms"] = speed_of_sound;
    data["velocity_ms"] = velocity;
    data["velocity_kmh"] = velocity * 3.6;
    data["source"] = source_kind;
    result.findings.push_back(direct(
        "doppler.velocity", "Doppler-derived radial velocity",
        std::to_string(velocity) + " m/s (" + std::to_string(velocity * 3.6) + " km/h)", data));
    if (std::fabs(velocity) > 45.0) {
      result.findings.push_back(hypothesis(
          "doppler.plausibility", "Velocity plausibility",
          "speed exceeds typical urban road limits; revisit peak pairing", data, 0.55));
    }
    result.success = true;
    return result;
  }
};

class BioAcoustix final : public ModuleBase {
 public:
  BioAcoustix()
      : ModuleBase(19, "BioAcoustix", ModuleCategory::Masint, ModuleStatus::Partial,
                   "Bioacoustic onset events in the 2-10 kHz band",
                   "band energy + envelope onset segmentation", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto clips = load_clips(context, 48000ull * 60ull);
    if (clips.empty()) return no_evidence();
    for (const LoadedClip& loaded : clips) {
      const std::vector<float> band =
          dsp::bandpass(loaded.clip.mono, loaded.clip.sample_rate, 2000.0, 10000.0);
      const std::size_t window = std::max<std::size_t>(64, static_cast<std::size_t>(loaded.clip.sample_rate) / 100);
      std::vector<double> envelope;
      for (std::size_t i = 0; i + window <= band.size(); i += window) {
        double sum = 0.0;
        for (std::size_t j = 0; j < window; ++j) sum += std::fabs(band[i + j]);
        envelope.push_back(sum / static_cast<double>(window));
      }
      double mean = 0.0;
      for (const double value : envelope) mean += value;
      mean = envelope.empty() ? 0.0 : mean / static_cast<double>(envelope.size());
      std::size_t onsets = 0;
      for (std::size_t i = 1; i < envelope.size(); ++i) {
        if (envelope[i] > mean * 2.5 && envelope[i] > envelope[i - 1] * 1.8) ++onsets;
      }
      const double band_ratio =
          dsp::rms(loaded.clip.mono) > 0.0 ? dsp::rms(band) / dsp::rms(loaded.clip.mono) : 0.0;
      Json data = Json::object();
      data["evidence_sha256"] = loaded.evidence->sha256;
      data["onset_events"] = static_cast<std::int64_t>(onsets);
      data["band_rms_ratio"] = band_ratio;
      data["mean_envelope"] = mean;
      data["window_seconds"] =
          static_cast<double>(window) / static_cast<double>(loaded.clip.sample_rate);
      result.findings.push_back(direct(
          "bioacoustic.onsets", "2-10 kHz onset event count",
          std::to_string(onsets) + " events", data));
      if (onsets > 0) {
        result.findings.push_back(hypothesis(
            "bioacoustic.source", "Bioacoustic source hypothesis",
            onsets > 20 ? "dense avian/insect chorus" : "sparse biological or mechanical transients",
            data, 0.35));
      }
    }
    result.success = true;
    return result;
  }
};

}  // namespace

void register_masint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<GridHum>());
  registry.add(std::make_unique<VocalPrism>());
  registry.add(std::make_unique<VoiceUnmask>());
  registry.add(std::make_unique<ReverbGeometry>());
  registry.add(std::make_unique<SiliconTrace>());
  registry.add(std::make_unique<SirenChime>());
  registry.add(std::make_unique<KeystrokeAcoustics>());
  registry.add(std::make_unique<DopplerSpeed>());
  registry.add(std::make_unique<BioAcoustix>());
}

}  // namespace uiiicrde
