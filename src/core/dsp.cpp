#include "uiiicrde/core/dsp.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <numbers>

namespace uiiicrde::dsp {
namespace {

constexpr double kPi = std::numbers::pi;

std::uint32_t load_le32(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint16_t load_le16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0]) | static_cast<std::uint16_t>(p[1] << 8);
}

float clamp_sample(double value) {
  if (value > 1.0) return 1.0f;
  if (value < -1.0) return -1.0f;
  return static_cast<float>(value);
}

void fft_in_place(std::vector<std::complex<float>>& data) {
  const std::size_t n = data.size();
  if (n < 2) return;
  for (std::size_t i = 1, j = 0; i < n; ++i) {
    std::size_t bit = n >> 1;
    for (; (j & bit) != 0; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) std::swap(data[i], data[j]);
  }
  for (std::size_t length = 2; length <= n; length <<= 1) {
    const double angle = -2.0 * kPi / static_cast<double>(length);
    const std::complex<float> step(static_cast<float>(std::cos(angle)),
                                   static_cast<float>(std::sin(angle)));
    for (std::size_t offset = 0; offset < n; offset += length) {
      std::complex<float> w(1.0f, 0.0f);
      for (std::size_t k = 0; k < length / 2; ++k) {
        const std::complex<float> even = data[offset + k];
        const std::complex<float> odd = data[offset + k + length / 2] * w;
        data[offset + k] = even + odd;
        data[offset + k + length / 2] = even - odd;
        w *= step;
      }
    }
  }
}

}  // namespace

std::size_t next_power_of_two(std::size_t value) {
  std::size_t result = 1;
  while (result < value) result <<= 1;
  return result;
}

WavClip decode_wav(const std::filesystem::path& path, std::size_t max_frames) {
  WavClip clip;
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    clip.error = "cannot open WAV file";
    return clip;
  }
  std::vector<std::uint8_t> header(12);
  input.read(reinterpret_cast<char*>(header.data()), 12);
  if (input.gcount() != 12 || std::memcmp(header.data(), "RIFF", 4) != 0 ||
      std::memcmp(header.data() + 8, "WAVE", 4) != 0) {
    clip.error = "not a RIFF/WAVE container";
    return clip;
  }

  std::uint16_t audio_format = 0;
  std::uint16_t channels = 0;
  std::uint32_t sample_rate = 0;
  std::uint16_t bits_per_sample = 0;
  std::vector<std::uint8_t> pcm;

  while (input) {
    std::uint8_t chunk_header[8];
    input.read(reinterpret_cast<char*>(chunk_header), 8);
    if (input.gcount() != 8) break;
    const std::uint32_t chunk_size = load_le32(chunk_header + 4);
    const std::string chunk_id(reinterpret_cast<char*>(chunk_header), 4);
    if (chunk_id == "fmt ") {
      std::vector<std::uint8_t> fmt(chunk_size);
      input.read(reinterpret_cast<char*>(fmt.data()), static_cast<std::streamsize>(chunk_size));
      if (fmt.size() < 16) {
        clip.error = "truncated fmt chunk";
        return clip;
      }
      audio_format = load_le16(fmt.data());
      channels = load_le16(fmt.data() + 2);
      sample_rate = load_le32(fmt.data() + 4);
      bits_per_sample = load_le16(fmt.data() + 14);
      if (audio_format == 0xFFFE && fmt.size() >= 26) {
        audio_format = load_le16(fmt.data() + 24);
      }
    } else if (chunk_id == "data") {
      std::size_t bytes_to_read = chunk_size;
      const std::size_t frame_bytes =
          std::max<std::size_t>(1, channels * static_cast<std::size_t>(bits_per_sample / 8));
      const std::size_t allowed = max_frames * frame_bytes;
      if (allowed != 0) bytes_to_read = std::min<std::size_t>(bytes_to_read, allowed);
      pcm.resize(bytes_to_read);
      input.read(reinterpret_cast<char*>(pcm.data()), static_cast<std::streamsize>(bytes_to_read));
      pcm.resize(static_cast<std::size_t>(input.gcount()));
      break;
    } else {
      input.seekg(static_cast<std::streamoff>(chunk_size), std::ios::cur);
    }
    if ((chunk_size & 1u) != 0) input.seekg(1, std::ios::cur);
  }

  if (channels == 0 || sample_rate == 0 || bits_per_sample == 0 || pcm.empty()) {
    clip.error = "missing fmt/data chunk";
    return clip;
  }
  const bool is_float = audio_format == 3;
  if (audio_format != 1 && audio_format != 3) {
    clip.error = "unsupported WAV codec (only PCM and IEEE float are supported)";
    return clip;
  }
  if (!is_float && bits_per_sample != 8 && bits_per_sample != 16 && bits_per_sample != 24 &&
      bits_per_sample != 32) {
    clip.error = "unsupported PCM bit depth";
    return clip;
  }
  if (is_float && bits_per_sample != 32) {
    clip.error = "unsupported float bit depth";
    return clip;
  }

  const std::size_t bytes_per_sample = bits_per_sample / 8;
  const std::size_t frame_bytes = bytes_per_sample * channels;
  const std::size_t frames = pcm.size() / frame_bytes;
  clip.mono.reserve(frames);
  for (std::size_t frame = 0; frame < frames; ++frame) {
    double accumulator = 0.0;
    for (std::size_t channel = 0; channel < channels; ++channel) {
      const std::uint8_t* sample = pcm.data() + frame * frame_bytes + channel * bytes_per_sample;
      double value = 0.0;
      if (is_float) {
        float raw = 0.0f;
        std::memcpy(&raw, sample, sizeof(float));
        value = raw;
      } else if (bits_per_sample == 8) {
        value = (static_cast<int>(sample[0]) - 128) / 128.0;
      } else if (bits_per_sample == 16) {
        value = static_cast<std::int16_t>(load_le16(sample)) / 32768.0;
      } else if (bits_per_sample == 24) {
        std::int32_t raw = static_cast<std::int32_t>(sample[0]) |
                           (static_cast<std::int32_t>(sample[1]) << 8) |
                           (static_cast<std::int32_t>(sample[2]) << 16);
        if ((raw & 0x800000) != 0) raw |= static_cast<std::int32_t>(0xFF000000);
        value = raw / 8388608.0;
      } else {
        std::int32_t raw = 0;
        std::memcpy(&raw, sample, sizeof(raw));
        value = raw / 2147483648.0;
      }
      accumulator += value;
    }
    clip.mono.push_back(clamp_sample(accumulator / static_cast<double>(channels)));
  }

  clip.ok = true;
  clip.sample_rate = static_cast<int>(sample_rate);
  clip.channels = channels;
  clip.bits_per_sample = bits_per_sample;
  clip.frame_count = clip.mono.size();
  return clip;
}

bool write_wav_mono(const std::filesystem::path& path, const std::vector<float>& samples,
                    int sample_rate) {
  if (sample_rate <= 0) return false;
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output) return false;
  const std::uint32_t data_bytes = static_cast<std::uint32_t>(samples.size() * 2);
  const auto put16 = [&](std::uint16_t v) {
    output.put(static_cast<char>(v & 0xff));
    output.put(static_cast<char>((v >> 8) & 0xff));
  };
  const auto put32 = [&](std::uint32_t v) {
    output.put(static_cast<char>(v & 0xff));
    output.put(static_cast<char>((v >> 8) & 0xff));
    output.put(static_cast<char>((v >> 16) & 0xff));
    output.put(static_cast<char>((v >> 24) & 0xff));
  };
  output.write("RIFF", 4);
  put32(36 + data_bytes);
  output.write("WAVEfmt ", 8);
  put32(16);
  put16(1);
  put16(1);
  put32(static_cast<std::uint32_t>(sample_rate));
  put32(static_cast<std::uint32_t>(sample_rate * 2));
  put16(2);
  put16(16);
  output.write("data", 4);
  put32(data_bytes);
  for (const float sample : samples) {
    const double clamped = std::clamp(static_cast<double>(sample), -1.0, 1.0);
    put16(static_cast<std::uint16_t>(static_cast<std::int16_t>(clamped * 32767.0)));
  }
  return static_cast<bool>(output);
}

std::vector<float> make_window(Window window, std::size_t length) {
  std::vector<float> values(length, 1.0f);
  if (length < 2) return values;
  for (std::size_t i = 0; i < length; ++i) {
    const double x = 2.0 * kPi * static_cast<double>(i) / static_cast<double>(length - 1);
    switch (window) {
      case Window::Rectangular:
        values[i] = 1.0f;
        break;
      case Window::Hann:
        values[i] = static_cast<float>(0.5 * (1.0 - std::cos(x)));
        break;
      case Window::Hamming:
        values[i] = static_cast<float>(0.54 - 0.46 * std::cos(x));
        break;
      case Window::Blackman:
        values[i] = static_cast<float>(0.42 - 0.5 * std::cos(x) + 0.08 * std::cos(2.0 * x));
        break;
    }
  }
  return values;
}

std::vector<std::complex<float>> fft(std::vector<std::complex<float>> input) {
  const std::size_t target = next_power_of_two(std::max<std::size_t>(input.size(), 2));
  input.resize(target);
  fft_in_place(input);
  return input;
}

std::vector<float> magnitude_spectrum(const std::vector<float>& samples, int sample_rate,
                                      std::size_t fft_size, std::size_t hop, Window window) {
  std::size_t size = next_power_of_two(std::max<std::size_t>(fft_size, 2));
  if (samples.size() < size) size = next_power_of_two(std::max<std::size_t>(samples.size(), 2));
  const std::size_t bins = size / 2 + 1;
  std::vector<double> accumulator(bins, 0.0);
  if (samples.empty() || sample_rate <= 0) return std::vector<float>(bins, 0.0f);

  const std::vector<float> weights = make_window(window, size);
  const std::size_t step = hop == 0 ? size / 2 : hop;
  std::size_t frames = 0;
  for (std::size_t offset = 0; offset + size <= samples.size(); offset += std::max<std::size_t>(1, step)) {
    std::vector<std::complex<float>> buffer(size);
    for (std::size_t i = 0; i < size; ++i) buffer[i] = samples[offset + i] * weights[i];
    fft_in_place(buffer);
    for (std::size_t bin = 0; bin < bins; ++bin) {
      accumulator[bin] += std::abs(buffer[bin]);
    }
    ++frames;
  }
  if (frames == 0) {
    std::vector<std::complex<float>> buffer(size);
    for (std::size_t i = 0; i < size; ++i) {
      buffer[i] = (i < samples.size() ? samples[i] : 0.0f) * weights[i];
    }
    fft_in_place(buffer);
    for (std::size_t bin = 0; bin < bins; ++bin) accumulator[bin] = std::abs(buffer[bin]);
    frames = 1;
  }
  std::vector<float> magnitudes(bins);
  for (std::size_t bin = 0; bin < bins; ++bin) {
    magnitudes[bin] = static_cast<float>(accumulator[bin] / static_cast<double>(frames));
  }
  return magnitudes;
}

std::vector<SpectralPeak> top_peaks(const std::vector<float>& magnitudes, double bin_hz,
                                    std::size_t max_peaks, double min_magnitude) {
  std::vector<SpectralPeak> peaks;
  if (magnitudes.size() < 3 || bin_hz <= 0.0) return peaks;
  for (std::size_t bin = 1; bin + 1 < magnitudes.size(); ++bin) {
    const double left = magnitudes[bin - 1];
    const double center = magnitudes[bin];
    const double right = magnitudes[bin + 1];
    if (center <= left || center <= right) continue;
    if (center < min_magnitude) continue;
    double offset = 0.0;
    const double denominator = left - 2.0 * center + right;
    if (std::fabs(denominator) > 1e-12) {
      offset = 0.5 * (left - right) / denominator;
      offset = std::clamp(offset, -1.0, 1.0);
    }
    SpectralPeak peak;
    peak.frequency_hz = (static_cast<double>(bin) + offset) * bin_hz;
    peak.magnitude = center;
    peak.prominence = center - 0.5 * (left + right);
    peaks.push_back(peak);
  }
  std::sort(peaks.begin(), peaks.end(),
            [](const SpectralPeak& a, const SpectralPeak& b) { return a.magnitude > b.magnitude; });
  if (peaks.size() > max_peaks) peaks.resize(max_peaks);
  return peaks;
}

EnfResult analyze_enf(const std::vector<float>& mono, int sample_rate, double nominal_hz,
                      double tolerance_hz) {
  EnfResult result;
  result.nominal_hz = nominal_hz;
  if (mono.empty() || sample_rate <= 0 || nominal_hz <= 0.0) return result;
  const std::size_t samples = std::min<std::size_t>(mono.size(), 48000ull * 60ull);
  const std::vector<float> slice(mono.begin(), mono.begin() + static_cast<std::ptrdiff_t>(samples));
  const std::size_t fft_size = next_power_of_two(static_cast<std::size_t>(sample_rate) * 2);
  const std::vector<float> magnitudes =
      magnitude_spectrum(slice, sample_rate, fft_size, fft_size / 2, Window::Hann);
  const double bin_hz = static_cast<double>(sample_rate) / static_cast<double>(fft_size);
  const std::size_t center_bin = static_cast<std::size_t>(std::llround(nominal_hz / bin_hz));
  const std::size_t width = static_cast<std::size_t>(std::ceil(tolerance_hz / bin_hz)) + 2;
  if (center_bin < width || center_bin + width >= magnitudes.size()) return result;

  std::size_t peak_bin = center_bin;
  for (std::size_t bin = center_bin - width; bin <= center_bin + width; ++bin) {
    if (magnitudes[bin] > magnitudes[peak_bin]) peak_bin = bin;
  }
  double interpolated = static_cast<double>(peak_bin);
  if (peak_bin > 0 && peak_bin + 1 < magnitudes.size()) {
    const double left = magnitudes[peak_bin - 1];
    const double center = magnitudes[peak_bin];
    const double right = magnitudes[peak_bin + 1];
    const double denominator = left - 2.0 * center + right;
    if (std::fabs(denominator) > 1e-12) {
      interpolated += 0.5 * (left - right) / denominator;
    }
  }
  result.peak_hz = interpolated * bin_hz;
  result.analysed_samples = samples;

  double band_energy = 0.0;
  for (std::size_t bin = center_bin - width; bin <= center_bin + width; ++bin) {
    band_energy += magnitudes[bin];
  }
  double broadband_energy = 0.0;
  for (const float magnitude : magnitudes) broadband_energy += magnitude;
  result.band_energy_ratio =
      broadband_energy > 0.0 ? band_energy / broadband_energy : 0.0;

  double neighbour = 0.0;
  std::size_t neighbour_count = 0;
  for (std::size_t bin = center_bin + width + 2; bin < center_bin + 3 * width + 2 && bin < magnitudes.size(); ++bin) {
    neighbour += magnitudes[bin];
    ++neighbour_count;
  }
  const double neighbour_mean =
      neighbour_count == 0 ? 1e-9 : neighbour / static_cast<double>(neighbour_count);
  result.snr_db = 20.0 * std::log10((magnitudes[peak_bin] + 1e-12) / (neighbour_mean + 1e-12));

  const std::size_t harmonic_bin = static_cast<std::size_t>(std::llround((nominal_hz * 2.0) / bin_hz));
  if (harmonic_bin + 1 < magnitudes.size()) {
    double harmonic_band = 0.0;
    for (std::size_t bin = harmonic_bin > 3 ? harmonic_bin - 3 : 0;
         bin <= harmonic_bin + 3 && bin < magnitudes.size(); ++bin) {
      harmonic_band += magnitudes[bin];
    }
    const double fundamental =
        magnitudes[peak_bin] * static_cast<double>(2 * width + 1) + 1e-9;
    result.harmonic_ratio = harmonic_band / fundamental;
  }
  result.found = result.snr_db >= 6.0 && result.peak_hz > 0.0;
  return result;
}

Biquad Biquad::bandpass(int sample_rate, double center_hz, double q) {
  Biquad filter;
  if (sample_rate <= 0 || center_hz <= 0.0 || q <= 0.0) return filter;
  const double omega = 2.0 * kPi * center_hz / static_cast<double>(sample_rate);
  const double alpha = std::sin(omega) / (2.0 * q);
  const double a0 = 1.0 + alpha;
  filter.b0 = alpha / a0;
  filter.b1 = 0.0;
  filter.b2 = -alpha / a0;
  filter.a1 = -2.0 * std::cos(omega) / a0;
  filter.a2 = (1.0 - alpha) / a0;
  return filter;
}

Biquad Biquad::lowpass(int sample_rate, double cutoff_hz, double q) {
  Biquad filter;
  if (sample_rate <= 0 || cutoff_hz <= 0.0 || q <= 0.0) return filter;
  const double omega = 2.0 * kPi * cutoff_hz / static_cast<double>(sample_rate);
  const double alpha = std::sin(omega) / (2.0 * q);
  const double cos_omega = std::cos(omega);
  const double a0 = 1.0 + alpha;
  filter.b0 = (1.0 - cos_omega) / 2.0 / a0;
  filter.b1 = (1.0 - cos_omega) / a0;
  filter.b2 = filter.b0;
  filter.a1 = -2.0 * cos_omega / a0;
  filter.a2 = (1.0 - alpha) / a0;
  return filter;
}

Biquad Biquad::highpass(int sample_rate, double cutoff_hz, double q) {
  Biquad filter;
  if (sample_rate <= 0 || cutoff_hz <= 0.0 || q <= 0.0) return filter;
  const double omega = 2.0 * kPi * cutoff_hz / static_cast<double>(sample_rate);
  const double alpha = std::sin(omega) / (2.0 * q);
  const double cos_omega = std::cos(omega);
  const double a0 = 1.0 + alpha;
  filter.b0 = (1.0 + cos_omega) / 2.0 / a0;
  filter.b1 = -(1.0 + cos_omega) / a0;
  filter.b2 = filter.b0;
  filter.a1 = -2.0 * cos_omega / a0;
  filter.a2 = (1.0 - alpha) / a0;
  return filter;
}

std::vector<float> apply_biquad(const std::vector<float>& input, const Biquad& filter) {
  std::vector<float> output(input.size(), 0.0f);
  double x1 = 0.0, x2 = 0.0, y1 = 0.0, y2 = 0.0;
  for (std::size_t i = 0; i < input.size(); ++i) {
    const double x0 = input[i];
    const double y0 = filter.b0 * x0 + filter.b1 * x1 + filter.b2 * x2 - filter.a1 * y1 -
                      filter.a2 * y2;
    output[i] = static_cast<float>(y0);
    x2 = x1;
    x1 = x0;
    y2 = y1;
    y1 = y0;
  }
  return output;
}

std::vector<float> bandpass(const std::vector<float>& input, int sample_rate, double low_hz,
                            double high_hz) {
  if (low_hz <= 0.0 || high_hz <= low_hz) return {};
  const double center = std::sqrt(low_hz * high_hz);
  const double bandwidth = high_hz - low_hz;
  const double q = center / bandwidth;
  const Biquad first = Biquad::bandpass(sample_rate, center, q);
  return apply_biquad(apply_biquad(input, first), first);
}

Rt60Result estimate_rt60(const std::vector<float>& mono, int sample_rate) {
  Rt60Result result;
  if (mono.size() < 2048 || sample_rate <= 0) return result;
  const std::size_t window = std::max<std::size_t>(16, static_cast<std::size_t>(sample_rate) / 100);
  std::vector<double> envelope;
  envelope.reserve(mono.size() / window + 1);
  for (std::size_t i = 0; i + window <= mono.size(); i += window) {
    double sum = 0.0;
    for (std::size_t j = 0; j < window; ++j) {
      const double value = mono[i + j];
      sum += value * value;
    }
    envelope.push_back(sum);
  }
  double total = 0.0;
  for (const double value : envelope) total += value;
  if (total <= 0.0) return result;

  // Schroeder backward integration of the energy envelope.
  std::vector<double> schroeder(envelope.size(), 0.0);
  double running = 0.0;
  for (std::size_t i = envelope.size(); i > 0; --i) {
    running += envelope[i - 1];
    schroeder[i - 1] = running;
  }
  const double reference = schroeder.front();
  const double dt = static_cast<double>(window) / static_cast<double>(sample_rate);
  double sum_t = 0.0, sum_db = 0.0, sum_tt = 0.0, sum_tdb = 0.0;
  std::size_t count = 0;
  for (std::size_t i = 0; i < schroeder.size(); ++i) {
    const double db = 10.0 * std::log10((schroeder[i] + 1e-18) / (reference + 1e-18));
    if (db > -5.0 || db < -35.0) continue;
    const double t = static_cast<double>(i) * dt;
    sum_t += t;
    sum_db += db;
    sum_tt += t * t;
    sum_tdb += t * db;
    ++count;
  }
  if (count < 6) return result;
  const double denominator = static_cast<double>(count) * sum_tt - sum_t * sum_t;
  if (std::fabs(denominator) < 1e-12) return result;
  const double slope = (static_cast<double>(count) * sum_tdb - sum_t * sum_db) / denominator;
  if (slope >= -1e-6) return result;
  result.measured = true;
  result.decay_slope_db_per_s = slope;
  // T30 (5 dB -> 35 dB) extrapolated to 60 dB.
  result.rt60_seconds = -60.0 / slope;
  // Sabine: V = (RT60 * A * c) / (24 ln10) using an average absorption of 0.2.
  result.estimated_room_volume_m3 = result.rt60_seconds * 0.2 * 343.0 / (24.0 * std::log(10.0));
  result.analysed_samples = mono.size();
  return result;
}

double doppler_velocity_ms(double approach_hz, double recede_hz, double speed_of_sound_ms) {
  if (approach_hz <= 0.0 || recede_hz <= 0.0) return 0.0;
  return speed_of_sound_ms * (approach_hz - recede_hz) / (approach_hz + recede_hz);
}

std::vector<TonalSweep> track_tonal_sweeps(const std::vector<float>& mono, int sample_rate,
                                           double min_hz, double max_hz, std::size_t fft_size) {
  std::vector<TonalSweep> sweeps;
  if (mono.size() < fft_size || sample_rate <= 0) return sweeps;
  const std::size_t hop = fft_size / 2;
  const double bin_hz = static_cast<double>(sample_rate) / static_cast<double>(next_power_of_two(fft_size));
  const std::size_t frames = (mono.size() - fft_size) / hop + 1;
  std::vector<double> frequency(frames, 0.0);
  std::vector<double> strength(frames, 0.0);
  for (std::size_t frame = 0; frame < frames; ++frame) {
    const std::vector<float> spectrum =
        magnitude_spectrum(std::vector<float>(mono.begin() + static_cast<std::ptrdiff_t>(frame * hop),
                                              mono.begin() + static_cast<std::ptrdiff_t>(frame * hop + fft_size)),
                           sample_rate, fft_size, fft_size, Window::Hann);
    const auto peaks = top_peaks(spectrum, bin_hz, 1);
    if (peaks.empty()) continue;
    const SpectralPeak& peak = peaks.front();
    if (peak.frequency_hz >= min_hz && peak.frequency_hz <= max_hz) {
      frequency[frame] = peak.frequency_hz;
      strength[frame] = peak.magnitude;
    }
  }
  std::size_t start = 0;
  while (start < frames) {
    if (frequency[start] <= 0.0) {
      ++start;
      continue;
    }
    std::size_t end = start + 1;
    bool increasing = false;
    bool decreasing = false;
    while (end < frames && frequency[end] > 0.0) {
      const double delta = frequency[end] - frequency[end - 1];
      if (delta > 0.5) increasing = true;
      if (delta < -0.5) decreasing = true;
      if (increasing && decreasing) break;
      ++end;
    }
    if (end - start >= 3) {
      TonalSweep sweep;
      sweep.start_hz = frequency[start];
      sweep.end_hz = frequency[end - 1];
      sweep.duration_seconds = static_cast<double>((end - start) * hop) / static_cast<double>(sample_rate);
      double magnitude_sum = 0.0;
      for (std::size_t i = start; i < end; ++i) magnitude_sum += strength[i];
      sweep.mean_magnitude = magnitude_sum / static_cast<double>(end - start);
      sweeps.push_back(sweep);
    }
    start = end;
  }
  return sweeps;
}

IqCapture analyze_iq_file(const std::filesystem::path& path, double sample_rate_hz,
                          std::size_t fft_size, std::size_t max_samples) {
  IqCapture capture;
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  if (!input) {
    capture.error = "cannot open IQ capture";
    return capture;
  }
  const std::streamoff size = input.tellg();
  input.seekg(0, std::ios::beg);
  if (size <= 0) {
    capture.error = "empty IQ capture";
    return capture;
  }
  const std::size_t available = static_cast<std::size_t>(size) / (2 * sizeof(float));
  const std::size_t samples = std::min(available, max_samples);
  std::vector<float> raw(samples * 2);
  input.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size() * sizeof(float)));
  if (input.gcount() != static_cast<std::streamsize>(raw.size() * sizeof(float))) {
    capture.error = "truncated complex64 capture";
    return capture;
  }
  const std::size_t size_fft = next_power_of_two(std::max<std::size_t>(fft_size, 16));
  std::vector<float> accumulator(size_fft, 0.0f);
  std::size_t frames = 0;
  const std::vector<float> weights = make_window(Window::Hann, size_fft);
  for (std::size_t offset = 0; offset + size_fft <= samples; offset += size_fft) {
    std::vector<std::complex<float>> buffer(size_fft);
    for (std::size_t i = 0; i < size_fft; ++i) {
      buffer[i] = std::complex<float>(raw[(offset + i) * 2], raw[(offset + i) * 2 + 1]) * weights[i];
    }
    fft_in_place(buffer);
    for (std::size_t bin = 0; bin < size_fft; ++bin) {
      accumulator[bin] += std::abs(buffer[bin]) * std::abs(buffer[bin]);
    }
    ++frames;
  }
  if (frames == 0) {
    capture.error = "IQ capture shorter than one FFT frame";
    return capture;
  }
  capture.psd_db.resize(size_fft / 2);
  std::vector<float> linear(size_fft / 2);
  for (std::size_t bin = 0; bin < size_fft / 2; ++bin) {
    linear[bin] = accumulator[bin] / static_cast<float>(frames);
    capture.psd_db[bin] = static_cast<float>(10.0 * std::log10(linear[bin] + 1e-20));
  }
  const double bin_hz = sample_rate_hz / static_cast<double>(size_fft);
  capture.peaks = top_peaks(linear, bin_hz, 12);
  capture.ok = true;
  capture.sample_count = samples;
  capture.sample_rate_hz = sample_rate_hz;
  return capture;
}

double rms(const std::vector<float>& samples) {
  if (samples.empty()) return 0.0;
  double sum = 0.0;
  for (const float value : samples) sum += static_cast<double>(value) * value;
  return std::sqrt(sum / static_cast<double>(samples.size()));
}

double zero_crossing_rate(const std::vector<float>& samples) {
  if (samples.size() < 2) return 0.0;
  std::size_t crossings = 0;
  for (std::size_t i = 1; i < samples.size(); ++i) {
    if ((samples[i - 1] < 0.0f && samples[i] >= 0.0f) ||
        (samples[i - 1] >= 0.0f && samples[i] < 0.0f)) {
      ++crossings;
    }
  }
  return static_cast<double>(crossings) / static_cast<double>(samples.size() - 1);
}

}  // namespace uiiicrde::dsp
