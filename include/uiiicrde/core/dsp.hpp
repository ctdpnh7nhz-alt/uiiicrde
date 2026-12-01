// UIIICRDE v4.1 — deterministic DSP used by the MASINT modules (ENF, RT60,
// Doppler, band separation, tonal tracking, IQ spectrum analysis).
#pragma once

#include <complex>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace uiiicrde::dsp {

struct WavClip {
  bool ok = false;
  std::string error;
  int sample_rate = 0;
  int channels = 0;
  int bits_per_sample = 0;
  std::size_t frame_count = 0;
  std::vector<float> mono;
};

WavClip decode_wav(const std::filesystem::path& path, std::size_t max_frames = 48000ull * 180ull);
bool write_wav_mono(const std::filesystem::path& path, const std::vector<float>& samples,
                    int sample_rate);

enum class Window { Rectangular, Hann, Hamming, Blackman };
std::vector<float> make_window(Window window, std::size_t length);

std::vector<std::complex<float>> fft(std::vector<std::complex<float>> input);
std::size_t next_power_of_two(std::size_t value);

struct SpectralPeak {
  double frequency_hz = 0.0;
  double magnitude = 0.0;
  double prominence = 0.0;
};

std::vector<float> magnitude_spectrum(const std::vector<float>& samples, int sample_rate,
                                      std::size_t fft_size, std::size_t hop, Window window);
std::vector<SpectralPeak> top_peaks(const std::vector<float>& magnitudes, double bin_hz,
                                    std::size_t max_peaks, double min_magnitude = 0.0);

struct EnfResult {
  bool found = false;
  double nominal_hz = 0.0;
  double peak_hz = 0.0;
  double snr_db = 0.0;
  double band_energy_ratio = 0.0;
  double harmonic_ratio = 0.0;
  std::size_t analysed_samples = 0;
};

EnfResult analyze_enf(const std::vector<float>& mono, int sample_rate, double nominal_hz,
                      double tolerance_hz = 0.6);

struct Biquad {
  double b0 = 1.0, b1 = 0.0, b2 = 0.0, a1 = 0.0, a2 = 0.0;
  static Biquad bandpass(int sample_rate, double center_hz, double q);
  static Biquad lowpass(int sample_rate, double cutoff_hz, double q);
  static Biquad highpass(int sample_rate, double cutoff_hz, double q);
};

std::vector<float> apply_biquad(const std::vector<float>& input, const Biquad& filter);
std::vector<float> bandpass(const std::vector<float>& input, int sample_rate, double low_hz,
                            double high_hz);

struct Rt60Result {
  bool measured = false;
  double rt60_seconds = 0.0;
  double decay_slope_db_per_s = 0.0;
  double estimated_room_volume_m3 = 0.0;
  std::size_t analysed_samples = 0;
};

Rt60Result estimate_rt60(const std::vector<float>& mono, int sample_rate);

double doppler_velocity_ms(double approach_hz, double recede_hz, double speed_of_sound_ms = 343.0);

struct TonalSweep {
  double start_hz = 0.0;
  double end_hz = 0.0;
  double duration_seconds = 0.0;
  double mean_magnitude = 0.0;
};

std::vector<TonalSweep> track_tonal_sweeps(const std::vector<float>& mono, int sample_rate,
                                           double min_hz = 300.0, double max_hz = 4000.0,
                                           std::size_t fft_size = 2048);

struct IqCapture {
  bool ok = false;
  std::string error;
  std::size_t sample_count = 0;
  double sample_rate_hz = 0.0;
  std::vector<float> psd_db;
  std::vector<SpectralPeak> peaks;
};

IqCapture analyze_iq_file(const std::filesystem::path& path, double sample_rate_hz,
                          std::size_t fft_size = 4096, std::size_t max_samples = 2000000);

double rms(const std::vector<float>& samples);
double zero_crossing_rate(const std::vector<float>& samples);

}  // namespace uiiicrde::dsp
