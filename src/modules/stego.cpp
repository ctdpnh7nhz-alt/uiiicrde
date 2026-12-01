// UIIICRDE v4.3 — module 80: StegoTriage.
//
// A photograph is a container as well as a picture. This module answers three
// questions an analyst asks first:
//
//   1. Is the least-significant bit plane statistically too clean? (chi-square
//      pair test on R, G and B; the classic indicator for LSB replacement)
//   2. Is there data after the end of the image?
//   3. Did the encoder leave comment/text payloads behind?
//
// Every answer is a statistical indicator, not proof. A clean image can still
// carry a message, and a noisy one can be innocent; the finding says which.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

// Chi-square pair test: for a natural image the counts of pixel values 2i and
// 2i+1 differ; LSB replacement pushes them towards equality. Low statistic =
// suspicious. 127 degrees of freedom; ~160 is the 5% critical value.
double lsb_pair_chi_square(const std::vector<std::uint8_t>& channel) {
  std::array<std::uint64_t, 256> histogram{};
  for (const std::uint8_t value : channel) histogram[value]++;
  double statistic = 0.0;
  int pairs = 0;
  for (std::size_t index = 0; index + 1 < histogram.size(); index += 2) {
    const double even = static_cast<double>(histogram[index]);
    const double odd = static_cast<double>(histogram[index + 1]);
    if (even + odd < 8.0) continue;
    const double difference = even - odd;
    statistic += (difference * difference) / (even + odd);
    ++pairs;
  }
  if (pairs == 0) return 0.0;
  return statistic * 127.0 / static_cast<double>(pairs);
}

std::vector<std::uint8_t> channel_of(const std::vector<std::uint8_t>& rgb, int channel) {
  std::vector<std::uint8_t> out;
  out.reserve(rgb.size() / 3);
  for (std::size_t index = static_cast<std::size_t>(channel); index < rgb.size(); index += 3) {
    out.push_back(rgb[index]);
  }
  return out;
}

class StegoTriage final : public ModuleBase {
 public:
  StegoTriage()
      : ModuleBase(80, "StegoTriage", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Statistical LSB triage, appended-data and comment-payload scan on an image",
                   "Chi-square pair test per channel, end-marker trailer hash, JPEG COM/APP and PNG text chunk scan",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto bytes = read_bytes(context, *evidence, 32u << 20);
      if (!bytes.has_value() || bytes->size() < 128) continue;
      const std::string key = evidence->sha256.substr(0, 8);
      const auto rgb = load_rgb(context, *evidence);
      bool is_jpeg = bytes->size() > 3 && (*bytes)[0] == 0xFF && (*bytes)[1] == 0xD8;
      bool is_png = bytes->size() > 8 && (*bytes)[0] == 0x89 && (*bytes)[1] == 'P';
      if (!rgb.has_value() && !is_jpeg && !is_png) continue;
      any = true;

      if (rgb.has_value() && rgb->valid()) {
        const std::array<double, 3> chi = {
            lsb_pair_chi_square(channel_of(rgb->pixels, 0)),
            lsb_pair_chi_square(channel_of(rgb->pixels, 1)),
            lsb_pair_chi_square(channel_of(rgb->pixels, 2))};
        const double mean = (chi[0] + chi[1] + chi[2]) / 3.0;
        Json data = Json::object();
        data["chi_square_r"] = chi[0];
        data["chi_square_g"] = chi[1];
        data["chi_square_b"] = chi[2];
        data["chi_square_mean"] = mean;
        data["degrees_of_freedom"] = 127;
        data["critical_5pct"] = 160.0;
        data["tier_note"] =
            "Low statistic means LSB pairs are unnaturally balanced; this is an indicator, "
            "not a detection.";
        result.findings.push_back(direct(
            "stego.lsb." + key, "LSB pair statistic",
            "chi-square mean " + std::to_string(static_cast<int>(mean)) + " (127 df)", data));
        if (mean < 80.0) {
          result.findings.push_back(hypothesis(
              "stego.lsb_suspect." + key, "LSB plane looks rewritten",
              "mean chi-square " + std::to_string(static_cast<int>(mean)) +
                  " is far below the 160 critical value for an untouched photo",
              data, 0.65));
        }
      }

      std::optional<std::size_t> end;
      if (is_jpeg) {
        for (std::size_t position = bytes->size(); position-- > 2;) {
          if ((*bytes)[position - 1] == 0xFF && (*bytes)[position] == 0xD9) {
            end = position;
            break;
          }
        }
      } else if (is_png) {
        static const std::uint8_t kIend[8] = {'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
        for (std::size_t position = bytes->size(); position-- > 8;) {
          if (std::equal(std::begin(kIend), std::end(kIend), bytes->begin() + position)) {
            end = position + 7;
            break;
          }
        }
      }
      if (end.has_value() && *end + 8 < bytes->size()) {
        const std::size_t start = *end + 1;
        const std::vector<std::uint8_t> trailer(bytes->begin() + static_cast<std::ptrdiff_t>(start),
                                                bytes->end());
        Json data = Json::object();
        data["offset"] = static_cast<std::int64_t>(start);
        data["bytes"] = static_cast<std::int64_t>(trailer.size());
        data["entropy"] = shannon_entropy(trailer);
        data["sha256"] = crypto::to_hex(crypto::sha256(trailer.data(), trailer.size()));
        data["preview"] = hex_preview(trailer, 24);
        result.findings.push_back(hypothesis(
            "stego.trailer." + key, "Bytes after the image end",
            std::to_string(trailer.size()) + " bytes appended, entropy " +
                std::to_string(data.at("entropy").as_double(0.0)).substr(0, 4),
            data, 0.7));
      }

      std::vector<std::string> comments;
      std::size_t payload_bytes = 0;
      if (is_jpeg) {
        std::size_t position = 2;
        while (position + 4 < bytes->size() && comments.size() < 16) {
          if ((*bytes)[position] != 0xFF) {
            ++position;
            continue;
          }
          const std::uint8_t marker = (*bytes)[position + 1];
          if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            position += 2;
            continue;
          }
          if (marker == 0xDA) break;
          const std::size_t length =
              (static_cast<std::size_t>((*bytes)[position + 2]) << 8) | (*bytes)[position + 3];
          if (length < 2 || position + 2 + length > bytes->size()) break;
          if (marker == 0xFE) {
            const std::string text(bytes->begin() + static_cast<std::ptrdiff_t>(position + 4),
                                   bytes->begin() + static_cast<std::ptrdiff_t>(position + 2 + length));
            comments.push_back(text.substr(0, 120));
            payload_bytes += length - 2;
          } else if (marker >= 0xE1 && marker <= 0xEF) {
            payload_bytes += length - 2;
          }
          position += 2 + length;
        }
      } else if (is_png) {
        std::size_t position = 8;
        while (position + 12 < bytes->size() && comments.size() < 32) {
          const std::size_t length = (static_cast<std::size_t>((*bytes)[position]) << 24) |
                                     (static_cast<std::size_t>((*bytes)[position + 1]) << 16) |
                                     (static_cast<std::size_t>((*bytes)[position + 2]) << 8) |
                                     static_cast<std::size_t>((*bytes)[position + 3]);
          const std::string type(bytes->begin() + static_cast<std::ptrdiff_t>(position + 4),
                                 bytes->begin() + static_cast<std::ptrdiff_t>(position + 8));
          if (type == "tEXt" || type == "iTXt" || type == "zTXt") {
            comments.push_back(type + " (" + std::to_string(length) + " B)");
            payload_bytes += length;
          }
          position += 12 + length;
          if (type == "IEND") break;
        }
      }
      if (!comments.empty() || payload_bytes > 0) {
        Json data = Json::object();
        data["comment_blocks"] = static_cast<std::int64_t>(comments.size());
        data["payload_bytes"] = static_cast<std::int64_t>(payload_bytes);
        data["comments"] = join(comments, " | ", 8);
        result.findings.push_back(direct("stego.comments." + key, "Encoder comments and metadata payload",
                                         std::to_string(comments.size()) + " comment block(s), " +
                                             std::to_string(payload_bytes) + " bytes",
                                         data));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

}  // namespace

void register_stego_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<StegoTriage>());
}

}  // namespace uiiicrde
