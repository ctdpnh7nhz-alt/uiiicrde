// UIIICRDE v4.3 — shared, deterministic helpers used by the 80 modules.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/imaging.hpp"
#include "uiiicrde/core/types.hpp"

namespace uiiicrde::modules {

std::string to_lower(std::string_view text);
std::string trim(std::string_view text);
std::vector<std::string> split(std::string_view text, char delimiter);
std::vector<std::string> split_lines(std::string_view text);
std::string join(const std::vector<std::string>& values, std::string_view separator,
                 std::size_t limit = 12);
std::optional<double> parse_double(std::string_view text);
std::optional<std::int64_t> parse_int64(std::string_view text);
std::optional<std::int64_t> parse_iso8601_millis(std::string_view text);

Json param(const ModuleContext& context, std::string_view key, Json fallback = Json());
double param_double(const ModuleContext& context, std::string_view key, double fallback);
std::int64_t param_int64(const ModuleContext& context, std::string_view key, std::int64_t fallback);
std::string param_string(const ModuleContext& context, std::string_view key,
                         std::string fallback = "");
bool param_bool(const ModuleContext& context, std::string_view key, bool fallback);
std::vector<std::string> param_string_array(const ModuleContext& context, std::string_view key);

bool looks_like_text(const EvidenceRef& evidence);
bool looks_like_image(const EvidenceRef& evidence);
bool looks_like_audio(const EvidenceRef& evidence);
bool looks_like_csv(const EvidenceRef& evidence);

std::vector<const EvidenceRef*> evidence_where(const ModuleContext& context,
                                               bool (*predicate)(const EvidenceRef&));
std::vector<const EvidenceRef*> text_evidence(const ModuleContext& context);
std::vector<const EvidenceRef*> image_evidence(const ModuleContext& context);
std::vector<const EvidenceRef*> audio_evidence(const ModuleContext& context);

std::optional<std::vector<std::uint8_t>> read_bytes(const ModuleContext& context,
                                                    const EvidenceRef& evidence,
                                                    std::size_t max_bytes);
std::string read_text(const ModuleContext& context, const EvidenceRef& evidence,
                      std::size_t max_bytes = 2u << 20);
std::optional<imaging::ImageInfo> inspect(const ModuleContext& context,
                                          const EvidenceRef& evidence);
std::optional<imaging::GrayImage> load_gray(const ModuleContext& context,
                                            const EvidenceRef& evidence);
std::optional<imaging::RgbImage> load_rgb(const ModuleContext& context,
                                          const EvidenceRef& evidence);

struct CsvTable {
  std::vector<std::string> header;
  std::vector<std::vector<std::string>> rows;

  bool ok() const { return !header.empty(); }
  std::optional<std::size_t> column(std::string_view name) const;
  std::string cell(std::size_t row, std::string_view name) const;
  std::string cell(std::size_t row, std::size_t column_index) const;
};

CsvTable parse_csv(std::string_view text, char delimiter = ',');

std::vector<std::string> extract_emails(std::string_view text);
std::vector<std::string> extract_urls(std::string_view text);
std::vector<std::string> extract_domains(std::string_view text);
std::vector<std::string> extract_ipv4(std::string_view text);
std::vector<std::string> extract_btc_addresses(std::string_view text);
std::vector<std::string> extract_eth_addresses(std::string_view text);
std::vector<std::string> extract_monero_addresses(std::string_view text);
std::vector<std::string> extract_onion_hosts(std::string_view text);
std::vector<std::string> extract_ssh_public_keys(std::string_view text);
std::vector<std::string> extract_pem_blocks(std::string_view text);
std::vector<std::string> extract_telegram_bot_tokens(std::string_view text);
std::vector<std::string> extract_javascript_endpoints(std::string_view text);

double shannon_entropy(const std::vector<std::uint8_t>& bytes);
std::string hex_preview(const std::vector<std::uint8_t>& bytes, std::size_t max_bytes = 64);
double cosine_similarity(const std::vector<double>& left, const std::vector<double>& right);
std::vector<double> ascii_frequency_vector(std::string_view text);

}  // namespace uiiicrde::modules
