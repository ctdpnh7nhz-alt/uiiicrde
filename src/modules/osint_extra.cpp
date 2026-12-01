// UIIICRDE v4.3 — modules 69-71: offline address validation, query generation
// and case chronology.
//
// These three cover gaps that show up in every real investigation and that the
// big public OSINT collections solve with external websites:
//
//   69 OnionSeal    — is this dark-web address real, or was it mistyped?
//   70 DorkForge    — turn an indicator into a set of precise, reproducible
//                     search queries instead of a vague "go look online".
//   71 ChronoWeave  — order every dated artefact in the case and flag the ones
//                     that contradict each other.
//
// All three are local and deterministic. None of them resolves a private
// person's identity, and none of them contacts a hidden service.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/onion.hpp"
#include "uiiicrde/core/sha3.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

std::string percent_encode(std::string_view value) {
  static const char* kHex = "0123456789ABCDEF";
  std::string out;
  for (const unsigned char character : value) {
    if ((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
        (character >= '0' && character <= '9') || character == '-' || character == '_' ||
        character == '.' || character == '~') {
      out.push_back(static_cast<char>(character));
    } else {
      out.push_back('%');
      out.push_back(kHex[character >> 4]);
      out.push_back(kHex[character & 0x0F]);
    }
  }
  return out;
}

std::string quote_query(std::string_view value) { return "\"" + std::string(value) + "\""; }

bool is_pdf_evidence(const EvidenceRef& evidence) {
  if (evidence.media_type == "application/pdf") return true;
  return evidence.name.size() > 4 &&
         to_lower(evidence.name.substr(evidence.name.size() - 4)) == ".pdf";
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

std::optional<std::int64_t> millis_from_parts(int year, int month, int day, int hour, int minute,
                                              int second) {
  if (year < 1900 || year > 2200 || month < 1 || month > 12 || day < 1 || day > 31 || hour < 0 ||
      hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
    return std::nullopt;
  }
  const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
  return (days * 86400 + hour * 3600 + minute * 60 + second) * 1000;
}

// PDF date strings look like D:20260114183000+01'00'.
std::optional<std::int64_t> parse_pdf_date(std::string_view text) {
  std::size_t position = 0;
  if (text.size() > 2 && text[0] == 'D' && text[1] == ':') position = 2;
  if (text.size() < position + 14) return std::nullopt;
  const std::string digits(text.substr(position, 14));
  if (!std::all_of(digits.begin(), digits.end(), [](char character) { return character >= '0' && character <= '9'; })) {
    return std::nullopt;
  }
  return millis_from_parts(std::stoi(digits.substr(0, 4)), std::stoi(digits.substr(4, 2)),
                           std::stoi(digits.substr(6, 2)), std::stoi(digits.substr(8, 2)),
                           std::stoi(digits.substr(10, 2)), std::stoi(digits.substr(12, 2)));
}

std::optional<std::int64_t> timestamp_from_filename(std::string_view name) {
  const std::string lower = to_lower(name);
  const auto digit = [&](std::size_t index) {
    return index < lower.size() && lower[index] >= '0' && lower[index] <= '9';
  };
  for (std::size_t position = 0; position + 8 <= lower.size(); ++position) {
    int year = 0;
    int month = 0;
    int day = 0;
    bool matched = false;
    if (digit(position) && digit(position + 1) && digit(position + 2) && digit(position + 3) &&
        digit(position + 4) && digit(position + 5) && digit(position + 6) && digit(position + 7)) {
      year = std::stoi(lower.substr(position, 4));
      month = std::stoi(lower.substr(position + 4, 2));
      day = std::stoi(lower.substr(position + 6, 2));
      matched = true;
    } else if (position + 10 <= lower.size() && digit(position) && digit(position + 1) &&
               digit(position + 2) && digit(position + 3) && !digit(position + 4) &&
               digit(position + 5) && digit(position + 6) && !digit(position + 7) &&
               digit(position + 8) && digit(position + 9)) {
      year = std::stoi(lower.substr(position, 4));
      month = std::stoi(lower.substr(position + 5, 2));
      day = std::stoi(lower.substr(position + 8, 2));
      matched = true;
    }
    if (!matched) continue;
    if (year < 1990 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) continue;
    return millis_from_parts(year, month, day, 0, 0, 0);
  }
  return std::nullopt;
}

// ----------------------------------------------------------------- module 69 --

class OnionSeal final : public ModuleBase {
 public:
  OnionSeal()
      : ModuleBase(69, "OnionSeal", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Validates .onion addresses offline: base32, v3 checksum, version and typos",
                   "RFC 4648 base32 + SHA3-256 over '.onion checksum' + public key + version",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    std::size_t total = 0;
    std::size_t valid = 0;
    for (const EvidenceRef* evidence : text_evidence(context)) {
      const std::string text = read_text(context, *evidence, 4u << 20);
      if (text.empty()) continue;
      any = true;
      const std::vector<std::string> hosts = onion::extract_onion_hosts(text);
      for (const std::string& host : hosts) {
        ++total;
        const onion::OnionAddress address = onion::parse_onion(host);
        Json data = Json::object();
        data["evidence_sha256"] = evidence->sha256;
        data["host"] = host;
        data["legacy_v2"] = address.legacy_v2;
        data["version"] = address.version;
        data["checksum"] = address.checksum_hex;
        data["expected_checksum"] = address.expected_checksum_hex;
        data["public_key_hex"] =
            crypto::to_hex(address.public_key.data(), address.public_key.size());
        if (address.valid) {
          ++valid;
          result.findings.push_back(direct(
              "onion.valid." + host.substr(0, 10), "Valid v3 onion address",
              host + ".onion", data));
        } else {
          result.findings.push_back(hypothesis(
              "onion.invalid." + host.substr(0, 10), "Onion address does not validate",
              address.reason + " (" + host + ")", data, 0.99));
        }
      }
    }
    if (!any) return no_evidence();
    Json summary = Json::object();
    summary["addresses"] = static_cast<std::int64_t>(total);
    summary["valid"] = static_cast<std::int64_t>(valid);
    summary["invalid"] = static_cast<std::int64_t>(total - valid);
    result.findings.push_back(direct(
        "onion.summary", "Onion address validation",
        std::to_string(valid) + " of " + std::to_string(total) + " addresses validate",
        summary));
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 70 --

class DorkForge final : public ModuleBase {
 public:
  DorkForge()
      : ModuleBase(70, "DorkForge", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Builds precise, reproducible search queries for every indicator in the case",
                   "Indicator extraction + query templates across eight public search surfaces; "
                   "links only, nothing is fetched",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::vector<std::string> indicators;
    const auto add = [&](std::string value) {
      value = trim(value);
      if (value.empty()) return;
      if (std::find(indicators.begin(), indicators.end(), value) == indicators.end()) {
        indicators.push_back(std::move(value));
      }
    };
    add(param_string(context, "query", ""));
    add(param_string(context, "email", ""));
    add(param_string(context, "domain", ""));
    add(param_string(context, "username", ""));
    for (const EvidenceRef* evidence : text_evidence(context)) {
      const std::string text = read_text(context, *evidence, 1u << 20);
      if (text.empty()) continue;
      for (const std::string& email : extract_emails(text)) add(email);
      for (const std::string& domain : extract_domains(text)) add(domain);
      for (const std::string& host : onion::extract_onion_hosts(text)) add(host + ".onion");
      if (indicators.size() >= 6) break;
    }
    if (indicators.empty()) {
      return bad_parameters(
          "supply query/email/domain/username, or attach text evidence containing an indicator");
    }
    if (indicators.size() > 6) indicators.resize(6);

    struct Surface {
      const char* id;
      std::string (*make)(const std::string&);
    };
    const std::vector<Surface> surfaces = {
        {"google", [](const std::string& value) {
           return "https://www.google.com/search?q=" + percent_encode(quote_query(value));
         }},
        {"google_documents", [](const std::string& value) {
           return "https://www.google.com/search?q=" + percent_encode(quote_query(value) + " (filetype:pdf OR filetype:docx OR filetype:xlsx)");
         }},
        {"bing", [](const std::string& value) {
           return "https://www.bing.com/search?q=" + percent_encode(quote_query(value));
         }},
        {"duckduckgo", [](const std::string& value) {
           return "https://duckduckgo.com/?q=" + percent_encode(quote_query(value));
         }},
        {"yandex", [](const std::string& value) {
           return "https://yandex.com/search/?text=" + percent_encode(quote_query(value));
         }},
        {"brave", [](const std::string& value) {
           return "https://search.brave.com/search?q=" + percent_encode(quote_query(value));
         }},
        {"github_code", [](const std::string& value) {
           return "https://github.com/search?type=code&q=" + percent_encode(quote_query(value));
         }},
        {"wayback", [](const std::string& value) {
           return "https://web.archive.org/web/*/" + percent_encode(value);
         }},
        {"urlscan", [](const std::string& value) {
           return "https://urlscan.io/search/#" + percent_encode(quote_query(value));
         }},
        {"pastebin", [](const std::string& value) {
           return "https://www.google.com/search?q=" + percent_encode(quote_query(value) + " site:pastebin.com OR site:paste.ee OR site:ghostbin.com");
         }},
    };

    Json generated = Json::array();
    std::size_t count = 0;
    for (const std::string& indicator : indicators) {
      Json entry = Json::object();
      entry["indicator"] = indicator;
      Json links = Json::array();
      for (const Surface& surface : surfaces) {
        Json link = Json::object();
        link["engine"] = surface.id;
        link["url"] = surface.make(indicator);
        links.push_back(link);
        ++count;
      }
      if (indicator.size() > 6 && indicator.compare(indicator.size() - 6, 6, ".onion") == 0) {
        Json link = Json::object();
        link["engine"] = "ahmia";
        link["url"] = "https://ahmia.fi/search/?q=" + percent_encode(indicator);
        links.push_back(link);
        ++count;
      }
      entry["links"] = links;
      generated.push_back(entry);
      result.findings.push_back(direct(
          "dork.indicator." + std::to_string(indicators.size()) + "." + indicator.substr(0, 8),
          "Search queries for " + indicator,
          std::to_string(links.items().size()) + " query links across public surfaces",
          entry));
    }
    Json data = Json::object();
    data["indicators"] = static_cast<std::int64_t>(indicators.size());
    data["queries"] = static_cast<std::int64_t>(count);
    data["note"] =
        "Queries are constructed locally; each result must be opened, cited with its URL and "
        "retrieval time, and treated as an external record only after that";
    result.findings.push_back(direct(
        "dork.summary", "Query set generated",
        std::to_string(count) + " queries for " + std::to_string(indicators.size()) + " indicator(s)",
        data));
    result.meta["generated"] = generated;
    result.success = true;
    return result;
  }
};

// ----------------------------------------------------------------- module 71 --

class ChronoWeave final : public ModuleBase {
 public:
  ChronoWeave()
      : ModuleBase(71, "ChronoWeave", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Chronology of every dated artefact in the case, with contradictions flagged",
                   "EXIF capture tags, PDF CreationDate/ModDate and filename dates, normalised to "
                   "UTC and sorted",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    if (context.evidence.empty()) return no_evidence();

    struct Entry {
      std::int64_t millis = 0;
      std::string source;
      std::string evidence;
      double confidence = 0.5;
    };
    std::vector<Entry> entries;
    std::size_t contradictions = 0;

    for (const EvidenceRef& evidence : context.evidence) {
      std::vector<Entry> local;
      const auto info = inspect(context, evidence);
      if (info.has_value() && info->ok) {
        const auto original = info->tags.find("DateTimeOriginal");
        const auto modified = info->tags.find("DateTime");
        const auto parse_tag = [](const std::string& text) -> std::optional<std::int64_t> {
          int year = 0;
          int month = 0;
          int day = 0;
          int hour = 0;
          int minute = 0;
          int second = 0;
          if (std::sscanf(text.c_str(), "%d:%d:%d %d:%d:%d", &year, &month, &day, &hour, &minute,
                          &second) != 6) {
            return std::nullopt;
          }
          return millis_from_parts(year, month, day, hour, minute, second);
        };
        if (original != info->tags.end()) {
          if (const auto parsed = parse_tag(original->second); parsed.has_value()) {
            local.push_back({*parsed, "EXIF DateTimeOriginal (camera clock, treated as UTC)",
                             evidence.name, 0.95});
          }
        }
        if (modified != info->tags.end()) {
          if (const auto parsed = parse_tag(modified->second); parsed.has_value()) {
            local.push_back({*parsed, "EXIF DateTime (last write by software)", evidence.name, 0.7});
          }
        }
      }

      if (is_pdf_evidence(evidence)) {
        if (const auto bytes = read_bytes(context, evidence, 4u << 20); bytes.has_value()) {
          const std::string raw(reinterpret_cast<const char*>(bytes->data()), bytes->size());
          const auto read_pdf_stamp = [&](const char* key, const char* label, double confidence) {
            const std::size_t position = raw.find(key);
            if (position == std::string::npos) return;
            const std::size_t open = raw.find('(', position);
            if (open == std::string::npos || open + 1 >= raw.size()) return;
            const std::size_t close = raw.find(')', open);
            if (close == std::string::npos) return;
            const std::string text = raw.substr(open + 1, close - open - 1);
            if (const auto parsed = parse_pdf_date(text); parsed.has_value()) {
              local.push_back({*parsed, label, evidence.name, confidence});
            }
          };
          read_pdf_stamp("/CreationDate", "PDF CreationDate (authoring tool clock)", 0.8);
          read_pdf_stamp("/ModDate", "PDF ModDate (last save)", 0.6);
        }
      }

      if (const auto parsed = timestamp_from_filename(evidence.name); parsed.has_value()) {
        local.push_back(
            {*parsed, "Date encoded in the file name", evidence.name, 0.5});
      }

      if (local.empty()) continue;
      for (Entry& entry : local) {
        entries.push_back(entry);
        Json data = Json::object();
        data["timestamp_utc"] = utc_from_unix_millis(entry.millis);
        data["source"] = entry.source;
        data["evidence_name"] = entry.evidence;
        data["confidence"] = entry.confidence;
        result.findings.push_back(direct(
            "timeline." + std::to_string(entries.size()) + "." + entry.evidence.substr(0, 8),
            entry.source, utc_from_unix_millis(entry.millis), data));
      }
    }
    if (entries.empty()) {
      return bad_parameters(
          "no dated artefact was found: attach images with EXIF, PDFs with CreationDate or files "
          "whose names carry a date");
    }
    std::sort(entries.begin(), entries.end(),
              [](const Entry& left, const Entry& right) { return left.millis < right.millis; });

    // Same file, two clocks that disagree by more than a few seconds: one of
    // them was written by an editing tool after the fact.
    for (const EvidenceRef& evidence : context.evidence) {
      std::vector<Entry> per_file;
      for (const Entry& entry : entries) {
        if (entry.evidence == evidence.name) per_file.push_back(entry);
      }
      if (per_file.size() < 2) continue;
      for (std::size_t index = 1; index < per_file.size(); ++index) {
        const std::int64_t difference = per_file[index].millis - per_file[0].millis;
        if (std::llabs(difference) <= 2000) continue;
        ++contradictions;
        Json data = Json::object();
        data["evidence_name"] = evidence.name;
        data["earlier"] = per_file[0].source;
        data["later"] = per_file[index].source;
        data["delta_seconds"] = static_cast<double>(difference) / 1000.0;
        result.findings.push_back(hypothesis(
            "timeline.contradiction." + evidence.sha256.substr(0, 8),
            "Two timestamps on one file disagree",
            "the file carries " + per_file[0].source + " and " + per_file[index].source +
                " that differ by " + std::to_string(difference / 1000) +
                " s; one clock is wrong or the file was re-saved after capture",
            data, 0.75));
      }
    }

    Json span = Json::object();
    span["first_utc"] = utc_from_unix_millis(entries.front().millis);
    span["last_utc"] = utc_from_unix_millis(entries.back().millis);
    span["duration_hours"] =
        static_cast<double>(entries.back().millis - entries.front().millis) / 3600000.0;
    span["entries"] = static_cast<std::int64_t>(entries.size());
    span["contradictions"] = static_cast<std::int64_t>(contradictions);
    result.findings.push_back(direct(
        "timeline.span", "Case timeline span",
        utc_from_unix_millis(entries.front().millis) + " to " +
            utc_from_unix_millis(entries.back().millis) + " (" +
            std::to_string(static_cast<std::int64_t>(span["duration_hours"].as_double())) + " h)",
        span));
    result.success = true;
    return result;
  }
};

}  // namespace

void register_osint_extra_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<OnionSeal>());
  registry.add(std::make_unique<DorkForge>());
  registry.add(std::make_unique<ChronoWeave>());
}

}  // namespace uiiicrde
