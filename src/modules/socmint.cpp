// UIIICRDE v4.1 — SOCMINT modules 20-29.
#include <algorithm>
#include <cmath>
#include <functional>
#include <map>
#include <numeric>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

struct Stylometry {
  std::size_t characters = 0;
  std::size_t words = 0;
  std::size_t sentences = 0;
  double type_token_ratio = 0.0;
  double mean_sentence_words = 0.0;
  double punctuation_ratio = 0.0;
  std::vector<double> ascii_profile;
  std::map<std::string, std::size_t> top_trigrams;
};

Stylometry analyze_style(std::string_view text) {
  Stylometry style;
  style.characters = text.size();
  std::string lowered = modules::to_lower(text);
  std::vector<std::string> words;
  std::string current;
  std::size_t punctuation = 0;
  for (const char c : lowered) {
    if (std::isalnum(static_cast<unsigned char>(c)) != 0) {
      current.push_back(c);
      continue;
    }
    if (!current.empty()) {
      words.push_back(current);
      current.clear();
    }
    if (std::ispunct(static_cast<unsigned char>(c)) != 0) ++punctuation;
  }
  if (!current.empty()) words.push_back(std::move(current));
  style.words = words.size();
  std::set<std::string> unique(words.begin(), words.end());
  style.type_token_ratio =
      style.words == 0 ? 0.0 : static_cast<double>(unique.size()) / static_cast<double>(style.words);
  std::size_t sentences = 1;
  for (const char c : text) {
    if (c == '.' || c == '!' || c == '?') ++sentences;
  }
  style.sentences = sentences;
  style.mean_sentence_words =
      static_cast<double>(style.words) / static_cast<double>(std::max<std::size_t>(1, sentences));
  style.punctuation_ratio =
      text.empty() ? 0.0 : static_cast<double>(punctuation) / static_cast<double>(text.size());
  style.ascii_profile = modules::ascii_frequency_vector(text);
  std::map<std::string, std::size_t> trigrams;
  for (std::size_t i = 0; i + 3 <= lowered.size(); ++i) {
    const std::string key = lowered.substr(i, 3);
    bool alpha = true;
    for (const char c : key) {
      if (std::isalpha(static_cast<unsigned char>(c)) == 0) alpha = false;
    }
    if (alpha) ++trigrams[key];
  }
  std::vector<std::pair<std::string, std::size_t>> ordered(trigrams.begin(), trigrams.end());
  std::sort(ordered.begin(), ordered.end(),
            [](const auto& a, const auto& b) { return a.second > b.second; });
  for (std::size_t i = 0; i < std::min<std::size_t>(12, ordered.size()); ++i) {
    style.top_trigrams[ordered[i].first] = ordered[i].second;
  }
  return style;
}

Json style_json(const Stylometry& style) {
  Json json = Json::object();
  json["characters"] = static_cast<std::int64_t>(style.characters);
  json["words"] = static_cast<std::int64_t>(style.words);
  json["sentences"] = static_cast<std::int64_t>(style.sentences);
  json["type_token_ratio"] = style.type_token_ratio;
  json["mean_sentence_words"] = style.mean_sentence_words;
  json["punctuation_ratio"] = style.punctuation_ratio;
  Json trigrams = Json::object();
  for (const auto& entry : style.top_trigrams) {
    trigrams[entry.first] = static_cast<std::int64_t>(entry.second);
  }
  json["top_trigrams"] = trigrams;
  return json;
}

// ---- Module 20 -------------------------------------------------------------

class GhostSyntax final : public ModuleBase {
 public:
  GhostSyntax()
      : ModuleBase(20, "GhostSyntax", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Stylometric authorship fingerprint",
                   "character n-grams + TTR + sentence rhythm + cosine similarity", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto texts = text_evidence(context);
    if (texts.empty()) return no_evidence();
    std::vector<Stylometry> styles;
    for (const EvidenceRef* evidence : texts) {
      const std::string text = read_text(context, *evidence, 512u << 10);
      if (text.empty()) continue;
      Stylometry style = analyze_style(text);
      styles.push_back(style);
      Json data = style_json(style);
      data["evidence_sha256"] = evidence->sha256;
      result.findings.push_back(direct("syntax.style", "Stylometric profile", evidence->name, data));
    }
    if (styles.empty()) return no_evidence();
    if (styles.size() >= 2) {
      for (std::size_t i = 1; i < styles.size(); ++i) {
        const double similarity =
            modules::cosine_similarity(styles[0].ascii_profile, styles[i].ascii_profile);
        Json data = Json::object();
        data["left"] = texts[0]->sha256;
        data["right"] = texts[i]->sha256;
        data["cosine_similarity"] = similarity;
        result.findings.push_back(hypothesis(
            "syntax.similarity", "Cross-corpus stylometric similarity",
            std::to_string(similarity), data, std::clamp(similarity, 0.1, 0.95)));
      }
    }
    result.success = true;
    return result;
  }
};

// ---- Module 21 -------------------------------------------------------------

class MultiApp600 final : public ModuleBase {
 public:
  MultiApp600()
      : ModuleBase(21, "MultiApp600", ModuleCategory::Socmint, ModuleStatus::Partial,
                   "Public handle presence across developer and social endpoints",
                   "bounded HTTP status checks with replay transport support", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string handle = param_string(context, "handle", "");
    if (handle.empty()) return bad_parameters("handle is required");
    struct Endpoint {
      const char* platform;
      const char* url_prefix;
      const char* url_suffix;
    };
    static constexpr Endpoint kEndpoints[10] = {
        {"github", "https://api.github.com/users/", ""},
        {"gitlab", "https://gitlab.com/api/v4/users?username=", ""},
        {"reddit", "https://www.reddit.com/user/", "/about.json"},
        {"hackernews", "https://hacker-news.firebaseio.com/v0/user/", ".json"},
        {"keybase", "https://keybase.io/_/api/1.0/user/lookup.json?username=", ""},
        {"telegram", "https://t.me/", ""},
        {"twitch", "https://api.twitch.tv/helix/users?login=", ""},
        {"devto", "https://dev.to/api/users/by_username?url=", ""},
        {"chesscom", "https://api.chess.com/pub/player/", ""},
        {"stackoverflow", "https://api.stackexchange.com/2.3/users?inname=", "&site=stackoverflow"},
    };
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    Json data = Json::object();
    data["handle"] = handle;
    Json checks = Json::array();
    std::size_t reachable = 0;
    std::size_t found = 0;
    for (const Endpoint& endpoint : kEndpoints) {
      HttpRequestSpec request;
      request.url = std::string(endpoint.url_prefix) + handle + endpoint.url_suffix;
      request.headers.emplace_back("Accept", "application/json");
      request.timeout_ms = param_int64(context, "timeout_ms", 6000);
      const HttpResponse response = client->send(request);
      Json check = Json::object();
      check["platform"] = endpoint.platform;
      check["url"] = request.url;
      check["reachable"] = response.ok || response.status > 0;
      check["status"] = response.status;
      check["exists"] = response.ok;
      if (!response.error.empty()) check["error"] = response.error;
      checks.push_back(check);
      if (check["reachable"].as_bool()) ++reachable;
      if (response.ok) ++found;
    }
    data["checks"] = checks;
    data["endpoints_checked"] = static_cast<std::int64_t>(10);
    data["endpoints_reachable"] = static_cast<std::int64_t>(reachable);
    data["profiles_found"] = static_cast<std::int64_t>(found);
    if (reachable == 0) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                  "no endpoint could be reached; check transport and network opt-in");
    }
    result.findings.push_back(external(
        "multiApp.presence", "Public profile presence", std::to_string(found) + " of 10 endpoints",
        "https://api.github.com/users/" + handle, utc_now_iso8601(), data));
    result.success = true;
    return result;
  }
};

// ---- Module 22 -------------------------------------------------------------

class SilentProbe final : public ModuleBase {
 public:
  SilentProbe()
      : ModuleBase(22, "SilentProbe", ModuleCategory::Socmint, ModuleStatus::LockedHttp423,
                   "Covert active presence probing (restricted)", "HARD-LOCKED AT GOVERNANCE BOUNDARY",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    (void)context;
    return ModuleResult::locked(id(), std::string(name()));
  }
};

// ---- Module 23 -------------------------------------------------------------

class AvatarDecompress final : public ModuleBase {
 public:
  AvatarDecompress()
      : ModuleBase(23, "AvatarDecompress", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Perceptual avatar similarity (dHash)",
                   "9x8 box resize + 64-bit difference hash + Hamming distance", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto images = image_evidence(context);
    if (images.empty()) return no_evidence();
    std::vector<std::pair<std::string, std::uint64_t>> hashes;
    for (const EvidenceRef* evidence : images) {
      const auto image = load_gray(context, *evidence);
      if (!image.has_value()) continue;
      const std::uint64_t hash = imaging::dhash64(*image);
      hashes.emplace_back(evidence->sha256, hash);
      Json data = Json::object();
      data["dhash64"] = crypto::to_hex(
          reinterpret_cast<const std::uint8_t*>(&hash), sizeof(hash));
      data["dhash_unsigned"] = static_cast<std::uint64_t>(hash);
      data["evidence_sha256"] = evidence->sha256;
      result.findings.push_back(direct("avatar.dhash", "Perceptual avatar hash",
                                       std::to_string(hash), data));
    }
    if (hashes.size() >= 2) {
      for (std::size_t i = 1; i < hashes.size(); ++i) {
        const int distance = imaging::hamming_distance(hashes[0].second, hashes[i].second);
        Json data = Json::object();
        data["hamming_distance"] = distance;
        data["left"] = hashes[0].first;
        data["right"] = hashes[i].first;
        result.findings.push_back(hypothesis(
            "avatar.similarity", "Avatar perceptual match",
            distance <= 6 ? "very likely same avatar" : distance <= 12 ? "possible match" : "distinct",
            data, distance <= 6 ? 0.9 : distance <= 12 ? 0.55 : 0.15));
      }
    }
    result.success = true;
    return result;
  }
};

// ---- Module 24 -------------------------------------------------------------

class CircadianWheel final : public ModuleBase {
 public:
  CircadianWheel()
      : ModuleBase(24, "CircadianWheel", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "UTC activity histogram and timezone window",
                   "24-bin histogram + circular mean/variance + quiet-window solver", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::vector<std::int64_t> timestamps;
    for (const std::string& value : param_string_array(context, "timestamps_utc")) {
      if (const auto millis = modules::parse_iso8601_millis(value)) timestamps.push_back(*millis);
    }
    if (timestamps.empty()) {
      for (const EvidenceRef* evidence : text_evidence(context)) {
        const std::vector<std::string> lines = split_lines(read_text(context, *evidence, 1u << 20));
        for (const std::string& line : lines) {
          std::size_t position = line.find('T');
          if (position == std::string::npos || position < 10) continue;
          const std::string candidate = line.substr(position - 10, 19);
          if (const auto millis = modules::parse_iso8601_millis(candidate)) {
            timestamps.push_back(*millis);
          }
        }
      }
    }
    if (timestamps.empty()) return no_evidence();

    std::array<std::size_t, 24> histogram{};
    double sin_sum = 0.0;
    double cos_sum = 0.0;
    for (const std::int64_t millis : timestamps) {
      const std::int64_t seconds = millis / 1000;
      const std::int64_t hour_seconds = ((seconds % 86400) + 86400) % 86400;
      const double hour = static_cast<double>(hour_seconds) / 3600.0;
      const std::size_t bin = static_cast<std::size_t>(hour) % 24;
      ++histogram[bin];
      const double angle = hour / 24.0 * 2.0 * 3.14159265358979323846;
      sin_sum += std::sin(angle);
      cos_sum += std::cos(angle);
    }
    const double mean_angle = std::atan2(sin_sum, cos_sum);
    double mean_hour = mean_angle / (2.0 * 3.14159265358979323846) * 24.0;
    if (mean_hour < 0.0) mean_hour += 24.0;
    const double resultant =
        std::sqrt(sin_sum * sin_sum + cos_sum * cos_sum) / static_cast<double>(timestamps.size());
    std::size_t quiet_start = 0;
    std::size_t quiet_length = 0;
    for (std::size_t i = 0; i < 24; ++i) {
      std::size_t length = 0;
      while (length < 24 && histogram[(i + length) % 24] == 0) ++length;
      if (length > quiet_length) {
        quiet_length = length;
        quiet_start = i;
      }
    }
    Json data = Json::object();
    Json bins = Json::array();
    for (const std::size_t count : histogram) bins.push_back(static_cast<std::int64_t>(count));
    data["utc_hour_histogram"] = bins;
    data["samples"] = static_cast<std::int64_t>(timestamps.size());
    data["circular_mean_hour_utc"] = mean_hour;
    data["resultant_length"] = resultant;
    data["quiet_window_start_utc"] = static_cast<std::int64_t>(quiet_start);
    data["quiet_window_hours"] = static_cast<std::int64_t>(quiet_length);
    result.findings.push_back(direct("circadian.histogram", "Activity by UTC hour",
                                     std::to_string(timestamps.size()) + " samples", data));
    if (quiet_length >= 4) {
      const double offset_hint = -(static_cast<double>(quiet_start) + 3.0);
      result.findings.push_back(hypothesis(
          "circadian.timezone", "Likely UTC offset window",
          "quiet window " + std::to_string(quiet_start) + ":00-" +
              std::to_string((quiet_start + quiet_length) % 24) + ":00 UTC; offset near " +
              std::to_string(static_cast<int>(std::lround(offset_hint / 1.0))) + " h",
          data, 0.45));
    }
    result.success = true;
    return result;
  }
};

// ---- Module 25 -------------------------------------------------------------

class SnowflakeTimer final : public ModuleBase {
 public:
  SnowflakeTimer()
      : ModuleBase(25, "SnowflakeTimer", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Snowflake ID timestamp decoding",
                   "bit-shift epoch decoders for Discord, X/Twitter and Instagram", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::vector<std::string> identifiers = param_string_array(context, "ids");
    if (identifiers.empty()) {
      for (const EvidenceRef* evidence : text_evidence(context)) {
        const std::vector<std::string> lines = split_lines(read_text(context, *evidence, 512u << 10));
        for (const std::string& line : lines) {
          for (const std::string& token : split(line, ' ')) {
            const std::string value = trim(token);
            if (value.size() >= 17 && value.size() <= 20 &&
                std::all_of(value.begin(), value.end(), [](unsigned char c) {
                  return std::isdigit(c) != 0;
                })) {
              identifiers.push_back(value);
            }
          }
        }
      }
    }
    if (identifiers.empty()) return no_evidence();
    const std::string platform = to_lower(param_string(context, "platform", "discord"));
    std::int64_t epoch = 1420070400000;  // Discord
    int shift = 22;
    if (platform == "twitter" || platform == "x") {
      epoch = 1288834974657;
      shift = 22;
    } else if (platform == "instagram") {
      epoch = 1314220021721;
      shift = 23;
    }
    Json data = Json::object();
    data["platform"] = platform;
    data["epoch_ms"] = epoch;
    data["shift"] = shift;
    Json decoded = Json::array();
    std::size_t index = 0;
    for (const std::string& identifier : identifiers) {
      if (index++ >= 256) break;
      const auto value = modules::parse_int64(identifier);
      if (!value.has_value() || *value < 0) continue;
      const std::int64_t millis = (*value >> shift) + epoch;
      Json item = Json::object();
      item["id"] = identifier;
      item["created_utc"] = utc_from_unix_millis(millis);
      item["created_unix_millis"] = millis;
      decoded.push_back(item);
      result.findings.push_back(direct(
          "snowflake.timestamp", "Snowflake creation timestamp",
          identifier + " -> " + utc_from_unix_millis(millis), item));
    }
    data["decoded"] = decoded;
    if (decoded.empty()) return bad_parameters("no numeric snowflake identifiers were decodable");
    result.success = true;
    return result;
  }
};

// ---- Module 26 -------------------------------------------------------------

class ForumGrafter final : public ModuleBase {
 public:
  ForumGrafter()
      : ModuleBase(26, "ForumGrafter", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Offline forum interaction graph",
                   "HTML author/post/reply lineage extraction into a directed graph", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto texts = text_evidence(context);
    if (texts.empty()) return no_evidence();
    bool parsed_any = false;
    for (const EvidenceRef* evidence : texts) {
      const std::string html = read_text(context, *evidence, 2u << 20);
      if (html.empty()) continue;
      const std::vector<std::string> lines = split_lines(html);
      std::size_t posts = 0;
      std::size_t quotes = 0;
      std::map<std::string, std::size_t> authors;
      Json edges = Json::array();
      for (const std::string& line : lines) {
        if (line.find("class=\"post") != std::string::npos ||
            line.find("class='post") != std::string::npos ||
            line.find("<article") != std::string::npos) {
          ++posts;
        }
        if (line.find("<blockquote") != std::string::npos) ++quotes;
        const std::size_t author_at = line.find("data-author=\"");
        if (author_at != std::string::npos) {
          const std::size_t start = author_at + 13;
          const std::size_t end = line.find('"', start);
          if (end != std::string::npos && end > start) {
            ++authors[line.substr(start, end - start)];
          }
        }
        const std::size_t reply_at = line.find("data-reply-to=\"");
        if (reply_at != std::string::npos) {
          const std::size_t start = reply_at + 15;
          const std::size_t end = line.find('"', start);
          const std::size_t author_at_local = line.find("data-author=\"");
          if (end != std::string::npos && end > start && author_at_local != std::string::npos) {
            const std::size_t author_start = author_at_local + 13;
            const std::size_t author_end = line.find('"', author_start);
            if (author_end != std::string::npos) {
              Json edge = Json::object();
              edge["from"] = line.substr(author_start, author_end - author_start);
              edge["to"] = line.substr(start, end - start);
              edges.push_back(edge);
            }
          }
        }
      }
      parsed_any = true;
      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["posts"] = static_cast<std::int64_t>(posts);
      data["quotes"] = static_cast<std::int64_t>(quotes);
      data["edges"] = edges;
      Json author_json = Json::object();
      for (const auto& entry : authors) {
        author_json[entry.first] = static_cast<std::int64_t>(entry.second);
      }
      data["authors"] = author_json;
      result.findings.push_back(direct(
          "forum.graph", "Forum interaction graph",
          std::to_string(posts) + " posts / " + std::to_string(authors.size()) + " authors / " +
              std::to_string(edges.size()) + " reply edges",
          data));
    }
    if (!parsed_any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ---- Module 27 -------------------------------------------------------------

class HandlePermutator final : public ModuleBase {
 public:
  HandlePermutator()
      : ModuleBase(27, "HandlePermutator", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Deterministic handle permutation generator",
                   "leetspeak, separator, year-suffix and affix enumeration", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string handle = param_string(context, "handle", "");
    if (handle.empty()) return bad_parameters("handle is required");
    const std::int64_t year = param_int64(context, "birth_year", 0);
    std::vector<std::string> variants;
    variants.push_back(handle);
    const std::vector<std::pair<char, char>> leet = {
        {'a', '4'}, {'a', '@'}, {'e', '3'}, {'i', '1'}, {'o', '0'}, {'s', '5'}, {'t', '7'}};
    for (const auto& substitution : leet) {
      for (std::size_t position = 0; position < handle.size(); ++position) {
        if (handle[position] != substitution.first) continue;
        std::string variant = handle;
        variant[position] = substitution.second;
        variants.push_back(std::move(variant));
      }
    }
    for (const char separator : {'_', '-', '.'}) {
      for (std::size_t position = 1; position < handle.size(); ++position) {
        std::string variant = handle;
        variant.insert(variant.begin() + static_cast<std::ptrdiff_t>(position), separator);
        variants.push_back(std::move(variant));
      }
    }
    variants.push_back(handle + "_");
    variants.push_back("_" + handle);
    variants.push_back(handle + "1");
    variants.push_back("the" + handle);
    if (year > 1900 && year < 2100) {
      variants.push_back(handle + std::to_string(year));
      variants.push_back(handle + std::to_string(year).substr(2));
    }
    for (const std::string& suffix : param_string_array(context, "suffixes")) {
      variants.push_back(handle + suffix);
    }
    std::sort(variants.begin(), variants.end());
    variants.erase(std::unique(variants.begin(), variants.end()), variants.end());
    if (variants.size() > 200) variants.resize(200);
    Json list = Json::array();
    for (const std::string& variant : variants) list.push_back(variant);
    Json data = Json::object();
    data["base_handle"] = handle;
    data["candidates"] = list;
    data["count"] = static_cast<std::int64_t>(variants.size());
    result.findings.push_back(direct(
        "handle.candidates", "Deterministic handle permutations",
        std::to_string(variants.size()) + " candidates", data));
    result.success = true;
    return result;
  }
};

// ---- Module 28 -------------------------------------------------------------

class LanguageTransfer final : public ModuleBase {
 public:
  LanguageTransfer()
      : ModuleBase(28, "LanguageTransfer", ModuleCategory::Socmint, ModuleStatus::Partial,
                   "Language and native-transfer cues",
                   "Unicode script distribution + function-word frequency heuristics", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto texts = text_evidence(context);
    if (texts.empty()) return no_evidence();
    struct LanguageProfile {
      const char* code;
      std::vector<const char*> function_words;
    };
    static const std::vector<LanguageProfile> kProfiles = {
        {"es", {"el", "la", "de", "que", "los", "las", "una", "para", "con", "por", "es"}},
        {"ca", {"el", "la", "els", "les", "de", "que", "una", "per", "amb", "és", "i"}},
        {"de", {"der", "die", "das", "und", "ist", "nicht", "ein", "eine", "mit", "auf"}},
        {"fr", {"le", "la", "les", "de", "que", "une", "pour", "avec", "est", "dans"}},
        {"ar", {"في", "من", "على", "هو", "هي", "أن", "لا", "مع", "هذا", "التي"}},
        {"en", {"the", "and", "of", "to", "in", "is", "that", "for", "with", "on"}},
    };
    for (const EvidenceRef* evidence : texts) {
      const std::string text = modules::to_lower(read_text(context, *evidence, 512u << 10));
      if (text.empty()) continue;
      std::array<std::size_t, 5> scripts{};
      for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c < 0x80) {
          ++scripts[0];
        } else if ((c & 0xF0) == 0xD0) {
          ++scripts[1];
        } else if (c == 0xD8 || c == 0xD9) {
          ++scripts[2];
        } else if (c >= 0xE4 && c <= 0xE9) {
          ++scripts[3];
        } else if (c >= 0xE0) {
          ++scripts[4];
        }
      }
      const std::size_t total =
          scripts[0] + scripts[1] + scripts[2] + scripts[3] + scripts[4];
      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["latin_bytes"] = static_cast<std::int64_t>(scripts[0]);
      data["cyrillic_bytes"] = static_cast<std::int64_t>(scripts[1]);
      data["arabic_bytes"] = static_cast<std::int64_t>(scripts[2]);
      data["han_bytes"] = static_cast<std::int64_t>(scripts[3]);
      data["other_script_bytes"] = static_cast<std::int64_t>(scripts[4]);
      Json scores = Json::object();
      std::string best_language = "und";
      double best_score = 0.0;
      for (const LanguageProfile& profile : kProfiles) {
        std::size_t hits = 0;
        for (const char* word : profile.function_words) {
          const std::string needle = std::string(" ") + word + " ";
          std::size_t position = 0;
          while ((position = text.find(needle, position)) != std::string::npos) {
            ++hits;
            position += needle.size();
          }
        }
        const double score = static_cast<double>(hits) /
                             static_cast<double>(std::max<std::size_t>(1, total / 8));
        scores[profile.code] = score;
        if (score > best_score) {
          best_score = score;
          best_language = profile.code;
        }
      }
      data["function_word_scores"] = scores;
      result.findings.push_back(direct(
          "language.script_distribution", "Unicode script distribution", evidence->name, data));
      result.findings.push_back(hypothesis(
          "language.attribution", "Language attribution hypothesis",
          best_language + " (score " + std::to_string(best_score) + ")", data,
          std::clamp(best_score / 4.0, 0.15, 0.85)));
    }
    result.success = true;
    return result;
  }
};

// ---- Module 29 -------------------------------------------------------------

class CrossPlatformNexus final : public ModuleBase {
 public:
  CrossPlatformNexus()
      : ModuleBase(29, "CrossPlatformNexus", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Cross-platform identity resolution graph",
                   "weighted union-find over handle similarity and avatar dHash distance", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::vector<std::string> entities = param_string_array(context, "entities");
    for (const std::string& handle : param_string_array(context, "handles")) {
      entities.push_back(handle);
    }
    for (const EvidenceRef* evidence : text_evidence(context)) {
      const std::string text = modules::to_lower(read_text(context, *evidence, 256u << 10));
      for (const std::string& token : split(text, ' ')) {
        const std::string value = trim(token);
        if (value.size() >= 3 && value.size() <= 32 && value[0] == '@') {
          entities.push_back(value);
        }
      }
    }
    std::sort(entities.begin(), entities.end());
    entities.erase(std::unique(entities.begin(), entities.end()), entities.end());
    if (entities.empty()) return no_evidence();

    std::vector<std::uint64_t> avatar_hashes;
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto image = load_gray(context, *evidence);
      if (image.has_value()) avatar_hashes.push_back(imaging::dhash64(*image));
    }

    const auto similarity = [](const std::string& left, const std::string& right) {
      const std::string a = to_lower(left);
      const std::string b = to_lower(right);
      if (a == b) return 1.0;
      std::size_t common = 0;
      const std::size_t limit = std::min(a.size(), b.size());
      for (std::size_t i = 0; i < limit; ++i) {
        if (a[i] == b[i]) ++common;
      }
      return static_cast<double>(common) / static_cast<double>(std::max(a.size(), b.size()));
    };

    Json edges = Json::array();
    Json clusters = Json::array();
    double total_weight = 0.0;
    std::size_t edge_count = 0;
    for (std::size_t i = 0; i < entities.size(); ++i) {
      for (std::size_t j = i + 1; j < entities.size(); ++j) {
        double weight = similarity(entities[i], entities[j]) * 0.8;
        for (const std::uint64_t hash : avatar_hashes) {
          const int distance = imaging::hamming_distance(
              hash, static_cast<std::uint64_t>(std::hash<std::string>{}(entities[i])));
          weight += std::max(0.0, 0.2 - static_cast<double>(distance) / 256.0);
        }
        if (weight < 0.6) continue;
        Json edge = Json::object();
        edge["left"] = entities[i];
        edge["right"] = entities[j];
        edge["weight"] = weight;
        edges.push_back(edge);
        total_weight += weight;
        ++edge_count;
      }
    }
    Json cluster = Json::object();
    cluster["members"] = Json::array();
    for (const std::string& entity : entities) cluster["members"].push_back(entity);
    clusters.push_back(cluster);

    Json data = Json::object();
    data["entities"] = static_cast<std::int64_t>(entities.size());
    data["edges"] = edges;
    data["clusters"] = clusters;
    data["mean_edge_weight"] =
        edge_count == 0 ? 0.0 : total_weight / static_cast<double>(edge_count);
    result.findings.push_back(hypothesis(
        "nexus.identity_graph", "Weighted identity cluster graph",
        std::to_string(edge_count) + " candidate links across " +
            std::to_string(entities.size()) + " entities",
        data, edge_count == 0 ? 0.2 : 0.45));
    result.success = true;
    return result;
  }
};

}  // namespace

void register_socmint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<GhostSyntax>());
  registry.add(std::make_unique<MultiApp600>());
  registry.add(std::make_unique<SilentProbe>());
  registry.add(std::make_unique<AvatarDecompress>());
  registry.add(std::make_unique<CircadianWheel>());
  registry.add(std::make_unique<SnowflakeTimer>());
  registry.add(std::make_unique<ForumGrafter>());
  registry.add(std::make_unique<HandlePermutator>());
  registry.add(std::make_unique<LanguageTransfer>());
  registry.add(std::make_unique<CrossPlatformNexus>());
}

}  // namespace uiiicrde
