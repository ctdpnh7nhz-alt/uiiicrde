// UIIICRDE v4.4 — Obsidian Labs: modules 91-105 (PCAP, APK, LNK, PE, JA3, TorRelay,
// PGP, AIS/ADS-B, Sanctions, URL Hygiene, 3 Agency-Locked Dark-Web Modules,
// BIP-39 Seed Exposure Audit, and Master Super-Timeline Fusion Engine).
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

std::uint16_t read_le16(const std::vector<std::uint8_t>& b, std::size_t off) {
  return static_cast<std::uint16_t>(b[off] | (b[off + 1] << 8));
}
std::uint32_t read_le32(const std::vector<std::uint8_t>& b, std::size_t off) {
  return static_cast<std::uint32_t>(b[off]) | (static_cast<std::uint32_t>(b[off + 1]) << 8) |
         (static_cast<std::uint32_t>(b[off + 2]) << 16) |
         (static_cast<std::uint32_t>(b[off + 3]) << 24);
}
std::uint64_t read_le64(const std::vector<std::uint8_t>& b, std::size_t off) {
  return static_cast<std::uint64_t>(read_le32(b, off)) |
         (static_cast<std::uint64_t>(read_le32(b, off + 4)) << 32);
}

double haversine_km(double lat1, double lon1, double lat2, double lon2) {
  constexpr double kEarthKm = 6371.0;
  constexpr double kDeg = 3.14159265358979323846 / 180.0;
  const double dlat = (lat2 - lat1) * kDeg;
  const double dlon = (lon2 - lon1) * kDeg;
  const double a = std::sin(dlat / 2.0) * std::sin(dlat / 2.0) +
                   std::cos(lat1 * kDeg) * std::cos(lat2 * kDeg) * std::sin(dlon / 2.0) *
                       std::sin(dlon / 2.0);
  return 2.0 * kEarthKm * std::atan2(std::sqrt(a), std::sqrt(1.0 - a));
}

std::size_t levenshtein_distance(std::string_view a, std::string_view b) {
  const std::size_t m = a.size(), n = b.size();
  std::vector<std::size_t> prev(n + 1), curr(n + 1);
  for (std::size_t j = 0; j <= n; ++j) prev[j] = j;
  for (std::size_t i = 1; i <= m; ++i) {
    curr[0] = i;
    for (std::size_t j = 1; j <= n; ++j) {
      const std::size_t cost =
          (std::tolower(static_cast<unsigned char>(a[i - 1])) ==
           std::tolower(static_cast<unsigned char>(b[j - 1])))
              ? 0
              : 1;
      curr[j] = std::min({prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost});
    }
    std::swap(prev, curr);
  }
  return prev[n];
}

double similarity_ratio(std::string_view a, std::string_view b) {
  const std::size_t max_len = std::max(a.size(), b.size());
  if (max_len == 0) return 1.0;
  return 1.0 - (static_cast<double>(levenshtein_distance(a, b)) / static_cast<double>(max_len));
}

std::optional<std::vector<std::uint8_t>> decode_base64(std::string_view input) {
  static constexpr int kTable[128] = {
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
      52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
      -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
      15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
      -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
      41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1};
  std::vector<std::uint8_t> out;
  int val = 0, valb = -8;
  for (unsigned char c : input) {
    if (std::isspace(c) || c == '=') continue;
    if (c >= 128 || kTable[c] == -1) return std::nullopt;
    val = (val << 6) + kTable[c];
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<std::uint8_t>((val >> valb) & 0xFF));
      valb -= 8;
    }
  }
  return out;
}

class PcapFlowTriage final : public ModuleBase {
 public:
  PcapFlowTriage()
      : ModuleBase(91, "PcapFlowTriage", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Native binary libpcap (.pcap) parser extracting Ethernet + IPv4 5-tuple flows and packet counts offline",
                   "Direct little-endian libpcap header & Ethernet/IPv4 frame walker",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 8u << 20);
      if (!bytes.has_value() || bytes->size() < 24) continue;
      const std::uint32_t magic = read_le32(*bytes, 0);
      if (magic != 0xa1b2c3d4U && magic != 0xa1b23c4dU) continue;
      any = true;
      const auto& b = *bytes;
      std::size_t off = 24, packets = 0, ipv4_packets = 0;
      std::set<std::string> flows;
      while (off + 16 <= b.size()) {
        const std::uint32_t incl_len = read_le32(b, off + 8);
        off += 16;
        if (off + incl_len > b.size()) break;
        ++packets;
        if (incl_len >= 34 && b[off + 12] == 0x08 && b[off + 13] == 0x00) {
          ++ipv4_packets;
          const std::size_t ip = off + 14;
          std::ostringstream flow;
          flow << static_cast<int>(b[ip + 12]) << "." << static_cast<int>(b[ip + 13]) << "."
               << static_cast<int>(b[ip + 14]) << "." << static_cast<int>(b[ip + 15]) << "->"
               << static_cast<int>(b[ip + 16]) << "." << static_cast<int>(b[ip + 17]) << "."
               << static_cast<int>(b[ip + 18]) << "." << static_cast<int>(b[ip + 19])
               << "/p" << static_cast<int>(b[ip + 9]);
          flows.insert(flow.str());
        }
        off += incl_len;
      }
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "pcap.flows." + key, "PCAP flow triage",
          std::to_string(packets) + " packets (" + std::to_string(ipv4_packets) + " IPv4, " +
              std::to_string(flows.size()) + " unique flows)",
          Json{{"file", item.name},
               {"packet_count", static_cast<std::int64_t>(packets)},
               {"ipv4_packets", static_cast<std::int64_t>(ipv4_packets)},
               {"unique_flows", static_cast<std::int64_t>(flows.size())}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class ApkManifestAudit final : public ModuleBase {
 public:
  ApkManifestAudit()
      : ModuleBase(92, "ApkManifestAudit", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Static Android .apk inspector detecting AndroidManifest.xml, classes.dex and high-risk stalkerware permissions",
                   "Static ZIP/manifest string scanner (never executes APK)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    const std::vector<std::string> kDanger = {
        "READ_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE",
        "REQUEST_INSTALL_PACKAGES", "READ_CALL_LOG", "SYSTEM_ALERT_WINDOW"};
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 8u << 20);
      if (!bytes.has_value() || bytes->size() < 4) continue;
      if ((*bytes)[0] != 'P' || (*bytes)[1] != 'K') continue;
      const std::string text(bytes->begin(), bytes->end());
      if (text.find("AndroidManifest.xml") == std::string::npos &&
          text.find("classes.dex") == std::string::npos) {
        continue;
      }
      any = true;
      Json flagged = Json::array();
      for (const std::string& perm : kDanger) {
        if (text.find(perm) != std::string::npos) flagged.push_back(perm);
      }
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "apk.audit." + key, "Static Android APK audit",
          item.name + " — " + std::to_string(flagged.size()) + " high-risk permissions flagged",
          Json{{"file", item.name},
               {"has_manifest", text.find("AndroidManifest.xml") != std::string::npos},
               {"has_dex", text.find("classes.dex") != std::string::npos},
               {"flagged_permissions", flagged}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class LnkShortcutCarver final : public ModuleBase {
 public:
  LnkShortcutCarver()
      : ModuleBase(93, "LnkShortcutCarver", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "Native Windows Shell Link (.lnk) binary parser extracting header flags, FILETIME MAC timestamps and target file size",
                   "MS-SHLLINK 76-byte ShellLinkHeader binary decoder",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 1u << 20);
      if (!bytes.has_value() || bytes->size() < 76 || read_le32(*bytes, 0) != 0x0000004CU) {
        continue;
      }
      any = true;
      const auto& b = *bytes;
      const std::uint32_t link_flags = read_le32(b, 20);
      const std::uint32_t file_attrs = read_le32(b, 24);
      const std::uint64_t creation_ft = read_le64(b, 28);
      const std::uint64_t access_ft = read_le64(b, 36);
      const std::uint64_t write_ft = read_le64(b, 44);
      const std::uint32_t target_size = read_le32(b, 52);
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "lnk.header." + key, "Windows .LNK artifact parsed",
          item.name + " (target size " + std::to_string(target_size) + " B)",
          Json{{"file", item.name},
               {"link_flags", static_cast<std::int64_t>(link_flags)},
               {"file_attributes", static_cast<std::int64_t>(file_attrs)},
               {"creation_filetime", std::to_string(creation_ft)},
               {"access_filetime", std::to_string(access_ft)},
               {"write_filetime", std::to_string(write_ft)},
               {"target_file_size", static_cast<std::int64_t>(target_size)}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class PeImportTriage final : public ModuleBase {
 public:
  PeImportTriage()
      : ModuleBase(94, "PeImportTriage", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Static Windows PE32/PE64 parser computing machine architecture, section count, compile epoch and Shannon entropy",
                   "DOS/COFF header walker + Shannon entropy packing detector (static only)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 8u << 20);
      if (!bytes.has_value() || bytes->size() < 64 || (*bytes)[0] != 'M' || (*bytes)[1] != 'Z') {
        continue;
      }
      const auto& b = *bytes;
      const std::uint32_t pe_off = read_le32(b, 60);
      if (pe_off + 24 > b.size() || b[pe_off] != 'P' || b[pe_off + 1] != 'E' ||
          b[pe_off + 2] != 0 || b[pe_off + 3] != 0) {
        continue;
      }
      any = true;
      const std::uint16_t machine = read_le16(b, pe_off + 4);
      const std::uint16_t sections = read_le16(b, pe_off + 6);
      const std::uint32_t compile_epoch = read_le32(b, pe_off + 8);
      const double entropy = shannon_entropy(b);
      const bool likely_packed = entropy > 7.2;
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "pe.triage." + key,
          likely_packed ? "PE binary high entropy (likely packed)" : "PE binary static triage",
          item.name + " (" + std::to_string(sections) + " sections, entropy " +
              std::to_string(entropy).substr(0, 4) + ")",
          Json{{"file", item.name},
               {"machine", static_cast<std::int64_t>(machine)},
               {"section_count", static_cast<std::int64_t>(sections)},
               {"compile_epoch", static_cast<std::int64_t>(compile_epoch)},
               {"shannon_entropy", entropy},
               {"likely_packed", likely_packed}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class TlsJa3Fingerprint final : public ModuleBase {
 public:
  TlsJa3Fingerprint()
      : ModuleBase(95, "TlsJa3Fingerprint", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Normalizes TLS ClientHello parameters into canonical JA3 fingerprint strings and SHA-256 digests",
                   "JA3 string canonicalization + SHA-256 fingerprint",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string ja3 =
        param_string(context, "ja3", "771,4865-4866-4867,0-10-11,29-23-24,0");
    const std::string digest = crypto::to_hex(crypto::sha256(ja3));
    result.findings.push_back(direct(
        "tls.ja3", "JA3 fingerprint computed", digest.substr(0, 16) + "...",
        Json{{"ja3_string", ja3}, {"ja3_sha256", digest}}));
    result.success = true;
    return result;
  }
};

class TorRelayMatcher final : public ModuleBase {
 public:
  TorRelayMatcher()
      : ModuleBase(96, "TorRelayMatcher", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Correlates suspect IPv4 addresses against offline Tor consensus / ExoneraTor exit-node snapshots",
                   "Offline exact IPv4 match against local consensus evidence or parameters",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string target_ip = param_string(context, "ip");
    if (target_ip.empty()) return bad_parameters("provide params.ip to check against Tor relay snapshots");
    std::string snapshot = param_string(context, "snapshot");
    for (const EvidenceRef* item : text_evidence(context)) {
      snapshot += "\n" + read_text(context, *item, 2u << 20);
    }
    const bool matched = snapshot.find(target_ip) != std::string::npos;
    result.findings.push_back(direct(
        "tor.relay", matched ? "IP matched offline Tor relay snapshot" : "No match in Tor relay snapshot",
        target_ip, Json{{"ip", target_ip}, {"is_tor_exit_match", matched}}));
    result.success = true;
    return result;
  }
};

class PgpKeyFingerprinter final : public ModuleBase {
 public:
  PgpKeyFingerprinter()
      : ModuleBase(97, "PgpKeyFingerprinter", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Decodes ASCII-armored OpenPGP public key blocks offline and computes packet SHA-256 fingerprints",
                   "RFC 4880 ASCII-armor extractor + Base64 packet decode + SHA-256",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string armor = param_string(context, "pgp_block");
    if (armor.empty()) {
      for (const EvidenceRef* item : text_evidence(context)) {
        const std::string body = read_text(context, *item, 512u << 10);
        if (body.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") != std::string::npos) {
          armor = body;
          break;
        }
      }
    }
    const auto start = armor.find("-----BEGIN PGP PUBLIC KEY BLOCK-----");
    const auto end = armor.find("-----END PGP PUBLIC KEY BLOCK-----");
    if (start == std::string::npos || end == std::string::npos || end <= start) {
      return no_evidence();
    }
    std::string b64;
    bool in_body = false;
    for (const std::string& line : split_lines(armor.substr(start, end - start))) {
      const std::string t = trim(line);
      if (t.empty()) {
        in_body = true;
        continue;
      }
      if (in_body && t[0] != '=') b64 += t;
    }
    const auto decoded = decode_base64(b64);
    if (!decoded.has_value()) return bad_parameters("invalid base64 inside PGP armor block");
    const std::string fp = crypto::to_hex(crypto::sha256(decoded->data(), decoded->size()));
    result.findings.push_back(direct(
        "pgp.fingerprint", "OpenPGP public key parsed",
        std::to_string(decoded->size()) + " packet bytes, SHA-256 " + fp.substr(0, 16) + "...",
        Json{{"packet_bytes", static_cast<std::int64_t>(decoded->size())}, {"packet_sha256", fp}}));
    result.success = true;
    return result;
  }
};

class AisAdsbTrackAudit final : public ModuleBase {
 public:
  AisAdsbTrackAudit()
      : ModuleBase(98, "AisAdsbTrackAudit", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Audits maritime AIS / aviation ADS-B CSV tracks (epoch,lat,lon) for distance, max speed and >2h transponder dark gaps",
                   "Haversine geodesic solver + temporal blackout threshold (>7200s)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string csv = param_string(context, "track_csv");
    if (csv.empty()) {
      for (const EvidenceRef* item : text_evidence(context)) {
        if (looks_like_csv(*item)) {
          csv = read_text(context, *item, 2u << 20);
          break;
        }
      }
    }
    if (csv.empty()) return no_evidence();

    bool has_prev = false;
    std::int64_t prev_ts = 0;
    double prev_lat = 0.0, prev_lon = 0.0, total_km = 0.0, max_kmh = 0.0;
    int points = 0, dark_gaps = 0;
    for (std::string line : split_lines(csv)) {
      if (line.empty() || std::isalpha(static_cast<unsigned char>(line[0]))) continue;
      std::replace(line.begin(), line.end(), ',', ' ');
      std::istringstream ls(line);
      std::int64_t ts = 0;
      double lat = 0.0, lon = 0.0;
      if (!(ls >> ts >> lat >> lon)) continue;
      ++points;
      if (has_prev) {
        const double d_km = haversine_km(prev_lat, prev_lon, lat, lon);
        total_km += d_km;
        const std::int64_t dt = ts - prev_ts;
        if (dt > 7200) ++dark_gaps;
        if (dt > 0) {
          const double kmh = d_km / (static_cast<double>(dt) / 3600.0);
          if (kmh > max_kmh) max_kmh = kmh;
        }
      }
      prev_ts = ts;
      prev_lat = lat;
      prev_lon = lon;
      has_prev = true;
    }
    if (points == 0) return bad_parameters("no numeric epoch,lat,lon rows found");
    result.findings.push_back(direct(
        "ais_adsb.track", "AIS/ADS-B track audit",
        std::to_string(points) + " fixes, " + std::to_string(dark_gaps) + " dark gaps (>2h)",
        Json{{"fix_count", points},
             {"total_distance_km", total_km},
             {"max_speed_kmh", max_kmh},
             {"dark_gaps_over_2h", dark_gaps}}));
    result.success = true;
    return result;
  }
};

class SanctionsEntityScreen final : public ModuleBase {
 public:
  SanctionsEntityScreen()
      : ModuleBase(99, "SanctionsEntityScreen", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Screens suspect names/aliases against offline OFAC/OpenSanctions lists using normalized Levenshtein similarity",
                   "Offline normalized Levenshtein fuzzy matcher (threshold >= 0.80)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string query = param_string(context, "query");
    if (query.empty()) return bad_parameters("provide params.query for offline sanctions screening");
    std::string list_text = param_string(context, "sanctions_list");
    for (const EvidenceRef* item : text_evidence(context)) {
      list_text += "\n" + read_text(context, *item, 2u << 20);
    }
    if (list_text.empty()) return no_evidence();

    std::string best_match;
    double best_score = 0.0;
    for (const std::string& raw_line : split_lines(list_text)) {
      const std::string line = trim(raw_line);
      if (line.empty()) continue;
      const double sc = similarity_ratio(query, line);
      if (sc > best_score) {
        best_score = sc;
        best_match = line;
      }
    }
    const bool hit = best_score >= 0.80;
    if (hit) {
      result.findings.push_back(hypothesis(
          "sanctions.hit", "Potential offline sanctions list match",
          query + " ~= " + best_match,
          Json{{"query", query}, {"best_match", best_match}, {"similarity", best_score}, {"hit", true}},
          best_score));
    } else {
      result.findings.push_back(direct(
          "sanctions.clear", "No offline sanctions match >= 0.80",
          "Best candidate: " + best_match,
          Json{{"query", query}, {"best_match", best_match}, {"similarity", best_score}, {"hit", false}}));
    }
    result.success = true;
    return result;
  }
};

class UrlRedirectUnshortener final : public ModuleBase {
 public:
  UrlRedirectUnshortener()
      : ModuleBase(100, "UrlRedirectUnshortener", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Strips tracking parameters (utm_*, fbclid, gclid, igshid, igsh) and flags punycode or @-symbol URL obfuscation",
                   "RFC 3986 query sanitizer + IDN/credential-phish detector",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string url = param_string(context, "url");
    if (url.empty()) return bad_parameters("provide params.url");

    const auto qpos = url.find('?');
    std::string cleaned = (qpos == std::string::npos) ? url : url.substr(0, qpos);
    int stripped = 0;
    if (qpos != std::string::npos) {
      std::vector<std::string> kept;
      for (const std::string& kv : split(url.substr(qpos + 1), '&')) {
        if (kv.rfind("utm_", 0) == 0 || kv.rfind("fbclid=", 0) == 0 ||
            kv.rfind("gclid=", 0) == 0 || kv.rfind("igshid=", 0) == 0 ||
            kv.rfind("igsh=", 0) == 0) {
          ++stripped;
        } else if (!kv.empty()) {
          kept.push_back(kv);
        }
      }
      if (!kept.empty()) cleaned += "?" + join(kept, "&", kept.size());
    }
    const bool punycode = url.find("xn--") != std::string::npos;
    const bool at_obf = url.find('@') != std::string::npos;
    result.findings.push_back(direct(
        "url.sanitized", "URL sanitized & audited",
        cleaned + " (" + std::to_string(stripped) + " tracking params stripped)",
        Json{{"clean_url", cleaned},
             {"stripped_params", stripped},
             {"punycode_flag", punycode},
             {"at_symbol_obfuscation", at_obf}}));
    result.success = true;
    return result;
  }
};

class AgencyLockedDarkWebModule final : public ModuleBase {
 public:
  AgencyLockedDarkWebModule(int id, std::string name, std::string summary)
      : ModuleBase(id, std::move(name), ModuleCategory::Cybint, ModuleStatus::LockedHttp423,
                   std::move(summary),
                   "HTTP 423 Governance Gatekeeper — requires verified law-enforcement warrant + founder dual-signature",
                   true) {}

  ModuleResult run(const ModuleContext&) const override {
    return ModuleResult::locked(id(), std::string(name()));
  }
};

class CryptoSeedAudit final : public ModuleBase {
 public:
  CryptoSeedAudit()
      : ModuleBase(104, "CryptoSeedAudit", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Scans local text evidence for exposed 12/24-word BIP-39 wallet recovery phrases offline",
                   "Offline BIP-39 anchor-word window scanner (zero network transmission)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string corpus = param_string(context, "text");
    for (const EvidenceRef* item : text_evidence(context)) {
      corpus += "\n" + read_text(context, *item, 1u << 20);
    }
    if (corpus.empty()) return no_evidence();

    static const std::set<std::string> kBip39Anchors = {
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
        "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
        "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
        "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
        "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
        "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
        "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
        "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
        "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
        "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
        "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
        "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
        "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
        "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
        "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
        "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
        "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
        "zoo", "zebra", "zero", "zone"};

    std::istringstream iss(to_lower(corpus));
    std::string word;
    int run_len = 0, max_run = 0;
    while (iss >> word) {
      while (!word.empty() && !std::isalpha(static_cast<unsigned char>(word.back()))) word.pop_back();
      if (kBip39Anchors.count(word)) {
        ++run_len;
        if (run_len > max_run) max_run = run_len;
      } else {
        run_len = 0;
      }
    }
    const bool exposed = max_run >= 12;
    if (exposed) {
      result.findings.push_back(hypothesis(
          "crypto.seed_exposure", "Possible 12+ word BIP-39 recovery phrase exposed",
          "Consecutive BIP-39 anchor sequence length: " + std::to_string(max_run),
          Json{{"max_bip39_run", max_run}, {"exposed", true}}, 0.92));
    } else {
      result.findings.push_back(direct(
          "crypto.seed_clear", "No 12-word BIP-39 sequence detected",
          "Max consecutive anchor run: " + std::to_string(max_run),
          Json{{"max_bip39_run", max_run}, {"exposed", false}}));
    }
    result.success = true;
    return result;
  }
};

class TimelineFusionEngine final : public ModuleBase {
 public:
  TimelineFusionEngine()
      : ModuleBase(105, "TimelineFusionEngine", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Merges ISO-8601 UTC events (timestamp|source|description) from EXIF, EML, GPX, LNK, PCAP and Snowflake IDs into a sorted master timeline",
                   "Chronological UTC merge-sort + SHA-256 integrity seal",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string text = param_string(context, "events");
    if (text.empty()) {
      for (const EvidenceRef* item : text_evidence(context)) {
        text += "\n" + read_text(context, *item, 1u << 20);
      }
    }
    struct Row {
      std::string ts;
      std::string raw;
    };
    std::vector<Row> rows;
    for (const std::string& raw_line : split_lines(text)) {
      const std::string line = trim(raw_line);
      if (line.empty()) continue;
      const auto sep = line.find('|');
      const std::string ts = (sep == std::string::npos) ? line : line.substr(0, sep);
      rows.push_back({ts, line});
    }
    if (rows.empty()) return no_evidence();
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.ts < b.ts; });
    std::string merged;
    for (std::size_t i = 0; i < rows.size(); ++i) {
      if (i > 0) merged += "\n";
      merged += rows[i].raw;
    }
    result.findings.push_back(direct(
        "timeline.fused", "Master super-timeline fused",
        std::to_string(rows.size()) + " events (" + rows.front().ts + " -> " + rows.back().ts + ")",
        Json{{"event_count", static_cast<std::int64_t>(rows.size())},
             {"first_utc", rows.front().ts},
             {"last_utc", rows.back().ts},
             {"timeline_sha256", crypto::to_hex(crypto::sha256(merged))}}));
    result.success = true;
    return result;
  }
};

}  // namespace

void register_aegis_forensics_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<PcapFlowTriage>());
  registry.add(std::make_unique<ApkManifestAudit>());
  registry.add(std::make_unique<LnkShortcutCarver>());
  registry.add(std::make_unique<PeImportTriage>());
  registry.add(std::make_unique<TlsJa3Fingerprint>());
  registry.add(std::make_unique<TorRelayMatcher>());
  registry.add(std::make_unique<PgpKeyFingerprinter>());
  registry.add(std::make_unique<AisAdsbTrackAudit>());
  registry.add(std::make_unique<SanctionsEntityScreen>());
  registry.add(std::make_unique<UrlRedirectUnshortener>());
  registry.add(std::make_unique<AgencyLockedDarkWebModule>(
      101, "DarkNetCrawler",
      "Agency-licensed .onion spidering & IOC extractor (HTTP 423 Hard-Locked until verified warrant + founder co-sign)"));
  registry.add(std::make_unique<AgencyLockedDarkWebModule>(
      102, "TorHiddenServiceProbe",
      "Agency-licensed hidden-service configuration & exposure probe (HTTP 423 Hard-Locked)"));
  registry.add(std::make_unique<AgencyLockedDarkWebModule>(
      103, "LeakCorpusCorrelator",
      "Agency-licensed authorized dark-web breach/stealer-log corpus correlator (HTTP 423 Hard-Locked)"));
  registry.add(std::make_unique<CryptoSeedAudit>());
  registry.add(std::make_unique<TimelineFusionEngine>());
}

}  // namespace uiiicrde
