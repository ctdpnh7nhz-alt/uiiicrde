// UIIICRDE v4.4 — Obsidian Labs: modules 81-90 (Forensic Interchange, NIST CFTT
// Validation, C2PA Provenance, Progressive JPEG, WARC/HAR, PDF, MBOX, QR).
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <sstream>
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

bool bytes_contains(const std::vector<std::uint8_t>& buf, std::string_view needle) {
  if (needle.empty() || buf.size() < needle.size()) return false;
  return std::search(buf.begin(), buf.end(), needle.begin(), needle.end()) != buf.end();
}

std::size_t count_occurrences(std::string_view haystack, std::string_view needle) {
  if (needle.empty()) return 0;
  std::size_t count = 0;
  std::size_t pos = 0;
  while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
    ++count;
    pos += needle.size();
  }
  return count;
}

std::string deterministic_uuid(std::string_view seed) {
  auto h = crypto::sha256(seed);
  h[6] = static_cast<std::uint8_t>((h[6] & 0x0Fu) | 0x40u);
  h[8] = static_cast<std::uint8_t>((h[8] & 0x3Fu) | 0x80u);
  const std::string hex = crypto::to_hex(h.data(), 16);
  return hex.substr(0, 8) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4) + "-" +
         hex.substr(16, 4) + "-" + hex.substr(20, 12);
}

class CaseUcoExporter final : public ModuleBase {
 public:
  CaseUcoExporter()
      : ModuleBase(81, "CaseUcoExporter", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Exports case evidence and dual hashes into CASE 1.0 / UCO JSON-LD for AXIOM, EnCase and eCODEX labs",
                   "Deterministic CASE/UCO JSON-LD graph synthesis with SHA-256 and BLAKE3 HashFacets",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string case_id = context.case_id.empty() ? "CASE-UNSPECIFIED" : context.case_id;
    const std::string inv_id = "kb:investigation-" + deterministic_uuid("case:" + case_id);

    Json graph = Json::array();
    Json inv = Json::object();
    inv["@id"] = inv_id;
    inv["@type"] = "case-investigation:Investigation";
    inv["case-investigation:focus"] = case_id;
    graph.push_back(inv);

    for (const EvidenceRef& item : context.evidence) {
      Json obs = Json::object();
      obs["@id"] = "kb:observable-" + deterministic_uuid("obs:" + item.sha256);
      obs["@type"] = "uco-observable:ObservableObject";
      obs["name"] = item.name;
      obs["size_bytes"] = item.byte_size;
      obs["sha256"] = item.sha256;
      obs["blake3"] = item.blake3;
      graph.push_back(obs);
    }

    Json bundle = Json::object();
    bundle["@context"] = Json{
        {"case-investigation", "https://ontology.caseontology.org/case/investigation/"},
        {"uco-observable", "https://ontology.unifiedcyberontology.org/uco/observable/"},
        {"uco-types", "https://ontology.unifiedcyberontology.org/uco/types/"}};
    bundle["@graph"] = graph;

    result.findings.push_back(direct(
        "case_uco.bundle", "CASE 1.0 / UCO JSON-LD bundle",
        std::to_string(context.evidence.size()) + " observables serialized for " + case_id,
        Json{{"investigation_id", inv_id},
             {"observable_count", static_cast<std::int64_t>(context.evidence.size())},
             {"standard", "https://caseontology.org/ontology/intro.html"},
             {"bundle", bundle}}));
    result.success = true;
    return result;
  }
};

class Stix2BundleEmitter final : public ModuleBase {
 public:
  Stix2BundleEmitter()
      : ModuleBase(82, "Stix2BundleEmitter", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Converts extracted IOCs (IPv4, domains, emails, hashes) into an OASIS STIX 2.1 JSON bundle",
                   "Regex IOC extraction + deterministic STIX 2.1 pattern and UUIDv4 generation",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string corpus = param_string(context, "text");
    for (const EvidenceRef* item : text_evidence(context)) {
      corpus += "\n" + read_text(context, *item, 256u << 10);
    }
    const auto ips = extract_ipv4(corpus);
    const auto domains = extract_domains(corpus);
    const auto emails = extract_emails(corpus);

    Json objects = Json::array();
    auto add_indicator = [&](const std::string& label, const std::string& pattern) {
      Json ind = Json::object();
      ind["type"] = "indicator";
      ind["spec_version"] = "2.1";
      ind["id"] = "indicator--" + deterministic_uuid("stix:" + pattern);
      ind["name"] = label;
      ind["pattern"] = pattern;
      ind["pattern_type"] = "stix";
      objects.push_back(ind);
    };

    for (const std::string& ip : ips) {
      add_indicator("IPv4 " + ip, "[ipv4-addr:value = '" + ip + "']");
    }
    for (const std::string& dom : domains) {
      add_indicator("Domain " + dom, "[domain-name:value = '" + dom + "']");
    }
    for (const std::string& mail : emails) {
      add_indicator("Email " + mail, "[email-addr:value = '" + mail + "']");
    }
    for (const EvidenceRef& item : context.evidence) {
      add_indicator("File " + item.name, "[file:hashes.'SHA-256' = '" + item.sha256 + "']");
    }

    const std::string bundle_id =
        "bundle--" + deterministic_uuid("stix-bundle:" + context.case_id + ":" + std::to_string(objects.size()));
    Json bundle = Json::object();
    bundle["type"] = "bundle";
    bundle["id"] = bundle_id;
    bundle["objects"] = objects;

    result.findings.push_back(direct(
        "stix2.bundle", "OASIS STIX 2.1 bundle emitted",
        std::to_string(objects.size()) + " indicator objects",
        Json{{"bundle_id", bundle_id},
             {"indicator_count", static_cast<std::int64_t>(objects.size())},
             {"spec_url", "https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html"},
             {"bundle", bundle}}));
    result.success = true;
    return result;
  }
};

class NistCfttValidator final : public ModuleBase {
 public:
  NistCfttValidator()
      : ModuleBase(83, "NistCfttValidator", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Runs NIST CFTT-style known-answer tests against in-tree SHA-256, SHA3-256, Keccak-256 and Onion v3 decoders",
                   "FIPS 180-4, FIPS 202 and Tor v3 rendezvous known-answer vector suite",
                   false) {}

  ModuleResult run(const ModuleContext&) const override {
    ModuleResult result = begin();
    const bool sha256_ok =
        crypto::to_hex(crypto::sha256("abc")) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const bool sha3_ok =
        crypto::to_hex(crypto::sha3_256("abc")) ==
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
    const bool keccak_ok =
        crypto::to_hex(crypto::keccak256("")) ==
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
    const auto bad_onion = onion::parse_onion("invalid.onion");
    const bool onion_reject_ok = !bad_onion.valid;
    const bool all_pass = sha256_ok && sha3_ok && keccak_ok && onion_reject_ok;

    result.findings.push_back(direct(
        "cftt.validation",
        all_pass ? "NIST CFTT self-validation PASSED (4/4)" : "NIST CFTT self-validation FAILED",
        all_pass ? "All cryptographic and decoder test vectors verified" : "One or more vectors failed",
        Json{{"sha256_fips180_4", sha256_ok},
             {"sha3_256_fips202", sha3_ok},
             {"keccak256_empty", keccak_ok},
             {"onion_invalid_rejected", onion_reject_ok},
             {"overall_pass", all_pass},
             {"methodology_url",
              "https://www.nist.gov/programs-projects/computer-forensics-tool-testing-cftt"}}));
    result.success = all_pass;
    if (!all_pass) {
      result.http_status = HttpStatus::InternalServerError;
    }
    return result;
  }
};

class SbomAttestor final : public ModuleBase {
 public:
  SbomAttestor()
      : ModuleBase(84, "SbomAttestor", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Generates a CycloneDX 1.5 JSON Software Bill of Materials for agency procurement and security audits",
                   "Deterministic CycloneDX 1.5 metadata and vendored component inventory",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string serial = "urn:uuid:" + deterministic_uuid("sbom:4.4.0:" + context.case_id);
    Json components = Json::array();
    components.push_back(Json{{"type", "library"}, {"name", "uiiicrde_core"}, {"version", kProductVersion}});
    components.push_back(Json{{"type", "library"}, {"name", "sqlite3"}, {"version", "3.47-amalgamation"}});
    components.push_back(Json{{"type", "library"}, {"name", "in-tree-sha256-blake3-sha3"}, {"version", kProductVersion}});

    Json sbom = Json::object();
    sbom["bomFormat"] = "CycloneDX";
    sbom["specVersion"] = "1.5";
    sbom["serialNumber"] = serial;
    sbom["version"] = 1;
    sbom["metadata"] = Json{{"component", Json{{"type", "application"},
                                               {"name", "UIIICRDE"},
                                               {"version", std::string(kProductVersion) + "-" + kProductCodename}}}};
    sbom["components"] = components;

    result.findings.push_back(direct(
        "sbom.cyclonedx", "CycloneDX 1.5 SBOM generated",
        "Serial " + serial + " (3 core components)",
        Json{{"serial_number", serial}, {"sbom", sbom}}));
    result.success = true;
    return result;
  }
};

class C2paProvenanceReader final : public ModuleBase {
 public:
  C2paProvenanceReader()
      : ModuleBase(85, "C2paProvenanceReader", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Scans image binaries for C2PA Content Credentials (JUMBF/c2pa) and AI generator prompt metadata",
                   "Binary box signature scan for JUMBF, c2pa, Automatic1111, ComfyUI and Adobe XMP markers",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 4u << 20);
      if (!bytes.has_value() || bytes->empty()) continue;
      any = true;
      const std::string key = item.sha256.substr(0, 8);
      const bool has_c2pa = bytes_contains(*bytes, "c2pa") || bytes_contains(*bytes, "jumb");
      const bool has_a1111 = bytes_contains(*bytes, "parameters") && bytes_contains(*bytes, "Steps:");
      const bool has_comfy = bytes_contains(*bytes, "KSampler") && bytes_contains(*bytes, "prompt");
      const bool has_adobe = bytes_contains(*bytes, "Adobe") || bytes_contains(*bytes, "Photoshop");

      result.findings.push_back(direct(
          "c2pa." + key,
          has_c2pa ? "C2PA Content Credentials detected" : "No C2PA JUMBF box detected",
          item.name + " (" + std::to_string(bytes->size()) + " B scanned)",
          Json{{"file", item.name},
               {"c2pa_present", has_c2pa},
               {"a1111_prompt_marker", has_a1111},
               {"comfyui_workflow_marker", has_comfy},
               {"adobe_xmp_marker", has_adobe}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class ProgressiveJpegScan final : public ModuleBase {
 public:
  ProgressiveJpegScan()
      : ModuleBase(86, "ProgressiveJpegScan", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Parses JPEG markers to classify Baseline (SOF0) vs Progressive (SOF2), dimensions and DQT quantization segments",
                   "Full JPEG marker stream walker (SOI/SOF0/SOF2/DQT/APPn/SOS)",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 2u << 20);
      if (!bytes.has_value() || bytes->size() < 4 || (*bytes)[0] != 0xFF || (*bytes)[1] != 0xD8) {
        continue;
      }
      any = true;
      const auto& b = *bytes;
      std::string encoding = "UNKNOWN";
      int width = 0, height = 0, dqt_segments = 0, app_segments = 0;
      std::size_t i = 2;
      while (i + 3 < b.size()) {
        if (b[i] != 0xFF) {
          ++i;
          continue;
        }
        while (i < b.size() && b[i] == 0xFF) ++i;
        if (i >= b.size()) break;
        const std::uint8_t marker = b[i++];
        if (marker == 0xD9 || marker == 0xDA) break;
        if (i + 1 >= b.size()) break;
        const std::uint16_t seg_len = static_cast<std::uint16_t>((b[i] << 8) | b[i + 1]);
        if (seg_len < 2 || i + seg_len > b.size()) break;
        if (marker == 0xC0 || marker == 0xC2) {
          encoding = (marker == 0xC2) ? "PROGRESSIVE_SOF2" : "BASELINE_SOF0";
          if (seg_len >= 7) {
            height = (b[i + 3] << 8) | b[i + 4];
            width = (b[i + 5] << 8) | b[i + 6];
          }
        } else if (marker == 0xDB) {
          ++dqt_segments;
        } else if (marker >= 0xE0 && marker <= 0xEF) {
          ++app_segments;
        }
        i += seg_len;
      }
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "jpeg.frame." + key, "JPEG frame & DQT analysis",
          encoding + " " + std::to_string(width) + "x" + std::to_string(height) +
              " (" + std::to_string(dqt_segments) + " DQT)",
          Json{{"file", item.name},
               {"encoding", encoding},
               {"width", width},
               {"height", height},
               {"dqt_segments", dqt_segments},
               {"app_segments", app_segments}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class WarcHarForensics final : public ModuleBase {
 public:
  WarcHarForensics()
      : ModuleBase(87, "WarcHarForensics", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Inventories offline WARC 1.1 web archives and HAR 1.2 captures for URLs, record counts and payload digests",
                   "WARC header parser and HAR entry/URL extractor",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string text = param_string(context, "text");
    if (text.empty()) {
      for (const EvidenceRef* item : text_evidence(context)) {
        const std::string body = read_text(context, *item, 2u << 20);
        if (body.find("WARC/1.") != std::string::npos ||
            (body.find("\"log\"") != std::string::npos && body.find("\"entries\"") != std::string::npos)) {
          text = body;
          break;
        }
      }
    }
    if (text.empty()) return no_evidence();
    const bool is_warc = text.find("WARC/1.") != std::string::npos;
    const bool is_har = text.find("\"log\"") != std::string::npos && text.find("\"entries\"") != std::string::npos;
    const std::size_t records = count_occurrences(text, "WARC-Type:");
    const auto urls = extract_urls(text);
    result.findings.push_back(direct(
        "warc_har.summary",
        is_warc ? "WARC 1.x web archive inventoried" : (is_har ? "HAR 1.2 capture inventoried" : "HTTP capture parsed"),
        std::to_string(urls.size()) + " URLs, " + std::to_string(records) + " WARC records",
        Json{{"format", is_warc ? "WARC" : (is_har ? "HAR" : "RAW")},
             {"warc_records", static_cast<std::int64_t>(records)},
             {"url_count", static_cast<std::int64_t>(urls.size())},
             {"payload_sha256", crypto::to_hex(crypto::sha256(text))}}));
    result.success = true;
    return result;
  }
};

class PdfStructureAudit final : public ModuleBase {
 public:
  PdfStructureAudit()
      : ModuleBase(88, "PdfStructureAudit", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Audits PDF files for /JavaScript, /OpenAction, /Launch, /EmbeddedFile and incremental %%EOF revisions",
                   "Raw PDF dictionary token and trailer revision scanner",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const auto bytes = read_bytes(context, item, 4u << 20);
      if (!bytes.has_value() || bytes->size() < 5) continue;
      const std::string text(bytes->begin(), bytes->end());
      if (text.find("%PDF-") == std::string::npos) continue;
      any = true;
      const std::size_t js = count_occurrences(text, "/JavaScript") + count_occurrences(text, "/JS");
      const std::size_t open_action = count_occurrences(text, "/OpenAction") + count_occurrences(text, "/AA");
      const std::size_t launch = count_occurrences(text, "/Launch");
      const std::size_t embedded = count_occurrences(text, "/EmbeddedFile");
      const std::size_t eof_revs = count_occurrences(text, "%%EOF");
      const bool suspicious = (js > 0 || open_action > 0 || launch > 0);
      const std::string key = item.sha256.substr(0, 8);
      result.findings.push_back(direct(
          "pdf.audit." + key,
          suspicious ? "Suspicious active PDF objects detected" : "Clean PDF structural audit",
          item.name + " — %%EOF revisions: " + std::to_string(eof_revs) + ", JS: " + std::to_string(js),
          Json{{"file", item.name},
               {"js_objects", static_cast<std::int64_t>(js)},
               {"open_actions", static_cast<std::int64_t>(open_action)},
               {"launch_actions", static_cast<std::int64_t>(launch)},
               {"embedded_files", static_cast<std::int64_t>(embedded)},
               {"eof_revisions", static_cast<std::int64_t>(eof_revs)},
               {"risk_flag", suspicious ? "HIGH" : "LOW"}}));
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class MboxBulkTriage final : public ModuleBase {
 public:
  MboxBulkTriage()
      : ModuleBase(89, "MboxBulkTriage", ModuleCategory::Socmint, ModuleStatus::Functional,
                   "Parses multi-message .mbox mail spools offline to count messages, unique senders and Received hops",
                   "RFC 4155 From-line message splitter and header frequency counter",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string text = param_string(context, "text");
    if (text.empty()) {
      for (const EvidenceRef* item : text_evidence(context)) {
        const std::string body = read_text(context, *item, 4u << 20);
        if (body.rfind("From ", 0) == 0 || body.find("\nFrom ") != std::string::npos) {
          text = body;
          break;
        }
      }
    }
    if (text.empty()) return no_evidence();
    std::size_t messages = 0, received_hops = 0;
    std::set<std::string> senders;
    for (const std::string& line : split_lines(text)) {
      if (line.rfind("From ", 0) == 0) ++messages;
      else if (line.rfind("From:", 0) == 0) senders.insert(trim(line.substr(5)));
      else if (line.rfind("Received:", 0) == 0) ++received_hops;
    }
    result.findings.push_back(direct(
        "mbox.summary", "MBOX spool triage",
        std::to_string(messages) + " messages, " + std::to_string(senders.size()) + " unique senders",
        Json{{"message_count", static_cast<std::int64_t>(messages)},
             {"unique_senders", static_cast<std::int64_t>(senders.size())},
             {"received_hops", static_cast<std::int64_t>(received_hops)}}));
    result.success = true;
    return result;
  }
};

class QrPayloadDecoder final : public ModuleBase {
 public:
  QrPayloadDecoder()
      : ModuleBase(90, "QrPayloadDecoder", ModuleCategory::Geoint, ModuleStatus::Functional,
                   "Classifies decoded QR/URI payloads (WIFI:, otpauth:, bitcoin:, upi:, HTTP) and flags phishing/homograph risks",
                   "Deterministic URI scheme classifier + punycode/@ obfuscation check",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string payload = param_string(context, "payload");
    if (payload.empty()) payload = param_string(context, "text");
    if (payload.empty()) return bad_parameters("provide params.payload with the decoded QR string");

    std::string schema = "PLAIN_TEXT";
    bool elevated_risk = false;
    if (payload.rfind("WIFI:", 0) == 0) schema = "WIFI_CREDENTIALS";
    else if (payload.rfind("otpauth://", 0) == 0) {
      schema = "TOTP_2FA_SECRET";
      elevated_risk = true;
    } else if (payload.rfind("bitcoin:", 0) == 0 || payload.rfind("ethereum:", 0) == 0) {
      schema = "CRYPTO_PAYMENT_URI";
    } else if (payload.rfind("upi://", 0) == 0) {
      schema = "UPI_PAYMENT_URI";
    } else if (payload.rfind("http://", 0) == 0 || payload.rfind("https://", 0) == 0) {
      schema = "WEB_URL";
      if (payload.find("xn--") != std::string::npos || payload.find('@') != std::string::npos) {
        elevated_risk = true;
      }
    }
    result.findings.push_back(direct(
        "qr.payload", "QR payload classified: " + schema,
        elevated_risk ? "Elevated phishing/secret risk detected" : "Standard URI schema",
        Json{{"schema", schema},
             {"elevated_risk", elevated_risk},
             {"payload_sha256", crypto::to_hex(crypto::sha256(payload))}}));
    result.success = true;
    return result;
  }
};

}  // namespace

void register_aegis_interchange_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<CaseUcoExporter>());
  registry.add(std::make_unique<Stix2BundleEmitter>());
  registry.add(std::make_unique<NistCfttValidator>());
  registry.add(std::make_unique<SbomAttestor>());
  registry.add(std::make_unique<C2paProvenanceReader>());
  registry.add(std::make_unique<ProgressiveJpegScan>());
  registry.add(std::make_unique<WarcHarForensics>());
  registry.add(std::make_unique<PdfStructureAudit>());
  registry.add(std::make_unique<MboxBulkTriage>());
  registry.add(std::make_unique<QrPayloadDecoder>());
}

}  // namespace uiiicrde
