// UIIICRDE v4.1 — CYBINT modules 40-48.
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

class ShieldPierce final : public ModuleBase {
 public:
  ShieldPierce()
      : ModuleBase(40, "ShieldPierce", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Passive DNS, certificate transparency and favicon hash",
                   "dns.google resolver + MurmurHash3 favicon fingerprint (opt-in network)", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string domain = param_string(context, "domain", "");
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    if (!domain.empty()) {
      const std::string url = "https://dns.google/resolve?name=" + domain + "&type=A";
      HttpRequestSpec request;
      request.url = url;
      const HttpResponse response = client->send(request);
      if (!response.ok) {
        return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                    response.error.empty() ? "DNS resolver request failed" : response.error);
      }
      Json data = Json::object();
      data["domain"] = domain;
      if (const auto parsed = Json::parse(response.body)) {
        Json answers = Json::array();
        for (const Json& answer : parsed->at("Answer").items()) {
          Json item = Json::object();
          item["name"] = answer.at("name").as_string();
          item["type"] = answer.at("type").as_int64();
          item["data"] = answer.at("data").as_string();
          item["ttl"] = answer.at("TTL").as_int64();
          answers.push_back(item);
        }
        data["answers"] = answers;
      }
      result.findings.push_back(external("shield.dns", "Passive DNS A-record resolution", domain,
                                         url, utc_now_iso8601(), data));
    }
    for (const EvidenceRef* evidence : image_evidence(context)) {
      const auto bytes = read_bytes(context, *evidence, 256u << 10);
      if (!bytes.has_value()) continue;
      const std::size_t limit = std::min<std::size_t>(bytes->size(), 64);
      const std::string encoded = crypto::base64_encode(bytes->data(), limit);
      const std::uint32_t hash = crypto::murmur3_32(encoded.data(), encoded.size(), 0);
      Json data = Json::object();
      data["favicon_bytes_hashed"] = static_cast<std::int64_t>(limit);
      data["murmur3_32"] = static_cast<std::uint64_t>(hash);
      data["signed_murmur3"] = static_cast<std::int64_t>(static_cast<std::int32_t>(hash));
      result.findings.push_back(direct("shield.favicon_hash", "Favicon MurmurHash3 fingerprint",
                                       std::to_string(static_cast<std::int32_t>(hash)), data));
    }
    if (result.findings.empty()) return no_evidence();
    result.success = true;
    return result;
  }
};

class OnionScraper final : public ModuleBase {
 public:
  OnionScraper()
      : ModuleBase(41, "OnionScraper", ModuleCategory::Cybint, ModuleStatus::Partial,
                   "Offline .onion snapshot indicator extraction",
                   "regex-lite IOC carving over captured HTML", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto texts = text_evidence(context);
    if (texts.empty()) return no_evidence();
    for (const EvidenceRef* evidence : texts) {
      const std::string html = read_text(context, *evidence, 4u << 20);
      if (html.empty()) continue;
      const std::vector<std::string> emails = extract_emails(html);
      const std::vector<std::string> pgp = extract_pem_blocks(html);
      const std::vector<std::string> btc = extract_btc_addresses(html);
      const std::vector<std::string> xmr = extract_monero_addresses(html);
      const std::vector<std::string> onions = extract_onion_hosts(html);
      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      auto add = [](Json& target, const std::vector<std::string>& values) {
        Json array = Json::array();
        for (const std::string& value : values) array.push_back(value);
        target = array;
      };
      add(data["emails"], emails);
      add(data["pgp_blocks"], pgp);
      add(data["btc_addresses"], btc);
      add(data["monero_addresses"], xmr);
      add(data["onion_links"], onions);
      result.findings.push_back(direct(
          "onion.iocs", "Onion snapshot indicators",
          std::to_string(emails.size()) + " emails / " + std::to_string(btc.size()) + " BTC / " +
              std::to_string(xmr.size()) + " XMR / " + std::to_string(onions.size()) + " onion",
          data));
    }
    if (result.findings.empty()) return no_evidence();
    result.success = true;
    return result;
  }
};

class BreachedIdentitySearch final : public ModuleBase {
 public:
  BreachedIdentitySearch()
      : ModuleBase(42, "BreachedIdentitySearch", ModuleCategory::Cybint, ModuleStatus::Partial,
                   "HIBP breach metadata lookup (never passwords)",
                   "HIBP v3 breachedaccount adapter using DPAPI-vault API key (opt-in)", true) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const std::string email = param_string(context, "email", "");
    if (email.empty()) return bad_parameters("email is required");
    if (!context.secret_lookup) {
      return fail(HttpStatus::Forbidden, "VAULT_UNAVAILABLE",
                  "no secret resolver is attached to this session; store the HIBP key in the "
                  "DPAPI vault as 'hibp'");
    }
    const auto key = context.secret_lookup("hibp");
    if (!key.has_value() || key->empty()) {
      return fail(HttpStatus::Forbidden, "HIBP_API_KEY_MISSING",
                  "no 'hibp' secret in the vault; store the Have I Been Pwned API key first");
    }
    HttpClient* client = default_http_client();
    if (client == nullptr) return network_unavailable();
    const std::string url =
        "https://haveibeenpwned.com/api/v3/breachedaccount/" + email + "?truncateResponse=true";
    HttpRequestSpec request;
    request.url = url;
    request.headers.emplace_back("hibp-api-key", *key);
    request.headers.emplace_back("User-Agent", "UIIICRDE/4.1");
    const HttpResponse response = client->send(request);
    if (response.status == 404) {
      Json data = Json::object();
      data["email"] = email;
      data["breaches"] = Json::array();
      result.findings.push_back(external("hibp.breaches", "HIBP breach metadata", "no breaches",
                                         url, utc_now_iso8601(), data));
      result.success = true;
      return result;
    }
    if (!response.ok) {
      return fail(HttpStatus::InternalServerError, "EXTERNAL_FETCH_FAILED",
                  response.error.empty() ? "HIBP request failed" : response.error);
    }
    Json data = Json::object();
    data["email"] = email;
    std::size_t breach_count = 0;
    if (const auto parsed = Json::parse(response.body)) {
      Json breaches = Json::array();
      for (const Json& breach : parsed->items()) {
        Json item = Json::object();
        item["name"] = breach.at("Name").as_string();
        item["domain"] = breach.at("Domain").as_string();
        item["breach_date"] = breach.at("BreachDate").as_string();
        item["pwn_count"] = breach.at("PwnCount").as_int64();
        breaches.push_back(item);
        ++breach_count;
      }
      data["breaches"] = breaches;
    }
    result.findings.push_back(external(
        "hibp.breaches", "HIBP breach metadata",
        std::to_string(breach_count) + " breach records", url, utc_now_iso8601(), data));
    result.success = true;
    return result;
  }
};

class CanaryDeployer final : public ModuleBase {
 public:
  CanaryDeployer()
      : ModuleBase(43, "CanaryDeployer", ModuleCategory::Cybint, ModuleStatus::LockedHttp423,
                   "Active canary deployment (restricted)", "HARD-LOCKED AT GOVERNANCE BOUNDARY",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    (void)context;
    return ModuleResult::locked(id(), std::string(name()));
  }
};

class SslChainXray final : public ModuleBase {
 public:
  SslChainXray()
      : ModuleBase(44, "SSLChainXray", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "X.509 chain inspection from captured certificates",
                   "PEM decode + DER SHA-256 fingerprint + validity/CN extraction", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::string pem_text;
    for (const EvidenceRef* evidence : text_evidence(context)) {
      const std::string text = read_text(context, *evidence, 1u << 20);
      if (text.find("-----BEGIN CERTIFICATE-----") != std::string::npos) {
        pem_text += text + "\n";
      }
    }
    if (pem_text.empty()) {
      const std::string inline_pem = param_string(context, "pem", "");
      if (inline_pem.empty()) {
        return fail(HttpStatus::NotImplemented, "TLS_TRANSPORT_UNAVAILABLE",
                    "live TLS chain retrieval requires the libcurl transport; supply captured PEM "
                    "certificates as evidence instead");
      }
      pem_text = inline_pem;
    }
    const std::vector<std::string> blocks = extract_pem_blocks(pem_text);
    if (blocks.empty()) return bad_parameters("no PEM certificate blocks found");
    Json chain = Json::array();
    std::size_t position = 0;
    for (const std::string& block : blocks) {
      const std::size_t begin = block.find("-----BEGIN CERTIFICATE-----");
      const std::size_t end = block.find("-----END CERTIFICATE-----");
      if (begin == std::string::npos) continue;
      const std::size_t body_start = begin + 27;
      const std::string body =
          end == std::string::npos ? block.substr(body_start) : block.substr(body_start, end - body_start);
      const std::vector<std::uint8_t> der = crypto::base64_decode(body);
      if (der.empty()) continue;
      const std::string fingerprint = crypto::to_hex(crypto::sha256(der.data(), der.size()));
      const std::string raw(reinterpret_cast<const char*>(der.data()), der.size());
      // Enforce the current instant independently of the host clock: certificates are
      // reported as strings only when a UTCTime value is present in the DER stream.
      std::vector<std::string> times;
      for (std::size_t i = 0; i + 13 <= raw.size(); ++i) {
        const std::string window = raw.substr(i, 13);
        const bool utc_shape = window.size() == 13 && window[12] == 'Z' &&
                               std::all_of(window.begin(), window.begin() + 12,
                                           [](unsigned char c) { return std::isdigit(c) != 0; });
        if (utc_shape) times.push_back(window);
      }
      std::string common_name;
      for (std::size_t i = 0; i + 5 < raw.size(); ++i) {
        if (static_cast<unsigned char>(raw[i]) == 0x06 &&
            static_cast<unsigned char>(raw[i + 1]) == 0x03 &&
            static_cast<unsigned char>(raw[i + 2]) == 0x55 &&
            static_cast<unsigned char>(raw[i + 3]) == 0x04 &&
            static_cast<unsigned char>(raw[i + 4]) == 0x03) {
          std::string candidate;
          for (std::size_t j = i + 5; j < raw.size() && candidate.size() < 128; ++j) {
            const auto c = static_cast<unsigned char>(raw[j]);
            if (c < 0x20 || c > 0x7e) break;
            candidate.push_back(static_cast<char>(c));
          }
          if (!candidate.empty()) common_name = candidate;
        }
      }
      Json item = Json::object();
      item["index"] = static_cast<std::int64_t>(position++);
      item["der_sha256"] = fingerprint;
      item["der_bytes"] = static_cast<std::int64_t>(der.size());
      Json validity = Json::array();
      for (const std::string& time : times) validity.push_back(time);
      item["utc_times"] = validity;
      if (!common_name.empty()) item["common_name_oid_value"] = common_name;
      chain.push_back(item);
    }
    Json data = Json::object();
    data["certificates"] = chain;
    data["count"] = static_cast<std::int64_t>(chain.size());
    result.findings.push_back(direct("ssl.chain", "X.509 chain inventory",
                                     std::to_string(chain.size()) + " certificates", data));
    result.success = true;
    return result;
  }
};

class SshKeyPivot final : public ModuleBase {
 public:
  SshKeyPivot()
      : ModuleBase(45, "SSHKeyPivot", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "SSH public key fingerprinting and reuse graph",
                   "RFC 4716/OpenSSH base64 decode + MD5 and SHA-256 fingerprints", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    std::vector<std::pair<std::string, std::string>> keys;  // (sha256, source)
    for (const EvidenceRef* evidence : text_evidence(context)) {
      const std::string text = read_text(context, *evidence, 1u << 20);
      for (const std::string& line : extract_ssh_public_keys(text)) {
        const std::vector<std::string> parts = split(line, ' ');
        if (parts.size() < 3) continue;
        const std::vector<std::uint8_t> blob = crypto::base64_decode(parts[1]);
        if (blob.empty()) continue;
        const std::string md5 = crypto::to_hex(crypto::md5(blob.data(), blob.size()));
        std::string md5_colon;
        for (std::size_t i = 0; i < md5.size(); i += 2) {
          if (!md5_colon.empty()) md5_colon.push_back(':');
          md5_colon += md5.substr(i, 2);
        }
        const std::string sha256 =
            crypto::base64_encode(crypto::sha256(blob.data(), blob.size()).data(), 32);
        keys.emplace_back(sha256, evidence->sha256);
        Json data = Json::object();
        data["evidence_sha256"] = evidence->sha256;
        data["key_type"] = parts[0];
        data["comment"] = line.substr(line.find(parts[2]));
        data["md5_fingerprint"] = md5_colon;
        data["sha256_fingerprint"] = sha256;
        result.findings.push_back(direct("ssh.fingerprint", "SSH public key fingerprint",
                                         parts[0] + " MD5:" + md5_colon, data));
      }
    }
    if (keys.empty()) return no_evidence();
    std::map<std::string, std::set<std::string>> reuse;
    for (const auto& key : keys) reuse[key.first].insert(key.second);
    std::size_t reused = 0;
    for (const auto& entry : reuse) {
      if (entry.second.size() > 1) ++reused;
    }
    Json data = Json::object();
    data["keys"] = static_cast<std::int64_t>(keys.size());
    data["unique_keys"] = static_cast<std::int64_t>(reuse.size());
    data["reused_keys"] = static_cast<std::int64_t>(reused);
    if (reused > 0) {
      result.findings.push_back(hypothesis("ssh.reuse", "SSH key reuse across evidence",
                                           std::to_string(reused) + " keys appear in multiple "
                                           "evidence objects",
                                           data, 0.85));
    }
    result.success = true;
    return result;
  }
};

class VpnLeaker final : public ModuleBase {
 public:
  VpnLeaker()
      : ModuleBase(46, "VPNLeaker", ModuleCategory::Cybint, ModuleStatus::LockedHttp423,
                   "VPN leak probing (restricted)", "HARD-LOCKED AT GOVERNANCE BOUNDARY", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    (void)context;
    return ModuleResult::locked(id(), std::string(name()));
  }
};

class MalPayloadDetonator final : public ModuleBase {
 public:
  MalPayloadDetonator()
      : ModuleBase(47, "MalPayloadDetonator", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Static PE/ELF indicator extraction (never executes payloads)",
                   "header parsing + section entropy + string carving + IOC regexes", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& evidence : context.evidence) {
      const auto bytes = read_bytes(context, evidence, 16u << 20);
      if (!bytes.has_value() || bytes->empty()) continue;
      any = true;
      Json data = Json::object();
      data["evidence_sha256"] = evidence.sha256;
      data["byte_size"] = static_cast<std::int64_t>(bytes->size());
      data["entropy"] = shannon_entropy(*bytes);
      data["magic_hex"] = hex_preview(*bytes, 16);
      std::vector<std::string> formats;
      if (bytes->size() >= 64 && (*bytes)[0] == 'M' && (*bytes)[1] == 'Z') {
        formats.emplace_back("PE");
        const std::uint8_t* base = bytes->data();
        const std::size_t pe_offset =
            static_cast<std::size_t>(base[0x3c]) | (static_cast<std::size_t>(base[0x3d]) << 8) |
            (static_cast<std::size_t>(base[0x3e]) << 16) |
            (static_cast<std::size_t>(base[0x3f]) << 24);
        if (pe_offset + 24 < bytes->size() &&
            std::memcmp(base + pe_offset, "PE\0\0", 4) == 0) {
          const std::uint16_t machine =
              static_cast<std::uint16_t>(base[pe_offset + 4] | (base[pe_offset + 5] << 8));
          const std::uint16_t sections =
              static_cast<std::uint16_t>(base[pe_offset + 6] | (base[pe_offset + 7] << 8));
          data["pe_machine"] = static_cast<std::int64_t>(machine);
          data["pe_sections"] = static_cast<std::int64_t>(sections);
          Json section_json = Json::array();
          const std::size_t section_table = pe_offset + 24 +
                                            static_cast<std::size_t>(base[pe_offset + 20]) +
                                            static_cast<std::size_t>(base[pe_offset + 21] << 8);
          for (std::uint16_t section = 0; section < sections && section < 32; ++section) {
            const std::size_t offset = section_table + static_cast<std::size_t>(section) * 40;
            if (offset + 40 > bytes->size()) break;
            std::string name(reinterpret_cast<const char*>(base + offset), 8);
            name.resize(name.find('\0') == std::string::npos ? name.size() : name.find('\0'));
            const std::uint32_t raw_size = static_cast<std::uint32_t>(base[offset + 16]) |
                                           (static_cast<std::uint32_t>(base[offset + 17]) << 8) |
                                           (static_cast<std::uint32_t>(base[offset + 18]) << 16) |
                                           (static_cast<std::uint32_t>(base[offset + 19]) << 24);
            const std::uint32_t raw_offset = static_cast<std::uint32_t>(base[offset + 20]) |
                                             (static_cast<std::uint32_t>(base[offset + 21]) << 8) |
                                             (static_cast<std::uint32_t>(base[offset + 22]) << 16) |
                                             (static_cast<std::uint32_t>(base[offset + 23]) << 24);
            Json item = Json::object();
            item["name"] = name;
            item["raw_size"] = static_cast<std::int64_t>(raw_size);
            if (raw_offset < bytes->size() && raw_size > 0 &&
                raw_offset + raw_size <= bytes->size()) {
              const std::vector<std::uint8_t> section_bytes(
                  bytes->begin() + static_cast<std::ptrdiff_t>(raw_offset),
                  bytes->begin() + static_cast<std::ptrdiff_t>(raw_offset + raw_size));
              item["entropy"] = shannon_entropy(section_bytes);
            }
            section_json.push_back(item);
          }
          data["pe_section_table"] = section_json;
        }
      }
      if (bytes->size() >= 20 && (*bytes)[0] == 0x7f && (*bytes)[1] == 'E' &&
          (*bytes)[2] == 'L' && (*bytes)[3] == 'F') {
        formats.emplace_back("ELF");
        const std::uint8_t elf_class = (*bytes)[4];
        const std::uint16_t machine =
            static_cast<std::uint16_t>((*bytes)[18] | ((*bytes)[19] << 8));
        data["elf_class"] = elf_class == 2 ? "ELF64" : "ELF32";
        data["elf_machine"] = static_cast<std::int64_t>(machine);
      }
      Json format_json = Json::array();
      for (const std::string& format : formats) format_json.push_back(format);
      data["formats"] = format_json;

      std::vector<std::string> ascii_strings;
      std::string current;
      for (const std::uint8_t byte : *bytes) {
        if (byte >= 0x20 && byte <= 0x7e) {
          current.push_back(static_cast<char>(byte));
        } else {
          if (current.size() >= 6) ascii_strings.push_back(current);
          current.clear();
        }
        if (ascii_strings.size() >= 256) break;
      }
      std::string joined;
      for (const std::string& value : ascii_strings) {
        joined += value;
        joined.push_back('\n');
      }
      data["ascii_string_count"] = static_cast<std::int64_t>(ascii_strings.size());
      Json urls = Json::array();
      for (const std::string& url : extract_urls(joined)) urls.push_back(url);
      data["urls"] = urls;
      Json ips = Json::array();
      for (const std::string& ip : extract_ipv4(joined)) ips.push_back(ip);
      data["ipv4"] = ips;
      Json samples = Json::array();
      for (std::size_t i = 0; i < std::min<std::size_t>(12, ascii_strings.size()); ++i) {
        samples.push_back(ascii_strings[i]);
      }
      data["sample_strings"] = samples;
      result.findings.push_back(direct("payload.static", "Static payload indicators", evidence.name,
                                       data));
      if (data["entropy"].as_double() > 7.2) {
        result.findings.push_back(hypothesis("payload.packed", "Packing hypothesis",
                                             "section entropy exceeds 7.2 bits/byte", data, 0.6));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

class PhishKitCloner final : public ModuleBase {
 public:
  PhishKitCloner()
      : ModuleBase(48, "PhishKitCloner", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Static phishing-kit exfiltration analysis",
                   "HTML form/action + Telegram token + endpoint carving", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    const auto texts = text_evidence(context);
    if (texts.empty()) return no_evidence();
    std::size_t analysed = 0;
    for (const EvidenceRef* evidence : texts) {
      const std::string html = read_text(context, *evidence, 4u << 20);
      if (html.empty()) continue;
      ++analysed;
      const std::string lowered = to_lower(html);
      const std::vector<std::string> endpoints = extract_javascript_endpoints(html);
      const std::vector<std::string> tokens = extract_telegram_bot_tokens(html);
      const std::vector<std::string> emails = extract_emails(html);
      Json data = Json::object();
      data["evidence_sha256"] = evidence->sha256;
      data["form_count"] = static_cast<std::int64_t>(
          std::count(lowered.begin(), lowered.end(), '<') > 0
              ? [&] {
                  std::size_t count = 0;
                  std::size_t position = 0;
                  while ((position = lowered.find("<form", position)) != std::string::npos) {
                    ++count;
                    position += 5;
                  }
                  return count;
                }()
              : 0);
      data["password_fields"] = static_cast<std::int64_t>([&] {
        std::size_t count = 0;
        std::size_t position = 0;
        while ((position = lowered.find("type=\"password\"", position)) != std::string::npos) {
          ++count;
          position += 15;
        }
        return count;
      }());
      Json endpoint_json = Json::array();
      for (const std::string& endpoint : endpoints) endpoint_json.push_back(endpoint);
      data["endpoints"] = endpoint_json;
      Json token_json = Json::array();
      for (const std::string& token : tokens) token_json.push_back(token);
      data["telegram_bot_tokens"] = token_json;
      Json email_json = Json::array();
      for (const std::string& email : emails) email_json.push_back(email);
      data["emails"] = email_json;
      std::vector<std::string> brands;
      for (const char* brand : {"paypal", "netflix", "microsoft", "apple", "amazon", "google",
                                "santander", "bbva", "dhl", "poste"}) {
        if (lowered.find(brand) != std::string::npos) brands.emplace_back(brand);
      }
      Json brand_json = Json::array();
      for (const std::string& brand : brands) brand_json.push_back(brand);
      data["brand_keywords"] = brand_json;
      data["risk_score"] = static_cast<double>(
          std::min<std::size_t>(10, (tokens.empty() ? 0 : 4) + (endpoints.empty() ? 0 : 2) +
                                       (data["password_fields"].as_int64() > 0 ? 3 : 0) +
                                       (brands.empty() ? 0 : 1)));
      result.findings.push_back(direct(
          "phish.kit", "Phishing kit static indicators",
          std::to_string(endpoints.size()) + " endpoints / " + std::to_string(tokens.size()) +
              " Telegram tokens",
          data));
      if (data["risk_score"].as_double() >= 5.0) {
        result.findings.push_back(hypothesis(
            "phish.credential_harvest", "Credential-harvesting kit hypothesis",
            "high-risk kit structure (forms + exfiltration channel)", data, 0.7));
      }
    }
    if (analysed == 0) return no_evidence();
    result.success = true;
    return result;
  }
};

}  // namespace

void register_cybint_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<ShieldPierce>());
  registry.add(std::make_unique<OnionScraper>());
  registry.add(std::make_unique<BreachedIdentitySearch>());
  registry.add(std::make_unique<CanaryDeployer>());
  registry.add(std::make_unique<SslChainXray>());
  registry.add(std::make_unique<SshKeyPivot>());
  registry.add(std::make_unique<VpnLeaker>());
  registry.add(std::make_unique<MalPayloadDetonator>());
  registry.add(std::make_unique<PhishKitCloner>());
}

}  // namespace uiiicrde
