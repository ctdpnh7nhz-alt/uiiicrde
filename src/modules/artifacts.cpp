// UIIICRDE v4.3 — modules 73-75: what a file really contains.
//
//   73 CarveLens    — finds objects hidden inside a file and bytes appended
//                     after the logical end of an image, PDF or archive.
//   74 OfficeTrace  — reads OOXML/ODF authorship, edit history, comments,
//                     tracked changes and macro presence straight from the zip.
//   75 MailTrace    — parses an .eml message: hop chain, authentication
//                     verdicts, originating IPs and attachment hashes.
//
// Everything here is local, deterministic and computed from the bytes. None of
// it contacts a service.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/inflate.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

struct Signature {
  const char* name;
  const char* media_type;
  std::vector<std::uint8_t> bytes;
  std::size_t minimum_offset;
};

const std::vector<Signature>& signatures() {
  static const std::vector<Signature> kSignatures = {
      {"jpeg", "image/jpeg", {0xFF, 0xD8, 0xFF}, 1},
      {"png", "image/png", {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, 1},
      {"pdf", "application/pdf", {'%', 'P', 'D', 'F', '-'}, 1},
      {"zip", "application/zip", {'P', 'K', 0x03, 0x04}, 1},
      {"gzip", "application/gzip", {0x1F, 0x8B, 0x08}, 1},
      {"7z", "application/x-7z-compressed", {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, 1},
      {"rar", "application/vnd.rar", {'R', 'a', 'r', '!', 0x1A, 0x07}, 1},
      {"sqlite", "application/vnd.sqlite3", {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f'}, 1},
      {"elf", "application/x-elf", {0x7F, 'E', 'L', 'F'}, 1},
      {"ole2", "application/x-ole-storage", {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 1},
      {"riff", "application/x-riff", {'R', 'I', 'F', 'F'}, 1},
      {"wave", "audio/wav", {'W', 'A', 'V', 'E'}, 1},
  };
  return kSignatures;
}

std::string leading_type(const std::vector<std::uint8_t>& bytes) {
  for (const Signature& signature : signatures()) {
    if (bytes.size() >= signature.bytes.size() &&
        std::equal(signature.bytes.begin(), signature.bytes.end(), bytes.begin())) {
      return signature.name;
    }
  }
  if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z') return "pe";
  return "unknown";
}

std::vector<std::size_t> find_all(const std::vector<std::uint8_t>& bytes,
                                  const std::vector<std::uint8_t>& needle, std::size_t limit) {
  std::vector<std::size_t> hits;
  if (needle.empty() || bytes.size() < needle.size()) return hits;
  for (std::size_t position = 0; position + needle.size() <= bytes.size(); ++position) {
    if (std::equal(needle.begin(), needle.end(), bytes.begin() + static_cast<std::ptrdiff_t>(position))) {
      hits.push_back(position);
      if (hits.size() >= limit) break;
    }
  }
  return hits;
}

std::optional<std::size_t> last_index_of(const std::vector<std::uint8_t>& bytes,
                                         const std::vector<std::uint8_t>& needle) {
  if (needle.empty() || bytes.size() < needle.size()) return std::nullopt;
  for (std::size_t position = bytes.size() - needle.size() + 1; position-- > 0;) {
    if (std::equal(needle.begin(), needle.end(), bytes.begin() + static_cast<std::ptrdiff_t>(position))) {
      return position;
    }
  }
  return std::nullopt;
}

std::vector<std::uint8_t> slice(const std::vector<std::uint8_t>& bytes, std::size_t from,
                                std::size_t count) {
  const std::size_t end = std::min(bytes.size(), from + count);
  if (from >= end) return {};
  return std::vector<std::uint8_t>(bytes.begin() + static_cast<std::ptrdiff_t>(from),
                                   bytes.begin() + static_cast<std::ptrdiff_t>(end));
}

// ---------------------------------------------------------------- zip reader

struct ZipEntry {
  std::string name;
  std::uint16_t method = 0;
  std::uint32_t compressed_size = 0;
  std::uint32_t uncompressed_size = 0;
  std::uint32_t local_offset = 0;
};

std::uint16_t read_u16(const std::vector<std::uint8_t>& bytes, std::size_t at) {
  if (at + 2 > bytes.size()) return 0;
  return static_cast<std::uint16_t>(bytes[at] | (bytes[at + 1] << 8));
}

std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes, std::size_t at) {
  if (at + 4 > bytes.size()) return 0;
  return static_cast<std::uint32_t>(bytes[at]) | (static_cast<std::uint32_t>(bytes[at + 1]) << 8) |
         (static_cast<std::uint32_t>(bytes[at + 2]) << 16) |
         (static_cast<std::uint32_t>(bytes[at + 3]) << 24);
}

std::vector<ZipEntry> read_zip_directory(const std::vector<std::uint8_t>& bytes) {
  std::vector<ZipEntry> entries;
  if (bytes.size() < 22) return entries;
  std::size_t eocd = std::string::npos;
  const std::size_t floor = bytes.size() > 66000 ? bytes.size() - 66000 : 0;
  for (std::size_t position = bytes.size() - 22; position-- > floor;) {
    if (read_u32(bytes, position) == 0x06054b50u) {
      eocd = position;
      break;
    }
  }
  if (eocd == std::string::npos) return entries;
  const std::uint16_t count = read_u16(bytes, eocd + 10);
  const std::uint32_t directory_offset = read_u32(bytes, eocd + 16);
  std::size_t position = directory_offset;
  for (std::uint16_t index = 0; index < count && position + 46 <= bytes.size(); ++index) {
    if (read_u32(bytes, position) != 0x02014b50u) break;
    ZipEntry entry;
    entry.method = read_u16(bytes, position + 10);
    entry.compressed_size = read_u32(bytes, position + 20);
    entry.uncompressed_size = read_u32(bytes, position + 24);
    const std::uint16_t name_length = read_u16(bytes, position + 28);
    const std::uint16_t extra_length = read_u16(bytes, position + 30);
    const std::uint16_t comment_length = read_u16(bytes, position + 32);
    entry.local_offset = read_u32(bytes, position + 42);
    if (position + 46 + name_length > bytes.size()) break;
    entry.name.assign(reinterpret_cast<const char*>(bytes.data() + position + 46), name_length);
    entries.push_back(entry);
    position += 46u + name_length + extra_length + comment_length;
    if (entries.size() >= 4096) break;
  }
  return entries;
}

std::optional<std::vector<std::uint8_t>> read_zip_entry(const std::vector<std::uint8_t>& bytes,
                                                        const ZipEntry& entry,
                                                        std::size_t max_output) {
  const std::size_t header = entry.local_offset;
  if (header + 30 > bytes.size() || read_u32(bytes, header) != 0x04034b50u) return std::nullopt;
  const std::uint16_t name_length = read_u16(bytes, header + 26);
  const std::uint16_t extra_length = read_u16(bytes, header + 28);
  const std::size_t data = header + 30u + name_length + extra_length;
  if (data > bytes.size()) return std::nullopt;
  const std::size_t compressed =
      std::min<std::size_t>(entry.compressed_size, bytes.size() - data);
  const auto span = std::span<const std::uint8_t>(bytes.data() + data, compressed);
  if (entry.method == 0) {
    std::vector<std::uint8_t> stored(span.begin(), span.end());
    if (stored.size() > max_output) stored.resize(max_output);
    return stored;
  }
  if (entry.method != 8) return std::nullopt;
  return inflate::raw(span, max_output);
}

std::string xml_value(std::string_view xml, std::string_view tag) {
  const std::string open = "<" + std::string(tag);
  const std::string close = "</" + std::string(tag) + ">";
  std::size_t position = xml.find(open);
  if (position == std::string::npos) return {};
  position = xml.find('>', position);
  if (position == std::string::npos) return {};
  ++position;
  const std::size_t end = xml.find(close, position);
  if (end == std::string::npos) return {};
  return std::string(xml.substr(position, end - position));
}

std::size_t count_of(std::string_view haystack, std::string_view needle) {
  if (needle.empty()) return 0;
  std::size_t count = 0;
  std::size_t position = 0;
  while ((position = haystack.find(needle, position)) != std::string_view::npos) {
    ++count;
    position += needle.size();
  }
  return count;
}

// ------------------------------------------------------------- module 73

class CarveLens final : public ModuleBase {
 public:
  CarveLens()
      : ModuleBase(73, "CarveLens", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Finds embedded objects and appended payloads inside a single file",
                   "Magic-signature scan, container end-marker search, appended-span entropy and hash",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      const auto bytes = read_bytes(context, *evidence, 32u << 20);
      if (!bytes.has_value() || bytes->size() < 16) continue;
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);
      const std::string leading = leading_type(*bytes);

      Json type_data = Json::object();
      type_data["bytes"] = static_cast<std::int64_t>(bytes->size());
      type_data["declared_media_type"] = evidence->media_type;
      type_data["magic"] = leading;
      type_data["extension_mismatch"] =
          !leading.empty() && leading != "unknown" && evidence->media_type.find(leading) == std::string::npos &&
          !(leading == "jpeg" && evidence->media_type == "image/jpg");
      result.findings.push_back(direct("carve.type." + key, "Leading container", leading, type_data));

      std::vector<std::string> embedded;
      Json offsets = Json::object();
      for (const Signature& signature : signatures()) {
        const auto hits = find_all(*bytes, signature.bytes, 8);
        for (const std::size_t hit : hits) {
          if (hit < signature.minimum_offset) continue;
          embedded.push_back(std::string(signature.name) + "@" + std::to_string(hit));
          offsets[signature.name] = static_cast<std::int64_t>(hit);
        }
      }
      if (!embedded.empty()) {
        Json embedded_data = type_data;
        embedded_data["offsets"] = offsets;
        result.findings.push_back(hypothesis(
            "carve.embedded." + key, "Embedded objects", join(embedded, ", ", 8), embedded_data,
            0.6));
      }

      std::optional<std::size_t> logical_end;
      if (leading == "jpeg") {
        logical_end = last_index_of(*bytes, {0xFF, 0xD9});
      } else if (leading == "png") {
        logical_end = last_index_of(*bytes, {'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82});
      } else if (leading == "pdf") {
        logical_end = last_index_of(*bytes, {'%', '%', 'E', 'O', 'F'});
      } else if (leading == "zip") {
        logical_end = last_index_of(*bytes, {'P', 'K', 0x05, 0x06});
      }
      if (logical_end.has_value()) {
        const std::size_t trailer_start = *logical_end + 2;
        if (trailer_start + 8 < bytes->size()) {
          const std::vector<std::uint8_t> trailer = slice(*bytes, trailer_start, 1u << 20);
          Json trailer_data = Json::object();
          trailer_data["offset"] = static_cast<std::int64_t>(trailer_start);
          trailer_data["bytes"] = static_cast<std::int64_t>(bytes->size() - trailer_start);
          trailer_data["entropy"] = shannon_entropy(trailer);
          trailer_data["sha256"] = crypto::to_hex(crypto::sha256(trailer.data(), trailer.size()));
          trailer_data["preview"] = hex_preview(trailer, 32);
          result.findings.push_back(hypothesis(
              "carve.trailer." + key, "Data after the logical end",
              std::to_string(bytes->size() - trailer_start) + " bytes appended; entropy " +
                  std::to_string(trailer_data.at("entropy").as_double(0.0)).substr(0, 4),
              trailer_data, 0.7));
        }
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ------------------------------------------------------------- module 74

class OfficeTrace final : public ModuleBase {
 public:
  OfficeTrace()
      : ModuleBase(74, "OfficeTrace", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Reads author, edit history, comments, tracked changes and macros from Office/ODF files",
                   "ZIP central directory + inflate + docProps/core.xml & app.xml & meta.xml field extraction",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      const auto bytes = read_bytes(context, *evidence, 48u << 20);
      if (!bytes.has_value() || bytes->size() < 64) continue;
      if (!(bytes->size() > 4 && (*bytes)[0] == 'P' && (*bytes)[1] == 'K')) continue;
      const std::vector<ZipEntry> entries = read_zip_directory(*bytes);
      if (entries.empty()) continue;
      bool office = false;
      bool odf = false;
      for (const ZipEntry& entry : entries) {
        if (entry.name.rfind("docProps/", 0) == 0 || entry.name == "[Content_Types].xml") office = true;
        if (entry.name == "mimetype" || entry.name == "meta.xml") odf = true;
      }
      if (!office && !odf) continue;
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);

      Json entry_data = Json::object();
      entry_data["entries"] = static_cast<std::int64_t>(entries.size());
      std::vector<std::string> names;
      for (std::size_t index = 0; index < entries.size() && index < 40; ++index) {
        names.push_back(entries[index].name);
      }
      entry_data["sample"] = join(names, ", ", 40);
      result.findings.push_back(direct(
          "office.container." + key, "Container inventory",
          std::to_string(entries.size()) + (office ? " OOXML parts" : " ODF parts"), entry_data));

      std::string core;
      std::string app;
      std::string meta;
      std::string comments;
      bool macro = false;
      for (const ZipEntry& entry : entries) {
        if (entry.name == "docProps/core.xml") {
          const auto data = read_zip_entry(*bytes, entry, 1u << 20);
          if (data.has_value()) core.assign(data->begin(), data->end());
        } else if (entry.name == "docProps/app.xml") {
          const auto data = read_zip_entry(*bytes, entry, 1u << 20);
          if (data.has_value()) app.assign(data->begin(), data->end());
        } else if (entry.name == "meta.xml") {
          const auto data = read_zip_entry(*bytes, entry, 1u << 20);
          if (data.has_value()) meta.assign(data->begin(), data->end());
        } else if (entry.name == "word/comments.xml" || entry.name == "xl/comments1.xml") {
          const auto data = read_zip_entry(*bytes, entry, 2u << 20);
          if (data.has_value()) comments.assign(data->begin(), data->end());
        } else if (entry.name.find("vbaProject.bin") != std::string::npos ||
                   entry.name.find("macros/") != std::string::npos) {
          macro = true;
        }
      }

      const std::string creator = !core.empty() ? xml_value(core, "dc:creator")
                                                : xml_value(meta, "meta:initial-creator");
      const std::string last_by = !core.empty() ? xml_value(core, "cp:lastModifiedBy")
                                                : xml_value(meta, "dc:creator");
      const std::string created = !core.empty() ? xml_value(core, "dcterms:created")
                                                : xml_value(meta, "meta:creation-date");
      const std::string modified = !core.empty() ? xml_value(core, "dcterms:modified")
                                                 : xml_value(meta, "dc:date");
      const std::string revision = !core.empty() ? xml_value(core, "cp:revision")
                                                 : xml_value(meta, "meta:editing-cycles");

      Json identity = Json::object();
      identity["author"] = creator;
      identity["last_modified_by"] = last_by;
      identity["created"] = created;
      identity["modified"] = modified;
      identity["revision"] = revision;
      identity["company"] = xml_value(app, "Company");
      identity["application"] = xml_value(app, "Application");
      identity["app_version"] = xml_value(app, "AppVersion");
      identity["tier_note"] = "Metadata is trivially editable; treat as a lead, not proof.";
      if (!creator.empty() || !last_by.empty() || !modified.empty()) {
        result.findings.push_back(hypothesis(
            "office.identity." + key, "Document authorship metadata",
            (creator.empty() ? std::string("author unknown") : creator) +
                (last_by.empty() ? std::string() : " / last edited by " + last_by) +
                (modified.empty() ? std::string() : " / modified " + modified),
            identity, 0.6));
      }
      if (!revision.empty()) {
        result.findings.push_back(hypothesis(
            "office.revision." + key, "Revision counter", revision, identity, 0.55));
      }
      const std::size_t inserted = count_of(comments, "<w:ins ") + count_of(comments, "<w:del ");
      Json comments_data = Json::object();
      comments_data["comment_chars"] = static_cast<std::int64_t>(comments.size());
      comments_data["tracked_change_tags"] = static_cast<std::int64_t>(inserted);
      if (!comments.empty() || inserted > 0) {
        result.findings.push_back(hypothesis(
            "office.comments." + key, "Review traces",
            std::to_string(inserted) + " tracked-change tags, " + std::to_string(comments.size()) +
                " bytes of comments",
            comments_data, 0.6));
      }
      if (macro) {
        Json macro_data = Json::object();
        macro_data["macro"] = true;
        macro_data["tier_note"] = "Presence only; no macro is executed or extracted.";
        result.findings.push_back(hypothesis(
            "office.macro." + key, "Embedded macro project",
            "vbaProject.bin present — document can execute code when opened", macro_data, 0.85));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ------------------------------------------------------------- module 75

struct MailHeader {
  std::string name;
  std::string value;
};

std::vector<MailHeader> parse_headers(std::string_view raw) {
  std::vector<MailHeader> headers;
  std::size_t position = 0;
  while (position < raw.size()) {
    const std::size_t line_end = raw.find('\n', position);
    const std::size_t end = line_end == std::string_view::npos ? raw.size() : line_end;
    std::string line(raw.substr(position, end - position));
    position = end + 1;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) break;
    if ((line[0] == ' ' || line[0] == '\t') && !headers.empty()) {
      headers.back().value += " " + trim(line);
      continue;
    }
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    headers.push_back({to_lower(trim(line.substr(0, colon))), trim(line.substr(colon + 1))});
    if (headers.size() >= 200) break;
  }
  return headers;
}

std::string header_value(const std::vector<MailHeader>& headers, std::string_view name) {
  for (const MailHeader& header : headers) {
    if (header.name == name) return header.value;
  }
  return {};
}

// Extracts the domain from a bare address or a display-name form such as
// "Alice <alice@example.org>". extract_domains() only understands URLs.
std::string address_domain(std::string_view value) {
  const std::size_t at = value.rfind('@');
  if (at == std::string_view::npos) return {};
  std::string domain;
  for (std::size_t index = at + 1; index < value.size(); ++index) {
    const char character = value[index];
    if (character == '>' || character == ' ' || character == ')' || character == ',' ||
        character == ';' || character == '"' || character == '\'') {
      break;
    }
    domain.push_back(character);
  }
  return to_lower(domain);
}

std::vector<std::string> header_values(const std::vector<MailHeader>& headers, std::string_view name) {
  std::vector<std::string> values;
  for (const MailHeader& header : headers) {
    if (header.name == name) values.push_back(header.value);
  }
  return values;
}

class MailTrace final : public ModuleBase {
 public:
  MailTrace()
      : ModuleBase(75, "MailTrace", ModuleCategory::Cybint, ModuleStatus::Functional,
                   "Parses an .eml message: hops, authentication verdicts, originating IPs and attachment hashes",
                   "RFC 5322 header unfolding, Received chain walk, Authentication-Results parse, "
                   "MIME base64 attachment hashing",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      // .eml is often sniffed as message/rfc822 or application/octet-stream,
      // so accept any evidence whose bytes are overwhelmingly printable.
      const auto bytes = read_bytes(context, *evidence, 8u << 20);
      if (!bytes.has_value() || bytes->size() < 32) continue;
      std::size_t printable = 0;
      const std::size_t sampled = std::min<std::size_t>(bytes->size(), 4096);
      for (std::size_t index = 0; index < sampled; ++index) {
        const std::uint8_t byte = (*bytes)[index];
        if (byte == 9 || byte == 10 || byte == 13 || (byte >= 32 && byte < 127)) ++printable;
      }
      if (printable * 100 < sampled * 92) continue;
      std::string raw(bytes->begin(), bytes->end());
      raw.erase(std::remove(raw.begin(), raw.end(), '\r'), raw.end());
      if (raw.size() < 32) continue;
      const std::vector<MailHeader> headers = parse_headers(raw);
      bool looks_mail = false;
      for (const MailHeader& header : headers) {
        if (header.name == "received" || header.name == "message-id" ||
            header.name == "authentication-results" || header.name == "dkim-signature") {
          looks_mail = true;
          break;
        }
      }
      if (!looks_mail) continue;
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);

      const std::string from = header_value(headers, "from");
      const std::string return_path = header_value(headers, "return-path");
      const std::string message_id = header_value(headers, "message-id");
      const std::string subject = header_value(headers, "subject");
      const std::string date = header_value(headers, "date");
      const std::string originating = header_value(headers, "x-originating-ip");
      const std::vector<std::string> received = header_values(headers, "received");

      Json header_data = Json::object();
      header_data["from"] = from;
      header_data["return_path"] = return_path;
      header_data["message_id"] = message_id;
      header_data["subject"] = subject;
      header_data["date"] = date;
      header_data["received_hops"] = static_cast<std::int64_t>(received.size());
      result.findings.push_back(direct(
          "mail.envelope." + key, "Envelope", (from.empty() ? "no From" : from) +
                                                  (subject.empty() ? std::string() : " — " + subject),
          header_data));

      if (!received.empty()) {
        Json hop_data = Json::object();
        hop_data["hops"] = static_cast<std::int64_t>(received.size());
        hop_data["chain"] = join(received, " || ", 8);
        hop_data["ipv4"] = join(extract_ipv4(join(received, " ", 8)), ", ", 8);
        result.findings.push_back(direct(
            "mail.hops." + key, "Received chain",
            std::to_string(received.size()) + " hop" + (received.size() == 1 ? "" : "s"), hop_data));
      }

      const std::string auth = header_value(headers, "authentication-results");
      if (!auth.empty()) {
        Json auth_data = Json::object();
        auth_data["raw"] = auth;
        auth_data["spf"] = auth.find("spf=pass") != std::string::npos
                               ? "pass"
                               : (auth.find("spf=fail") != std::string::npos ? "fail" : "other");
        auth_data["dkim"] = auth.find("dkim=pass") != std::string::npos
                                ? "pass"
                                : (auth.find("dkim=fail") != std::string::npos ? "fail" : "other");
        auth_data["dmarc"] = auth.find("dmarc=pass") != std::string::npos
                                 ? "pass"
                                 : (auth.find("dmarc=fail") != std::string::npos ? "fail" : "other");
        result.findings.push_back(direct(
            "mail.auth." + key, "Authentication verdicts",
            "spf=" + auth_data.at("spf").as_string_or("other") +
                " dkim=" + auth_data.at("dkim").as_string_or("other") +
                " dmarc=" + auth_data.at("dmarc").as_string_or("other"),
            auth_data));
      }

      if (!originating.empty()) {
        Json origin_data = Json::object();
        origin_data["x_originating_ip"] = originating;
        result.findings.push_back(direct("mail.origin." + key, "Originating IP header", originating,
                                         origin_data));
      }

      const std::string from_domain = address_domain(from);
      const std::string path_domain = address_domain(return_path);
      if (!from_domain.empty() && !path_domain.empty() && from_domain != path_domain) {
        Json mismatch = Json::object();
        mismatch["from_domain"] = from_domain;
        mismatch["return_path_domain"] = path_domain;
        result.findings.push_back(hypothesis(
            "mail.mismatch." + key, "From / Return-Path domain mismatch",
            from_domain + " vs " + path_domain, mismatch, 0.6));
      }

      const std::string lower = to_lower(raw);
      std::vector<std::string> attachments;
      Json attachment_data = Json::array();
      std::size_t search = 0;
      while (attachments.size() < 16) {
        const std::size_t disposition = lower.find("content-disposition: attachment", search);
        if (disposition == std::string::npos) break;
        search = disposition + 30;
        const std::size_t block_end = lower.find("\n\n", search);
        if (block_end == std::string::npos) break;
        const std::size_t next_boundary = lower.find("\n--", block_end);
        const std::size_t body_end = next_boundary == std::string::npos ? raw.size() : next_boundary;
        const std::string header_block = raw.substr(disposition, block_end - disposition);
        std::string filename;
        const std::string lowered = to_lower(header_block);
        const std::size_t name_at = lowered.find("filename=");
        if (name_at != std::string::npos) {
          filename = trim(header_block.substr(name_at + 9));
          const std::size_t semicolon = filename.find(';');
          if (semicolon != std::string::npos) filename = trim(filename.substr(0, semicolon));
        }
        const std::string encoded = raw.substr(block_end + 2, body_end - (block_end + 2));
        const std::vector<std::uint8_t> decoded = crypto::base64_decode(encoded);
        if (decoded.size() < 4) continue;
        Json item = Json::object();
        while (!filename.empty() && (filename.front() == '"' || filename.front() == '\'')) {
          filename.erase(filename.begin());
        }
        while (!filename.empty() && (filename.back() == '"' || filename.back() == '\'')) {
          filename.pop_back();
        }
        item["filename"] = filename.empty() ? "unnamed" : filename;
        item["bytes"] = static_cast<std::int64_t>(decoded.size());
        item["sha256"] = crypto::to_hex(crypto::sha256(decoded.data(), decoded.size()));
        item["magic"] = leading_type(decoded);
        attachment_data.push_back(item);
        attachments.push_back((filename.empty() ? std::string("unnamed") : filename) + " (" +
                              std::to_string(decoded.size()) + " B)");
      }
      if (!attachments.empty()) {
        Json data = Json::object();
        data["attachments"] = attachment_data;
        result.findings.push_back(direct("mail.attachments." + key, "Attachments",
                                         join(attachments, ", ", 8), data));
      }
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

}  // namespace

void register_artifact_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<CarveLens>());
  registry.add(std::make_unique<OfficeTrace>());
  registry.add(std::make_unique<MailTrace>());
}

}  // namespace uiiicrde
