// UIIICRDE v4.3 — modules 78-79: records and money.
//
//   78 DbLens      — opens an extracted SQLite database read-only and reports
//                    its tables, row counts, schema hash, free pages and
//                    integrity, without modifying a single byte.
//   79 AddressSeal — validates bitcoin (base58check), segwit (bech32/bech32m),
//                    tron and ethereum (EIP-55) addresses offline.
//
// No network. No wallet. No transaction is ever built or signed.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "sqlite3.h"
#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/sha3.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

std::string quote_identifier(std::string_view name) {
  std::string out = "\"";
  for (const char character : name) {
    if (character == '"') out.push_back('"');
    out.push_back(character);
  }
  out.push_back('"');
  return out;
}

class DbLens final : public ModuleBase {
 public:
  DbLens()
      : ModuleBase(78, "DbLens", ModuleCategory::Hardint, ModuleStatus::Functional,
                   "Inspects an extracted SQLite database read-only: tables, rows, schema hash, free pages",
                   "SQLite read-only open, sqlite_master walk, PRAGMA page_count/freelist_count, quick_check",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      const auto bytes = read_bytes(context, *evidence, 512);
      if (!bytes.has_value() || bytes->size() < 16) continue;
      const std::string magic(bytes->begin(), bytes->begin() + 15);
      if (magic != "SQLite format 3") continue;
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);

      sqlite3* database = nullptr;
      const int open_status = sqlite3_open_v2(evidence->blob_path.string().c_str(), &database,
                                              SQLITE_OPEN_READONLY, nullptr);
      if (open_status != SQLITE_OK) {
        const std::string message = database == nullptr ? "unable to open" : sqlite3_errmsg(database);
        if (database != nullptr) sqlite3_close(database);
        result.findings.push_back(direct(
            "db.open." + key, "Database could not be opened", message,
            Json{{"path", evidence->name}}, 1.0));
        continue;
      }
      sqlite3_busy_timeout(database, 2000);

      const auto pragma_int = [&](const char* statement) -> std::int64_t {
        sqlite3_stmt* handle = nullptr;
        std::int64_t value = 0;
        if (sqlite3_prepare_v2(database, statement, -1, &handle, nullptr) == SQLITE_OK &&
            sqlite3_step(handle) == SQLITE_ROW) {
          value = sqlite3_column_int64(handle, 0);
        }
        if (handle != nullptr) sqlite3_finalize(handle);
        return value;
      };

      const std::int64_t page_size = pragma_int("PRAGMA page_size;");
      const std::int64_t page_count = pragma_int("PRAGMA page_count;");
      const std::int64_t freelist = pragma_int("PRAGMA freelist_count;");

      std::vector<std::string> tables;
      std::string schema_text;
      sqlite3_stmt* master = nullptr;
      if (sqlite3_prepare_v2(database,
                             "SELECT name, type, COALESCE(sql,'') FROM sqlite_master "
                             "WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' "
                             "ORDER BY name;",
                             -1, &master, nullptr) == SQLITE_OK) {
        while (sqlite3_step(master) == SQLITE_ROW && tables.size() < 200) {
          const char* name = reinterpret_cast<const char*>(sqlite3_column_text(master, 0));
          const char* type = reinterpret_cast<const char*>(sqlite3_column_text(master, 1));
          const char* sql = reinterpret_cast<const char*>(sqlite3_column_text(master, 2));
          if (name == nullptr) continue;
          tables.emplace_back(std::string(type == nullptr ? "table" : type) + " " + name);
          if (sql != nullptr) schema_text += sql;
        }
      }
      if (master != nullptr) sqlite3_finalize(master);

      Json table_data = Json::array();
      std::int64_t total_rows = 0;
      for (const std::string& label : tables) {
        const std::size_t space = label.find(' ');
        if (space == std::string::npos) continue;
        const std::string type = label.substr(0, space);
        const std::string name = label.substr(space + 1);
        std::int64_t rows = -1;
        if (type == "table") {
          sqlite3_stmt* counter = nullptr;
          const std::string statement = "SELECT COUNT(*) FROM " + quote_identifier(name) + ";";
          if (sqlite3_prepare_v2(database, statement.c_str(), -1, &counter, nullptr) == SQLITE_OK &&
              sqlite3_step(counter) == SQLITE_ROW) {
            rows = sqlite3_column_int64(counter, 0);
            total_rows += rows;
          }
          if (counter != nullptr) sqlite3_finalize(counter);
        }
        Json item = Json::object();
        item["name"] = name;
        item["type"] = type;
        item["rows"] = rows;
        table_data.push_back(item);
      }

      Json summary = Json::object();
      summary["page_size"] = page_size;
      summary["page_count"] = page_count;
      summary["freelist_pages"] = freelist;
      summary["tables"] = static_cast<std::int64_t>(tables.size());
      summary["rows"] = total_rows;
      summary["schema_sha256"] = crypto::to_hex(crypto::sha256(schema_text));
      summary["size_bytes"] = evidence->byte_size;
      result.findings.push_back(direct("db.summary." + key, "Database inventory",
                                       std::to_string(tables.size()) + " objects, " +
                                           std::to_string(total_rows) + " rows",
                                       summary));

      Json inventory = Json::object();
      inventory["objects"] = table_data;
      inventory["schema_sha256"] = summary.at("schema_sha256");
      result.findings.push_back(direct("db.objects." + key, "Tables and row counts",
                                       join(tables, ", ", 20), inventory));

      if (freelist > 0) {
        Json free_data = Json::object();
        free_data["freelist_pages"] = freelist;
        free_data["page_size"] = page_size;
        free_data["recoverable_bytes"] = freelist * page_size;
        result.findings.push_back(hypothesis(
            "db.freelist." + key, "Deleted pages still in the file",
            std::to_string(freelist) + " free pages (~" +
                std::to_string((freelist * page_size) / 1024) + " KiB)",
            free_data, 0.9));
      }

      sqlite3_stmt* check = nullptr;
      std::string integrity;
      if (sqlite3_prepare_v2(database, "PRAGMA quick_check;", -1, &check, nullptr) == SQLITE_OK &&
          sqlite3_step(check) == SQLITE_ROW) {
        const char* text = reinterpret_cast<const char*>(sqlite3_column_text(check, 0));
        if (text != nullptr) integrity = text;
      }
      if (check != nullptr) sqlite3_finalize(check);
      if (!integrity.empty()) {
        result.findings.push_back(direct("db.integrity." + key, "Integrity",
                                         integrity.substr(0, 200),
                                         Json{{"quick_check", integrity.substr(0, 400)}}));
      }
      sqlite3_close(database);
    }
    if (!any) return no_evidence();
    result.success = true;
    return result;
  }
};

// ------------------------------------------------------------ base encodings

const char* const kBase58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::optional<std::vector<std::uint8_t>> base58_decode(std::string_view text) {
  if (text.empty() || text.size() > 128) return std::nullopt;
  std::vector<std::uint8_t> digits;  // little-endian base-256 accumulator
  digits.push_back(0);
  for (const char character : text) {
    const char* position = std::strchr(kBase58, character);
    if (position == nullptr) return std::nullopt;
    int carry = static_cast<int>(position - kBase58);
    for (std::size_t index = 0; index < digits.size(); ++index) {
      const int value = digits[index] * 58 + carry;
      digits[index] = static_cast<std::uint8_t>(value & 0xFF);
      carry = value >> 8;
    }
    while (carry > 0) {
      digits.push_back(static_cast<std::uint8_t>(carry & 0xFF));
      carry >>= 8;
    }
  }
  std::size_t leading_zeroes = 0;
  while (leading_zeroes < text.size() && text[leading_zeroes] == '1') ++leading_zeroes;
  std::vector<std::uint8_t> out(leading_zeroes, 0);
  for (std::size_t index = digits.size(); index-- > 0;) out.push_back(digits[index]);
  return out;
}

std::array<std::uint8_t, 32> double_sha256(const std::vector<std::uint8_t>& payload) {
  const auto first = crypto::sha256(payload.data(), payload.size());
  return crypto::sha256(first.data(), first.size());
}

const char* const kBech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

std::uint32_t bech32_polymod(const std::vector<std::uint8_t>& values) {
  static const std::uint32_t kGenerator[5] = {0x3b6a57b2u, 0x26508e6du, 0x1ea119fau,
                                              0x3d4233ddu, 0x2a1462b3u};
  std::uint32_t checksum = 1;
  for (const std::uint8_t value : values) {
    const std::uint32_t top = checksum >> 25;
    checksum = ((checksum & 0x1ffffffu) << 5) ^ value;
    for (int bit = 0; bit < 5; ++bit) {
      if ((top >> bit) & 1u) checksum ^= kGenerator[bit];
    }
  }
  return checksum;
}

bool bech32_verify(std::string_view address, bool& bech32m) {
  const std::size_t separator = address.rfind('1');
  if (separator == std::string_view::npos || separator < 1 || separator + 7 > address.size()) {
    return false;
  }
  const std::string prefix = to_lower(address.substr(0, separator));
  std::vector<std::uint8_t> values;
  for (const char character : prefix) values.push_back(static_cast<std::uint8_t>(character >> 5));
  values.push_back(0);
  for (const char character : prefix) values.push_back(static_cast<std::uint8_t>(character & 31));
  for (std::size_t index = separator + 1; index < address.size(); ++index) {
    const char* position = std::strchr(kBech32, to_lower(address.substr(index, 1))[0]);
    if (position == nullptr) return false;
    values.push_back(static_cast<std::uint8_t>(position - kBech32));
  }
  const std::uint32_t checksum = bech32_polymod(values);
  bech32m = checksum == 0x2bc830a3u;
  return checksum == 1u || bech32m;
}

bool eip55_valid(const std::string& address) {
  std::string hex = address;
  if (hex.rfind("0x", 0) == 0 || hex.rfind("0X", 0) == 0) hex = hex.substr(2);
  if (hex.size() != 40) return false;
  bool has_upper = false;
  bool has_lower = false;
  for (const char character : hex) {
    if (character >= 'a' && character <= 'f') has_lower = true;
    if (character >= 'A' && character <= 'F') has_upper = true;
  }
  if (!has_upper) return true;  // all-lowercase is valid, just not checksummed
  if (!has_lower) return true;  // all-uppercase is valid, just not checksummed
  const std::string lower = to_lower(hex);
  const auto digest = crypto::keccak256(lower);
  for (std::size_t index = 0; index < 40; ++index) {
    const char character = hex[index];
    if (character >= '0' && character <= '9') continue;
    const bool should_be_upper = ((digest[index / 2] >> ((index % 2 == 0) ? 4 : 0)) & 0x0F) >= 8;
    const bool is_upper = character >= 'A' && character <= 'F';
    if (should_be_upper != is_upper) return false;
  }
  return true;
}

class AddressSeal final : public ModuleBase {
 public:
  AddressSeal()
      : ModuleBase(79, "AddressSeal", ModuleCategory::Finint, ModuleStatus::Functional,
                   "Validates bitcoin, segwit, tron and ethereum addresses offline",
                   "base58check double-SHA256, bech32/bech32m polymod, EIP-55 keccak256 case checksum",
                   false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    bool any = false;
    std::size_t found = 0;
    std::size_t valid = 0;
    for (const EvidenceRef& item : context.evidence) {
      const EvidenceRef* evidence = &item;
      // Addresses appear in .txt, .json, .csv and chat exports alike; read the
      // bytes directly instead of trusting a media type.
      const auto bytes = read_bytes(context, *evidence, 4u << 20);
      if (!bytes.has_value() || bytes->empty()) continue;
      const std::string text(bytes->begin(), bytes->end());
      any = true;
      const std::string key = evidence->sha256.substr(0, 8);

      std::vector<std::string> legacy = extract_btc_addresses(text);
      std::vector<std::string> ethereum = extract_eth_addresses(text);
      std::vector<std::string> segwit;
      for (const std::string& token : split(text, ' ')) {
        const std::string cleaned = trim(token);
        const std::string lower = to_lower(cleaned);
        if (lower.rfind("bc1", 0) == 0 || lower.rfind("tb1", 0) == 0) {
          if (lower.size() <= 90) segwit.push_back(cleaned);
        }
      }

      for (const std::string& address : legacy) {
        ++found;
        const auto decoded = base58_decode(address);
        Json data = Json::object();
        data["address"] = address;
        data["scheme"] = "base58check";
        if (!decoded.has_value() || decoded->size() < 5) {
          result.findings.push_back(direct("addr.invalid." + key + "." + std::to_string(found),
                                           "Malformed base58 address", address, data));
          continue;
        }
        const std::vector<std::uint8_t> payload(decoded->begin(), decoded->end() - 4);
        const std::vector<std::uint8_t> checksum(decoded->end() - 4, decoded->end());
        const auto expected = double_sha256(payload);
        const bool checksum_ok =
            std::equal(checksum.begin(), checksum.end(), expected.begin());
        const std::uint8_t version = payload.empty() ? 0 : payload.front();
        std::string chain = "unknown";
        std::string kind = "unknown";
        if (checksum_ok) {
          if (version == 0x00) {
            chain = "bitcoin";
            kind = "p2pkh";
          } else if (version == 0x05) {
            chain = "bitcoin";
            kind = "p2sh";
          } else if (version == 0x41) {
            chain = "tron";
            kind = "account";
          }
        }
        data["checksum_ok"] = checksum_ok;
        data["chain"] = chain;
        data["kind"] = kind;
        data["payload_bytes"] = static_cast<std::int64_t>(payload.size());
        if (!checksum_ok) {
          result.findings.push_back(hypothesis(
              "addr.checksum." + key + "." + std::to_string(found), "Checksum failure",
              address + " does not match its own checksum", data, 0.95));
        } else {
          ++valid;
          result.findings.push_back(direct("addr.valid." + key + "." + std::to_string(found),
                                           "Valid " + chain + " address",
                                           address + " (" + kind + ")", data));
        }
      }

      for (const std::string& address : segwit) {
        ++found;
        bool bech32m = false;
        const bool ok = bech32_verify(address, bech32m);
        Json data = Json::object();
        data["address"] = address;
        data["scheme"] = bech32m ? "bech32m" : "bech32";
        data["checksum_ok"] = ok;
        data["hrp"] = to_lower(address.substr(0, address.rfind('1')));
        if (ok) {
          ++valid;
          result.findings.push_back(direct("addr.segwit." + key + "." + std::to_string(found),
                                           "Valid segwit address", address, data));
        } else {
          result.findings.push_back(hypothesis(
              "addr.segwit_bad." + key + "." + std::to_string(found), "Segwit checksum failure",
              address, data, 0.95));
        }
      }

      for (const std::string& address : ethereum) {
        ++found;
        const bool ok = eip55_valid(address);
        Json data = Json::object();
        data["address"] = address;
        data["scheme"] = "eip-55";
        data["checksum_ok"] = ok;
        if (ok) {
          ++valid;
          result.findings.push_back(direct("addr.eth." + key + "." + std::to_string(found),
                                           "Valid ethereum address", address, data));
        } else {
          result.findings.push_back(hypothesis(
              "addr.eth_bad." + key + "." + std::to_string(found), "EIP-55 case checksum failure",
              address, data, 0.9));
        }
      }
    }
    if (!any || found == 0) return no_evidence();
    result.success = true;
    result.meta["addresses"] = static_cast<std::int64_t>(found);
    result.meta["valid"] = static_cast<std::int64_t>(valid);
    return result;
  }
};

}  // namespace

void register_data_seal_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<DbLens>());
  registry.add(std::make_unique<AddressSeal>());
}

}  // namespace uiiicrde
