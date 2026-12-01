// UIIICRDE v4.3 — keccak, addresses, mail, tracks, carving, database and names.
#include <gtest/gtest.h>

#include <sqlite3.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/sha3.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace {

using uiiicrde::EvidenceRef;
using uiiicrde::ModuleContext;
using uiiicrde::ModuleResult;
using uiiicrde::ModuleRegistry;

std::filesystem::path scratch_dir() {
  const std::filesystem::path directory =
      std::filesystem::temp_directory_path() / "uiiicrde-v43-tests";
  std::filesystem::create_directories(directory);
  return directory;
}

EvidenceRef write_evidence(const std::string& name, const std::string& bytes,
                           const std::string& media_type) {
  const std::filesystem::path path = scratch_dir() / name;
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  stream.close();
  EvidenceRef evidence;
  evidence.id = 1;
  evidence.case_id = "case-test";
  evidence.name = name;
  evidence.sha256 = uiiicrde::crypto::to_hex(uiiicrde::crypto::sha256(bytes));
  evidence.blake3 = evidence.sha256;
  evidence.byte_size = static_cast<std::int64_t>(bytes.size());
  evidence.media_type = media_type;
  evidence.blob_path = path;
  return evidence;
}

ModuleContext context_for(const EvidenceRef& evidence) {
  ModuleContext context;
  context.case_id = "case-test";
  context.workspace = scratch_dir();
  context.evidence = {evidence};
  context.max_input_bytes = 64u << 20;
  return context;
}

const ModuleResult run_module(int id, const EvidenceRef& evidence) {
  const ModuleRegistry registry = ModuleRegistry::create_default();
  const uiiicrde::IIntelModule* module = registry.find(id);
  if (module == nullptr) {
    ModuleResult failure;
    failure.error.code = "MISSING_MODULE";
    return failure;
  }
  return module->run(context_for(evidence));
}

bool has_key(const ModuleResult& result, const std::string& prefix) {
  for (const auto& finding : result.findings) {
    if (finding.key.rfind(prefix, 0) == 0) return true;
  }
  return false;
}

}  // namespace

TEST(Keccak, MatchesTheEthereumEmptyStringVector) {
  const auto digest = uiiicrde::crypto::keccak256(std::string_view());
  EXPECT_EQ(uiiicrde::crypto::to_hex(digest.data(), digest.size()),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
}

TEST(AddressSeal, ValidatesBitcoinSegwitAndEthereumAddresses) {
  const std::string text =
      "wallet 1BoatSLRHtKNngkdXEeobR76b53LETtpyT and "
      "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq and "
      "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
  const EvidenceRef evidence = write_evidence("addresses.txt", text, "text/plain");
  const ModuleResult result = run_module(79, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  EXPECT_TRUE(has_key(result, "addr.valid."));
  EXPECT_TRUE(has_key(result, "addr.segwit."));
  EXPECT_TRUE(has_key(result, "addr.eth."));
  EXPECT_EQ(result.meta.at("valid").as_int64(0), 3);
}

TEST(AddressSeal, RejectsABrokenChecksum) {
  const std::string text = "1BoatSLRHtKNngkdXEeobR76b53LETtpyU";
  const EvidenceRef evidence = write_evidence("bad-address.txt", text, "text/plain");
  const ModuleResult result = run_module(79, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  EXPECT_TRUE(has_key(result, "addr.checksum.") || has_key(result, "addr.invalid."));
  EXPECT_EQ(result.meta.at("valid").as_int64(0), 0);
}

TEST(MailTrace, ReadsHopsAuthenticationAndAttachments) {
  const std::string message =
      "Received: from mail.example.org (mail.example.org [203.0.113.9]) by mx.local\n"
      "\twith ESMTPS id 4f1; Wed, 1 Jan 2026 10:00:00 +0000\r\n"
      "Received: from workstation (unknown [198.51.100.4]) by mail.example.org\r\n"
      "Authentication-Results: mx.local; spf=pass smtp.mailfrom=example.org; "
      "dkim=pass header.d=example.org; dmarc=pass\r\n"
      "From: Alice <alice@example.org>\r\n"
      "Return-Path: <bounce@other.example>\r\n"
      "Subject: Invoice\r\n"
      "Message-ID: <abc123@example.org>\r\n"
      "Date: Wed, 1 Jan 2026 10:00:00 +0000\r\n"
      "MIME-Version: 1.0\r\n"
      "Content-Type: multipart/mixed; boundary=\"b1\"\r\n"
      "\r\n"
      "--b1\r\n"
      "Content-Type: text/plain\r\n"
      "\r\n"
      "Please find the invoice attached.\r\n"
      "--b1\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n"
      "Content-Transfer-Encoding: base64\r\n"
      "\r\n"
      "aGVsbG8gd29ybGQ=\r\n"
      "--b1--\r\n";
  const EvidenceRef evidence = write_evidence("message.eml", message, "text/plain");
  const ModuleResult result = run_module(75, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  EXPECT_TRUE(has_key(result, "mail.envelope."));
  EXPECT_TRUE(has_key(result, "mail.hops."));
  EXPECT_TRUE(has_key(result, "mail.auth."));
  EXPECT_TRUE(has_key(result, "mail.attachments."));
  EXPECT_TRUE(has_key(result, "mail.mismatch."));
}

TEST(GeoTrack, ComputesDistanceAndFlagsAnImpossibleLeg) {
  const std::string gpx =
      "<?xml version=\"1.0\"?><gpx><trk><trkseg>"
      "<trkpt lat=\"48.8584\" lon=\"2.2945\"><time>2026-01-01T10:00:00Z</time></trkpt>"
      "<trkpt lat=\"48.8684\" lon=\"2.2945\"><time>2026-01-01T10:00:01Z</time></trkpt>"
      "</trkseg></trk></gpx>";
  const EvidenceRef evidence = write_evidence("track.gpx", gpx, "application/gpx+xml");
  const ModuleResult result = run_module(76, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  ASSERT_TRUE(has_key(result, "geo.track."));
  EXPECT_TRUE(has_key(result, "geo.anomaly."));
}

TEST(CarveLens, FindsAppendedDataAfterAJPEG) {
  std::string bytes;
  bytes.push_back(static_cast<char>(0xFF));
  bytes.push_back(static_cast<char>(0xD8));
  bytes.push_back(static_cast<char>(0xFF));
  bytes.append(64, '\x20');
  bytes.push_back(static_cast<char>(0xFF));
  bytes.push_back(static_cast<char>(0xD9));
  bytes.append("SECRET-PAYLOAD-0123456789");
  const EvidenceRef evidence = write_evidence("carve.jpg", bytes, "image/jpeg");
  const ModuleResult result = run_module(73, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  EXPECT_TRUE(has_key(result, "carve.type."));
  EXPECT_TRUE(has_key(result, "carve.trailer."));
}

TEST(NameGuard, DecodesPunycodeAndFlagsMixedScript) {
  const std::string text = "login at xn--80ak6aa92e.com today";
  const EvidenceRef evidence = write_evidence("domains.txt", text, "text/plain");
  const ModuleResult result = run_module(77, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  EXPECT_TRUE(has_key(result, "name.homograph."));
}

TEST(DbLens, ReportsTablesAndRowsWithoutWriting) {
  const std::filesystem::path path = scratch_dir() / "lens.sqlite";
  std::filesystem::remove(path);
  sqlite3* database = nullptr;
  ASSERT_EQ(sqlite3_open(path.string().c_str(), &database), SQLITE_OK);
  ASSERT_EQ(sqlite3_exec(database,
                         "CREATE TABLE people(id INTEGER PRIMARY KEY, name TEXT);"
                         "INSERT INTO people(name) VALUES('a'),('b'),('c');",
                         nullptr, nullptr, nullptr),
            SQLITE_OK);
  sqlite3_close(database);

  const std::string raw = std::string("SQLite format 3") + std::string(1, '\0') +
                          std::string(84, '\0');
  EvidenceRef evidence = write_evidence("lens.sqlite", raw, "application/vnd.sqlite3");
  evidence.blob_path = path;
  evidence.byte_size = static_cast<std::int64_t>(std::filesystem::file_size(path));
  const ModuleResult result = run_module(78, evidence);
  ASSERT_TRUE(result.success) << result.error.message;
  ASSERT_TRUE(has_key(result, "db.summary."));
  EXPECT_TRUE(has_key(result, "db.objects."));
}

TEST(VisionDesk, RefusesWithoutExternalTransmission) {
  const std::string bytes(4096, '\x20');
  const EvidenceRef evidence = write_evidence("photo.jpg", bytes, "image/jpeg");
  const ModuleResult result = run_module(72, evidence);
  EXPECT_FALSE(result.success);
  EXPECT_EQ(result.http_status, uiiicrde::HttpStatus::Forbidden);
}
