#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "uiiicrde/core/inflate.hpp"
#include "uiiicrde/core/pdf_text.hpp"
#include "uiiicrde/legal/pdf_writer.hpp"
#include "uiiicrde/modules/module_registry.hpp"

namespace uiiicrde {
namespace {

std::vector<std::uint8_t> from_hex(const std::string& text) {
  std::vector<std::uint8_t> bytes;
  for (std::size_t index = 0; index + 1 < text.size(); index += 2) {
    bytes.push_back(static_cast<std::uint8_t>(std::stoi(text.substr(index, 2), nullptr, 16)));
  }
  return bytes;
}

std::filesystem::path scratch_file(const std::string& name, const std::string& content) {
  const std::filesystem::path path = std::filesystem::temp_directory_path() / name;
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(content.data(), static_cast<std::streamsize>(content.size()));
  return path;
}

TEST(Inflate, DecompressesKnownZlibVector) {
  // python3 -c "import zlib; print(zlib.compress(b'UIIICRDE inflate vector: ' +
  // bytes(range(32)) + b' done').hex())"
  const std::string hex =
      "789c0bf5f4f4740e727155c8cc4bcb492c4955284b4d2ec92fb2526060646266616563e7e0e4e2e6e1e5"
      "e3171014121611151397909492969195935748c9cf4b0500c2e30c15";
  const auto bytes = from_hex(hex);
  std::string error;
  const auto output = inflate::zlib(bytes, 4096, &error);
  ASSERT_TRUE(output.has_value()) << error;
  std::string expected = "UIIICRDE inflate vector: ";
  for (int value = 0; value < 32; ++value) expected.push_back(static_cast<char>(value));
  expected += " done";
  EXPECT_EQ(std::string(output->begin(), output->end()), expected);
}

TEST(Inflate, RejectsCorruptStreamsAndRespectsTheOutputCap) {
  const std::vector<std::uint8_t> garbage = {0x78, 0x9c, 0xff, 0xff, 0xff, 0xff};
  std::string error;
  EXPECT_FALSE(inflate::zlib(garbage, 1024, &error).has_value());
  EXPECT_FALSE(error.empty());

  const std::string hex =
      "789c0bf5f4f4740e727155c8cc4bcb492c4955284b4d2ec92fb2526060646266616563e7e0e4e2e6e1e5"
      "e3171014121611151397909492969195935748c9cf4b0500c2e30c15";
  EXPECT_FALSE(inflate::zlib(from_hex(hex), 8, &error).has_value());
}

TEST(PdfText, ExtractsTextAndMetadataFromAWrittenDocument) {
  legal::PdfWriter::Options options;
  options.title = "UIIICRDE evidence worksheet";
  options.author = "Analyst";
  legal::PdfWriter writer(options);
  writer.heading("UIIICRDE evidence worksheet");
  writer.paragraph("Case OP-2026-114. Evidence digest and custody narrative.");
  writer.key_value("SHA-256", "34073ec34eaf431767cfc8371959262023b3c602024018fe1260308297f1f3a6");
  const std::string pdf = writer.render();
  const std::filesystem::path path = scratch_file("uiiicrde-osint-test.pdf", pdf);
  const pdf::PdfText parsed = pdf::extract(path);
  EXPECT_TRUE(parsed.ok) << parsed.error;
  EXPECT_TRUE(parsed.has_text_layer) << parsed.error;
  EXPECT_GT(parsed.page_count, 0);
  EXPECT_NE(parsed.text.find("UIIICRDE"), std::string::npos);
  EXPECT_NE(parsed.text.find("OP-2026-114"), std::string::npos);
  const auto author = parsed.info.find("Author");
  ASSERT_NE(author, parsed.info.end());
  EXPECT_EQ(author->second, "Analyst");
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(OsintModules, SignalGrepClassifiesTextIndicators) {
  ModuleRegistry registry = ModuleRegistry::create_default();
  const std::string content =
      "Contact jane.doe@example.org from +1 415 555 0132. Host 203.0.113.9 served "
      "https://example.org/login and wallet 1BoatSLRHtKNngkdXEeobR76b53LETtpyT. "
      "Camera at 48.858370, 2.294481. IBAN DE89370400440532013000. SHA-256 "
      "34073ec34eaf431767cfc8371959262023b3c602024018fe1260308297f1f3a6";
  const std::filesystem::path path = scratch_file("uiiicrde-signalgrep.txt", content);

  EvidenceRef evidence;
  evidence.id = 1;
  evidence.case_id = "case-test";
  evidence.name = "statement.txt";
  evidence.media_type = "text/plain";
  evidence.byte_size = static_cast<std::int64_t>(content.size());
  evidence.blob_path = path;

  ModuleContext context;
  context.case_id = "case-test";
  context.evidence.push_back(evidence);
  const ModuleResult result = registry.dispatch(56, context);
  ASSERT_TRUE(result.success) << result.error.message;
  ASSERT_FALSE(result.findings.empty());

  bool email = false;
  bool iban = false;
  bool coordinate = false;
  for (const Finding& finding : result.findings) {
    if (finding.key == "indicator.email") email = true;
    if (finding.key == "indicator.iban") iban = true;
    if (finding.key == "indicator.coordinate") coordinate = true;
  }
  EXPECT_TRUE(email);
  EXPECT_TRUE(iban);
  EXPECT_TRUE(coordinate);
  EXPECT_GT(result.meta.at("indicator_total").as_int64(0), 4);
  std::error_code ec;
  std::filesystem::remove(path, ec);
}

TEST(OsintModules, ContactWeaveNormalisesEmailAndPhone) {
  ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext context;
  context.case_id = "case-test";
  context.params["email"] = "Jane.Doe@Example.org";
  context.params["phone"] = "+14155550132";
  context.params["name"] = "Jane Doe";
  const ModuleResult result = registry.dispatch(61, context);
  ASSERT_TRUE(result.success) << result.error.message;
  bool normalised = false;
  bool phone = false;
  for (const Finding& finding : result.findings) {
    if (finding.key == "contact.email") {
      normalised = finding.value == "jane.doe@example.org";
      EXPECT_EQ(finding.data.at("gravatar_hash").as_string().size(), 32u);
    }
    if (finding.key == "contact.phone") {
      phone = finding.value.find("+14155550132") != std::string::npos;
      EXPECT_EQ(finding.data.at("calling_code").as_string(), "+1");
    }
  }
  EXPECT_TRUE(normalised);
  EXPECT_TRUE(phone);
}

TEST(OsintModules, NetworkModulesRespectTheEgressBoundary) {
  ModuleRegistry registry = ModuleRegistry::create_default();
  ModuleContext context;
  context.params["domain"] = "example.org";
  const ModuleResult result = registry.dispatch(58, context);
  EXPECT_FALSE(result.success);
  EXPECT_EQ(result.http_status, HttpStatus::Forbidden);
  EXPECT_EQ(result.error.code, "EXTERNAL_TRANSMISSION_DISABLED");
}

}  // namespace
}  // namespace uiiicrde
