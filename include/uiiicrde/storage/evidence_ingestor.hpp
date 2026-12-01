// UIIICRDE v4.4 — forensic evidence ingestor enforcing the 128 MiB cap,
// dual SHA-256 + BLAKE3 hashing, content-addressed blob storage and deduplication.
#pragma once

#include <filesystem>
#include <string>

#include "uiiicrde/core/types.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {

struct IngestResult {
  bool ok = false;
  bool duplicate = false;
  HttpStatus http_status = HttpStatus::Created;
  Error error;
  EvidenceRecord record;
};

class EvidenceIngestor {
 public:
  EvidenceIngestor(ForensicDatabase& database, std::filesystem::path blobs_root);

  IngestResult ingest(const std::string& case_id, const std::filesystem::path& source_path,
                      const std::string& actor = "analyst",
                      const std::string& media_type = "",
                      const std::string& notes = "",
                      const std::string& original_name_override = "");

  static std::string detect_media_type(const std::filesystem::path& path);

 private:
  ForensicDatabase& database_;
  std::filesystem::path blobs_root_;
};

}  // namespace uiiicrde
