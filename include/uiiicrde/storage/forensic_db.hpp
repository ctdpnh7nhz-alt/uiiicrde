// UIIICRDE v4.4 — local-first SQLite WAL forensic database, hash-chained
// custody ledger, and automatic human-review invalidation trigger.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "sqlite3.h"
#include "uiiicrde/core/json.hpp"
#include "uiiicrde/core/types.hpp"

namespace uiiicrde {

struct CaseRecord {
  std::string id;
  std::string title;
  std::string summary;
  std::string classification = "UNCLASSIFIED";
  std::string status = "OPEN";
  std::string created_by = "analyst";
  std::string created_utc;
  std::string updated_utc;

  Json to_json() const;
};

struct EvidenceRecord {
  std::int64_t id = 0;
  std::string case_id;
  std::string original_name;
  std::string media_type = "application/octet-stream";
  std::int64_t byte_size = 0;
  std::string sha256;
  std::string blake3;
  std::filesystem::path blob_path;
  std::string ingested_utc;
  std::string ingested_by = "analyst";
  std::string notes;

  EvidenceRef to_ref() const;
  Json to_json() const;
};

struct CustodyEvent {
  std::int64_t id = 0;
  std::string case_id;
  std::int64_t evidence_id = 0;
  std::int64_t seq = 0;
  std::string recorded_utc;
  std::string event_type;
  std::string actor;
  std::string detail;
  std::string prev_hash;
  std::string event_hash;

  Json to_json() const;
};

struct HumanReview {
  std::int64_t id = 0;
  std::string case_id;
  std::string reviewer;
  std::string statement;
  std::string evidence_digest;
  bool is_valid = true;
  std::string created_utc;
  std::string invalidated_utc;
  std::string invalidated_reason;

  Json to_json() const;
};

struct FindingRecord {
  std::int64_t id = 0;
  std::string case_id;
  std::int64_t evidence_id = 0;
  int module_id = 0;
  std::string module_name;
  std::string tier;
  std::string title;
  std::string value;
  double confidence = 1.0;
  std::string source_url;
  std::string source_retrieved_utc;
  std::string created_utc;

  Json to_json() const;
};

class ForensicDatabase {
 public:
  explicit ForensicDatabase(std::filesystem::path db_path);
  ~ForensicDatabase();

  ForensicDatabase(const ForensicDatabase&) = delete;
  ForensicDatabase& operator=(const ForensicDatabase&) = delete;

  bool ok() const noexcept { return db_ != nullptr; }
  bool migrate();
  std::string last_error() const;

  std::string create_case(const std::string& title, const std::string& summary = "",
                          const std::string& created_by = "analyst",
                          const std::string& classification = "UNCLASSIFIED");
  std::optional<CaseRecord> get_case(const std::string& case_id) const;
  std::vector<CaseRecord> list_cases() const;

  std::optional<EvidenceRecord> find_evidence_by_sha256(const std::string& case_id,
                                                        const std::string& sha256) const;
  std::int64_t insert_evidence(const EvidenceRecord& record);
  std::vector<EvidenceRecord> list_evidence(const std::string& case_id) const;
  std::string current_evidence_digest(const std::string& case_id) const;

  std::int64_t append_custody_event(const std::string& case_id, std::int64_t evidence_id,
                                    const std::string& event_type, const std::string& actor,
                                    const std::string& detail);
  std::vector<CustodyEvent> custody_ledger(const std::string& case_id) const;
  bool verify_custody_chain(const std::string& case_id, std::string* error = nullptr) const;

  std::int64_t record_human_review(const std::string& case_id, const std::string& reviewer,
                                   const std::string& statement);
  bool has_valid_human_review(const std::string& case_id) const;
  std::optional<HumanReview> latest_human_review(const std::string& case_id) const;
  std::vector<HumanReview> list_human_reviews(const std::string& case_id) const;

  std::int64_t insert_finding(const std::string& case_id, std::int64_t evidence_id, int module_id,
                              const std::string& module_name, const std::string& tier,
                              const std::string& title, const std::string& value,
                              double confidence = 1.0, const std::string& source_url = "",
                              const std::string& source_retrieved_utc = "");
  std::vector<FindingRecord> list_findings(const std::string& case_id) const;

  void record_sandbox_exec(const std::string& case_id, const std::string& actor,
                           const std::string& executable, const std::string& argv_json,
                           int exit_code, std::int64_t duration_ms, bool timed_out,
                           const std::string& stdout_sha256, const std::string& stderr_sha256);

  void log_audit(const std::string& actor, const std::string& action, const std::string& target,
                 const std::string& scope = "local", const std::string& detail = "");
  std::vector<Json> audit_entries(std::size_t limit = 100) const;

 private:
  bool exec_sql_locked(const char* sql);
  std::string current_evidence_digest_locked(const std::string& case_id) const;
  std::int64_t append_custody_event_locked(const std::string& case_id, std::int64_t evidence_id,
                                           const std::string& event_type, const std::string& actor,
                                           const std::string& detail);

  std::filesystem::path db_path_;
  sqlite3* db_ = nullptr;
  mutable std::mutex mutex_;
  mutable std::string last_error_;
};

}  // namespace uiiicrde
