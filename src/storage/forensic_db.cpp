#include "uiiicrde/storage/forensic_db.hpp"

#include <sstream>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"

namespace uiiicrde {
namespace {

std::string col_text(sqlite3_stmt* stmt, int idx) {
  const unsigned char* ptr = sqlite3_column_text(stmt, idx);
  return ptr == nullptr ? std::string() : std::string(reinterpret_cast<const char*>(ptr));
}

std::string compute_custody_hash(const std::string& prev_hash, std::int64_t seq,
                                 const std::string& case_id, std::int64_t evidence_id,
                                 const std::string& event_type, const std::string& actor,
                                 const std::string& detail, const std::string& recorded_utc) {
  std::ostringstream oss;
  oss << prev_hash << '|' << seq << '|' << case_id << '|' << evidence_id << '|' << event_type
      << '|' << actor << '|' << detail << '|' << recorded_utc;
  return crypto::to_hex(crypto::sha256(oss.str()));
}

}  // namespace

Json CaseRecord::to_json() const {
  return Json{{"id", id},
              {"title", title},
              {"summary", summary},
              {"classification", classification},
              {"status", status},
              {"created_by", created_by},
              {"created_utc", created_utc},
              {"updated_utc", updated_utc}};
}

EvidenceRef EvidenceRecord::to_ref() const {
  EvidenceRef ref;
  ref.id = id;
  ref.name = original_name;
  ref.media_type = media_type;
  ref.byte_size = byte_size;
  ref.sha256 = sha256;
  ref.blake3 = blake3;
  ref.blob_path = blob_path;
  return ref;
}

Json EvidenceRecord::to_json() const {
  return Json{{"id", id},
              {"case_id", case_id},
              {"original_name", original_name},
              {"media_type", media_type},
              {"byte_size", byte_size},
              {"sha256", sha256},
              {"blake3", blake3},
              {"blob_path", blob_path.generic_string()},
              {"ingested_utc", ingested_utc},
              {"ingested_by", ingested_by},
              {"notes", notes}};
}

Json CustodyEvent::to_json() const {
  return Json{{"id", id},
              {"case_id", case_id},
              {"evidence_id", evidence_id},
              {"seq", seq},
              {"recorded_utc", recorded_utc},
              {"event_type", event_type},
              {"actor", actor},
              {"detail", detail},
              {"prev_hash", prev_hash},
              {"event_hash", event_hash}};
}

Json HumanReview::to_json() const {
  return Json{{"id", id},
              {"case_id", case_id},
              {"reviewer", reviewer},
              {"statement", statement},
              {"evidence_digest", evidence_digest},
              {"is_valid", is_valid},
              {"created_utc", created_utc},
              {"invalidated_utc", invalidated_utc},
              {"invalidated_reason", invalidated_reason}};
}

Json FindingRecord::to_json() const {
  return Json{{"id", id},
              {"case_id", case_id},
              {"evidence_id", evidence_id},
              {"module_id", module_id},
              {"module_name", module_name},
              {"tier", tier},
              {"title", title},
              {"value", value},
              {"confidence", confidence},
              {"source_url", source_url},
              {"source_retrieved_utc", source_retrieved_utc},
              {"created_utc", created_utc}};
}

ForensicDatabase::ForensicDatabase(std::filesystem::path db_path) : db_path_(std::move(db_path)) {
  std::string dir_error;
  if (!db_path_.parent_path().empty()) {
    paths::ensure_directory(db_path_.parent_path(), &dir_error);
  }
  const int rc = sqlite3_open_v2(db_path_.string().c_str(), &db_,
                                 SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                                 nullptr);
  if (rc != SQLITE_OK) {
    last_error_ = db_ != nullptr ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
    if (db_ != nullptr) {
      sqlite3_close(db_);
      db_ = nullptr;
    }
    return;
  }
  sqlite3_busy_timeout(db_, 5000);
  migrate();
}

ForensicDatabase::~ForensicDatabase() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ != nullptr) {
    sqlite3_close(db_);
    db_ = nullptr;
  }
}

std::string ForensicDatabase::last_error() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return last_error_;
}

bool ForensicDatabase::exec_sql_locked(const char* sql) {
  if (db_ == nullptr) {
    last_error_ = "database not open";
    return false;
  }
  char* err = nullptr;
  const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
  if (rc != SQLITE_OK) {
    last_error_ = err != nullptr ? err : sqlite3_errmsg(db_);
    if (err != nullptr) sqlite3_free(err);
    return false;
  }
  return true;
}

bool ForensicDatabase::migrate() {
  std::lock_guard<std::mutex> lock(mutex_);
  static constexpr const char* kSchema = R"SQL(
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA synchronous = FULL;
    PRAGMA secure_delete = ON;

    CREATE TABLE IF NOT EXISTS cases (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      classification TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_by TEXT NOT NULL DEFAULT 'analyst',
      created_utc TEXT NOT NULL,
      updated_utc TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS evidence_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
      original_name TEXT NOT NULL,
      media_type TEXT NOT NULL,
      byte_size INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      blake3 TEXT NOT NULL,
      blob_path TEXT NOT NULL,
      ingested_utc TEXT NOT NULL,
      ingested_by TEXT NOT NULL,
      notes TEXT NOT NULL DEFAULT '',
      UNIQUE(case_id, sha256)
    );

    CREATE TABLE IF NOT EXISTS custody_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
      evidence_id INTEGER NOT NULL DEFAULT 0,
      seq INTEGER NOT NULL,
      recorded_utc TEXT NOT NULL,
      event_type TEXT NOT NULL,
      actor TEXT NOT NULL,
      detail TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      event_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS human_reviews (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
      reviewer TEXT NOT NULL,
      statement TEXT NOT NULL,
      evidence_digest TEXT NOT NULL,
      is_valid INTEGER NOT NULL DEFAULT 1,
      created_utc TEXT NOT NULL,
      invalidated_utc TEXT NOT NULL DEFAULT '',
      invalidated_reason TEXT NOT NULL DEFAULT ''
    );

    CREATE TRIGGER IF NOT EXISTS trg_invalidate_reviews_on_new_evidence
    AFTER INSERT ON evidence_items
    BEGIN
      UPDATE human_reviews
      SET is_valid = 0,
          invalidated_utc = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
          invalidated_reason = 'New evidence ingested (' || NEW.original_name || ', sha256=' || substr(NEW.sha256, 1, 16) || ')'
      WHERE case_id = NEW.case_id AND is_valid = 1;

      UPDATE cases
      SET status = 'OPEN',
          updated_utc = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
      WHERE id = NEW.case_id AND status = 'REVIEWED';
    END;

    CREATE TABLE IF NOT EXISTS findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
      evidence_id INTEGER NOT NULL DEFAULT 0,
      module_id INTEGER NOT NULL,
      module_name TEXT NOT NULL,
      tier TEXT NOT NULL,
      title TEXT NOT NULL,
      value TEXT NOT NULL,
      confidence REAL NOT NULL DEFAULT 1.0,
      source_url TEXT NOT NULL DEFAULT '',
      source_retrieved_utc TEXT NOT NULL DEFAULT '',
      created_utc TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sandbox_execs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id TEXT NOT NULL,
      actor TEXT NOT NULL,
      executable TEXT NOT NULL,
      argv_json TEXT NOT NULL,
      exit_code INTEGER NOT NULL,
      duration_ms INTEGER NOT NULL,
      timed_out INTEGER NOT NULL,
      stdout_sha256 TEXT NOT NULL,
      stderr_sha256 TEXT NOT NULL,
      created_utc TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      scope TEXT NOT NULL,
      detail TEXT NOT NULL,
      created_utc TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_items(case_id);
    CREATE INDEX IF NOT EXISTS idx_custody_case_seq ON custody_events(case_id, seq);
    CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
    CREATE INDEX IF NOT EXISTS idx_reviews_case ON human_reviews(case_id, id DESC);
  )SQL";
  return exec_sql_locked(kSchema);
}

std::string ForensicDatabase::create_case(const std::string& title, const std::string& summary,
                                          const std::string& created_by,
                                          const std::string& classification) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return "";
  const std::string now = utc_now_iso8601();
  const auto rnd = crypto::random_bytes(8);
  const std::string case_id = "CASE-" + crypto::to_hex(rnd.data(), rnd.size());
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO cases(id, title, summary, classification, status, created_by, created_utc, updated_utc) "
      "VALUES(?, ?, ?, ?, 'OPEN', ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    last_error_ = sqlite3_errmsg(db_);
    return "";
  }
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, title.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, summary.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, classification.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, created_by.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, now.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, now.c_str(), -1, SQLITE_TRANSIENT);
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    last_error_ = sqlite3_errmsg(db_);
    return "";
  }
  return case_id;
}

std::optional<CaseRecord> ForensicDatabase::get_case(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return std::nullopt;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, title, summary, classification, status, created_by, created_utc, updated_utc "
      "FROM cases WHERE id = ?;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  std::optional<CaseRecord> out;
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    CaseRecord rec;
    rec.id = col_text(stmt, 0);
    rec.title = col_text(stmt, 1);
    rec.summary = col_text(stmt, 2);
    rec.classification = col_text(stmt, 3);
    rec.status = col_text(stmt, 4);
    rec.created_by = col_text(stmt, 5);
    rec.created_utc = col_text(stmt, 6);
    rec.updated_utc = col_text(stmt, 7);
    out = std::move(rec);
  }
  sqlite3_finalize(stmt);
  return out;
}

std::vector<CaseRecord> ForensicDatabase::list_cases() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<CaseRecord> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, title, summary, classification, status, created_by, created_utc, updated_utc "
      "FROM cases ORDER BY created_utc DESC;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    CaseRecord rec;
    rec.id = col_text(stmt, 0);
    rec.title = col_text(stmt, 1);
    rec.summary = col_text(stmt, 2);
    rec.classification = col_text(stmt, 3);
    rec.status = col_text(stmt, 4);
    rec.created_by = col_text(stmt, 5);
    rec.created_utc = col_text(stmt, 6);
    rec.updated_utc = col_text(stmt, 7);
    out.push_back(std::move(rec));
  }
  sqlite3_finalize(stmt);
  return out;
}

std::optional<EvidenceRecord> ForensicDatabase::find_evidence_by_sha256(
    const std::string& case_id, const std::string& sha256) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return std::nullopt;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, case_id, original_name, media_type, byte_size, sha256, blake3, blob_path, "
      "ingested_utc, ingested_by, notes FROM evidence_items WHERE case_id = ? AND sha256 = ?;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, sha256.c_str(), -1, SQLITE_TRANSIENT);
  std::optional<EvidenceRecord> out;
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    EvidenceRecord rec;
    rec.id = sqlite3_column_int64(stmt, 0);
    rec.case_id = col_text(stmt, 1);
    rec.original_name = col_text(stmt, 2);
    rec.media_type = col_text(stmt, 3);
    rec.byte_size = sqlite3_column_int64(stmt, 4);
    rec.sha256 = col_text(stmt, 5);
    rec.blake3 = col_text(stmt, 6);
    rec.blob_path = std::filesystem::path(col_text(stmt, 7));
    rec.ingested_utc = col_text(stmt, 8);
    rec.ingested_by = col_text(stmt, 9);
    rec.notes = col_text(stmt, 10);
    out = std::move(rec);
  }
  sqlite3_finalize(stmt);
  return out;
}

std::int64_t ForensicDatabase::insert_evidence(const EvidenceRecord& record) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return 0;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO evidence_items(case_id, original_name, media_type, byte_size, sha256, blake3, "
      "blob_path, ingested_utc, ingested_by, notes) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  const std::string blob_str = record.blob_path.generic_string();
  sqlite3_bind_text(stmt, 1, record.case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, record.original_name.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, record.media_type.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 4, record.byte_size);
  sqlite3_bind_text(stmt, 5, record.sha256.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, record.blake3.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, blob_str.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, record.ingested_utc.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, record.ingested_by.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, record.notes.c_str(), -1, SQLITE_TRANSIENT);
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  return sqlite3_last_insert_rowid(db_);
}

std::vector<EvidenceRecord> ForensicDatabase::list_evidence(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<EvidenceRecord> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, case_id, original_name, media_type, byte_size, sha256, blake3, blob_path, "
      "ingested_utc, ingested_by, notes FROM evidence_items WHERE case_id = ? ORDER BY id ASC;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    EvidenceRecord rec;
    rec.id = sqlite3_column_int64(stmt, 0);
    rec.case_id = col_text(stmt, 1);
    rec.original_name = col_text(stmt, 2);
    rec.media_type = col_text(stmt, 3);
    rec.byte_size = sqlite3_column_int64(stmt, 4);
    rec.sha256 = col_text(stmt, 5);
    rec.blake3 = col_text(stmt, 6);
    rec.blob_path = std::filesystem::path(col_text(stmt, 7));
    rec.ingested_utc = col_text(stmt, 8);
    rec.ingested_by = col_text(stmt, 9);
    rec.notes = col_text(stmt, 10);
    out.push_back(std::move(rec));
  }
  sqlite3_finalize(stmt);
  return out;
}

std::string ForensicDatabase::current_evidence_digest_locked(const std::string& case_id) const {
  std::ostringstream oss;
  oss << "case:" << case_id;
  if (db_ != nullptr) {
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT sha256, blake3 FROM evidence_items WHERE case_id = ? ORDER BY sha256 ASC;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
      sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
      while (sqlite3_step(stmt) == SQLITE_ROW) {
        oss << '|' << col_text(stmt, 0) << ':' << col_text(stmt, 1);
      }
      sqlite3_finalize(stmt);
    }
  }
  return crypto::to_hex(crypto::sha256(oss.str()));
}

std::string ForensicDatabase::current_evidence_digest(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return current_evidence_digest_locked(case_id);
}

std::int64_t ForensicDatabase::append_custody_event_locked(const std::string& case_id,
                                                           std::int64_t evidence_id,
                                                           const std::string& event_type,
                                                           const std::string& actor,
                                                           const std::string& detail) {
  if (db_ == nullptr) return 0;
  std::int64_t next_seq = 1;
  std::string prev_hash(64, '0');
  {
    sqlite3_stmt* q = nullptr;
    const char* qsql =
        "SELECT seq, event_hash FROM custody_events WHERE case_id = ? ORDER BY seq DESC LIMIT 1;";
    if (sqlite3_prepare_v2(db_, qsql, -1, &q, nullptr) == SQLITE_OK) {
      sqlite3_bind_text(q, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
      if (sqlite3_step(q) == SQLITE_ROW) {
        next_seq = sqlite3_column_int64(q, 0) + 1;
        prev_hash = col_text(q, 1);
      }
      sqlite3_finalize(q);
    }
  }
  const std::string now = utc_now_iso8601();
  const std::string ev_hash =
      compute_custody_hash(prev_hash, next_seq, case_id, evidence_id, event_type, actor, detail, now);

  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO custody_events(case_id, evidence_id, seq, recorded_utc, event_type, actor, "
      "detail, prev_hash, event_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 2, evidence_id);
  sqlite3_bind_int64(stmt, 3, next_seq);
  sqlite3_bind_text(stmt, 4, now.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, event_type.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, actor.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, detail.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, prev_hash.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, ev_hash.c_str(), -1, SQLITE_TRANSIENT);
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  return sqlite3_last_insert_rowid(db_);
}

std::int64_t ForensicDatabase::append_custody_event(const std::string& case_id,
                                                    std::int64_t evidence_id,
                                                    const std::string& event_type,
                                                    const std::string& actor,
                                                    const std::string& detail) {
  std::lock_guard<std::mutex> lock(mutex_);
  return append_custody_event_locked(case_id, evidence_id, event_type, actor, detail);
}

std::vector<CustodyEvent> ForensicDatabase::custody_ledger(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<CustodyEvent> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, case_id, evidence_id, seq, recorded_utc, event_type, actor, detail, prev_hash, "
      "event_hash FROM custody_events WHERE case_id = ? ORDER BY seq ASC;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    CustodyEvent ev;
    ev.id = sqlite3_column_int64(stmt, 0);
    ev.case_id = col_text(stmt, 1);
    ev.evidence_id = sqlite3_column_int64(stmt, 2);
    ev.seq = sqlite3_column_int64(stmt, 3);
    ev.recorded_utc = col_text(stmt, 4);
    ev.event_type = col_text(stmt, 5);
    ev.actor = col_text(stmt, 6);
    ev.detail = col_text(stmt, 7);
    ev.prev_hash = col_text(stmt, 8);
    ev.event_hash = col_text(stmt, 9);
    out.push_back(std::move(ev));
  }
  sqlite3_finalize(stmt);
  return out;
}

bool ForensicDatabase::verify_custody_chain(const std::string& case_id, std::string* error) const {
  const auto events = custody_ledger(case_id);
  std::string expected_prev(64, '0');
  std::int64_t expected_seq = 1;
  for (const CustodyEvent& ev : events) {
    if (ev.seq != expected_seq) {
      if (error != nullptr) *error = "sequence gap at seq " + std::to_string(ev.seq);
      return false;
    }
    if (ev.prev_hash != expected_prev) {
      if (error != nullptr) *error = "prev_hash mismatch at seq " + std::to_string(ev.seq);
      return false;
    }
    const std::string recomputed = compute_custody_hash(
        ev.prev_hash, ev.seq, ev.case_id, ev.evidence_id, ev.event_type, ev.actor, ev.detail,
        ev.recorded_utc);
    if (recomputed != ev.event_hash) {
      if (error != nullptr) *error = "event_hash tampered at seq " + std::to_string(ev.seq);
      return false;
    }
    expected_prev = ev.event_hash;
    ++expected_seq;
  }
  return true;
}

std::int64_t ForensicDatabase::record_human_review(const std::string& case_id,
                                                   const std::string& reviewer,
                                                   const std::string& statement) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return 0;
  const std::string digest = current_evidence_digest_locked(case_id);
  const std::string now = utc_now_iso8601();
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO human_reviews(case_id, reviewer, statement, evidence_digest, is_valid, created_utc) "
      "VALUES(?, ?, ?, ?, 1, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, reviewer.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, statement.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, digest.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, now.c_str(), -1, SQLITE_TRANSIENT);
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  const std::int64_t review_id = sqlite3_last_insert_rowid(db_);
  append_custody_event_locked(case_id, 0, "HUMAN_REVIEW_SIGNED", reviewer,
                              "review_id=" + std::to_string(review_id));
  return review_id;
}

bool ForensicDatabase::has_valid_human_review(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return false;
  sqlite3_stmt* stmt = nullptr;
  const char* sql = "SELECT COUNT(*) FROM human_reviews WHERE case_id = ? AND is_valid = 1;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  bool valid = false;
  if (sqlite3_step(stmt) == SQLITE_ROW) valid = sqlite3_column_int64(stmt, 0) > 0;
  sqlite3_finalize(stmt);
  return valid;
}

std::optional<HumanReview> ForensicDatabase::latest_human_review(const std::string& case_id) const {
  const auto list = list_human_reviews(case_id);
  if (list.empty()) return std::nullopt;
  return list.front();
}

std::vector<HumanReview> ForensicDatabase::list_human_reviews(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<HumanReview> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, case_id, reviewer, statement, evidence_digest, is_valid, created_utc, "
      "invalidated_utc, invalidated_reason FROM human_reviews WHERE case_id = ? ORDER BY id DESC;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    HumanReview rev;
    rev.id = sqlite3_column_int64(stmt, 0);
    rev.case_id = col_text(stmt, 1);
    rev.reviewer = col_text(stmt, 2);
    rev.statement = col_text(stmt, 3);
    rev.evidence_digest = col_text(stmt, 4);
    rev.is_valid = sqlite3_column_int(stmt, 5) != 0;
    rev.created_utc = col_text(stmt, 6);
    rev.invalidated_utc = col_text(stmt, 7);
    rev.invalidated_reason = col_text(stmt, 8);
    out.push_back(std::move(rev));
  }
  sqlite3_finalize(stmt);
  return out;
}

std::int64_t ForensicDatabase::insert_finding(const std::string& case_id, std::int64_t evidence_id,
                                              int module_id, const std::string& module_name,
                                              const std::string& tier, const std::string& title,
                                              const std::string& value, double confidence,
                                              const std::string& source_url,
                                              const std::string& source_retrieved_utc) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return 0;
  const std::string now = utc_now_iso8601();
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO findings(case_id, evidence_id, module_id, module_name, tier, title, value, "
      "confidence, source_url, source_retrieved_utc, created_utc) "
      "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 2, evidence_id);
  sqlite3_bind_int(stmt, 3, module_id);
  sqlite3_bind_text(stmt, 4, module_name.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, tier.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, title.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, value.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_double(stmt, 8, confidence);
  sqlite3_bind_text(stmt, 9, source_url.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, source_retrieved_utc.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 11, now.c_str(), -1, SQLITE_TRANSIENT);
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    last_error_ = sqlite3_errmsg(db_);
    return 0;
  }
  return sqlite3_last_insert_rowid(db_);
}

std::vector<FindingRecord> ForensicDatabase::list_findings(const std::string& case_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<FindingRecord> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, case_id, evidence_id, module_id, module_name, tier, title, value, confidence, "
      "source_url, source_retrieved_utc, created_utc FROM findings WHERE case_id = ? ORDER BY id ASC;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    FindingRecord rec;
    rec.id = sqlite3_column_int64(stmt, 0);
    rec.case_id = col_text(stmt, 1);
    rec.evidence_id = sqlite3_column_int64(stmt, 2);
    rec.module_id = sqlite3_column_int(stmt, 3);
    rec.module_name = col_text(stmt, 4);
    rec.tier = col_text(stmt, 5);
    rec.title = col_text(stmt, 6);
    rec.value = col_text(stmt, 7);
    rec.confidence = sqlite3_column_double(stmt, 8);
    rec.source_url = col_text(stmt, 9);
    rec.source_retrieved_utc = col_text(stmt, 10);
    rec.created_utc = col_text(stmt, 11);
    out.push_back(std::move(rec));
  }
  sqlite3_finalize(stmt);
  return out;
}

void ForensicDatabase::record_sandbox_exec(const std::string& case_id, const std::string& actor,
                                           const std::string& executable,
                                           const std::string& argv_json, int exit_code,
                                           std::int64_t duration_ms, bool timed_out,
                                           const std::string& stdout_sha256,
                                           const std::string& stderr_sha256) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return;
  const std::string now = utc_now_iso8601();
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO sandbox_execs(case_id, actor, executable, argv_json, exit_code, duration_ms, "
      "timed_out, stdout_sha256, stderr_sha256, created_utc) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return;
  sqlite3_bind_text(stmt, 1, case_id.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, actor.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, executable.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, argv_json.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 5, exit_code);
  sqlite3_bind_int64(stmt, 6, duration_ms);
  sqlite3_bind_int(stmt, 7, timed_out ? 1 : 0);
  sqlite3_bind_text(stmt, 8, stdout_sha256.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, stderr_sha256.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, now.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_step(stmt);
  sqlite3_finalize(stmt);
}

void ForensicDatabase::log_audit(const std::string& actor, const std::string& action,
                                 const std::string& target, const std::string& scope,
                                 const std::string& detail) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ == nullptr) return;
  const std::string now = utc_now_iso8601();
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "INSERT INTO audit_log(actor, action, target, scope, detail, created_utc) "
      "VALUES(?, ?, ?, ?, ?, ?);";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return;
  sqlite3_bind_text(stmt, 1, actor.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, action.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, target.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, scope.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, detail.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, now.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_step(stmt);
  sqlite3_finalize(stmt);
}

std::vector<Json> ForensicDatabase::audit_entries(std::size_t limit) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Json> out;
  if (db_ == nullptr) return out;
  sqlite3_stmt* stmt = nullptr;
  const char* sql =
      "SELECT id, actor, action, target, scope, detail, created_utc FROM audit_log "
      "ORDER BY id DESC LIMIT ?;";
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) return out;
  sqlite3_bind_int64(stmt, 1, static_cast<std::int64_t>(limit));
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    out.push_back(Json{{"id", sqlite3_column_int64(stmt, 0)},
                       {"actor", col_text(stmt, 1)},
                       {"action", col_text(stmt, 2)},
                       {"target", col_text(stmt, 3)},
                       {"scope", col_text(stmt, 4)},
                       {"detail", col_text(stmt, 5)},
                       {"created_utc", col_text(stmt, 6)}});
  }
  sqlite3_finalize(stmt);
  return out;
}

}  // namespace uiiicrde
