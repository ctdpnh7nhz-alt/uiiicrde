#include "uiiicrde/storage/evidence_ingestor.hpp"

#include <cctype>
#include <system_error>

#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/core/paths.hpp"

namespace uiiicrde {

EvidenceIngestor::EvidenceIngestor(ForensicDatabase& database, std::filesystem::path blobs_root)
    : database_(database), blobs_root_(std::move(blobs_root)) {}

IngestResult EvidenceIngestor::ingest(const std::string& case_id,
                                      const std::filesystem::path& source_path,
                                      const std::string& actor, const std::string& media_type,
                                      const std::string& notes,
                                      const std::string& original_name_override) {
  IngestResult out;
  if (!database_.get_case(case_id).has_value()) {
    out.http_status = HttpStatus::NotFound;
    out.error = Error::make("CASE_NOT_FOUND", "no case with id " + case_id, HttpStatus::NotFound);
    return out;
  }

  std::error_code ec;
  if (!std::filesystem::exists(source_path, ec) || !std::filesystem::is_regular_file(source_path, ec)) {
    out.http_status = HttpStatus::BadRequest;
    out.error = Error::make("EVIDENCE_SOURCE_MISSING", "source file does not exist", HttpStatus::BadRequest);
    return out;
  }

  const std::uint64_t size = std::filesystem::file_size(source_path, ec);
  if (ec) {
    out.http_status = HttpStatus::InternalServerError;
    out.error = Error::make("EVIDENCE_STAT_FAILED", ec.message(), HttpStatus::InternalServerError);
    return out;
  }
  if (size > kMaxEvidenceBytes) {
    out.http_status = HttpStatus::PayloadTooLarge;
    out.error = Error::make("EVIDENCE_TOO_LARGE",
                            "evidence exceeds the 128 MiB single-file limit",
                            HttpStatus::PayloadTooLarge);
    return out;
  }

  const DualDigest digest = DualHasher::hash_file(source_path);
  if (digest.sha256.size() != 64 || digest.blake3.size() != 64) {
    out.http_status = HttpStatus::InternalServerError;
    out.error = Error::make("EVIDENCE_HASH_FAILED", "unable to compute dual digest",
                            HttpStatus::InternalServerError);
    return out;
  }

  if (const auto existing = database_.find_evidence_by_sha256(case_id, digest.sha256);
      existing.has_value()) {
    out.ok = true;
    out.duplicate = true;
    out.http_status = HttpStatus::Ok;
    out.record = *existing;
    return out;
  }

  const std::filesystem::path shard_dir = blobs_root_ / digest.sha256.substr(0, 2);
  std::string dir_err;
  if (!paths::ensure_directory(shard_dir, &dir_err)) {
    out.http_status = HttpStatus::InternalServerError;
    out.error = Error::make("BLOB_DIR_FAILED", dir_err, HttpStatus::InternalServerError);
    return out;
  }

  const std::filesystem::path blob_path = shard_dir / digest.sha256;
  if (!std::filesystem::exists(blob_path, ec)) {
    std::filesystem::copy_file(source_path, blob_path, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
      out.http_status = HttpStatus::InternalServerError;
      out.error = Error::make("BLOB_COPY_FAILED", ec.message(), HttpStatus::InternalServerError);
      return out;
    }
  }

  EvidenceRecord rec;
  rec.case_id = case_id;
  rec.original_name =
      original_name_override.empty() ? source_path.filename().string() : original_name_override;
  rec.media_type = media_type.empty() ? "application/octet-stream" : media_type;
  rec.byte_size = static_cast<std::int64_t>(size);
  rec.sha256 = digest.sha256;
  rec.blake3 = digest.blake3;
  rec.blob_path = blob_path;
  rec.ingested_utc = utc_now_iso8601();
  rec.ingested_by = actor.empty() ? "analyst" : actor;
  rec.notes = notes;

  const std::int64_t id = database_.insert_evidence(rec);
  if (id <= 0) {
    out.http_status = HttpStatus::InternalServerError;
    out.error = Error::make("EVIDENCE_DB_FAILED", database_.last_error(),
                            HttpStatus::InternalServerError);
    return out;
  }
  rec.id = id;
  database_.append_custody_event(
      case_id, id, "EVIDENCE_INGESTED", rec.ingested_by,
      rec.original_name + " sha256=" + rec.sha256 + " blake3=" + rec.blake3);

  out.ok = true;
  out.duplicate = false;
  out.http_status = HttpStatus::Created;
  out.record = std::move(rec);
  return out;
}

std::string EvidenceIngestor::detect_media_type(const std::filesystem::path& path) {
  std::string ext = path.extension().string();
  for (char& ch : ext) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  if (ext == ".jpg" || ext == ".jpeg") return "image/jpeg";
  if (ext == ".png") return "image/png";
  if (ext == ".webp") return "image/webp";
  if (ext == ".gif") return "image/gif";
  if (ext == ".pdf") return "application/pdf";
  if (ext == ".eml") return "message/rfc822";
  if (ext == ".gpx") return "application/gpx+xml";
  if (ext == ".kml") return "application/vnd.google-earth.kml+xml";
  if (ext == ".json") return "application/json";
  if (ext == ".csv") return "text/csv";
  if (ext == ".txt" || ext == ".md" || ext == ".log") return "text/plain";
  if (ext == ".wav") return "audio/wav";
  if (ext == ".mp3") return "audio/mpeg";
  if (ext == ".mp4") return "video/mp4";
  if (ext == ".mov") return "video/quicktime";
  if (ext == ".pcap" || ext == ".pcapng") return "application/vnd.tcpdump.pcap";
  if (ext == ".sqlite" || ext == ".db") return "application/vnd.sqlite3";
  if (ext == ".zip" || ext == ".docx" || ext == ".xlsx" || ext == ".pptx") return "application/zip";
  return "application/octet-stream";
}

}  // namespace uiiicrde
