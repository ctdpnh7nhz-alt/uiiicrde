// UIIICRDE v4.1 — LEGAL module 55: VerumSeal court-style dossier export.
#include <algorithm>
#include <cctype>
#include <cmath>
#include <map>
#include <fstream>
#include <sstream>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/core/paths.hpp"
#include "uiiicrde/legal/pdf_writer.hpp"
#include "uiiicrde/modules/governance_enforcer.hpp"
#include "uiiicrde/modules/module_helpers.hpp"
#include "uiiicrde/modules/module_registry.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {
namespace {

using namespace modules;

class VerumSeal final : public ModuleBase {
 public:
  VerumSeal()
      : ModuleBase(55, "VerumSeal", ModuleCategory::Legal, ModuleStatus::Functional,
                   "Court-admissible epistemic dossier export",
                   "libharu-class deterministic PDF + dual-hash seal manifest", false) {}

  ModuleResult run(const ModuleContext& context) const override {
    ModuleResult result = begin();
    if (context.database == nullptr) {
      return fail(HttpStatus::InternalServerError, "DATABASE_UNAVAILABLE",
                  "VerumSeal requires the case database handle to read custody and reviews");
    }
    const std::string case_id = context.case_id;
    if (case_id.empty()) return bad_parameters("case_id is required");
    const auto case_record = context.database->get_case(case_id);
    if (!case_record.has_value()) {
      return fail(HttpStatus::NotFound, "CASE_NOT_FOUND", "no case with id " + case_id);
    }
    const std::vector<EvidenceRecord> evidence = context.database->list_evidence(case_id);
    if (evidence.empty()) {
      return fail(HttpStatus::BadRequest, "MISSING_EVIDENCE",
                  "a dossier cannot be sealed for a case with no evidence");
    }
    const std::vector<CustodyEvent> custody = context.database->custody_ledger(case_id);
    std::string chain_error;
    const bool chain_ok = context.database->verify_custody_chain(case_id, &chain_error);
    const std::vector<HumanReview> reviews = context.database->list_human_reviews(case_id);
    const bool has_valid_review = context.database->has_valid_human_review(case_id);
    const std::vector<FindingRecord> findings = context.database->list_findings(case_id);

    std::map<std::string, std::vector<const FindingRecord*>> by_tier;
    for (const FindingRecord& finding : findings) by_tier[finding.tier].push_back(&finding);

    legal::PdfWriter::Options options;
    options.title = "UIIICRDE VerumSeal Dossier - " + case_record->title;
    options.subject = "Forensic dossier for case " + case_id;
    legal::PdfWriter pdf(std::move(options));

    pdf.heading("UIIICRDE v4.1 - VERUMSEAL FORENSIC DOSSIER");
    pdf.paragraph("Unidad Internacional de Inteligencia, Investigacion, Coordinacion, Respuesta y "
                  "Defensa Estrategica - Obsidian Labs. Local-first, white-hat forensic record.");
    pdf.rule();
    pdf.subheading("1. CASE METADATA");
    pdf.key_value("Case identifier", case_record->id);
    pdf.key_value("Title", case_record->title);
    pdf.key_value("Summary", case_record->summary);
    pdf.key_value("Classification", case_record->classification);
    pdf.key_value("Status", case_record->status);
    pdf.key_value("Opened by", case_record->created_by);
    pdf.key_value("Opened (UTC)", case_record->created_utc);
    pdf.key_value("Last updated (UTC)", case_record->updated_utc);
    pdf.key_value("Dossier generated (UTC)", utc_now_iso8601());
    pdf.key_value("Schema", kDossierSchemaVersion);

    pdf.subheading("2. EVIDENCE INVENTORY (dual SHA-256 + BLAKE3)");
    std::size_t index = 1;
    for (const EvidenceRecord& record : evidence) {
      std::ostringstream line;
      line << '[' << index++ << "] " << record.original_name << " (" << record.byte_size
           << " bytes, " << record.media_type << ")\n";
      line << "    SHA-256: " << record.sha256 << "\n";
      line << "    BLAKE3 : " << record.blake3 << "\n";
      line << "    Ingested (UTC): " << record.ingested_utc;
      pdf.monospace(line.str());
    }

    pdf.subheading("3. HASH-CHAINED CUSTODY LEDGER");
    pdf.key_value("Chain verification",
                  chain_ok ? "VERIFIED (append-only hash chain intact)"
                           : "FAILED: " + chain_error);
    for (const CustodyEvent& event : custody) {
      std::ostringstream line;
      line << '#' << event.seq << " " << event.recorded_utc << " [" << event.event_type << "] "
           << event.actor << " :: " << event.detail << "\n";
      line << "    prev=" << event.prev_hash.substr(0, 16) << "... hash="
           << event.event_hash.substr(0, 32) << "...";
      pdf.monospace(line.str());
    }

    pdf.subheading("4. HUMAN REVIEW VALIDITY STAMP");
    if (has_valid_review) {
      for (const HumanReview& review : reviews) {
        if (!review.is_valid) continue;
        pdf.key_value("Valid review by", review.reviewer);
        pdf.key_value("Statement", review.statement);
        pdf.key_value("Signed at (UTC)", review.created_utc);
        pdf.key_value("Evidence digest", review.evidence_digest);
      }
    } else {
      pdf.paragraph("NO VALID HUMAN REVIEW. Every prior sign-off was invalidated automatically "
                    "because new evidence was ingested into this case. This dossier is therefore "
                    "an unreviewed machine-generated record.");
      if (!reviews.empty()) {
        pdf.key_value("Last invalidation reason", reviews.front().invalidated_reason);
        pdf.key_value("Last invalidation (UTC)", reviews.front().invalidated_utc);
      }
    }

    struct TierSection {
      EpistemicTier tier;
      const char* title;
      const char* note;
    };
    static constexpr TierSection kSections[3] = {
        {EpistemicTier::DirectObservation, "5. DIRECT OBSERVATION FINDINGS",
         "Raw bytes, hashes, deterministic math and local measurements."},
        {EpistemicTier::ExternalRecord, "6. EXTERNAL RECORD FINDINGS",
         "Retrieved from verifiable external sources; each entry carries its URL and UTC timestamp."},
        {EpistemicTier::ModelHypothesis, "7. MODEL HYPOTHESIS FINDINGS",
         "Probabilistic or heuristic inference. Never to be presented as verified fact."},
    };
    for (const TierSection& section : kSections) {
      pdf.subheading(section.title);
      pdf.paragraph(section.note);
      const auto it = by_tier.find(std::string(to_string(section.tier)));
      if (it == by_tier.end() || it->second.empty()) {
        pdf.paragraph("(no findings recorded in this tier)");
        continue;
      }
      for (const FindingRecord* finding : it->second) {
        std::ostringstream line;
        line << "[" << finding->module_name << " #" << finding->module_id << "] "
             << finding->title << "\n    " << finding->value << "\n    confidence="
             << finding->confidence;
        if (!finding->source_url.empty()) {
          line << " source=" << finding->source_url << " retrieved=" << finding->source_retrieved_utc;
        }
        pdf.monospace(line.str());
      }
    }

    pdf.subheading("8. GOVERNANCE ATTESTATION");
    pdf.paragraph("Modules 17, 22, 35, 43 and 46 are compiled as LOCKED_HTTP_423 and were not "
                  "invoked to produce this dossier. External transmission was policy-gated and "
                  "audit-logged. Epistemic tiers are immutable and enforced by the module bus.");
    std::ostringstream locked;
    locked << "Locked module ids:";
    for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
      locked << ' ' << module_id;
    }
    pdf.monospace(locked.str());

    const std::string pdf_bytes = pdf.render();
    const DualDigest digest = DualHasher::hash_bytes(pdf_bytes);

    std::filesystem::path workspace = context.workspace;
    if (workspace.empty()) workspace = paths::case_workspace(case_id);
    std::string error;
    if (!paths::ensure_directory(workspace, &error)) {
      return fail(HttpStatus::InternalServerError, "DOSSIER_DIRECTORY_FAILED", error);
    }
    const std::string stamp = case_record->created_utc;
    std::string filename_stamp;
    for (const char c : stamp) {
      if (std::isalnum(static_cast<unsigned char>(c)) != 0) filename_stamp.push_back(c);
    }
    const std::filesystem::path pdf_path =
        workspace / ("dossier_" + filename_stamp + "_" + digest.sha256.substr(0, 8) + ".pdf");
    const std::filesystem::path manifest_path = pdf_path.string() + ".seal.json";
    {
      std::ofstream output(pdf_path, std::ios::binary | std::ios::trunc);
      if (!output) {
        return fail(HttpStatus::InternalServerError, "DOSSIER_WRITE_FAILED",
                    "cannot write dossier PDF");
      }
      output.write(pdf_bytes.data(), static_cast<std::streamsize>(pdf_bytes.size()));
    }

    Json manifest = Json::object();
    manifest["schema"] = kDossierSchemaVersion;
    manifest["case_id"] = case_id;
    manifest["case_title"] = case_record->title;
    manifest["generated_utc"] = utc_now_iso8601();
    manifest["evidence_count"] = static_cast<std::int64_t>(evidence.size());
    manifest["custody_events"] = static_cast<std::int64_t>(custody.size());
    manifest["custody_chain_valid"] = chain_ok;
    manifest["valid_human_review"] = has_valid_review;
    manifest["tier_counts"] = Json::object();
    manifest["tier_counts"]["DIRECT_OBSERVATION"] =
        static_cast<std::int64_t>(by_tier["DIRECT_OBSERVATION"].size());
    manifest["tier_counts"]["EXTERNAL_RECORD"] =
        static_cast<std::int64_t>(by_tier["EXTERNAL_RECORD"].size());
    manifest["tier_counts"]["MODEL_HYPOTHESIS"] =
        static_cast<std::int64_t>(by_tier["MODEL_HYPOTHESIS"].size());
    manifest["dossier"] = Json::object();
    manifest["dossier"]["path"] = pdf_path.filename().generic_string();
    manifest["dossier"]["byte_size"] = static_cast<std::int64_t>(pdf_bytes.size());
    manifest["dossier"]["sha256"] = digest.sha256;
    manifest["dossier"]["blake3"] = digest.blake3;
    manifest["locked_modules"] = Json::array();
    for (const int module_id : GovernanceEnforcer::locked_module_ids()) {
      manifest["locked_modules"].push_back(module_id);
    }
    {
      std::ofstream output(manifest_path, std::ios::trunc);
      if (!output) {
        return fail(HttpStatus::InternalServerError, "DOSSIER_WRITE_FAILED",
                    "cannot write seal manifest");
      }
      output << manifest.dump(2) << '\n';
    }
    if (context.database != nullptr) {
      context.database->append_custody_event(case_id, 0, "DOSSIER_SEALED", context.actor,
                                             "path=" + pdf_path.filename().generic_string() +
                                                 " sha256=" + digest.sha256 +
                                                 " blake3=" + digest.blake3);
      context.database->log_audit(context.actor, "DOSSIER_EXPORT",
                                  pdf_path.filename().generic_string(), "local", digest.sha256);
    }

    Json data = Json::object();
    data["case_id"] = case_id;
    data["dossier_path"] = pdf_path.generic_string();
    data["manifest_path"] = manifest_path.generic_string();
    data["pdf_sha256"] = digest.sha256;
    data["pdf_blake3"] = digest.blake3;
    data["pdf_bytes"] = static_cast<std::int64_t>(pdf_bytes.size());
    data["pages"] = static_cast<std::int64_t>(pdf.page_count());
    data["custody_chain_valid"] = chain_ok;
    data["valid_human_review"] = has_valid_review;
    data["evidence_count"] = static_cast<std::int64_t>(evidence.size());
    data["findings_by_tier"] = manifest["tier_counts"];
    result.findings.push_back(direct(
        "verumseal.dossier", "VerumSeal dossier sealed",
        "dossier with " + std::to_string(evidence.size()) + " evidence items, " +
            std::to_string(custody.size()) + " custody events, " +
            (has_valid_review ? "valid human review" : "no valid human review"),
        data));
    result.success = true;
    return result;
  }
};

}  // namespace

void register_legal_modules(ModuleRegistry& registry) {
  registry.add(std::make_unique<VerumSeal>());
}

}  // namespace uiiicrde
