#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "test_helpers.hpp"
#include "uiiicrde/core/hasher.hpp"
#include "uiiicrde/core/types.hpp"
#include "uiiicrde/storage/evidence_ingestor.hpp"
#include "uiiicrde/storage/forensic_db.hpp"

namespace uiiicrde {
namespace {

class StorageCustodyTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = test_support::make_temp_dir("custody");
    test_support::set_storage_root(root_ / "storage");
    database_ = std::make_unique<ForensicDatabase>(root_ / "storage" / "forensic.db");
    ASSERT_TRUE(database_->ok());
    ASSERT_TRUE(database_->migrate());
    ingestor_ = std::make_unique<EvidenceIngestor>(*database_, root_ / "storage" / "blobs");
  }

  void TearDown() override {
    ingestor_.reset();
    database_.reset();
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  std::filesystem::path root_;
  std::unique_ptr<ForensicDatabase> database_;
  std::unique_ptr<EvidenceIngestor> ingestor_;
};

TEST_F(StorageCustodyTest, DualHasherMatchesPublishedVectors) {
  const DualDigest abc = DualHasher::hash_bytes("abc");
  EXPECT_EQ(abc.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  EXPECT_EQ(abc.blake3, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");

  const DualDigest empty = DualHasher::hash_bytes(std::string_view());
  EXPECT_EQ(empty.sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  EXPECT_EQ(empty.blake3, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

  const DualDigest fox = DualHasher::hash_bytes("The quick brown fox jumps over the lazy dog");
  EXPECT_EQ(fox.sha256, "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592");
  EXPECT_EQ(fox.blake3, "2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a");
}

TEST_F(StorageCustodyTest, EvidenceIngestRejectsMoreThan128MiB) {
  const std::string case_id = database_->create_case("Oversize guard", "", "tester");
  ASSERT_FALSE(case_id.empty());

  const std::filesystem::path oversize = root_ / "oversize.bin";
  {
    std::ofstream output(oversize, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(static_cast<bool>(output));
    output.seekp(static_cast<std::streamoff>(kMaxEvidenceBytes));
    output.put('\0');
  }
  ASSERT_EQ(std::filesystem::file_size(oversize), kMaxEvidenceBytes + 1);

  const auto rejected = ingestor_->ingest(case_id, oversize, "tester");
  EXPECT_FALSE(rejected.ok);
  EXPECT_EQ(rejected.http_status, HttpStatus::PayloadTooLarge);
  EXPECT_EQ(rejected.error.code, "EVIDENCE_TOO_LARGE");
  EXPECT_TRUE(database_->list_evidence(case_id).empty());
}

TEST_F(StorageCustodyTest, IngestHashesStoresAndDeduplicates) {
  const std::string case_id = database_->create_case("Evidence chain", "summary", "tester");
  ASSERT_FALSE(case_id.empty());
  const std::filesystem::path sample = root_ / "note.txt";
  const std::string payload = "forensic evidence payload";
  test_support::write_file(sample, payload);

  const auto first = ingestor_->ingest(case_id, sample, "tester", "text/plain", "initial");
  ASSERT_TRUE(first.ok) << first.error.message;
  EXPECT_EQ(first.http_status, HttpStatus::Created);
  EXPECT_FALSE(first.duplicate);
  EXPECT_EQ(first.record.original_name, "note.txt");
  EXPECT_EQ(first.record.sha256.size(), 64u);
  EXPECT_EQ(first.record.blake3.size(), 64u);
  EXPECT_EQ(first.record.byte_size, static_cast<std::int64_t>(payload.size()));
  EXPECT_TRUE(std::filesystem::exists(first.record.blob_path));
  EXPECT_EQ(DualHasher::hash_file(first.record.blob_path).sha256, first.record.sha256);

  const auto duplicate = ingestor_->ingest(case_id, sample, "tester");
  ASSERT_TRUE(duplicate.ok);
  EXPECT_TRUE(duplicate.duplicate);
  EXPECT_EQ(database_->list_evidence(case_id).size(), 1u);
}

TEST_F(StorageCustodyTest, NewEvidenceInvalidatesHumanReviewThroughTrigger) {
  const std::string case_id = database_->create_case("Review invalidation", "", "tester");
  ASSERT_FALSE(case_id.empty());
  const std::filesystem::path first_file = root_ / "first.txt";
  test_support::write_file(first_file, "first evidence body");
  ASSERT_TRUE(ingestor_->ingest(case_id, first_file, "tester").ok);

  EXPECT_FALSE(database_->has_valid_human_review(case_id));
  const std::int64_t review_id =
      database_->record_human_review(case_id, "analyst", "Reviewed the initial evidence set.");
  ASSERT_GT(review_id, 0);
  EXPECT_TRUE(database_->has_valid_human_review(case_id));
  const auto review = database_->latest_human_review(case_id);
  ASSERT_TRUE(review.has_value());
  EXPECT_TRUE(review->is_valid);
  EXPECT_EQ(review->evidence_digest, database_->current_evidence_digest(case_id));

  const std::filesystem::path second_file = root_ / "second.txt";
  test_support::write_file(second_file, "second evidence body");
  ASSERT_TRUE(ingestor_->ingest(case_id, second_file, "tester").ok);

  EXPECT_FALSE(database_->has_valid_human_review(case_id))
      << "the trg_invalidate_reviews_on_new_evidence trigger did not fire";
  const auto invalidated = database_->latest_human_review(case_id);
  ASSERT_TRUE(invalidated.has_value());
  EXPECT_FALSE(invalidated->is_valid);
  EXPECT_FALSE(invalidated->invalidated_utc.empty());
  EXPECT_FALSE(invalidated->invalidated_reason.empty());
}

TEST_F(StorageCustodyTest, CustodyLedgerIsHashChained) {
  const std::string case_id = database_->create_case("Custody chain", "", "tester");
  const std::filesystem::path file = root_ / "artifact.txt";
  test_support::write_file(file, "chain of custody");
  ASSERT_TRUE(ingestor_->ingest(case_id, file, "tester").ok);
  database_->record_human_review(case_id, "analyst", "Signed.");

  std::string chains_error;
  EXPECT_TRUE(database_->verify_custody_chain(case_id, &chains_error)) << chains_error;
  const auto ledger = database_->custody_ledger(case_id);
  ASSERT_GE(ledger.size(), 2u);
  for (std::size_t index = 1; index < ledger.size(); ++index) {
    EXPECT_EQ(ledger[index].prev_hash, ledger[index - 1].event_hash);
    EXPECT_EQ(ledger[index].seq, ledger[index - 1].seq + 1);
    EXPECT_EQ(ledger[index].event_hash.size(), 64u);
  }
}

TEST_F(StorageCustodyTest, EvidenceDigestTracksTheEvidenceSet) {
  const std::string case_id = database_->create_case("Digest tracking", "", "tester");
  const std::string empty_digest = database_->current_evidence_digest(case_id);
  const std::filesystem::path file = root_ / "one.txt";
  test_support::write_file(file, "abc");
  ASSERT_TRUE(ingestor_->ingest(case_id, file, "tester").ok);
  const std::string one_digest = database_->current_evidence_digest(case_id);
  EXPECT_NE(empty_digest, one_digest);
  EXPECT_EQ(one_digest.size(), 64u);
}

}  // namespace
}  // namespace uiiicrde
