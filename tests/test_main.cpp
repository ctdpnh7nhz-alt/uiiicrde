#include <gtest/gtest.h>

#include "test_helpers.hpp"

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  const auto storage = uiiicrde::test_support::make_temp_dir("global-storage");
  uiiicrde::test_support::set_storage_root(storage);
  const int result = RUN_ALL_TESTS();
  std::error_code ec;
  std::filesystem::remove_all(storage, ec);
  return result;
}
