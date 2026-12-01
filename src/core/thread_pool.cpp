#include "uiiicrde/core/thread_pool.hpp"

namespace uiiicrde {
namespace {

// The pool is header-only for inlining; this anchor keeps the translation unit
// present for build systems that expect one and records the hardware ceiling.
const std::size_t kHardwareConcurrency = std::thread::hardware_concurrency();

}  // namespace

std::size_t recommended_worker_count() {
  return kHardwareConcurrency == 0 ? 4 : kHardwareConcurrency;
}

}  // namespace uiiicrde
