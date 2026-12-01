#include "uiiicrde/vault/auth_manager.hpp"

#include "uiiicrde/core/crypto.hpp"

namespace uiiicrde {

AuthManager::AuthManager() {
  token_ = crypto::random_token_hex(32);
  launch_id_ = crypto::random_token_hex(8);
}

AuthManager& AuthManager::instance() {
  static AuthManager manager;
  return manager;
}

std::string AuthManager::token() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return token_;
}

std::string AuthManager::launch_id() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return launch_id_;
}

bool AuthManager::verify(std::string_view candidate) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return crypto::constant_time_equals(candidate, token_);
}

void AuthManager::set_token(std::string token) {
  std::lock_guard<std::mutex> lock(mutex_);
  token_ = std::move(token);
  launch_id_ = crypto::random_token_hex(8);
}

void AuthManager::rotate() {
  std::lock_guard<std::mutex> lock(mutex_);
  token_ = crypto::random_token_hex(32);
  launch_id_ = crypto::random_token_hex(8);
}

}  // namespace uiiicrde
