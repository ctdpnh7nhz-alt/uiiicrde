// UIIICRDE v4.1 — encrypted-at-rest secret vault.
//
// Windows: every secret (and the vault master key itself) is sealed with
// CryptProtectData (DPAPI, current user scope, CRYPTPROTECT_UI_FORBIDDEN and an
// application entropy string). Linux: the master key lives in a 0600 key file and
// records are sealed with ChaCha20 + HMAC-SHA256 (encrypt-then-MAC).
//
// Plaintext secrets are never written to SQLite, logs, or the WebView2 layer.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace uiiicrde {

class SecretVault {
 public:
  explicit SecretVault(std::filesystem::path vault_file);
  SecretVault();

  bool store_secret(const std::string& name, const std::string& plaintext,
                    std::string* error = nullptr);
  std::optional<std::string> load_secret(const std::string& name,
                                        std::string* error = nullptr) const;
  std::vector<std::string> list_secret_names() const;
  bool delete_secret(const std::string& name, std::string* error = nullptr);
  bool has_secret(const std::string& name) const;

  // Raw DPAPI-style blob protection used for IPC payloads.
  std::optional<std::vector<std::uint8_t>> protect_blob(const std::vector<std::uint8_t>& plaintext,
                                                        std::string* error = nullptr) const;
  std::optional<std::vector<std::uint8_t>> unprotect_blob(
      const std::vector<std::uint8_t>& sealed, std::string* error = nullptr) const;

  bool using_dpapi() const;
  const std::filesystem::path& path() const { return vault_file_; }

  static bool is_valid_secret_name(const std::string& name);

 private:
  bool ensure_ready(std::string* error = nullptr) const;
  std::optional<std::array<std::uint8_t, 32>> master_key(std::string* error = nullptr) const;
  std::vector<std::uint8_t> read_file() const;
  bool write_file(const std::vector<std::uint8_t>& bytes, std::string* error) const;
  std::filesystem::path key_file() const;

  std::filesystem::path vault_file_;
};

}  // namespace uiiicrde
