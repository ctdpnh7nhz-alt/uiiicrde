#include "uiiicrde/vault/secret_vault.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>

#include "uiiicrde/core/crypto.hpp"
#include "uiiicrde/core/paths.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <dpapi.h>
#endif

namespace uiiicrde {
namespace {

constexpr char kVaultMagic[8] = {'U', 'I', 'I', 'V', 'A', 'U', 'L', 'T'};
constexpr std::uint32_t kVaultVersion = 1;
constexpr char kEntropy[] = "UIIICRDE/vault/v1/AR-0427";
constexpr std::size_t kMaxSecretBytes = 16 * 1024;

std::mutex& vault_mutex() {
  static std::mutex mutex;
  return mutex;
}

void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value));
  out.push_back(static_cast<std::uint8_t>(value >> 8));
  out.push_back(static_cast<std::uint8_t>(value >> 16));
  out.push_back(static_cast<std::uint8_t>(value >> 24));
}

std::uint32_t get_u32(const std::uint8_t* data) {
  return static_cast<std::uint32_t>(data[0]) | (static_cast<std::uint32_t>(data[1]) << 8) |
         (static_cast<std::uint32_t>(data[2]) << 16) | (static_cast<std::uint32_t>(data[3]) << 24);
}

struct Entry {
  std::string name;
  std::array<std::uint8_t, 12> nonce{};
  crypto::Digest32 tag{};
  std::vector<std::uint8_t> ciphertext;
};

std::vector<Entry> decode_entries(const std::vector<std::uint8_t>& bytes) {
  std::vector<Entry> entries;
  if (bytes.size() < 12 || std::memcmp(bytes.data(), kVaultMagic, 8) != 0) return entries;
  const std::uint32_t version = get_u32(bytes.data() + 8);
  if (version != kVaultVersion) return entries;
  std::size_t position = 12;
  while (position + 4 <= bytes.size()) {
    const std::uint32_t name_length = get_u32(bytes.data() + position);
    position += 4;
    if (name_length == 0 || name_length > 128 || position + name_length + 4 + 12 + 32 > bytes.size()) {
      return entries;
    }
    Entry entry;
    entry.name.assign(reinterpret_cast<const char*>(bytes.data() + position), name_length);
    position += name_length;
    const std::uint32_t cipher_length = get_u32(bytes.data() + position);
    position += 4;
    if (cipher_length > kMaxSecretBytes + 64 || position + 12 + 32 + cipher_length > bytes.size()) {
      return entries;
    }
    std::memcpy(entry.nonce.data(), bytes.data() + position, entry.nonce.size());
    position += entry.nonce.size();
    std::memcpy(entry.tag.data(), bytes.data() + position, entry.tag.size());
    position += entry.tag.size();
    entry.ciphertext.assign(bytes.begin() + static_cast<std::ptrdiff_t>(position),
                            bytes.begin() + static_cast<std::ptrdiff_t>(position + cipher_length));
    position += cipher_length;
    entries.push_back(std::move(entry));
  }
  return entries;
}

std::vector<std::uint8_t> encode_entries(const std::vector<Entry>& entries) {
  std::vector<std::uint8_t> out;
  out.reserve(64);
  for (std::size_t i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>(kVaultMagic[i]));
  put_u32(out, kVaultVersion);
  for (const Entry& entry : entries) {
    put_u32(out, static_cast<std::uint32_t>(entry.name.size()));
    out.insert(out.end(), entry.name.begin(), entry.name.end());
    put_u32(out, static_cast<std::uint32_t>(entry.ciphertext.size()));
    out.insert(out.end(), entry.nonce.begin(), entry.nonce.end());
    out.insert(out.end(), entry.tag.begin(), entry.tag.end());
    out.insert(out.end(), entry.ciphertext.begin(), entry.ciphertext.end());
  }
  return out;
}

void harden_file_permissions(const std::filesystem::path& path) {
#if defined(_WIN32)
  (void)path;
#else
  std::error_code ec;
  std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace, ec);
#endif
}

}  // namespace

SecretVault::SecretVault(std::filesystem::path vault_file) : vault_file_(std::move(vault_file)) {}

SecretVault::SecretVault() : vault_file_(paths::vault_path()) {}

std::filesystem::path SecretVault::key_file() const { return vault_file_.string() + ".key"; }

bool SecretVault::is_valid_secret_name(const std::string& name) {
  if (name.empty() || name.size() > 64) return false;
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    if (!ok) return false;
  }
  return true;
}

bool SecretVault::using_dpapi() const {
#if defined(_WIN32)
  return true;
#else
  return false;
#endif
}

bool SecretVault::ensure_ready(std::string* error) const {
  const std::filesystem::path directory = vault_file_.parent_path();
  if (!paths::ensure_directory(directory, error)) return false;
  if (std::filesystem::exists(key_file())) return true;

  if (using_dpapi()) {
    const std::vector<std::uint8_t> raw = crypto::random_bytes(32);
    const auto sealed = protect_blob(raw, error);
    if (!sealed.has_value()) return false;
    std::ofstream output(key_file(), std::ios::binary | std::ios::trunc);
    if (!output) {
      if (error != nullptr) *error = "cannot create vault key file";
      return false;
    }
    output.write(reinterpret_cast<const char*>(sealed->data()),
                 static_cast<std::streamsize>(sealed->size()));
    output.close();
    harden_file_permissions(key_file());
    return true;
  }

  const std::vector<std::uint8_t> raw = crypto::random_bytes(32);
  std::ofstream output(key_file(), std::ios::binary | std::ios::trunc);
  if (!output) {
    if (error != nullptr) *error = "cannot create vault key file";
    return false;
  }
  output.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
  output.close();
  harden_file_permissions(key_file());
  return true;
}

std::optional<std::array<std::uint8_t, 32>> SecretVault::master_key(std::string* error) const {
  if (!ensure_ready(error)) return std::nullopt;
  std::ifstream input(key_file(), std::ios::binary);
  if (!input) {
    if (error != nullptr) *error = "cannot read vault key file";
    return std::nullopt;
  }
  std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(input)),
                                  std::istreambuf_iterator<char>());
  if (using_dpapi()) {
    const auto plain = unprotect_blob(bytes, error);
    if (!plain.has_value() || plain->size() != 32) {
      if (error != nullptr && error->empty()) *error = "invalid DPAPI key blob";
      return std::nullopt;
    }
    std::array<std::uint8_t, 32> key{};
    std::memcpy(key.data(), plain->data(), key.size());
    return key;
  }
  if (bytes.size() != 32) {
    if (error != nullptr) *error = "invalid vault key length";
    return std::nullopt;
  }
  std::array<std::uint8_t, 32> key{};
  std::memcpy(key.data(), bytes.data(), key.size());
  return key;
}

std::vector<std::uint8_t> SecretVault::read_file() const {
  std::ifstream input(vault_file_, std::ios::binary);
  if (!input) return {};
  return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(input)),
                                   std::istreambuf_iterator<char>());
}

bool SecretVault::write_file(const std::vector<std::uint8_t>& bytes, std::string* error) const {
  const std::filesystem::path temporary = vault_file_.string() + ".tmp";
  {
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) {
      if (error != nullptr) *error = "cannot write vault file";
      return false;
    }
    output.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    output.flush();
    if (!output) {
      if (error != nullptr) *error = "vault write failed";
      return false;
    }
  }
  std::error_code ec;
  std::filesystem::rename(temporary, vault_file_, ec);
  if (ec) {
    std::filesystem::remove(temporary, ec);
    if (error != nullptr) *error = "cannot atomically replace vault file";
    return false;
  }
  harden_file_permissions(vault_file_);
  return true;
}

bool SecretVault::store_secret(const std::string& name, const std::string& plaintext,
                               std::string* error) {
  if (!is_valid_secret_name(name)) {
    if (error != nullptr) *error = "invalid secret name (a-z, A-Z, 0-9, '_', '-', '.')";
    return false;
  }
  if (plaintext.empty() || plaintext.size() > kMaxSecretBytes) {
    if (error != nullptr) *error = "secret must be between 1 byte and 16 KiB";
    return false;
  }
  std::lock_guard<std::mutex> lock(vault_mutex());
  const auto key = master_key(error);
  if (!key.has_value()) return false;

  std::vector<Entry> entries = decode_entries(read_file());
  entries.erase(std::remove_if(entries.begin(), entries.end(),
                               [&](const Entry& entry) { return entry.name == name; }),
                entries.end());

  Entry entry;
  entry.name = name;
  const crypto::SealedBlob blob = crypto::seal(*key, reinterpret_cast<const std::uint8_t*>(plaintext.data()),
                                               plaintext.size());
  entry.nonce = blob.nonce;
  entry.tag = blob.tag;
  entry.ciphertext = blob.ciphertext;
  entries.push_back(std::move(entry));
  return write_file(encode_entries(entries), error);
}

std::optional<std::string> SecretVault::load_secret(const std::string& name,
                                                    std::string* error) const {
  std::lock_guard<std::mutex> lock(vault_mutex());
  const auto key = master_key(error);
  if (!key.has_value()) return std::nullopt;
  for (const Entry& entry : decode_entries(read_file())) {
    if (entry.name != name) continue;
    crypto::SealedBlob blob;
    blob.nonce = entry.nonce;
    blob.tag = entry.tag;
    blob.ciphertext = entry.ciphertext;
    const auto plain = crypto::open(*key, blob);
    if (!plain.has_value()) {
      if (error != nullptr) *error = "secret authentication failed (vault tampered or wrong key)";
      return std::nullopt;
    }
    return std::string(plain->begin(), plain->end());
  }
  if (error != nullptr) *error = "secret not found";
  return std::nullopt;
}

std::vector<std::string> SecretVault::list_secret_names() const {
  std::lock_guard<std::mutex> lock(vault_mutex());
  std::vector<std::string> names;
  for (const Entry& entry : decode_entries(read_file())) names.push_back(entry.name);
  std::sort(names.begin(), names.end());
  return names;
}

bool SecretVault::has_secret(const std::string& name) const {
  const std::vector<std::string> names = list_secret_names();
  return std::find(names.begin(), names.end(), name) != names.end();
}

bool SecretVault::delete_secret(const std::string& name, std::string* error) {
  std::lock_guard<std::mutex> lock(vault_mutex());
  std::vector<Entry> entries = decode_entries(read_file());
  const auto before = entries.size();
  entries.erase(std::remove_if(entries.begin(), entries.end(),
                               [&](const Entry& entry) { return entry.name == name; }),
                entries.end());
  if (entries.size() == before) {
    if (error != nullptr) *error = "secret not found";
    return false;
  }
  if (!write_file(encode_entries(entries), error)) return false;
  return true;
}

std::optional<std::vector<std::uint8_t>> SecretVault::protect_blob(
    const std::vector<std::uint8_t>& plaintext, std::string* error) const {
#if defined(_WIN32)
  DATA_BLOB input{};
  input.pbData = const_cast<BYTE*>(plaintext.data());
  input.cbData = static_cast<DWORD>(plaintext.size());
  DATA_BLOB entropy{};
  entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
  entropy.cbData = static_cast<DWORD>(std::strlen(kEntropy));
  DATA_BLOB output{};
  if (CryptProtectData(&input, L"UIIICRDE secret", &entropy, nullptr, nullptr,
                       CRYPTPROTECT_UI_FORBIDDEN, &output) == FALSE) {
    if (error != nullptr) *error = "CryptProtectData failed";
    return std::nullopt;
  }
  std::vector<std::uint8_t> sealed(output.pbData, output.pbData + output.cbData);
  LocalFree(output.pbData);
  return sealed;
#else
  (void)error;
  const std::array<std::uint8_t, 32> key = crypto::sha256(std::string(kEntropy) + "protect");
  const crypto::SealedBlob blob = crypto::seal(key, plaintext.data(), plaintext.size());
  std::vector<std::uint8_t> sealed;
  sealed.insert(sealed.end(), blob.nonce.begin(), blob.nonce.end());
  sealed.insert(sealed.end(), blob.tag.begin(), blob.tag.end());
  sealed.insert(sealed.end(), blob.ciphertext.begin(), blob.ciphertext.end());
  return sealed;
#endif
}

std::optional<std::vector<std::uint8_t>> SecretVault::unprotect_blob(
    const std::vector<std::uint8_t>& sealed, std::string* error) const {
#if defined(_WIN32)
  DATA_BLOB input{};
  input.pbData = const_cast<BYTE*>(sealed.data());
  input.cbData = static_cast<DWORD>(sealed.size());
  DATA_BLOB entropy{};
  entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
  entropy.cbData = static_cast<DWORD>(std::strlen(kEntropy));
  DATA_BLOB output{};
  if (CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                        &output) == FALSE) {
    if (error != nullptr) *error = "CryptUnprotectData failed";
    return std::nullopt;
  }
  std::vector<std::uint8_t> plain(output.pbData, output.pbData + output.cbData);
  LocalFree(output.pbData);
  return plain;
#else
  if (sealed.size() < 12 + 32) {
    if (error != nullptr) *error = "sealed blob is truncated";
    return std::nullopt;
  }
  const std::array<std::uint8_t, 32> key = crypto::sha256(std::string(kEntropy) + "protect");
  crypto::SealedBlob blob;
  std::memcpy(blob.nonce.data(), sealed.data(), blob.nonce.size());
  std::memcpy(blob.tag.data(), sealed.data() + blob.nonce.size(), blob.tag.size());
  blob.ciphertext.assign(sealed.begin() + static_cast<std::ptrdiff_t>(blob.nonce.size() + blob.tag.size()),
                         sealed.end());
  return crypto::open(key, blob);
#endif
}

}  // namespace uiiicrde
