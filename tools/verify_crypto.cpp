#include <cstdio>
#include <string>
#include <vector>

#include "uiiicrde/core/crypto.hpp"

int main() {
  using namespace uiiicrde::crypto;
  const std::size_t lengths[] = {0,    1,    63,   64,   65,    127,  128,
                                 1023, 1024, 1025, 2048, 2049,  3072, 4096,
                                 8192, 100000, 1048576};
  for (const std::size_t length : lengths) {
    std::vector<std::uint8_t> data(length);
    for (std::size_t i = 0; i < length; ++i) {
      data[i] = static_cast<std::uint8_t>((i * 31u + 7u) & 0xffu);
    }
    const Digest32 sha = sha256(data.data(), data.size());
    const Digest32 b3 = blake3(data.data(), data.size());
    std::printf("%zu %s %s\n", length, to_hex(sha).c_str(), to_hex(b3).c_str());
  }
  std::printf("md5(abc)=%s\n", to_hex(md5("abc", 3)).c_str());
  std::printf("murmur3(abc,0)=%08x\n", murmur3_32("abc", 3, 0));
  const Digest32 sealed_key = sha256("test-key");
  const std::string secret = "venice-api-key-material";
  const SealedBlob blob = seal(sealed_key, reinterpret_cast<const std::uint8_t*>(secret.data()),
                               secret.size());
  const auto opened = open(sealed_key, blob);
  std::printf("seal_roundtrip=%s\n",
              opened.has_value() && std::string(opened->begin(), opened->end()) == secret ? "ok"
                                                                                           : "FAIL");
  SealedBlob tampered = blob;
  tampered.ciphertext[0] ^= 0x01;
  std::printf("seal_tamper_rejected=%s\n", open(sealed_key, tampered).has_value() ? "FAIL" : "ok");
  return 0;
}
