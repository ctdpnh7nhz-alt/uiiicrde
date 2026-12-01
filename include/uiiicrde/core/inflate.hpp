// UIIICRDE v4.1 — self-contained DEFLATE/zlib decompressor.
//
// Needed for text extraction from compressed PDF content streams. No zlib, no
// native dependency: the decoder is a bounded, deterministic implementation of
// RFC 1950/1951 (stored, fixed-Huffman and dynamic-Huffman blocks).
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace uiiicrde::inflate {

// Decompress a zlib-wrapped stream (RFC 1950). Returns std::nullopt and fills
// `error` on malformed input, a dictionary-dependent stream, or when the output
// would exceed `max_output` bytes.
std::optional<std::vector<std::uint8_t>> zlib(std::span<const std::uint8_t> input,
                                              std::size_t max_output,
                                              std::string* error = nullptr);

// Decompress a raw DEFLATE stream (RFC 1951), without the two-byte zlib header.
std::optional<std::vector<std::uint8_t>> raw(std::span<const std::uint8_t> input,
                                             std::size_t max_output,
                                             std::string* error = nullptr);

}  // namespace uiiicrde::inflate
