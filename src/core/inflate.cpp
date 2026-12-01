#include "uiiicrde/core/inflate.hpp"

#include <array>
#include <cstring>

namespace uiiicrde::inflate {
namespace {

class BitReader {
 public:
  BitReader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

  bool bit(std::uint32_t& out) {
    if (byte_ >= size_) return false;
    out = static_cast<std::uint32_t>((data_[byte_] >> bit_index_) & 1u);
    if (++bit_index_ == 8) {
      bit_index_ = 0;
      ++byte_;
    }
    return true;
  }

  bool bits(int count, std::uint32_t& out) {
    std::uint32_t value = 0;
    for (int index = 0; index < count; ++index) {
      std::uint32_t current = 0;
      if (!bit(current)) return false;
      value |= current << index;
    }
    out = value;
    return true;
  }

  void align() {
    if (bit_index_ != 0) {
      bit_index_ = 0;
      ++byte_;
    }
  }

  bool read_byte(std::uint8_t& out) {
    if (byte_ >= size_) return false;
    out = data_[byte_++];
    return true;
  }

 private:
  const std::uint8_t* data_;
  std::size_t size_;
  std::size_t byte_ = 0;
  int bit_index_ = 0;
};

struct Huffman {
  std::array<int, 16> counts{};
  std::vector<int> symbols;
};

bool build_table(const std::vector<int>& lengths, Huffman& table) {
  table.counts.fill(0);
  table.symbols.assign(lengths.size(), 0);
  for (const int length : lengths) {
    if (length < 0 || length > 15) return false;
    if (length != 0) ++table.counts[static_cast<std::size_t>(length)];
  }
  std::array<int, 16> offsets{};
  for (int length = 1; length < 15; ++length) {
    offsets[static_cast<std::size_t>(length + 1)] =
        offsets[static_cast<std::size_t>(length)] +
        table.counts[static_cast<std::size_t>(length)];
  }
  for (std::size_t symbol = 0; symbol < lengths.size(); ++symbol) {
    const int length = lengths[symbol];
    if (length == 0) continue;
    table.symbols[static_cast<std::size_t>(offsets[static_cast<std::size_t>(length)]++)] =
        static_cast<int>(symbol);
  }
  return true;
}

// Canonical-Huffman decode (the classic "puff" walk). Returns false on a code
// that is not present in the table.
bool decode_symbol(BitReader& reader, const Huffman& table, int& symbol) {
  int code = 0;
  int first = 0;
  int index = 0;
  for (int length = 1; length <= 15; ++length) {
    std::uint32_t current = 0;
    if (!reader.bit(current)) return false;
    code |= static_cast<int>(current);
    const int count = table.counts[static_cast<std::size_t>(length)];
    if (code - first < count) {
      symbol = table.symbols[static_cast<std::size_t>(index + (code - first))];
      return true;
    }
    index += count;
    first = (first + count) << 1;
    code <<= 1;
  }
  return false;
}

constexpr int kLengthBase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr int kLengthExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                  2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr int kDistanceBase[30] = {1,    2,    3,    4,    5,    7,     9,     13,    17,
                                   25,   33,   49,   65,   97,   129,   193,   257,   385,
                                   513,  769,  1025, 1537, 2049, 3073,  4097,  6145,  8193,
                                   12289, 16385, 24577};
constexpr int kDistanceExtra[30] = {0, 0, 0,  0,  1,  1,  2,  2,  3,  3,  4,  4,  5,  5,  6,
                                    6, 7, 7,  8,  8,  9,  9,  10, 10, 11, 11, 12, 12, 13, 13};

void fixed_tables(Huffman& literals, Huffman& distances) {
  std::vector<int> literal_lengths(288, 8);
  for (int symbol = 144; symbol < 256; ++symbol) literal_lengths[static_cast<std::size_t>(symbol)] = 9;
  for (int symbol = 256; symbol < 280; ++symbol) literal_lengths[static_cast<std::size_t>(symbol)] = 7;
  build_table(literal_lengths, literals);
  build_table(std::vector<int>(32, 5), distances);
}

bool dynamic_tables(BitReader& reader, Huffman& literals, Huffman& distances,
                    std::string& error) {
  static constexpr int kOrder[19] = {16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                     11, 4,  12, 3, 13, 2, 14, 1, 15};
  std::uint32_t literal_count = 0;
  std::uint32_t distance_count = 0;
  std::uint32_t code_count = 0;
  if (!reader.bits(5, literal_count) || !reader.bits(5, distance_count) ||
      !reader.bits(4, code_count)) {
    error = "truncated dynamic block header";
    return false;
  }
  const int literal_total = static_cast<int>(literal_count) + 257;
  const int distance_total = static_cast<int>(distance_count) + 1;
  const int code_total = static_cast<int>(code_count) + 4;
  if (literal_total > 286 || distance_total > 30) {
    error = "invalid dynamic block table size";
    return false;
  }
  std::vector<int> code_lengths(19, 0);
  for (int index = 0; index < code_total; ++index) {
    std::uint32_t length = 0;
    if (!reader.bits(3, length)) {
      error = "truncated code-length table";
      return false;
    }
    code_lengths[static_cast<std::size_t>(kOrder[index])] = static_cast<int>(length);
  }
  Huffman code_table;
  if (!build_table(code_lengths, code_table)) {
    error = "invalid code-length table";
    return false;
  }
  std::vector<int> lengths;
  lengths.reserve(static_cast<std::size_t>(literal_total + distance_total));
  while (static_cast<int>(lengths.size()) < literal_total + distance_total) {
    int symbol = 0;
    if (!decode_symbol(reader, code_table, symbol)) {
      error = "invalid code-length symbol";
      return false;
    }
    if (symbol < 16) {
      lengths.push_back(symbol);
      continue;
    }
    int repeat = 0;
    int value = 0;
    if (symbol == 16) {
      if (lengths.empty()) {
        error = "repeat with no previous length";
        return false;
      }
      std::uint32_t extra = 0;
      if (!reader.bits(2, extra)) {
        error = "truncated repeat length";
        return false;
      }
      repeat = static_cast<int>(extra) + 3;
      value = lengths.back();
    } else if (symbol == 17) {
      std::uint32_t extra = 0;
      if (!reader.bits(3, extra)) {
        error = "truncated zero run";
        return false;
      }
      repeat = static_cast<int>(extra) + 3;
    } else if (symbol == 18) {
      std::uint32_t extra = 0;
      if (!reader.bits(7, extra)) {
        error = "truncated zero run";
        return false;
      }
      repeat = static_cast<int>(extra) + 11;
    } else {
      error = "invalid code-length symbol";
      return false;
    }
    if (static_cast<int>(lengths.size()) + repeat > literal_total + distance_total) {
      error = "code-length overrun";
      return false;
    }
    lengths.insert(lengths.end(), static_cast<std::size_t>(repeat), value);
  }
  std::vector<int> literal_lengths(lengths.begin(), lengths.begin() + literal_total);
  std::vector<int> distance_lengths(lengths.begin() + literal_total, lengths.end());
  if (!build_table(literal_lengths, literals) || !build_table(distance_lengths, distances)) {
    error = "invalid Huffman table";
    return false;
  }
  return true;
}

bool inflate_stream(BitReader& reader, std::size_t max_output, std::vector<std::uint8_t>& out,
                    std::string& error) {
  bool final_block = false;
  while (!final_block) {
    std::uint32_t last = 0;
    std::uint32_t type = 0;
    if (!reader.bits(1, last) || !reader.bits(2, type)) {
      error = "truncated block header";
      return false;
    }
    final_block = last != 0;
    if (type == 0) {
      reader.align();
      std::uint8_t length_low = 0;
      std::uint8_t length_high = 0;
      std::uint8_t nlength_low = 0;
      std::uint8_t nlength_high = 0;
      if (!reader.read_byte(length_low) || !reader.read_byte(length_high) ||
          !reader.read_byte(nlength_low) || !reader.read_byte(nlength_high)) {
        error = "truncated stored block";
        return false;
      }
      const std::size_t length = static_cast<std::size_t>(length_low) |
                                 (static_cast<std::size_t>(length_high) << 8);
      const std::size_t nlength = static_cast<std::size_t>(nlength_low) |
                                  (static_cast<std::size_t>(nlength_high) << 8);
      if ((length ^ 0xFFFFu) != nlength) {
        error = "stored block length check failed";
        return false;
      }
      if (out.size() + length > max_output) {
        error = "decompressed size exceeds limit";
        return false;
      }
      for (std::size_t index = 0; index < length; ++index) {
        std::uint8_t byte = 0;
        if (!reader.read_byte(byte)) {
          error = "truncated stored block data";
          return false;
        }
        out.push_back(byte);
      }
      continue;
    }
    if (type != 1 && type != 2) {
      error = "reserved block type";
      return false;
    }
    Huffman literals;
    Huffman distances;
    if (type == 1) {
      fixed_tables(literals, distances);
    } else if (!dynamic_tables(reader, literals, distances, error)) {
      return false;
    }
    for (;;) {
      int symbol = 0;
      if (!decode_symbol(reader, literals, symbol)) {
        error = "invalid literal/length symbol";
        return false;
      }
      if (symbol < 256) {
        if (out.size() + 1 > max_output) {
          error = "decompressed size exceeds limit";
          return false;
        }
        out.push_back(static_cast<std::uint8_t>(symbol));
        continue;
      }
      if (symbol == 256) break;
      const int length_index = symbol - 257;
      if (length_index < 0 || length_index >= 29) {
        error = "invalid length symbol";
        return false;
      }
      std::uint32_t extra = 0;
      if (kLengthExtra[length_index] > 0 &&
          !reader.bits(kLengthExtra[length_index], extra)) {
        error = "truncated length extra bits";
        return false;
      }
      const std::size_t length =
          static_cast<std::size_t>(kLengthBase[length_index]) + static_cast<std::size_t>(extra);
      int distance_symbol = 0;
      if (!decode_symbol(reader, distances, distance_symbol)) {
        error = "invalid distance symbol";
        return false;
      }
      if (distance_symbol < 0 || distance_symbol >= 30) {
        error = "invalid distance symbol";
        return false;
      }
      std::uint32_t distance_extra = 0;
      if (kDistanceExtra[distance_symbol] > 0 &&
          !reader.bits(kDistanceExtra[distance_symbol], distance_extra)) {
        error = "truncated distance extra bits";
        return false;
      }
      const std::size_t distance = static_cast<std::size_t>(kDistanceBase[distance_symbol]) +
                                   static_cast<std::size_t>(distance_extra);
      if (distance == 0 || distance > out.size()) {
        error = "distance exceeds output window";
        return false;
      }
      if (out.size() + length > max_output) {
        error = "decompressed size exceeds limit";
        return false;
      }
      for (std::size_t index = 0; index < length; ++index) {
        out.push_back(out[out.size() - distance]);
      }
    }
  }
  return true;
}

}  // namespace

std::optional<std::vector<std::uint8_t>> raw(std::span<const std::uint8_t> input,
                                             std::size_t max_output, std::string* error) {
  std::string message;
  std::vector<std::uint8_t> output;
  output.reserve(std::min<std::size_t>(max_output, 1u << 20));
  BitReader reader(input.data(), input.size());
  const bool ok = inflate_stream(reader, max_output, output, message);
  if (!ok) {
    if (error != nullptr) *error = message.empty() ? "deflate decompression failed" : message;
    return std::nullopt;
  }
  return output;
}

std::optional<std::vector<std::uint8_t>> zlib(std::span<const std::uint8_t> input,
                                              std::size_t max_output, std::string* error) {
  if (input.size() < 6) {
    if (error != nullptr) *error = "zlib stream too short";
    return std::nullopt;
  }
  const std::uint8_t cmf = input[0];
  const std::uint8_t flg = input[1];
  if ((cmf & 0x0Fu) != 8u) {
    if (error != nullptr) *error = "zlib compression method is not deflate";
    return std::nullopt;
  }
  if (((static_cast<std::uint32_t>(cmf) << 8) | flg) % 31u != 0u) {
    if (error != nullptr) *error = "zlib header checksum mismatch";
    return std::nullopt;
  }
  if ((flg & 0x20u) != 0u) {
    if (error != nullptr) *error = "zlib preset dictionary is not supported";
    return std::nullopt;
  }
  return raw(input.subspan(2), max_output, error);
}

}  // namespace uiiicrde::inflate
