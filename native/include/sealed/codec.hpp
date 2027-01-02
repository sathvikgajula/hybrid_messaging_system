#pragma once

// Checked big-endian binary codec & hex helpers shared across Sealed V2 native modules.
// Enforces explicit bounds checks before every read and rejects non-hex / odd-length strings.

#include "sealed/crypto.hpp"
#include "sealed/record_bounds.h"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sealed::codec {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

inline void append_u16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<Byte>((v >> 8) & 0xFFU));
  out.push_back(static_cast<Byte>(v & 0xFFU));
}

inline void append_u32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 16) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 8) & 0xFFU));
  out.push_back(static_cast<Byte>(v & 0xFFU));
}

inline void append_u64(Bytes& out, std::uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<Byte>((v >> (i * 8)) & 0xFFU));
  }
}

inline std::uint16_t read_u16(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 2)) throw std::invalid_argument("truncated u16");
  const std::uint16_t v = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(in[off]) << 8) | static_cast<std::uint16_t>(in[off + 1]));
  off += 2;
  return v;
}

inline std::uint32_t read_u32(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 4)) throw std::invalid_argument("truncated u32");
  const std::uint32_t v = (static_cast<std::uint32_t>(in[off]) << 24) |
                          (static_cast<std::uint32_t>(in[off + 1]) << 16) |
                          (static_cast<std::uint32_t>(in[off + 2]) << 8) |
                          static_cast<std::uint32_t>(in[off + 3]);
  off += 4;
  return v;
}

inline std::uint64_t read_u64(View in, std::size_t& off) {
  if (!sealed_field_fits(in.size(), off, 8)) throw std::invalid_argument("truncated u64");
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<std::uint64_t>(in[off + i]);
  }
  off += 8;
  return v;
}

inline std::uint32_t peek_u32(View in, std::size_t off) {
  return read_u32(in, off);
}

inline std::uint64_t peek_u64(View in, std::size_t off) {
  return read_u64(in, off);
}

inline std::string hex_encode(View data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (Byte b : data) {
    out.push_back(kHex[(b >> 4) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

inline Bytes hex_decode(std::string_view hex) {
  if ((hex.size() & 1U) != 0) throw std::invalid_argument("odd hex length");
  auto nibble = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
    throw std::invalid_argument("invalid hex character");
  };
  Bytes out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    out.push_back(static_cast<Byte>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
  }
  return out;
}

}  // namespace sealed::codec
