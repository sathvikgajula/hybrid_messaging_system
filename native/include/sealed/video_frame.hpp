#pragma once

#include "sealed/call_signal.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <span>

namespace sealed::bridge_media {

// Accept only the four-byte length prefix used by this encoder. A failed
// conversion leaves the original sample untouched. Parameter sets are
// supplied separately by the local format description on sync frames.
inline bool avcc_to_annexb(std::span<std::uint8_t> bytes, bool require_idr) {
  if (bytes.empty() || bytes.size() > preview_call::kMaxVideoFrameBytes) return false;
  auto size_at = [&](std::size_t i) -> std::size_t {
    return (std::uint32_t(bytes[i]) << 24) | (std::uint32_t(bytes[i+1]) << 16) |
           (std::uint32_t(bytes[i+2]) << 8) | bytes[i+3];
  };
  bool idr = false, slice = false;
  for (std::size_t i = 0; i < bytes.size();) {
    if (bytes.size() - i < 4) return false;
    const auto n = size_at(i);
    if (!n || n > bytes.size() - i - 4) return false;
    const auto type = bytes[i+4] & 31;
    idr |= type == 5;
    slice |= type == 1;
    i += 4 + n;
  }
  if (require_idr ? !idr : !slice && !idr) return false;
  for (std::size_t i = 0; i < bytes.size();) {
    const auto n = size_at(i);
    bytes[i] = bytes[i+1] = bytes[i+2] = 0;
    bytes[i+3] = 1;
    i += 4 + n;
  }
  return true;
}

// Pace against a common origin. A late timer must not add its lateness
// to the delays of all remaining fragments. This is not rate control.
inline std::chrono::microseconds fragment_offset(std::size_t index, std::size_t count) {
  if (count <= 4 || index >= count) return {};
  return std::chrono::microseconds(index * std::min<std::size_t>(12000 / count, 800));
}

}  // namespace sealed::bridge_media
