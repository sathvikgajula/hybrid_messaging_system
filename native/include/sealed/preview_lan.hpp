#pragma once
#include "sealed/media_call.hpp"
#include <charconv>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sealed::preview_lan {
using namespace sealed::media_call;
struct Route {
  std::uint32_t local = 0x7f000001;
  std::uint32_t peer = 0x7f000001;
  bool accepts(std::uint32_t address, std::uint16_t port, std::uint16_t expected) const {
    return expected != 0 && address == peer && port == expected;
  }
};

inline std::uint32_t private_ip(std::string_view s) {
  std::uint32_t ip = 0;
  for (int i = 0; i < 4; ++i) {
    const auto dot = s.find('.');
    const auto part = s.substr(0, dot);
    unsigned v = 0;
    if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') ||
        (dot == s.npos) != (i == 3))
      throw std::invalid_argument("Invalid LAN IPv4 address");
    auto result = std::from_chars(part.data(), part.data() + part.size(), v);
    if (result.ec != std::errc{} || result.ptr != part.data() + part.size() || v > 255)
      throw std::invalid_argument("Invalid IPv4 octet");
    ip = (ip << 8) | v;
    if (i != 3) s.remove_prefix(dot + 1);
  }
  if (((ip >> 24) != 10 && (ip >> 20) != 0xac1 && (ip >> 16) != 0xc0a8) ||
      (ip & 255) == 0 || (ip & 255) == 255)
    throw std::invalid_argument("Use a private LAN host address");
  return ip;
}

// Only locally provisioned routes. No network-provided destination or DNS.
inline Route route(const char* local, const char* home, const DeviceId& device) {
  if (!local) return {};
  if (!home || !*home) throw std::invalid_argument("Missing preview home");
  std::string hex;
  for (auto b : device) {
    constexpr char digits[] = "0123456789abcdef";
    hex += digits[b >> 4];
    hex += digits[b & 15];
  }
  std::ifstream file(std::filesystem::path(home) / "lan-peers" / hex);
  std::string peer;
  if (!std::getline(file, peer) || file.peek() != EOF)
    throw std::invalid_argument("Missing or invalid LAN contact route");
  Route r{private_ip(local), private_ip(peer)};
  if (r.local == r.peer) throw std::invalid_argument("LAN peer must be another host");
  return r;
}

// Ordered, bounded JPEG assembly. Drop incomplete frames, recover at the next SOI.
class JpegReceiver {
  Bytes data_;
  std::uint32_t timestamp_ = 0, next_ = 0;
 public:
  static constexpr std::size_t limit = 256 * 1024;
  void clear() { data_.clear(); }
  std::optional<Bytes> push(const CallParticipant::DecryptedMedia& frame) {
    const auto& h = frame.header;
    const auto& b = frame.payload;
    if (h.track != TrackKind::video || b.empty() || b.size() > kMaxVideoFragmentBytes) {
      clear();
      return {};
    }
    if (data_.empty() || timestamp_ != h.timestamp_ms || next_ != h.seq) {
      clear();
      if (b.size() < 2 || b[0] != 0xff || b[1] != 0xd8) return {};
      timestamp_ = h.timestamp_ms;
    }
    next_ = h.seq + 1;
    if (b.size() > limit - data_.size()) { clear(); return {}; }
    data_.insert(data_.end(), b.begin(), b.end());
    if (!(h.flags & kVideoFlagEndOfFrame)) return {};
    Bytes complete;
    complete.swap(data_);
    if (complete.size() < 4 || complete[complete.size()-2] != 0xff || complete.back() != 0xd9)
      return {};
    return complete;
  }
};
}  // namespace sealed::preview_lan
