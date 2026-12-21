#pragma once

// Shared by the Unix loopback and isolated Linux relay tests only.
#include "sealed/media.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace relay_fixture {
using namespace sealed::media;
using Clock = std::chrono::steady_clock;
using Port = std::uint16_t;
inline constexpr Byte join = 1, leave = 2, media = 3, stop = 4, stats = 5;
inline constexpr std::size_t max_receivers = 49, frames = 50, frame_bytes = 1200;
inline constexpr std::array<Byte, 9> meta{'s','f','u','-','m','e','d','i','a'};

inline void need(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
}

inline double elapsed_ms(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

inline Bytes protect(Context& tx, KeyId kid, View plain) {
  auto wire = tx.encrypt(kid, meta, plain);
  wire.insert(wire.begin(), media);
  return wire;
}

struct Subscriber {
  Context rx;
  std::size_t accepted = 0;
  std::uint64_t payload_bytes = 0;

  Subscriber(View first, View second) {
    rx.add_recv_key(1, first);
    rx.add_recv_key(2, second);
  }

  void verify(Port from, Port relay, View packet, std::size_t frame, const Bytes& expected) {
    need(from == relay && packet.size() > 1 && packet.front() == media, "wrong relay or envelope");
    need(frame == accepted && frame < frames, "missing or out-of-order delivery");
    const auto wire = packet.subspan(1);
    auto plain = rx.decrypt(meta, wire);
    need(plain.has_value(), "SFrame authentication or replay failure");
    const auto hdr = parse_ciphertext(wire);
    need(hdr.kid == (frame < frames / 2 ? 1U : 2U) && hdr.ctr == frame % (frames / 2),
         "wrong key ID or counter");
    need(plain->size() == frame_bytes && *plain == expected, "wrong frame content");
    ++accepted;
    payload_bytes += packet.size();
  }

  void complete() const { need(accepted == frames, "incomplete subscriber"); }
};

inline double percentile(const std::vector<double>& sorted, std::size_t p) {
  return sorted.at((p * sorted.size() + 99) / 100 - 1);
}

}  // namespace relay_fixture
