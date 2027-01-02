#pragma once
#include "sealed/media.hpp"
#include <array>
#include <chrono>
#include <utility>

namespace relay_fixture {
// Positions are private test coordinates. The receiver does not release a
// repaired packet until the media context authenticates the wire and epoch.
struct PairRepair {
  using Bytes=sealed::media::Bytes;
  using Clock=std::chrono::steady_clock;
  static constexpr std::size_t max_frame=1250;
  Clock::time_point cutoff;
  std::array<Bytes,3> part{};
  bool consumed{};
  Bytes add(std::size_t index, const Bytes& wire, Clock::time_point now) {
    if (consumed || index>=3 || now>=cutoff || wire.empty() ||
        wire.size()>max_frame || !part[index].empty()) return {};
    part[index] = wire;
    if (part[2].empty() || part[0].empty()==part[1].empty()) return {};
    auto& present = part[0].empty() ? part[1] : part[0];
    if (part[2].size()!=present.size()) return {};
    consumed = true;
    auto out = std::move(part[2]);
    for (size_t k=0; k<out.size(); ++k) out[k] ^= present[k];
    return out;
  }
};

} // namespace relay_fixture
