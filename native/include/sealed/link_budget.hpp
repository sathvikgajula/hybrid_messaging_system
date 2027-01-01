#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace sealed::qos {

enum class Medium : std::uint8_t { unknown, local, lora, ieee802154, directional };
enum class Power : std::uint8_t { unknown, battery, external };
enum class Traffic : std::uint8_t { guardian, opus, video, text, mls, voice_note, bulk };
enum class Mode : std::uint8_t { offline, text, voice_note, opus, p240_15, p480_24, p720_30 };

// Local driver limits at the scheduler boundary. MTU includes every byte
// charged to that boundary. Duty is the permitted transmit fraction in
// parts per 10,000. The radio's regional airtime limiter remains mandatory.
struct Budget {
  Medium medium{};
  std::uint32_t mtu{};
  std::uint32_t sustained_bps{};  // while transmitting
  std::uint32_t rtt_ms{};
  std::uint16_t duty{};
  Power power{};

  bool operator==(const Budget&) const = default;

  constexpr bool valid() const noexcept {
    return medium >= Medium::local && medium <= Medium::directional &&
           mtu && mtu <= 65535 && sustained_bps && rtt_ms && duty && duty <= 10000 &&
           (power == Power::battery || power == Power::external);
  }
  constexpr bool sparse() const noexcept {
    return medium == Medium::lora || medium == Medium::ieee802154;
  }
  // Driver declarations bound any measured estimate. A zero observation
  // means disconnected. These are scheduling thresholds, not codec claims.
  constexpr Mode mode(std::uint32_t observed_bps) const noexcept {
    if (!valid() || !observed_bps) return Mode::offline;
    if (sparse()) return Mode::text;
    const auto cap = std::uint64_t{sustained_bps} * duty / 10000;
    const auto usable = (cap < observed_bps ? cap : observed_bps) * 9 / 10;
    if (rtt_ms <= 200) {
      if (usable >= 1500000) return Mode::p720_30;
      if (usable >= 650000) return Mode::p480_24;
      if (usable >= 280000) return Mode::p240_15;
    }
    if (rtt_ms <= 400 && usable >= 64000) return Mode::opus;
    return usable >= 8000 ? Mode::voice_note : Mode::text;
  }
  constexpr bool allows(Traffic traffic, Mode selected) const noexcept {
    if (!valid() || selected == Mode::offline || selected > mode(sustained_bps)) return false;
    // Medium wins over a claimed high rate, even for one small file fragment.
    if (sparse()) return traffic == Traffic::guardian || traffic == Traffic::text;
    switch (traffic) {
      case Traffic::guardian:
      case Traffic::text:
      case Traffic::mls:
      case Traffic::bulk: return true;
      case Traffic::opus: return selected >= Mode::opus;
      case Traffic::video: return selected >= Mode::p240_15;
      case Traffic::voice_note: return selected >= Mode::voice_note;
    }
    return false;
  }
};

using Time = std::chrono::steady_clock::time_point;
// Keep 150 ms of the 250 ms replay budget for transport and presentation.
// Use the original timestamp across all fragments, never a fresh per-hop TTL.
inline constexpr auto video_send_budget = std::chrono::milliseconds(100);
inline constexpr bool stale_video(Time captured, Time now) noexcept {
  return captured > now || (now >= Time::min() + video_send_budget &&
                            captured <= now - video_send_budget);
}

}  // namespace sealed::qos
