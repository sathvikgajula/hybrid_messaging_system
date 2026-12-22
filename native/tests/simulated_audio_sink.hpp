#pragma once

// Single-threaded 48 kHz render model for the test fixtures only.
#include "sealed/playout_clock.hpp"

#include <chrono>
#include <cstdint>
#include <ratio>

namespace sealed::media_test {

class SimulatedAudioSink {
  using Clock = std::chrono::steady_clock;
  using Samples = std::chrono::duration<std::int64_t, std::ratio<1, 48000>>;
  const Clock::time_point start_;
  Samples cursor_{};
  media_call::PlayoutRing ring_;

 public:
  explicit SimulatedAudioSink(Clock::time_point start) : start_(start) {}

  bool refill(Clock::time_point now, const media_call::PlayoutRing::Pcm& frame) {
    // Round only the cumulative position. Rounding each interval separately
    // loses fractional samples and eventually makes a balanced ring appear full.
    const auto position = std::chrono::duration_cast<Samples>(now - start_);
    auto due = (position - cursor_).count();
    cursor_ = position;  // An empty ring cannot carry render debt into later refills.
    std::int16_t sample;
    while (due > 0 && ring_.pop_sample(sample)) --due;
    return ring_.push(frame);
  }

  std::int64_t samples_due() const { return cursor_.count(); }
  std::uint64_t declined() const { return ring_.overflows(); }
};

}  // namespace sealed::media_test
