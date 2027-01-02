#pragma once
#include <chrono>
#include <optional>

namespace sealed::bridge_media {

// Caller holds the surface mutex. Only a real presentation resets the
// watchdog during continuous input. Camera pauses and a detached plane do
// not count as display failures.
class PresentationGuard {
  using Time = std::chrono::steady_clock::time_point;
  std::optional<Time> waiting_;
  Time latest_{};

 public:
  bool stalled(Time arrival) noexcept {
    if (!waiting_ || arrival - latest_ >= std::chrono::seconds(1)) waiting_ = arrival;
    latest_ = arrival;
    return arrival - *waiting_ >= std::chrono::seconds(2);
  }
  void reset() noexcept { waiting_.reset(); }
};

}  // namespace sealed::bridge_media
