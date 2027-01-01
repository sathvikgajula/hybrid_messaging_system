#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace sealed::media_call {

// The worker fills PCM. Only the hardware render callback consumes samples.
// Never allow a delayed producer to advance the consumer's cursor.
class PlayoutRing {
 public:
  static constexpr unsigned frames = 6;
  using Pcm = std::array<std::int16_t, 960>;

  bool push(const Pcm& pcm) noexcept {
    const auto w = write_.load(std::memory_order_relaxed);
    const auto used = w - read_.load(std::memory_order_acquire);
    if (used > (frames - 1) * pcm.size()) {
      ++overflows_;
      return false;
    }
    for (std::size_t i = 0; i < pcm.size(); ++i) data_[(w + i) & mask] = pcm[i];
    write_.store(w + pcm.size(), std::memory_order_release);
    return true;
  }

  bool pop_sample(std::int16_t& out) noexcept {
    const auto r = read_.load(std::memory_order_relaxed);
    if (r == write_.load(std::memory_order_acquire)) return false;
    out = data_[r & mask];
    read_.store(r + 1, std::memory_order_release);
    return true;
  }

  // Only after both the producer and renderer have stopped.
  void clear() noexcept {
    data_.fill(0);
    read_.store(write_.load(std::memory_order_acquire), std::memory_order_release);
    overflows_.store(0);
  }
  std::uint64_t overflows() const noexcept { return overflows_.load(); }

 private:
  static constexpr std::size_t mask = 8192 - 1;
  static_assert(frames * 960 <= mask + 1);
  std::array<std::int16_t, mask + 1> data_{};
  std::atomic<std::size_t> write_{0}, read_{0};
  std::atomic<std::uint64_t> overflows_{0};
};

// Each elapsed 20 ms deadline permits one decision, including a wait.
// Preserve phase after a late wakeup. Never accumulate unlimited refill debt.
struct PlayoutClock {
  using Time = std::chrono::steady_clock::time_point;
  static constexpr auto period = std::chrono::milliseconds(20);
  explicit PlayoutClock(Time start) : next(start + period) {}
  Time next;
  std::uint64_t skipped = 0;

  unsigned due(Time now) noexcept {
    if (now < next) return 0;
    const auto n = 1 + (now - next) / period;
    next += period * n;
    if (n > PlayoutRing::frames) {
      skipped += n - PlayoutRing::frames;
      return PlayoutRing::frames;
    }
    return static_cast<unsigned>(n);
  }
};

}  // namespace sealed::media_call
