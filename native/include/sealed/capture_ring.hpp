#pragma once

#include "sealed/playout_clock.hpp"

#include <algorithm>
#include <cmath>
#include <span>

namespace sealed::media_call {

static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
static_assert(std::atomic<std::size_t>::is_always_lock_free);
static_assert(std::atomic<bool>::is_always_lock_free);

// One real-time microphone producer and one non-real-time codec worker.
// Neither cursor is ever advanced by the other end. Only the control thread
// changes the mute generation. Even generations admit capture.
class CaptureRing {
 public:
  using Clock = std::chrono::steady_clock;
  using Pcm = PlayoutRing::Pcm;
  static constexpr unsigned capacity = 4;
  static constexpr auto lifetime = std::chrono::milliseconds(40);

  void set_muted(bool muted) noexcept {
    auto old = generation_.load(std::memory_order_relaxed);
    if (bool(old & 1) != muted) generation_.store(old + 1, std::memory_order_release);
  }

  // Planar channel zero only. Sample rate is fixed for each capture session.
  // Preserve the fractional sample across hardware callback boundaries.
  void capture(std::span<const float> samples, unsigned rate, Clock::time_point now) noexcept {
    const auto current = generation_.load(std::memory_order_acquire);
    if (current != producing_) {
      producing_ = current;
      used_ = phase_ = 0;
      primed_ = false;
      partial_.fill(0);
    }
    if ((current & 1) || rate < 8000 || rate > 192000) return;
    for (float sample : samples) {
      const float x = std::isfinite(sample) ? std::clamp(sample, -1.f, 1.f) : 0.f;
      if (!primed_) {
        previous_ = x;
        primed_ = true;
        append(x, now);
        phase_ = rate;
        continue;
      }
      while (phase_ <= 48000) {
        append(previous_ + (x - previous_) * (static_cast<float>(phase_) / 48000.f), now);
        phase_ += rate;
      }
      phase_ -= 48000;
      previous_ = x;
    }
  }

  bool pop(Pcm& pcm, Clock::time_point now) noexcept {
    auto r = read_.load(std::memory_order_relaxed);
    const auto end = write_.load(std::memory_order_acquire);
    while (r != end) {
      auto& entry = slots_[r % capacity];
      const bool ready = entry.generation == generation_.load(std::memory_order_acquire) &&
                         now - entry.time < lifetime;
      if (ready) pcm = entry.samples;
      else discarded_.fetch_add(1, std::memory_order_relaxed);
      entry.samples.fill(0);
      read_.store(++r, std::memory_order_release);
      if (ready) return true;
    }
    return false;
  }

  // Both ends stopped. No captured audio survives a restart in this ring.
  void clear() noexcept {
    slots_ = {};
    partial_.fill(0);
    phase_ = used_ = producing_ = 0;
    primed_ = false;
    previous_ = 0;
    read_ = write_ = generation_ = discarded_ = 0;
  }

  std::uint64_t discarded() const noexcept { return discarded_.load(std::memory_order_relaxed); }

 private:
  void append(float sample, Clock::time_point now) noexcept {
    partial_[used_++] = static_cast<std::int16_t>(std::clamp(sample, -1.f, 1.f) * 32767.f);
    if (used_ != partial_.size()) return;
    used_ = 0;
    const auto w = write_.load(std::memory_order_relaxed);
    if (w - read_.load(std::memory_order_acquire) >= capacity) {
      discarded_.fetch_add(1, std::memory_order_relaxed);
    } else {
      slots_[w % capacity] = {partial_, producing_, now};
      write_.store(w + 1, std::memory_order_release);
    }
    partial_.fill(0);
  }

  struct Entry {
    Pcm samples{};
    std::uint64_t generation{};
    Clock::time_point time{};
  };
  std::array<Entry, capacity> slots_{};
  Pcm partial_{};
  std::uint64_t producing_ = 0;
  unsigned used_ = 0, phase_ = 0;
  float previous_ = 0;
  bool primed_ = false;
  alignas(64) std::atomic<std::size_t> write_{0};
  alignas(64) std::atomic<std::size_t> read_{0};
  std::atomic<std::uint64_t> generation_{0}, discarded_{0};
};

// Capture and render have separate single-writer records. Time only work
// inside the callback. Deadline counters cover the session, quantiles use
// the first 1024 invocations and sorting runs only on the control thread.
class CallbackTiming {
 public:
  using Clock = CaptureRing::Clock;
  struct Report {
    std::uint64_t total{}, missed{}, samples{}, median_ns{}, p90_ns{}, p95_ns{}, p99_ns{}, max_ns{};
  };

  // The preceding buffer determines the interval to the next callback.
  // Entry-time jitter is distinct from time spent inside the callback.
  void arrival(Clock::time_point now, std::uint32_t frames, unsigned rate) noexcept {
    if (!frames || !rate) return;
    if (primed_) {
      const auto delta = std::chrono::duration_cast<std::chrono::nanoseconds>(now - previous_);
      if (delta.count() >= 0) {
        const auto diff = delta.count() - expected_ns_;
        record(std::chrono::nanoseconds(diff < 0 ? -diff : diff), previous_frames_, previous_rate_);
      }
    }
    previous_ = now;
    expected_ns_ = (1000000000LL * frames) / rate;
    previous_frames_ = frames;
    previous_rate_ = rate;
    primed_ = true;
  }

  void record(Clock::duration elapsed, std::uint32_t frames, unsigned rate) noexcept {
    if (!frames || !rate || elapsed < Clock::duration::zero()) return;
    const auto ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count());
    const auto n = total_.load(std::memory_order_relaxed);
    if (ns > maximum_.load(std::memory_order_relaxed)) maximum_.store(ns, std::memory_order_relaxed);
    if (n < samples_.size()) samples_[n] = ns;
    if (ns > (1000000000ULL * frames) / rate) missed_.fetch_add(1, std::memory_order_relaxed);
    total_.store(n + 1, std::memory_order_release);
  }

  Report report() const noexcept {
    Report out;
    out.total = total_.load(std::memory_order_acquire);
    out.missed = missed_.load(std::memory_order_relaxed);
    out.samples = std::min<std::uint64_t>(out.total, samples_.size());
    if (!out.samples) return out;
    // Read exactly the immutable, published prefix.
    decltype(samples_) scratch;
    std::copy_n(samples_.begin(), out.samples, scratch.begin());
    std::sort(scratch.begin(), scratch.begin() + out.samples);
    auto pct = [&](unsigned p) { return scratch[(out.samples * p + 99) / 100 - 1]; };
    out.median_ns = pct(50);
    out.p90_ns = pct(90);
    out.p95_ns = pct(95);
    out.p99_ns = pct(99);
    out.max_ns = maximum_.load(std::memory_order_relaxed);
    return out;
  }

  void clear() noexcept { maximum_ = missed_ = total_ = 0; primed_ = false; }

 private:
  std::array<std::uint64_t, 1024> samples_{};
  Clock::time_point previous_{};
  std::int64_t expected_ns_{};
  std::uint32_t previous_frames_{};
  unsigned previous_rate_{};
  bool primed_{};
  std::atomic<std::uint64_t> total_{0}, missed_{0}, maximum_{0};
};
}  // namespace sealed::media_call
