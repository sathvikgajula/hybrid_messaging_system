#pragma once

#include "voice_clock.hpp"

#include <atomic>
#include <condition_variable>
#include <exception>
#include <mutex>
#include <thread>

namespace relay_fixture::voice {

// The controller participates as one worker. A round has one job per slot,
// then a fence before any reads from other slots. The callable remains alive
// until every helper has left the round, including on error. Never call this
// from a hardware callback.
template<class Task>
class SlotPool {
 public:
  static constexpr unsigned limit = 8;
  SlotPool(std::size_t slots, unsigned workers, Task task)
      : slots_(slots), task_(std::move(task)) {
    need(slots >= 2 && slots <= max_slots && workers && workers <= limit &&
         workers <= slots, "invalid voice pool");
    try {
      helpers_.reserve(workers - 1);
      for (unsigned i = 1; i < workers; ++i)
        helpers_.emplace_back([this] { run(); });
    } catch (...) {
      stop();
      throw;
    }
  }

  ~SlotPool() { stop(); }

  bool interactive() const noexcept { return interactive_.load(); }

  void round() {
    {
      std::lock_guard lock(mu_);
      need(!failure_, "voice pool stopped");
      cursor_.store(0, std::memory_order_relaxed);
      pending_ = helpers_.size();
      ++generation_;
    }
    start_.notify_all();
    process();
    std::unique_lock lock(mu_);
    done_.wait(lock, [&] { return pending_ == 0; });
    if (failure_) std::rethrow_exception(failure_);
  }

 private:
  void stop() {
    {
      std::lock_guard lock(mu_);
      stop_ = true;
    }
    start_.notify_all();
    for (auto& thread : helpers_) thread.join();
  }

  void process() {
    try {
      for (;;) {
        auto slot = cursor_.fetch_add(1, std::memory_order_relaxed);
        if (slot >= slots_) return;
        task_(slot);
      }
    } catch (...) {
      std::lock_guard lock(mu_);
      if (!failure_) failure_ = std::current_exception();
      cursor_.store(slots_, std::memory_order_relaxed);
    }
  }

  void run() {
    if (!request_interactive()) interactive_.store(false);
    std::unique_lock lock(mu_);
    std::size_t seen = 0;
    for (;;) {
      start_.wait(lock, [&] { return stop_ || generation_ != seen; });
      if (stop_) return;
      seen = generation_;
      lock.unlock();
      process();
      lock.lock();
      if (--pending_ == 0) done_.notify_one();
    }
  }

  const std::size_t slots_;
  const Task task_;
  std::vector<std::thread> helpers_;
  std::atomic<bool> interactive_{true};
  std::atomic<std::size_t> cursor_{0};
  std::mutex mu_;
  std::condition_variable start_, done_;
  std::size_t generation_ = 0, pending_ = 0;
  bool stop_ = false;
  std::exception_ptr failure_;
};

using Pcm = std::array<std::int16_t, OpusCodec::kFrameSamples>;

// Receiver-local only. Keep every decoder and replay window current, then
// average the two loudest subscriptions. Earlier indices win equal energies.
// Never disclose plaintext levels or audio to a relay.
struct Mix {
  std::array<Pcm, 4> streams{};
  Pcm output{};
  std::array<bool, 4> selected{};

  void render(std::size_t count) {
    need(count && count <= streams.size(), "invalid subscription count");
    std::array<std::uint64_t, 4> energy{};
    std::size_t first = 0, second = 0;
    for (std::size_t i = 0; i < count; ++i) {
      for (int x : streams[i]) energy[i] += x * x;
      if (energy[i] > energy[first]) {
        second = first;
        first = i;
      } else if (i && (second == first || energy[i] > energy[second])) {
        second = i;
      }
    }
    selected.fill(false);
    selected[first] = selected[second] = true;
    for (std::size_t j = 0; j < output.size(); ++j)
      output[j] = static_cast<std::int16_t>((streams[first][j] + streams[second][j]) / 2);
  }
};
}  // namespace relay_fixture::voice
