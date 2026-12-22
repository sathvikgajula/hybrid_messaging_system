#pragma once

#include "voice.hpp"

#include <condition_variable>
#include <exception>
#include <mutex>
#include <thread>
#include <utility>

namespace relay_fixture::voice {

// One caller drives consecutive ticks and owns the only socket writer.
// Prepare must use independent state for each slot. Its captures must outlive
// this object. The optional helper owns the upper slots for the entire run.
// On caller failure, destroy the publisher before inspecting those slots.
template <class Prepare>
class OrderedPublisher {
 public:
  OrderedPublisher(std::size_t slots, unsigned workers, Prepare prepare)
      : prepare_(std::move(prepare)), split_(workers == 1 ? slots : slots / 2) {
    need(slots >= 2 && slots <= max_slots && (workers == 1 || workers == 2),
         "invalid publisher configuration");
    if (workers == 2) {
      tail_.resize(slots - split_);
      helper_ = std::thread([this] { produce(); });
    }
  }

  ~OrderedPublisher() {
    if (!helper_.joinable()) return;
    {
      std::lock_guard lock(mu_);
      stop_ = true;
    }
    changed_.notify_one();
    helper_.join();
  }

  template <class Write>
  void publish(std::size_t tick, Write write) {
    need(tick == next_ && tick < ticks, "invalid or failed publisher tick");
    // A partial send or codec error ends the trial. Never retry a tick.
    next_ = ticks;
    if (helper_.joinable()) {
      {
        std::lock_guard lock(mu_);
        job_ = tick;
        busy_ = true;
      }
      changed_.notify_one();
    }
    for (std::size_t i = 0; i < split_; ++i) write(prepare_(i, tick));
    if (helper_.joinable()) {
      {
        std::unique_lock lock(mu_);
        changed_.wait(lock, [this] { return !busy_; });
        if (error_) std::rethrow_exception(error_);
      }
      for (const auto& packet : tail_) write(packet);
    }
    next_ = tick + 1;
  }

 private:
  void produce() {
    std::unique_lock lock(mu_);
    for (;;) {
      changed_.wait(lock, [this] { return stop_ || busy_; });
      if (stop_) return;
      const auto tick = job_;
      lock.unlock();
      std::exception_ptr failure;
      try {
        for (std::size_t i = 0; i < tail_.size(); ++i)
          tail_[i] = prepare_(split_ + i, tick);
      } catch (...) {
        failure = std::current_exception();
      }
      lock.lock();
      error_ = failure;
      busy_ = false;
      changed_.notify_one();
    }
  }

  const Prepare prepare_;
  const std::size_t split_;
  std::size_t next_ = 0;
  std::vector<Bytes> tail_;
  std::mutex mu_;
  std::condition_variable changed_;
  std::size_t job_ = 0;
  bool busy_ = false, stop_ = false;
  std::exception_ptr error_;
  std::thread helper_;
};

}  // namespace relay_fixture::voice
