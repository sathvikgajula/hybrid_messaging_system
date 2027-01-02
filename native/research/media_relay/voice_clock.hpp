#pragma once
#include "voice.hpp"
#include <atomic>
#include <thread>
#include <time.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <mach/mach_time.h>
#include <mach/semaphore.h>
#include <mach/sync_policy.h>
#include <pthread/qos.h>
#include <pthread.h>
#else
#include <semaphore>
#endif

namespace relay_fixture::voice {

inline bool request_interactive() noexcept {
#ifdef __APPLE__
  return pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) == 0;
#else
  return false;
#endif
}

inline std::int64_t cpu_ns() {
  timespec t{};
  need(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) == 0, "process CPU clock unavailable");
  return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// Synthetic device clock. Only this thread requests a time constraint.
// There is no work queue, allocation, codec or user mutex on its deadline path.
// A backed-up controller observes every wake, including consecutive overdue ticks.
class TickClock {
  using Stamp = std::uint64_t;
  std::array<std::atomic<Stamp>, ticks> woke_{};
  static_assert(std::atomic<Stamp>::is_always_lock_free);
  std::atomic<bool> cancelled_{false};
  std::thread thread_;
  Stamp origin_{};
#ifdef __APPLE__
  mach_timebase_info_data_t scale_{};
  semaphore_t signal_ = SEMAPHORE_NULL;
  Stamp units(Stamp ns) const noexcept {
    return (ns * scale_.denom + scale_.numer - 1) / scale_.numer;
  }
  static Stamp now() noexcept { return mach_absolute_time(); }
  bool realtime() const noexcept {
    thread_time_constraint_policy_data_t p{};
    p.period = static_cast<uint32_t>(units(20000000));
    p.computation = static_cast<uint32_t>(units(100000));
    p.constraint = static_cast<uint32_t>(units(1000000));
    p.preemptible = TRUE;
    return thread_policy_set(pthread_mach_thread_np(pthread_self()), THREAD_TIME_CONSTRAINT_POLICY,
        reinterpret_cast<thread_policy_t>(&p), THREAD_TIME_CONSTRAINT_POLICY_COUNT) == KERN_SUCCESS;
  }
  static bool wait(Stamp t) noexcept {
    kern_return_t rc;
    do { rc = mach_wait_until(t); } while (rc == KERN_ABORTED);
    return rc == KERN_SUCCESS;
  }
  void post() noexcept { (void)semaphore_signal(signal_); }
#else
  std::counting_semaphore<ticks> signal_{0};
  static Stamp units(Stamp ns) noexcept { return ns; }
  static Stamp now() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
  }
  static bool realtime() noexcept { return false; }
  static bool wait(Stamp t) noexcept {
    std::this_thread::sleep_until(Clock::time_point(std::chrono::nanoseconds(t)));
    return true;
  }
  void post() noexcept { signal_.release(); }
#endif
  bool constrained_ = false;
  void drive() noexcept {
    constrained_ = realtime();
    origin_ = now() + units(20000000);
    for (std::size_t i=0; i<ticks && !cancelled_.load(std::memory_order_relaxed); ++i) {
      const bool ok = wait(origin_ + units(i * 20000000ULL));
      woke_[i].store(ok ? now() : 0, std::memory_order_release);
      post();
      if (!ok) break;
    }
  }
  std::int64_t relative(Stamp t) const noexcept {
    auto delta = t - origin_;
#ifdef __APPLE__
    return static_cast<std::int64_t>((static_cast<__uint128_t>(delta) * scale_.numer) / scale_.denom);
#else
    return static_cast<std::int64_t>(delta);
#endif
  }
 public:
  TickClock() {
#ifdef __APPLE__
    need(mach_timebase_info(&scale_) == KERN_SUCCESS && scale_.denom && scale_.numer &&
         units(20000000) <= UINT32_MAX, "invalid Mach timebase");
    need(semaphore_create(mach_task_self(), &signal_, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS,
         "Mach semaphore unavailable");
    try { thread_ = std::thread([this]{ drive(); }); }
    catch (...) { semaphore_destroy(mach_task_self(), signal_); throw; }
#else
    thread_ = std::thread([this]{ drive(); });
#endif
  }
  ~TickClock() {
    cancelled_ = true;
    thread_.join();
#ifdef __APPLE__
    semaphore_destroy(mach_task_self(), signal_);
#endif
  }
  bool constrained() const noexcept { return constrained_; }
  std::int64_t elapsed() const noexcept { return relative(now()); }
  std::int64_t next(std::size_t i) {
#ifdef __APPLE__
    kern_return_t rc;
    do { rc = semaphore_timedwait(signal_, mach_timespec_t{1, 0}); } while (rc == KERN_ABORTED);
    need(rc == KERN_SUCCESS, "Mach controller wait failed");
#else
    signal_.acquire();
#endif
    auto value = woke_[i].load(std::memory_order_acquire);
    need(value && value >= origin_, "absolute timer failed");
    return relative(value);
  }
};
} // namespace relay_fixture::voice
