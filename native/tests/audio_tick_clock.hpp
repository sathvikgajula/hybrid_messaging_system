#pragma once
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <atomic>
#include <thread>
#include <time.h>
#ifdef __APPLE__
#include "sealed/media_deadline.hpp"
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <mach/mach_time.h>
#include <mach/semaphore.h>
#include <mach/sync_policy.h>
#include <pthread/qos.h>
#include <pthread.h>
#else
#include <semaphore>
#ifdef __linux__
#include <pthread.h>
#include <sched.h>
#endif
#endif

namespace sealed::media_test {
#ifdef __APPLE__
// Match the call lifetime of the hardware adapter without opening a device.
class CallActivity {
  void* handle_ = nullptr;
 public:
  CallActivity();
  ~CallActivity();
  CallActivity(const CallActivity&) = delete;
  CallActivity& operator=(const CallActivity&) = delete;
};
#endif

// Synthetic device clock. Only this thread requests a time constraint.
// There is no work queue, allocation, codec or user mutex on its deadline path.
// A backed-up controller observes every wake, including consecutive overdue ticks.
class TickClock {
  using Stamp = std::uint64_t;
  using Clock = std::chrono::steady_clock;
  static constexpr std::size_t limit = 30000;
  const std::size_t count_;
  const bool hybrid_;
  std::size_t consumed_ = 0;
  std::unique_ptr<std::atomic<Stamp>[]> woke_;
  static void check(bool success, const char* message) {
    if (!success) throw std::runtime_error(message);
  }
  static_assert(std::atomic<Stamp>::is_always_lock_free);
  std::atomic<bool> cancelled_{false};
  std::thread thread_;
  Stamp origin_{};
#ifdef __APPLE__
  mach_timebase_info_data_t scale_{};
  sealed::media_call::MediaDeadline fallback_;
  semaphore_t signal_ = SEMAPHORE_NULL;
  Stamp units(Stamp ns) const noexcept {
    return static_cast<Stamp>((static_cast<__uint128_t>(ns) * scale_.denom +
                               scale_.numer - 1) / scale_.numer);
  }
  static Stamp now() noexcept { return mach_absolute_time(); }
  bool realtime() const noexcept {
    thread_time_constraint_policy_data_t p{};
    p.period = static_cast<uint32_t>(units(20000000));
    p.computation = static_cast<uint32_t>(units(hybrid_ ? 400000 : 100000));
    p.constraint = static_cast<uint32_t>(units(1000000));
    p.preemptible = TRUE;
    return thread_policy_set(pthread_mach_thread_np(pthread_self()), THREAD_TIME_CONSTRAINT_POLICY,
        reinterpret_cast<thread_policy_t>(&p), THREAD_TIME_CONSTRAINT_POLICY_COUNT) == KERN_SUCCESS;
  }
  bool wait(Stamp t) const noexcept {
    const auto early=hybrid_ ? units(250000) : 0;
    kern_return_t rc;
    do { rc = mach_wait_until(t-early); } while (rc == KERN_ABORTED);
    if (rc!=KERN_SUCCESS) return false;
    // Bound spinning to the final 250 us. Never publish before the target.
    while (now()<t) std::atomic_signal_fence(std::memory_order_seq_cst);
    return true;
  }
  bool critical_wait(Stamp target) noexcept {
    for (;;) {
      const auto base = Clock::now();
      const auto current = now();
      if (current >= target) return true;
      const auto ns = (static_cast<__uint128_t>(target-current)*scale_.numer + scale_.denom-1)/scale_.denom;
      if (fallback_.wait_until(base+std::chrono::nanoseconds(static_cast<std::int64_t>(ns))) !=
          sealed::media_call::MediaDeadline::Result::due) return false;
    }
  }
  void post() noexcept { (void)semaphore_signal(signal_); }
#else
  std::counting_semaphore<limit> signal_{0};
  static Stamp units(Stamp ns) noexcept { return ns; }
  static Stamp now() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
  }
  bool realtime() const noexcept {
#ifdef __linux__
    if(hybrid_) {
      cpu_set_t allowed;
      if (pthread_getaffinity_np(pthread_self(),sizeof(allowed),&allowed)) return false;
      for(int i=CPU_SETSIZE-1;i>=0;--i) if(CPU_ISSET(i,&allowed)) {
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(i,&one);
        if(pthread_setaffinity_np(pthread_self(),sizeof(one),&one))return false;
        sched_param p{};
        p.sched_priority=sched_get_priority_min(SCHED_FIFO)+1;
        return pthread_setschedparam(pthread_self(),SCHED_FIFO,&p)==0;
      }
    }
#endif
    return false;
  }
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
    for (std::size_t i=0; i<count_ && !cancelled_.load(std::memory_order_relaxed); ++i) {
      const auto target = origin_ + units(i * 20000000ULL);
#ifdef __APPLE__
      // A time constraint can be refused. Keep that fact in the trace.
      // Never send an ordinary thread through the real-time waiting path.
      const bool ok = constrained_ ? wait(target) : critical_wait(target);
#else
      const bool ok = wait(target);
#endif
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
  explicit TickClock(std::size_t count, bool hybrid=false) : count_(count), hybrid_(hybrid) {
    check(count && count<=limit, "invalid audio tick count");
    woke_ = std::make_unique<std::atomic<Stamp>[]>(count);
#ifdef __APPLE__
    check(mach_timebase_info(&scale_) == KERN_SUCCESS && scale_.denom && scale_.numer &&
         units(20000000) <= UINT32_MAX, "invalid Mach timebase");
    check(semaphore_create(mach_task_self(), &signal_, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS,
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
  // Same absolute clock and origin as drive(). Call after acquiring a wake.
  Stamp absolute_deadline(std::size_t tick) const noexcept {
    return origin_ + units(tick * 20000000ULL + 12000000ULL);
  }
  bool constrained() const noexcept { return constrained_; }
  std::int64_t elapsed() const noexcept { return relative(now()); }
  std::int64_t next(std::size_t i) {
    check(i==consumed_ && i<count_, "out of order audio tick");
#ifdef __APPLE__
    kern_return_t rc;
    do { rc = semaphore_timedwait(signal_, mach_timespec_t{1, 0}); } while (rc == KERN_ABORTED);
    check(rc == KERN_SUCCESS, "Mach controller wait failed");
#else
    signal_.acquire();
#endif
    auto value = woke_[i].load(std::memory_order_acquire);
    check(value && value >= origin_, "absolute timer failed");
    ++consumed_;
    return relative(value);
  }
};
} // namespace sealed::media_test
