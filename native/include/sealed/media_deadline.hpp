#pragma once

#if defined(__APPLE__)
#include <atomic>
#include <cstdint>
#include <mach/mach_time.h>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <sys/event.h>
#include <unistd.h>

namespace sealed::media_call {

// One blocking waiter per active clock. The owner must join it before
// destruction. No spinning, wall-clock conversion or timer backlog.
class MediaDeadline {
 public:
  enum class Result { due, interrupted, unavailable };
  using Clock = std::chrono::steady_clock;

  MediaDeadline() noexcept {
    (void)mach_timebase_info(&scale_);
    if (fd_ < 0) return;
    struct kevent cancel;
    EV_SET(&cancel, 2, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, nullptr);
    if (fcntl(fd_, F_SETFD, FD_CLOEXEC) < 0 || kevent(fd_, &cancel, 1, nullptr, 0, nullptr) < 0) {
      close(fd_);
      fd_ = -1;
    }
  }
  ~MediaDeadline() { if (fd_ >= 0) close(fd_); }
  MediaDeadline(const MediaDeadline&) = delete;
  MediaDeadline& operator=(const MediaDeadline&) = delete;

  Result wait_until(Clock::time_point deadline) const noexcept {
    // Short audio and fragment waits use one absolute Mach deadline.
    // Reserve kqueue for long interruptible waits. Stop latency on the
    // short path is bounded by one requested buffer plus scheduling delay.
    if (deadline - Clock::now() <= std::chrono::milliseconds(20) && scale_.numer && scale_.denom) {
      for (;;) {
        if (interrupted_.exchange(false, std::memory_order_acq_rel)) return Result::interrupted;
        const auto now = mach_absolute_time();
        const auto delay = std::chrono::ceil<std::chrono::nanoseconds>(deadline - Clock::now()).count();
        if (delay <= 0) return Result::due;
        const auto ticks = (static_cast<std::uint64_t>(delay) * scale_.denom + scale_.numer - 1) / scale_.numer;
        const auto rc = mach_wait_until(now + ticks);
        if (rc != KERN_SUCCESS && rc != KERN_ABORTED) return Result::unavailable;
      }
    }
    if (fd_ < 0) return Result::unavailable;
    for (;;) {
      const auto remaining = std::chrono::ceil<std::chrono::nanoseconds>(deadline - Clock::now());
      if (remaining.count() <= 0) return Result::due;
      struct kevent request, fired;
      // Darwin's NOTE_CRITICAL requests minimal coalescing. It is a hint.
      EV_SET(&request, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT,
             NOTE_NSECONDS | NOTE_CRITICAL, remaining.count(), nullptr);
      const int n = kevent(fd_, &request, 1, &fired, 1, nullptr);
      if (n < 0 && errno == EINTR) continue;
      if (n != 1 || (fired.flags & EV_ERROR)) return Result::unavailable;
      if (fired.filter == EVFILT_USER) {
        if (interrupted_.exchange(false, std::memory_order_acq_rel)) return Result::interrupted;
        continue;
      }
      if (fired.filter != EVFILT_TIMER) return Result::unavailable;
      // Recheck the original monotonic deadline, including after interruption.
    }
  }

  void interrupt() const noexcept {
    interrupted_.store(true, std::memory_order_release);
    if (fd_ < 0) return;
    struct kevent cancel;
    EV_SET(&cancel, 2, EVFILT_USER, 0, NOTE_TRIGGER, 0, nullptr);
    while (kevent(fd_, &cancel, 1, nullptr, 0, nullptr) < 0 && errno == EINTR) {}
  }

 private:
  mach_timebase_info_data_t scale_{};
  mutable std::atomic<bool> interrupted_{false};
  int fd_ = kqueue();
};

}  // namespace sealed::media_call
#endif
