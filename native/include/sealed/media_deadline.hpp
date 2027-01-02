#pragma once

#if defined(__APPLE__)
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <sys/event.h>
#include <unistd.h>

namespace sealed::media_call {

// Ordinary codec, playout and video workers need the critical kernel timer.
// Keep Mach absolute sleeps on the dedicated time-constrained clock only.
// One blocking waiter per active clock. The owner must join it before
// destruction. No spinning, wall-clock conversion or timer backlog.
class MediaDeadline {
 public:
  enum class Result { due, interrupted, unavailable };
  using Clock = std::chrono::steady_clock;

  MediaDeadline() noexcept {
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
      if (fired.filter == EVFILT_USER) return Result::interrupted;
      if (fired.filter != EVFILT_TIMER) return Result::unavailable;
      // Recheck the original monotonic deadline, including after interruption.
    }
  }

  void interrupt() const noexcept {
    if (fd_ < 0) return;
    struct kevent cancel;
    EV_SET(&cancel, 2, EVFILT_USER, 0, NOTE_TRIGGER, 0, nullptr);
    while (kevent(fd_, &cancel, 1, nullptr, 0, nullptr) < 0 && errno == EINTR) {}
  }

 private:
  int fd_ = kqueue();
};

}  // namespace sealed::media_call
#endif
