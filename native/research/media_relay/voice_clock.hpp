#pragma once
#include "voice.hpp"
#include "../../tests/audio_tick_clock.hpp"
#include <time.h>

namespace relay_fixture::voice {
using sealed::media_test::TickClock;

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

} // namespace relay_fixture::voice
