// Linux scheduling probe. No microphone, speaker, network, or permission changes.
// Build with -std=c++23 -O2 -pthread -Inative/include. Invoke --normal and
// --fifo separately. Exit 77 on an unavailable FIFO request, never substitute
// the ordinary scheduling results as real-time evidence.
#include "sealed/capture_ring.hpp"

#include <pthread.h>
#include <sched.h>

#include <array>
#include <cerrno>
#include <iostream>
#include <string_view>
#include <thread>

namespace {
using namespace sealed::media_call;
using Clock = CaptureRing::Clock;
using namespace std::chrono_literals;

struct Trial {
  CaptureRing mic;
  PlayoutRing speakers;
  CallbackTiming capture, render;
  std::array<float, 240> input{};
  std::size_t late = 0, underruns = 0, nonzero = 0;
  std::atomic<bool> active{true};

  void pump() {
    PlayoutRing::Pcm frame;
    while (active.load(std::memory_order_acquire)) {
      if (mic.pop(frame, Clock::now())) speakers.push(frame);
      else std::this_thread::sleep_for(250us);
    }
  }

  // The DSP and networking worker is intentionally replaced by a PCM echo.
  // Only the disposable callback thread can enter SCHED_FIFO. It never waits
  // on the pump, even if the ring is exhausted or the pump is suspended.
  int exercise(bool fifo) {
    auto thread = pthread_self();
    int policy;
    sched_param previous{};
    if (pthread_getschedparam(thread, &policy, &previous) || policy != SCHED_OTHER) return 1;
    const sched_param low{sched_get_priority_min(SCHED_FIFO)};
    if (fifo) {
      const auto error = pthread_setschedparam(thread, SCHED_FIFO, &low);
      if (error == EPERM || error == EACCES) return 77;
      if (error) return 1;
    }
    sched_param observed{};
    int actual = -1;
    const bool verified = !pthread_getschedparam(thread, &actual, &observed) &&
        actual == (fifo ? SCHED_FIFO : SCHED_OTHER) &&
        observed.sched_priority == (fifo ? low.sched_priority : previous.sched_priority);
    if (verified) {
      auto next = Clock::now();
      for (unsigned tick = 0; tick < 64; ++tick) {
        std::this_thread::sleep_until(next);
        const auto start = Clock::now();
        mic.capture(input, 48000, start);
        const auto midpoint = Clock::now();
        for (unsigned i = 0; i < input.size(); ++i) {
          std::int16_t sample = 0;
          if (!speakers.pop_sample(sample)) ++underruns;
          nonzero += sample != 0;
        }
        const auto done = Clock::now();
        capture.record(midpoint - start, input.size(), 48000);
        render.record(done - midpoint, input.size(), 48000);
        next += 5ms;
        if (done >= next) {
          ++late;
          next = done + 5ms;  // no repeated catch-up work at real-time priority
        }
      }
    }
    if (fifo && pthread_setschedparam(thread, policy, &previous)) return 1;
    return verified ? 0 : 1;
  }
};

void report(const char* lane, unsigned run, const CallbackTiming& timer) {
  auto r = timer.report();
  std::cout << run << ',' << lane << ',' << r.total << ',' << r.missed << ','
            << r.median_ns << ',' << r.p90_ns << ',' << r.p95_ns << ','
            << r.p99_ns << ',' << r.max_ns;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 64;
  const std::string_view mode{argv[1]};
  if (mode != "--fifo" && mode != "--normal") return 64;
  std::cout << "run,lane,callbacks,missed,median_ns,p90_ns,p95_ns,p99_ns,max_ns,"
               "policy,late_cycles,discarded_frames,underflow_samples,overflow_frames,nonzero_samples\n";
  for (unsigned run = 1; run <= 30; ++run) {
    Trial trial;
    trial.input.fill(0.25f);
    int result = 1;
    std::jthread pump([&] { trial.pump(); });
    try {
      std::jthread callback([&] { result = trial.exercise(mode == "--fifo"); });
    } catch (...) {
      trial.active.store(false);
      throw;
    }
    trial.active.store(false);
    pump.join();
    if (result == 77) std::cerr << "SCHED_FIFO unavailable under current permissions\n";
    if (result) return result;
    for (bool capture : {true, false}) {
      report(capture ? "capture" : "render", run, capture ? trial.capture : trial.render);
      std::cout << ',' << (mode == "--fifo" ? "FIFO" : "OTHER") << ','
                << trial.late << ',' << trial.mic.discarded() << ',' << trial.underruns
                << ',' << trial.speakers.overflows() << ',' << trial.nonzero << '\n';
    }
    if (!trial.nonzero) return 1;
  }
}
