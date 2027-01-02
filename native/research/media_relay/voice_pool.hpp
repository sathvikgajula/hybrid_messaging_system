#pragma once

#include "voice_clock.hpp"

#include <atomic>
#include "voice_workers.hpp"
#include <exception>
#include <thread>

namespace relay_fixture::voice {

// The controller participates as one worker. No helper can read a packet
// until all publishers finish. Each worker owns a separate error slot.
template<class Task>
class SlotPool {
 public:
  static constexpr unsigned limit = 8;
  SlotPool(std::size_t slots,unsigned workers,Task task,bool paced=false)
      : slots_(slots),task_(std::move(task)),team_(paced) {
    need(slots>=2 && slots<=max_slots && workers && workers<=limit &&
         workers<=slots,"invalid voice pool");
    try {
      helpers_.reserve(workers-1);
      for (unsigned i=1;i<workers;++i)
        helpers_.emplace_back([this,i]{ run(i); });
      for (unsigned i=1;i<workers;++i) jobs_[i].done.wait();
    } catch (...) {
      stop();
      throw;
    }
  }

  ~SlotPool() { stop(); }
  AudioWorkers& team() noexcept { return team_; }
  std::int64_t compute_ns() const noexcept {
    std::int64_t total=0;
    for(const auto& job:jobs_) total+=job.cpu;
    return total;
  }
  void round() {
    need(!failed_.load(),"voice pool stopped");
    cursor_.store(0,std::memory_order_relaxed);
    for (unsigned i=1;i<=helpers_.size();++i) {
      jobs_[i].ready.store(true,std::memory_order_release);
      jobs_[i].start.post();
    }
    process(0);
    for (unsigned i=1;i<=helpers_.size();++i) {
      jobs_[i].done.wait();
      need(!jobs_[i].ready.load(std::memory_order_acquire),"worker fence");
    }
    if(failed_.load())
      for (auto& job:jobs_) if(job.failure)std::rethrow_exception(job.failure);
  }

 private:
  void stop() noexcept {
    stop_=true;
    for(unsigned i=1;i<=helpers_.size();++i)jobs_[i].start.post();
    for(auto& thread:helpers_)thread.join();
  }
  void process(unsigned index) noexcept {
    try {
      const auto start=worker_ns();
      for(;;) {
        auto slot=cursor_.fetch_add(1,std::memory_order_relaxed);
        if(slot>=slots_)break;
        task_(slot);
      }
      jobs_[index].cpu=worker_ns()-start;
    } catch(...) {
      jobs_[index].failure=std::current_exception();
      failed_=true;
      cursor_.store(slots_,std::memory_order_relaxed);
    }
  }
  void run(unsigned index) {
    AudioWorkers::Member member(team_,index);
    auto& job=jobs_[index];
    job.done.post();
    for(;;) {
      job.start.wait();
      if(stop_.load())return;
      if(!job.ready.load(std::memory_order_acquire))std::terminate();
      process(index);
      job.ready.store(false,std::memory_order_release);
      job.done.post();
    }
  }
  const std::size_t slots_;
  const Task task_;
  AudioWorkers team_;
  struct alignas(64) Job {
    Gate start,done;
    std::atomic<bool> ready{false};
    std::int64_t cpu=0;
    std::exception_ptr failure;
  };
  std::array<Job,limit> jobs_{};
  std::vector<std::thread> helpers_;
  alignas(64) std::atomic<std::size_t> cursor_{0};
  std::atomic<bool> stop_{false},failed_{false};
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
