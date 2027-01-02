#pragma once
#include "voice_clock.hpp"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <openssl/crypto.h>
#ifdef __APPLE__
#include <AudioToolbox/AudioToolbox.h>
#include <os/workgroup.h>
#include <sys/sysctl.h>
#else
#include <semaphore.h>
#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#endif
#endif

namespace relay_fixture::voice {
// Process-wide hooks are installed only in the standalone paced executable.
// Count provider allocations on every thread between tick start and finish.
inline std::atomic<bool> measuring{false};
inline std::atomic<unsigned long long> provider_calls{0};
static_assert(decltype(provider_calls)::is_always_lock_free);
inline bool observe_provider() {
  return CRYPTO_set_mem_functions(
     [](size_t n,const char*,int) -> void* {
       if (measuring.load(std::memory_order_relaxed)) ++provider_calls;
       return std::malloc(n);
     },
     [](void* p,size_t n,const char*,int) -> void* {
       if (measuring.load(std::memory_order_relaxed)) ++provider_calls;
       return std::realloc(p,n);
     },
     [](void* p,const char*,int){ std::free(p); })==1;
}

inline std::int64_t worker_ns() {
  timespec t{};
  need(clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t)==0,"thread CPU clock");
  return t.tv_sec*1000000000LL+t.tv_nsec;
}

inline unsigned worker_count() {
  unsigned n=std::clamp(std::thread::hardware_concurrency(),1U,8U);
#ifdef __APPLE__
  unsigned perf=0;
  size_t len=sizeof(perf);
  if (sysctlbyname("hw.perflevel0.physicalcpu",&perf,&len,nullptr,0)==0 && perf)
    n=std::min(n,perf);
#elif defined(__linux__)
  cpu_set_t mask;
  if (!sched_getaffinity(0,sizeof(mask),&mask) && CPU_COUNT(&mask))
    n=std::min(n,static_cast<unsigned>(CPU_COUNT(&mask)));
#endif
  return n;
}

// No user locks or condition variables. One gate per helper for each
// direction. A release/acquire handoff publishes the non-atomic job inputs.
class Gate {
#ifdef __APPLE__
  semaphore_t sem_=SEMAPHORE_NULL;
#else
  sem_t sem_{};
#endif
 public:
  Gate() {
#ifdef __APPLE__
    need(semaphore_create(mach_task_self(),&sem_,SYNC_POLICY_FIFO,0)==KERN_SUCCESS,
         "worker semaphore");
#else
    need(sem_init(&sem_,0,0)==0,"worker semaphore");
#endif
  }
  Gate(const Gate&)=delete;
  ~Gate() {
#ifdef __APPLE__
    semaphore_destroy(mach_task_self(),sem_);
#else
    sem_destroy(&sem_);
#endif
  }
  void post() noexcept {
#ifdef __APPLE__
    if (semaphore_signal(sem_)!=KERN_SUCCESS) std::terminate();
#else
    if (sem_post(&sem_)) std::terminate();
#endif
  }
  void wait() noexcept {
#ifdef __APPLE__
    kern_return_t result;
    do {result=semaphore_wait(sem_);} while (result==KERN_ABORTED);
    if(result!=KERN_SUCCESS) std::terminate();
#else
    while (sem_wait(&sem_)) if (errno!=EINTR) std::terminate();
#endif
  }
};

class AudioWorkers {
  const bool enabled_;
  std::atomic<bool> joined_{true};
#ifdef __APPLE__
  os_workgroup_interval_t wg_=nullptr;
  bool running_=false;
  std::atomic<int> join_error_{0};
#endif
 public:
  explicit AudioWorkers(bool enabled):enabled_(enabled) {
#ifdef __APPLE__
    if (__builtin_available(macOS 11.0,*)) {
      if (enabled)
        wg_=AudioWorkIntervalCreate("Sealed RES voice",OS_CLOCK_MACH_ABSOLUTE_TIME,nullptr);
    }
#endif
  }
  ~AudioWorkers(){
#ifdef __APPLE__
    if (__builtin_available(macOS 11.0,*)) {
      if (wg_) os_release(wg_);
    }
#endif
  }
  class Member {
    AudioWorkers& team_;
#ifdef __APPLE__
    os_workgroup_join_token_s token_{};
    bool member_=false;
#elif defined(__linux__)
    cpu_set_t mask_{};
    bool changed_=false;
    int old_policy_=0;
    sched_param old_param_{};
    bool raised_=false;
#endif
   public:
    Member(const Member&)=delete;
    Member(AudioWorkers& team,unsigned index):team_(team) {
      if(!team.enabled_)return;
      bool ok=false;
#ifdef __APPLE__
      (void)index;
      bool qos=request_interactive();
      if (__builtin_available(macOS 11.0,*)) {
        const int rc=team.wg_ ? os_workgroup_join(team.wg_,&token_) : ENODEV;
        member_=rc==0;
        int empty=0;
        if(rc) team.join_error_.compare_exchange_strong(empty,rc);
        ok=member_ && qos;
      }
#elif defined(__linux__)
      const auto self=pthread_self();
      if(pthread_getaffinity_np(self,sizeof(mask_),&mask_)==0) {
        for(int i=0;i<CPU_SETSIZE;++i) {
          if(!CPU_ISSET(i,&mask_)) continue;
          if(index){ --index; continue; }
          cpu_set_t one;
          CPU_ZERO(&one);
          CPU_SET(i,&one);
          changed_=pthread_setaffinity_np(self,sizeof(one),&one)==0;
          break;
        }
      }
      if(changed_ && pthread_getschedparam(self,&old_policy_,&old_param_)==0) {
        sched_param p{};
        p.sched_priority=sched_get_priority_min(SCHED_FIFO);
        raised_=pthread_setschedparam(self,SCHED_FIFO,&p)==0;
      }
      ok=raised_;
#endif
      if(!ok)team.joined_.store(false);
    }
    ~Member(){
#ifdef __APPLE__
      if (__builtin_available(macOS 11.0,*)) {
        if(member_)os_workgroup_leave(team_.wg_,&token_);
      }
#elif defined(__linux__)
      if(raised_ && pthread_setschedparam(pthread_self(),old_policy_,&old_param_))
        std::terminate();
      if(changed_ && pthread_setaffinity_np(pthread_self(),sizeof(mask_),&mask_))
        std::terminate();
#endif
    }
  };
  int join_error() const noexcept {
#ifdef __APPLE__
    return join_error_.load();
#else
    return 0;
#endif
  }
  // Stack scope is nested inside the joined controller's lifetime. In
  // particular, worker exceptions finish the interval before leaving it.
  class Interval {
    AudioWorkers& team_;
   public:
    explicit Interval(AudioWorkers& team) noexcept : team_(team) {}
    Interval(const Interval&)=delete;
    ~Interval() {
      team_.finish();
      measuring.store(false);
    }
  };
  bool ready() const noexcept { return enabled_ && joined_.load(); }
  // Only the joined controller manages the interval. A missed policy or a
  // refused operation must be visible in the exported qualification flag.
  void begin(std::uint64_t absolute_end) noexcept {
#ifdef __APPLE__
    if (__builtin_available(macOS 11.0,*)) {
      if(!ready())return;
      auto now=mach_absolute_time();
      if(now>=absolute_end)return; // already a miss, no synthetic budget
      running_=os_workgroup_interval_start(wg_,now,absolute_end,nullptr)==0;
      if(!running_)joined_=false;
    }
#else
    (void)absolute_end;
#endif
  }
  void finish() noexcept {
#ifdef __APPLE__
    if (__builtin_available(macOS 11.0,*)) {
      if(running_ && os_workgroup_interval_finish(wg_,nullptr)!=0)joined_=false;
      running_=false;
    }
#endif
  }
};
} // namespace relay_fixture::voice
