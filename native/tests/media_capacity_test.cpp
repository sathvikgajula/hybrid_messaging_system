// Synthetic link experiment. Compares queue policies, NOT live network stacks.
// Same packet sizes, arrival order and time-varying bottleneck in all arms.
#include "sealed/media_call.hpp"
#include "link_scheduler_cases.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <deque>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <vector>

using namespace sealed::media_call;
namespace {
enum Flow { voice, video, bulk };
enum class Policy { fifo, split, adaptive };
constexpr int segment_ms = 4000;
constexpr std::array capacity_kbps{10000, 500, 250, 5000};
constexpr int duration_ms = segment_ms * capacity_kbps.size();
constexpr int video_deadline_ms = 250;

struct Datagram {
  Flow flow;
  int at, bytes;
  int frame = -1;
};
// A fourth arm with real wire lengths, virtual link time, and one pending
// bulk descriptor from a 4 GiB demand. A grant cannot preempt a packet whose
// bytes are being serialized. Byte shares use accepted grants, separately
// from the counts of whole packets that actually finished in each window.
class SharedReplay {
  using Packet=sealed::qos::LinkScheduler::Packet;
  using Traffic=sealed::qos::Traffic;
  using Time=sealed::qos::Time;
  sealed::qos::LinkScheduler queue_{{sealed::qos::Medium::local,1500,10000000,25,
                                      10000,sealed::qos::Power::external}};
  std::uint64_t total_=0,bulk_=0,ticket_=0;
  unsigned int voice_offered_=0,voice_finished_=0,video_expired_=0;
  bool bulk_ready_=false;
  int bits_=0;
  Packet active_{};
  std::array<std::uint64_t,4> bulk_completed_{};
  std::array<std::uint64_t,7> completed_{};
  static void check(bool ok) {
    if(!ok) throw std::runtime_error("shared DRR/EDF capacity trace");
  }
  void discard(Packet p) {
    check(p.traffic==Traffic::video);
    ++video_expired_;
  }
 public:
  void prepare(int ms) {
    using namespace std::chrono;
    if(ms>=duration_ms)return;
    const Time now=Time{}+milliseconds(ms);
    queue_.observe(capacity_kbps.at(ms/segment_ms)*1000);
    queue_.expire(now,[&](Packet p){discard(p);});
    if(ms%500==0)check(queue_.offer({Traffic::guardian,128,++ticket_},now));
    if(ms%250==0)check(queue_.offer({Traffic::text,160,++ticket_},now));
    if(ms%1000==0)check(queue_.offer({Traffic::mls,600,++ticket_},now));
    if(ms%1000==500)check(queue_.offer({Traffic::voice_note,200,++ticket_},now));
  }
  void offer(Datagram d) {
    if(d.flow==bulk)return;
    const auto now=Time{}+std::chrono::milliseconds(d.at);
    auto lane=d.flow==voice?Traffic::opus:Traffic::video;
    auto deadline=now+sealed::qos::video_send_budget;
    if(lane==Traffic::opus)++voice_offered_;
    if(!queue_.offer({lane,static_cast<std::uint32_t>(d.bytes),++ticket_,deadline},now))
      check(lane==Traffic::video);
  }
  void tick(int ms) {
    using namespace std::chrono;
    const auto now=Time{}+milliseconds(ms);
    const auto window=std::min(ms,duration_ms-1)/segment_ms;
    int budget=capacity_kbps.at(window);
    while(budget) {
      if(!bits_) {
        if(!bulk_ready_ && ms<duration_ms) {
          check(bulk_+1000<=(1ULL<<32));
          bulk_ready_=queue_.offer({Traffic::bulk,1000,++ticket_},now);
          check(bulk_ready_);
        }
        auto result=queue_.step(now,[&](Packet p) {
          active_=p;
          bits_=static_cast<int>(8*p.bytes);
          total_+=p.bytes;
          if(p.traffic==Traffic::bulk){bulk_+=p.bytes;bulk_ready_=false;}
          return true;
        },[&](Packet p){discard(p);});
        if(result!=sealed::qos::LinkScheduler::Result::sent) {
          check(ms>=duration_ms);
          break;
        }
        if(ms<duration_ms)check(bulk_*10>=total_);
      }
      const int sent=std::min(bits_,budget);
      bits_-=sent;
      budget-=sent;
      if(!bits_) {
        ++completed_.at(static_cast<std::size_t>(active_.traffic));
        if(active_.traffic==Traffic::bulk && ms<duration_ms)
          bulk_completed_.at(window)+=active_.bytes;
        if(active_.traffic==Traffic::opus) {
          check(now+milliseconds(1)<=active_.deadline);
          ++voice_finished_;
        }
      }
    }
  }
  void verify() const {
    check(voice_finished_==800 && voice_finished_==voice_offered_ && !bits_);
    for(auto n:completed_)check(n>0);
    for(auto n:bulk_completed_)check(n>0);
    check(video_expired_>0);
    std::cerr<<"shared-replay voice="<<voice_finished_<<" expired="<<video_expired_
             <<" granted="<<total_<<" bulk="<<bulk_<<" completed_by_window=";
    for(auto n:bulk_completed_)std::cerr<<n<<' ';
    std::cerr<<'\n';
  }
};

struct Result {
  int voices = 0, voice_missed = 0, fragments = 0, fragments_dropped = 0;
  int bulk_offered = 0, bulk_sent = 0;
  int bulk_completed = 0, bulk_last_ms = 0, bulk_gap_ms = 0;
  int video_expired = 0;
  std::vector<int> voice_ms;
  std::vector<int> video_outstanding;
};

class Link {
  const Policy policy_;
  std::array<std::deque<Datagram>, 3> queues_;
  std::array<int, 3> bytes_{};
  std::optional<Datagram> active_;
  int bits_left_ = 0, peak_ = 0;
  std::array<Result, capacity_kbps.size()> stats_;
  int last_bulk_ms_ = 0, longest_gap_ms_ = 0;
  int frame_at_ = -1, next_probe_ms_ = 0;
  bool paused_ = false;

  // Use local serialization feedback, never the capacity schedule. Above
  // half the frame budget pause video, probe after one budget and require
  // a faster completion to resume. No second frame waits behind the first.
  void video_finished(int finish, int delay) {
    if (delay > video_deadline_ms / 2) paused_ = true;
    if (delay <= video_deadline_ms / 3) paused_ = false;
    if (paused_) next_probe_ms_ = finish + video_deadline_ms;
  }

  int next_lane(int ms) {
    if (policy_ == Policy::adaptive) {
      auto& pictures = queues_[video];
      while (!pictures.empty() && ms - pictures.front().at >= video_deadline_ms) {
        const auto& fragment = pictures.front();
        auto& s = stats_[fragment.at / segment_ms];
        ++s.fragments_dropped;
        ++s.video_expired;
        bytes_[video] -= fragment.bytes;
        video_finished(ms, ms - fragment.at);
        pictures.pop_front();
      }
      // Voice always has first choice at packet boundaries. After three
      // voice ticks without bulk progress, serve one waiting bulk packet.
      if (queues_[voice].empty() && !queues_[bulk].empty() && ms - last_bulk_ms_ >= 60)
        return bulk;
    }
    int lane = 0;
    while (lane < 3 && queues_[lane].empty()) ++lane;
    return lane;
  }

 public:
  explicit Link(Policy policy) : policy_(policy) {}

  void offer(Datagram p) {
    auto& s = stats_[p.at / segment_ms];
    if (p.flow == voice) ++s.voices;
    if (p.flow == video) {
      ++s.fragments;
      if (p.frame >= static_cast<int>(s.video_outstanding.size()))
        s.video_outstanding.resize(p.frame + 1);
      ++s.video_outstanding.at(p.frame);
      // The fixture offers every fragment of one frame before tick(t).
      if (policy_ == Policy::adaptive && frame_at_ != p.at) {
        if (p.at < next_probe_ms_ || !queues_[video].empty() || (active_ && active_->flow == video)) {
          ++s.fragments_dropped;
          return;
        }
        frame_at_ = p.at;
      }
    }
    if (p.flow == bulk) s.bulk_offered += p.bytes;
    constexpr int caps[] = {4096, 28672, 32768};
    const bool split = policy_ != Policy::fifo;
    const int lane = split ? static_cast<int>(p.flow) : 0;
    if (bytes_[lane] + p.bytes > (split ? caps[lane] : 65536)) {
      if (policy_ == Policy::adaptive && p.flow == video)
        throw std::runtime_error("fixture video frame exceeds entire lane");
      if (p.flow == voice) ++s.voice_missed;
      if (p.flow == video) ++s.fragments_dropped;
      return;
    }
    queues_[lane].push_back(p);
    bytes_[lane] += p.bytes;
    peak_ = std::max(peak_, bytes_[0] + bytes_[1] + bytes_[2]);
  }

  void tick(int ms) {
    // Non-preemptible, work-conserving service. One time step is one millisecond.
    int budget = capacity_kbps[std::min(ms, duration_ms - 1) / segment_ms];
    while (budget > 0) {
      if (!active_) {
        const int lane = next_lane(ms);
        if (lane == 3) return;
        active_ = queues_[lane].front();
        queues_[lane].pop_front();
        bytes_[lane] -= active_->bytes;
        bits_left_ = active_->bytes * 8;
      }
      int work = std::min(bits_left_, budget);
      bits_left_ -= work;
      budget -= work;
      if (bits_left_) continue;
      auto& s = stats_[active_->at / segment_ms];
      int delay = ms + 1 - active_->at;
      if (active_->flow == voice) {
        s.voice_ms.push_back(delay);
        if (delay > 100) ++s.voice_missed;
      } else if (active_->flow == video) {
        if (delay <= video_deadline_ms) --s.video_outstanding.at(active_->frame);
        if (policy_ == Policy::adaptive && queues_[video].empty()) video_finished(ms + 1, delay);
      } else {
        s.bulk_sent += active_->bytes;
        // Record simulated completion segments separately from the arrival
        // cohort. The post-run drain never earns in-run service credit.
        longest_gap_ms_ = std::max(longest_gap_ms_, std::min(ms + 1, duration_ms) - last_bulk_ms_);
        if (ms < duration_ms) {
          auto& window = stats_[ms / segment_ms];
          window.bulk_completed += active_->bytes;
          const int local_ms = ms % segment_ms + 1;
          window.bulk_gap_ms = std::max(window.bulk_gap_ms, local_ms - window.bulk_last_ms);
          window.bulk_last_ms = local_ms;
        }
        last_bulk_ms_ = ms + 1;
      }
      active_.reset();
    }
  }

  const auto& windows() const { return stats_; }
  int bulk_gap() const { return std::max(longest_gap_ms_, duration_ms - last_bulk_ms_); }

  int report() {
    if (active_ || bytes_[0] || bytes_[1] || bytes_[2] || peak_ > 65536)
      throw std::runtime_error("link budget or drain");
    int misses = 0;
    for (std::size_t n = 0; n < stats_.size(); ++n) {
      auto& s = stats_[n];
      const int window_gap = std::max(s.bulk_gap_ms, segment_ms - s.bulk_last_ms);
      const auto timely = std::count(s.video_outstanding.begin(), s.video_outstanding.end(), 0);
      auto& v = s.voice_ms;
      std::sort(v.begin(), v.end());
      if (s.voices != 200 || s.video_outstanding.size() != 120 || v.empty() ||
          s.bulk_offered != segment_ms * 1000 || s.bulk_completed > capacity_kbps[n] * segment_ms / 8 + 1000)
        throw std::runtime_error("offered traffic accounting");
      auto pct = [&](int p) { return v.at((p * v.size() + 99) / 100 - 1); };
      misses += s.voice_missed;
      const char* name = policy_ == Policy::fifo ? "fifo" : policy_ == Policy::split ? "split" : "adaptive";
      std::cout << name << ',' << n << ',' << capacity_kbps[n]
                << ',' << s.voices << ',' << s.voices - v.size() << ',' << s.voice_missed
                << ',' << pct(50) << ',' << pct(95) << ',' << pct(99) << ',' << s.fragments
                << ',' << s.fragments_dropped << ','
                << timely << ',' << s.bulk_sent << ',' << s.bulk_offered << ',' << peak_
                << ',' << s.bulk_completed << ',' << window_gap << ',' << bulk_gap()
                << ',' << s.video_expired << '\n';
      if (policy_ == Policy::adaptive &&
          (s.voice_missed || !s.bulk_completed || bulk_gap() > 160 ||
           !timely || (n == 0 && timely != 120) || (n + 1 == stats_.size() && timely < 108)))
        throw std::runtime_error("adaptive trace lost voice, bulk progress or video recovery");
    }
    return misses;
  }
};

void check_boundaries() {
  Link link(Policy::adaptive);
  // Simulate a stalled sender. Expire both stale fragments, skip a frame
  // during cooldown, and restart at its end with a completed probe.
  link.offer({video, 0, 200, 0});
  link.offer({video, 0, 200, 0});
  link.tick(250);
  link.offer({video, 499, 200, 1});
  link.tick(499);
  link.offer({video, 500, 200, 2});
  link.tick(500);
  const auto& s = link.windows();
  if (s[0].fragments_dropped != 3 || s[0].video_expired != 2 ||
      s[0].video_outstanding != std::vector<int>{2, 1, 0})
    throw std::runtime_error("stale video or probe accounting");

  // A packet finishing at t=4000 counts in (0,4000]. A packet starting
  // at t=15999 and finishing in the drain counts only by arrival.
  link.offer({bulk, segment_ms - 1, 1000});
  link.tick(segment_ms - 1);
  link.offer({bulk, duration_ms - 1, 1000});
  link.tick(duration_ms - 1);
  link.tick(duration_ms);
  if (s[0].bulk_completed != 1000 || s[1].bulk_completed || s.back().bulk_completed ||
      s.back().bulk_sent != 1000 || link.bulk_gap() != duration_ms - segment_ms)
    throw std::runtime_error("bulk completion window or drain accounting");
}
}  // namespace

int main() try {
  if (!OpusCodec::available()) {
    std::cout << "SKIP Opus required for capacity replay\n";
    return 77;
  }
  check_boundaries();
  CallParticipant tx({1}, {2}, {3}, 1);
  auto secret = sealed::crypto::random_secret(32);
  tx.install_local_epoch(1, secret.view());
  OpusCodec enc(28000);
  std::uint32_t opus_wire_bytes = 0;
  Link fifo(Policy::fifo), split(Policy::split), adaptive(Policy::adaptive);
  SharedReplay shared;
  auto offer = [&](Datagram p) { shared.offer(p); fifo.offer(p); split.offer(p); adaptive.offer(p); };
  // IPv4/UDP accounting. Fixed 900 kbit/s video, synthetic 8 Mbit/s bulk.
  for (int t = 0; t < duration_ms + 1000; ++t) {
    shared.prepare(t);
    if (t < duration_ms) {
      if (t % 20 == 0) {
        std::array<std::int16_t, 960> pcm{};
        for (int i = 0; i < 960; ++i)
          pcm[i] = static_cast<std::int16_t>(6000 * std::sin((48 * t + i) * 0.0576));
        auto a = tx.encrypt_audio_frame(enc.encode_frame(pcm), t);
        opus_wire_bytes = static_cast<std::uint32_t>(a.wire.size()) + 28;
        offer({voice, t, static_cast<int>(a.wire.size()) + 28});
      }
      if ((t * 30) % 1000 < 30) {
        auto frames = tx.encrypt_video_frame(Bytes(3750, 1), t, false);
        if (t == 0) sealed::qos::tests::check_scheduler(
            opus_wire_bytes, static_cast<std::uint32_t>(frames.at(0).wire.size()) + 28);
        for (const auto& f : frames)
          offer({video, t, static_cast<int>(f.wire.size()) + 28, (t % segment_ms) * 30 / 1000});
      }
      offer({bulk, t, 1000});
    }
    shared.tick(t);
    fifo.tick(t);
    split.tick(t);
    adaptive.tick(t);
  }
  std::cout << "policy,segment,capacity_kbps,voice_sent,voice_drop,voice_drop_or_gt100ms,"
               "voice_p50_ms,voice_p95_ms,voice_p99_ms,video_fragments,video_fragments_drop,"
               "video_complete_le250ms_of120,bulk_delivered_bytes,bulk_offered_bytes,run_peak_queue_bytes,"
               "bulk_completed_in_segment_bytes,segment_bulk_max_gap_ms,run_bulk_max_gap_ms,video_expired_fragments\n";
  shared.verify();
  int baseline = fifo.report();
  int experiment = split.report();
  adaptive.report();
  if (!baseline || experiment >= baseline)
    throw std::runtime_error("priority did not improve this particular trace");
  if (split.windows()[1].bulk_completed || split.windows()[2].bulk_completed ||
      split.bulk_gap() < 2 * segment_ms)
    throw std::runtime_error("split control did not reproduce bulk starvation");
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
