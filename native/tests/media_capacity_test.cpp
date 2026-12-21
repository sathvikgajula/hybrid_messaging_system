// Synthetic link experiment. Compares queue policies, NOT live network stacks.
// Same packet sizes, arrival order and time-varying bottleneck in both arms.
#include "sealed/media_call.hpp"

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
constexpr int segment_ms = 4000;
constexpr std::array capacity_kbps{10000, 500, 250, 5000};
constexpr int duration_ms = segment_ms * capacity_kbps.size();

struct Datagram {
  Flow flow;
  int at, bytes;
  int frame = -1;
};
struct Result {
  int voices = 0, voice_missed = 0, fragments = 0, fragments_dropped = 0;
  int bulk_offered = 0, bulk_sent = 0;
  std::vector<int> voice_ms;
  std::vector<int> video_outstanding;
};

class Link {
  const bool priority_;
  std::array<std::deque<Datagram>, 3> queues_;
  std::array<int, 3> bytes_{};
  std::optional<Datagram> active_;
  int bits_left_ = 0, peak_ = 0;
  std::array<Result, capacity_kbps.size()> stats_;

 public:
  explicit Link(bool priority) : priority_(priority) {}

  void offer(Datagram p) {
    auto& s = stats_[p.at / segment_ms];
    if (p.flow == voice) ++s.voices;
    if (p.flow == video) {
      ++s.fragments;
      if (p.frame >= static_cast<int>(s.video_outstanding.size()))
        s.video_outstanding.resize(p.frame + 1);
      ++s.video_outstanding.at(p.frame);
    }
    if (p.flow == bulk) s.bulk_offered += p.bytes;
    constexpr int caps[] = {4096, 28672, 32768};
    const int lane = priority_ ? static_cast<int>(p.flow) : 0;
    if (bytes_[lane] + p.bytes > (priority_ ? caps[lane] : 65536)) {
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
        int lane = 0;
        while (lane < 3 && queues_[lane].empty()) ++lane;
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
        if (delay <= 250) --s.video_outstanding.at(active_->frame);
      } else {
        s.bulk_sent += active_->bytes;
      }
      active_.reset();
    }
  }

  int report() {
    if (active_ || bytes_[0] || bytes_[1] || bytes_[2] || peak_ > 65536)
      throw std::runtime_error("link budget or drain");
    int misses = 0;
    for (std::size_t n = 0; n < stats_.size(); ++n) {
      auto& s = stats_[n];
      auto& v = s.voice_ms;
      std::sort(v.begin(), v.end());
      if (s.voices != 200 || s.video_outstanding.size() != 120 || v.empty())
        throw std::runtime_error("offered traffic accounting");
      auto pct = [&](int p) { return v.at((p * v.size() + 99) / 100 - 1); };
      misses += s.voice_missed;
      std::cout << (priority_ ? "split" : "fifo") << ',' << n << ',' << capacity_kbps[n]
                << ',' << s.voices << ',' << s.voices - v.size() << ',' << s.voice_missed
                << ',' << pct(50) << ',' << pct(95) << ',' << pct(99) << ',' << s.fragments
                << ',' << s.fragments_dropped << ','
                << std::count(s.video_outstanding.begin(), s.video_outstanding.end(), 0)
                << ',' << s.bulk_sent << ',' << s.bulk_offered << ',' << peak_ << '\n';
    }
    return misses;
  }
};
}  // namespace

int main() try {
  if (!OpusCodec::available()) {
    std::cout << "SKIP Opus required for capacity replay\n";
    return 77;
  }
  CallParticipant tx({1}, {2}, {3}, 1);
  auto secret = sealed::crypto::random_secret(32);
  tx.install_local_epoch(1, secret.view());
  OpusCodec enc(28000);
  Link fifo(false), split(true);
  auto offer = [&](Datagram p) { fifo.offer(p); split.offer(p); };
  // IPv4/UDP accounting. Fixed 900 kbit/s video, synthetic 8 Mbit/s bulk.
  for (int t = 0; t < duration_ms + 1000; ++t) {
    if (t < duration_ms) {
      if (t % 20 == 0) {
        std::array<std::int16_t, 960> pcm{};
        for (int i = 0; i < 960; ++i)
          pcm[i] = static_cast<std::int16_t>(6000 * std::sin((48 * t + i) * 0.0576));
        auto a = tx.encrypt_audio_frame(enc.encode_frame(pcm), t);
        offer({voice, t, static_cast<int>(a.wire.size()) + 28});
      }
      if ((t * 30) % 1000 < 30) {
        auto frames = tx.encrypt_video_frame(Bytes(3750, 1), t, false);
        for (const auto& f : frames)
          offer({video, t, static_cast<int>(f.wire.size()) + 28, (t % segment_ms) * 30 / 1000});
      }
      offer({bulk, t, 1000});
    }
    fifo.tick(t);
    split.tick(t);
  }
  std::cout << "policy,segment,capacity_kbps,voice_sent,voice_drop,voice_drop_or_gt100ms,"
               "voice_p50_ms,voice_p95_ms,voice_p99_ms,video_fragments,video_fragments_drop,"
               "video_complete_le250ms_of120,bulk_delivered_bytes,bulk_offered_bytes,run_peak_queue_bytes\n";
  int baseline = fifo.report();
  int experiment = split.report();
  if (!baseline || experiment >= baseline)
    throw std::runtime_error("priority did not improve this particular trace");
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
