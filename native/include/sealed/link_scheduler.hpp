#pragma once

#include "sealed/link_budget.hpp"

#include <algorithm>
#include <array>
#include <optional>

namespace sealed::qos {

// Single owner, one scheduler per physical bottleneck. Descriptors identify
// already bounded, opaque wire buffers. The producer owns storage and any
// durable retry state. A local send is never an authenticated receipt.
class LinkScheduler {
 public:
  struct Packet {
    Traffic traffic;
    std::uint32_t bytes;
    std::uint64_t ticket;
    Time deadline = Time::max();  // sender cutoff for live media, ordering hint otherwise
  };
  enum class Result { idle, blocked, sent };
  static constexpr std::size_t slots_per_class = 32;

  explicit LinkScheduler(Budget limits) noexcept
      : limits_(limits), mode_(limits.mode(limits.sustained_bps)) {}

  Mode mode() const noexcept { return mode_; }

  // Downgrade immediately. Require three consistent samples to restore a
  // higher mode. This only selects traffic, never transcodes or records audio.
  void observe(std::uint32_t measured_bps) noexcept {
    const auto target = limits_.mode(measured_bps);
    if (target <= mode_) {
      mode_ = target;
      confirmations_ = 0;
      return;
    }
    if (target != candidate_) {
      candidate_ = target;
      confirmations_ = 0;
    }
    if (++confirmations_ == 3) {
      mode_ = target;
      confirmations_ = 0;
    }
  }

  // False leaves ownership with the caller, including on backpressure.
  bool offer(Packet p, Time now) noexcept {
    if (!p.bytes || p.bytes > limits_.mtu || !limits_.allows(p.traffic, mode_)) return false;
    if (live(p.traffic) && (p.deadline <= now || p.deadline == Time::max())) return false;
    auto& q = queues_[index(p.traffic)];
    if (q.count == q.packets.size()) return false;
    // Stable EDF within a service class. Equal deadlines preserve fragment order.
    auto pos = q.count++;
    while (pos && q.packets[pos-1].deadline > p.deadline) {
      q.packets[pos] = q.packets[pos-1];
      --pos;
    }
    q.packets[pos] = p;
    return true;
  }

  // Run even while the socket is blocked, including before admission.
  // Release each abandoned buffer exactly once, without advancing DRR.
  template<class Discard>
  void expire(Time now, Discard&& discard) {
    for (auto t : {Traffic::opus, Traffic::video}) {
      auto& q = queues_[index(t)];
      while (q.count && (q.front().deadline <= now || !limits_.allows(t, mode_))) {
        discard(q.front());
        q.pop();
      }
    }
  }

  // Transport refusal blocks the physical path. An independently paced
  // media class can yield to other work without accumulating service debt.
  // Callbacks must neither throw nor reenter the scheduler.
  template<class TrySend, class Discard>
  Result step(Time now, TrySend&& send, Discard&& discard) {
    return step(now, send, discard, [](const Packet&){ return true; });
  }
  template<class TrySend, class Discard, class Eligible>
  Result step(Time now, TrySend&& send, Discard&& discard, Eligible&& media_ready) {
    expire(now, discard);
    if (mode_ == Mode::offline) return Result::idle;
    const auto other = next_nonbulk(media_ready);
    auto& bulk = queues_[bulk_index];
    if (!bulk.count) {
      credit_ = 0;
      if (!other) return Result::idle;
    }
    // Hierarchical byte reservation. While continuously backlogged,
    // 9*bulk_bytes - other_bytes >= 0 after EVERY accepted packet. Never
    // bank more than one packet's rounding surplus plus the blocked packet.
    if (bulk.count && (!other || credit_ < other->bytes)) {
      if (!send(bulk.front())) return Result::blocked;
      credit_ = other ? credit_ + 9 * bulk.front().bytes : 0;
      bulk.pop();
    } else {
      if (!send(*other)) return Result::blocked;
      if (bulk.count) credit_ -= other->bytes;
      auto& q = queues_[cursor_];
      q.deficit -= other->bytes;
      q.pop();
    }
    return Result::sent;
  }

 private:
  static constexpr std::size_t index(Traffic t) noexcept { return static_cast<std::size_t>(t); }
  static constexpr auto bulk_index = static_cast<std::size_t>(Traffic::bulk);
  static constexpr bool live(Traffic t) noexcept {
    return t == Traffic::opus || t == Traffic::video;
  }
  struct Lane {
    std::array<Packet, slots_per_class> packets{};
    std::size_t count = 0;
    std::uint32_t deficit = 0;
    bool funded = false;
    const Packet& front() const noexcept { return packets[0]; }
    void pop() noexcept {
      std::move(packets.begin()+1, packets.begin()+count, packets.begin());
      if (!--count) { deficit = 0; funded = false; }
    }
  };

  // Weighted deficit round robin in bytes. At most four full rounds to
  // fund any MTU. An empty or suspended queue accrues no service credit.
  template<class Eligible>
  std::optional<Packet> next_nonbulk(Eligible& media_ready) {
    std::array<bool, bulk_index> paused{};
    constexpr std::array<unsigned, bulk_index> weight{4, 4, 3, 2, 1, 1};
    const auto quantum = (limits_.mtu + 3) / 4;
    for (std::size_t visit = 0; visit < 5 * bulk_index; ++visit) {
      auto& q = queues_[cursor_];
      const auto traffic = static_cast<Traffic>(cursor_);
      if (q.count && live(traffic) && !paused[cursor_])
        paused[cursor_] = !media_ready(q.front());
      if (!q.count || !limits_.allows(traffic, mode_)) {
        q.deficit = 0;
        q.funded = false;
      } else if (!paused[cursor_]) {
        // A shared pacer can pause both lanes between every grant. Freeze
        // existing credit during a pause, including any partially used turn.
        if (!q.funded) q.deficit += quantum * weight[cursor_];
        q.funded = q.front().bytes <= q.deficit;
        if (q.funded) return q.front();
      }
      cursor_ = (cursor_ + 1) % bulk_index;
    }
    return {};
  }

  const Budget limits_;
  Mode mode_, candidate_ = Mode::offline;
  unsigned confirmations_ = 0;
  std::array<Lane, bulk_index + 1> queues_{};
  std::size_t cursor_ = 0;
  std::uint32_t credit_ = 0;
};

}  // namespace sealed::qos
