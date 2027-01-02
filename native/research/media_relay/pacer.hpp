#pragma once
#include <RtpQueue.h>
#include <ScreamTx.h>
#include <ScreamRx.h>

#include <chrono>
#include <stdexcept>

// RES only. The scheduler owns the buffers. SCReAM sees one admitted
// datagram at a time and can delay it, never override a QUIC refusal.
namespace relay_fixture {
class Pacer {
  using Time = Clock::time_point;
  static constexpr uint32_t flow = 10;
  struct Head final : RtpQueueIface {
    int size{}, seq{};
    std::uint64_t ticket{};
    Time captured{};
    int clear() override { int n = size != 0; size = 0; return n; }
    int sizeOfNextRtp() override { return size; }
    int seqNrOfNextRtp() override { return size ? seq : -1; }
    int seqNrOfLastRtp() override { return seq; }
    int bytesInQueue() override { return size; }
    int sizeOfQueue() override { return size != 0; }
    float getDelay(float) override {
      return size ? std::max(0.f, std::chrono::duration<float>(Clock::now()-captured).count()) : 0;
    }
    int getSizeOfLastFrame() override { return size; }
  } head_;
  ScreamV2Tx tx_{0.7f, 0.8f, 0.06f, 10000};
  ScreamRx rx_{20, 1};
  int next_seq_{};
  Time origin_ = Clock::now();
  std::array<int, 64> admitted_{}; // one immutable ticket per frame in this trial
  uint32_t stamp() const { return stamp_for(Clock::now() - origin_); }
 public:
  static uint32_t stamp_for(Clock::duration elapsed) {
    using Units = std::chrono::duration<std::int64_t, std::ratio<1,65536>>;
    return static_cast<uint32_t>(std::chrono::duration_cast<Units>(elapsed).count());
  }
  Pacer() {
    tx_.enablePacketPacing(true);
    tx_.registerNewStream(&head_, flow, 1.f, 64000.f, 900000.f, 1800000.f, .1f, false, 0, false);
  }
  bool probe_budget(size_t bytes, uint32_t already_bps, Time deadline) {
    const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now());
    if (!bytes || bytes > 1250 || remaining.count() <= 0) return false;
    // Fit the encrypted parity packet into the remaining sender window.
    const double headroom = tx_.getTargetBitrate(stamp(), flow) - double(already_bps);
    return headroom * remaining.count() >= bytes * 8000000.0;
  }
  void discard(std::uint64_t id) {
    if (head_.size && head_.ticket==id) head_.clear();
  }
  bool ready(std::uint64_t id, int bytes, Time captured) {
    need(id < admitted_.size() && bytes > 0, "invalid pacing handle");
    const uint32_t now = stamp();
    // A refused grant remains queued in DRR. EDF can select a different
    // ticket without double-counting the displaced frame's source rate.
    if (head_.size && head_.ticket!=id) head_.clear();
    if (!head_.size) {
      head_.ticket = id;
      head_.seq = next_seq_;
      head_.size = bytes;
      head_.captured = captured;
    }
    if (!admitted_[id]) {
      admitted_[id]=bytes;
      tx_.newMediaFrame(now, flow, bytes, true);
    }
    need(admitted_[id] == bytes, "changed pacing size");
    uint32_t selected{};
    return tx_.isOkToTransmit(now, selected) == 0 && selected == flow && head_.size;
  }
  int sent(std::uint64_t id, Time handoff) {
    need(head_.size && head_.ticket==id, "wrong pacing grant");
    need(handoff >= head_.captured && handoff >= origin_, "invalid transmit time");
    const auto now = stamp_for(handoff - origin_);
    const int bytes = head_.size;
    const auto delay = std::chrono::duration<float>(handoff - head_.captured).count();
    head_.clear();
    // The reference flow observes wire order, even when EDF replaced a
    // candidate. A simulated post-handoff loss consumes a sequence too.
    need(head_.seq == next_seq_ && next_seq_ < 65536, "sequence mismatch");
    tx_.addTransmitted(now, flow, bytes, head_.seq, true, delay, head_.seq * 1800);
    return next_seq_++;
  }
  sealed::media::Bytes received(int seq, int bytes, Time arrival) {
    rx_.receive(stamp_for(arrival - origin_), nullptr, flow, bytes, seq, 0, true, seq * 1800);
    std::array<unsigned char, 2048> data{};
    int n = 0;
    if (!rx_.createStandardizedFeedback(stamp(), true, data.data(), n)) return {};
    need(n > 0 && n <= 1250, "feedback size");
    return {data.data(), data.data() + n};
  }
  void feedback(sealed::media::Bytes& wire) {
    tx_.incomingStandardizedFeedback(stamp(), wire.data(), static_cast<int>(wire.size()));
  }
};
}  // namespace relay_fixture
