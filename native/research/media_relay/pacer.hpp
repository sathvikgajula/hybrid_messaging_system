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
    float queued{};
    int clear() override { int n = size != 0; size = 0; return n; }
    int sizeOfNextRtp() override { return size; }
    int seqNrOfNextRtp() override { return size ? seq : -1; }
    int seqNrOfLastRtp() override { return seq; }
    int bytesInQueue() override { return size; }
    int sizeOfQueue() override { return size != 0; }
    float getDelay(float now) override { return size ? std::max(0.f, now - queued) : 0; }
    int getSizeOfLastFrame() override { return size; }
  } head_;
  ScreamV2Tx tx_{0.7f, 0.8f, 0.06f, 10000};
  ScreamRx rx_{20, 1};
  Time origin_ = Clock::now();
  uint32_t stamp() const {
    return static_cast<uint32_t>(
        std::chrono::duration<double>(Clock::now() - origin_).count() * 65536);
  }
 public:
  Pacer() {
    tx_.enablePacketPacing(true);
    tx_.registerNewStream(&head_, flow, 1.f, 64000.f, 900000.f, 1800000.f, .1f, false, 0, false);
  }
  bool probe_budget(size_t bytes, uint32_t already_bps) {
    // A fixed 100 ms observation window. Never ask the encoder for padding.
    return tx_.getTargetBitrate(stamp(), flow) >= already_bps + bytes * 80;
  }
  bool ready(int id, int bytes, Time captured) {
    const uint32_t now = stamp();
    if (!head_.size) {
      head_.seq = id;
      head_.size = bytes;
      head_.queued = now / 65536.f - std::chrono::duration<float>(Clock::now() - captured).count();
      tx_.newMediaFrame(now, flow, bytes, true);
    }
    need(head_.size == bytes && head_.seq == id, "changed pacing head");
    uint32_t selected{};
    return tx_.isOkToTransmit(now, selected) == 0 && selected == flow;
  }
  void sent() {
    const auto now = stamp();
    const int bytes = head_.size;
    const auto delay = head_.getDelay(now / 65536.f);
    head_.clear();
    tx_.addTransmitted(now, flow, bytes, head_.seq, true, delay, head_.seq * 1800);
  }
  sealed::media::Bytes received(int seq, int bytes) {
    const auto now = stamp();
    rx_.receive(now, nullptr, flow, bytes, seq, 0, true, seq * 1800);
    std::array<unsigned char, 2048> data{};
    int n = 0;
    if (!rx_.createStandardizedFeedback(now, true, data.data(), n)) return {};
    need(n > 0 && n <= 1250, "feedback size");
    return {data.data(), data.data() + n};
  }
  void feedback(sealed::media::Bytes& wire) {
    tx_.incomingStandardizedFeedback(stamp(), wire.data(), static_cast<int>(wire.size()));
  }
};
}  // namespace relay_fixture
