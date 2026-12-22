#pragma once

#include "voice.hpp"

#include <atomic>
#include <future>
#include <thread>

namespace relay_fixture::voice {

// Separate endpoint processes in the namespace test. One sender and one
// receiver per endpoint. Only the immutable schedule and test keys are shared.
struct DuplexResult {
  std::array<double, ticks> sent{}, received{};
  std::size_t sent_bytes = 0, opus_bytes = 0, received_bytes = 0, decoded = 0, rejected = 0;
};

template <class Send, class Receive>
DuplexResult exchange(std::size_t local, View keys, Clock::time_point origin,
                      Send send, Receive receive) {
  need(local < 2 && keys.size() == 64, "duplex configuration");
  constexpr Trial trial{2, false};
  const auto remote = 1 - local;
  Speaker speaker(local);
  Listener listener(trial, local);
  speaker.call.install_local_epoch(1, keys.first(32));
  listener.install(trial, 1, keys.first(32));
  CallParticipant prior({1}, {2}, device(local), local + 1);
  prior.install_peer_epoch(remote + 1, device(remote), 1, keys.first(32));

  DuplexResult result;
  std::atomic<bool> stop{false};
  auto due = [origin](std::size_t k) { return origin + period * static_cast<int>(k); };
  // No receive barrier on transmission. The async future joins before the
  // referenced codec, result, socket callbacks or key view can be destroyed.
  auto tx = std::async(std::launch::async, [&] {
    for (std::size_t k = 0; k < ticks; ++k) {
      const auto release = due(k);
      std::this_thread::sleep_until(release);
      if (stop.load()) return;
      if (k == change) speaker.call.install_local_epoch(2, keys.last(32));
      const auto wire = speaker.send(k);
      send(wire);
      result.sent[k] = elapsed_ms(release);
      result.sent_bytes += wire.size();
    }
  });
  try {
    for (std::size_t k = 0; k < ticks; ++k) {
      const auto release = due(k);
      std::this_thread::sleep_until(release);
      if (k == change) listener.install(trial, 2, keys.last(32));
      const auto wire = receive();
      listener.accept(trial, k, remote, 0, wire);
      result.received[k] = elapsed_ms(release);
      // Count the stale context separately, outside this tick's decode time.
      const bool accepted = prior.decrypt_audio_packet(wire).has_value();
      need(accepted == (k < change), "unexpected duplex first-epoch result");
      if (!accepted) ++result.rejected;
    }
  } catch (...) {
    stop.store(true);
    // Surface a local publisher error even if the receive side timed out.
    tx.get();
    throw;
  }
  tx.get();
  listener.complete(trial);
  result.opus_bytes = speaker.encoded_bytes;
  result.received_bytes = listener.bytes;
  result.decoded = listener.decoded;
  return result;
}

}  // namespace relay_fixture::voice
