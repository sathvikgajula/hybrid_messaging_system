// Socket-free, unpaced elapsed times. --matrix exercises a serial pipeline.
// --publishers compares one and two workers with verification outside timing.
#include "duplex.hpp"
#include "publisher.hpp"
#include <iostream>
#include <string_view>

namespace {
using namespace relay_fixture;
using namespace relay_fixture::voice;

template <class F>
void refused(F test) {
  try {
    test();
  } catch (const std::runtime_error&) {
    return;
  }
  throw std::runtime_error("invalid voice trial accepted");
}

void controls() {
  Trial clean{6, false}, loss{6, true};
  auto key = sealed::crypto::random_secret(32);
  Speaker src(0);
  Listener rx(clean, 1);
  rx.install(clean, 1, key.view());
  src.call.install_local_epoch(1, key.view());
  auto first = src.send(0);
  auto bad = first;
  bad.back() ^= 1;
  refused([&] { rx.accept(clean, 0, 0, 0, {}); });
  refused([&] { rx.accept(clean, 0, 0, 0, bad); });
  refused([&] { rx.accept(clean, 0, 0, 1, first); });
  refused([&] { rx.accept(clean, 1, 0, 0, first); });
  rx.accept(clean, 0, 0, 0, first);
  refused([&] { rx.accept(clean, 0, 0, 0, first); });
  refused([&] { rx.accept(clean, 1, 0, 0, first); });
  refused([&] { rx.accept(loss, 1, 0, 0, src.send(1)); });
  refused([&] { rx.complete(clean); });
  auto fresh = sealed::crypto::random_secret(32);
  auto stale = src.send(2);
  rx.install(clean, 2, fresh.view());
  need(!rx.call.decrypt_audio_packet(stale), "old epoch accepted after change");
}

void failure_controls() {
  auto packet = [](std::size_t slot, std::size_t) { return Bytes{static_cast<Byte>(slot)}; };
  auto discard = [](const Bytes&) {};
  refused([&] { OrderedPublisher invalid(2, 3, packet); });
  for (unsigned workers : {1U, 2U}) {
    // A misordered request must not advance the state.
    OrderedPublisher order(5, workers, packet);
    refused([&] { order.publish(1, discard); });
    order.publish(0, discard);
    refused([&] { order.publish(0, discard); });

    for (std::size_t failure : {0, 4}) {
      OrderedPublisher broken(5, workers, [&](std::size_t slot, std::size_t tick) {
        if (slot == failure && tick == 1) throw std::runtime_error("encode stopped");
        return packet(slot, tick);
      });
      broken.publish(0, discard);
      std::size_t writes = 0;
      refused([&] { broken.publish(1, [&](const Bytes&) { ++writes; }); });
      need(writes == (failure == 0 ? 0 : (workers == 1 ? 4 : 2)), "partial helper batch sent");
      refused([&] { broken.publish(1, discard); });
      refused([&] { broken.publish(2, discard); });
    }
    OrderedPublisher writer(5, workers, packet);
    refused([&] {
      writer.publish(0, [](const Bytes&) { throw std::runtime_error("send stopped"); });
    });
    refused([&] { writer.publish(1, discard); });
  }
}

// Fresh secrets per arm. Compare authenticated compressed payloads, not
// ciphertext under duplicated key material. Keep verification outside timing.
void compare_publishers(std::size_t slots, bool parallel_first) {
  std::vector<Bytes> reference(ticks * slots);
  for (unsigned workers : {parallel_first ? 2U : 1U, parallel_first ? 1U : 2U}) {
    auto keys = sealed::crypto::random_secret(64);
    std::vector<Speaker> sources;
    sources.reserve(slots);
    CallParticipant observer({1}, {2}, device(slots), slots + 1);
    for (std::size_t s = 0; s < slots; ++s) {
      sources.emplace_back(s);
      sources.back().call.install_local_epoch(1, keys.view().first(32));
      observer.install_peer_epoch(s + 1, device(s), 1, keys.view().first(32));
    }
    const auto next_key = keys.view().last(32);
    OrderedPublisher publishers(slots, workers, [&](std::size_t s, std::size_t k) {
      if (k == change) sources[s].call.install_local_epoch(2, next_key);
      return sources[s].send(k);
    });
    std::vector<Bytes> batch(slots);
    std::vector<double> times;
    for (std::size_t k = 0; k < ticks; ++k) {
      if (k == change)
        for (std::size_t s = 0; s < slots; ++s)
          observer.install_peer_epoch(s + 1, device(s), 2, next_key);
      std::size_t writes = 0;
      const auto started = Clock::now();
      publishers.publish(k, [&](const Bytes& packet) { batch.at(writes++) = packet; });
      times.push_back(elapsed_ms(started));
      need(writes == slots, "incomplete publisher tick");
      for (std::size_t s = 0; s < slots; ++s) {
        auto packet = observer.decrypt_audio_packet(batch[s]);
        need(packet && !packet->payload.empty(), "publisher authentication");
        check_header(packet->header, s, k);
        need(parse_ciphertext(View{batch[s]}.subspan(kMediaHeaderBytes)).ctr == k % change,
             "publisher counter mismatch");
        auto& ref = reference[k * slots + s];
        if (ref.empty()) ref = packet->payload;
        else need(ref == packet->payload, "serial and parallel Opus bytes differ");
      }
    }
    auto first = times.front();
    std::sort(times.begin(), times.end());
    std::cout << "publishers slots=" << slots << " workers=" << workers
              << " packets=" << slots * ticks << " first_ms=" << first
              << " work_p95_ms=" << percentile(times, 95) << " max_ms=" << times.back()
              << " over_20ms=" << std::count_if(times.begin(), times.end(), [](auto t) { return t > 20; })
              << '\n';
  }
}

void duplex_controls() {
  // One bounded in-memory channel per direction. Each tick has one writer
  // and one reader. A timeout turns a missing send into a test failure.
  auto keys = sealed::crypto::random_secret(64);
  std::array<std::array<std::promise<Bytes>, ticks>, 2> channels;
  const auto origin = Clock::now() - period * static_cast<int>(ticks);
  auto peer = [&](std::size_t local) {
    std::size_t sent = 0, received = 0;
    auto result = voice::exchange(local, keys.view(), origin,
        [&](const Bytes& wire) { channels[local].at(sent++).set_value(wire); },
        [&] {
          auto packet = channels[1 - local].at(received++).get_future();
          need(packet.wait_for(std::chrono::seconds(3)) == std::future_status::ready,
               "socket-free duplex timeout");
          return packet.get();
        });
    need(sent == ticks && received == ticks && result.decoded == ticks &&
         result.rejected == ticks - change && result.opus_bytes > 0, "duplex coverage");
    return result;
  };
  auto first = std::async(std::launch::async, peer, 0);
  auto b = peer(1);
  auto a = first.get();
  need(a.sent_bytes == b.received_bytes && b.sent_bytes == a.received_bytes,
       "duplex delivery bytes");

  // Invalid setup must fail before either callback. A later packet error
  // would also throw runtime_error and must not satisfy this check.
  auto reject_config = [&](std::size_t slot, View material) {
    try {
      voice::exchange(slot, material, origin,
          [](const Bytes&) { throw std::logic_error("sent with invalid duplex setup"); },
          []() -> Bytes { throw std::logic_error("received with invalid duplex setup"); });
    } catch (const std::runtime_error& error) {
      need(std::string_view(error.what()) == "duplex configuration", "wrong duplex setup error");
      return;
    }
    throw std::runtime_error("invalid duplex setup accepted");
  };
  reject_config(2, keys.view());
  reject_config(0, keys.view().first(32));
  auto discard = [](const Bytes&) {};
  auto missing = [] { return Bytes{}; };
  auto fresh = sealed::crypto::random_secret(64);
  refused([&] { voice::exchange(0, fresh.view(), origin, discard, missing); });

  // A failed sender must propagate its own error even if RX also fails.
  auto other = sealed::crypto::random_secret(64);
  std::promise<void> failed;
  auto ready = failed.get_future();
  try {
    voice::exchange(1, other.view(), origin, [&](const Bytes&) {
      failed.set_value();
      throw std::runtime_error("duplex send failed");
    }, [&] {
      need(ready.wait_for(std::chrono::seconds(3)) == std::future_status::ready,
           "sender never ran");
      return Bytes{};
    });
  } catch (const std::runtime_error& error) {
    need(std::string_view(error.what()) == "duplex send failed", "lost duplex sender error");
    return;
  }
  throw std::runtime_error("duplex sender failure accepted");
}

void exercise(Trial t) {
  auto keys = sealed::crypto::random_secret(64);
  std::vector<Speaker> senders;
  std::vector<Listener> receivers;
  for (std::size_t i = 0; i < t.slots; ++i) {
    senders.emplace_back(i);
    receivers.emplace_back(t, i);
  }
  std::vector<double> cost;
  std::size_t expected_bytes = 0;
  for (std::size_t k = 0; k < ticks; ++k) {
    auto start = Clock::now();
    if (k == 0 || k == change) {
      auto secret = keys.view().subspan(k == 0 ? 0 : 32, 32);
      for (auto& s : senders) s.call.install_local_epoch(epoch(k), secret);
      for (auto& r : receivers) r.install(t, epoch(k), secret);
    }
    for (std::size_t s = 0; s < t.slots; ++s) {
      auto packet = senders[s].send(k);
      check_header(decode_media_header(packet), s, k);
      for (std::size_t j = 0; j < t.fanout(); ++j) {
        View sent = t.omit(k, s, j) ? View{} : View{packet};
        expected_bytes += sent.size();
        receivers[t.target(s, j)].accept(t, k, s, j, sent);
      }
    }
    cost.push_back(elapsed_ms(start));
  }
  std::size_t bytes = 0, decoded = 0, plc = 0;
  for (auto& r : receivers) {
    r.complete(t);
    bytes += r.bytes;
    decoded += r.decoded;
    plc += r.concealed;
  }
  need(bytes == expected_bytes && bytes > 0, "delivery byte mismatch");
  auto rotation = cost.at(change);
  std::sort(cost.begin(), cost.end());
  std::cout << "virtual slots=" << t.slots << " loss_pct=" << (t.loss ? 2 : 0)
            << " decoded=" << decoded << " plc=" << plc << " udp_equivalent_bytes=" << bytes
            << " work_p95_ms=" << percentile(cost, 95) << " rotate_tick_ms=" << rotation
            << " work_max_ms=" << cost.back()
            << " over_20ms=" << std::count_if(cost.begin(), cost.end(), [](auto d) { return d > 20; })
            << '\n';
}
}  // namespace

int main(int argc, char** argv) try {
  bool all = argc == 2 && std::string_view{argv[1]} == "--matrix";
  bool publishers = argc == 2 && std::string_view{argv[1]} == "--publishers";
  need(argc == 1 || all || publishers, "expected --matrix or --publishers");
  failure_controls();
  if (publishers) {
    compare_publishers(50, false);
    compare_publishers(50, true);
    return 0;
  }
  duplex_controls();
  compare_publishers(5, false);
  controls();
  for (std::size_t n : {2, 6, 25, 50}) {
    if (n > 6 && !all) continue;
    for (bool loss : {false, true}) exercise({n, loss});
  }
  return 0;
} catch (const std::exception& e) {
  std::cerr << "Opus verifier failed: " << e.what() << '\n';
  return 1;
}
