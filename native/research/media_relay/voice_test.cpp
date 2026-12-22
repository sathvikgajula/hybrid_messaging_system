// Codec and routing checks with no sockets or devices. The optional larger
// run still uses virtual ticks and measures CPU work on a single thread.
#include "voice.hpp"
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
  need(argc == 1 || all, "expected optional --matrix");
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
