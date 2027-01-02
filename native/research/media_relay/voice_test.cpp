// Socket-free, unpaced elapsed times. --matrix exercises a serial pipeline.
// --publishers compares one and two workers with verification outside timing.
#include "duplex.hpp"
#include "publisher.hpp"
#include "voice_pool.hpp"
#include "paced_voice.hpp"
#include <iostream>
#include <fstream>
#include <optional>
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

void paced_controls() {
  // Each direction uses independent random keys. Never encrypt twice under
  // the same (key,counter), even in this interoperability control.
  auto keys=sealed::crypto::random_secret(64);
  auto reverse=sealed::crypto::random_secret(64);
  AudioLane tx,rx,bad;
  Schedule schedule(0);
  tx.prepare(0,keys.view(),true);
  rx.prepare(0,reverse.view(),false);
  bad.prepare(0,reverse.view(),false);
  CallParticipant product_rx({1},{2},device(1),2), product_tx({1},{2},device(0),1);
  VoicePacket packet;
  for (std::size_t t=0;t<ticks;++t) {
    if(t%change==0) {
      product_rx.install_peer_epoch(1,device(0),epoch(t),keys.view().subspan(t/change*32,32));
      product_tx.install_local_epoch(epoch(t),reverse.view().subspan(t/change*32,32));
    }
    Bytes payload(t%2?1275:1,static_cast<Byte>(t));
    tx.seal(t,schedule,payload,packet);
    auto opened=product_rx.decrypt_audio_packet(packet.view());
    need(opened && opened->payload==payload,"paced transmit interoperability");
    auto out=product_tx.encrypt_audio_frame(payload,t*20);
    auto discard=[](View){ throw std::logic_error("unverified voice delivered"); };
    if(!t) {
      auto altered=out.wire;
      altered.back()^=1;
      refused([&]{bad.open(t,altered,discard);});
      refused([&]{bad.open(t,out.wire,discard);});
      refused([&]{rx.open(t,View{out.wire}.first(20),discard);});
    }
    bool delivered=false;
    rx.open(t,out.wire,[&](View plain){
      delivered=std::equal(plain.begin(),plain.end(),payload.begin(),payload.end());
    });
    need(delivered,"paced receive interoperability");
    refused([&]{rx.open(t,out.wire,discard);});
  }
}

void pool_controls() {
  auto task = [](std::size_t slot) {
    if (slot == 3) throw std::runtime_error("slot stopped");
  };
  refused([&] { SlotPool invalid(10, 9, task); });
  refused([&] { SlotPool invalid(2, 0, task); });
  SlotPool broken(4, 3, task);
  refused([&] { broken.round(); });
  refused([&] { broken.round(); });

  Mix mix;
  refused([&] { mix.render(0); });
  refused([&] { mix.render(5); });
  mix.streams[0].fill(1234);
  mix.render(1);
  need(mix.output == mix.streams[0], "single voice");
  mix.streams[1].fill(-32768);
  mix.streams[2].fill(32767);
  mix.streams[3].fill(-32767);
  mix.render(4);
  need(mix.output == Pcm{}, "energy ranking, tie or overflow");
  mix.streams[3].fill(-32768);
  mix.render(4);
  need(mix.output == mix.streams[1], "loud negative voices");
}

void pooled(Trial trial, unsigned run, bool active = false, std::ostream* trace = nullptr) {
  need(!active || (trial.fanout() == 4 && !trial.loss), "active trial needs four clean subscriptions");
  constexpr unsigned probe_every = 10;
  struct Slot {
    Speaker source;
    Listener sink;
    Mix mix;
    Bytes wire;
    std::unique_ptr<PacedSlot> paced;
    std::size_t expected = 0;
    Slot(Trial trial, std::size_t i) : source(i), sink(trial, i) {}
  };
  std::vector<Slot> slots;
  slots.reserve(trial.slots);
  for (std::size_t i = 0; i < trial.slots; ++i) slots.emplace_back(trial, i);
  auto keys = sealed::crypto::random_secret(64);
  if (active) {
    need(trial.slots==max_slots,"paced slot count");
    for (std::size_t i=0;i<slots.size();++i) {
      slots[i].paced=std::make_unique<PacedSlot>(i,keys.view());
#ifdef __APPLE__
      // 6 retains three delayed-decision states for the ARM NEON kernel.
      slots[i].source.encoder.configure_voice_encoder(6,true);
#else
      slots[i].source.encoder.configure_voice_encoder(5,true);
#endif
    }
    OPENSSL_cleanse(keys.writable().data(),keys.writable().size());
  }
  std::size_t tick = 0;
  bool sending = true;
  SlotPool pool(trial.slots, trial.workers, [&](std::size_t i) {
    auto& slot = slots[i];
    if (sending) {
      if (active) {
        auto& p=*slot.paced;
        auto& src=slot.source;
        auto opus=src.encoder.encode_into(src.tone,src.scratch);
        p.tx.seal(tick,p.schedule,opus,p.packet);
        check_header(decode_media_header(p.packet.view()),i,tick);
        return;
      }
      if (tick == 0 || tick == change) {
        auto material = keys.view().subspan(tick == 0 ? 0 : 32, 32);
        slot.source.call.install_local_epoch(epoch(tick), material);
        slot.sink.install(trial, epoch(tick), material);
      }
      slot.wire = slot.source.send(tick);
      check_header(decode_media_header(slot.wire), i, tick);
    } else {
      for (std::size_t j = 0; j < trial.fanout(); ++j) {
        auto s = (i + trial.slots - j - 1) % trial.slots;
        View packet = active ? slots[s].paced->packet.view() : trial.omit(tick, s, j) ? View{} : View{slots[s].wire};
        slot.expected += packet.size();
        // Authenticate every delivery, sample all four every 200 ms, keep
        // only the loudest two decoders between samples. Clean trial only.
        bool listen = !active || tick % probe_every == 0 || slot.mix.selected[j];
        if (active) {
          auto& stream=slot.sink.streams[j];
          need(stream.next==tick && trial.target(s,j)==i,"paced subscription mismatch");
          slot.paced->rx[j].open(tick,packet,[&](View opus){
            slot.sink.decode(stream,opus,&slot.mix.streams[j],listen);
          });
          ++stream.next;
          slot.sink.bytes+=packet.size();
        } else {
          slot.sink.accept(trial, tick, s, j, packet, &slot.mix.streams[j], listen);
        }
      }
      slot.mix.render(trial.fanout());
    }
  },active);
  struct Tick { std::int64_t wake, start, sent, end, cpu, tx_cpu, rx_cpu; unsigned long long alloc; };
  std::array<Tick, ticks> records{};
  std::optional<TickClock> timer;

  std::vector<double> times(ticks);
  std::size_t late = 0;
  if (active) timer.emplace(ticks,true);
  AudioWorkers::Member controller(pool.team(),0);
  for (; tick < ticks; ++tick) {
    AudioWorkers::Interval scope(pool.team());
    auto& row = records[tick];
    if (active) {
      row.wake = timer->next(tick);
      row.start = timer->elapsed();
      row.alloc = provider_calls.load();
      measuring.store(true);
      row.cpu = cpu_ns();
      pool.team().begin(timer->absolute_deadline(tick));
    }
    auto start = Clock::now();
    sending = true;
    pool.round();
    if (active) {
      row.sent = timer->elapsed();
      row.tx_cpu = pool.compute_ns();
    }
    sending = false;
    pool.round();
    times[tick] = elapsed_ms(start);
    if (active) {
      row.rx_cpu = pool.compute_ns();
      pool.team().finish();
      row.cpu = cpu_ns() - row.cpu;
      measuring.store(false);
      row.alloc = provider_calls.load()-row.alloc;
      row.end = timer->elapsed();
      times[tick] = (row.end-row.start)/1e6;
      if (row.end > static_cast<std::int64_t>(tick+1)*20000000) ++late;
    }
  }
  std::size_t decoded = 0, plc = 0, bytes = 0;
  for (const auto& slot : slots) {
    slot.sink.complete(trial, active ? 2 * (ticks - (ticks + probe_every - 1) / probe_every) : 0);
    need(slot.sink.bytes == slot.expected && slot.expected, "pool byte accounting");
    need(std::any_of(slot.mix.output.begin(), slot.mix.output.end(), [](int x) { return x; }),
         "silent final mix");
    decoded += slot.sink.decoded;
    plc += slot.sink.concealed;
    bytes += slot.sink.bytes;
  }
  if (trace) {
    need(active && decoded == 27500 && !plc, "deadline delivery accounting");
    for (std::size_t i = 0; i < ticks; ++i) {
      auto& r = records[i];
      *trace << run << ',' << i << ',' << trial.workers << ',' << timer->constrained() << ','
             << pool.team().ready() << ',' << r.wake << ',' << r.start << ','
             << r.sent << ',' << r.end << ',' << r.cpu << ','
             << r.tx_cpu << ',' << r.rx_cpu << ',' << r.alloc << '\n';
    }
    trace->flush();
    need(trace->good(), "deadline CSV write failed");
  }
  auto rotation = times[change];
  std::sort(times.begin(), times.end());
  std::cout << (active ? "active paced=1 late_ticks=" : "pool paced=0");
  if (active) std::cout << late << " suspended=" << slots.front().sink.suspended * trial.slots;
  std::cout << " join_error=" << pool.team().join_error() << " policy=" << pool.team().ready() << " clock_rt=" << (active && timer->constrained())
            << " provider_calls=" << provider_calls.load() << " slots=" << trial.slots << " loss_pct=" << (trial.loss ? 2 : 0)
            << " run=" << run << " workers=" << trial.workers << " ticks=" << ticks
            << " decoded=" << decoded << " plc=" << plc << " udp_equivalent_bytes=" << bytes
            << " work_p50_ms=" << percentile(times, 50) << " work_p90_ms=" << percentile(times, 90)
            << " work_p95_ms=" << percentile(times, 95) << " work_p99_ms=" << percentile(times, 99)
            << " work_max_ms=" << times.back() << " rotate_tick_ms=" << rotation
            << " ge_12ms=" << std::count_if(times.begin(), times.end(), [](auto d) { return d >= 12; })
            << " over_20ms=" << std::count_if(times.begin(), times.end(), [](auto d) { return d > 20; })
            << std::endl;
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
  bool pool = argc == 2 && std::string_view{argv[1]} == "--pool";
  bool repeat = argc == 2 && std::string_view{argv[1]} == "--pool-30";
  bool active = argc == 2 && std::string_view{argv[1]} == "--active";
  bool measure = argc == 3 && std::string_view{argv[1]} == "--deadline-30";
  if (measure || active || (argc==2 && std::string_view{argv[1]}=="--active-30"))
    need(observe_provider(),"OpenSSL allocation observation unavailable");
  std::ofstream csv;
  if (measure) {
    csv.open(argv[2]);
    csv << "run,tick,workers,constraint,qos,wake_ns,start_ns,send_done_ns,done_ns,process_cpu_ns,tx_cpu_ns,rx_cpu_ns,provider_allocs\n";
    need(csv.good(), "deadline CSV open failed");
  }
  bool active_repeat = measure || (argc == 2 && std::string_view{argv[1]} == "--active-30");
  need(argc == 1 || all || publishers || pool || repeat || active || active_repeat,
       "expected --matrix, --publishers, --pool[-30] --active[-30] or --deadline-30 CSV");
  pool_controls();
  paced_controls();
  if (pool || repeat || active || active_repeat) {
#ifdef __APPLE__
    std::optional<sealed::media_test::CallActivity> activity;
    if (active || active_repeat) activity.emplace();
#endif
    const auto workers = worker_count();
    for (unsigned run = 1; run <= (repeat || active_repeat ? 30U : 1U); ++run) {
      if (active || active_repeat) {
        pooled({50, false, workers}, run, true, measure ? &csv : nullptr);
        continue;
      }
      pooled({50, run % 2 == 0, workers}, run);
      pooled({50, run % 2 != 0, workers}, run);
    }
    return 0;
  }
  if (argc == 1) pooled({6, true, 3}, 1);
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
