// Linux-only integration fixture. Run via deploy/controlled/media_relay_netns.sh.
// Fixed private veth addresses, no DNS, persistent state or product connection.
#include "duplex.hpp"
#include "publisher.hpp"
#include <thread>

#include <arpa/inet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <string_view>
#include <utility>

namespace {
using namespace relay_fixture;
constexpr std::array<std::size_t, 4> sizes{2, 6, 25, 50};
constexpr Port source_port = 30000, relay_port = 31000, sink_port = 32000;
constexpr char source[] = "10.213.40.2", upstream[] = "10.213.40.1";
constexpr char sink[] = "10.213.41.2", downstream[] = "10.213.41.1";
constexpr int key_pipe = 3;
constexpr std::array<Byte, 1> end_marker{0xff};

sockaddr_in address(const char* ip, Port port) {
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  need(::inet_pton(AF_INET, ip, &addr.sin_addr) == 1, "fixture address");
  return addr;
}

struct Datagram {
  int fd;
  Datagram(const char* ip, Port port) : fd(::socket(AF_INET, SOCK_DGRAM, 0)) {
    auto addr = address(ip, port);
    need(fd >= 0 && ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0,
         "namespace socket bind");
  }
  Datagram(const Datagram&) = delete;
  Datagram& operator=(const Datagram&) = delete;
  Datagram(Datagram&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
  ~Datagram() { if (fd >= 0) ::close(fd); }

  void send(const char* ip, Port port, View payload) const {
    auto dest = address(ip, port);
    need(::sendto(fd, payload.data(), payload.size(), 0,
                  reinterpret_cast<sockaddr*>(&dest), sizeof(dest)) ==
             static_cast<ssize_t>(payload.size()), "namespace send");
  }

  Bytes receive(const char* ip, Port port, Port* observed = nullptr) const {
    pollfd poll_fd{fd, POLLIN, 0};
    need(::poll(&poll_fd, 1, 3000) == 1 && (poll_fd.revents & POLLIN), "namespace receive timeout");
    const auto expected = address(ip, port);
    sockaddr_in from{};
    socklen_t len = sizeof(from);
    std::array<Byte, 2049> buf{};
    const auto n = ::recvfrom(fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &len);
    need(n > 0 && n < static_cast<ssize_t>(buf.size()) && from.sin_family == AF_INET &&
             expected.sin_addr.s_addr == from.sin_addr.s_addr && expected.sin_port == from.sin_port,
         "unexpected namespace source or datagram length");
    if (observed) *observed = ntohs(from.sin_port);
    return Bytes(buf.begin(), buf.begin() + n);
  }
};

// Separate, open-loop Opus trial. A receiver readiness byte starts each
// run. There is no per-tick acknowledgement or receiver backpressure.
using voice::Trial;
constexpr std::array<Byte, 1> ready{0x81};

std::ostream& report(const char* role, Trial t, const char* kind = "voice") {
  return std::cout << std::fixed << std::setprecision(6) << kind << ' ' << role
                   << " slots=" << t.slots << " loss_pct=" << (t.loss ? 2 : 0)
                   << " workers=" << t.workers << " pair=" << t.pair;
}

void trace_ms(Trial t, const char* role, const std::vector<double>& trace) {
  report(role, t, "voice_trace") << " ms";
  for (double ms : trace) std::cout << ' ' << ms;
  std::cout << std::endl;
}

struct Timing {
  std::vector<double> ms;
  Timing() { ms.reserve(voice::ticks); }
  void record(Clock::time_point due) {
    const double cost = elapsed_ms(due);
    need(cost >= 0, "voice clock mismatch");
    ms.push_back(cost);
  }
  void finish(Trial t, const char* role) {
    need(ms.size() == voice::ticks, "incomplete timing");
    std::cout << " rotate_ms=" << ms.at(voice::change) << " elapsed_ms="
              << (ms.size() - 1) * voice::period.count() + ms.back();
    const auto trace = ms;
    std::sort(ms.begin(), ms.end());
    std::cout << " p50_ms=" << percentile(ms, 50) << " p95_ms=" << percentile(ms, 95)
              << " max_ms=" << ms.back() << " late_ticks="
              << std::count_if(ms.begin(), ms.end(), [](double d) { return d > voice::period.count(); })
              << std::endl;
    trace_ms(t, role, trace);
  }
};

void route_voice(Trial t, Datagram& incoming, Datagram& outgoing) {
  need(outgoing.receive(sink, sink_port) == Bytes{ready[0]}, "Opus readiness");
  incoming.send(source, source_port, ready);
  std::size_t ingress = 0, egress = 0, copies = 0, dropped = 0, dropped_bytes = 0;
  for (std::size_t k = 0; k < voice::ticks; ++k) {
    for (std::size_t s = 0; s < t.slots; ++s) {
      auto pkt = incoming.receive(source, source_port);
      // The relay sees clear routing metadata. Only endpoints authenticate it.
      voice::check_header(sealed::media_call::decode_media_header(pkt), s, k);
      ingress += pkt.size();
      for (std::size_t j = 0; j < t.fanout(); ++j) {
        if (t.omit(k, s, j)) {
          ++dropped;
          dropped_bytes += pkt.size();
          continue;
        }
        outgoing.send(sink, static_cast<Port>(sink_port + t.target(s, j)), pkt);
        egress += pkt.size();
        ++copies;
      }
    }
  }
  for (std::size_t r = 0; r < voice::max_slots; ++r)
    outgoing.send(sink, static_cast<Port>(sink_port + r), end_marker);
  report("relay", t) << " udp_in_bytes=" << ingress << " udp_out_bytes=" << egress
                     << " copies=" << copies << " dropped=" << dropped
                     << " dropped_bytes=" << dropped_bytes << std::endl;
}

void send_voice(Trial t, Datagram& driver) {
  auto keys = sealed::crypto::random_secret(64);
  std::vector<voice::Speaker> senders;
  senders.reserve(t.slots);
  for (std::size_t i = 0; i < t.slots; ++i) {
    senders.emplace_back(i);
    senders.back().call.install_local_epoch(1, keys.view().first(32));
  }
  const auto next_key = keys.view().last(32);
  voice::OrderedPublisher publisher(t.slots, t.workers, [&](std::size_t slot, std::size_t tick) {
    auto& speaker = senders[slot];
    if (tick == voice::change) speaker.call.install_local_epoch(2, next_key);
    return speaker.send(tick);
  });
  need(::write(key_pipe, keys.view().data(), 64) == 64, "Opus key write");
  need(driver.receive(upstream, relay_port) == Bytes{ready[0]}, "Opus receiver not ready");

  // These Linux processes run the same executable on one monotonic clock.
  // The pipe shares a test start time before any measured packets are sent.
  auto start = Clock::now() + std::chrono::milliseconds(50);
  const auto origin = start.time_since_epoch().count();
  need(::write(key_pipe, &origin, sizeof(origin)) == sizeof(origin), "schedule write");
  std::size_t sent = 0, opus_bytes = 0;
  Timing timing, dispatch;
  for (std::size_t k = 0; k < voice::ticks; ++k) {
    const auto due = start + voice::period * static_cast<int>(k);
    std::this_thread::sleep_until(due);
    dispatch.record(due);
    publisher.publish(k, [&](const Bytes& pkt) {
      driver.send(upstream, relay_port, pkt);
      sent += pkt.size();
    });
    timing.record(due);
  }
  for (const auto& s : senders) opus_bytes += s.encoded_bytes;
  trace_ms(t, "dispatch", dispatch.ms);
  const auto late_wakes = std::count_if(dispatch.ms.begin(), dispatch.ms.end(),
                                        [](double ms) { return ms > voice::period.count(); });
  report("sender", t) << " frames=" << t.slots * voice::ticks << " udp_bytes=" << sent
                      << " opus_bytes=" << opus_bytes << " late_wakes=" << late_wakes;
  timing.finish(t, "sender");
}

void receive_voice(Trial t, std::vector<Datagram>& sockets) {
  Secret keys(64);
  need(::read(key_pipe, keys.writable().data(), 64) == 64, "Opus key read");
  std::vector<voice::Listener> receivers;
  receivers.reserve(t.slots);
  for (std::size_t i = 0; i < t.slots; ++i) {
    receivers.emplace_back(t, i);
    receivers.back().install(t, 1, keys.view().first(32));
  }
  sockets.front().send(downstream, relay_port, ready);
  Clock::duration::rep origin{};
  need(::read(key_pipe, &origin, sizeof(origin)) == sizeof(origin), "schedule read");
  const Clock::time_point start{Clock::duration{origin}};
  Timing timing;
  for (std::size_t k = 0; k < voice::ticks; ++k) {
    const auto due = start + voice::period * static_cast<int>(k);
    // A planned omission can put PLC first, before any blocking read.
    std::this_thread::sleep_until(due);
    if (k == voice::change) {
      for (auto& r : receivers) r.install(t, 2, keys.view().last(32));
    }
    for (std::size_t s = 0; s < t.slots; ++s) {
      for (std::size_t j = 0; j < t.fanout(); ++j) {
        auto r = t.target(s, j);
        Bytes pkt;
        if (!t.omit(k, s, j)) pkt = sockets[r].receive(downstream, relay_port);
        receivers[r].accept(t, k, s, j, pkt);
      }
    }
    timing.record(due);
  }
  for (const auto& socket : sockets)
    need(socket.receive(downstream, relay_port) == Bytes{end_marker[0]}, "extra Opus delivery");
  std::size_t decoded = 0, plc = 0, received = 0;
  for (const auto& r : receivers) {
    r.complete(t);
    decoded += r.decoded;
    plc += r.concealed;
    received += r.bytes;
  }
  report("receiver", t) << " decoded=" << decoded << " plc=" << plc << " udp_bytes=" << received;
  timing.finish(t, "receiver");
}

// On both links, readiness and the final marker are fixture controls only.
// The relay has no access to FD 3. It routes by interface and visible header.
constexpr std::array<Byte, 1> duplex_ready{0x82};

void route_duplex(Datagram& a, Datagram& b) {
  need(b.receive(sink, sink_port) == Bytes{duplex_ready[0]}, "duplex receiver readiness");
  a.send(source, source_port, duplex_ready);
  const std::array<Datagram*, 2> links{&a, &b};
  const std::array<const char*, 2> hosts{source, sink};
  const std::array<Port, 2> ports{source_port, sink_port};
  std::array<std::size_t, 2> next{}, bytes{};
  std::array<pollfd, 2> fds{{{a.fd, POLLIN, 0}, {b.fd, POLLIN, 0}}};
  while (fds[0].fd >= 0 || fds[1].fd >= 0) {
    need(::poll(fds.data(), fds.size(), 3000) > 0, "duplex relay timeout");
    for (std::size_t i = 0; i < links.size(); ++i) {
      if (!fds[i].revents) continue;
      need(fds[i].revents == POLLIN, "duplex input failed");
      const auto wire = links[i]->receive(hosts[i], ports[i]);
      const auto other = 1 - i;
      if (next[i] == voice::ticks) {
        need(wire == Bytes{end_marker[0]}, "duplex sender tail");
        links[other]->send(hosts[other], ports[other], end_marker);
        fds[i].fd = -1;
        continue;
      }
      voice::check_header(sealed::media_call::decode_media_header(wire), i, next[i]);
      links[other]->send(hosts[other], ports[other], wire);
      ++next[i];
      bytes[i] += wire.size();
    }
  }
  for (std::size_t i = 0; i < links.size(); ++i)
    std::cout << "duplex relay from=" << i + 1 << " packets=" << next[i]
              << " udp_bytes=" << bytes[i] << std::endl;
}

void duplex(bool first, Datagram& socket) {
  Secret keys(64);
  const auto* relay_ip = first ? upstream : downstream;
  Clock::duration::rep origin{};
  if (first) {
    keys = sealed::crypto::random_secret(64);
    need(::write(key_pipe, keys.view().data(), 64) == 64, "duplex keys");
    need(socket.receive(relay_ip, relay_port) == Bytes{duplex_ready[0]}, "duplex readiness");
    origin = (Clock::now() + std::chrono::milliseconds(100)).time_since_epoch().count();
    need(::write(key_pipe, &origin, sizeof(origin)) == sizeof(origin), "duplex origin");
  } else {
    need(::read(key_pipe, keys.writable().data(), 64) == 64, "duplex keys");
    socket.send(relay_ip, relay_port, duplex_ready);
    need(::read(key_pipe, &origin, sizeof(origin)) == sizeof(origin), "duplex origin");
  }
  const std::size_t slot = first ? 0 : 1;
  const auto result = voice::exchange(slot, keys.view(), Clock::time_point{Clock::duration{origin}},
      [&](View wire) { socket.send(relay_ip, relay_port, wire); },
      [&] { return socket.receive(relay_ip, relay_port); });
  socket.send(relay_ip, relay_port, end_marker);
  need(socket.receive(relay_ip, relay_port) == Bytes{end_marker[0]}, "duplex receiver tail");
  std::cout << std::fixed << std::setprecision(6)
            << "duplex sender from=" << slot + 1 << " packets=" << result.sent.size()
            << " udp_bytes=" << result.sent_bytes << " opus_bytes=" << result.opus_bytes << " ms";
  for (double d : result.sent) std::cout << ' ' << d;
  std::cout << std::endl << "duplex receiver from=" << 2 - slot << " packets=" << result.decoded
            << " udp_bytes=" << result.received_bytes << " first_only_rejected=" << result.rejected
            << " ms";
  for (double d : result.received) std::cout << ' ' << d;
  std::cout << std::endl;
}

// Barrier bytes only coordinate the synthetic test. No call signaling or
// authenticated delivery receipt is inferred from these one-byte responses.
void relay() {
  Datagram incoming(upstream, relay_port), outgoing(downstream, relay_port);
  std::cout << "relay-ready" << std::endl;
  for (auto n : sizes) {
    std::size_t ingress = 0, egress = 0, copies = 0;
    auto barrier = [&](Byte wanted) {
      const auto reply = outgoing.receive(sink, sink_port);
      need(reply == Bytes{wanted}, "receiver barrier");
      incoming.send(source, source_port, reply);
    };
    barrier(0);
    for (std::size_t f = 0; f < frames; ++f) {
      const auto pkt = incoming.receive(source, source_port);
      need(pkt.size() > 1 && pkt.front() == media, "invalid media envelope");
      ingress += pkt.size();
      for (std::size_t r = 0; r < n - 1; ++r) {
        outgoing.send(sink, static_cast<Port>(sink_port + r), pkt);
        egress += pkt.size();
        ++copies;
      }
      barrier(static_cast<Byte>(f + 1));
    }
    need(copies == frames * (n - 1) && egress == ingress * (n - 1), "relay totals");
    for (std::size_t r = 0; r < max_receivers; ++r)
      outgoing.send(sink, static_cast<Port>(sink_port + r), end_marker);
    std::cout << "namespace relay slots=" << n << " udp_in_bytes=" << ingress
              << " udp_out_bytes=" << egress << " copies=" << copies << std::endl;
  }
  for (auto t : voice::schedules) route_voice(t, incoming, outgoing);
  route_duplex(incoming, outgoing);
}

// Test-only out-of-band provisioning. The relay is launched separately,
// before the shell creates the anonymous pipe between the two endpoints.
void endpoint(bool sending) {
  struct stat info{};
  need(::fstat(key_pipe, &info) == 0 && S_ISFIFO(info.st_mode), "expected key pipe");
  std::vector<Datagram> sockets;
  if (sending) {
    sockets.emplace_back(source, source_port);
  } else {
    for (std::size_t i = 0; i < max_receivers; ++i)
      sockets.emplace_back(sink, static_cast<Port>(sink_port + i));
  }

  for (auto n : sizes) {
    auto& driver = sockets.front();
    if (sending) {
      auto keys = sealed::crypto::random_secret(64);
      Context tx;
      tx.add_send_key(1, keys.view().first(32), 0);
      tx.add_send_key(2, keys.view().last(32), 0);
      need(::write(key_pipe, keys.view().data(), 64) == 64, "test key write");
      need(driver.receive(upstream, relay_port) == Bytes{0}, "receiver not ready");
      std::vector<double> timings;
      timings.reserve(frames);
      std::size_t sent = 0;
      for (std::size_t f = 0; f < frames; ++f) {
        const Bytes plain(frame_bytes, static_cast<Byte>(f));
        const auto start = Clock::now();
        const auto pkt = protect(tx, f < frames / 2 ? 1 : 2, plain);
        driver.send(upstream, relay_port, pkt);
        need(driver.receive(upstream, relay_port) == Bytes{static_cast<Byte>(f + 1)}, "sender barrier");
        timings.push_back(elapsed_ms(start));
        sent += pkt.size();
      }
      std::sort(timings.begin(), timings.end());
      std::cout << std::fixed << std::setprecision(4) << "namespace sender slots=" << n
                << " udp_bytes=" << sent << " barrier_p50_ms=" << percentile(timings, 50)
                << " barrier_p95_ms=" << percentile(timings, 95)
                << " barrier_max_ms=" << timings.back() << std::endl;
    } else {
      Secret keys(64);
      need(::read(key_pipe, keys.writable().data(), 64) == 64, "test key read");
      std::vector<Subscriber> receivers;
      receivers.reserve(n - 1);
      for (std::size_t r = 0; r < n - 1; ++r)
        receivers.emplace_back(keys.view().first(32), keys.view().last(32));
      Context prior;
      prior.add_recv_key(1, keys.view().first(32));
      driver.send(downstream, relay_port, Bytes{0});
      for (std::size_t f = 0; f < frames; ++f) {
        const Bytes plain(frame_bytes, static_cast<Byte>(f));
        for (std::size_t r = 0; r < n - 1; ++r) {
          Port from = 0;
          const auto packet = sockets[r].receive(downstream, relay_port, &from);
          receivers[r].verify(from, relay_port, packet, f, plain);
          if (r == 0) {
            const auto decoded = prior.decrypt(meta, View{packet}.subspan(1));
            need(f < frames / 2 ? decoded && *decoded == plain : !decoded,
                 "first-key-only observer mismatch");
          }
        }
        driver.send(downstream, relay_port, Bytes{static_cast<Byte>(f + 1)});
      }
      // A stray datagram (including one sent to an inactive subscription)
      // ahead of the test barrier must not be carried into the next tier.
      for (const auto& socket : sockets)
        need(socket.receive(downstream, relay_port) == Bytes{end_marker.front()}, "extra delivery");
      std::size_t accepted = 0, bytes = 0;
      for (const auto& item : receivers) {
        item.complete();
        accepted += item.accepted;
        bytes += item.payload_bytes;
      }
      std::cout << "namespace receiver slots=" << n << " verified=" << accepted
                << " udp_bytes=" << bytes << " first_key_only_rejected=" << frames/2 << std::endl;
    }
  }
  if (!sending) {
    for (auto i = sockets.size(); i < voice::max_slots; ++i)
      sockets.emplace_back(sink, static_cast<Port>(sink_port + i));
  }
  for (auto t : voice::schedules) {
    if (sending) send_voice(t, sockets.front());
    else receive_voice(t, sockets);
  }
  duplex(sending, sockets.front());
  ::close(key_pipe);
}
}  // namespace

int main(int argc, char** argv) {
  try {
    need(argc == 2 && ::geteuid() != 0, "use the unprivileged namespace fixture");
    need(sealed::media_call::OpusCodec::available(), "namespace voice trial requires libopus");
    const std::string_view role = argv[1];
    if (role == "relay" && ::if_nametoindex("sm-u") && ::if_nametoindex("sm-d")) relay();
    else if (role == "send" && ::if_nametoindex("sm-a")) endpoint(true);
    else if (role == "receive" && ::if_nametoindex("sm-b")) endpoint(false);
    else throw std::runtime_error("missing fixture interface or role");
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "isolated relay test failed: " << e.what() << '\n';
    return 1;
  }
}
