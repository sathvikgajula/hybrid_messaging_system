// Linux-only integration fixture. Run via deploy/controlled/media_relay_netns.sh.
// Fixed private veth addresses, no DNS, persistent state or product connection.
#include "fixture.hpp"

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
  ::close(key_pipe);
}
}  // namespace

int main(int argc, char** argv) {
  try {
    need(argc == 2 && ::geteuid() != 0, "use the unprivileged namespace fixture");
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
