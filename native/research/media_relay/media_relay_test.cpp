// Research-only, one-host UDP fixture. A separate relay process replicates opaque
// SFrames. Synthetic keys, one publisher, no signaling or production activation.
#include "sealed/media.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace sealed::media;
using Clock = std::chrono::steady_clock;
using Port = std::uint16_t;
constexpr Byte join = 1, leave = 2, media = 3, stop = 4, stats = 5;
constexpr std::size_t max_receivers = 49, frames = 50, frame_bytes = 1200;
constexpr std::array<Byte, 9> meta{'s','f','u','-','m','e','d','i','a'};

void need(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
}

double elapsed_ms(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

struct Socket {
  int fd;
  Port port;

  // The child receives only its own already-bound loopback socket on stdin.
  explicit Socket(int descriptor) : fd(descriptor) {
    sockaddr_in addr{};
    socklen_t size = sizeof(addr);
    need(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) == 0 &&
             addr.sin_family == AF_INET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
         "expected loopback socket");
    port = ntohs(addr.sin_port);
  }

  static Socket bind_local() {
    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    need(s >= 0, "open UDP socket");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::fcntl(s, F_SETFD, FD_CLOEXEC) < 0 ||
        ::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
      ::close(s);
      throw std::runtime_error("bind loopback UDP socket");
    }
    return Socket(s);
  }

  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  Socket(Socket&& other) noexcept : fd(std::exchange(other.fd, -1)), port(other.port) {}
  ~Socket() { if (fd >= 0) ::close(fd); }

  void send(Port to, View packet) const {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(to);
    need(::sendto(fd, packet.data(), packet.size(), 0, reinterpret_cast<sockaddr*>(&addr),
                  sizeof(addr)) == static_cast<ssize_t>(packet.size()), "short UDP send");
  }

  void control(Port to, Byte command) const { send(to, View{&command, 1}); }

  Bytes receive(Port& source, int timeout_ms = 1000) const {
    pollfd poll_fd{fd, POLLIN, 0};
    need(::poll(&poll_fd, 1, timeout_ms) == 1 && (poll_fd.revents & POLLIN),
         "UDP receive timeout or poll error");
    std::array<Byte, 2049> buf{};
    sockaddr_in addr{};
    socklen_t size = sizeof(addr);
    const auto n = ::recvfrom(fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&addr), &size);
    need(n > 0 && n < static_cast<ssize_t>(buf.size()) && addr.sin_family == AF_INET &&
         addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "empty, oversized or non-loopback datagram");
    source = ntohs(addr.sin_port);
    return Bytes(buf.begin(), buf.begin() + n);
  }

  void membership(Port relay, Byte command) const {
    control(relay, command);
    Port from = 0;
    const auto ack = receive(from);
    need(from == relay && ack == Bytes{command}, "missing or incorrect membership acknowledgement");
  }
};

// Prepare arguments before fork. No C++ allocation, I/O streams or crypto in
// the child before exec. Reap even when a check throws in the parent.
class Child {
public:
  Child(const Socket& input, std::vector<std::string> args) {
    std::vector<char*> argv;
    for (auto& s : args) argv.push_back(s.data());
    argv.push_back(nullptr);
    auto** argp = argv.data();
    pid_ = ::fork();
    need(pid_ >= 0, "fork");
    if (pid_ == 0) {
      if (::dup2(input.fd, STDIN_FILENO) < 0 || ::fcntl(STDIN_FILENO, F_SETFD, 0) < 0)
        ::_exit(126);
      ::execv(argp[0], argp);
      ::_exit(127);
    }
  }
  Child(const Child&) = delete;
  Child& operator=(const Child&) = delete;
  ~Child() {
    if (pid_ > 0) {
      ::kill(pid_, SIGKILL);
      (void)reap();
    }
  }
  void finish() {
    const int status = reap();
    need(status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child failed");
  }
private:
  pid_t pid_ = -1;
  int reap() noexcept {
    int status = 0;
    pid_t rc;
    do { rc = ::waitpid(pid_, &status, 0); } while (rc < 0 && errno == EINTR);
    pid_ = -1;
    return rc > 0 ? status : -1;
  }
};

using Counts = std::array<std::uint64_t, 4>; // ingress, copies, deliberate drops, current subscribers

void run_relay(Port publisher, bool faults) {
  Socket sock(STDIN_FILENO);
  std::vector<Port> peers;
  Counts counts{};
  Bytes held;
  auto replicate = [&](View bytes) {
    for (Port p : peers) {
      sock.send(p, bytes);
      ++counts[1];
    }
  };
  for (;;) {
    Port source = 0;
    auto pkt = sock.receive(source, 5000);
    const Byte kind = pkt.front();
    if (kind == join || kind == leave) {
      need(source != publisher && pkt.size() == 1, "invalid membership control");
      auto it = std::find(peers.begin(), peers.end(), source);
      if (kind == join) {
        need(it == peers.end() && peers.size() < max_receivers, "duplicate or excess join");
        peers.push_back(source);
      } else {
        need(it != peers.end() && held.empty(), "unexpected leave");
        peers.erase(it);
      }
      sock.control(source, kind);
      continue;
    }
    need(source == publisher, "unexpected publisher");
    if (kind == stats && pkt.size() == 1) {
      counts[3] = peers.size();
      sock.send(source, View{reinterpret_cast<const Byte*>(counts.data()), sizeof(counts)});
    } else if (kind == stop && pkt.size() == 1) {
      need(held.empty() && peers.empty(), "relay stopped with pending work");
      return;
    } else {
      need(kind == media && pkt.size() > 1 && !peers.empty(), "invalid relay input");
      ++counts[0];
      if (faults && counts[0] % 10 == 0) {
        ++counts[2];
      } else if (!faults) {
        replicate(pkt);
      } else if (held.empty()) {
        held = std::move(pkt);
      } else {
        replicate(pkt);
        replicate(held);
        held.clear();
      }
    }
  }
}

// The SFU is exec'd before any keys for this case are generated.
struct Relay {
  Socket publisher = Socket::bind_local();
  Port port;
  Child child;

  Relay(const std::string& self, bool faults, Socket bound = Socket::bind_local())
      : port(bound.port), child(bound, {self, faults ? "--fault-relay" : "--relay",
                                       std::to_string(publisher.port)}) {}

  void check(Counts expected) const {
    publisher.control(port, stats);
    Port from = 0;
    const auto reply = publisher.receive(from);
    Counts actual{};
    need(from == port && reply.size() == sizeof(actual), "bad relay stats");
    std::memcpy(actual.data(), reply.data(), sizeof(actual));
    need(actual == expected, "relay ingress, copy, loss or membership mismatch");
  }

  void finish() {
    publisher.control(port, stop);
    child.finish();
  }
};

Bytes protect(Context& tx, KeyId kid, View plain) {
  auto wire = tx.encrypt(kid, meta, plain);
  wire.insert(wire.begin(), media);
  return wire;
}

Bytes pattern(std::uint64_t seq) {
  Bytes plain(960, static_cast<Byte>(seq));
  std::memcpy(plain.data(), &seq, sizeof(seq));
  return plain;
}

// This fixture starts at sequence zero. Starting at the first arrival would
// silently discard frame zero when the first pair arrives in reverse order.
class OrderedFrames {
public:
  void push(std::uint64_t seq, Bytes plain) {
    need(seq >= next_ && seq < 40 && pending_.size() < 32, "late or excess frame");
    need(pending_.emplace(seq, std::move(plain)).second, "duplicate frame");
    drain(false);
  }
  void finish() {
    drain(true);
    need(next_ == 40 && played_ == 36 && lost_ == 4, "incomplete playout");
  }
private:
  std::map<std::uint64_t, Bytes> pending_;
  std::uint64_t next_ = 0, played_ = 0, lost_ = 0;
  void drain(bool flush) {
    while (!pending_.empty()) {
      auto it = pending_.begin();
      if (it->first == next_) {
        need(it->second == pattern(next_), "wrong playout content");
        ++played_;
        pending_.erase(it);
      } else if (flush || pending_.size() >= 16) {
        need(next_ % 10 == 7, "unexpected playout gap");
        ++lost_;
      } else {
        break;
      }
      ++next_;
    }
  }
};

void run_receiver(Port relay, int pipe_fd) {
  Socket socket(STDIN_FILENO);
  Secret key(32);
  auto bytes = key.writable();
  const auto received = ::read(pipe_fd, bytes.data(), bytes.size());
  ::close(pipe_fd);
  need(received == static_cast<ssize_t>(bytes.size()), "short fixture key");
  auto next = Context::ratchet_base_key(key.view());
  Context rx;
  rx.add_recv_key(1, key.view());
  rx.add_recv_key(2, next.view());
  OrderedFrames playout;
  std::size_t first = 0, second = 0, replay = 0, altered = 0;
  for (int i = 0; i < 38; ++i) {
    Port from = 0;
    auto pkt = socket.receive(from);
    need(from == relay && pkt.front() == media, "unexpected fault-test source or envelope");
    const auto wire = View{pkt}.subspan(1);
    const auto hdr = parse_ciphertext(wire);
    auto pt = rx.decrypt(meta, wire);
    if (!pt) {
      // Pair reversal places the replay at offset 4 and the altered frame
      // at offset 5, before the corresponding authentic counter 4.
      if (i == 4 && hdr.kid == 1 && hdr.ctr == 2) ++replay;
      else if (i == 5 && hdr.kid == 1 && hdr.ctr == 4) ++altered;
      else throw std::runtime_error("unexpected SFrame rejection");
      continue;
    }
    need(pt->size() == 960, "unexpected frame size");
    std::uint64_t seq = 0;
    std::memcpy(&seq, pt->data(), sizeof(seq));
    need(seq < 40 && hdr.kid == (seq < 20 ? 1U : 2U) && hdr.ctr == seq % 20,
         "wrong epoch or frame counter");
    if (hdr.kid == 1) ++first;
    else ++second;
    playout.push(seq, std::move(*pt));
  }
  playout.finish();
  need(first == 18 && second == 18 && replay == 1 && altered == 1, "unexpected epoch totals");
  socket.membership(relay, leave);
}

void loss_trial(const std::string& self) {
  Relay relay(self, true);
  auto listener = Socket::bind_local();
  listener.membership(relay.port, join);
  auto key = sealed::crypto::random_secret(32);
  auto next = Context::ratchet_base_key(key.view());
  // One bounded write before spawning the receiver. The already running relay
  // never inherits this anonymous pipe. Neither process needs a work directory.
  int ends[2];
  need(::pipe(ends) == 0, "create fixture pipe");
  const auto written = ::write(ends[1], key.view().data(), key.view().size());
  ::close(ends[1]);
  need(written == 32, "write fixture key");
  Child receiver(listener, {self, "--receiver", std::to_string(relay.port), std::to_string(ends[0])});
  ::close(ends[0]);

  Context tx;
  tx.add_send_key(1, key.view(), 0);
  tx.add_send_key(2, next.view(), 0);
  Bytes sample;
  for (std::uint64_t seq = 0; seq < 40; ++seq) {
    const auto pkt = protect(tx, seq < 20 ? 1 : 2, pattern(seq));
    if (seq == 2) sample = pkt;
    if (seq == 4) {
      auto altered = pkt;
      altered.back() ^= 0x55;
      relay.publisher.send(relay.port, altered);
      relay.publisher.send(relay.port, sample);
    }
    relay.publisher.send(relay.port, pkt);
    ::usleep(1000);
  }
  receiver.finish();
  relay.check({42, 38, 4, 0});
  relay.finish();
  std::cout << "ok multi-process SFU relay in=42 out=38 sfu_drops=4 rx_ok=36 replay=1"
               " altered=1 ep1=18 ep2=18 jb_played=36 jb_lost=4\n";
}

struct Subscriber {
  Context rx;
  std::size_t accepted = 0;
  std::uint64_t payload_bytes = 0;

  Subscriber(View first, View second) {
    rx.add_recv_key(1, first);
    rx.add_recv_key(2, second);
  }

  void verify(Port from, Port relay, View packet, std::size_t frame, const Bytes& expected) {
    need(from == relay && packet.size() > 1 && packet.front() == media, "wrong relay or envelope");
    need(frame == accepted && frame < frames, "missing or out-of-order delivery");
    const auto wire = packet.subspan(1);
    auto plain = rx.decrypt(meta, wire);
    need(plain.has_value(), "SFrame authentication or replay failure");
    const auto hdr = parse_ciphertext(wire);
    need(hdr.kid == (frame < frames / 2 ? 1U : 2U) && hdr.ctr == frame % (frames / 2),
         "wrong key ID or counter");
    need(plain->size() == frame_bytes && *plain == expected, "wrong frame content");
    ++accepted;
    payload_bytes += packet.size();
  }

  void complete() const { need(accepted == frames, "incomplete subscriber"); }
};

double percentile(const std::vector<double>& sorted, std::size_t p) {
  return sorted.at((p * sorted.size() + 99) / 100 - 1);
}

void fanout(const std::string& self, std::size_t participants, std::ofstream& csv) {
  Relay relay(self, false);
  const auto receivers = participants - 1;
  auto first = sealed::crypto::random_secret(32);
  auto second = sealed::crypto::random_secret(32);
  Context tx;
  tx.add_send_key(1, first.view(), 0);
  tx.add_send_key(2, second.view(), 0);
  std::vector<Socket> sockets;
  std::vector<Subscriber> subscribers;
  subscribers.reserve(receivers);
  for (std::size_t r = 0; r < receivers; ++r) {
    sockets.push_back(Socket::bind_local());
    sockets.back().membership(relay.port, join);
    subscribers.emplace_back(first.view(), second.view());
  }
  relay.check({0, 0, 0, receivers});

  std::vector<double> times;
  times.reserve(frames);
  std::uint64_t sent_bytes = 0;
  const auto start = Clock::now();
  for (std::size_t f = 0; f < frames; ++f) {
    const Bytes plain(frame_bytes, static_cast<Byte>(f));
    const auto tick = Clock::now();
    const auto pkt = protect(tx, f < frames / 2 ? 1 : 2, plain);
    relay.publisher.send(relay.port, pkt);
    sent_bytes += pkt.size();
    for (std::size_t offset = 0; offset < receivers; ++offset) {
      const auto r = (f + offset) % receivers;
      try {
        Port from = 0;
        const auto delivery = sockets[r].receive(from);
        subscribers[r].verify(from, relay.port, delivery, f, plain);
      } catch (const std::exception& e) {
        std::cerr << "participants=" << participants << " receiver=" << r + 1 << " frame=" << f << ' ';
        throw;
      }
    }
    times.push_back(elapsed_ms(tick));
  }
  const double wall = elapsed_ms(start);
  std::size_t verified = 0;
  std::uint64_t received_bytes = 0;
  for (std::size_t r = 0; r < receivers; ++r) {
    const auto& sub = subscribers[r];
    sub.complete();
    need(sub.payload_bytes == sent_bytes, "per-receiver UDP payload mismatch");
    verified += sub.accepted;
    received_bytes += sub.payload_bytes;
    // An extra queued datagram would precede the leave acknowledgement.
    sockets[r].membership(relay.port, leave);
  }
  need(verified == frames * receivers, "fanout total");
  relay.check({frames, verified, 0, 0});
  relay.finish();

  std::sort(times.begin(), times.end());
  const auto p50 = percentile(times, 50), p95 = percentile(times, 95);
  std::cout << std::fixed << std::setprecision(4) << "ok fanout participants=" << participants
            << " verified=" << verified << "/" << frames * receivers
            << " per_receiver=" << frames << " udp_in_bytes=" << sent_bytes
            << " udp_out_bytes=" << received_bytes << " wall_ms=" << wall
            << " all_verified_p50_ms=" << p50 << " all_verified_p95_ms=" << p95
            << " all_verified_max_ms=" << times.back() << '\n';
  if (csv.is_open()) {
    csv << std::fixed << std::setprecision(6) << participants << ',' << frames << ',' << frame_bytes
        << ',' << wall << ',' << verified << ',' << p50 << ',' << p95 << ',' << times.back()
        << ',' << sent_bytes << ',' << received_bytes << '\n';
    csv.flush();
    need(csv.good(), "write benchmark CSV");
  }
}

// Exercise the exact same verifier when loopback or device access is unavailable.
void self_test() {
  auto first = sealed::crypto::random_secret(32);
  auto second = sealed::crypto::random_secret(32);
  Context tx;
  tx.add_send_key(1, first.view(), 0);
  tx.add_send_key(2, second.view(), 0);
  auto fresh = [&] { return Subscriber(first.view(), second.view()); };
  auto reject = [](auto check) {
    try { check(); }
    catch (const std::runtime_error&) { return; }
    throw std::runtime_error("negative control unexpectedly passed");
  };
  auto a = fresh(), b = fresh();
  Bytes initial(frame_bytes, 0);
  auto packet = protect(tx, 1, initial);
  a.verify(9, 9, packet, 0, initial);
  reject([&] { b.complete(); });
  reject([&] { b.verify(8, 9, packet, 0, initial); });
  reject([&] { b.verify(9, 9, {}, 0, initial); });
  reject([&] { b.verify(9, 9, packet, 1, initial); });
  auto corrupt = packet;
  corrupt.back() ^= 1;
  reject([&] { b.verify(9, 9, corrupt, 0, initial); });
  reject([&] { fresh().verify(9, 9, packet, 0, Bytes(frame_bytes, 1)); });
  b.verify(9, 9, packet, 0, initial);
  reject([&] { b.verify(9, 9, packet, 1, initial); });
  for (std::size_t i = 1; i < frames; ++i) {
    const Bytes plain(frame_bytes, static_cast<Byte>(i));
    packet = protect(tx, i < frames / 2 ? 1 : 2, plain);
    if (i == 1 || i == frames / 2)
      reject([&] { fresh().verify(9, 9, packet, 0, plain); });
    a.verify(9, 9, packet, i, plain);
    b.verify(9, 9, packet, i, plain);
  }
  a.complete();
  b.complete();
  need(a.accepted == b.accepted && a.payload_bytes == b.payload_bytes, "subscriber divergence");
  OrderedFrames queue;
  std::vector<std::uint64_t> surviving;
  for (std::uint64_t i = 0; i < 40; ++i) if (i % 10 != 7) surviving.push_back(i);
  for (std::size_t i = 0; i < surviving.size(); i += 2) {
    for (auto seq : {surviving[i+1], surviving[i]}) queue.push(seq, pattern(seq));
  }
  queue.finish();
  reject([] { OrderedFrames{}.finish(); });
  std::vector<double> ranks;
  for (int i = 1; i <= 50; ++i) ranks.push_back(i);
  need(percentile(ranks, 50) == 25 && percentile(ranks, 95) == 48, "nearest rank");
  std::cout << "ok relay verifier controls and ordered playout\n";
}
}  // namespace

int main(int argc, char** argv) {
  try {
    const std::string_view arg = argc > 1 ? argv[1] : "";
    if (argc == 2 && arg == "--self-test") {
      self_test();
      return 0;
    }
    if (argc == 3 && (arg == "--relay" || arg == "--fault-relay")) {
      run_relay(static_cast<Port>(std::stoul(argv[2])), arg == "--fault-relay");
      return 0;
    }
    if (argc == 4 && arg == "--receiver") {
      run_receiver(static_cast<Port>(std::stoul(argv[2])), std::stoi(argv[3]));
      return 0;
    }
    std::string csv_path;
    for (int i = 1; i < argc; ++i) {
      const std::string_view flag = argv[i];
      need(i+1 < argc, "missing argument");
      if (flag == "--csv") csv_path = argv[++i];
      else if (flag == "--work-dir") ++i; // Historical CLI. No scratch files needed.
      else throw std::runtime_error("unrecognized option");
    }
    const auto self = std::filesystem::canonical(argv[0]).string();
    loss_trial(self);
    std::ofstream csv;
    if (!csv_path.empty()) {
      csv.open(csv_path);
      need(csv.is_open(), "open benchmark CSV");
      csv << "participants,frames_sent,plain_bytes_per_frame,wall_ms,verified_deliveries,"
             "all_verified_p50_ms,all_verified_p95_ms,all_verified_max_ms,udp_in_bytes,udp_out_bytes\n";
    }
    for (auto n : {2U, 6U, 25U, 50U}) fanout(self, n, csv);
    std::cout << "media-sfu-relay-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
