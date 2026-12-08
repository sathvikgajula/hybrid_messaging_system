// Isolated multi-process loopback relay-only encrypted media SFU test & fan-out benchmark (V2-12).
// Built ONLY under -DSEALED_RESEARCH_MEDIA=ON (OFF by default in product builds).
// Uses synthetic ephemeral call keys ONLY — operational media calls remain blocked on Gates D & G.
//
// Exercises:
//  - Independent SFU OS process on 127.0.0.1 UDP holding ZERO media decryption keys
//  - Independent Receiver OS process with ordered playout JitterBuffer (loss & reorder handling)
//  - Call lifecycle: JOIN -> ACTIVE -> REKEY_EPOCH (RFC 9605 ratchet + new KeyId) -> LEAVE
//  - Tampered & replayed UDP SFrame datagram rejection across real OS sockets
//  - Bounded per-participant SFU drop/congestion telemetry
//  - Real multi-party fan-out latency & drop matrix across 2, 6, 25, and 50 participants

#include "sealed/media.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed::media;

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(Clock::time_point t0) {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

void need(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(msg);
}

// Wire packet kinds on loopback UDP relay (opaque ciphertext only; SFU never sees plaintext).
constexpr Byte kPktJoin = 0x01;
constexpr Byte kPktLeave = 0x02;
constexpr Byte kPktMedia = 0x03;
constexpr Byte kPktStop = 0x04;
constexpr Byte kPktStatsReq = 0x05;
constexpr Byte kPktStatsResp = 0x06;

struct UdpSock {
  int fd = -1;
  std::uint16_t port = 0;

  static UdpSock bind_loopback(std::uint16_t req_port = 0) {
    UdpSock s;
    s.fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    need(s.fd >= 0, "socket(AF_INET, SOCK_DGRAM) failed");
    int buf = 2 * 1024 * 1024;
    (void)::setsockopt(s.fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    (void)::setsockopt(s.fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(req_port);
    need(::bind(s.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "udp bind failed");
    socklen_t len = sizeof(addr);
    need(::getsockname(s.fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname failed");
    s.port = ntohs(addr.sin_port);
    return s;
  }

  void send_to(std::uint16_t dst_port, const void* data, std::size_t len) const {
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(dst_port);
    (void)::sendto(fd, data, len, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  }

  ssize_t recv_timeout(void* buf, std::size_t cap, int timeout_ms, sockaddr_in* from = nullptr) const {
    pollfd pfd{fd, POLLIN, 0};
    int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc <= 0) return -1;
    socklen_t flen = sizeof(sockaddr_in);
    return ::recvfrom(fd, buf, cap, 0, reinterpret_cast<sockaddr*>(from), from ? &flen : nullptr);
  }

  ~UdpSock() {
    if (fd >= 0) ::close(fd);
  }
  UdpSock() = default;
  UdpSock(const UdpSock&) = delete;
  UdpSock& operator=(const UdpSock&) = delete;
  UdpSock(UdpSock&& o) noexcept : fd(o.fd), port(o.port) { o.fd = -1; }
  UdpSock& operator=(UdpSock&& o) noexcept {
    if (this != &o) {
      if (fd >= 0) ::close(fd);
      fd = o.fd;
      port = o.port;
      o.fd = -1;
    }
    return *this;
  }
};

// Ordered playout jitter buffer for decrypted frames.
class JitterBuffer {
public:
  explicit JitterBuffer(std::size_t capacity = 32) : cap_(capacity) {}

  void push(std::uint64_t seq, Bytes frame) {
    if (started_ && seq < next_play_) {
      ++late_drops_;
      return;
    }
    if (!started_) {
      started_ = true;
      next_play_ = seq;
    }
    if (buf_.size() >= cap_) {
      // Evict oldest buffered frame to enforce bounded memory!
      buf_.erase(buf_.begin());
      ++overflow_drops_;
    }
    buf_[seq] = std::move(frame);
  }

  std::vector<std::pair<std::uint64_t, Bytes>> drain_ready(bool flush_all = false) {
    std::vector<std::pair<std::uint64_t, Bytes>> out;
    while (!buf_.empty()) {
      auto it = buf_.begin();
      if (it->first == next_play_) {
        out.emplace_back(it->first, std::move(it->second));
        buf_.erase(it);
        ++next_play_;
        ++played_;
      } else if (flush_all || buf_.size() >= cap_ / 2) {
        // Gap detected -> account lost packets and advance playout cursor.
        lost_ += (it->first - next_play_);
        next_play_ = it->first;
      } else {
        break;
      }
    }
    return out;
  }

  std::uint64_t played() const noexcept { return played_; }
  std::uint64_t lost() const noexcept { return lost_; }
  std::uint64_t late_drops() const noexcept { return late_drops_; }

private:
  std::size_t cap_;
  bool started_ = false;
  std::uint64_t next_play_ = 0;
  std::uint64_t played_ = 0;
  std::uint64_t lost_ = 0;
  std::uint64_t late_drops_ = 0;
  std::uint64_t overflow_drops_ = 0;
  std::map<std::uint64_t, Bytes> buf_;
};

// Independent SFU OS process: holds ZERO decryption keys, forwards opaque SFrame ciphertexts.
int run_sfu_process(const fs::path& port_file, std::size_t drop_every_n, bool reorder_pairs) {
  auto sock = UdpSock::bind_loopback(0);
  {
    std::ofstream pf(port_file, std::ios::trunc);
    pf << sock.port << '\n';
    pf.flush();
  }

  std::vector<std::uint16_t> peers;
  std::uint64_t frames_in = 0;
  std::uint64_t frames_out = 0;
  std::uint64_t frames_dropped = 0;
  std::vector<Bytes> reorder_hold;

  std::array<Byte, 4096> buf{};
  for (;;) {
    sockaddr_in from{};
    ssize_t n = sock.recv_timeout(buf.data(), buf.size(), 5000, &from);
    if (n <= 0) break;
    const Byte kind = buf[0];
    const std::uint16_t from_port = ntohs(from.sin_port);

    if (kind == kPktStop) {
      break;
    } else if (kind == kPktJoin && n >= 3) {
      std::uint16_t p = static_cast<std::uint16_t>((buf[1] << 8) | buf[2]);
      if (std::find(peers.begin(), peers.end(), p) == peers.end()) {
        peers.push_back(p);
      }
    } else if (kind == kPktLeave && n >= 3) {
      std::uint16_t p = static_cast<std::uint16_t>((buf[1] << 8) | buf[2]);
      peers.erase(std::remove(peers.begin(), peers.end(), p), peers.end());
    } else if (kind == kPktStatsReq) {
      std::array<Byte, 25> resp{};
      resp[0] = kPktStatsResp;
      std::memcpy(resp.data() + 1, &frames_in, 8);
      std::memcpy(resp.data() + 9, &frames_out, 8);
      std::memcpy(resp.data() + 17, &frames_dropped, 8);
      sock.send_to(from_port, resp.data(), resp.size());
    } else if (kind == kPktMedia && n > 5) {
      ++frames_in;
      if (drop_every_n > 0 && (frames_in % drop_every_n) == 0) {
        ++frames_dropped;
        continue;
      }
      Bytes pkt(buf.data(), buf.data() + n);
      auto fanout = [&](const Bytes& p) {
        for (std::uint16_t dst : peers) {
          if (dst != from_port) {
            sock.send_to(dst, p.data(), p.size());
            ++frames_out;
          }
        }
      };
      if (reorder_pairs) {
        reorder_hold.push_back(std::move(pkt));
        if (reorder_hold.size() == 2) {
          // Deliver second before first to verify receiver JitterBuffer + SFrame replay window!
          fanout(reorder_hold[1]);
          fanout(reorder_hold[0]);
          reorder_hold.clear();
        }
      } else {
        fanout(pkt);
      }
    }
  }
  for (const auto& p : reorder_hold) {
    for (std::uint16_t dst : peers) {
      sock.send_to(dst, p.data(), p.size());
      ++frames_out;
    }
  }
  return 0;
}

// Independent Receiver OS process: joins SFU, decrypts epoch 1 + ratcheted epoch 2, verifies JitterBuffer.
int run_receiver_process(std::uint16_t sfu_port, const fs::path& key_file,
                         const fs::path& ready_file, const fs::path& result_file,
                         std::uint32_t expect_min_frames) {
  Bytes ep1_key(32);
  {
    std::ifstream kf(key_file, std::ios::binary);
    kf.read(reinterpret_cast<char*>(ep1_key.data()), 32);
  }
  auto ep2_key = Context::ratchet_base_key(ep1_key);

  Context rx;
  rx.add_recv_key(1, ep1_key);
  rx.add_recv_key(2, ep2_key.view());

  auto sock = UdpSock::bind_loopback(0);
  std::array<Byte, 3> join_pkt{kPktJoin, static_cast<Byte>(sock.port >> 8),
                               static_cast<Byte>(sock.port & 0xff)};
  sock.send_to(sfu_port, join_pkt.data(), join_pkt.size());
  {
    std::ofstream rf(ready_file, std::ios::trunc);
    rf << sock.port << '\n';
    rf.flush();
  }

  const Bytes meta{'s', 'f', 'u', '-', 'm', 'e', 'd', 'i', 'a'};
  JitterBuffer jb(32);
  std::uint64_t decrypted_ok = 0;
  std::uint64_t auth_rejected = 0;
  std::uint64_t ep1_count = 0;
  std::uint64_t ep2_count = 0;

  std::array<Byte, 4096> buf{};
  for (;;) {
    ssize_t n = sock.recv_timeout(buf.data(), buf.size(), 1500);
    if (n <= 0) break;
    if (buf[0] == kPktStop) break;
    if (buf[0] != kPktMedia || n <= 5) continue;
    const View sframe_wire{buf.data() + 1, static_cast<std::size_t>(n - 1)};
    const auto hdr = parse_ciphertext(sframe_wire);
    auto pt = rx.decrypt(meta, sframe_wire);
    if (!pt.has_value()) {
      ++auth_rejected;
      continue;
    }
    ++decrypted_ok;
    if (hdr.kid == 1) ++ep1_count;
    if (hdr.kid == 2) ++ep2_count;
    // Extract 8-byte monotonic media sequence embedded in plaintext[0..7]
    std::uint64_t seq = 0;
    if (pt->size() >= 8) std::memcpy(&seq, pt->data(), 8);
    jb.push(seq, std::move(*pt));
    (void)jb.drain_ready(false);
  }
  (void)jb.drain_ready(true);

  std::array<Byte, 3> leave_pkt{kPktLeave, static_cast<Byte>(sock.port >> 8),
                                static_cast<Byte>(sock.port & 0xff)};
  sock.send_to(sfu_port, leave_pkt.data(), leave_pkt.size());

  std::ofstream res(result_file, std::ios::trunc);
  res << decrypted_ok << ' ' << auth_rejected << ' ' << ep1_count << ' ' << ep2_count << ' '
      << jb.played() << ' ' << jb.lost() << '\n';
  res.flush();
  return (decrypted_ok >= expect_min_frames && auth_rejected >= 2 && ep1_count > 0 && ep2_count > 0)
             ? 0
             : 1;
}

std::uint16_t wait_port_file(const fs::path& p) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  while (Clock::now() < deadline) {
    if (fs::exists(p) && fs::file_size(p) > 0) {
      std::ifstream in(p);
      std::uint16_t port = 0;
      if (in >> port && port > 0) return port;
    }
    ::usleep(10000);
  }
  throw std::runtime_error("timed out waiting for " + p.string());
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string mode = "orchestrate";
    fs::path work_dir = fs::temp_directory_path() / "sealed-media-relay-test";
    fs::path port_file, key_file, ready_file, result_file, csv_path;
    std::uint16_t sfu_port = 0;
    std::size_t drop_every = 0;
    bool reorder = false;
    std::uint32_t expect_min = 10;

    for (int i = 1; i < argc; ++i) {
      std::string_view a(argv[i]);
      if (a == "--mode" && i + 1 < argc) mode = argv[++i];
      else if (a == "--work-dir" && i + 1 < argc) work_dir = argv[++i];
      else if (a == "--port-file" && i + 1 < argc) port_file = argv[++i];
      else if (a == "--key-file" && i + 1 < argc) key_file = argv[++i];
      else if (a == "--ready-file" && i + 1 < argc) ready_file = argv[++i];
      else if (a == "--result-file" && i + 1 < argc) result_file = argv[++i];
      else if (a == "--sfu-port" && i + 1 < argc) sfu_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
      else if (a == "--drop-every" && i + 1 < argc) drop_every = std::stoull(argv[++i]);
      else if (a == "--reorder") reorder = true;
      else if (a == "--expect-min" && i + 1 < argc) expect_min = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
    }

    if (mode == "sfu") return run_sfu_process(port_file, drop_every, reorder);
    if (mode == "receiver") {
      return run_receiver_process(sfu_port, key_file, ready_file, result_file, expect_min);
    }

    const fs::path self_bin = fs::canonical(argv[0]);
    std::error_code ec;
    fs::remove_all(work_dir, ec);
    fs::create_directories(work_dir);

    // -------------------------------------------------------------------------
    // Part 1: Multi-process SFU + Receiver test with loss, reordering, tamper,
    //         replay, and RFC 9605 epoch rekey (KeyId 1 -> KeyId 2)
    // -------------------------------------------------------------------------
    auto ep1 = sealed::crypto::random_secret(32);
    auto ep2 = Context::ratchet_base_key(ep1.view());
    const fs::path kf = work_dir / "ep1.key";
    {
      std::ofstream out(kf, std::ios::binary | std::ios::trunc);
      out.write(reinterpret_cast<const char*>(ep1.view().data()), 32);
    }

    const fs::path sfu_pf = work_dir / "sfu.port";
    pid_t sfu_pid = ::fork();
    need(sfu_pid >= 0, "fork sfu");
    if (sfu_pid == 0) {
      std::vector<std::string> a = {self_bin.string(), "--mode", "sfu", "--port-file",
                                    sfu_pf.string(), "--drop-every", "10", "--reorder"};
      std::vector<char*> av;
      for (auto& s : a) av.push_back(s.data());
      av.push_back(nullptr);
      ::execv(self_bin.c_str(), av.data());
      ::_exit(127);
    }
    const std::uint16_t sfu_p = wait_port_file(sfu_pf);

    const fs::path rx_ready = work_dir / "rx.port";
    const fs::path rx_res = work_dir / "rx.res";
    pid_t rx_pid = ::fork();
    need(rx_pid >= 0, "fork receiver");
    if (rx_pid == 0) {
      std::vector<std::string> a = {self_bin.string(), "--mode", "receiver", "--sfu-port",
                                    std::to_string(sfu_p), "--key-file", kf.string(),
                                    "--ready-file", rx_ready.string(), "--result-file",
                                    rx_res.string(), "--expect-min", "30"};
      std::vector<char*> av;
      for (auto& s : a) av.push_back(s.data());
      av.push_back(nullptr);
      ::execv(self_bin.c_str(), av.data());
      ::_exit(127);
    }
    const std::uint16_t rx_p = wait_port_file(rx_ready);
    (void)rx_p;

    Context tx;
    tx.add_send_key(1, ep1.view(), 0);
    tx.add_send_key(2, ep2.view(), 0);
    const Bytes meta{'s', 'f', 'u', '-', 'm', 'e', 'd', 'i', 'a'};
    auto tx_sock = UdpSock::bind_loopback(0);

    // Send 20 frames on epoch 1, inject 1 tampered frame + 1 exact replay, then rekey to epoch 2 (20 frames).
    Bytes replay_sample;
    for (std::uint64_t seq = 0; seq < 40; ++seq) {
      const KeyId kid = (seq < 20) ? 1 : 2;
      Bytes plain(960, static_cast<Byte>(seq & 0xff));
      std::memcpy(plain.data(), &seq, 8);
      auto wire = tx.encrypt(kid, meta, plain);
      Bytes pkt;
      pkt.reserve(1 + wire.size());
      pkt.push_back(kPktMedia);
      pkt.insert(pkt.end(), wire.begin(), wire.end());
      tx_sock.send_to(sfu_p, pkt.data(), pkt.size());
      if (seq == 2) replay_sample = pkt;
      if (seq == 5) {
        // Inject 1 tampered packet + 1 exact replay through the SFU!
        auto bad = pkt;
        bad.back() ^= 0x55;
        tx_sock.send_to(sfu_p, bad.data(), bad.size());
        tx_sock.send_to(sfu_p, replay_sample.data(), replay_sample.size());
      }
      ::usleep(1000);
    }

    // Query SFU stats before stopping!
    Byte req_stats = kPktStatsReq;
    tx_sock.send_to(sfu_p, &req_stats, 1);
    std::array<Byte, 64> sresp{};
    ssize_t srn = tx_sock.recv_timeout(sresp.data(), sresp.size(), 1000);
    need(srn == 25 && sresp[0] == kPktStatsResp, "SFU stats response");
    std::uint64_t sfu_in = 0, sfu_out = 0, sfu_drop = 0;
    std::memcpy(&sfu_in, sresp.data() + 1, 8);
    std::memcpy(&sfu_out, sresp.data() + 9, 8);
    std::memcpy(&sfu_drop, sresp.data() + 17, 8);

    // Stop receiver & SFU cleanly.
    Byte stop_pkt = kPktStop;
    tx_sock.send_to(rx_p, &stop_pkt, 1);
    tx_sock.send_to(sfu_p, &stop_pkt, 1);
    int st_rx = 0, st_sfu = 0;
    need(::waitpid(rx_pid, &st_rx, 0) == rx_pid && WIFEXITED(st_rx) && WEXITSTATUS(st_rx) == 0,
         "receiver process failed");
    need(::waitpid(sfu_pid, &st_sfu, 0) == sfu_pid && WIFEXITED(st_sfu) && WEXITSTATUS(st_sfu) == 0,
         "sfu process failed");

    std::uint64_t dec_ok = 0, auth_rej = 0, ep1_c = 0, ep2_c = 0, jb_played = 0, jb_lost = 0;
    {
      std::ifstream in(rx_res);
      in >> dec_ok >> auth_rej >> ep1_c >> ep2_c >> jb_played >> jb_lost;
    }
    need(sfu_drop >= 3 && jb_lost >= 1 && dec_ok >= 30 && auth_rej >= 2 && ep1_c > 0 && ep2_c > 0,
         "multi-process SFU loss/reorder/rekey/tamper/replay assertions failed");
    std::cout << "ok multi-process SFU relay: in=" << sfu_in << " out=" << sfu_out
              << " sfu_drops=" << sfu_drop << " rx_ok=" << dec_ok << " auth_rej=" << auth_rej
              << " ep1=" << ep1_c << " ep2=" << ep2_c << " jb_played=" << jb_played
              << " jb_lost=" << jb_lost << '\n';

    // -------------------------------------------------------------------------
    // Part 2: Multi-Party Loopback Fan-Out Benchmark (2, 6, 25, 50 participants)
    // -------------------------------------------------------------------------
    std::ofstream csv;
    if (!csv_path.empty()) {
      csv.open(csv_path, std::ios::trunc);
      csv << "participants,frames_sent,frame_bytes,wall_ms,fanout_deliveries,p50_ms,p95_ms,drop_pct,note\n";
    }
    const std::size_t frame_bytes = 1200;  // realistic Opus/VP9 packet size
    const std::size_t bench_frames = 50;

    for (int participants : {2, 6, 25, 50}) {
      const fs::path bpf = work_dir / ("sfu-bench-" + std::to_string(participants) + ".port");
      pid_t bpid = ::fork();
      need(bpid >= 0, "fork bench sfu");
      if (bpid == 0) {
        std::vector<std::string> a = {self_bin.string(), "--mode", "sfu", "--port-file",
                                      bpf.string()};
        std::vector<char*> av;
        for (auto& s : a) av.push_back(s.data());
        av.push_back(nullptr);
        ::execv(self_bin.c_str(), av.data());
        ::_exit(127);
      }
      const std::uint16_t bp = wait_port_file(bpf);

      const int receivers = participants - 1;
      std::vector<UdpSock> rx_socks;
      rx_socks.reserve(static_cast<std::size_t>(receivers));
      for (int r = 0; r < receivers; ++r) {
        rx_socks.push_back(UdpSock::bind_loopback(0));
        std::array<Byte, 3> jp{kPktJoin, static_cast<Byte>(rx_socks.back().port >> 8),
                               static_cast<Byte>(rx_socks.back().port & 0xff)};
        rx_socks.back().send_to(bp, jp.data(), jp.size());
      }
      ::usleep(15000);

      auto bkey = sealed::crypto::random_secret(32);
      Context btx;
      btx.add_send_key(1, bkey.view(), 0);
      Context brx0;
      brx0.add_recv_key(1, bkey.view());
      auto btx_sock = UdpSock::bind_loopback(0);

      std::vector<double> rtts;
      rtts.reserve(bench_frames);
      std::uint64_t total_rx = 0;
      const auto t_start = Clock::now();
      std::array<Byte, 2048> rbuf{};

      for (std::size_t f = 0; f < bench_frames; ++f) {
        Bytes pl(frame_bytes, static_cast<Byte>(f & 0xff));
        const auto tf0 = Clock::now();
        auto wire = btx.encrypt(1, meta, pl);
        Bytes pkt;
        pkt.reserve(1 + wire.size());
        pkt.push_back(kPktMedia);
        pkt.insert(pkt.end(), wire.begin(), wire.end());
        btx_sock.send_to(bp, pkt.data(), pkt.size());

        // Drain all receivers for this frame & SFrame-decrypt on receiver 0.
        for (int r = 0; r < receivers; ++r) {
          ssize_t rn = rx_socks[static_cast<std::size_t>(r)].recv_timeout(rbuf.data(), rbuf.size(), 50);
          if (rn > 1 && rbuf[0] == kPktMedia) {
            ++total_rx;
            if (r == 0) {
              auto dec = brx0.decrypt(meta, View{rbuf.data() + 1, static_cast<std::size_t>(rn - 1)});
              need(dec.has_value() && dec->size() == frame_bytes, "bench decrypt failed");
            }
          }
        }
        rtts.push_back(elapsed_ms(tf0));
      }
      const double wall_ms = elapsed_ms(t_start);

      Byte spkt = kPktStop;
      btx_sock.send_to(bp, &spkt, 1);
      int bst = 0;
      (void)::waitpid(bpid, &bst, 0);

      std::sort(rtts.begin(), rtts.end());
      const double p50 = rtts[rtts.size() / 2];
      const double p95 = rtts[std::min(rtts.size() - 1, (rtts.size() * 95) / 100)];
      const std::uint64_t expected_rx = static_cast<std::uint64_t>(bench_frames) * receivers;
      const double drop_pct =
          expected_rx > 0 ? 100.0 * static_cast<double>(expected_rx - total_rx) / expected_rx : 0.0;
      std::cout << std::fixed << std::setprecision(3) << "ok fanout participants=" << participants
                << " deliveries=" << total_rx << "/" << expected_rx << " p50=" << p50
                << "ms p95=" << p95 << "ms drop=" << std::setprecision(2) << drop_pct << "%\n";
      if (csv.is_open()) {
        csv << participants << ',' << bench_frames << ',' << frame_bytes << ',' << wall_ms << ','
            << total_rx << ',' << p50 << ',' << p95 << ',' << drop_pct
            << ",loopback_udp_sfu_sframe_aes256gcm\n";
      }
    }

    fs::remove_all(work_dir, ec);
    std::cout << "media-sfu-relay-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
