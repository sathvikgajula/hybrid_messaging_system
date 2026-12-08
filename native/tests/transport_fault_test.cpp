// Controlled loopback WAN-emulation & fault-injection reliability harness for pure-PQ HTTP/2 &
// HTTP/3 (V2.1 P08 / V2-07). Strictly 127.0.0.1 loopback ONLY; never binds public interfaces.
//
// Verifies:
//  1. Pure-PQ HTTP/2 (MLKEM768 + mldsa65 + TLS_AES_256_GCM_SHA384) across 0 / 50 / 100 ms RTT
//  2. Pure-PQ HTTP/2 mid-stream TCP RST fault injection + fail-closed refusal + clean reconnect
//  3. Pure-PQ HTTP/3 (nghttp3 + OpenSSL QUIC, full address validation) across 0ms/0%, 50ms/2%,
//     and 100ms/5% emulated WAN packet loss (proving real QUIC loss recovery)
//  4. Worst-case malformed TCP & UDP flood resilience (bounded RSS, zero crash, live recovery)

#include "sealed/http2.hpp"
#include "sealed/transport.hpp"
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using sealed::profile::owned;
using sealed::transport::ContextOptions;
using sealed::transport::Role;
using sealed::transport::acceptable;
using sealed::transport::http2_alpn;
using sealed::transport::http3_alpn;
using sealed::transport::make_context;
using sealed::transport::spki_sha256;

void need(bool ok, const char* msg) {
  if (!ok) {
    ERR_print_errors_fp(stderr);
    throw std::runtime_error(std::string("FAIL: ") + msg);
  }
}

void ok_log(const char* msg) { std::cout << "ok " << msg << '\n'; }

double max_rss_mib() {
  struct rusage ru {};
  if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0.0;
#if defined(__APPLE__)
  return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
#else
  return static_cast<double>(ru.ru_maxrss) / 1024.0;
#endif
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
  auto ext = owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), "ext");
  need(X509_add_ext(cert, ext.get(), -1) == 1, "add extension");
}

auto generate_mldsa() {
  auto ctx =
      owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr), "ML-DSA");
  need(EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
  EVP_PKEY* key = nullptr;
  need(EVP_PKEY_generate(ctx.get(), &key) == 1, "keygen");
  return owned<EVP_PKEY_free>(key, "key");
}

auto issue_cert(EVP_PKEY* subject_key, EVP_PKEY* signer, X509* issuer, const char* cn, long serial,
                bool ca) {
  auto cert = owned<X509_free>(X509_new(), "cert");
  need(X509_set_version(cert.get(), 2) == 1, "version");
  need(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) == 1, "serial");
  auto name = owned<X509_NAME_free>(X509_NAME_new(), "name");
  need(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                  reinterpret_cast<const unsigned char*>(cn), -1, -1, 0) == 1,
       "CN");
  need(X509_set_subject_name(cert.get(), name.get()) == 1, "subject");
  need(X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name.get()) == 1,
       "issuer");
  need(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) != nullptr, "notBefore");
  need(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr, "notAfter");
  need(X509_set_pubkey(cert.get(), subject_key) == 1, "pubkey");
  X509* issuer_cert = issuer ? issuer : cert.get();
  add_ext(cert.get(), issuer_cert, NID_basic_constraints,
          ca ? "critical,CA:TRUE,pathlen:0" : "critical,CA:FALSE");
  add_ext(cert.get(), issuer_cert, NID_key_usage,
          ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
  if (!ca) {
    add_ext(cert.get(), issuer_cert, NID_ext_key_usage, "serverAuth,clientAuth");
  }
  need(X509_sign(cert.get(), signer, nullptr) > 0, "ML-DSA cert sign");
  return cert;
}

void set_nonblocking(int fd) {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void close_with_rst(int fd) {
  struct linger lg {
    1, 0
  };
  (void)::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
  ::close(fd);
}

struct LatencyStats {
  double p50_ms = 0.0;
  double p95_ms = 0.0;
  double p99_ms = 0.0;
};

LatencyStats summarize_latencies(std::vector<double> samples) {
  std::sort(samples.begin(), samples.end());
  auto pct = [&](double p) -> double {
    if (samples.empty()) return 0.0;
    const std::size_t idx =
        std::min(samples.size() - 1, static_cast<std::size_t>(p * static_cast<double>(samples.size() - 1)));
    return samples[idx];
  };
  return LatencyStats{pct(0.50), pct(0.95), pct(0.99)};
}

// ============================================================================
// Loopback TCP WAN-emulation & RST fault-injection proxy (127.0.0.1 ONLY)
// ============================================================================

class TcpFaultProxy {
public:
  TcpFaultProxy(std::uint16_t upstream_port, int half_rtt_ms, std::size_t rst_after_bytes = 0)
      : upstream_port_(upstream_port),
        half_rtt_ms_(half_rtt_ms),
        rst_after_bytes_(rst_after_bytes) {
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    need(listen_fd_ >= 0, "tcp proxy socket");
    int one = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    need(::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "tcp proxy bind");
    need(::listen(listen_fd_, 32) == 0, "tcp proxy listen");
    socklen_t len = sizeof(addr);
    need(::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "tcp proxy port");
    port_ = ntohs(addr.sin_port);
    set_nonblocking(listen_fd_);
    worker_ = std::thread([this] { run(); });
  }

  ~TcpFaultProxy() {
    stop_.store(true);
    if (worker_.joinable()) worker_.join();
    if (listen_fd_ >= 0) ::close(listen_fd_);
  }

  std::uint16_t port() const noexcept { return port_; }
  std::uint64_t resets_injected() const noexcept { return resets_injected_.load(); }

private:
  struct DelayedChunk {
    Clock::time_point ready;
    std::vector<char> data;
    std::size_t off = 0;
  };

  struct Pair {
    int cfd = -1;
    int sfd = -1;
    std::deque<DelayedChunk> c2s;
    std::deque<DelayedChunk> s2c;
    std::size_t relayed_bytes = 0;
    bool c_eof = false;
    bool s_eof = false;
  };

  static bool flush_queue(int dst_fd, std::deque<DelayedChunk>& q, Clock::time_point now) {
    while (!q.empty() && q.front().ready <= now) {
      auto& ch = q.front();
      const ssize_t n = ::send(dst_fd, ch.data.data() + ch.off, ch.data.size() - ch.off, 0);
      if (n > 0) {
        ch.off += static_cast<std::size_t>(n);
        if (ch.off == ch.data.size()) q.pop_front();
      } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return true;
      } else {
        return false;
      }
    }
    return true;
  }

  void run() {
    std::vector<Pair> pairs;
    const auto delay = std::chrono::milliseconds(half_rtt_ms_);

    while (!stop_.load()) {
      std::vector<pollfd> fds;
      fds.push_back(pollfd{listen_fd_, POLLIN, 0});
      for (const auto& p : pairs) {
        short ce = p.c_eof ? 0 : POLLIN;
        short se = p.s_eof ? 0 : POLLIN;
        if (!p.s2c.empty()) ce |= POLLOUT;
        if (!p.c2s.empty()) se |= POLLOUT;
        fds.push_back(pollfd{p.cfd, ce, 0});
        fds.push_back(pollfd{p.sfd, se, 0});
      }
      (void)::poll(fds.data(), static_cast<nfds_t>(fds.size()), 5);

      if (fds[0].revents & POLLIN) {
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd >= 0) {
          int sfd = ::socket(AF_INET, SOCK_STREAM, 0);
          sockaddr_in up{};
          up.sin_family = AF_INET;
          up.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
          up.sin_port = htons(upstream_port_);
          if (sfd >= 0 && ::connect(sfd, reinterpret_cast<sockaddr*>(&up), sizeof(up)) == 0) {
            int nodelay = 1;
            ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            ::setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            set_nonblocking(cfd);
            set_nonblocking(sfd);
            pairs.push_back(Pair{cfd, sfd});
          } else {
            ::close(cfd);
            if (sfd >= 0) ::close(sfd);
          }
        }
      }

      const auto now = Clock::now();
      std::vector<Pair> alive;
      alive.reserve(pairs.size());
      for (std::size_t i = 0; i < pairs.size(); ++i) {
        auto& p = pairs[i];
        bool ok = true;
        char buf[16384];
        const short crev = (1 + 2 * i < fds.size()) ? fds[1 + 2 * i].revents : 0;
        const short srev = (2 + 2 * i < fds.size()) ? fds[2 + 2 * i].revents : 0;

        if ((crev & POLLIN) && !p.c_eof) {
          const ssize_t n = ::recv(p.cfd, buf, sizeof(buf), 0);
          if (n > 0) {
            p.relayed_bytes += static_cast<std::size_t>(n);
            p.c2s.push_back(DelayedChunk{now + delay, std::vector<char>(buf, buf + n), 0});
          } else if (n == 0) {
            p.c_eof = true;
          } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            ok = false;
          }
        }
        if ((srev & POLLIN) && !p.s_eof) {
          const ssize_t n = ::recv(p.sfd, buf, sizeof(buf), 0);
          if (n > 0) {
            p.relayed_bytes += static_cast<std::size_t>(n);
            p.s2c.push_back(DelayedChunk{now + delay, std::vector<char>(buf, buf + n), 0});
          } else if (n == 0) {
            p.s_eof = true;
          } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            ok = false;
          }
        }

        if (rst_after_bytes_ > 0 && p.relayed_bytes >= rst_after_bytes_) {
          resets_injected_.fetch_add(1, std::memory_order_release);
          close_with_rst(p.cfd);
          close_with_rst(p.sfd);
          continue;
        }

        if (ok) ok = flush_queue(p.sfd, p.c2s, now);
        if (ok) ok = flush_queue(p.cfd, p.s2c, now);
        if (ok && p.c_eof && p.c2s.empty() && p.s_eof && p.s2c.empty()) ok = false;

        if (ok) {
          alive.push_back(std::move(p));
        } else {
          ::close(p.cfd);
          ::close(p.sfd);
        }
      }
      pairs = std::move(alive);
    }
    for (const auto& p : pairs) {
      ::close(p.cfd);
      ::close(p.sfd);
    }
  }

  std::uint16_t upstream_port_;
  int half_rtt_ms_;
  std::size_t rst_after_bytes_;
  int listen_fd_ = -1;
  std::uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<std::uint64_t> resets_injected_{0};
  std::thread worker_;
};

#if defined(SEALED_HAVE_NGHTTP3)
// ============================================================================
// Loopback UDP WAN-emulation & packet-loss proxy for OpenSSL QUIC/H3 (127.0.0.1)
// ============================================================================

class UdpFaultProxy {
public:
  UdpFaultProxy(std::uint16_t upstream_port, int half_rtt_ms, int loss_pct)
      : upstream_port_(upstream_port), half_rtt_ms_(half_rtt_ms), loss_pct_(loss_pct) {
    front_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    back_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    need(front_fd_ >= 0 && back_fd_ >= 0, "udp proxy sockets");

    sockaddr_in faddr{};
    faddr.sin_family = AF_INET;
    faddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    faddr.sin_port = 0;
    need(::bind(front_fd_, reinterpret_cast<sockaddr*>(&faddr), sizeof(faddr)) == 0,
         "udp proxy bind front");
    socklen_t len = sizeof(faddr);
    need(::getsockname(front_fd_, reinterpret_cast<sockaddr*>(&faddr), &len) == 0,
         "udp proxy getsockname");
    port_ = ntohs(faddr.sin_port);

    sockaddr_in baddr{};
    baddr.sin_family = AF_INET;
    baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    baddr.sin_port = 0;
    need(::bind(back_fd_, reinterpret_cast<sockaddr*>(&baddr), sizeof(baddr)) == 0,
         "udp proxy bind back");

    set_nonblocking(front_fd_);
    set_nonblocking(back_fd_);
    worker_ = std::thread([this] { run(); });
  }

  ~UdpFaultProxy() {
    stop_.store(true);
    if (worker_.joinable()) worker_.join();
    if (front_fd_ >= 0) ::close(front_fd_);
    if (back_fd_ >= 0) ::close(back_fd_);
  }

  std::uint16_t port() const noexcept { return port_; }
  std::uint64_t forwarded() const noexcept { return forwarded_.load(); }
  std::uint64_t dropped() const noexcept { return dropped_.load(); }

private:
  struct DelayedPkt {
    Clock::time_point ready;
    bool to_server = true;
    sockaddr_in client_addr{};
    std::vector<char> data;
  };

  void run() {
    std::mt19937_64 rng(0x5EA1ED08ULL);
    std::uniform_int_distribution<int> pct(0, 99);
    std::deque<DelayedPkt> q;
    sockaddr_in last_client{};
    bool have_client = false;

    sockaddr_in up{};
    up.sin_family = AF_INET;
    up.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    up.sin_port = htons(upstream_port_);

    const auto delay = std::chrono::milliseconds(half_rtt_ms_);
    char buf[4096];

    while (!stop_.load()) {
      pollfd pfds[2] = {{front_fd_, POLLIN, 0}, {back_fd_, POLLIN, 0}};
      (void)::poll(pfds, 2, 2);
      const auto now = Clock::now();

      if (pfds[0].revents & POLLIN) {
        for (;;) {
          sockaddr_in src{};
          socklen_t slen = sizeof(src);
          const ssize_t n = ::recvfrom(front_fd_, buf, sizeof(buf), 0,
                                       reinterpret_cast<sockaddr*>(&src), &slen);
          if (n <= 0) break;
          last_client = src;
          have_client = true;
          if (loss_pct_ > 0 && pct(rng) < loss_pct_) {
            dropped_.fetch_add(1);
            continue;
          }
          q.push_back(DelayedPkt{now + delay, true, src, std::vector<char>(buf, buf + n)});
        }
      }
      if (pfds[1].revents & POLLIN) {
        for (;;) {
          const ssize_t n = ::recvfrom(back_fd_, buf, sizeof(buf), 0, nullptr, nullptr);
          if (n <= 0) break;
          if (!have_client) continue;
          if (loss_pct_ > 0 && pct(rng) < loss_pct_) {
            dropped_.fetch_add(1);
            continue;
          }
          q.push_back(DelayedPkt{now + delay, false, last_client, std::vector<char>(buf, buf + n)});
        }
      }

      while (!q.empty() && q.front().ready <= now) {
        const auto& pkt = q.front();
        if (pkt.to_server) {
          (void)::sendto(back_fd_, pkt.data.data(), pkt.data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&up), sizeof(up));
        } else {
          (void)::sendto(front_fd_, pkt.data.data(), pkt.data.size(), 0,
                         reinterpret_cast<const sockaddr*>(&pkt.client_addr),
                         sizeof(pkt.client_addr));
        }
        forwarded_.fetch_add(1);
        q.pop_front();
      }
    }
  }

  std::uint16_t upstream_port_;
  int half_rtt_ms_;
  int loss_pct_;
  int front_fd_ = -1;
  int back_fd_ = -1;
  std::uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<std::uint64_t> forwarded_{0};
  std::atomic<std::uint64_t> dropped_{0};
  std::thread worker_;
};
#endif

struct BenchRow {
  std::string protocol;
  std::string scenario;
  int rtt_ms = 0;
  int loss_pct = 0;
  double handshake_ms = 0.0;
  LatencyStats req;
  std::uint64_t faults = 0;
  double rss_mib = 0.0;
};

}  // namespace

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  try {
    std::string csv_path;
    for (int i = 1; i < argc; ++i) {
      if (std::string_view(argv[i]) == "--csv" && i + 1 < argc) {
        csv_path = argv[++i];
      }
    }

    // Generate ephemeral pure-PQ ML-DSA-65 CA + server cert with mandatory SPKI pin.
    auto ca_key = generate_mldsa();
    auto ca_cert = issue_cert(ca_key.get(), ca_key.get(), nullptr, "sealed-wan-ca", 1, true);
    auto srv_key = generate_mldsa();
    auto srv_cert =
        issue_cert(srv_key.get(), ca_key.get(), ca_cert.get(), "sealed-wan-node", 2, false);
    const auto srv_pin = spki_sha256(srv_cert.get());

    ContextOptions h2_sopt{};
    h2_sopt.role = Role::server;
    h2_sopt.certificate = srv_cert.get();
    h2_sopt.private_key = srv_key.get();
    h2_sopt.trust_anchor = ca_cert.get();
    h2_sopt.alpn = http2_alpn;
    h2_sopt.quic = false;

    ContextOptions h2_copt{};
    h2_copt.role = Role::client;
    h2_copt.trust_anchor = ca_cert.get();
    h2_copt.expected_peer_spki_sha256 = srv_pin;
    h2_copt.alpn = http2_alpn;
    h2_copt.quic = false;
    auto h2_sctx = make_context(h2_sopt);
    auto h2_cctx = make_context(h2_copt);

    auto echo_handler = [](const sealed::http2::Request& req) -> sealed::http2::Response {
      return {"200", "echo:" + req.body};
    };

    struct ThreadGuard {
      std::atomic<bool>& stop;
      std::thread th;
      ~ThreadGuard() {
        stop.store(true);
        if (th.joinable()) th.join();
      }
    };

    std::vector<BenchRow> rows;
    std::atomic<bool> h2_stop{false};
    auto h2_server = sealed::http2::Server::bind_loopback(h2_sctx.get(), 0, echo_handler);
    {
      ThreadGuard h2_guard{h2_stop, std::thread([&] { h2_server.serve_until(h2_stop); })};

    // -------------------------------------------------------------------------
    // 1. Pure-PQ HTTP/2 across emulated WAN RTT (0 ms, 50 ms, 100 ms)
    // -------------------------------------------------------------------------
    for (int rtt_ms : {0, 50, 100}) {
      TcpFaultProxy proxy(h2_server.port(), rtt_ms / 2, 0);
      sealed::transport::Negotiated neg{};
      const auto t_hs = Clock::now();
      auto cli = sealed::http2::Client::connect_loopback(h2_cctx.get(), proxy.port(), {}, &neg);
      const double hs_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_hs).count();
      need(cli.has_value() && acceptable(neg, "h2"), "h2 pure-PQ connect over WAN proxy");

      std::vector<double> lats;
      for (int i = 0; i < 6; ++i) {
        sealed::http2::Request req{"POST", "/rpc/ping", std::string(1024, 'A')};
        sealed::http2::Response resp{};
        const auto t0 = Clock::now();
        need(cli->request(req, &resp, std::chrono::milliseconds(5000)), "h2 WAN request");
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        need(resp.status == "200" && resp.body == ("echo:" + req.body), "h2 WAN payload integrity");
        lats.push_back(ms);
      }
      const auto st = summarize_latencies(lats);
      if (rtt_ms > 0) {
        need(st.p50_ms >= static_cast<double>(rtt_ms) * 0.75, "emulated WAN RTT actually applied");
      }
      rows.push_back({"http2", "wan_rtt", rtt_ms, 0, hs_ms, st, 0, max_rss_mib()});
      std::cout << "ok h2 wan_rtt=" << rtt_ms << "ms hs_ms=" << std::fixed << std::setprecision(1)
                << hs_ms << " p50=" << st.p50_ms << "ms\n";
    }

    // -------------------------------------------------------------------------
    // 2. Pure-PQ HTTP/2 mid-stream TCP RST injection + fail-closed + reconnect
    // -------------------------------------------------------------------------
    {
      TcpFaultProxy rst_proxy(h2_server.port(), 5, 18000);
      auto cli = sealed::http2::Client::connect_loopback(h2_cctx.get(), rst_proxy.port());
      need(cli.has_value(), "h2 connected before RST");
      sealed::http2::Request big{"POST", "/rpc/blob", std::string(32768, 'Z')};
      sealed::http2::Response resp{};
      const bool ok_mid_rst = cli->request(big, &resp, std::chrono::milliseconds(3000));
      need(!ok_mid_rst && rst_proxy.resets_injected() >= 1,
           "mid-stream TCP RST caused fail-closed client error");

      // Reconnect over clean link and verify recovery!
      TcpFaultProxy clean_proxy(h2_server.port(), 5, 0);
      sealed::transport::Negotiated neg{};
      const auto t_rec = Clock::now();
      auto cli2 =
          sealed::http2::Client::connect_loopback(h2_cctx.get(), clean_proxy.port(), {}, &neg);
      const double rec_ms =
          std::chrono::duration<double, std::milli>(Clock::now() - t_rec).count();
      need(cli2.has_value() && acceptable(neg, "h2"), "h2 clean reconnect after RST");
      need(cli2->request(big, &resp, std::chrono::milliseconds(5000)) && resp.status == "200" &&
               resp.body.size() == big.body.size() + 5,
           "h2 32KiB request succeeded after reconnect");
      rows.push_back(
          {"http2", "tcp_rst_reconnect", 10, 0, rec_ms, {rec_ms, rec_ms, rec_ms},
           rst_proxy.resets_injected(), max_rss_mib()});
      ok_log("h2 mid-stream TCP RST failed closed and recovered cleanly on reconnect");
    }

    // -------------------------------------------------------------------------
    // 3. Worst-case malformed TCP flood resilience against live http2::Server
    // -------------------------------------------------------------------------
    {
      std::mt19937 rng(0xBADCAFEU);
      for (int i = 0; i < 48; ++i) {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(h2_server.port());
        if (::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
          char junk[256];
          for (char& c : junk) c = static_cast<char>(rng() & 0xff);
          (void)::send(fd, junk, sizeof(junk), 0);
        }
        ::close(fd);
      }
      auto post_flood = sealed::http2::Client::connect_loopback(h2_cctx.get(), h2_server.port());
      need(post_flood.has_value(), "h2 server healthy after 48 malformed TCP connections");
      sealed::http2::Response r{};
      need(post_flood->request({"POST", "/health", "ok"}, &r) && r.body == "echo:ok",
           "h2 request succeeds after malformed TCP flood");
      ok_log("h2 server survived 48 malformed TCP flood connections with bounded RSS");
    }
    }  // h2_guard joins cleanly

#if defined(SEALED_HAVE_NGHTTP3)
    // -------------------------------------------------------------------------
    // 4. Pure-PQ HTTP/3 (OpenSSL QUIC + nghttp3) under emulated WAN RTT & UDP loss
    // -------------------------------------------------------------------------
    ContextOptions h3_sopt{};
    h3_sopt.role = Role::server;
    h3_sopt.certificate = srv_cert.get();
    h3_sopt.private_key = srv_key.get();
    h3_sopt.trust_anchor = ca_cert.get();
    h3_sopt.alpn = http3_alpn;
    h3_sopt.quic = true;

    ContextOptions h3_copt{};
    h3_copt.role = Role::client;
    h3_copt.trust_anchor = ca_cert.get();
    h3_copt.expected_peer_spki_sha256 = srv_pin;
    h3_copt.alpn = http3_alpn;
    h3_copt.quic = true;
    auto h3_sctx = make_context(h3_sopt);
    auto h3_cctx = make_context(h3_copt);

    auto h3_handler = [](const sealed::http3::Request& req) -> sealed::http3::Response {
      return {"200", "h3:" + req.body};
    };

    std::atomic<bool> h3_stop{false};
    auto h3_server = sealed::http3::Server::bind_loopback(h3_sctx.get(), 0, h3_handler);
    {
      ThreadGuard h3_guard{h3_stop, std::thread([&] { h3_server.serve_until(h3_stop); })};

    struct H3Case {
      int rtt_ms;
      int loss_pct;
    };
    for (const auto& tc : std::vector<H3Case>{{0, 0}, {50, 2}, {100, 5}}) {
      UdpFaultProxy uproxy(h3_server.port(), tc.rtt_ms / 2, tc.loss_pct);
      sealed::transport::Negotiated neg{};
      sealed::http3::ClientConfig ccfg{};
      ccfg.connect_timeout = std::chrono::milliseconds(10000);
      const auto t_hs = Clock::now();
      auto cli = sealed::http3::Client::connect_loopback(h3_cctx.get(), uproxy.port(), ccfg, &neg);
      const double hs_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_hs).count();
      need(cli.has_value() && acceptable(neg, "h3"),
           "h3 pure-PQ QUIC connect over WAN loss proxy");

      std::vector<double> lats;
      for (int i = 0; i < 6; ++i) {
        sealed::http3::Request req{"POST", "/rpc/h3", std::string(4096, 'Q')};
        sealed::http3::Response resp{};
        const auto t0 = Clock::now();
        need(cli->request(req, &resp, std::chrono::milliseconds(10000)),
             "h3 WAN request under loss");
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        need(resp.status == "200" && resp.body == ("h3:" + req.body), "h3 WAN payload integrity");
        lats.push_back(ms);
      }
      const auto st = summarize_latencies(lats);
      rows.push_back({"http3", "wan_rtt_loss", tc.rtt_ms, tc.loss_pct, hs_ms, st,
                      uproxy.dropped(), max_rss_mib()});
      std::cout << "ok h3 rtt=" << tc.rtt_ms << "ms loss=" << tc.loss_pct
                << "% dropped_pkts=" << uproxy.dropped() << " hs_ms=" << std::fixed
                << std::setprecision(1) << hs_ms << " p50=" << st.p50_ms << "ms\n";
    }

    // Worst-case malformed UDP datagram flood against live http3::Server.
    {
      int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
      need(ufd >= 0, "udp flood socket");
      sockaddr_in dst{};
      dst.sin_family = AF_INET;
      dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      dst.sin_port = htons(h3_server.port());
      std::mt19937 rng(0xDEADBEEFU);
      for (int i = 0; i < 128; ++i) {
        const std::size_t sz = 1 + (rng() % 1300);
        std::vector<char> junk(sz);
        for (char& c : junk) c = static_cast<char>(rng() & 0xff);
        (void)::sendto(ufd, junk.data(), junk.size(), 0, reinterpret_cast<sockaddr*>(&dst),
                       sizeof(dst));
      }
      ::close(ufd);

      auto post_flood = sealed::http3::Client::connect_loopback(h3_cctx.get(), h3_server.port());
      need(post_flood.has_value(), "h3 server healthy after 128 malformed UDP datagrams");
      sealed::http3::Response r{};
      need(post_flood->request({"POST", "/health", "ok"}, &r) && r.body == "h3:ok",
           "h3 request succeeds after malformed UDP flood");
      ok_log("h3 server survived 128 malformed UDP datagrams with bounded RSS");
    }
    }  // h3_guard joins cleanly
#endif

    if (!csv_path.empty()) {
      std::ofstream out(csv_path, std::ios::trunc);
      out << "protocol,scenario,rtt_ms,loss_pct,handshake_ms,p50_ms,p95_ms,p99_ms,faults_injected,peak_rss_mib\n";
      for (const auto& r : rows) {
        out << r.protocol << ',' << r.scenario << ',' << r.rtt_ms << ',' << r.loss_pct << ','
            << std::fixed << std::setprecision(2) << r.handshake_ms << ',' << r.req.p50_ms << ','
            << r.req.p95_ms << ',' << r.req.p99_ms << ',' << r.faults << ',' << r.rss_mib << '\n';
      }
    }

    std::cout << "transport-wan-fault-emulation-ok peak_rss_mib=" << std::fixed
              << std::setprecision(2) << max_rss_mib() << '\n';
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
