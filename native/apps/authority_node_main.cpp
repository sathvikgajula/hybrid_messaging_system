// Standalone controlled-dev Directory Authority node (strictly 127.0.0.1 loopback).
// Serves pure-PQ TLS 1.3 + HTTP/2 and QUIC + HTTP/3 over durable atomic Directory storage.

#include "sealed/http2.hpp"
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif
#include "sealed/network.hpp"
#include "sealed/services.hpp"
#include "sealed/transport.hpp"

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

namespace {
std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop.store(true, std::memory_order_relaxed); }
}  // namespace

int main(int argc, char** argv) {
  OPENSSL_init_ssl(0, nullptr);
  std::signal(SIGTERM, on_signal);
  std::signal(SIGINT, on_signal);
  std::signal(SIGPIPE, SIG_IGN);

  std::filesystem::path data_dir;
  std::filesystem::path cert_pem;
  std::filesystem::path key_pem;
  std::filesystem::path port_file;
  std::string operator_hex;
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;
  std::uint64_t clock_s = 1000;

  for (int i = 1; i < argc; ++i) {
    std::string_view a(argv[i]);
    if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
    else if (a == "--cert" && i + 1 < argc) cert_pem = argv[++i];
    else if (a == "--key" && i + 1 < argc) key_pem = argv[++i];
    else if (a == "--operator-hex" && i + 1 < argc) operator_hex = argv[++i];
    else if (a == "--h2-port" && i + 1 < argc) h2_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--h3-port" && i + 1 < argc) h3_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--port-file" && i + 1 < argc) port_file = argv[++i];
    else if (a == "--clock" && i + 1 < argc) clock_s = std::stoull(argv[++i]);
    else {
      std::cerr << "usage: sealed-authority-node --data-dir <dir> --cert <pem> --key <pem> "
                   "--operator-hex <64hex> [--h2-port <p>] [--h3-port <p>] [--port-file <p>] [--clock <s>]\n";
      return 64;
    }
  }
  if (data_dir.empty() || cert_pem.empty() || key_pem.empty() || operator_hex.size() != 64) {
    std::cerr << "missing required arguments\n";
    return 64;
  }

  try {
    auto op_bytes = sealed::services::from_hex(operator_hex);
    sealed::network::NodeId op_id{};
    std::copy_n(op_bytes.begin(), 32, op_id.begin());

    auto dir = std::filesystem::exists(data_dir / "operator.id")
                   ? sealed::network::Directory::open(data_dir, op_id)
                   : sealed::network::Directory::create(data_dir, op_id);
    dir.set_clock(clock_s);

    auto cert = sealed::services::load_x509_pem(cert_pem);
    auto key = sealed::services::load_pkey_pem(key_pem);

    auto h2_ctx = sealed::transport::make_context({
        .role = sealed::transport::Role::server,
        .certificate = cert.get(),
        .private_key = key.get(),
        .alpn = sealed::transport::http2_alpn,
        .quic = false,
    });

    std::mutex mu;
    auto rpc = sealed::services::make_authority_handler(dir, mu);

    auto h2_srv = sealed::http2::Server::bind_loopback(
        h2_ctx.get(), h2_port,
        [&rpc](const sealed::http2::Request& r) {
          auto resp = rpc({r.method, r.path, r.body});
          return sealed::http2::Response{std::move(resp.status), std::move(resp.body)};
        },
        {.max_body = 512U * 1024U});

    std::uint16_t bound_h3 = 0;
#if defined(SEALED_HAVE_NGHTTP3)
    auto h3_ctx = sealed::transport::make_context({
        .role = sealed::transport::Role::server,
        .certificate = cert.get(),
        .private_key = key.get(),
        .alpn = sealed::transport::http3_alpn,
        .quic = true,
    });
    auto h3_srv = sealed::http3::Server::bind_loopback(
        h3_ctx.get(), h3_port,
        [&rpc](const sealed::http3::Request& r) {
          auto resp = rpc({r.method, r.path, r.body});
          return sealed::http3::Response{std::move(resp.status), std::move(resp.body)};
        },
        {.max_body = 512U * 1024U});
    bound_h3 = h3_srv.port();
#endif

    if (!port_file.empty()) {
      sealed::services::write_port_file(port_file, h2_srv.port(), bound_h3);
    }
    std::cerr << "sealed-authority-node listening loopback h2=" << h2_srv.port()
              << " h3=" << bound_h3 << '\n';

#if defined(SEALED_HAVE_NGHTTP3)
    std::thread h3_thread([&] { h3_srv.serve_until(g_stop); });
    h2_srv.serve_until(g_stop);
    h3_thread.join();
#else
    h2_srv.serve_until(g_stop);
#endif
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "sealed-authority-node error: " << ex.what() << '\n';
    return 1;
  }
}
