// Read-only controlled-dev directory snapshot server (strictly 127.0.0.1 loopback).
// Serves pure-PQ TLS 1.3 + HTTP/2 and QUIC + HTTP/3 from verified public state.

#include "sealed/network.hpp"
#include "sealed/services.hpp"

#include <openssl/ssl.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <chrono>
#include <string>
#include <string_view>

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
  sealed::services::LoopbackServiceConfig cfg;
  cfg.service_name = "sealed-authority-node";
  std::string operator_hex, checkpoint_hex;

  for (int i = 1; i < argc; ++i) {
    std::string_view a(argv[i]);
    if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
    else if (a == "--cert" && i + 1 < argc) cfg.cert_pem = argv[++i];
    else if (a == "--key" && i + 1 < argc) cfg.key_pem = argv[++i];
    else if (a == "--checkpoint-hex" && i + 1 < argc) checkpoint_hex = argv[++i];
    else if (a == "--operator-hex" && i + 1 < argc) operator_hex = argv[++i];
    else if (a == "--h2-port" && i + 1 < argc) cfg.h2_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--h3-port" && i + 1 < argc) cfg.h3_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--port-file" && i + 1 < argc) cfg.port_file = argv[++i];
    else {
      std::cerr << "usage: sealed-authority-node --data-dir <dir> --cert <pem> --key <pem> "
                   "--operator-hex <64hex> --checkpoint-hex <64hex> [--h2-port <p>] [--h3-port <p>] [--port-file <p>]\n";
      return 64;
    }
  }
  if (data_dir.empty() || cfg.cert_pem.empty() || cfg.key_pem.empty() || operator_hex.size() != 64 ||
      checkpoint_hex.size() != 64) {
    std::cerr << "missing required arguments\n";
    return 64;
  }

  try {
    auto op_bytes = sealed::services::from_hex(operator_hex);
    sealed::network::NodeId op_id{};
    std::copy_n(op_bytes.begin(), 32, op_id.begin());

    auto pin_bytes = sealed::services::from_hex(checkpoint_hex);
    sealed::network::Digest pin{};
    std::copy_n(pin_bytes.begin(), pin.size(), pin.begin());
    using namespace std::chrono;
    const auto now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    if (now <= 0) throw std::runtime_error("directory clock unavailable");
    auto rpc = sealed::services::make_authority_handler(
        sealed::network::DirectorySnapshot::open(data_dir, op_id, pin, now));
    sealed::services::serve_loopback_rpc(cfg, std::move(rpc), g_stop);
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "sealed-authority-node error: " << ex.what() << '\n';
    return 1;
  }
}
