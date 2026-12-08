// Standalone controlled-dev Witness node (strictly 127.0.0.1 loopback).
// Serves pure-PQ TLS 1.3 + HTTP/2 and QUIC + HTTP/3 over durable WitnessNode storage.

#include "sealed/network.hpp"
#include "sealed/services.hpp"

#include <openssl/ssl.h>

#include <atomic>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <mutex>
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
  cfg.service_name = "sealed-witness-node";

  for (int i = 1; i < argc; ++i) {
    std::string_view a(argv[i]);
    if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
    else if (a == "--cert" && i + 1 < argc) cfg.cert_pem = argv[++i];
    else if (a == "--key" && i + 1 < argc) cfg.key_pem = argv[++i];
    else if (a == "--h2-port" && i + 1 < argc) cfg.h2_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--h3-port" && i + 1 < argc) cfg.h3_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--port-file" && i + 1 < argc) cfg.port_file = argv[++i];
    else {
      std::cerr << "usage: sealed-witness-node --data-dir <dir> --cert <pem> --key <pem> "
                   "[--h2-port <p>] [--h3-port <p>] [--port-file <p>]\n";
      return 64;
    }
  }
  if (data_dir.empty() || cfg.cert_pem.empty() || cfg.key_pem.empty()) {
    std::cerr << "missing required arguments\n";
    return 64;
  }

  try {
    auto witness = sealed::network::WitnessNode::open(data_dir);
    std::mutex mu;
    sealed::services::serve_loopback_rpc(cfg, sealed::services::make_witness_handler(witness, mu), g_stop);
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "sealed-witness-node error: " << ex.what() << '\n';
    return 1;
  }
}
