// Standalone controlled-dev Mailbox & Encrypted Shard Storage node (strictly 127.0.0.1 loopback).
// Backed by transactional SQLite WAL mailbox.db + bounded-chunk (<= 1 MiB) encrypted ShardStore,
// serving pure-PQ TLS 1.3 + HTTP/2 and QUIC + HTTP/3 simultaneously.

#include "sealed/mailbox.hpp"
#include "sealed/services.hpp"

#include <openssl/ssl.h>

#include <algorithm>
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
  cfg.service_name = "sealed-mailbox-node";
  cfg.max_body = sealed::services::kMaxShardChunkBytes + 4096U;
  std::string node_id_hex;
  std::uint64_t clock_s = 1000;
  std::uint64_t max_shard_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;

  for (int i = 1; i < argc; ++i) {
    std::string_view a(argv[i]);
    if (a == "--data-dir" && i + 1 < argc) data_dir = argv[++i];
    else if (a == "--cert" && i + 1 < argc) cfg.cert_pem = argv[++i];
    else if (a == "--key" && i + 1 < argc) cfg.key_pem = argv[++i];
    else if (a == "--node-id-hex" && i + 1 < argc) node_id_hex = argv[++i];
    else if (a == "--h2-port" && i + 1 < argc) cfg.h2_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--h3-port" && i + 1 < argc) cfg.h3_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
    else if (a == "--bind" && i + 1 < argc) cfg.bind_host = argv[++i];
    else if (a == "--port-file" && i + 1 < argc) cfg.port_file = argv[++i];
    else if (a == "--clock" && i + 1 < argc) clock_s = std::stoull(argv[++i]);
    else if (a == "--max-shard-bytes" && i + 1 < argc) max_shard_bytes = std::stoull(argv[++i]);
    else {
      std::cerr << "usage: sealed-mailbox-node --data-dir <dir> --cert <pem> --key <pem> "
                   "--node-id-hex <64hex> [--bind <127.0.0.1|rfc1918>] [--h2-port <p>] "
                   "[--h3-port <p>] [--port-file <p>] [--clock <s>] [--max-shard-bytes <n>]\n";
      return 64;
    }
  }
  if (data_dir.empty() || cfg.cert_pem.empty() || cfg.key_pem.empty() || node_id_hex.size() != 64) {
    std::cerr << "missing required arguments\n";
    return 64;
  }

  try {
    auto id_bytes = sealed::services::from_hex(node_id_hex);
    sealed::mailbox::NodeId node_id{};
    std::copy_n(id_bytes.begin(), 32, node_id.begin());

    std::filesystem::create_directories(data_dir);
    auto mb_dir = data_dir / "mailbox";
    auto mb = std::filesystem::exists(mb_dir / "mailbox.db")
                  ? sealed::mailbox::Node::reopen(mb_dir, node_id)
                  : sealed::mailbox::Node::provision(mb_dir, node_id);
    mb.set_clock(clock_s);

    auto shards = sealed::services::ShardStore::open_or_create(data_dir / "shardstore", node_id,
                                                               max_shard_bytes);
    shards.set_clock(clock_s);

    std::mutex mu;
    sealed::services::serve_loopback_rpc(
        cfg, sealed::services::make_mailbox_handler(mb, shards, mu), g_stop);
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "sealed-mailbox-node error: " << ex.what() << '\n';
    return 1;
  }
}
