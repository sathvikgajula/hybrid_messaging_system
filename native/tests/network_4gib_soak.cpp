// Genuine multi-process pure-PQ network 4 GiB streaming-file soak harness (V2-09 / V2-13).
// Launches 5 independent sealed-mailbox-node processes on 127.0.0.1, executes a full
// non-sparse streaming transfer (default 4 GiB = 4,294,967,296 B, or smaller --bytes for CTest)
// with real SIGKILL interruption + exact server-offset resume on both uploader and downloader
// child processes, concurrent ordinary transactional mailbox RPCs, committed-shard exact-retry
// & conflict-refusal checks, 2-of-5 storage daemon failure, and full Tink decrypt + SHA-256 match.

#include "sealed/services.hpp"
#include "sealed/streaming_files.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace sealed::services;
using namespace sealed::streaming_files;

namespace {

using Clock = std::chrono::steady_clock;

double sec_since(Clock::time_point t0) {
  return std::chrono::duration<double>(Clock::now() - t0).count();
}

double rusage_maxrss_mib(int who) {
  struct rusage ru {};
  if (::getrusage(who, &ru) != 0) return 0.0;
#if defined(__APPLE__)
  return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
#else
  return static_cast<double>(ru.ru_maxrss) / 1024.0;
#endif
}

double sample_pid_rss_mib(pid_t pid) {
  if (pid <= 0) return 0.0;
  std::string cmd = "ps -o rss= -p " + std::to_string(pid) + " 2>/dev/null";
  FILE* fp = ::popen(cmd.c_str(), "r");
  if (!fp) return 0.0;
  long kb = 0;
  if (std::fscanf(fp, "%ld", &kb) != 1) kb = 0;
  ::pclose(fp);
  return static_cast<double>(kb) / 1024.0;
}

void need(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(msg);
}

std::string hex_of(View v) { return to_hex(v); }

Digest generate_non_sparse(const fs::path& dest, std::uint64_t total_bytes) {
  std::uint64_t s[4] = {
      0x243f6a8885a308d3ULL,
      0x13198a2e03707344ULL,
      0xa4093822299f31d0ULL,
      0x082efa98ec4e6c89ULL,
  };
  auto rotl = [](std::uint64_t x, int k) { return (x << k) | (x >> (64 - k)); };
  auto next64 = [&]() -> std::uint64_t {
    const std::uint64_t res = rotl(s[1] * 5, 7) * 9;
    const std::uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl(s[3], 45);
    return res;
  };
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  need(md != nullptr && EVP_DigestInit_ex(md, EVP_sha256(), nullptr) == 1, "sha256 init");
  std::ofstream out(dest, std::ios::binary | std::ios::trunc);
  need(static_cast<bool>(out), "open input file");

  constexpr std::size_t kBuf = 1024U * 1024U;
  std::vector<std::uint64_t> words(kBuf / sizeof(std::uint64_t));
  std::uint64_t rem = total_bytes;
  while (rem > 0) {
    const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(rem, kBuf));
    const std::size_t nw = (chunk + 7) / 8;
    for (std::size_t i = 0; i < nw; ++i) words[i] = next64();
    const auto* raw = reinterpret_cast<const Byte*>(words.data());
    out.write(reinterpret_cast<const char*>(raw), static_cast<std::streamsize>(chunk));
    need(static_cast<bool>(out), "write input stream");
    need(EVP_DigestUpdate(md, raw, chunk) == 1, "sha256 update");
    rem -= chunk;
  }
  out.flush();
  out.close();
  Digest d{};
  unsigned int dlen = 0;
  need(EVP_DigestFinal_ex(md, d.data(), &dlen) == 1 && dlen == 32, "sha256 final");
  EVP_MD_CTX_free(md);
  return d;
}

struct DaemonProc {
  pid_t pid = -1;
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;
  fs::path port_file;
  sealed::transport::SpkiDigest spki{};
  std::string name;

  DaemonProc() = default;
  DaemonProc(const DaemonProc&) = delete;
  DaemonProc& operator=(const DaemonProc&) = delete;
  DaemonProc(DaemonProc&& o) noexcept
      : pid(o.pid),
        h2_port(o.h2_port),
        h3_port(o.h3_port),
        port_file(std::move(o.port_file)),
        spki(o.spki),
        name(std::move(o.name)) {
    o.pid = -1;
  }
  DaemonProc& operator=(DaemonProc&& o) noexcept {
    if (this != &o) {
      stop_clean();
      pid = o.pid;
      h2_port = o.h2_port;
      h3_port = o.h3_port;
      port_file = std::move(o.port_file);
      spki = o.spki;
      name = std::move(o.name);
      o.pid = -1;
    }
    return *this;
  }

  int stop_clean() {
    if (pid <= 0) return 0;
    ::kill(pid, SIGTERM);
    int st = 0;
    for (int i = 0; i < 100; ++i) {
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid) {
        pid = -1;
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ::kill(pid, SIGKILL);
    ::waitpid(pid, &st, 0);
    pid = -1;
    return -1;
  }

  ~DaemonProc() { (void)stop_clean(); }
};

DaemonProc spawn_mailbox_daemon(const fs::path& bin, const fs::path& data_dir,
                                const fs::path& cert_pem, const fs::path& key_pem,
                                const fs::path& port_file, const sealed::mailbox::NodeId& id,
                                const std::string& name, std::uint64_t max_shard_bytes) {
  std::error_code ec;
  fs::remove(port_file, ec);
  std::vector<std::string> args = {
      bin.string(),
      "--data-dir",
      data_dir.string(),
      "--cert",
      cert_pem.string(),
      "--key",
      key_pem.string(),
      "--port-file",
      port_file.string(),
      "--node-id-hex",
      hex_of(id),
      "--clock",
      "1000",
      "--max-shard-bytes",
      std::to_string(max_shard_bytes),
  };
  std::vector<char*> argv;
  argv.reserve(args.size() + 1);
  for (auto& s : args) argv.push_back(s.data());
  argv.push_back(nullptr);

  pid_t pid = ::fork();
  need(pid >= 0, "fork mailbox daemon failed");
  if (pid == 0) {
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    ::execv(bin.c_str(), argv.data());
    ::_exit(127);
  }

  DaemonProc d;
  d.pid = pid;
  d.port_file = port_file;
  d.spki = spki_sha256_pem(cert_pem);
  d.name = name;

  const auto deadline = Clock::now() + std::chrono::seconds(10);
  while (Clock::now() < deadline) {
    if (read_port_file(port_file, &d.h2_port, &d.h3_port) && d.h2_port != 0) {
      return d;
    }
    int st = 0;
    if (::waitpid(pid, &st, WNOHANG) == pid) {
      d.pid = -1;
      throw std::runtime_error(name + " exited prematurely");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  throw std::runtime_error(name + " timed out waiting for port file");
}

// Config file passed to uploader/downloader child processes (avoids secrets on argv!).
struct TransferNodeCfg {
  std::uint16_t h2_port = 0;
  sealed::transport::SpkiDigest spki{};
  sealed::mailbox::CapToken cap_token{};
};

void write_transfer_cfg(const fs::path& p, const fs::path& ca_cert,
                        const sealed::mailbox::ObjectId& oid, const ObjectKey& obj_key,
                        const std::array<TransferNodeCfg, 5>& nodes) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  need(static_cast<bool>(out), "write transfer cfg");
  out << ca_cert.string() << '\n';
  out << hex_of(oid) << '\n';
  out << hex_of(obj_key) << '\n';
  for (int i = 0; i < 5; ++i) {
    out << nodes[i].h2_port << ' ' << hex_of(nodes[i].spki) << ' '
        << hex_of(nodes[i].cap_token) << '\n';
  }
  out.flush();
  ::chmod(p.c_str(), 0600);
}

void read_transfer_cfg(const fs::path& p, fs::path* ca_cert, sealed::mailbox::ObjectId* oid,
                       ObjectKey* obj_key, std::array<TransferNodeCfg, 5>* nodes) {
  std::ifstream in(p);
  need(static_cast<bool>(in), "read transfer cfg");
  std::string line;
  std::getline(in, line);
  *ca_cert = line;
  std::getline(in, line);
  auto ob = from_hex(line);
  need(ob.size() == 16, "oid cfg");
  std::copy_n(ob.begin(), 16, oid->begin());
  std::getline(in, line);
  auto kb = from_hex(line);
  need(kb.size() == 32, "key cfg");
  std::copy_n(kb.begin(), 32, obj_key->begin());
  for (int i = 0; i < 5; ++i) {
    std::getline(in, line);
    std::istringstream ss(line);
    std::string spki_hex, tok_hex;
    ss >> (*nodes)[i].h2_port >> spki_hex >> tok_hex;
    auto sb = from_hex(spki_hex);
    auto tb = from_hex(tok_hex);
    need(sb.size() == 32 && tb.size() == 32, "node cfg");
    std::copy_n(sb.begin(), 32, (*nodes)[i].spki.begin());
    std::copy_n(tb.begin(), 32, (*nodes)[i].cap_token.begin());
  }
}

// Child process: streams 1 MiB chunks to all 5 mailbox nodes; supports mid-transfer SIGKILL test.
int run_uploader_child(const fs::path& cfg_path, const fs::path& shards_dir,
                       const fs::path& receipts_dir, const fs::path& stats_path,
                       std::uint64_t kill_after_chunks, int notify_fd) {
  fs::path ca_cert;
  sealed::mailbox::ObjectId oid{};
  ObjectKey obj_key{};
  std::array<TransferNodeCfg, 5> nodes{};
  read_transfer_cfg(cfg_path, &ca_cert, &oid, &obj_key, &nodes);

  std::uint64_t chunks_sent = 0;
  std::uint64_t total_net_bytes = 0;
  constexpr std::size_t kChunk = kMaxShardChunkBytes;  // 1 MiB bounded RPC chunk
  Bytes buf(kChunk);

  for (int idx = 0; idx < 5; ++idx) {
    const fs::path sp = shards_dir / ("shard-" + std::to_string(idx) + ".bin");
    const std::uint64_t total_size = fs::file_size(sp);
    ServiceClient cli(Protocol::Http2, nodes[idx].h2_port, ca_cert, nodes[idx].spki,
                      std::chrono::milliseconds(30000));
    auto head = cli.shard_head(nodes[idx].cap_token, oid, static_cast<std::uint8_t>(idx));
    if (head.exists && head.committed_size == total_size) {
      total_net_bytes += cli.total_client_bytes_sent();
      continue;
    }

    std::uint64_t off = head.partial_offset;
    need(off <= total_size, "server partial_offset exceeds shard size");
    std::ifstream in(sp, std::ios::binary);
    need(static_cast<bool>(in), "open shard for upload");
    in.seekg(static_cast<std::streamoff>(off));

    std::optional<ShardReceipt> rcpt;
    while (off < total_size) {
      const std::size_t n =
          static_cast<std::size_t>(std::min<std::uint64_t>(kChunk, total_size - off));
      in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
      need(static_cast<std::size_t>(in.gcount()) == n, "read shard chunk");
      rcpt = cli.shard_put_chunk(nodes[idx].cap_token, oid, static_cast<std::uint8_t>(idx), off,
                                 total_size, View{buf.data(), n});
      off += n;
      ++chunks_sent;

      if (kill_after_chunks > 0 && chunks_sent >= kill_after_chunks && off < total_size) {
        if (notify_fd >= 0) {
          char c = 'K';
          (void)::write(notify_fd, &c, 1);
          ::close(notify_fd);
        }
        // Stall until parent sends SIGKILL!
        for (;;) {
          ::pause();
        }
      }
    }
    need(rcpt.has_value(), "missing final ShardReceipt");
    auto wire = encode_shard_receipt_wire(*rcpt);
    std::ofstream rf(receipts_dir / ("rcpt-" + std::to_string(idx) + ".bin"),
                     std::ios::binary | std::ios::trunc);
    rf.write(reinterpret_cast<const char*>(wire.data()), static_cast<std::streamsize>(wire.size()));
    rf.flush();
    total_net_bytes += cli.total_client_bytes_sent();
  }

  std::ofstream sf(stats_path, std::ios::trunc);
  sf << total_net_bytes << ' ' << rusage_maxrss_mib(RUSAGE_SELF) << '\n';
  return 0;
}

// Child process: downloads 3 surviving shards {0, 2, 4} into ResumableEncryptedDownload.
int run_downloader_child(const fs::path& cfg_path, const fs::path& manifest_path,
                         const fs::path& dl_dir, const fs::path& stats_path,
                         std::uint64_t kill_after_chunks, int notify_fd) {
  fs::path ca_cert;
  sealed::mailbox::ObjectId oid{};
  ObjectKey obj_key{};
  std::array<TransferNodeCfg, 5> nodes{};
  read_transfer_cfg(cfg_path, &ca_cert, &oid, &obj_key, &nodes);

  auto manifest = read_manifest_file(manifest_path, obj_key);
  auto dl = ResumableEncryptedDownload::open_or_create(dl_dir, manifest, obj_key);
  const auto& m = dl.manifest();
  const std::array<int, 3> survivors = {0, 2, 4};

  std::uint64_t chunks_got = 0;
  std::uint64_t total_dl_bytes = 0;
  constexpr std::uint32_t kChunk = static_cast<std::uint32_t>(kMaxShardChunkBytes);

  for (int idx : survivors) {
    if (dl.shard_verified(idx)) continue;
    ServiceClient cli(Protocol::Http2, nodes[idx].h2_port, ca_cert, nodes[idx].spki,
                      std::chrono::milliseconds(30000));
    const std::uint64_t ssz = m.shard_sizes[idx];
    std::uint64_t off = dl.shard_offset(idx);
    while (off < ssz) {
      std::uint64_t srv_total = 0;
      auto chunk = cli.shard_get_chunk(nodes[idx].cap_token, oid, static_cast<std::uint8_t>(idx),
                                       off, kChunk, &srv_total);
      need(srv_total == ssz && !chunk.empty(), "shard_get_chunk size mismatch");
      dl.append_shard_chunk(idx, off, chunk);
      off += chunk.size();
      total_dl_bytes += chunk.size();
      ++chunks_got;

      if (kill_after_chunks > 0 && chunks_got >= kill_after_chunks && off < ssz) {
        if (notify_fd >= 0) {
          char c = 'K';
          (void)::write(notify_fd, &c, 1);
          ::close(notify_fd);
        }
        for (;;) {
          ::pause();
        }
      }
    }
    need(dl.shard_verified(idx), "expected shard verified after final chunk");
  }
  need(dl.verified_shard_count() == 3, "expected 3 committed downloaded shards");

  std::ofstream sf(stats_path, std::ios::trunc);
  sf << total_dl_bytes << ' ' << rusage_maxrss_mib(RUSAGE_SELF) << '\n';
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string mode = "orchestrate";
    fs::path work_dir;
    fs::path mailbox_bin;
    fs::path tink_helper;
    fs::path csv_path;
    fs::path cfg_path;
    fs::path shards_dir;
    fs::path receipts_dir;
    fs::path manifest_path;
    fs::path dl_dir;
    fs::path stats_path;
    std::uint64_t target_bytes = kMaxPlaintextBytes;  // 4 GiB exact default
    std::uint64_t kill_after_chunks = 0;
    int notify_fd = -1;

    for (int i = 1; i < argc; ++i) {
      std::string_view a(argv[i]);
      if (a == "--mode" && i + 1 < argc) mode = argv[++i];
      else if (a == "--work-dir" && i + 1 < argc) work_dir = argv[++i];
      else if (a == "--mailbox-bin" && i + 1 < argc) mailbox_bin = argv[++i];
      else if (a == "--tink-helper" && i + 1 < argc) tink_helper = argv[++i];
      else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
      else if (a == "--bytes" && i + 1 < argc) target_bytes = std::stoull(argv[++i]);
      else if (a == "--cfg" && i + 1 < argc) cfg_path = argv[++i];
      else if (a == "--shards-dir" && i + 1 < argc) shards_dir = argv[++i];
      else if (a == "--receipts-dir" && i + 1 < argc) receipts_dir = argv[++i];
      else if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
      else if (a == "--dl-dir" && i + 1 < argc) dl_dir = argv[++i];
      else if (a == "--stats" && i + 1 < argc) stats_path = argv[++i];
      else if (a == "--kill-after-chunks" && i + 1 < argc) kill_after_chunks = std::stoull(argv[++i]);
      else if (a == "--notify-fd" && i + 1 < argc) notify_fd = std::stoi(argv[++i]);
      else {
        std::cerr << "unknown arg: " << a << '\n';
        return 64;
      }
    }

    if (mode == "uploader") {
      return run_uploader_child(cfg_path, shards_dir, receipts_dir, stats_path, kill_after_chunks,
                                notify_fd);
    }
    if (mode == "downloader") {
      return run_downloader_child(cfg_path, manifest_path, dl_dir, stats_path, kill_after_chunks,
                                  notify_fd);
    }

    need(!work_dir.empty() && !mailbox_bin.empty(), "--work-dir and --mailbox-bin are required");
    const fs::path self_bin = fs::canonical(argv[0]);

    std::error_code ec;
    fs::remove_all(work_dir, ec);
    fs::create_directories(work_dir / "pki");
    fs::create_directories(work_dir / "receipts");
    fs::create_directories(work_dir / "download");

    const double mib = static_cast<double>(target_bytes) / (1024.0 * 1024.0);
    std::cout << std::fixed << std::setprecision(2);
    std::cout << "network_soak_bytes=" << target_bytes << " (" << mib << " MiB)\n";

    // 1. Provision controlled-dev ML-DSA-65 PKI and launch 5 independent mailbox daemons.
    const fs::path ca_cert = work_dir / "pki" / "ca.crt.pem";
    const fs::path ca_key = work_dir / "pki" / "ca.key.pem";
    generate_ca_files(ca_cert, ca_key, "sealed-net-soak-ca");

    std::vector<DaemonProc> nodes;
    nodes.reserve(5);
    std::array<Bytes, 5> shard_vks{};
    for (int i = 0; i < 5; ++i) {
      const fs::path cert = work_dir / "pki" / ("mb-" + std::to_string(i) + ".crt.pem");
      const fs::path key = work_dir / "pki" / ("mb-" + std::to_string(i) + ".key.pem");
      issue_node_cert_files(ca_cert, ca_key, cert, key, "sealed-mailbox-" + std::to_string(i),
                            100 + i);
      sealed::mailbox::NodeId nid{};
      nid.fill(static_cast<Byte>(0x50 + i));
      nodes.push_back(spawn_mailbox_daemon(
          mailbox_bin, work_dir / ("node-" + std::to_string(i)), cert, key,
          work_dir / ("node-" + std::to_string(i) + ".ports"), nid,
          "mailbox-" + std::to_string(i), 2147483648ULL));
      ServiceClient cli(Protocol::Http2, nodes.back().h2_port, ca_cert, nodes.back().spki);
      need(cli.health(), "mailbox daemon health failed");
      auto info = cli.mailbox_info();
      shard_vks[i] = info.shard_verify_key;
    }

    // 2. Generate non-sparse input, encrypt via Tink helper (or OpenSSL), and stripe 3-of-5 RS.
    StreamOptions sopts{};
    if (!tink_helper.empty()) {
      sopts.backend = StreamBackend::TinkHelperProcess;
      sopts.tink_helper_path = tink_helper;
    } else {
      sopts.backend = StreamBackend::OpenSSLStreaming;
    }
    const fs::path src = work_dir / "input.bin";
    auto t0 = Clock::now();
    const Digest src_sha = generate_non_sparse(src, target_bytes);
    const double t_gen = sec_since(t0);
    std::cout << "stage_generate_sec=" << t_gen << " mib_per_s=" << (mib / std::max(1e-6, t_gen))
              << " sha256=" << hex_of(src_sha) << '\n';

    const auto obj_key = fresh_object_key();
    const auto obj_id = fresh_object_id();
    const fs::path obj_dir = work_dir / "object";

    t0 = Clock::now();
    const auto manifest =
        seal_and_shard_resumable(obj_dir, obj_id, obj_key, src, sopts, TransferPhase::Completed);
    const double t_seal_shard = sec_since(t0);
    const auto amp = compute_amplification(manifest);
    const std::uint64_t shard_sz = manifest.shard_sizes[0];
    std::cout << "stage_seal_and_shard_sec=" << t_seal_shard
              << " mib_per_s=" << (mib / std::max(1e-6, t_seal_shard))
              << " shard_size=" << shard_sz
              << " shard_total=" << amp.total_shard_bytes << " ct_ratio=" << std::setprecision(6)
              << amp.ciphertext_ratio << " shard_ratio=" << amp.shard_ratio << std::setprecision(2)
              << '\n';

    // Delete plaintext input and monolithic ciphertext immediately so recovery is strictly network-only
    // and peak workspace disk usage stays bounded.
    fs::remove(src);
    fs::remove(obj_dir / "object.ct");

    // 3. Issue per-node shard capabilities (commitment-only on disk).
    std::array<TransferNodeCfg, 5> tcfg{};
    const auto shard_scopes = static_cast<std::uint8_t>(sealed::mailbox::Scope::put) |
                              static_cast<std::uint8_t>(sealed::mailbox::Scope::get) |
                              static_cast<std::uint8_t>(sealed::mailbox::Scope::receipt);
    for (int i = 0; i < 5; ++i) {
      ServiceClient cli(Protocol::Http2, nodes[i].h2_port, ca_cert, nodes[i].spki);
      tcfg[i].h2_port = nodes[i].h2_port;
      tcfg[i].spki = nodes[i].spki;
      tcfg[i].cap_token = cli.shard_issue(obj_id, shard_scopes, 86400, manifest.shard_sizes[i] + 4096);
    }
    const fs::path cfg_file = work_dir / "transfer.cfg";
    write_transfer_cfg(cfg_file, ca_cert, obj_id, obj_key, tcfg);

    // 4. Start concurrent ordinary transactional mailbox RPC traffic on mailbox-0 during upload.
    std::atomic<bool> stop_ordinary{false};
    std::atomic<std::uint32_t> ordinary_ok{0};
    std::atomic<std::uint32_t> ordinary_err{0};
    std::vector<double> ordinary_ms;
    std::thread ordinary_thr([&] {
      try {
        ServiceClient cli(Protocol::Http2, nodes[0].h2_port, ca_cert, nodes[0].spki);
        const Bytes msg(1024, 0xAB);
        std::uint32_t seq = 0;
        while (!stop_ordinary.load()) {
          sealed::mailbox::ObjectId moid{};
          moid[0] = 0xEE;
          moid[12] = static_cast<Byte>((seq >> 24) & 0xff);
          moid[13] = static_cast<Byte>((seq >> 16) & 0xff);
          moid[14] = static_cast<Byte>((seq >> 8) & 0xff);
          moid[15] = static_cast<Byte>(seq & 0xff);
          const auto t_op = Clock::now();
          auto cap = cli.mailbox_issue(moid, shard_scopes, 86400, 4096, 2, 4);
          auto r = cli.mailbox_put(cap, moid, msg);
          auto got = cli.mailbox_get(cap, moid);
          const double dt = std::chrono::duration<double, std::milli>(Clock::now() - t_op).count();
          if (got == msg && r.size == msg.size()) {
            ordinary_ms.push_back(dt);
            ++ordinary_ok;
          } else {
            ++ordinary_err;
          }
          ++seq;
          std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
      } catch (...) {
        ++ordinary_err;
      }
    });

    // Helper to spawn uploader/downloader child, optionally SIGKILLing it on notification.
    auto run_child = [&](const std::string& child_mode, std::uint64_t kill_chunks,
                         const fs::path& stats_out) {
      int npipe[2]{-1, -1};
      if (kill_chunks > 0) need(::pipe(npipe) == 0, "notify pipe");

      std::vector<std::string> args = {
          self_bin.string(), "--mode", child_mode, "--cfg", cfg_file.string(),
          "--shards-dir", (obj_dir / "shards").string(), "--receipts-dir",
          (work_dir / "receipts").string(), "--manifest", (obj_dir / "manifest.bin").string(),
          "--dl-dir", (work_dir / "download").string(), "--stats", stats_out.string(),
      };
      if (kill_chunks > 0) {
        args.push_back("--kill-after-chunks");
        args.push_back(std::to_string(kill_chunks));
        args.push_back("--notify-fd");
        args.push_back(std::to_string(npipe[1]));
      }
      std::vector<char*> cargv;
      for (auto& s : args) cargv.push_back(s.data());
      cargv.push_back(nullptr);

      pid_t pid = ::fork();
      need(pid >= 0, "fork transfer child");
      if (pid == 0) {
        if (kill_chunks > 0) ::close(npipe[0]);
        ::execv(self_bin.c_str(), cargv.data());
        ::_exit(127);
      }
      if (kill_chunks > 0) {
        ::close(npipe[1]);
        char sig_byte = 0;
        ssize_t n = ::read(npipe[0], &sig_byte, 1);
        ::close(npipe[0]);
        need(n == 1 && sig_byte == 'K', "expected child ready-for-SIGKILL signal");
        ::kill(pid, SIGKILL);
        int st = 0;
        need(::waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL,
             "expected child killed by SIGKILL");
        return;
      }
      int st = 0;
      need(::waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
           child_mode + " child failed");
    };

    // 5. Phase A: Interrupted upload (commit shard 0 + partway through shard 1, then real SIGKILL).
    const std::uint64_t chunks_per_shard =
        (shard_sz + kMaxShardChunkBytes - 1) / kMaxShardChunkBytes;
    const std::uint64_t upload_kill_at = chunks_per_shard + std::max<std::uint64_t>(1, chunks_per_shard / 2);

    t0 = Clock::now();
    run_child("uploader", upload_kill_at, work_dir / "up-kill.stats");

    // Verify server HEAD shows shard 0 committed and shard 1 partially persisted!
    {
      ServiceClient c0(Protocol::Http2, nodes[0].h2_port, ca_cert, nodes[0].spki);
      auto h0 = c0.shard_head(tcfg[0].cap_token, obj_id, 0);
      need(h0.exists && h0.committed_size == manifest.shard_sizes[0],
           "shard 0 should be committed before SIGKILL");

      // Test exact-byte retry AND conflicting-byte refusal on already-committed shard 0!
      const fs::path s0p = obj_dir / "shards" / "shard-0.bin";
      const std::size_t tail_len =
          static_cast<std::size_t>(std::min<std::uint64_t>(4096, manifest.shard_sizes[0]));
      const std::uint64_t tail_off = manifest.shard_sizes[0] - tail_len;
      Bytes tail(tail_len);
      {
        std::ifstream in(s0p, std::ios::binary);
        in.seekg(static_cast<std::streamoff>(tail_off));
        in.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tail_len));
      }
      auto retry_rcpt =
          c0.shard_put_chunk(tcfg[0].cap_token, obj_id, 0, tail_off, manifest.shard_sizes[0], tail);
      need(retry_rcpt.has_value() && verify_shard_receipt(*retry_rcpt, shard_vks[0]),
           "exact-byte committed shard retry failed");
      Bytes bad_tail = tail;
      bad_tail[0] ^= 0x5A;
      bool conflict_refused = false;
      try {
        (void)c0.shard_put_chunk(tcfg[0].cap_token, obj_id, 0, tail_off, manifest.shard_sizes[0],
                                 bad_tail);
      } catch (...) {
        conflict_refused = true;
      }
      need(conflict_refused, "conflicting-byte committed shard retry must fail closed");

      ServiceClient c1(Protocol::Http2, nodes[1].h2_port, ca_cert, nodes[1].spki);
      auto h1 = c1.shard_head(tcfg[1].cap_token, obj_id, 1);
      need(!h1.exists && h1.partial_offset > 0 && h1.partial_offset < manifest.shard_sizes[1],
           "shard 1 should report exact persisted partial offset after uploader SIGKILL");
    }

    // 6. Phase B: Relaunch uploader child -> resumes shard 1 from exact offset, uploads 2..4.
    const fs::path up_stats = work_dir / "up-resume.stats";
    run_child("uploader", 0, up_stats);
    const double t_upload_total = sec_since(t0);

    stop_ordinary.store(true);
    ordinary_thr.join();
    need(ordinary_err.load() == 0 && ordinary_ok.load() > 0, "concurrent ordinary mailbox traffic");

    std::uint64_t up_resume_net_bytes = 0;
    double up_rss_mib = 0.0;
    {
      std::ifstream sf(up_stats);
      sf >> up_resume_net_bytes >> up_rss_mib;
    }

    // Verify all 5 offline ML-DSA-65 ShardReceipts against each daemon's verify key.
    for (int i = 0; i < 5; ++i) {
      const fs::path rp = work_dir / "receipts" / ("rcpt-" + std::to_string(i) + ".bin");
      std::ifstream in(rp, std::ios::binary);
      Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      auto rcpt = decode_shard_receipt_wire(raw);
      need(verify_shard_receipt(rcpt, shard_vks[i]), "offline ML-DSA ShardReceipt verify failed");
      need(rcpt.total_size == manifest.shard_sizes[i] && rcpt.shard_sha256 == manifest.shard_sha256[i],
           "ShardReceipt digest/size mismatch");
    }

    // Sample live daemon RSS before shutting down 2 storage nodes.
    double max_daemon_rss_mib = 0.0;
    for (const auto& d : nodes) {
      max_daemon_rss_mib = std::max(max_daemon_rss_mib, sample_pid_rss_mib(d.pid));
    }

    std::sort(ordinary_ms.begin(), ordinary_ms.end());
    const double ord_p50 = ordinary_ms[ordinary_ms.size() / 2];
    const double ord_p95 = ordinary_ms[std::min(ordinary_ms.size() - 1, (ordinary_ms.size() * 95) / 100)];
    std::cout << "stage_upload_sigkill_resume_sec=" << t_upload_total
              << " shard_gib_per_s=" << ((static_cast<double>(amp.total_shard_bytes) / (1024.0 * 1024.0)) / std::max(1e-6, t_upload_total))
              << " MiB/s ordinary_rpc_ok=" << ordinary_ok.load()
              << " ord_p50_ms=" << ord_p50 << " ord_p95_ms=" << ord_p95
              << " uploader_rss_mib=" << up_rss_mib << " max_daemon_rss_mib=" << max_daemon_rss_mib
              << '\n';

    // Delete local source shards so download MUST come strictly over the network.
    fs::remove_all(obj_dir / "shards");

    // 7. Kill 2 of 5 storage daemons (mailbox-1 and mailbox-3) and verify clean exit 0.
    need(nodes[1].stop_clean() == 0, "mailbox-1 clean SIGTERM");
    need(nodes[3].stop_clean() == 0, "mailbox-3 clean SIGTERM");

    // 8. Interrupted network download from 3 surviving nodes {0, 2, 4}: SIGKILL mid-shard-2 -> resume!
    const std::uint64_t dl_kill_at = chunks_per_shard + std::max<std::uint64_t>(1, chunks_per_shard / 2);
    t0 = Clock::now();
    run_child("downloader", dl_kill_at, work_dir / "dl-kill.stats");

    // Confirm zero plaintext artifacts exist in download dir after SIGKILL.
    for (const auto& entry : fs::recursive_directory_iterator(work_dir / "download")) {
      const auto fname = entry.path().filename().string();
      need(fname.find("plain") == std::string::npos && fname.find("recovered") == std::string::npos,
           "unexpected plaintext file during encrypted download");
    }

    const fs::path dl_stats = work_dir / "dl-resume.stats";
    run_child("downloader", 0, dl_stats);
    const double t_download_total = sec_since(t0);

    std::uint64_t dl_resume_bytes = 0;
    double dl_rss_mib = 0.0;
    {
      std::ifstream sf(dl_stats);
      sf >> dl_resume_bytes >> dl_rss_mib;
    }
    for (const auto& d : nodes) {
      if (d.pid > 0) {
        max_daemon_rss_mib = std::max(max_daemon_rss_mib, sample_pid_rss_mib(d.pid));
      }
    }
    std::cout << "stage_download_3of5_sigkill_resume_sec=" << t_download_total
              << " mib_per_s=" << ((static_cast<double>(shard_sz * 3ULL) / (1024.0 * 1024.0)) / std::max(1e-6, t_download_total))
              << " downloader_rss_mib=" << dl_rss_mib << " max_daemon_rss_mib=" << max_daemon_rss_mib
              << '\n';

    // 9. Reconstruct + Tink-decrypt from the 3 network-downloaded shards + verify exact SHA-256!
    const fs::path recovered = work_dir / "recovered.bin";
    t0 = Clock::now();
    {
      auto dl = ResumableEncryptedDownload::open_or_create(work_dir / "download", manifest, obj_key);
      (void)dl.finalize_and_open(recovered, sopts);
    }
    const double t_reconstruct = sec_since(t0);

    std::uint64_t rec_size = 0;
    const Digest rec_sha = hash_file_streaming(recovered, &rec_size);
    need(rec_size == target_bytes && rec_sha == src_sha, "recovered SHA-256 mismatch");

    // 10. Cleanly shut down remaining 3 storage daemons and assert exit code 0.
    need(nodes[0].stop_clean() == 0, "mailbox-0 clean SIGTERM");
    need(nodes[2].stop_clean() == 0, "mailbox-2 clean SIGTERM");
    need(nodes[4].stop_clean() == 0, "mailbox-4 clean SIGTERM");

    const double parent_rss = rusage_maxrss_mib(RUSAGE_SELF);
    const double child_rss = rusage_maxrss_mib(RUSAGE_CHILDREN);
    std::cout << "stage_reconstruct_decrypt_sec=" << t_reconstruct
              << " mib_per_s=" << (mib / std::max(1e-6, t_reconstruct))
              << " recovered_bytes=" << rec_size << " sha256_match=true"
              << " parent_rss_mib=" << parent_rss << " max_child_rss_mib=" << child_rss
              << " max_daemon_rss_mib=" << max_daemon_rss_mib << '\n';

    if (!csv_path.empty()) {
      std::ofstream csv(csv_path, std::ios::trunc);
      csv << "stage,target_bytes,transferred_bytes,wall_sec,mib_per_s,rss_mib,note\n";
      csv << "generate," << target_bytes << "," << target_bytes << "," << t_gen << ","
          << (mib / std::max(1e-6, t_gen)) << "," << parent_rss << ",non-sparse-xoshiro256\n";
      csv << "seal_and_shard," << target_bytes << "," << amp.total_shard_bytes << ","
          << t_seal_shard << "," << (mib / std::max(1e-6, t_seal_shard)) << "," << parent_rss
          << ",tink_3of5_rs_amp=" << std::fixed << std::setprecision(6) << amp.shard_ratio << "\n";
      csv << "network_upload_5nodes_sigkill_resume," << target_bytes << ","
          << amp.total_shard_bytes << "," << t_upload_total << ","
          << ((static_cast<double>(amp.total_shard_bytes) / (1024.0 * 1024.0)) /
              std::max(1e-6, t_upload_total))
          << "," << std::setprecision(2) << std::max(up_rss_mib, max_daemon_rss_mib)
          << ",ordinary_ok=" << ordinary_ok.load() << ";ord_p50_ms=" << ord_p50
          << ";ord_p95_ms=" << ord_p95 << ";max_daemon_rss_mib=" << max_daemon_rss_mib << "\n";
      csv << "network_download_3of5_sigkill_resume," << target_bytes << ","
          << (shard_sz * 3ULL) << "," << t_download_total << ","
          << ((static_cast<double>(shard_sz * 3ULL) / (1024.0 * 1024.0)) /
              std::max(1e-6, t_download_total))
          << "," << std::max(dl_rss_mib, max_daemon_rss_mib) << ",2_of_5_daemons_killed\n";
      csv << "reconstruct_and_tink_decrypt," << target_bytes << "," << rec_size << ","
          << t_reconstruct << "," << (mib / std::max(1e-6, t_reconstruct)) << ","
          << std::max(parent_rss, child_rss) << ",sha256_match=true\n";
    }

    fs::remove_all(work_dir, ec);
    std::cout << "network-4gib-soak-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
