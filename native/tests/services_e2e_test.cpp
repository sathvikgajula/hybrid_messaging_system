#include "sealed/preview_transport.hpp"
#include "sealed/preview_witness.hpp"
#include "../apps/mailbox_storage.hpp"
#include "sealed/call_signal.hpp"
// Multi-process controlled-network integration test (V2-07 / V2-08 / V2-13):
// Launches 10 independent OS daemon processes over 127.0.0.1 loopback:
//   1 x sealed-authority-node
//   4 x sealed-witness-node (3-of-4 Byzantine witness quorum)
//   5 x sealed-mailbox-node (transactional SQLite WAL mailbox + bounded chunked encrypted shards)
// Exercises real cross-process pure-PQ HTTP/2 and HTTP/3 with mandatory SPKI pins,
// offline ML-DSA-65 receipts, 3-of-5 chunked shard upload/download with 2 nodes killed,
// and both abrupt witness termination and graceful service restart.

#include "sealed/http2.hpp"
#if defined(SEALED_HAVE_NGHTTP3)
#include "sealed/http3.hpp"
#endif
#include "sealed/mailbox.hpp"
#include "sealed/network.hpp"
#include "sealed/services.hpp"
#include "sealed/streaming_files.hpp"
#include "soak_workspace.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed::services;

namespace {

std::uint64_t wall_seconds() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

void expect(bool ok, const char* msg) {
  if (!ok) {
    throw std::runtime_error(std::string("services-e2e failed: ") + msg);
  }
  std::cout << "ok " << msg << '\n';
}

struct DaemonProc {
  pid_t pid = -1;
  fs::path port_file;
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;

  DaemonProc() = default;
  DaemonProc(const DaemonProc&) = delete;
  DaemonProc& operator=(const DaemonProc&) = delete;
  DaemonProc(DaemonProc&& o) noexcept
      : pid(o.pid), port_file(std::move(o.port_file)), h2_port(o.h2_port), h3_port(o.h3_port) {
    o.pid = -1;
  }
  DaemonProc& operator=(DaemonProc&& o) noexcept {
    if (this != &o) {
      if (pid > 0) {
        ::kill(pid, SIGTERM);
        int st = 0;
        (void)::waitpid(pid, &st, 0);
      }
      pid = o.pid;
      port_file = std::move(o.port_file);
      h2_port = o.h2_port;
      h3_port = o.h3_port;
      o.pid = -1;
    }
    return *this;
  }

  void stop_and_wait() {
    if (pid <= 0) return;
    expect(::kill(pid, SIGTERM) == 0, "request daemon stop");
    int status = 0;
    pid_t reaped;
    do {
      reaped = ::waitpid(pid, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    const auto expected = pid;
    pid = -1;
    expect(reaped == expected && WIFEXITED(status) && WEXITSTATUS(status) == 0,
           "daemon exited cleanly with code 0");
  }

  void crash_and_wait() {
    expect(pid > 0 && ::kill(pid, SIGKILL) == 0, "interrupt service process");
    int status = 0;
    pid_t reaped;
    do {
      reaped = ::waitpid(pid, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    const auto expected = pid;
    pid = -1;
    expect(reaped == expected && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
           "service exited by SIGKILL");
  }

  ~DaemonProc() {
    if (pid > 0) {
      ::kill(pid, SIGTERM);
      int status = 0;
      (void)::waitpid(pid, &status, 0);
      pid = -1;
    }
  }
};

DaemonProc spawn_daemon(const fs::path& exe, const std::vector<std::string>& args,
                        const fs::path& port_file) {
  std::error_code ec;
  fs::remove(port_file, ec);

  std::vector<std::string> full_args;
  full_args.push_back(exe.string());
  full_args.insert(full_args.end(), args.begin(), args.end());
  full_args.push_back("--port-file");
  full_args.push_back(port_file.string());

  std::vector<char*> argv;
  argv.reserve(full_args.size() + 1);
  for (auto& s : full_args) argv.push_back(s.data());
  argv.push_back(nullptr);

  pid_t pid = ::fork();
  expect(pid >= 0, "fork daemon");
  if (pid == 0) {
    ::execv(exe.c_str(), argv.data());
    std::_Exit(127);
  }

  DaemonProc proc;
  proc.pid = pid;
  proc.port_file = port_file;

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (std::chrono::steady_clock::now() < deadline) {
    if (read_port_file(port_file, &proc.h2_port, &proc.h3_port) && proc.h2_port != 0) {
      return proc;
    }
    int status = 0;
    if (::waitpid(pid, &status, WNOHANG) == pid) {
      proc.pid = -1;
      throw std::runtime_error("daemon exited prematurely before writing port file: " +
                               exe.string());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  throw std::runtime_error("timed out waiting for daemon port file: " + port_file.string());
}

template <class Client, class Response>
void check_public_routes(std::uint16_t port, const fs::path& ca_cert,
                         const sealed::transport::SpkiDigest& spki, bool quic,
                         const sealed::network::DirectoryCheckpoint& checkpoint) {
  auto ca = load_x509_pem(ca_cert);
  auto ctx = sealed::transport::make_context({
      .role = sealed::transport::Role::client,
      .trust_anchor = ca.get(),
      .expected_peer_spki_sha256 = spki,
      .alpn = quic ? sealed::transport::http3_alpn : sealed::transport::http2_alpn,
      .quic = quic,
  });
  auto client = Client::connect_loopback(ctx.get(), port);
  expect(client.has_value(), "connected to pinned directory");
  for (auto path : {"/v2/directory/publish", "/v2/directory/revoke", "/v2/directory/checkpoint"}) {
    Response denied;
    expect(client->request({"POST", path, "unused"}, &denied) && denied.status == "403" &&
               denied.body == "read-only", "directory rejects network writes before decoding");
  }
  Response allowed;
  const auto wire = sealed::network::encode_checkpoint_wire(checkpoint);
  expect(client->request({"GET", "/v2/directory/checkpoint", ""}, &allowed) &&
             allowed.status == "200" && allowed.body.size() == wire.size() &&
             allowed.body == std::string(reinterpret_cast<const char*>(wire.data()), wire.size()),
         "the pinned server still returns the exact offline checkpoint");
}

std::vector<sealed::crypto::Byte> read_file_bytes(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  expect(static_cast<bool>(in), "open file bytes");
  return std::vector<sealed::crypto::Byte>((std::istreambuf_iterator<char>(in)),
                                           std::istreambuf_iterator<char>());
}

// Only examine the test process's own low-numbered loopback descriptors.
// The caller checks the exact number of newly connected clients.
std::set<int> loopback_sockets() {
  std::set<int> descriptors;
  for (int fd = 0; fd < 1024; ++fd) {
    sockaddr_in addr{};
    socklen_t size = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) == 0 &&
        addr.sin_family == AF_INET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
      descriptors.insert(fd);
    }
  }
  return descriptors;
}

void check_client_exec(char* self, const std::set<int>& before, std::size_t clients) {
  auto active = loopback_sockets();
  for (const auto fd : before) active.erase(fd);
  expect(active.size() == clients, "found each live transport socket before exec");
  std::vector<std::string> numbers;
  for (const auto fd : active) numbers.push_back(std::to_string(fd));
  char mode[] = "--check-closed";
  std::vector<char*> args{self, mode};
  for (auto& number : numbers) args.push_back(number.data());
  args.push_back(nullptr);
  const auto pid = ::fork();
  if (pid == 0) {
    ::execv(self, args.data());
    ::_exit(127);
  }
  expect(pid > 0, "fork descriptor check");
  int status = 0;
  pid_t result;
  do {
    result = ::waitpid(pid, &status, 0);
  } while (result < 0 && errno == EINTR);
  expect(result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
         "exec child received no active client sockets");
}

void exercise_clients(std::vector<ServiceClient>& clients) {
  std::vector<std::future<bool>> workers;
  for (auto& client : clients) {
    workers.push_back(std::async(std::launch::async, [&client] {
      for (int i = 0; i < 16; ++i) {
        if (!client.health()) return false;
      }
      return true;
    }));
  }
  for (auto& worker : workers) expect(worker.get(), "16 pinned health reads");
}

// Keep separate readers busy until the old server goes away. Join them
// before forking the replacement. The original clients stay connected.
void stop_with_readers(DaemonProc& node, std::vector<ServiceClient> readers) {
  std::atomic<bool> stopping{false};
  std::vector<std::future<void>> started;
  std::vector<std::future<bool>> workers;
  for (auto& client : readers) {
    std::promise<void> ready;
    started.push_back(ready.get_future());
    workers.push_back(std::async(std::launch::async, [&client, &stopping, r = std::move(ready)]() mutable {
      if (!client.health()) throw std::runtime_error("rotation reader failed to start");
      r.set_value();
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
      while (std::chrono::steady_clock::now() < deadline) {
        if (!client.health()) return stopping.load();
      }
      return false;
    }));
  }
  for (auto& signal : started) signal.get();
  stopping.store(true);
  node.stop_and_wait();
  for (auto& worker : workers) expect(worker.get(), "busy reader observed interruption");
}

// Only the test executable has this mode. The regular handler commits and
// encodes the receipt. Capture its exact bytes outside the store for the test
// parent, then exit before either transport can send a response.
constexpr sealed::mailbox::NodeId lost_reply_id{0x51};
constexpr int lost_reply_exit = 71;

int stop_before_reply(const fs::path& root, const fs::path& ports) {
  if (fs::exists(root / "data") || fs::exists(root / "unsent.bin")) return 64;
  auto stores = sealed::preview::open_mailbox_stores(root / "data", lost_reply_id, 4096);
  std::atomic<bool> stop{false};
  std::mutex mu;
  auto handler = make_mailbox_handler(stores.mailbox, stores.shards, mu);
  LoopbackServiceConfig cfg;
  cfg.service_name = "test-lost-reply";
  cfg.cert_pem = root / "leaf.crt";
  cfg.key_pem = root / "leaf.key";
  cfg.port_file = ports;
  serve_loopback_rpc(cfg, [&](const RpcRequest& request) {
    auto response = handler(request);
    if (request.method == "POST" && request.path == "/v2/mailbox/put" && response.status == "200") {
      const View receipt{reinterpret_cast<const Byte*>(response.body.data()), response.body.size()};
      sealed::fs_atomic::write_file_atomic(root / "unsent.bin", receipt);
      std::_Exit(lost_reply_exit);
    }
    return response;
  }, stop);
  return 1;
}

void check_lost_reply(std::string_view alpn, const fs::path& parent, const fs::path& self,
                      const fs::path& mailbox_bin) {
  using namespace sealed::mailbox;
  if (alpn != "h2" && alpn != "h3") throw std::runtime_error("unknown test protocol");
  constexpr auto ttl = sealed::preview_transport::kOperationTtlSeconds;
  constexpr auto timeout = sealed::preview_transport::kRequestTimeout;
  sealed::soak::Workspace workspace(parent);
  const auto& root = workspace.path();
  const auto ca = root / "ca.crt";
  const auto leaf = root / "leaf.crt";
  const auto key = root / "leaf.key";
  generate_ca_files(ca, root / "ca.key", "test-lost-reply-ca");
  issue_node_cert_files(ca, root / "ca.key", leaf, key, "test-lost-reply", 10);
  const auto pin = spki_sha256_pem(leaf);
  const auto protocol = alpn == "h3" ? Protocol::Http3 : Protocol::Http2;
  auto connect = [&](const DaemonProc& proc) {
    const auto port = protocol == Protocol::Http3 ? proc.h3_port : proc.h2_port;
    expect(port != 0, "lost-reply protocol available");
    ServiceClient client(protocol, port, ca, pin, timeout);
    sealed::transport::Negotiated negotiated;
    expect(client.ensure_connected(&negotiated) && negotiated.peer_spki_sha256 == pin &&
               sealed::transport::acceptable(negotiated, alpn),
           "lost-reply negotiated exact protocol and pin");
    return client;
  };

  const ObjectId oid{0x42};
  const Bytes wire{0x03, 0x00, 0x81, 0x42, 0xff, 0x00};
  auto grant = [&](ServiceClient& client, Scope scope) {
    return client.mailbox_issue(oid, static_cast<std::uint8_t>(scope), ttl, wire.size(),
                                scope == Scope::put ? 1 : 0, scope == Scope::get ? 1 : 0);
  };
  Bytes verify_key;
  Digest original_commitment{};
  {
    auto child = spawn_daemon(self, {"--stop-before-reply", root.string()}, root / "initial.ports");
    auto client = connect(child);
    const auto info = client.mailbox_info();
    expect(info.node_id == lost_reply_id, "initial mailbox identity");
    verify_key = info.mailbox_verify_key;
    const auto original = grant(client, Scope::put);
    original_commitment = sealed::crypto::sha256(original.token);
    bool lost = false;
    try {
      (void)client.mailbox_put(original, oid, wire);
    } catch (const std::runtime_error& ex) {
      const std::string_view error(ex.what());
      const auto port = protocol == Protocol::Http3 ? child.h3_port : child.h2_port;
      lost = error == "RPC deadline exceeded on path /v2/mailbox/put" ||
             error == "RPC failed after reconnect on path /v2/mailbox/put" ||
             error == "failed connecting to pure-PQ controlled service on 127.0.0.1:" +
                          std::to_string(port);
      if (!lost) throw;
    }
    expect(lost, "no successful PUT reply reached the client");
    int status = 0;
    pid_t reaped;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    do {
      reaped = ::waitpid(child.pid, &status, WNOHANG);
      if (reaped > 0 || (reaped < 0 && errno != EINTR)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    } while (std::chrono::steady_clock::now() < deadline);
    expect(reaped == child.pid, "reaped interrupted mailbox");
    child.pid = -1;
    expect(WIFEXITED(status) && WEXITSTATUS(status) == lost_reply_exit,
           "handler exited after commit and before reply");
  }
  const auto unsent = sealed::fs_atomic::read_file_bounded_no_symlink(root / "unsent.bin", 4096);
  auto check_files = [&] {
    const auto mail = root / "data/mailbox";
    auto entry = fs::directory_iterator(mail / "objects");
    expect(entry != fs::directory_iterator{} && entry->path().filename() == to_hex(oid) &&
               sealed::fs_atomic::read_file_bounded_no_symlink(entry->path(), wire.size()) == wire &&
               ++entry == fs::directory_iterator{} && fs::is_empty(mail / "staging"),
           "one exact object file and no staged duplicate");
  };
  check_files();
  auto server = spawn_daemon(mailbox_bin,
      {"--data-dir", (root / "data").string(), "--cert", leaf.string(), "--key", key.string(),
       "--node-id-hex", to_hex(lost_reply_id)}, root / "reopened.ports");
  auto client = connect(server);
  const auto info = client.mailbox_info();
  expect(info.node_id == lost_reply_id && info.mailbox_verify_key == verify_key,
         "ordinary mailbox retained its original receipt verification key");
  auto counts = [&](unsigned retries, unsigned rejects, unsigned gets) {
    const auto v = client.mailbox_visibility();
    expect(v.node == lost_reply_id && v.objects == 1 && v.stored_bytes == wire.size() &&
               v.puts_accepted == 1 && v.retries == retries && v.rejects == rejects &&
               v.gets_served == gets, "exact mailbox accounting after reply loss");
  };
  auto check_receipt = [&] {
    const auto receipt = client.mailbox_receipt(grant(client, Scope::receipt), oid);
    expect(receipt && verify_receipt(*receipt, verify_key) && receipt->issuer == lost_reply_id &&
               receipt->object == oid && receipt->capability_commitment == original_commitment &&
               receipt->size == wire.size() && receipt->wire_digest == sealed::crypto::sha256(wire) &&
               encode_receipt_wire(*receipt) == unsent, "stored receipt matches the withheld reply");
  };
  check_receipt();
  counts(0, 0, 0);
  const auto fresh = grant(client, Scope::put);
  expect(sealed::crypto::sha256(fresh.token) != original_commitment, "new retry grant");
  const auto retry = client.mailbox_put(fresh, oid, wire);
  expect(verify_receipt(retry, verify_key) && encode_receipt_wire(retry) == unsent,
         "fresh grant recovered the same signed receipt");
  counts(1, 0, 0);
  auto changed = wire;
  changed.back() ^= 1;
  bool conflict = false;
  try {
    (void)client.mailbox_put(grant(client, Scope::put), oid, changed);
  } catch (const Denied& ex) {
    conflict = std::string_view(ex.what()) == "object conflict";
  }
  expect(conflict, "same slot refused a different payload");
  check_receipt();
  counts(1, 1, 0);
  expect(client.mailbox_get(grant(client, Scope::get), oid) == wire, "exact original bytes retained");
  counts(1, 1, 1);
  client.disconnect();
  server.stop_and_wait();
  check_files();
  std::cout << "mailbox-lost-reply-ok protocol=" << alpn << '\n';
}

// The node ID and both public keys have fixed widths checked by mailbox_info().
std::string mailbox_fingerprint(const MailboxInfo& info) {
  sealed::crypto::Bytes fields(info.node_id.begin(), info.node_id.end());
  fields.insert(fields.end(), info.mailbox_verify_key.begin(), info.mailbox_verify_key.end());
  fields.insert(fields.end(), info.shard_verify_key.begin(), info.shard_verify_key.end());
  return to_hex(sealed::crypto::sha256(fields));
}

// Hold the server after a successful read. A reused HTTP/3 GET reserves
// half of the remaining budget for one QUIC reconnect. The stopped process
// cannot complete that handshake, so the connection itself may time out.
void check_mailbox_deadline(Protocol protocol, const DaemonProc& fixture, const fs::path& ca_cert,
                            const sealed::transport::SpkiDigest& pin,
                            const sealed::mailbox::NodeId& node_id, bool netem) {
  using Clock = std::chrono::steady_clock;
  static_assert(sealed::preview_transport::kRequestTimeout == std::chrono::seconds(10));
  const auto budget = netem ? sealed::preview_transport::kRequestTimeout
                            : std::chrono::milliseconds(750);
  const bool quic = protocol == Protocol::Http3;
  const auto port = quic ? fixture.h3_port : fixture.h2_port;
  const auto alpn = quic ? "h3" : "h2";
  expect(port != 0, "requested deadline transport available");
  std::cout << "mailbox-deadline mode=" << (netem ? "netem" : "loopback")
            << " budget_ms=" << budget.count() << " protocol=" << alpn << std::endl;
  ServiceClient client(protocol, port, ca_cert, pin, budget);
  sealed::transport::Negotiated negotiated;
  expect(client.ensure_connected(&negotiated) && negotiated.peer_spki_sha256 == pin &&
             sealed::transport::acceptable(negotiated, alpn),
         "deadline fixture negotiated pinned transport");
  const auto initial = client.mailbox_info();
  expect(initial.node_id == node_id, "deadline fixture connected");
  Clock::duration stalled{};
  {
    if (fixture.pid <= 0 || ::kill(fixture.pid, SIGSTOP) != 0)
      throw std::runtime_error("cannot pause mailbox fixture");
    struct Resume {
      pid_t pid;
      ~Resume() { (void)::kill(pid, SIGCONT); }
    } resume{fixture.pid};
    int status = 0;
    pid_t paused;
    do {
      paused = ::waitpid(fixture.pid, &status, WUNTRACED);
    } while (paused < 0 && errno == EINTR);
    expect(paused == fixture.pid && WIFSTOPPED(status), "paused mailbox fixture");
    const auto stalled_at = Clock::now();
    bool expired = false;
    try {
      (void)client.mailbox_info();
    } catch (const std::runtime_error& ex) {
      const std::string_view error(ex.what());
      expired = error == "RPC deadline exceeded on path /v2/mailbox/info" ||
                (quic && error == "failed connecting to pure-PQ controlled service on 127.0.0.1:" +
                                      std::to_string(port));
      if (!expired) throw;
    }
    stalled = Clock::now() - stalled_at;
    std::cout << "mailbox-deadline stalled_ms="
              << std::chrono::duration_cast<std::chrono::milliseconds>(stalled).count()
              << " protocol=" << alpn << std::endl;
    // Allow for millisecond rounding and scheduler delay, but reject a
    // second full budget after even the half-budget QUIC exchange.
    expect(expired && stalled + std::chrono::milliseconds(1) >= budget && stalled < budget + budget / 4,
           "stalled request cannot reset its deadline on reconnect");
  }
  // One call on the same client, with no extra retry in the fixture.
  const auto resumed_at = Clock::now();
  const auto recovered = client.mailbox_info();
  const auto elapsed = Clock::now() - resumed_at;
  std::cout << "mailbox-deadline recovery_ms="
            << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
            << " protocol=" << alpn << std::endl;
  expect(elapsed <= budget, "fresh request stays within one RPC budget");
  expect(recovered.node_id == initial.node_id &&
             recovered.mailbox_verify_key == initial.mailbox_verify_key &&
             recovered.shard_verify_key == initial.shard_verify_key,
         "fresh request reconnects after timeout");
  if (const auto* tag = std::getenv("SEALED_CI_TRACE")) {
    const std::string_view trace(tag);
    if (trace.size() != 64 || trace.find_first_not_of("0123456789abcdef") != trace.npos)
      throw std::runtime_error("invalid CI trace identifier");
    // Keep the initial handshake observations distinct from the two RPC responses.
    std::ostringstream row;
    row << "mailbox-evidence-v1 " << trace << ' ' << negotiated.alpn << ' '
        << (netem ? "netem" : "loopback") << ' ' << budget.count() << ' '
        << std::chrono::duration_cast<std::chrono::nanoseconds>(stalled).count() << ' '
        << std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count() << ' '
        << to_hex(pin) << ' ' << to_hex(negotiated.peer_spki_sha256) << ' '
        << mailbox_fingerprint(initial) << ' ' << mailbox_fingerprint(recovered) << '\n';
    std::cout << row.str() << std::flush;
  }
}

}  // namespace

int run_test(int argc, char** argv) {
  OPENSSL_init_ssl(0, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  const bool netem = argc == 6 && std::string_view(argv[5]) == "--netem";
  if (argc != 5 && !netem) {
    std::cerr << "usage: sealed-services-e2e-test <work_dir> <authority_bin> <witness_bin> "
                 "<mailbox_bin> [--netem]\n";
    return 64;
  }
  sealed::soak::Workspace workspace(argv[1]);
  const auto& root = workspace.path();
  const fs::path authority_bin = argv[2];
  const fs::path witness_bin = argv[3];
  const fs::path mailbox_bin = argv[4];

  fs::create_directories(root / "pki");

  // 1. Generate controlled-dev ML-DSA-65 CA + leaf certs for 1 authority + 4 witnesses + 5 mailboxes.
  const auto ca_cert = root / "pki" / "ca.crt";
  const auto ca_key = root / "pki" / "ca.key";
  generate_ca_files(ca_cert, ca_key, "sealed-controlled-dev-ca");

  const auto auth_cert = root / "pki" / "authority.crt";
  const auto auth_key = root / "pki" / "authority.key";
  issue_node_cert_files(ca_cert, ca_key, auth_cert, auth_key, "sealed-authority", 10);
  const auto auth_spki = spki_sha256_pem(auth_cert);

  std::array<fs::path, 4> w_certs, w_keys;
  std::array<sealed::transport::SpkiDigest, 4> w_spkis;
  for (int i = 0; i < 4; ++i) {
    w_certs[i] = root / "pki" / ("witness-" + std::to_string(i) + ".crt");
    w_keys[i] = root / "pki" / ("witness-" + std::to_string(i) + ".key");
    issue_node_cert_files(ca_cert, ca_key, w_certs[i], w_keys[i],
                          "sealed-witness-" + std::to_string(i), 20 + i);
    w_spkis[i] = spki_sha256_pem(w_certs[i]);
  }

  std::array<fs::path, 5> m_certs, m_keys;
  std::array<sealed::transport::SpkiDigest, 5> m_spkis;
  for (int i = 0; i < 5; ++i) {
    m_certs[i] = root / "pki" / ("mailbox-" + std::to_string(i) + ".crt");
    m_keys[i] = root / "pki" / ("mailbox-" + std::to_string(i) + ".key");
    issue_node_cert_files(ca_cert, ca_key, m_certs[i], m_keys[i],
                          "sealed-mailbox-" + std::to_string(i), 30 + i);
    m_spkis[i] = spki_sha256_pem(m_certs[i]);
  }

  // 2. Pre-bootstrap durable Directory + 3-of-4 Byzantine WitnessQuorum + 5 node descriptors.
  sealed::network::NodeId op_id{};
  op_id.fill(0x42);
  const std::string op_hex = to_hex(op_id);

  std::vector<sealed::crypto::SigningKey> wk_keys;
  std::vector<sealed::network::WitnessKey> wk_pubs;
  for (int i = 0; i < 4; ++i) {
    wk_keys.push_back(sealed::crypto::SigningKey::generate());
    auto pub = wk_keys.back().export_public();
    wk_pubs.push_back({sealed::crypto::sha256(pub), std::move(pub)});
  }
  auto quorum = sealed::network::WitnessQuorum::for_byzantine_tolerance(wk_pubs, 1);

  std::array<sealed::mailbox::NodeId, 5> mb_ids{};
  std::vector<sealed::crypto::Byte> auth_vk;
  sealed::network::DirectoryCheckpoint signed_first;
  {
    auto dir = sealed::network::Directory::create(root / "authority-data", op_id, quorum.digest());
    dir.set_clock(wall_seconds());
    auth_vk = dir.authority_verify_key();
    for (int i = 0; i < 5; ++i) {
      auto nk = sealed::crypto::SigningKey::generate();
      auto desc = dir.provision(nk,
                                static_cast<std::uint8_t>(sealed::network::Role::mailbox) |
                                    static_cast<std::uint8_t>(sealed::network::Role::storage),
                                86400, {});
      mb_ids[i] = desc.id;
    }
    signed_first = dir.sign_checkpoint(300);
    dir.export_snapshot(root / "public-1");
    for (int i = 0; i < 4; ++i) {
      (void)sealed::network::WitnessNode::create_with_key(
          root / ("witness-data-" + std::to_string(i)), std::move(wk_keys[i]), op_id, auth_vk,
          quorum.digest());
    }
  }

  // 3. Launch all 10 independent OS daemon processes!
  auto start_directory = [&](const std::string& name, const sealed::network::Digest& pin) {
    return spawn_daemon(
        authority_bin,
        {"--data-dir", (root / name).string(), "--cert", auth_cert.string(), "--key",
         auth_key.string(), "--operator-hex", op_hex, "--checkpoint-hex", to_hex(pin)},
        root / "authority.ports");
  };
  const auto first_pin = sealed::network::checkpoint_digest(signed_first);
  auto auth_proc = start_directory("public-1", first_pin);

  std::vector<DaemonProc> witness_procs;
  witness_procs.reserve(4);
  for (int i = 0; i < 4; ++i) {
    witness_procs.push_back(spawn_daemon(
        witness_bin,
        {"--data-dir", (root / ("witness-data-" + std::to_string(i))).string(), "--cert",
         w_certs[i].string(), "--key", w_keys[i].string()},
        root / ("witness-" + std::to_string(i) + ".ports")));
  }

  std::vector<DaemonProc> mb_procs;
  mb_procs.reserve(5);
  for (int i = 0; i < 5; ++i) {
    mb_procs.push_back(spawn_daemon(
        mailbox_bin,
        {"--data-dir", (root / ("mailbox-data-" + std::to_string(i))).string(), "--cert",
         m_certs[i].string(), "--key", m_keys[i].string(), "--node-id-hex", to_hex(mb_ids[i])},
        root / ("mailbox-" + std::to_string(i) + ".ports")));
  }
  expect(auth_proc.h2_port != 0 && witness_procs.size() == 4 && mb_procs.size() == 5,
         "all 10 controlled-network daemon processes started on 127.0.0.1");

  check_mailbox_deadline(Protocol::Http2, mb_procs[4], ca_cert, m_spkis[4], mb_ids[4], netem);
#if defined(SEALED_HAVE_NGHTTP3)
  check_mailbox_deadline(Protocol::Http3, mb_procs[4], ca_cert, m_spkis[4], mb_ids[4], netem);
#endif

  // 4. Verify wrong SPKI pin is rejected (fail closed!).
  {
    ServiceClient bad_pin_cli(Protocol::Http2, auth_proc.h2_port, ca_cert, w_spkis[0]);
    expect(!bad_pin_cli.ensure_connected(), "mismatched SPKI pin fails closed");
  }

  // 5. Authority checkpoint (seq=1) -> collect 3-of-4 endorsements across 3 witness processes ->
  //    verify in durable client CheckpointTracker!
  ServiceClient auth_cli(Protocol::Http2, auth_proc.h2_port, ca_cert, auth_spki);
  expect(auth_cli.health(), "authority H2 health ok");
  auto ainfo = auth_cli.authority_info();
  expect(ainfo.epoch == 1 && ainfo.authority_vk == auth_vk, "authority info verified over H2");
  auto descs = auth_cli.authority_list_descriptors();
  expect(descs.size() == 5, "authority lists all 5 provisioned storage/mailbox descriptors");

  auto cp1 = auth_cli.authority_latest_checkpoint().value();
  expect(cp1.sequence == 1 && sealed::network::checkpoint_digest(cp1) == first_pin,
         "authority returned the locally signed seq=1 checkpoint over H2");
  check_public_routes<sealed::http2::Client, sealed::http2::Response>(
      auth_proc.h2_port, ca_cert, auth_spki, false, signed_first);
#if defined(SEALED_HAVE_NGHTTP3)
  expect(auth_proc.h3_port != 0, "read-only authority H3 enabled");
  check_public_routes<sealed::http3::Client, sealed::http3::Response>(
      auth_proc.h3_port, ca_cert, auth_spki, true, signed_first);
#endif

  std::vector<sealed::network::WitnessEndorsement> ends1;
  auto tracker = sealed::network::CheckpointTracker::open_or_create(
      root / "client-tracker.state", op_id, auth_vk, quorum);
  for (int i = 0; i < 3; ++i) {
    const auto proto = (i == 0 && witness_procs[i].h3_port != 0) ? Protocol::Http3 : Protocol::Http2;
    const auto port = (proto == Protocol::Http3) ? witness_procs[i].h3_port : witness_procs[i].h2_port;
    ServiceClient wcli(proto, port, ca_cert, w_spkis[i]);
    expect(wcli.health(), "witness health ok");
    ends1.push_back(wcli.witness_endorse(cp1));
    if (ends1.size() == 2) {
      expect(!tracker.accept(cp1, ends1, wall_seconds()) && !tracker.latest(),
             "two responding witnesses cannot advance the tracker");
    }
  }
  expect(tracker.accept(cp1, ends1, wall_seconds()),
         "durable client tracker verified 3-of-4 checkpoint across witness processes");

  // 6. Mailbox transactional PUT + final-budget exact retry + offline ML-DSA receipt verify + GET
  //    over BOTH persistent HTTP/3 and HTTP/2 against mailbox-0!
  const sealed::mailbox::ObjectId mb_oid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  const std::string opaque_msg = "MULTI-PROCESS-PURE-PQ-OPAQUE-CIPHERTEXT-V2";
  const sealed::crypto::View msg_view{reinterpret_cast<const sealed::crypto::Byte*>(opaque_msg.data()),
                                      opaque_msg.size()};
  sealed::mailbox::Capability mb_cap{};
  std::vector<sealed::crypto::Byte> mb0_vk;
  {
    const bool has_h3 = mb_procs[0].h3_port != 0;
    ServiceClient mb_cli(has_h3 ? Protocol::Http3 : Protocol::Http2,
                         has_h3 ? mb_procs[0].h3_port : mb_procs[0].h2_port, ca_cert, m_spkis[0]);
    sealed::transport::Negotiated neg;
    expect(mb_cli.ensure_connected(&neg), "connected to mailbox-0");
    expect(sealed::transport::acceptable(neg, has_h3 ? "h3" : "h2"),
           "mailbox-0 negotiated pure-PQ policy verified");
    auto minfo = mb_cli.mailbox_info();
    mb0_vk = minfo.mailbox_verify_key;
    mb_cap = mb_cli.mailbox_issue(
        mb_oid,
        static_cast<std::uint8_t>(sealed::mailbox::Scope::put) |
            static_cast<std::uint8_t>(sealed::mailbox::Scope::get) |
            static_cast<std::uint8_t>(sealed::mailbox::Scope::receipt),
        3600, opaque_msg.size(), 1, 4);
    auto r1 = mb_cli.mailbox_put(mb_cap, mb_oid, msg_view);
    expect(sealed::mailbox::verify_receipt(r1, mb0_vk),
           "mailbox-0 ML-DSA-65 receipt verified offline");
    // Exact final-budget retry on persistent connection!
    auto r2 = mb_cli.mailbox_put(mb_cap, mb_oid, msg_view);
    expect(r2.wire_digest == r1.wire_digest && sealed::mailbox::verify_receipt(r2, mb0_vk),
           "mailbox-0 final-budget exact retry succeeded over persistent connection");
    auto got = mb_cli.mailbox_get(mb_cap, mb_oid);
    expect(std::string(reinterpret_cast<const char*>(got.data()), got.size()) == opaque_msg,
           "mailbox-0 get returned exact opaque payload");
  }

  // Two independent vaults and network connections, using the desktop mailbox helpers.
  {
    using namespace sealed::preview_transport;
    auto ap = sealed::crypto::random_secret(32), bp = sealed::crypto::random_secret(32);
    auto a = sealed::client::Core::create_with_passphrase(root / "alice", ap.view(), "@alice");
    auto b = sealed::client::Core::create_with_passphrase(root / "bob", bp.view(), "@bob");
    sealed::preview::export_witness_status(root / "alice", tracker, first_pin, ends1, wall_seconds());
    expect(sealed::preview::witness_status(root / "alice", wall_seconds()).state == "current" &&
               sealed::preview::witness_status(root / "alice", cp1.expires_at).state == "stale" &&
               sealed::preview::witness_status(root / "bob", wall_seconds()).state == "unavailable",
           "three daemon votes refresh only the pinned desktop and expire offline");
    const auto ad = a.account().device, bd = b.account().device;
    a.pin_peer_identity(bd, b.export_root_verify_key(), "@bob");
    b.pin_peer_identity(ad, a.export_root_verify_key(), "@alice");
    ServiceClient left(Protocol::Http2, mb_procs[1].h2_port, ca_cert, m_spkis[1]);
    ServiceClient right(Protocol::Http2, mb_procs[1].h2_port, ca_cert, m_spkis[1]);
    auto exchange = [](ServiceClient& tx, ServiceClient& rx, auto oid, sealed::crypto::View bytes) {
      mailbox_put_bytes(tx, oid, bytes);
      auto got = mailbox_fetch(rx, oid);
      expect(got.status == FetchStatus::ok && sealed::crypto::ct_equal(got.bytes, bytes),
             "preview mailbox received exact wire");
      return got.bytes;
    };
    auto bundle = exchange(right, left, prekey_oid(bd, 1), b.d2b_export_prekey_bundle());
    const sealed::crypto::Bytes text{'h','i'};
    auto first = a.d2b_send_message(bd, text, bundle);
    auto received = b.d2b_receive_wire(exchange(left, right, dm_oid(bd, ad, 0), first.wire));
    expect(sealed::crypto::ct_equal(received.plaintext.view(), text), "preview text decrypted");
    auto ack = a.d2b_receive_wire(exchange(right, left, dm_oid(ad, bd, 0), received.ack_wire));
    expect(ack.kind == sealed::client::DirectWireEvent::received_ack, "preview ACK verified");
    sealed::preview_call::CallSignal offer;
    offer.secret.fill(23); offer.call_id[0] = 42; offer.video = true; offer.udp_port = 45000;
    auto body = sealed::preview_call::encode_signal(offer);
    auto reply = b.d2b_send_message(ad, body);
    auto call = a.d2b_receive_wire(exchange(right, left, dm_oid(ad, bd, 1), reply.wire));
    expect(sealed::crypto::ct_equal(call.plaintext.view(), body), "preview video offer decrypted");
    std::cout << "PASS preview mailbox text, authenticated ACK and video offer\n";
  }

  // 7. Bounded chunked (<= 64 KiB) encrypted 3-of-5 RS shard upload across all 5 mailbox nodes,
  //    ML-DSA shard receipt verification, kill 2 storage nodes, resumable chunked download from
  //    the 3 surviving nodes, and authenticated plaintext recovery!
  const auto src_file = root / "attachment.bin";
  {
    std::ofstream out(src_file, std::ios::binary | std::ios::trunc);
    std::string chunk(65536, '\0');
    for (int b = 0; b < 8; ++b) {
      for (std::size_t j = 0; j < chunk.size(); ++j) {
        chunk[j] = static_cast<char>((b * 37 + j * 13) & 0xff);
      }
      out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
    }
  }
  const auto src_sha = sealed::streaming_files::hash_file_streaming(src_file);
  const auto file_key = sealed::streaming_files::fresh_object_key();
  const auto file_oid = sealed::streaming_files::fresh_object_id();
  sealed::streaming_files::StreamOptions fopts{};
  fopts.stripe_chunk_bytes = 16384;
  auto manifest = sealed::streaming_files::seal_and_shard(root / "sender-obj", file_oid, file_key,
                                                          src_file, fopts);

  std::array<sealed::mailbox::CapToken, 5> shard_tokens{};
  for (int s = 0; s < 5; ++s) {
    ServiceClient cli(Protocol::Http2, mb_procs[s].h2_port, ca_cert, m_spkis[s]);
    auto minfo = cli.mailbox_info();
    auto sh_bytes = read_file_bytes(root / "sender-obj" / "shards" /
                                    ("shard-" + std::to_string(s) + ".bin"));
    shard_tokens[s] = cli.shard_issue(
        file_oid,
        static_cast<std::uint8_t>(sealed::mailbox::Scope::put) |
            static_cast<std::uint8_t>(sealed::mailbox::Scope::get),
        3600, sh_bytes.size());

    // Stream in bounded 64 KiB chunks over one persistent pure-PQ HTTP/2 connection!
    std::size_t off = 0;
    std::optional<ShardReceipt> rcpt;
    while (off < sh_bytes.size()) {
      const std::size_t take = std::min<std::size_t>(65536, sh_bytes.size() - off);
      rcpt = cli.shard_put_chunk(shard_tokens[s], file_oid, static_cast<std::uint8_t>(s), off,
                                 sh_bytes.size(),
                                 sealed::crypto::View(sh_bytes.data() + off, take));
      off += take;
    }
    expect(rcpt.has_value() && verify_shard_receipt(*rcpt, minfo.shard_verify_key) &&
               rcpt->shard_sha256 == manifest.shard_sha256[s],
           "chunked shard uploaded and ML-DSA-65 shard receipt verified");
    auto hi = cli.shard_head(shard_tokens[s], file_oid, static_cast<std::uint8_t>(s));
    expect(hi.exists && hi.committed_size == sh_bytes.size() &&
               hi.shard_sha256 == manifest.shard_sha256[s],
           "shard HEAD confirms committed digest");
  }

  // The same issuer serves both transports. Use real receipt and shard records
  // so an absent object cannot masquerade as an expired grant.
  sealed::mailbox::Capability short_mail{};
  sealed::mailbox::CapToken short_shard{};
  auto denied = [](auto operation) {
    try { operation(); } catch (const sealed::mailbox::Denied&) { return true; }
    return false;
  };
  auto expired = [&](ServiceClient& client) {
    expect(denied([&] { client.mailbox_receipt(short_mail, mb_oid); }) &&
               denied([&] { client.shard_head(short_shard, file_oid, 0); }),
           "expired grants denied for retained mailbox and shard");
  };
  {
    std::vector<ServiceClient> clients;
    clients.emplace_back(Protocol::Http2, mb_procs[0].h2_port, ca_cert, m_spkis[0]);
#if defined(SEALED_HAVE_NGHTTP3)
    clients.emplace_back(Protocol::Http3, mb_procs[0].h3_port, ca_cert, m_spkis[0]);
#endif
    for (auto& c : clients) expect(c.health(), "connected before lifetime measurement");
    const auto start = wall_seconds();
    short_mail = clients.front().mailbox_issue(
        mb_oid, static_cast<std::uint8_t>(sealed::mailbox::Scope::receipt), 4, 1, 0, 0);
    short_shard = clients.back().shard_issue(
        file_oid, static_cast<std::uint8_t>(sealed::mailbox::Scope::get), 4, 1024);
    expect(short_mail.expires_at >= start + 4 && short_mail.expires_at <= wall_seconds() + 4,
           "daemon issues Unix-time capabilities");
    for (auto& c : clients) {
      expect(c.mailbox_receipt(short_mail, mb_oid).has_value() &&
                 c.shard_head(short_shard, file_oid, 0).exists,
             "short grants valid before expiry");
    }
    std::this_thread::sleep_for(std::chrono::seconds(4));
    for (auto& c : clients) expired(c);
  }

  // 8. Real OS process restart of authority, witness-0, and mailbox-0!
  auth_proc.crash_and_wait();
  witness_procs[0].crash_and_wait();
  mb_procs[0].stop_and_wait();
  auth_proc = start_directory("public-1", first_pin);
  witness_procs[0] = spawn_daemon(
      witness_bin,
      {"--data-dir", (root / "witness-data-0").string(), "--cert", w_certs[0].string(), "--key",
       w_keys[0].string()},
      root / "witness-0.ports");
  mb_procs[0] = spawn_daemon(
      mailbox_bin,
      {"--data-dir", (root / "mailbox-data-0").string(), "--cert", m_certs[0].string(), "--key",
       m_keys[0].string(), "--node-id-hex", to_hex(mb_ids[0])},
      root / "mailbox-0.ports");

  // Verify restarted authority chains seq=2 onto seq=1, restarted witness-0 endorses seq=2,
  // and restarted mailbox-0 still serves our persisted mailbox object AND shard-0!
  {
    ServiceClient auth_re(Protocol::Http2, auth_proc.h2_port, ca_cert, auth_spki);
    auto latest = auth_re.authority_latest_checkpoint();
    expect(latest.has_value() && latest->sequence == 1,
           "restarted authority preserved seq=1 checkpoint");
    {
      ServiceClient restarted(Protocol::Http2, witness_procs[0].h2_port, ca_cert, w_spkis[0]);
      const auto retry = restarted.witness_endorse(cp1);
      expect(retry.witness_id == ends1[0].witness_id && retry.signature == ends1[0].signature,
             "witness returns its exact durable endorsement after SIGKILL");
    }
    sealed::network::Digest second_pin;
    {
      auto signer = sealed::network::Directory::open(root / "authority-data", op_id);
      signer.set_clock(wall_seconds());
      signer.sign_checkpoint(300);
      second_pin = signer.export_snapshot(root / "public-2");
    }
    expect(auth_re.authority_latest_checkpoint().value().sequence == 1,
           "offline renewal has no effect on the running server");
    auth_re.disconnect();
    auth_proc.stop_and_wait();
    auth_proc = start_directory("public-2", second_pin);
    ServiceClient refreshed(Protocol::Http2, auth_proc.h2_port, ca_cert, auth_spki);
    auto cp2 = refreshed.authority_latest_checkpoint().value();
    expect(cp2.sequence == 2 &&
               cp2.prev_checkpoint_digest == sealed::network::checkpoint_digest(cp1),
           "restarted authority chained seq=2 onto seq=1");

    std::vector<sealed::network::WitnessEndorsement> ends2;
    for (int i = 0; i < 3; ++i) {
      ServiceClient wcli(Protocol::Http2, witness_procs[i].h2_port, ca_cert, w_spkis[i]);
      ends2.push_back(wcli.witness_endorse(cp2));
    }
    expect(tracker.accept(cp2, ends2, wall_seconds()),
           "restarted witness-0 + peers endorsed seq=2 accepted by client tracker");

    ServiceClient mb0_re(Protocol::Http2, mb_procs[0].h2_port, ca_cert, m_spkis[0]);
    expired(mb0_re);
    expect(mb0_re.shard_head(shard_tokens[0], file_oid, 0).exists,
           "longer shard grant still valid after restart");
    auto got = mb0_re.mailbox_get(mb_cap, mb_oid);
    expect(std::string(reinterpret_cast<const char*>(got.data()), got.size()) == opaque_msg,
           "restarted mailbox-0 still serves persisted SQLite WAL object");
  }

  // 9. Kill 2 of 5 storage nodes (mailbox-1 and mailbox-3) -> download surviving 3 shards
  //    {0, 2, 4} in bounded chunks via ResumableEncryptedDownload and reconstruct exact plaintext!
  mb_procs[1].stop_and_wait();
  mb_procs[3].stop_and_wait();
  {
    auto dl = sealed::streaming_files::ResumableEncryptedDownload::open_or_create(
        root / "receiver-dl", manifest, file_key);
    for (int s : {0, 2, 4}) {
      ServiceClient cli(Protocol::Http2, mb_procs[s].h2_port, ca_cert, m_spkis[s]);
      std::uint64_t off = 0;
      const std::uint64_t target = manifest.shard_sizes[s];
      while (off < target) {
        std::uint64_t total_sz = 0;
        auto chunk = cli.shard_get_chunk(shard_tokens[s], file_oid, static_cast<std::uint8_t>(s),
                                         off, 65536, &total_sz);
        expect(total_sz == target && !chunk.empty(), "bounded shard_get_chunk returned slice");
        dl.append_shard_chunk(s, off, chunk);
        off += chunk.size();
      }
      expect(dl.shard_verified(s), "downloaded shard verified against manifest SHA-256");
    }
    auto recovered = root / "recovered-attachment.bin";
    (void)dl.finalize_and_open(recovered, fopts);
    expect(sealed::streaming_files::hash_file_streaming(recovered) == src_sha,
           "3-of-5 multi-process network download reconstructed exact SHA-256 with 2 nodes down");
  }

  // 10. Keep the same mailbox, issuer and ports. Replace only its TLS key
  // and certificate. No client may learn a replacement pin from the server.
  {
    auto& node = mb_procs[0];
    const auto h2 = node.h2_port, h3 = node.h3_port;
    const auto next_cert = root / "pki" / "mailbox-0-next.crt";
    const auto next_key = root / "pki" / "mailbox-0-next.key";
    issue_node_cert_files(ca_cert, ca_key, next_cert, next_key, "sealed-mailbox-0", 40);
    const auto next_pin = spki_sha256_pem(next_cert);
    expect(next_pin != m_spkis[0], "distinct same-CA replacement key");
    std::vector<std::pair<Protocol, std::uint16_t>> endpoints{{Protocol::Http2, h2}};
#if defined(SEALED_HAVE_NGHTTP3)
    expect(h3 != 0, "HTTP/3 required for dual transport rotation");
    endpoints.emplace_back(Protocol::Http3, h3);
#endif
    constexpr auto timeout = std::chrono::seconds(3);
    auto connect = [&](const sealed::transport::SpkiDigest& pin) {
      std::vector<ServiceClient> connected;
      for (auto [proto, port] : endpoints) {
        auto& c = connected.emplace_back(proto, port, ca_cert, pin, timeout);
        sealed::transport::Negotiated neg;
        expect(c.ensure_connected(&neg) && neg.peer_spki_sha256 == pin &&
                   sealed::transport::acceptable(neg, proto == Protocol::Http2 ? "h2" : "h3"),
               "connected with exact pin and transport policy");
      }
      return connected;
    };
    const auto before = loopback_sockets();
    auto old = connect(m_spkis[0]);
    check_client_exec(argv[0], before, old.size());
    exercise_clients(old);
    stop_with_readers(node, connect(m_spkis[0]));
    node = spawn_daemon(
        mailbox_bin,
        {"--data-dir", (root / "mailbox-data-0").string(), "--cert", next_cert.string(),
         "--key", next_key.string(), "--node-id-hex", to_hex(mb_ids[0]),
         "--h2-port", std::to_string(h2), "--h3-port", std::to_string(h3)},
        root / "mailbox-0.ports");
    expect(node.h2_port == h2 && node.h3_port == h3, "rotation retained both ports");
    auto current = connect(next_pin);
    for (auto& client : old) {
      expect(!client.health() && !client.ensure_connected(),
             "active client refused reconnect with stale pin");
    }
    for (auto [proto, port] : endpoints) {
      ServiceClient stale(proto, port, ca_cert, m_spkis[0], timeout);
      expect(!stale.ensure_connected(), "fresh client refused stale pin");
    }
    exercise_clients(current);
    // The first two reads consumed half the original four-read budget.
    for (auto& client : current) {
      expect(client.mailbox_info().mailbox_verify_key == mb0_vk &&
                 sealed::crypto::ct_equal(client.mailbox_get(mb_cap, mb_oid), msg_view),
             "rotated client verified original mailbox identity and exact durable object");
    }
    auto counts = current.front().mailbox_visibility();
    expect(counts.gets_served == 2 + current.size() && counts.puts_accepted == 1,
           "rotation preserved admission and read counts");
    std::cout << "mailbox-rotation-ok protocols=" << current.size() << '\n';
  }

  // 11. Clean SIGTERM shutdown of all remaining running daemons!
  auth_proc.stop_and_wait();
  for (auto& w : witness_procs) w.stop_and_wait();
  for (auto& m : mb_procs) m.stop_and_wait();

  workspace.cleanup();
  std::cout << "controlled-network-services-ok\n";
  return 0;
}

int main(int argc, char** argv) {
  try {
    if (argc == 5 && std::string_view(argv[1]) == "--stop-before-reply" &&
        std::string_view(argv[3]) == "--port-file") {
      return stop_before_reply(argv[2], argv[4]);
    }
    if (argc == 5 && std::string_view(argv[1]) == "--lost-reply") {
      std::signal(SIGPIPE, SIG_IGN);
      check_lost_reply(argv[2], argv[3], argv[0], argv[4]);
      return 0;
    }
    if (argc >= 3 && std::string_view(argv[1]) == "--check-closed") {
      const auto sockets = loopback_sockets();
      for (int i = 2; i < argc; ++i) {
        if (sockets.contains(std::stoi(argv[i]))) return 1;
      }
      return 0;
    }
    return run_test(argc, argv);
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
