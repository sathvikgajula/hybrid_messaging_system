// Single-use capability consolidation & concurrency verification (V2.1 P09).
// Exercises atomic single-use put/get consumption, exact-byte retry idempotency,
// 8-thread concurrent race on a single get_budget=1 capability, commitment-only
// disk opacity, revocation, expiry/GC, restart persistence, and client SLRQ1 replay refusal.

#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/mailbox.hpp"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

bool file_contains_bytes(const fs::path& p, crypto::View needle) {
  std::ifstream in(p, std::ios::binary);
  if (!in) return false;
  const crypto::Bytes hay((std::istreambuf_iterator<char>(in)),
                          std::istreambuf_iterator<char>());
  if (needle.empty() || hay.size() < needle.size()) return false;
  for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
    if (std::memcmp(hay.data() + i, needle.data(), needle.size()) == 0) return true;
  }
  return false;
}

bool dir_contains_bytes(const fs::path& dir, crypto::View needle) {
  for (const auto& entry : fs::recursive_directory_iterator(dir)) {
    if (entry.is_regular_file() && file_contains_bytes(entry.path(), needle)) return true;
  }
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path work = argc > 1 ? fs::path{argv[1]}
                                   : fs::temp_directory_path() / "sealed-single-use-cap-test";
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);

    // -------------------------------------------------------------------------
    // 1. Mailbox single-use PUT capability: accept once, idempotent retry,
    //    refuse competing payload, refuse other resource, persist across reopen!
    // -------------------------------------------------------------------------
    mailbox::NodeId node_id{};
    node_id.fill(0x5A);
    const fs::path mb_root = work / "mailbox";
    auto node = mailbox::Node::provision(mb_root, node_id);
    node.set_clock(10000);
    const auto node_vk = node.verify_key();

    mailbox::ObjectId obj1{};
    obj1.fill(0x11);
    mailbox::ObjectId obj2{};
    obj2.fill(0x22);

    const crypto::Bytes payload_a(2048, 0xA5);
    const crypto::Bytes payload_b(2048, 0x5A);

    const std::uint8_t put_scope = static_cast<std::uint8_t>(mailbox::Scope::put) |
                                   static_cast<std::uint8_t>(mailbox::Scope::receipt);
    const auto single_put = node.issue(obj1, put_scope, 3600, payload_a.size(), 1, 0);

    // Raw bearer token MUST NEVER appear in any file under mb_root!
    expect(!dir_contains_bytes(mb_root, single_put.token),
           "commitment-only mailbox never writes raw bearer token to disk");

    const auto r1 = node.put(single_put, obj1, payload_a);
    expect(mailbox::verify_receipt(r1, node_vk),
           "single-use PUT accepted and produced valid ML-DSA-65 SLSR1 receipt");

    // Exact-ciphertext retry succeeds idempotently even after put_budget reached 0.
    const auto r1_retry = node.put(single_put, obj1, payload_a);
    expect(r1_retry.wire_digest == r1.wire_digest &&
               r1_retry.node_signature == r1.node_signature,
           "idempotent exact-byte retry recovered original SLSR1 receipt without double-spend");

    // Competing payload for the same object_id MUST fail closed!
    bool competing_denied = false;
    try {
      (void)node.put(single_put, obj1, payload_b);
    } catch (const mailbox::Denied&) {
      competing_denied = true;
    }
    expect(competing_denied, "competing payload on exhausted single-use PUT denied");

    // Reusing single-use capability on a different resource MUST fail closed!
    bool cross_resource_denied = false;
    try {
      (void)node.put(single_put, obj2, payload_a);
    } catch (const mailbox::Denied&) {
      cross_resource_denied = true;
    }
    expect(cross_resource_denied, "resource-bound single-use PUT refused on different object_id");

    // Reopen node from disk and confirm exhausted single-use PUT remains exhausted.
    node = mailbox::Node::reopen(mb_root, node_id);
    node.set_clock(10010);
    bool reopen_competing_denied = false;
    try {
      (void)node.put(single_put, obj1, payload_b);
    } catch (const mailbox::Denied&) {
      reopen_competing_denied = true;
    }
    expect(reopen_competing_denied, "exhausted single-use PUT stays exhausted after Node::reopen");

    // -------------------------------------------------------------------------
    // 2. Mailbox single-use GET capability: 8-thread concurrent race ->
    //    EXACTLY ONE winner, 7 Denied losers, stays exhausted after reopen!
    // -------------------------------------------------------------------------
    const std::uint8_t get_scope = static_cast<std::uint8_t>(mailbox::Scope::get);
    const auto single_get = node.issue(obj1, get_scope, 3600, payload_a.size(), 0, 1);

    std::atomic<int> winners{0};
    std::atomic<int> denied{0};
    std::atomic<bool> start_flag{false};
    std::vector<std::thread> racers;
    for (int t = 0; t < 8; ++t) {
      racers.emplace_back([&] {
        // Each thread opens its own SQLite handle against the same mailbox root to race
        // via real flock + SQLite BEGIN IMMEDIATE serialization.
        auto local = mailbox::Node::reopen(mb_root, node_id);
        local.set_clock(10020);
        while (!start_flag.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        try {
          const auto got = local.get(single_get, obj1);
          if (got == payload_a) winners.fetch_add(1);
        } catch (const mailbox::Denied&) {
          denied.fetch_add(1);
        }
      });
    }
    start_flag.store(true, std::memory_order_release);
    for (auto& th : racers) th.join();
    expect(winners.load() == 1 && denied.load() == 7,
           "8-way concurrent race on get_budget=1 yielded strictly 1 winner and 7 Denied");

    // Reopen and verify single-use GET remains consumed.
    node = mailbox::Node::reopen(mb_root, node_id);
    node.set_clock(10030);
    bool post_race_denied = false;
    try {
      (void)node.get(single_get, obj1);
    } catch (const mailbox::Denied&) {
      post_race_denied = true;
    }
    expect(post_race_denied, "consumed single-use GET stays denied after Node::reopen");

    // -------------------------------------------------------------------------
    // 3. Commitment-only immediate revocation & TTL expiry + GC
    // -------------------------------------------------------------------------
    const auto rev_cap = node.issue(obj1, get_scope, 3600, payload_a.size(), 0, 1);
    const auto rev_commit = crypto::sha256(rev_cap.token);
    expect(node.revoke(rev_commit), "revoked unused single-use capability by SHA-256 commitment");
    bool revoked_denied = false;
    try {
      (void)node.get(rev_cap, obj1);
    } catch (const mailbox::Denied&) {
      revoked_denied = true;
    }
    expect(revoked_denied, "revoked single-use capability denied immediately");

    const auto exp_cap = node.issue(obj1, get_scope, 60, payload_a.size(), 0, 1);
    node.set_clock(10200);  // past 10030 + 60
    bool expired_denied = false;
    try {
      (void)node.get(exp_cap, obj1);
    } catch (const mailbox::Denied&) {
      expired_denied = true;
    }
    expect(expired_denied, "expired single-use capability denied fail-closed");
    expect(node.gc_expired() >= 1, "gc_expired purged expired single-use capability");

    // -------------------------------------------------------------------------
    // 4. Client SLRQ1 single-authorization idempotent recovery & cross-device
    //    hijack / expiry refusal across vault close/reopen!
    // -------------------------------------------------------------------------
    const std::string pass_str = "p09-single-use-vault-pass";
    const crypto::View pass{reinterpret_cast<const crypto::Byte*>(pass_str.data()),
                            pass_str.size()};
    const fs::path root_dir = work / "root_acct";
    const fs::path pend_dir = work / "pend_acct";
    const fs::path other_pend_dir = work / "other_pend_acct";
    const fs::path req_path = work / "dev.slrq1";
    const fs::path other_req_path = work / "other.slrq1";
    const fs::path cred1_path = work / "dev1.slcr1";
    const fs::path cred2_path = work / "dev2.slcr1";

    auto read_all = [](const fs::path& p) {
      std::ifstream in(p, std::ios::binary);
      return crypto::Bytes((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    };

    crypto::Bytes cred1_bytes;
    {
      auto primary = client::Core::create_with_passphrase(root_dir, pass, "primary");
      auto pending = client::Core::create_pending_device_with_passphrase(
          pend_dir, pass, req_path, "secondary", 600);
      auto other_pending = client::Core::create_pending_device_with_passphrase(
          other_pend_dir, pass, other_req_path, "attacker", 600);

      primary.approve_device_link_request(req_path, cred1_path, 600);
      cred1_bytes = read_all(cred1_path);

      // A different pending device attempting to consume cred1_path MUST fail closed!
      bool cross_device_blocked = false;
      try {
        other_pending.complete_device_link(cred1_path);
      } catch (...) {
        cross_device_blocked = true;
      }
      expect(cross_device_blocked,
             "unrelated pending device refused from consuming another device's SLCR1 credential");
      pending.complete_device_link(cred1_path);
      expect(!pending.is_pending_link(), "legitimate pending device activated once with SLCR1");
    }

    // Reopen primary vault from disk and verify exact retry recovers byte-for-byte identical
    // committed SLCR1 (no re-signing!) while expired evaluation time fails closed.
    {
      auto primary2 = client::Core::open_with_passphrase(root_dir, pass);
      primary2.approve_device_link_request(req_path, cred2_path, 600);
      expect(read_all(cred2_path) == cred1_bytes,
             "re-approving exact SLRQ1 after reopen recovers identical committed SLCR1 (zero re-sign)");

      bool expired_refused = false;
      try {
        primary2.approve_device_link_request(other_req_path, work / "exp.slcr1", 600, 64,
                                             2000000000000LL);
      } catch (...) {
        expired_refused = true;
      }
      expect(expired_refused, "expired SLRQ1 enrollment request refused fail-closed");
    }

    fs::remove_all(work, ec);
    std::cout << "single-use-capabilities-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
