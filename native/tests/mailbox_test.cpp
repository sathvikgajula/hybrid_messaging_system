#include "sealed/framing.hpp"
#include "sealed/mailbox.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using sealed::mailbox::Capability;
using sealed::mailbox::Denied;
using sealed::mailbox::Limits;
using sealed::mailbox::Node;
using sealed::mailbox::NodeId;
using sealed::mailbox::ObjectId;
using sealed::mailbox::Receipt;
using sealed::mailbox::ResourceId;
using sealed::mailbox::Scope;
using sealed::mailbox::verify_receipt;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("mailbox case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
NodeId node_id(std::uint8_t tag) {
  NodeId id{};
  id.fill(tag);
  id[0] = 0xa1;
  id[31] = tag;
  return id;
}
ObjectId object_id(std::uint8_t tag) {
  ObjectId id{};
  id.fill(tag);
  return id;
}
ResourceId as_resource(const ObjectId& o) {
  ResourceId r{};
  std::copy(o.begin(), o.end(), r.begin());
  return r;
}
std::string object_hex(const ObjectId& object) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string h;
  h.reserve(32);
  for (auto b : object) {
    h.push_back(alphabet[b >> 4]);
    h.push_back(alphabet[b & 15]);
  }
  return h;
}
sealed::framing::Bytes framed(std::uint8_t marker) {
  static constexpr std::array<std::uint16_t, 1> kinds{1};
  const sealed::framing::Policy policy{1, kinds, {}, 1024};
  sealed::crypto::Byte value[] = {marker, 0x11, 0x22, 0x33};
  std::array<sealed::framing::Field, 1> fields{{{1, value}}};
  auto payload = sealed::framing::encode_opaque_fields(fields);
  return sealed::framing::encode(1, {}, payload, policy);
}

bool dir_contains_bytes(const fs::path& dir, sealed::crypto::View needle) {
  const std::string target(reinterpret_cast<const char*>(needle.data()), needle.size());
  for (const auto& entry : fs::recursive_directory_iterator(dir)) {
    if (!entry.is_regular_file()) {
      continue;
    }
    std::ifstream in(entry.path(), std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.find(target) != std::string::npos) {
      return true;
    }
  }
  return false;
}

bool denied(auto op) {
  try { op(); } catch (const Denied&) { return true; }
  return false;
}

bool same_receipt(const Receipt& a, const Receipt& b) {
  return a.issuer == b.issuer && a.object == b.object &&
         a.capability_commitment == b.capability_commitment && a.wire_digest == b.wire_digest &&
         a.size == b.size && a.accepted_at == b.accepted_at && a.expires_at == b.expires_at &&
         a.auth_tag == b.auth_tag && a.node_signature == b.node_signature;
}

// Controlled single-issuer grants. Revocation denies use immediately while the
// row still consumes capacity until its expiry is collected exactly once.
void revoked_grant_capacity(const fs::path& dir) {
  const auto issuer = node_id(4);
  const auto object = object_id(11);
  const auto wire = framed(0x56);
  const Limits limits{.max_capabilities = 2};
  constexpr auto read = static_cast<std::uint8_t>(Scope::get) |
                        static_cast<std::uint8_t>(Scope::receipt);
  auto issue_reader = [&](Node& node) { return node.issue(object, read, 60, 0, 0, 1); };
  Capability retired{}, active{}, replacement{};
  Receipt original{};
  {
    auto node = Node::provision(dir, issuer, limits);
    node.set_clock(100);
    active = node.issue(object, read | static_cast<std::uint8_t>(Scope::put), 120, wire.size(), 1, 2);
    original = node.put(active, object, wire);
    retired = issue_reader(node);
    const auto id = sealed::crypto::sha256(retired.token);
    expect(node.revoke(id) && !node.revoke(id), "one durable revocation transition");
  }
  {
    auto node = Node::reopen(dir, issuer, limits);
    node.set_clock(159);
    expect(denied([&] { node.get(retired, object); }) && node.get(active, object) == wire &&
               node.gc_expired() == 0 && denied([&] { issue_reader(node); }),
           "revocation persists without releasing capacity or revoking other readers");
    node.set_clock(160);
    expect(node.gc_expired() == 1 && node.gc_expired() == 0, "exact expiry releases one slot once");
    replacement = issue_reader(node);
  }
  auto node = Node::reopen(dir, issuer, limits);
  node.set_clock(161);
  const auto current = node.receipt(active, object);
  expect(denied([&] { issue_reader(node); }) && denied([&] { node.get(retired, object); }) &&
             node.get(replacement, object) == wire && denied([&] { node.get(replacement, object); }) &&
             current && same_receipt(original, *current) && verify_receipt(*current, node.verify_key()),
         "replacement consumes one reserved slot and one read without rewriting the receipt");
}

void retention_boundary(const fs::path& dir) {
  const auto issuer = node_id(3);
  const auto object = object_id(9);
  const auto wire = framed(0x55);
  const auto path = dir / "objects" / object_hex(object);
  const Limits limits{.max_object_bytes = wire.size(), .max_store_bytes = wire.size(), .max_objects = 1};
  constexpr auto put = static_cast<std::uint8_t>(Scope::put);
  constexpr auto scopes = put | static_cast<std::uint8_t>(Scope::get) |
                          static_cast<std::uint8_t>(Scope::receipt);
  constexpr std::uint64_t lifetime = 14 * 86400;
  constexpr auto expiry = 100 + lifetime;
  Capability grant{};
  Receipt first{}, replacement{};
  {
    auto node = Node::provision(dir, issuer, limits);
    node.set_clock(100);
    const auto original = node.issue(object, put, 60, wire.size(), 1, 0);
    first = node.put(original, object, wire);
    expect(first.issuer == issuer && first.object == object && first.size == wire.size() &&
               first.capability_commitment == sealed::crypto::sha256(original.token) &&
               first.wire_digest == sealed::crypto::sha256(wire) &&
               first.accepted_at == 100 && first.expires_at == expiry &&
               verify_receipt(first, node.verify_key()), "default object lifetime is fourteen days");
    node.set_clock(expiry - 1);
    expect(node.gc_expired() == 1, "only the original grant expired");
    grant = node.issue(object, scopes, 60, wire.size(), 1, 2);
    expect(same_receipt(node.put(grant, object, wire), first) && node.get(grant, object) == wire,
           "fresh grant exact retry preserves original receipt and deadline");
    node.set_clock(expiry);
    expect(!node.receipt(grant, object) && denied([&] { node.get(grant, object); }) &&
               denied([&] { node.put(grant, object, wire); }),
           "exact expiry blocks reads, receipt lookup and retry before collection");
    const auto expired = node.visibility();
    expect(expired.objects == 1 && expired.stored_bytes == wire.size() &&
               expired.puts_accepted == 1 && expired.gets_served == 1 && expired.retries == 1,
           "expired committed row stays counted until the sweep");
    // Prevent unlink without depending on privileges. Keep the original bytes.
    fs::rename(path, dir / "saved");
    fs::create_directory(path);
    expect(node.gc_expired() == 0 && node.visibility().objects == 0 &&
               node.visibility().stored_bytes == 0,
           "failed unlink hides the row without reporting reclamation");
  }
  {
    auto node = Node::reopen(dir, issuer, limits);
    node.set_clock(expiry + 1);
    const auto other = object_id(10);
    const auto candidate = node.issue(other, put, 60, wire.size(), 1, 0);
    const auto pending = node.visibility();
    expect(pending.objects == 0 && pending.stored_bytes == 0 && !node.receipt(grant, object) &&
               denied([&] { node.put(grant, object, wire); }) &&
               denied([&] { node.put(candidate, other, wire); }),
           "blocked cleanup prevents reuse and retains the reservation across restart");
    fs::remove(path);
    fs::rename(dir / "saved", path);
    expect(node.gc_expired() == 1 && !fs::exists(path) && node.gc_expired() == 0,
           "repair releases the expired object once");
  }
  {
    auto node = Node::reopen(dir, issuer, limits);
    node.set_clock(expiry + 2);
    expect(!node.receipt(grant, object) && verify_receipt(first, node.verify_key()),
           "purged receipt absent on reopen but historical signature still verifies");
    replacement = node.put(grant, object, wire);
    expect(replacement.issuer == issuer && replacement.object == object &&
               replacement.size == wire.size() && replacement.wire_digest == first.wire_digest &&
               replacement.capability_commitment == sealed::crypto::sha256(grant.token) &&
               replacement.accepted_at == expiry + 2 && replacement.expires_at == expiry + 2 + lifetime &&
               verify_receipt(replacement, node.verify_key()),
           "same bytes and slot after purge create a new admission with the unspent grant");
  }
  auto node = Node::reopen(dir, issuer, limits);
  node.set_clock(expiry + 3);
  const auto current = node.receipt(grant, object);
  expect(current && same_receipt(*current, replacement) &&
             same_receipt(node.put(grant, object, wire), replacement) && node.get(grant, object) == wire,
         "reopened exact retry returns only the new receipt");
  const auto totals = node.visibility();
  expect(totals.puts_accepted == 2 && totals.retries == 2 && totals.gets_served == 2 &&
             totals.objects == 1 && totals.stored_bytes == wire.size() &&
             totals.gc_removed == 2 && totals.rejects == 4,
         "two admissions across two lifetimes with one retained object");
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-08-mailbox";
  fs::remove_all(root);
  fs::create_directories(root);
  retention_boundary(root / "retention");
  revoked_grant_capacity(root / "revoked");

  auto alice_id = node_id(1);
  auto bob_id = node_id(2);
  Limits limits{.max_object_bytes = 1024, .max_store_bytes = 4096, .max_objects = 4};
  auto alice = Node::provision(root / "alice", alice_id, limits);
  auto bob = Node::provision(root / "bob", bob_id, limits);
  expect(alice.id() == alice_id && bob.id() == bob_id, "independent node identities");
  expect(!alice.verify_key().empty() && alice.verify_key() != bob.verify_key(),
         "distinct ML-DSA-65 node signing keys");

  alice.set_clock(1000);
  bob.set_clock(1000);
  auto object = object_id(7);
  auto other = object_id(8);
  auto wire = framed(0x42);

  // FINAL-BUDGET EXACT RETRY TEST: put_budget=1 and byte_budget==wire.size()!
  // After first accepted put, remaining put_budget==0 and byte_budget==0.
  // Authenticated exact retries MUST still recover the valid receipt without burning budget.
  auto exact_last = alice.issue(
      as_resource(object),
      static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get) |
          static_cast<std::uint8_t>(Scope::receipt),
      50, wire.size(), 1, 3);

  // Zero persisted bearer tokens anywhere under the mailbox root (DB, WAL, files).
  expect(!dir_contains_bytes(root / "alice", exact_last.token),
         "bearer token never persisted on disk");

  auto receipt = alice.put(exact_last, object, wire);
  expect(receipt.size == wire.size() && receipt.issuer == alice_id, "durable put receipt");
  expect(receipt.capability_commitment == sealed::crypto::sha256(exact_last.token),
         "token commitment");
  expect(receipt.capability_commitment != exact_last.token, "receipt omits raw bearer token");
  expect(verify_receipt(receipt, alice.verify_key()), "remote ML-DSA-65 receipt verification");
  expect(!verify_receipt(receipt, bob.verify_key()), "wrong node verify key fails receipt");
  {
    auto tampered = receipt;
    tampered.size += 1;
    expect(!verify_receipt(tampered, alice.verify_key()), "tampered receipt fails ML-DSA verify");
  }
  expect(!dir_contains_bytes(root / "alice", exact_last.token),
         "bearer token absent after put and receipt commit");

  // Retry at exhausted budget (put_budget==0, byte_budget==0) MUST succeed!
  auto retry1 = alice.put(exact_last, object, wire);
  auto retry2 = alice.put(exact_last, object, wire);
  expect(retry1.wire_digest == receipt.wire_digest && retry2.wire_digest == receipt.wire_digest &&
             alice.visibility().retries == 2,
         "exact retry succeeds at zero remaining put/byte budget");
  expect(verify_receipt(retry1, alice.verify_key()), "retried receipt remotely verifiable");

  // Conflicting payload for the same object MUST fail closed even on retry.
  {
    bool conflict = false;
    try {
      alice.put(exact_last, object, framed(0x99));
    } catch (const Denied&) {
      conflict = true;
    }
    expect(conflict, "conflicting retry payload denied");
  }

  // Cross-resource and foreign issuer denials.
  {
    bool cross = false;
    try {
      alice.put(exact_last, other, wire);
    } catch (const Denied&) {
      cross = true;
    }
    expect(cross, "capability cannot write other resource");
  }
  {
    bool foreign = false;
    try {
      bob.put(exact_last, object, wire);
    } catch (const Denied&) {
      foreign = true;
    }
    expect(foreign, "foreign capability refused");
  }

  expect(alice.get(exact_last, object) == wire, "get exact bytes");
  auto looked = alice.receipt(exact_last, object);
  expect(looked.has_value() && looked->wire_digest == receipt.wire_digest &&
             verify_receipt(*looked, alice.verify_key()),
         "authorized receipt lookup");

  {
    bool read_delete = false;
    try {
      alice.remove(exact_last, object);
    } catch (const Denied&) {
      read_delete = true;
    }
    expect(read_delete, "read token cannot delete");
  }

  // Corrupt or missing on-disk object MUST NOT return a fake valid receipt on retry or lookup!
  {
    const auto obj_path = root / "alice" / "objects" / object_hex(object);
    std::string backup_bytes;
    {
      std::ifstream in(obj_path, std::ios::binary);
      backup_bytes.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }
    // Flip 1 byte on disk.
    {
      std::string corrupt = backup_bytes;
      corrupt[0] ^= 0x01;
      std::ofstream out(obj_path, std::ios::binary | std::ios::trunc);
      out.write(corrupt.data(), static_cast<std::streamsize>(corrupt.size()));
    }
    bool retry_detected = false;
    try {
      (void)alice.put(exact_last, object, wire);
    } catch (const std::exception&) {
      retry_detected = true;
    }
    expect(retry_detected, "retry refuses corrupt on-disk object");

    bool receipt_detected = false;
    try {
      (void)alice.receipt(exact_last, object);
    } catch (const std::exception&) {
      receipt_detected = true;
    }
    expect(receipt_detected, "receipt lookup refuses corrupt on-disk object");

    // Delete on-disk object without deleting DB row.
    fs::remove(obj_path);
    bool missing_detected = false;
    try {
      (void)alice.put(exact_last, object, wire);
    } catch (const std::exception&) {
      missing_detected = true;
    }
    expect(missing_detected, "retry refuses missing on-disk object");

    // Restore valid bytes.
    {
      std::ofstream out(obj_path, std::ios::binary | std::ios::trunc);
      out.write(backup_bytes.data(), static_cast<std::streamsize>(backup_bytes.size()));
    }
    expect(alice.put(exact_last, object, wire).wire_digest == receipt.wire_digest,
           "intact object retry succeeds again");
  }

  // Durable budgets and live concurrency across separate handle reopen.
  {
    auto mid = Node::reopen(root / "alice", alice_id, limits);
    mid.set_clock(1020);
    expect(mid.get(exact_last, object) == wire, "budget survives reopen");
  }

  // Capability revocation via commitment (without bearer token).
  {
    auto rev_cap = alice.issue(as_resource(object), static_cast<std::uint8_t>(Scope::get), 100, 0,
                               0, 5);
    expect(alice.get(rev_cap, object) == wire, "get before revoke");
    expect(alice.revoke(sealed::crypto::sha256(rev_cap.token)), "revoke by commitment");
    bool denied = false;
    try {
      (void)alice.get(rev_cap, object);
    } catch (const Denied&) {
      denied = true;
    }
    expect(denied, "revoked capability denied immediately");
  }

  // Expiry enforcement.
  alice.set_clock(1000 + 50);
  {
    bool expired = false;
    try {
      (void)alice.get(exact_last, object);
    } catch (const Denied&) {
      expired = true;
    }
    expect(expired, "expired capability denied");
  }

  // Reopen after expiry: object still survives within 14-day retention TTL and can be read/removed.
  {
    auto reopened = Node::reopen(root / "alice", alice_id, limits);
    reopened.set_clock(2000);
    auto fresh = reopened.issue(as_resource(object),
                                static_cast<std::uint8_t>(Scope::get) |
                                    static_cast<std::uint8_t>(Scope::remove),
                                10, 0, 0, 2);
    expect(reopened.get(fresh, object) == wire, "reopen durable object");
    bool unauth = false;
    try {
      auto wrong =
          reopened.issue(as_resource(other), static_cast<std::uint8_t>(Scope::receipt), 10, 0, 0, 0);
      (void)reopened.receipt(wrong, object);
    } catch (const Denied&) {
      unauth = true;
    }
    expect(unauth, "receipt requires matching resource");
    reopened.remove(fresh, object);
    expect(!fs::exists(root / "alice" / "objects" / object_hex(object)), "removed");
  }

  // Quotas and oversized object rejection.
  bob.set_clock(3000);
  {
    bool quota = false;
    try {
      for (std::uint8_t i = 0; i < 8; ++i) {
        auto oid = object_id(i);
        auto cap = bob.issue(as_resource(oid), static_cast<std::uint8_t>(Scope::put), 50, 8192, 1, 0);
        auto big = framed(i);
        big.resize(1000, static_cast<sealed::crypto::Byte>(i));
        bob.put(cap, oid, big);
      }
    } catch (const Denied&) {
      quota = true;
    }
    expect(quota, "store/object quota");
    auto vis = bob.visibility();
    expect(vis.rejects > 0 && vis.puts_accepted > 0 && vis.objects == 4,
           "operator counters from SQLite");
    expect(fs::exists(root / "bob" / "objects" / object_hex(object_id(0))),
           "quota deny preserves peers");
  }

  // Oversized object rejected before write.
  {
    auto oid = object_id(10);
    auto cap = bob.issue(as_resource(oid), static_cast<std::uint8_t>(Scope::put), 50, 8192, 1, 0);
    auto huge = framed(10);
    huge.resize(2048, 0xab);
    bool oversized = false;
    try {
      bob.put(cap, oid, huge);
    } catch (const Denied&) {
      oversized = true;
    }
    expect(oversized && !fs::exists(root / "bob" / "objects" / object_hex(oid)),
           "oversized rejected");
  }

  // TTL upper bound (30 days max) and GC of both expired capabilities AND expired objects.
  {
    bool bad_ttl = false;
    try {
      (void)bob.issue(as_resource(object_id(12)), static_cast<std::uint8_t>(Scope::put),
                      sealed::mailbox::kMaxRetentionTtlSeconds + 1, 100, 1, 0);
    } catch (const std::exception&) {
      bad_ttl = true;
    }
    expect(bad_ttl, "ttl exceeding 30 days rejected");

    bob.set_clock(3000 + sealed::mailbox::kDefaultRetentionTtlSeconds + 10);
    expect(bob.gc_expired() >= 4, "gc removes expired capabilities and expired objects");
    expect(bob.visibility().objects == 0 && bob.visibility().stored_bytes == 0,
           "expired objects reclaimed from store");
  }

  // A directory at the object path makes unlink fail even under a privileged CI user.
  // Keep the bytes inside it so that failure is real and reversible.
  for (bool expiry : {false, true}) {
    for (bool slots : {false, true}) {
      const auto dir = root / (std::string(expiry ? "expire" : "remove") + (slots ? "-slots" : "-bytes"));
      Limits lim{.max_object_bytes = wire.size(),
                 .max_store_bytes = slots ? wire.size() * 2 : wire.size(),
                 .max_objects = slots ? 1u : 2u, .default_ttl_seconds = 10};
      const auto path = dir / "objects" / object_hex(object);
      auto assert_reserved = [&](Node& node, const Capability& candidate) {
        expect(denied([&] { node.put(candidate, other, wire); }),
               slots ? "pending deletion holds slot" : "pending deletion holds bytes");
        expect(!fs::exists(dir / "objects" / object_hex(other)), "denied put wrote nothing");
      };
      Capability candidate{};
      {
        auto node = Node::provision(dir, alice_id, lim);
        node.set_clock(100);
        auto cap = node.issue(object, 15, 100, wire.size(), 1, 2);
        candidate = node.issue(other, static_cast<uint8_t>(Scope::put), 100, wire.size(), 1, 0);
        node.put(cap, object, wire);
        fs::rename(path, dir / "saved");
        fs::create_directory(path);
        fs::rename(dir / "saved", path / "bytes");
        if (expiry) {
          node.set_clock(110);
          expect(node.gc_expired() == 0, "failed expiry cleanup counted nothing");
        } else {
          bool failed = false;
          try { node.remove(cap, object); } catch (const std::runtime_error&) { failed = true; }
          expect(failed, "failed deletion reported");
        }
        expect(node.visibility().objects == 0 && node.visibility().stored_bytes == 0 &&
                   !node.receipt(cap, object) && denied([&] { node.get(cap, object); }),
               "pending deletion immediately hides object and receipt");
        assert_reserved(node, candidate);
        auto second = Node::reopen(dir, alice_id, lim);
        second.set_clock(110);
        assert_reserved(second, candidate);
      }
      auto reopened = Node::reopen(dir, alice_id, lim);
      reopened.set_clock(111);
      assert_reserved(reopened, candidate);
      fs::rename(path / "bytes", dir / "saved");
      fs::remove(path);
      fs::rename(dir / "saved", path);
      expect(reopened.gc_expired() == 1 && !fs::exists(path) && reopened.gc_expired() == 0,
             "pending deletion reclaimed exactly once after repair");
      reopened.put(candidate, other, wire);
      auto third = reopened.issue(object, static_cast<uint8_t>(Scope::put), 100, wire.size(), 1, 0);
      expect(denied([&] { reopened.put(third, object, wire); }), "cleanup did not double credit quota");
    }
  }

  // Unpublished orphan object on disk is reclaimed on exclusive reopen.
  {
    auto oid = object_id(13);
    auto path = root / "bob" / "objects" / object_hex(oid);
    {
      std::ofstream out(path, std::ios::binary);
      out << "orphan";
    }
    expect(fs::exists(path), "plant orphan object");
    // Drop live bob handle so reopen acquires exclusive recovery lock.
    bob = Node::provision(root / "bob-placeholder", node_id(99), limits);
    auto reopened = Node::reopen(root / "bob", bob_id, limits);
    expect(!fs::exists(path), "orphan object reclaimed on exclusive reopen");
  }

  std::cout << "mailbox-harness-ok\n";
  return 0;
}
