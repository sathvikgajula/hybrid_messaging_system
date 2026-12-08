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
using sealed::mailbox::ResourceId;
using sealed::mailbox::Scope;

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
}  // namespace

int main(int argc, char** argv) {
  const fs::path root = argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-08-mailbox";
  fs::remove_all(root);
  fs::create_directories(root);

  auto alice_id = node_id(1);
  auto bob_id = node_id(2);
  Limits limits{.max_object_bytes = 1024, .max_store_bytes = 4096, .max_objects = 4};
  auto alice = Node::provision(root / "alice", alice_id, limits);
  auto bob = Node::provision(root / "bob", bob_id, limits);
  expect(alice.id() == alice_id && bob.id() == bob_id, "independent node identities");

  alice.set_clock(1000);
  bob.set_clock(1000);
  auto object = object_id(7);
  auto other = object_id(8);
  auto put_get = alice.issue(as_resource(object),
                             static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get) |
                                 static_cast<std::uint8_t>(Scope::receipt),
                             50, 2048, 3, 3);

  auto wire = framed(0x42);
  auto receipt = alice.put(put_get, object, wire);
  expect(receipt.size == wire.size(), "durable put receipt");
  expect(receipt.capability_commitment == sealed::crypto::sha256(put_get.token), "token commitment");
  expect(receipt.capability_commitment != put_get.token, "receipt omits raw bearer token");

  auto again = alice.put(put_get, object, wire);
  expect(again.wire_digest == receipt.wire_digest && alice.visibility().retries == 1, "exact retry");
  // Further exact retries must succeed even though only 2 put slots remain after first acceptance.
  alice.put(put_get, object, wire);
  alice.put(put_get, object, wire);
  expect(alice.visibility().retries == 3, "retries do not burn put budget");
  expect(std::any_of(receipt.auth_tag.begin(), receipt.auth_tag.end(), [](auto b) { return b != 0; }),
         "authenticated receipt tag");

  bool cross = false;
  try {
    alice.put(put_get, other, wire);
  } catch (const Denied&) {
    cross = true;
  }
  expect(cross, "capability cannot write other resource");

  bool foreign = false;
  try {
    bob.put(put_get, object, wire);
  } catch (const Denied&) {
    foreign = true;
  }
  expect(foreign, "foreign capability refused");

  expect(alice.get(put_get, object) == wire, "get exact bytes");
  auto looked = alice.receipt(put_get, object);
  expect(looked.has_value() && looked->wire_digest == receipt.wire_digest, "authorized receipt");

  bool read_delete = false;
  try {
    alice.remove(put_get, object);
  } catch (const Denied&) {
    read_delete = true;
  }
  expect(read_delete, "read token cannot delete");

  // Durable capability budgets survive reopen (clock advanced but still before expiry).
  {
    auto mid = Node::reopen(root / "alice", alice_id, limits);
    mid.set_clock(1020);
    expect(mid.get(put_get, object) == wire, "budget survives reopen");
  }

  alice.set_clock(1000 + 50);
  bool expired = false;
  try {
    alice.get(put_get, object);
  } catch (const Denied&) {
    expired = true;
  }
  expect(expired, "expired capability");

  {
    auto reopened = Node::reopen(root / "alice", alice_id, limits);
    reopened.set_clock(2000);
    auto fresh = reopened.issue(as_resource(object),
                                static_cast<std::uint8_t>(Scope::get) | static_cast<std::uint8_t>(Scope::remove),
                                10, 0, 0, 2);
    expect(reopened.get(fresh, object) == wire, "reopen durable object");
    bool unauth = false;
    try {
      auto wrong = reopened.issue(as_resource(other), static_cast<std::uint8_t>(Scope::receipt), 10, 0, 0, 0);
      reopened.receipt(wrong, object);
    } catch (const Denied&) {
      unauth = true;
    }
    expect(unauth, "receipt requires matching resource");
    reopened.remove(fresh, object);
    expect(!fs::exists(root / "alice" / "objects" / object_hex(object)), "removed");
  }

  bob.set_clock(3000);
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
  expect(vis.rejects > 0 && vis.puts_accepted > 0, "operator reject/put counters");
  // Earlier accepted objects must still exist after a later quota deny.
  expect(fs::exists(root / "bob" / "objects" / object_hex(object_id(0))), "quota deny preserves peers");

  auto tight = bob.issue(as_resource(object_id(9)), static_cast<std::uint8_t>(Scope::put), 5, 10, 1, 0);
  bool budget = false;
  try {
    bob.put(tight, object_id(9), framed(9));
  } catch (const Denied&) {
    budget = true;
  }
  expect(budget, "capability byte budget");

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
    expect(oversized && !fs::exists(root / "bob" / "objects" / object_hex(oid)), "oversized rejected");
  }

  // Capability store filenames are commitments, not bearer tokens.
  {
    auto oid = object_id(11);
    auto cap = bob.issue(as_resource(oid), static_cast<std::uint8_t>(Scope::put), 50, 100, 1, 0);
    static constexpr char alphabet[] = "0123456789abcdef";
    auto to_hex = [](const auto& bytes) {
      std::string out;
      for (auto b : bytes) {
        out.push_back(alphabet[b >> 4]);
        out.push_back(alphabet[b & 15]);
      }
      return out;
    };
    const auto commit_name = to_hex(sealed::crypto::sha256(cap.token)) + ".cap";
    const auto bearer_name = to_hex(cap.token) + ".cap";
    expect(fs::exists(root / "bob" / "caps" / commit_name), "cap filename is commitment");
    expect(!fs::exists(root / "bob" / "caps" / bearer_name) || commit_name == bearer_name,
           "cap filename is not bearer token");
    expect(commit_name != bearer_name, "commitment differs from bearer");
  }

  // Expired capability GC.
  {
    auto oid = object_id(12);
    bob.set_clock(5000);
    auto cap = bob.issue(as_resource(oid), static_cast<std::uint8_t>(Scope::put), 5, 100, 1, 0);
    bob.set_clock(5010);
    expect(bob.gc_expired() >= 1, "gc expired capabilities");
    bool gone = false;
    try {
      bob.put(cap, oid, framed(12));
    } catch (const Denied&) {
      gone = true;
    }
    expect(gone, "gc'd capability denied");
  }

  // Unpublished object (no receipt) is reclaimed on reopen.
  {
    auto oid = object_id(13);
    auto path = root / "bob" / "objects" / object_hex(oid);
    {
      std::ofstream out(path, std::ios::binary);
      out << "orphan";
    }
    expect(fs::exists(path), "plant orphan object");
    auto reopened = Node::reopen(root / "bob", bob_id, limits);
    expect(!fs::exists(path), "orphan object reclaimed");
  }

  std::cout << "mailbox-harness-ok\n";
  return 0;
}
