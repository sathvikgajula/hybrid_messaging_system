// Synthetic multi-node mailbox harness. No public sockets or user data.
#include "sealed/framing.hpp"
#include "sealed/mailbox.hpp"

#include <array>
#include <filesystem>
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
  auto put_get = alice.issue(static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get),
                             /*ttl=*/50, /*bytes=*/2048, /*puts=*/3, /*gets=*/3);
  auto bob_cap = bob.issue(static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get),
                           50, 2048, 2, 2);

  auto wire = framed(0x42);
  auto object = object_id(7);
  auto receipt = alice.put(put_get, object, wire);
  expect(receipt.size == wire.size() && receipt.accepted_at == 1000, "durable put receipt");
  expect(alice.receipt(object).has_value(), "receipt visible");

  // Exact retry of the same ciphertext is idempotent.
  auto again = alice.put(put_get, object, wire);
  expect(again.wire_digest == receipt.wire_digest && alice.visibility().retries == 1, "exact retry");

  auto conflict = framed(0x43);
  bool conflict_denied = false;
  try {
    alice.put(put_get, object, conflict);
  } catch (const Denied&) {
    conflict_denied = true;
  }
  expect(conflict_denied, "conflict denied");

  auto fetched = alice.get(put_get, object);
  expect(fetched == wire, "get exact bytes");

  // Foreign capability cannot operate on another node.
  bool foreign = false;
  try {
    bob.put(put_get, object, wire);
  } catch (const Denied&) {
    foreign = true;
  }
  expect(foreign, "foreign capability refused");

  // Expiry: advance past TTL.
  alice.set_clock(1000 + 50);
  bool expired = false;
  try {
    alice.get(put_get, object);
  } catch (const Denied&) {
    expired = true;
  }
  expect(expired, "expired capability");

  // Fresh capability after reopen still sees durable object; old caps are not restored.
  {
    auto reopened = Node::reopen(root / "alice", alice_id, limits);
    reopened.set_clock(2000);
    auto fresh = reopened.issue(static_cast<std::uint8_t>(Scope::get) | static_cast<std::uint8_t>(Scope::remove),
                                10, 0, 0, 2);
    auto durable = reopened.get(fresh, object);
    expect(durable == wire, "reopen durable object");
    auto view = reopened.visibility();
    expect(view.objects == 1 && view.stored_bytes == wire.size(), "operator object counts");
    reopened.remove(fresh, object);
    expect(!reopened.receipt(object).has_value(), "removed");
  }

  // Quotas: fill Bob's store with a fresh unexpired capability.
  bob.set_clock(3000);
  bob_cap = bob.issue(static_cast<std::uint8_t>(Scope::put) | static_cast<std::uint8_t>(Scope::get),
                      50, 8192, 8, 2);
  bool quota = false;
  try {
    for (std::uint8_t i = 0; i < 8; ++i) {
      auto big = framed(i);
      // Pad to consume store quota quickly.
      big.resize(1000, static_cast<sealed::crypto::Byte>(i));
      bob.put(bob_cap, object_id(i), big);
    }
  } catch (const Denied&) {
    quota = true;
  }
  expect(quota, "store/object quota");
  auto vis = bob.visibility();
  expect(vis.rejects > 0 && vis.puts_accepted > 0, "operator reject/put counters");
  expect(vis.node == bob_id, "operator node binding");

  // Budget exhaustion on a tight capability.
  auto tight = bob.issue(static_cast<std::uint8_t>(Scope::put), 5, /*bytes=*/10, /*puts=*/1, 0);
  bool budget = false;
  try {
    auto oversized = framed(9);
    bob.put(tight, object_id(9), oversized);
  } catch (const Denied&) {
    budget = true;
  }
  expect(budget, "capability byte budget");

  std::cout << "mailbox-harness-ok\n";
  return 0;
}
